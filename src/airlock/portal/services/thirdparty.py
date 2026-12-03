"""Third-party release (SPEC § 9): a ``release_officer`` releases studies to an outside
party (hospital, doctor, court, police …) on a stated legal basis, with a motivation and a
supporting document. Selected recipient kinds need a second approval by a different
person with ``head``. Delivery: a one-time link by email with a PIN by SMS (or read over
the phone), 7 days and 3 downloads like any pack; or desk media.

The release rides on a retrieval request (channel ``third_party``): the bridge builds it,
the deadline dashboard tracks it, the file purge expires it.
"""

from __future__ import annotations

import hmac
import secrets
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, notify
from airlock.portal.crypto import SecretBox, new_token, token_hash
from airlock.portal.models import (
    Patient,
    RequestChannel,
    RequestStatus,
    RequestStudy,
    RetrievalRequest,
    Study,
    StudyHold,
    ThirdPartyRelease,
    Variant,
)
from airlock.portal.services import retrieval
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.remote import sniff
from airlock.portal.services.requesters import EMAIL_RE
from airlock.shared.db import utcnow

RECIPIENT_KINDS = ("hospital", "doctor", "court", "police", "prosecutor", "insurer", "lawyer", "other")
LEGAL_BASES = ("consent", "court_order", "legal_obligation", "continuity_of_care", "vital_interest", "other")
DELIVERIES = ("link", "cd", "usb")
MAX_PIN_ATTEMPTS = 5
MIN_MOTIVATION = 20


@dataclass(frozen=True, slots=True)
class Recipient:
    kind: str
    institution: str
    person: str
    email: str
    phone: str | None  # E.164, already normalised


def _doc_purpose(release_id: uuid.UUID) -> str:
    return f"release-document:{release_id}"


def _pin_hash(release_id: uuid.UUID, pin: str) -> str:
    return token_hash(f"{release_id}:{pin}")


def create(
    db: Session,
    *,
    patient: Patient,
    study_ids: Iterable[uuid.UUID],
    recipient: Recipient,
    legal_basis: str,
    motivation: str,
    document: bytes,
    delivery: str,
    variant: str,
    confidential: bool,
    staff_id: uuid.UUID,
    settings: PortalSettings,
    ip: str | None,
) -> ThirdPartyRelease:
    ids = frozenset(study_ids)
    institution = " ".join(recipient.institution.split())[:200]
    person = " ".join(recipient.person.split())[:200]
    email = recipient.email.strip().lower()
    text = " ".join(motivation.split())
    if recipient.kind not in RECIPIENT_KINDS:
        raise RuleViolation("release.bad_recipient")
    if not institution:
        raise RuleViolation("release.recipient_required")
    if legal_basis not in LEGAL_BASES:
        raise RuleViolation("release.bad_basis")
    if len(text) < MIN_MOTIVATION:
        raise RuleViolation("release.motivation_required")
    if delivery not in DELIVERIES:
        raise RuleViolation("release.bad_delivery")
    if delivery == "link" and not EMAIL_RE.fullmatch(email):
        raise RuleViolation("release.email_required")
    if email and not EMAIL_RE.fullmatch(email):
        raise RuleViolation("account.bad_email")
    if variant not in tuple(Variant):
        raise RuleViolation("request.bad_variant")
    if not ids:
        raise RuleViolation("request.no_studies")
    if len(ids) > settings.max_studies_per_request:
        raise RuleViolation("request.too_many_studies")
    if not document:
        raise RuleViolation("release.document_required")
    if len(document) > settings.document_max_bytes:
        raise RuleViolation("remote.file_too_large")
    content_type = sniff(document)
    if content_type is None:
        raise RuleViolation("remote.bad_file")
    retrieval.check_releasable(db, patient.id, ids)
    retrieval._capacity(db, settings)  # same capacity rule as every request

    needs_approval = recipient.kind in settings.third_party_dual_kinds
    now = utcnow()
    req = RetrievalRequest(
        channel=RequestChannel.THIRD_PARTY,
        patient_id=patient.id,
        wants_preview=False,
        wants_pack=delivery in ("link", "usb"),
        wants_iso=delivery == "cd",
        variant=variant,
        status=RequestStatus.PENDING if needs_approval else RequestStatus.APPROVED,
        received_at=now,
        due_at=retrieval.add_months(now, 1),
        created_by_staff=staff_id,
        recipient_name=(person or institution)[:200],
        decided_by=None if needs_approval else staff_id,
        decided_at=None if needs_approval else now,
        studies=[RequestStudy(study_id=i) for i in sorted(ids, key=str)],
    )
    db.add(req)
    db.flush()
    release = ThirdPartyRelease(
        id=uuid.uuid4(),
        request_id=req.id,
        recipient_kind=recipient.kind,
        recipient_institution=institution,
        recipient_person=person or None,
        recipient_email=email or None,
        recipient_phone=recipient.phone,
        legal_basis=legal_basis,
        motivation=text[:4000],
        document_type=content_type,
        document_size=len(document),
        delivery=delivery,
        confidential=confidential,
        needs_approval=needs_approval,
        created_by=staff_id,
        created_at=now,
        pin_attempts=0,
    )
    release.document_enc = SecretBox(settings.data_key.get_secret_value()).seal(
        document, _doc_purpose(release.id)
    )
    db.add(release)
    db.flush()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="release.create",
        subject_type="patient",
        subject_id=patient.id,
        ip=ip,
        details={
            "request": str(req.id),
            "release": str(release.id),
            "recipient_kind": recipient.kind,
            "institution": institution,
            "legal_basis": legal_basis,
            "delivery": delivery,
            "studies": len(ids),
            "confidential": confidential,
            "needs_approval": needs_approval,
        },
    )
    if not needs_approval:
        retrieval.enqueue_jobs(db, req, locale="ro")
    return release


def request_of(db: Session, release: ThirdPartyRelease) -> RetrievalRequest:
    req = db.get(RetrievalRequest, release.request_id)
    assert req is not None
    return req


def approve(db: Session, release: ThirdPartyRelease, *, staff_id: uuid.UUID, ip: str | None) -> None:
    """Second approval (dual control): a different person with ``head``."""
    req = request_of(db, release)
    if req.status != RequestStatus.PENDING or not release.needs_approval:
        raise RuleViolation("release.not_pending")
    if staff_id == release.created_by:
        raise RuleViolation("release.same_person")
    now = utcnow()
    release.approved_by, release.approved_at = staff_id, now
    req.status, req.decided_by, req.decided_at = RequestStatus.APPROVED, staff_id, now
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="release.approve",
        subject_type="patient",
        subject_id=req.patient_id,
        ip=ip,
        details={"release": str(release.id), "confidential": release.confidential},
    )
    retrieval.enqueue_jobs(db, req, locale="ro")


def reject(
    db: Session, release: ThirdPartyRelease, *, staff_id: uuid.UUID, reason: str, ip: str | None
) -> None:
    req = request_of(db, release)
    text = " ".join(reason.split())
    if req.status != RequestStatus.PENDING:
        raise RuleViolation("release.not_pending")
    if staff_id == release.created_by:
        raise RuleViolation("release.same_person")
    if len(text) < 5:
        raise RuleViolation("remote.reason_required")
    now = utcnow()
    req.status, req.decided_by, req.decided_at, req.decision_note, req.closed_at = (
        RequestStatus.REJECTED,
        staff_id,
        now,
        text[:2000],
        now,
    )
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="release.reject",
        subject_type="patient",
        subject_id=req.patient_id,
        ip=ip,
        details={"release": str(release.id), "reason": text, "confidential": release.confidential},
    )


def document(release: ThirdPartyRelease, settings: PortalSettings) -> bytes:
    return SecretBox(settings.data_key.get_secret_value()).open(
        release.document_enc, _doc_purpose(release.id)
    )


# -- delivery by link --------------------------------------------------------------------------------


def _new_pin() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def on_ready(db: Session, req: RetrievalRequest) -> None:
    """Called when the pack has arrived: link by email, PIN by SMS (if a phone is known)."""
    release = db.scalar(select(ThirdPartyRelease).where(ThirdPartyRelease.request_id == req.id))
    if release is None or release.delivery != "link" or release.token_hash is not None:
        return
    token, pin = new_token(), _new_pin()
    release.token_hash, release.pin_hash = token_hash(token), _pin_hash(release.id, pin)
    release.link_sent_at = utcnow()
    ttl = timedelta(days=2)
    if release.recipient_email:
        notify.queue(
            db,
            channel=notify.EMAIL,
            recipient=release.recipient_email,
            template="email.release_link",
            locale=release.locale,
            params={"number": req.number, "path": f"/r/{token}"},
            ttl=ttl,
        )
    if release.recipient_phone:
        notify.queue(
            db,
            channel=notify.SMS,
            recipient=release.recipient_phone,
            template="sms.release_pin",
            locale=release.locale,
            params={"number": req.number, "pin": pin},
            ttl=ttl,
        )
    audit.record(
        db,
        actor_type="system",
        actor_id=None,
        action="release.link_sent",
        subject_type="patient",
        subject_id=req.patient_id,
        details={"release": str(release.id), "pin_by_sms": release.recipient_phone is not None},
    )


def new_pin(db: Session, release: ThirdPartyRelease, *, staff_id: uuid.UUID, ip: str | None) -> str:
    """A fresh PIN for the officer to read over the phone (or after a lock): shown once."""
    req = request_of(db, release)
    if release.delivery != "link" or release.token_hash is None or req.status != RequestStatus.READY:
        raise RuleViolation("release.no_link")
    pin = _new_pin()
    release.pin_hash, release.pin_attempts, release.locked_at = _pin_hash(release.id, pin), 0, None
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="release.pin_reset",
        subject_type="patient",
        subject_id=req.patient_id,
        ip=ip,
        details={"release": str(release.id), "confidential": release.confidential},
    )
    return pin


def by_token(db: Session, token: str) -> ThirdPartyRelease | None:
    if not token or len(token) > 128:
        return None
    return db.scalar(select(ThirdPartyRelease).where(ThirdPartyRelease.token_hash == token_hash(token)))


def check_pin(db: Session, release: ThirdPartyRelease, pin: str, *, ip: str | None) -> bool:
    if release.locked_at is not None or release.pin_hash is None:
        return False
    digits = "".join(ch for ch in pin if ch.isdigit())[:6]
    if hmac.compare_digest(_pin_hash(release.id, digits), release.pin_hash):
        if release.opened_at is None:
            release.opened_at = utcnow()
        return True
    release.pin_attempts += 1
    if release.pin_attempts >= MAX_PIN_ATTEMPTS:
        release.locked_at = utcnow()
        req = request_of(db, release)
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="release.locked",
            subject_type="patient",
            subject_id=req.patient_id,
            ip=ip,
            details={"release": str(release.id), "confidential": release.confidential},
        )
    return False


def still_releasable(db: Session, req: RetrievalRequest) -> bool:
    """Checked at every download: a hold or a withdrawal since the decision stops it."""
    ids = req.study_ids
    if not ids:
        return False
    withdrawn = db.scalar(select(Study.id).where(Study.id.in_(ids), Study.withdrawn_at.is_not(None)).limit(1))
    held = db.scalar(
        select(StudyHold.id).where(StudyHold.study_id.in_(ids), StudyHold.lifted_at.is_(None)).limit(1)
    )
    return withdrawn is None and held is None


def listing(db: Session, *, pending_only: bool = False) -> list[tuple[ThirdPartyRelease, RetrievalRequest]]:
    query = select(ThirdPartyRelease, RetrievalRequest).join(
        RetrievalRequest, RetrievalRequest.id == ThirdPartyRelease.request_id
    )
    if pending_only:
        query = query.where(RetrievalRequest.status == RequestStatus.PENDING)
    rows = db.execute(query.order_by(ThirdPartyRelease.created_at.desc()).limit(200)).all()
    return [(r, q) for r, q in rows]


def for_request(db: Session, request_id: uuid.UUID) -> ThirdPartyRelease | None:
    return db.scalar(select(ThirdPartyRelease).where(ThirdPartyRelease.request_id == request_id))
