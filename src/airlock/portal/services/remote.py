"""Remote identity documents (SPEC § 4.1, method R).

An account holder sends an ID card and the document that proves the relationship (birth
certificate, guardianship or placement decision) to get full access for a patient; a
person who lost their phone sends an ID card to move the account to a new phone. The
public process seals each file to the verifiers' public key and cannot read it back. A
``verifier`` compares the documents with the hospital's records and approves or rejects;
the documents are deleted with the decision (SPEC § 13). R is not offered for a minor's
own access (SPEC § 4.4).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, notify
from airlock.portal.access.policy import ADULT, age_on, local_date
from airlock.portal.crypto import open_document, seal_document
from airlock.portal.models import (
    AccessGrant,
    Basis,
    GrantScope,
    IdentityDocument,
    IdentitySubmission,
    Patient,
    Relation,
    Requester,
    SubmissionKind,
    SubmissionStatus,
)
from airlock.portal.services import grants, recovery
from airlock.portal.services.codes import format_code, mask_phone
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.patients import patient_by_key
from airlock.shared.db import utcnow

DOCUMENT_KINDS = ("id_card", "birth_certificate", "decision", "other")
REMOTE_RELATIONS = (Relation.SELF, Relation.PARENT, Relation.GUARDIAN, Relation.INSTITUTION)
MAX_FILES = 4
_SIGNATURES = (
    (b"%PDF-", "application/pdf"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
)


@dataclass(frozen=True, slots=True)
class Upload:
    kind: str
    data: bytes


def sniff(data: bytes) -> str | None:
    """The file type from its first bytes; the browser's claim is ignored."""
    for magic, content_type in _SIGNATURES:
        if data.startswith(magic):
            return content_type
    return None


def _purpose(submission_id: uuid.UUID, document_id: uuid.UUID) -> str:
    return f"identity-document:{submission_id}:{document_id}"


def _attach(
    sub: IdentitySubmission, files: list[Upload], settings: PortalSettings, *, required: set[str]
) -> None:
    if not settings.document_public_key:
        raise RuleViolation("remote.unavailable")
    files = [f for f in files if f.data]
    if not files:
        raise RuleViolation("remote.documents_required")
    if len(files) > MAX_FILES:
        raise RuleViolation("remote.too_many_files")
    kinds = {f.kind for f in files}
    if not required <= kinds or not kinds <= set(DOCUMENT_KINDS):
        raise RuleViolation("remote.documents_required")
    for f in files:
        if len(f.data) > settings.document_max_bytes:
            raise RuleViolation("remote.file_too_large")
        content_type = sniff(f.data)
        if content_type is None:
            raise RuleViolation("remote.bad_file")
        doc = IdentityDocument(id=uuid.uuid4(), kind=f.kind, content_type=content_type, size=len(f.data))
        doc.sealed = seal_document(settings.document_public_key, f.data, _purpose(sub.id, doc.id))
        sub.documents.append(doc)


def submit_access(
    db: Session,
    *,
    requester: Requester,
    relation: str,
    patient_key: str,
    patient_name: str,
    patient_birth_date: date,
    decision_ref: str,
    decision_until: date | None,
    note: str,
    files: list[Upload],
    settings: PortalSettings,
    ip: str | None,
) -> IdentitySubmission:
    try:
        rel = Relation(relation)
    except ValueError as exc:
        raise RuleViolation("ticket.bad_relation") from exc
    key = "".join(patient_key.split()).upper()[:64]
    name = " ".join(patient_name.split())[:200]
    decision = " ".join(decision_ref.split())[:200]
    if rel not in REMOTE_RELATIONS:
        raise RuleViolation("ticket.bad_relation")
    if not key or not name:
        raise RuleViolation("remote.patient_required")
    today = local_date(utcnow(), settings.timezone)
    age = age_on(patient_birth_date, today)
    if rel is Relation.SELF and age < ADULT:
        raise RuleViolation("grant.minor_needs_desk_or_eid")  # SPEC § 4.4: no R for minors
    if rel is not Relation.SELF and age >= ADULT:
        raise RuleViolation("grant.patient_adult")
    if rel in (Relation.GUARDIAN, Relation.INSTITUTION) and not decision:
        raise RuleViolation("ticket.decision_required")
    if decision_until is not None and decision_until < today:
        raise RuleViolation("ticket.decision_ended")
    open_one = db.scalar(
        select(IdentitySubmission.id).where(
            IdentitySubmission.requester_id == requester.id,
            IdentitySubmission.kind == SubmissionKind.ACCESS,
            IdentitySubmission.patient_key == key,
            IdentitySubmission.status == SubmissionStatus.PENDING,
        )
    )
    if open_one is not None:
        raise RuleViolation("remote.already_pending")
    sub = IdentitySubmission(
        id=uuid.uuid4(),
        kind=SubmissionKind.ACCESS,
        requester_id=requester.id,
        status=SubmissionStatus.PENDING,
        relation=rel,
        patient_key=key,
        patient_name=name,
        patient_birth_date=patient_birth_date,
        decision_ref=decision or None,
        decision_until=decision_until,
        sender_name=requester.display_name,
        note=" ".join(note.split())[:2000] or None,
        locale=requester.locale,
        submitted_at=utcnow(),
    )
    required = (
        {"id_card"} if rel is Relation.SELF else {"id_card", "decision" if decision else "birth_certificate"}
    )
    _attach(sub, files, settings, required=required)
    db.add(sub)
    db.flush()
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester.id,
        action="remote.submit",
        subject_type="submission",
        subject_id=sub.id,
        ip=ip,
        details={"kind": sub.kind, "relation": rel, "files": len(sub.documents)},
    )
    return sub


def submit_recovery(
    db: Session,
    *,
    sender_name: str,
    old_phone: str,
    new_phone: str,
    files: list[Upload],
    settings: PortalSettings,
    locale: str,
    ip: str | None,
) -> IdentitySubmission:
    """``new_phone`` was confirmed by SMS in this session. The answer does not tell whether
    ``old_phone`` has an account: the verifier sees it."""
    name = " ".join(sender_name.split())[:200]
    if not name:
        raise RuleViolation("account.name_required")
    account = db.scalar(
        select(Requester).where(Requester.phone_e164 == old_phone, Requester.active.is_(True))
    )
    sub = IdentitySubmission(
        id=uuid.uuid4(),
        kind=SubmissionKind.RECOVERY,
        requester_id=account.id if account else None,
        status=SubmissionStatus.PENDING,
        sender_name=name,
        old_phone=old_phone,
        new_phone=new_phone,
        locale=locale,
        submitted_at=utcnow(),
    )
    _attach(sub, files, settings, required={"id_card"})
    db.add(sub)
    db.flush()
    audit.record(
        db,
        actor_type="anonymous",
        actor_id=None,
        action="remote.submit",
        subject_type="submission",
        subject_id=sub.id,
        ip=ip,
        details={"kind": sub.kind, "old": mask_phone(old_phone), "new": mask_phone(new_phone)},
    )
    return sub


# -- verifier ---------------------------------------------------------------------------------------


def queue(db: Session) -> list[IdentitySubmission]:
    stmt = (
        select(IdentitySubmission)
        .where(IdentitySubmission.status == SubmissionStatus.PENDING)
        .order_by(IdentitySubmission.submitted_at)
    )
    return list(db.scalars(stmt))


def document(sub: IdentitySubmission, doc: IdentityDocument, settings: PortalSettings) -> bytes:
    return open_document(
        settings.document_private_key.get_secret_value(), doc.sealed, _purpose(sub.id, doc.id)
    )


def matching_patient(db: Session, sub: IdentitySubmission) -> Patient | None:
    if not sub.patient_key:
        return None
    return patient_by_key(db, sub.patient_key)


def _decided(
    db: Session, sub: IdentitySubmission, status: SubmissionStatus, staff_id: uuid.UUID | None
) -> None:
    now = utcnow()
    sub.status, sub.decided_by, sub.decided_at = status, staff_id, now
    db.execute(delete(IdentityDocument).where(IdentityDocument.submission_id == sub.id))  # SPEC § 13
    db.expire(sub, ["documents"])
    sub.documents_deleted_at = now


def _tell(db: Session, sub: IdentitySubmission, template: str, phone: str | None) -> None:
    if phone:
        notify.queue(
            db,
            channel=notify.SMS,
            recipient=phone,
            template=template,
            locale=sub.locale,
            params={},
            ttl=timedelta(days=2),
        )


def approve_access(
    db: Session, sub: IdentitySubmission, *, staff_id: uuid.UUID, settings: PortalSettings, ip: str | None
) -> AccessGrant:
    if sub.status != SubmissionStatus.PENDING or sub.kind != SubmissionKind.ACCESS:
        raise RuleViolation("remote.not_pending")
    patient = matching_patient(db, sub)
    if patient is None:
        raise RuleViolation("remote.patient_unknown")
    if patient.birth_date != sub.patient_birth_date:
        raise RuleViolation("remote.birth_date_mismatch")
    assert sub.requester_id is not None and sub.relation is not None
    requester = db.get(Requester, sub.requester_id)
    if requester is None or not requester.active:
        raise RuleViolation("recovery.account_closed")
    until: datetime | None = None
    if sub.decision_until is not None:
        until = datetime.combine(sub.decision_until, time(23, 59), ZoneInfo(settings.timezone))
    grant = grants.create_grant(
        db,
        requester_id=requester.id,
        patient=patient,
        relation=Relation(sub.relation),
        basis=Basis.REMOTE,
        scope=GrantScope.WINDOW,
        valid_until=until,
        staff_id=staff_id,
        tz=settings.timezone,
    )
    sub.patient_id, sub.grant_id = patient.id, grant.id
    _decided(db, sub, SubmissionStatus.APPROVED, staff_id)
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="remote.approve",
        subject_type="patient",
        subject_id=patient.id,
        ip=ip,
        details={"submission": str(sub.id), "grant": str(grant.id)},
    )
    _tell(db, sub, "sms.remote_approved", requester.phone_e164)
    return grant


def approve_recovery(
    db: Session, sub: IdentitySubmission, *, staff_id: uuid.UUID, key: bytes, ip: str | None
) -> None:
    """Issue a recovery code (basis R) bound to the new phone and send it there by SMS."""
    if sub.status != SubmissionStatus.PENDING or sub.kind != SubmissionKind.RECOVERY:
        raise RuleViolation("remote.not_pending")
    account = db.get(Requester, sub.requester_id) if sub.requester_id else None
    if account is None or not account.active or sub.new_phone is None:
        raise RuleViolation("remote.no_account")
    _rec, code = recovery.issue(
        db,
        key=key,
        requester=account,
        phone=sub.new_phone,
        id_document="",
        id_last4="",
        staff_id=staff_id,
        ip=ip,
        basis=Basis.REMOTE,
    )
    _decided(db, sub, SubmissionStatus.APPROVED, staff_id)
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="remote.approve",
        subject_type="requester",
        subject_id=account.id,
        ip=ip,
        details={"submission": str(sub.id)},
    )
    notify.queue(
        db,
        channel=notify.SMS,
        recipient=sub.new_phone,
        template="sms.recovery_code",
        locale=sub.locale,
        params={"code": format_code(code)},
        ttl=recovery.VALID,
    )


def reject(db: Session, sub: IdentitySubmission, *, staff_id: uuid.UUID, reason: str, ip: str | None) -> None:
    text = " ".join(reason.split())
    if sub.status != SubmissionStatus.PENDING:
        raise RuleViolation("remote.not_pending")
    if len(text) < 5:
        raise RuleViolation("remote.reason_required")
    sub.decision_note = text[:2000]
    _decided(db, sub, SubmissionStatus.REJECTED, staff_id)
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="remote.reject",
        subject_type="submission",
        subject_id=sub.id,
        ip=ip,
        details={"reason": sub.decision_note},
    )
    account = db.get(Requester, sub.requester_id) if sub.requester_id else None
    phone = (
        sub.new_phone if sub.kind == SubmissionKind.RECOVERY else (account.phone_e164 if account else None)
    )
    _tell(db, sub, "sms.remote_rejected", phone)


def withdraw(db: Session, sub: IdentitySubmission, requester: Requester, *, ip: str | None) -> None:
    if sub.requester_id != requester.id or sub.kind != SubmissionKind.ACCESS:
        raise RuleViolation("remote.not_pending")
    if sub.status != SubmissionStatus.PENDING:
        raise RuleViolation("remote.not_pending")
    _decided(db, sub, SubmissionStatus.WITHDRAWN, None)
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester.id,
        action="remote.withdraw",
        subject_type="submission",
        subject_id=sub.id,
        ip=ip,
    )


def for_requester(db: Session, requester_id: uuid.UUID) -> list[IdentitySubmission]:
    stmt = (
        select(IdentitySubmission)
        .where(
            IdentitySubmission.requester_id == requester_id, IdentitySubmission.kind == SubmissionKind.ACCESS
        )
        .order_by(IdentitySubmission.submitted_at.desc())
        .limit(20)
    )
    return list(db.scalars(stmt))
