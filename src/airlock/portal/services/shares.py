"""Share with the doctor (SPEC D99, M16): a parent forwards the result of a ready request to the
child's doctor, who needs no account.

The doctor gets a link by email (no patient data in the message); the parent gets a PIN on
screen and passes it on. A share is limited to studies the parent may release now, never
outlives the parent's own access, and is decided again at every file request: a hold, a
withdrawal, a restriction, the 18th birthday or a closed account ends it at once. The parent
sees what was opened and when, and can revoke at any time.
"""

from __future__ import annotations

import hmac
import secrets
import uuid
from collections.abc import Iterable
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, notify
from airlock.portal.access.policy import REPRESENTATIVES, birthday, grant_effective
from airlock.portal.crypto import new_token, token_hash
from airlock.portal.models import (
    AccessGrant,
    DoctorShare,
    DoctorShareEvent,
    DoctorShareStudy,
    Patient,
    Requester,
    RequestStatus,
    Restriction,
    RetrievalRequest,
)
from airlock.portal.services import retrieval
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.requesters import EMAIL_RE
from airlock.shared.db import utcnow

MAX_PIN_ATTEMPTS = 5
MAX_ACTIVE_PER_REQUEST = 5
CREATE_PER_DAY = 10  # per requester
EVENT_KINDS = ("open", "preview", "report", "pack")


def _pin_hash(share_id: uuid.UUID, pin: str) -> str:
    return token_hash(f"share:{share_id}:{pin}")


def _new_pin() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def _tz_midnight(day: object, tz: str) -> datetime:
    return datetime.combine(day, time.min, ZoneInfo(tz)).astimezone(ZoneInfo("UTC"))  # type: ignore[arg-type]


def access_horizon(
    db: Session, req: RetrievalRequest, requester_id: uuid.UUID, *, now: datetime, tz: str
) -> datetime | bool | None:
    """Where the requester's own access to this patient ends: a moment, ``None`` when it has no
    end, ``False`` when there is no effective access at all. The longest effective grant counts."""
    patient = db.get(Patient, req.patient_id)
    if patient is None:
        return False
    restrictions = list(db.scalars(select(Restriction).where(Restriction.patient_id == patient.id)))
    grants = db.scalars(
        select(AccessGrant).where(
            AccessGrant.requester_id == requester_id, AccessGrant.patient_id == patient.id
        )
    )
    ends: list[datetime | None] = []
    for g in grants:
        if not grant_effective(g, patient, restrictions, now=now, tz=tz):
            continue
        end = g.valid_until
        if g.relation in REPRESENTATIVES:
            adult = _tz_midnight(birthday(patient.birth_date, 18), tz)
            end = adult if end is None else min(end, adult)
        ends.append(end)
    if not ends:
        return False
    return None if any(e is None for e in ends) else max(e for e in ends if e is not None)


def create(
    db: Session,
    *,
    requester: Requester,
    req: RetrievalRequest,
    study_ids: Iterable[uuid.UUID],
    email: str,
    days: int,
    settings: PortalSettings,
    ip: str | None,
) -> tuple[DoctorShare, str]:
    """Returns the share and its PIN, which is not kept in the clear and shown once."""
    now = utcnow()
    address = email.strip().lower()
    if req.requester_id != requester.id or req.status != RequestStatus.READY:
        raise RuleViolation("share.not_ready")
    if not EMAIL_RE.fullmatch(address):
        raise RuleViolation("account.bad_email")
    if not 1 <= days <= settings.share_max_days:
        raise RuleViolation("share.bad_days")
    ids = frozenset(study_ids)
    if not ids or not ids <= req.study_ids:
        raise RuleViolation("share.no_studies")
    allowed = retrieval.access_for(db, req, requester.id, settings)
    if not all(allowed.get(i) for i in ids):
        raise RuleViolation("share.study_unavailable")
    if len(active_for(db, req.id, now=now)) >= MAX_ACTIVE_PER_REQUEST:
        raise RuleViolation("share.too_many")
    horizon = access_horizon(db, req, requester.id, now=now, tz=settings.timezone)
    if horizon is False:
        raise RuleViolation("share.not_ready")
    until = now + timedelta(days=days)
    if isinstance(horizon, datetime):
        until = min(until, horizon)
    if until <= now:
        raise RuleViolation("share.not_ready")
    token, pin = new_token(), _new_pin()
    share = DoctorShare(
        id=uuid.uuid4(),
        request_id=req.id,
        requester_id=requester.id,
        patient_id=req.patient_id,
        doctor_email=address,
        locale=requester.locale,
        token_hash=token_hash(token),
        pin_attempts=0,
        created_at=now,
        valid_until=until,
        studies=[DoctorShareStudy(study_id=i) for i in sorted(ids, key=str)],
    )
    share.pin_hash = _pin_hash(share.id, pin)
    db.add(share)
    db.flush()
    notify.queue(
        db,
        channel=notify.EMAIL,
        recipient=address,
        template="email.share_link",
        locale=requester.locale,
        params={"path": f"/d/{token}", "until": until.date().isoformat()},
        ttl=timedelta(days=days),
    )
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester.id,
        action="share.create",
        subject_type="patient",
        subject_id=req.patient_id,
        ip=ip,
        details={
            "request": str(req.id),
            "share": str(share.id),
            "studies": len(ids),
            "until": until.isoformat(),
        },
    )
    return share, pin


def active_for(db: Session, request_id: uuid.UUID, *, now: datetime | None = None) -> list[DoctorShare]:
    now = now or utcnow()
    return list(
        db.scalars(
            select(DoctorShare).where(
                DoctorShare.request_id == request_id,
                DoctorShare.revoked_at.is_(None),
                DoctorShare.valid_until > now,
            )
        )
    )


def listing(db: Session, request_id: uuid.UUID) -> list[DoctorShare]:
    return list(
        db.scalars(
            select(DoctorShare)
            .where(DoctorShare.request_id == request_id)
            .order_by(DoctorShare.created_at.desc())
        )
    )


def events(db: Session, share_id: uuid.UUID, limit: int = 50) -> list[DoctorShareEvent]:
    return list(
        db.scalars(
            select(DoctorShareEvent)
            .where(DoctorShareEvent.share_id == share_id)
            .order_by(DoctorShareEvent.id.desc())
            .limit(limit)
        )
    )


def owned(
    db: Session, share_id: uuid.UUID, requester_id: uuid.UUID, request_id: uuid.UUID
) -> DoctorShare | None:
    share = db.get(DoctorShare, share_id)
    if share is None or share.requester_id != requester_id or share.request_id != request_id:
        return None
    return share


def revoke(db: Session, share: DoctorShare, *, requester_id: uuid.UUID, ip: str | None) -> None:
    if share.revoked_at is not None:
        return
    share.revoked_at, share.pin_hash = utcnow(), None
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester_id,
        action="share.revoke",
        subject_type="patient",
        subject_id=share.patient_id,
        ip=ip,
        details={"share": str(share.id), "request": str(share.request_id)},
    )


def new_pin(db: Session, share: DoctorShare, *, requester_id: uuid.UUID, ip: str | None) -> str:
    """A fresh PIN (after a lock or a lost one); the old one stops working."""
    if share.revoked_at is not None or share.valid_until <= utcnow():
        raise RuleViolation("share.ended")
    pin = _new_pin()
    share.pin_hash, share.pin_attempts, share.locked_at = _pin_hash(share.id, pin), 0, None
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester_id,
        action="share.pin_reset",
        subject_type="patient",
        subject_id=share.patient_id,
        ip=ip,
        details={"share": str(share.id), "request": str(share.request_id)},
    )
    return pin


# -- the doctor's side -------------------------------------------------------------------------------


def by_token(db: Session, token: str) -> DoctorShare | None:
    if not token or len(token) > 128:
        return None
    return db.scalar(select(DoctorShare).where(DoctorShare.token_hash == token_hash(token)))


def live(
    db: Session, share: DoctorShare, settings: PortalSettings
) -> tuple[RetrievalRequest, frozenset[uuid.UUID]] | None:
    """The request and the shared studies the parent may release right now, or None when the
    share has ended. This is the decision taken again at every file request."""
    now = utcnow()
    if share.revoked_at is not None or share.valid_until <= now:
        return None
    requester = db.get(Requester, share.requester_id)
    req = db.get(RetrievalRequest, share.request_id)
    if requester is None or not requester.active or requester.closed_at is not None or req is None:
        return None
    if req.status != RequestStatus.READY or req.requester_id != requester.id:
        return None
    allowed = retrieval.access_for(db, req, requester.id, settings)
    ids = frozenset(i for i in share.study_ids if allowed.get(i))
    horizon = access_horizon(db, req, requester.id, now=now, tz=settings.timezone)
    if not ids or horizon is False:
        return None
    return req, ids


def check_pin(db: Session, share: DoctorShare, pin: str, *, ip: str | None) -> bool:
    if share.locked_at is not None or share.pin_hash is None:
        return False
    digits = "".join(ch for ch in pin if ch.isdigit())[:6]
    if hmac.compare_digest(_pin_hash(share.id, digits), share.pin_hash):
        if share.opened_at is None:
            share.opened_at = utcnow()
        return True
    share.pin_attempts += 1
    if share.pin_attempts >= MAX_PIN_ATTEMPTS:
        share.locked_at = utcnow()
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="share.locked",
            subject_type="patient",
            subject_id=share.patient_id,
            ip=ip,
            details={"share": str(share.id), "request": str(share.request_id)},
        )
    return False


def record(
    db: Session,
    share: DoctorShare,
    kind: str,
    study_id: uuid.UUID | None,
    *,
    ip: str | None,
    **details: object,
) -> None:
    """What the doctor did: the parent's list and the audit log (the patient's history)."""
    assert kind in EVENT_KINDS
    db.add(DoctorShareEvent(share_id=share.id, kind=kind, study_id=study_id))
    audit.record(
        db,
        actor_type="anonymous",
        actor_id=None,
        action=f"share.{kind}",
        subject_type="patient",
        subject_id=share.patient_id,
        ip=ip,
        details={
            "share": str(share.id),
            "request": str(share.request_id),
            **({"study": str(study_id)} if study_id else {}),
            **details,
        },
    )
