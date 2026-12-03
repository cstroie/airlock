"""Requester accounts (SPEC § 4.2): created only while redeeming a ticket (in M3), with a
phone confirmed at the desk; and the requester's view of their grants and studies."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from airlock.config import LOCALES
from airlock.portal import audit, notify
from airlock.portal.access.policy import StudyAccess, grant_effective, local_date, study_access
from airlock.portal.crypto import SecretBox, hash_password, new_token, password_problems, token_hash
from airlock.portal.models import (
    AccessGrant,
    Patient,
    ReleaseException,
    Requester,
    Restriction,
    Study,
    StudyHold,
)
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow

EMAIL_RE = re.compile(r"[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}")
EMAIL_VERIFY_TTL = timedelta(days=2)


def by_phone(db: Session, phone: str) -> Requester | None:
    return db.scalar(select(Requester).where(Requester.phone_e164 == phone))


def create(
    db: Session,
    *,
    display_name: str,
    phone: str,
    email: str,
    password: str,
    locale: str,
    ip: str | None,
) -> Requester:
    """Account with a phone already confirmed by SMS. Email optional, verified by link."""
    name = " ".join(display_name.split())[:200]
    if not name:
        raise RuleViolation("account.name_required")
    email = email.strip().lower()
    if email and not EMAIL_RE.fullmatch(email):
        raise RuleViolation("account.bad_email")
    problems = password_problems(password, context=(*name.split(), phone[-6:], email.split("@")[0]))
    if problems:
        raise RuleViolation(problems[0])
    now = utcnow()
    requester = Requester(
        display_name=name,
        phone_e164=phone,
        phone_verified_at=now,
        password_hash=hash_password(password),
        locale=locale if locale in LOCALES else "ro",
        active=True,
        created_at=now,
    )
    try:
        with db.begin_nested():
            db.add(requester)
            db.flush()
    except IntegrityError as exc:  # phone taken concurrently
        raise RuleViolation("account.phone_taken") from exc
    audit.record(db, actor_type="requester", actor_id=requester.id, action="account.create", ip=ip)
    if email:
        start_email_verification(db, requester, email)
    return requester


def start_email_verification(db: Session, requester: Requester, email: str) -> None:
    token = new_token()
    requester.email = email
    requester.email_verified_at = None
    requester.email_verify_hash = token_hash(token)
    requester.email_verify_expires = utcnow() + EMAIL_VERIFY_TTL
    notify.queue(
        db,
        channel=notify.EMAIL,
        recipient=email,
        template="email.verify",
        locale=requester.locale,
        params={"path": f"/email/verify?t={token}"},
        ttl=EMAIL_VERIFY_TTL,
    )


def verify_email(db: Session, token: str) -> Requester | None:
    if not token or len(token) > 100:
        return None
    requester = db.scalar(select(Requester).where(Requester.email_verify_hash == token_hash(token)))
    if (
        requester is None
        or requester.email_verify_expires is None
        or requester.email_verify_expires <= utcnow()
    ):
        return None
    requester.email_verified_at = utcnow()
    requester.email_verify_hash = None
    requester.email_verify_expires = None
    audit.record(db, actor_type="requester", actor_id=requester.id, action="account.email_verified")
    return requester


# -- the requester's view -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StudyLine:
    study: Study
    access: StudyAccess


@dataclass(frozen=True, slots=True)
class PatientView:
    patient: Patient
    grants: list[AccessGrant]
    studies: list[StudyLine]


def short_name(display_name: str) -> str:
    """``Matei Marinescu`` → ``Matei M.``: enough to recognise, little to disclose."""
    parts = display_name.split()
    if len(parts) < 2:
        return display_name
    return f"{parts[0]} {parts[-1][0]}."


def patient_view(
    db: Session,
    requester_id: uuid.UUID,
    patient: Patient,
    *,
    now: datetime,
    tz: str,
    window_years: int,
    grants: list[AccessGrant] | None = None,
    history_approved: frozenset[uuid.UUID] = frozenset(),
) -> PatientView | None:
    """This requester's view of one patient, or None without an effective grant. Every
    decision goes through ``access.policy``; studies not listed are not shown at all."""
    if grants is None:
        grants = list(
            db.scalars(
                select(AccessGrant).where(
                    AccessGrant.requester_id == requester_id, AccessGrant.patient_id == patient.id
                )
            )
        )
    restrictions = list(db.scalars(select(Restriction).where(Restriction.patient_id == patient.id)))
    effective = [
        g
        for g in grants
        if g.patient_id == patient.id and grant_effective(g, patient, restrictions, now=now, tz=tz)
    ]
    if not effective:
        return None
    today: date = local_date(now, tz)
    studies = list(
        db.scalars(select(Study).where(Study.patient_id == patient.id).order_by(Study.study_date.desc()))
    )
    ids = [s.id for s in studies]
    held = set(
        db.scalars(
            select(StudyHold.study_id).where(StudyHold.study_id.in_(ids), StudyHold.lifted_at.is_(None))
        )
    )
    excepted = set(
        db.scalars(
            select(ReleaseException.study_id).where(
                ReleaseException.study_id.in_(ids), ReleaseException.revoked_at.is_(None)
            )
        )
    )
    lines = []
    for study in studies:
        best: StudyAccess | None = None
        for g in effective:
            a = study_access(
                g,
                study,
                held=study.id in held,
                exception=study.id in excepted,
                history_approved=study.id in history_approved,
                today=today,
                window_years=window_years,
            )
            if a.listed and (best is None or (a.released and not best.released)):
                best = a
        if best is not None:
            lines.append(StudyLine(study, best))
    return PatientView(patient, effective, lines)


def visible(
    db: Session, requester_id: uuid.UUID, *, now: datetime, tz: str, window_years: int
) -> list[PatientView]:
    """Patients and studies this requester may see now."""
    out: list[PatientView] = []
    all_grants = list(db.scalars(select(AccessGrant).where(AccessGrant.requester_id == requester_id)))
    for patient_id in sorted({g.patient_id for g in all_grants}, key=str):
        patient = db.get(Patient, patient_id)
        if patient is None:
            continue
        view = patient_view(
            db, requester_id, patient, now=now, tz=tz, window_years=window_years, grants=all_grants
        )
        if view is not None:
            out.append(view)
    return out


# -- authenticator app (optional second factor, SPEC D49; M9) -----------------------------------

REQUESTER_TOTP = "requester-totp:"


def enrol_totp(db: Session, account: Requester, secret: str, code: str, box: SecretBox) -> bool:
    from airlock.portal.services.staff_accounts import totp_step

    step = totp_step(code, secret)
    if step is None:
        return False
    account.totp_secret_enc = box.seal(secret.encode(), REQUESTER_TOTP + str(account.id))
    account.totp_last_step = step
    audit.record(
        db,
        actor_type="requester",
        actor_id=account.id,
        action="requester.totp_enrol",
        subject_type="requester",
        subject_id=account.id,
    )
    return True


def check_totp(account: Requester, code: str, box: SecretBox) -> bool:
    """Valid and not used before (each code works once)."""
    from airlock.portal.services.staff_accounts import totp_step

    if account.totp_secret_enc is None:
        return False
    secret = box.open(account.totp_secret_enc, REQUESTER_TOTP + str(account.id)).decode()
    step = totp_step(code, secret)
    if step is None or (account.totp_last_step is not None and step <= account.totp_last_step):
        return False
    account.totp_last_step = step
    return True


def remove_totp(db: Session, account: Requester) -> None:
    account.totp_secret_enc = None
    account.totp_last_step = None
    audit.record(
        db,
        actor_type="requester",
        actor_id=account.id,
        action="requester.totp_remove",
        subject_type="requester",
        subject_id=account.id,
    )
