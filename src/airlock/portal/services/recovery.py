"""Account recovery and closure (SPEC § 4.2).

Recovery restores an account whose phone or password is lost, only through an identity
check: at the desk (D) now, after remote documents (R) or eID (E) later. The desk checks
the holder's ID against the account, confirms the phone to use from now on and prints a
one-time code. Online: code → SMS to that phone → new password. Every session of the
account ends; grants stay as they were. An email link never restores an account.

Closure, by the holder: grants revoked, open requests cancelled, phone, email and
password deleted. The name stays on the decisions and audit entries that cite it.
"""

from __future__ import annotations

import re
import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.crypto import hash_password, password_problems
from airlock.portal.models import (
    OPEN_REQUEST,
    AccessGrant,
    AccountRecovery,
    Basis,
    GrantStatus,
    RecoveryStatus,
    Requester,
    RequestStatus,
    RetrievalRequest,
)
from airlock.portal.services import grants, passkeys
from airlock.portal.services.codes import code_hash, mask_phone, new_code, normalise_code
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.tickets import ID_DOCUMENTS
from airlock.shared.db import utcnow

VALID = timedelta(hours=48)
MAX_WRONG_CODES = 5
_LAST4 = re.compile(r"[A-Z0-9]{4}")


def issue(
    db: Session,
    *,
    key: bytes,
    requester: Requester,
    phone: str,
    id_document: str,
    id_last4: str,
    staff_id: uuid.UUID,
    ip: str | None,
    basis: Basis = Basis.DESK,
) -> tuple[AccountRecovery, str]:
    """A recovery code for ``requester``, after the desk checked the holder's ID. Earlier
    unused codes for the account are revoked. Returns the clear code (printed once)."""
    last4 = id_last4.strip().upper()
    if not requester.active or requester.closed_at is not None:
        raise RuleViolation("recovery.account_closed")
    if basis is Basis.DESK and (id_document not in ID_DOCUMENTS or not _LAST4.fullmatch(last4)):
        raise RuleViolation("ticket.bad_document")
    other = db.scalar(select(Requester.id).where(Requester.phone_e164 == phone, Requester.id != requester.id))
    if other is not None:
        raise RuleViolation("recovery.phone_taken")
    now = utcnow()
    for old in db.scalars(
        select(AccountRecovery).where(
            AccountRecovery.requester_id == requester.id, AccountRecovery.status == RecoveryStatus.ISSUED
        )
    ):
        old.status = RecoveryStatus.REVOKED
    for _ in range(5):
        code = new_code()
        digest = code_hash(key, code)
        if db.scalar(select(AccountRecovery.id).where(AccountRecovery.code_hash == digest)) is None:
            break
    else:  # pragma: no cover
        raise RuntimeError("could not draw a unique recovery code")
    rec = AccountRecovery(
        code_hash=digest,
        requester_id=requester.id,
        basis=basis,
        phone_e164=phone,
        id_document=id_document or None,
        id_last4=last4 or None,
        created_by=staff_id,
        created_at=now,
        expires_at=now + VALID,
        status=RecoveryStatus.ISSUED,
        failed_codes=0,
    )
    db.add(rec)
    db.flush()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="recovery.issue",
        subject_type="requester",
        subject_id=requester.id,
        ip=ip,
        details={
            "recovery": str(rec.id),
            "basis": basis,
            "document": f"{id_document}:{last4}" if id_document else None,
            "phone": mask_phone(phone),
            "phone_changed": phone != requester.phone_e164,
        },
    )
    return rec, code


def usable(rec: AccountRecovery) -> bool:
    return rec.status == RecoveryStatus.ISSUED and rec.expires_at > utcnow()


def find(db: Session, key: bytes, raw_code: str) -> AccountRecovery | None:
    code = normalise_code(raw_code)
    if code is None:
        return None
    rec = db.scalar(select(AccountRecovery).where(AccountRecovery.code_hash == code_hash(key, code)))
    return rec if rec is not None and usable(rec) else None


def wrong_code(db: Session, rec: AccountRecovery, ip: str | None) -> bool:
    """Count a wrong SMS code. True when the recovery is now locked (the desk re-issues)."""
    rec.failed_codes += 1
    if rec.failed_codes < MAX_WRONG_CODES:
        return False
    rec.status = RecoveryStatus.LOCKED
    audit.record(
        db,
        actor_type="anonymous",
        actor_id=None,
        action="recovery.locked",
        subject_type="requester",
        subject_id=rec.requester_id,
        ip=ip,
        details={"recovery": str(rec.id)},
    )
    return True


def password_problem(db: Session, rec: AccountRecovery, password: str) -> str | None:
    requester = db.get(Requester, rec.requester_id)
    if requester is None:
        return "recovery.account_closed"
    email = (requester.email or "").split("@")[0]
    problems = password_problems(
        password, context=(*requester.display_name.split(), rec.phone_e164[-6:], email)
    )
    return problems[0] if problems else None


def complete(db: Session, rec: AccountRecovery, password: str, *, ip: str | None) -> Requester:
    """Set the phone confirmed at the desk and a new password. The caller ends every
    session of the account."""
    if not usable(rec):
        raise RuleViolation("recovery.not_usable")
    requester = db.get(Requester, rec.requester_id, with_for_update=True)
    if requester is None or not requester.active:
        raise RuleViolation("recovery.account_closed")
    problem = password_problem(db, rec, password)
    if problem:
        raise RuleViolation(problem)
    other = db.scalar(
        select(Requester.id).where(Requester.phone_e164 == rec.phone_e164, Requester.id != requester.id)
    )
    if other is not None:
        raise RuleViolation("recovery.phone_taken")
    now = utcnow()
    changed = requester.phone_e164 != rec.phone_e164
    requester.phone_e164, requester.phone_verified_at = rec.phone_e164, now
    requester.password_hash = hash_password(password)
    # the lost phone may hold a passkey or the authenticator app: both go (D49)
    requester.totp_secret_enc = requester.totp_last_step = None
    factors = passkeys.remove_all(db, "requester", requester.id)
    rec.status, rec.used_at = RecoveryStatus.USED, now
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester.id,
        action="account.recover",
        subject_type="requester",
        subject_id=requester.id,
        ip=ip,
        details={
            "recovery": str(rec.id),
            "basis": rec.basis,
            "phone_changed": changed,
            "passkeys_removed": factors,
        },
    )
    return requester


def for_requester(db: Session, requester_id: uuid.UUID) -> list[AccountRecovery]:
    stmt = (
        select(AccountRecovery)
        .where(AccountRecovery.requester_id == requester_id)
        .order_by(AccountRecovery.created_at.desc())
        .limit(20)
    )
    return list(db.scalars(stmt))


# -- closure -------------------------------------------------------------------------------------


def close(db: Session, requester: Requester, *, ip: str | None) -> None:
    """Close the account at its holder's request (SPEC § 4.2). The caller ends the sessions."""
    if requester.closed_at is not None:
        return
    now = utcnow()
    for grant in db.scalars(
        select(AccessGrant).where(
            AccessGrant.requester_id == requester.id, AccessGrant.status != GrantStatus.REVOKED
        )
    ):
        grants.revoke_grant(db, grant, reason="account closed", actor_type="requester", actor_id=requester.id)
    cancelled = 0
    for req in db.scalars(
        select(RetrievalRequest).where(
            RetrievalRequest.requester_id == requester.id, RetrievalRequest.status.in_(OPEN_REQUEST)
        )
    ):
        req.status, req.closed_at = RequestStatus.CANCELLED, now
        cancelled += 1
    for rec in db.scalars(
        select(AccountRecovery).where(
            AccountRecovery.requester_id == requester.id, AccountRecovery.status == RecoveryStatus.ISSUED
        )
    ):
        rec.status = RecoveryStatus.REVOKED
    requester.phone_e164 = requester.email = requester.password_hash = None
    requester.totp_secret_enc = requester.totp_last_step = None
    passkeys.remove_all(db, "requester", requester.id)
    requester.email_verify_hash = requester.email_verify_expires = None
    requester.phone_verified_at = requester.email_verified_at = None
    requester.active, requester.closed_at = False, now
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester.id,
        action="account.close",
        subject_type="requester",
        subject_id=requester.id,
        ip=ip,
        details={"requests_cancelled": cancelled},
    )
