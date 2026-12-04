"""Staff accounts: creation, passwords, TOTP enrolment, roles (SPEC § 3.2, SECURITY § 4)."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterable

import pyotp
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from airlock.config import LOCALES
from airlock.portal import audit
from airlock.portal.crypto import SecretBox, hash_password, password_problems
from airlock.portal.models import Role, Staff, StaffRole
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow

TOTP_PURPOSE = "staff-totp"
TOTP_INTERVAL = 30


def by_username(db: Session, username: str) -> Staff | None:
    return db.scalar(select(Staff).where(Staff.username == username.strip().lower()))


def create(
    db: Session,
    *,
    username: str,
    display_name: str,
    roles: Iterable[Role],
    actor: str,
    actor_type: str = "system",
) -> tuple[Staff, str]:
    """New account with a one-time password; password change and TOTP enrolment at first login."""
    username = username.strip().lower()
    if not username or by_username(db, username) is not None:
        raise RuleViolation("staff.username_taken")
    temporary = one_time_password()
    staff = Staff(
        username=username,
        display_name=display_name.strip(),
        password_hash=hash_password(temporary),
        must_change_password=True,
        roles=[StaffRole(role=r, granted_by=actor) for r in set(roles)],
        roles_reviewed_at=utcnow(),
    )
    db.add(staff)
    db.flush()
    audit.record(
        db,
        actor_type=actor_type,
        actor_id=actor,
        action="staff.create",
        subject_type="staff",
        subject_id=staff.id,
        details={"username": username, "roles": sorted(set(roles))},
    )
    return staff, temporary


def set_roles(
    db: Session, staff: Staff, roles: Iterable[Role], *, actor: str, actor_type: str = "system"
) -> None:
    wanted = set(roles)
    if staff.active and Role.ADMIN in staff.role_set and Role.ADMIN not in wanted and _last_admin(db, staff):
        raise RuleViolation("staff.last_admin")
    staff.roles = [r for r in staff.roles if Role(r.role) in wanted] + [
        StaffRole(role=r, granted_by=actor) for r in wanted - staff.role_set
    ]
    staff.roles_reviewed_at = utcnow()
    audit.record(
        db,
        actor_type=actor_type,
        actor_id=actor,
        action="staff.roles",
        subject_type="staff",
        subject_id=staff.id,
        details={"roles": sorted(wanted)},
    )


def one_time_password() -> str:
    return "-".join(secrets.token_hex(3) for _ in range(4))


def reset_password(db: Session, staff: Staff, *, actor: str, actor_type: str = "system") -> str:
    temporary = one_time_password()
    staff.password_hash = hash_password(temporary)
    staff.must_change_password = True
    audit.record(
        db,
        actor_type=actor_type,
        actor_id=actor,
        action="staff.password_reset",
        subject_type="staff",
        subject_id=staff.id,
    )
    return temporary


def set_active(db: Session, staff: Staff, active: bool, *, actor: str, actor_type: str = "system") -> None:
    if not active and staff.active and Role.ADMIN in staff.role_set and _last_admin(db, staff):
        raise RuleViolation("staff.last_admin")
    staff.active = active
    audit.record(
        db,
        actor_type=actor_type,
        actor_id=actor,
        action="staff.enable" if active else "staff.disable",
        subject_type="staff",
        subject_id=staff.id,
    )


def change_password(db: Session, staff: Staff, new_password: str) -> None:
    problems = password_problems(new_password, context=(staff.username, *staff.display_name.split()))
    if problems:
        raise RuleViolation(problems[0])
    staff.password_hash = hash_password(new_password)
    staff.must_change_password = False
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff.id,
        action="staff.password_change",
        subject_type="staff",
        subject_id=staff.id,
    )


def new_totp_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, staff: Staff, issuer: str) -> str:
    return pyotp.TOTP(secret, interval=TOTP_INTERVAL).provisioning_uri(
        name=staff.username, issuer_name=issuer
    )


def totp_step(code: str, secret: str) -> int | None:
    """Time step the code belongs to (±1 step of clock drift), or None."""
    code = code.strip().replace(" ", "")
    if len(code) != 6 or not (code.isascii() and code.isdigit()):
        return None
    totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
    now = int(utcnow().timestamp())
    for offset in (0, -1, 1):
        at = now + offset * TOTP_INTERVAL
        if secrets.compare_digest(totp.at(at), code):
            return at // TOTP_INTERVAL
    return None


def enrol_totp(db: Session, staff: Staff, secret: str, code: str, box: SecretBox) -> bool:
    step = totp_step(code, secret)
    if step is None:
        return False
    staff.totp_secret_enc = box.seal(secret.encode(), TOTP_PURPOSE + str(staff.id))
    staff.totp_last_step = step
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff.id,
        action="staff.totp_enrol",
        subject_type="staff",
        subject_id=staff.id,
    )
    return True


def check_totp(staff: Staff, code: str, box: SecretBox) -> bool:
    """Valid and not used before (each code works once)."""
    if staff.totp_secret_enc is None:
        return False
    secret = box.open(staff.totp_secret_enc, TOTP_PURPOSE + str(staff.id)).decode()
    step = totp_step(code, secret)
    if step is None or (staff.totp_last_step is not None and step <= staff.totp_last_step):
        return False
    staff.totp_last_step = step
    return True


def reset_totp(db: Session, staff: Staff, *, actor: str, actor_type: str = "system") -> None:
    staff.totp_secret_enc = None
    staff.totp_last_step = None
    audit.record(
        db,
        actor_type=actor_type,
        actor_id=actor,
        action="staff.totp_reset",
        subject_type="staff",
        subject_id=staff.id,
    )


def get(db: Session, staff_id: uuid.UUID) -> Staff | None:
    return db.get(Staff, staff_id)


def _last_admin(db: Session, staff: Staff) -> bool:
    """True when ``staff`` is the only active administrator (the site must keep one)."""
    others = db.scalar(
        select(func.count())
        .select_from(Staff)
        .join(StaffRole, StaffRole.staff_id == Staff.id)
        .where(Staff.active.is_(True), StaffRole.role == Role.ADMIN, Staff.id != staff.id)
    )
    return not others


def mark_reviewed(db: Session, staff: Staff, *, actor: str, actor_type: str = "staff") -> None:
    """The six-monthly review of someone's roles is done."""
    staff.roles_reviewed_at = utcnow()
    audit.record(
        db,
        actor_type=actor_type,
        actor_id=actor,
        action="staff.roles_reviewed",
        subject_type="staff",
        subject_id=staff.id,
    )


def set_profile(db: Session, staff: Staff, *, display_name: str, locale: str) -> bool:
    """Own display name and interface language. True when something changed."""
    name = " ".join(display_name.split())
    if not 3 <= len(name) <= 120:
        raise RuleViolation("account.name_invalid")
    if locale not in LOCALES:
        raise RuleViolation("account.locale_invalid")
    if (name, locale) == (staff.display_name, staff.locale):
        return False
    staff.display_name, staff.locale = name, locale
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff.id,
        action="staff.profile",
        subject_type="staff",
        subject_id=staff.id,
        details={"locale": locale},
    )
    return True
