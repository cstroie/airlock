"""Provider accounts (SPEC § 3.2, § 10.1; M7): registered institutions and their users.

Staff with ``provider.admin`` register institutions and users. A user gets a one-time
password and, at first sign-in on the public site, sets a password and enrols TOTP. The
TOTP secret is sealed with the upload key (purpose ``provider-totp:<id>``): the public
site holds that key, never the data key. Deactivating an institution blocks all its users.
"""

from __future__ import annotations

import re
import uuid

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.crypto import SecretBox, hash_password, password_problems
from airlock.portal.models import ProviderInstitution, ProviderUser
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.staff_accounts import TOTP_INTERVAL, one_time_password, totp_step

TOTP_PURPOSE = "provider-totp:"
EMAIL_RE = re.compile(r"[^@\s]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}")
CODE_RE = re.compile(r"[A-Z0-9]{2,32}")


def _clean(value: str, limit: int) -> str:
    return " ".join(value.split())[:limit]


def _audit(
    db: Session, actor: uuid.UUID, action: str, subject_type: str, subject_id: uuid.UUID, **details: object
) -> None:
    audit.record(
        db,
        actor_type="staff",
        actor_id=actor,
        action=action,
        subject_type=subject_type,
        subject_id=subject_id,
        details=details or None,
    )


# -- registry (staff) -----------------------------------------------------------------------------


def institutions(db: Session) -> list[ProviderInstitution]:
    return list(db.scalars(select(ProviderInstitution).order_by(ProviderInstitution.name)))


def create_institution(
    db: Session, *, name: str, code: str, email: str, note: str, staff_id: uuid.UUID
) -> ProviderInstitution:
    name = _clean(name, 200)
    if len(name) < 3:
        raise RuleViolation("provider.name_required")
    code = code.strip().upper().removeprefix("RO") if code.strip() else ""
    if code and not CODE_RE.fullmatch(code):
        raise RuleViolation("provider.bad_code")
    if code and db.scalar(select(ProviderInstitution.id).where(ProviderInstitution.code == code)):
        raise RuleViolation("provider.code_taken")
    email = email.strip().lower()
    if email and not EMAIL_RE.fullmatch(email):
        raise RuleViolation("provider.bad_email")
    inst = ProviderInstitution(
        id=uuid.uuid4(),
        name=name,
        code=code or None,
        email=email or None,
        note=_clean(note, 500) or None,
        created_by=staff_id,
    )
    db.add(inst)
    db.flush()
    _audit(db, staff_id, "provider.institution_create", "provider_institution", inst.id, name=name)
    return inst


def set_institution_active(
    db: Session, inst: ProviderInstitution, active: bool, *, staff_id: uuid.UUID
) -> None:
    inst.active = active
    action = "provider.institution_enable" if active else "provider.institution_disable"
    _audit(db, staff_id, action, "provider_institution", inst.id)


def by_username(db: Session, username: str) -> ProviderUser | None:
    return db.scalar(select(ProviderUser).where(ProviderUser.username == username.strip().lower()))


def create_user(
    db: Session, inst: ProviderInstitution, *, username: str, display_name: str, staff_id: uuid.UUID
) -> tuple[ProviderUser, str]:
    """New user with a one-time password, given to the person by the hospital."""
    if not inst.active:
        raise RuleViolation("provider.inactive")
    username = username.strip().lower()
    if not EMAIL_RE.fullmatch(username):
        raise RuleViolation("provider.bad_email")
    if by_username(db, username) is not None:
        raise RuleViolation("provider.username_taken")
    name = _clean(display_name, 120)
    if len(name) < 3:
        raise RuleViolation("provider.name_required")
    temporary = one_time_password()
    user = ProviderUser(
        id=uuid.uuid4(),
        institution_id=inst.id,
        username=username,
        display_name=name,
        password_hash=hash_password(temporary),
        must_change_password=True,
        created_by=staff_id,
    )
    db.add(user)
    db.flush()
    _audit(db, staff_id, "provider.user_create", "provider_user", user.id, institution=str(inst.id))
    return user, temporary


def reset_user(db: Session, user: ProviderUser, *, staff_id: uuid.UUID) -> str:
    """New one-time password and a new TOTP enrolment (lost phone, forgotten password)."""
    temporary = one_time_password()
    user.password_hash = hash_password(temporary)
    user.must_change_password = True
    user.totp_secret_enc, user.totp_last_step = None, None
    _audit(db, staff_id, "provider.user_reset", "provider_user", user.id)
    return temporary


def set_user_active(db: Session, user: ProviderUser, active: bool, *, staff_id: uuid.UUID) -> None:
    user.active = active
    _audit(
        db, staff_id, "provider.user_enable" if active else "provider.user_disable", "provider_user", user.id
    )


# -- sign-in (public site) ------------------------------------------------------------------------


def change_password(db: Session, user: ProviderUser, new_password: str) -> None:
    problems = password_problems(new_password, context=(user.username, *user.display_name.split()))
    if problems:
        raise RuleViolation(problems[0])
    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    audit.record(
        db,
        actor_type="provider",
        actor_id=user.id,
        action="provider.password_change",
        subject_type="provider_user",
        subject_id=user.id,
    )


def new_totp_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, user: ProviderUser, issuer: str) -> str:
    return pyotp.TOTP(secret, interval=TOTP_INTERVAL).provisioning_uri(name=user.username, issuer_name=issuer)


def enrol_totp(db: Session, user: ProviderUser, secret: str, code: str, box: SecretBox) -> bool:
    step = totp_step(code, secret)
    if step is None:
        return False
    user.totp_secret_enc = box.seal(secret.encode(), TOTP_PURPOSE + str(user.id))
    user.totp_last_step = step
    audit.record(
        db,
        actor_type="provider",
        actor_id=user.id,
        action="provider.totp_enrol",
        subject_type="provider_user",
        subject_id=user.id,
    )
    return True


def check_totp(user: ProviderUser, code: str, box: SecretBox) -> bool:
    """Valid and not used before (each code works once)."""
    if user.totp_secret_enc is None:
        return False
    secret = box.open(user.totp_secret_enc, TOTP_PURPOSE + str(user.id)).decode()
    step = totp_step(code, secret)
    if step is None or (user.totp_last_step is not None and step <= user.totp_last_step):
        return False
    user.totp_last_step = step
    return True
