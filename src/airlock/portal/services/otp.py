"""One-time SMS codes (ticket redemption, requester login) with the SMS abuse limits
of SECURITY § 3.2 to 3.3: per subject, per phone, and a global daily budget."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import delete
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import notify, ratelimit
from airlock.portal.models import OtpChallenge
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow

MAX_ATTEMPTS = 5
PER_SUBJECT = ratelimit.Limit(3, timedelta(minutes=10))
PER_PHONE = ratelimit.Limit(10, timedelta(days=1))
RESEND_AFTER = timedelta(seconds=60)


def _hash(challenge_id: uuid.UUID, code: str) -> str:
    return hashlib.sha256(f"{challenge_id}:{code}".encode()).hexdigest()


def local_midnight(now: datetime, tz: str) -> datetime:
    local = now.astimezone(ZoneInfo(tz))
    return datetime.combine(local.date(), time(), tzinfo=ZoneInfo(tz))


def send(
    db: Session,
    *,
    purpose: str,
    subject_key: str,
    phone: str | None,
    locale: str,
    settings: PortalSettings,
) -> OtpChallenge:
    """New challenge; the SMS is queued unless ``phone`` is None (a decoy for an unknown
    account, so that the screens do not tell whether an account exists).

    Raises ``RuleViolation("sms.too_many")`` or ``("sms.unavailable")``.
    """
    now = utcnow()
    if not ratelimit.hit(db, f"sms-subject:{subject_key}", PER_SUBJECT, now=now):
        raise RuleViolation("sms.too_many")
    if phone is not None:
        if not ratelimit.hit(db, f"sms-phone:{phone}", PER_PHONE, now=now):
            raise RuleViolation("sms.too_many")
        if notify.sms_sent_since(db, local_midnight(now, settings.timezone)) >= settings.sms_daily_budget:
            raise RuleViolation("sms.unavailable")
    code = f"{secrets.randbelow(10**6):06d}"
    challenge = OtpChallenge(
        id=uuid.uuid4(),
        purpose=purpose,
        phone_e164=phone,
        attempts=0,
        created_at=now,
        expires_at=now + timedelta(minutes=settings.otp_minutes),
    )
    challenge.code_hash = _hash(challenge.id, code)
    db.add(challenge)
    if phone is not None:
        notify.queue(
            db,
            channel=notify.SMS,
            recipient=phone,
            template="sms.code",
            locale=locale,
            params={"code": code, "minutes": settings.otp_minutes},
            ttl=timedelta(minutes=settings.otp_minutes),
        )
    db.flush()
    return challenge


def check(db: Session, challenge_id: uuid.UUID | None, code: str, *, purpose: str) -> bool:
    """True once for the right code within its lifetime and attempt budget."""
    if challenge_id is None:
        return False
    challenge = db.get(OtpChallenge, challenge_id, with_for_update=True)
    now = utcnow()
    if (
        challenge is None
        or challenge.purpose != purpose
        or challenge.consumed_at is not None
        or challenge.expires_at <= now
        or challenge.attempts >= MAX_ATTEMPTS
    ):
        return False
    challenge.attempts += 1
    digits = "".join(ch for ch in code if ch.isdigit())[:6]
    if challenge.phone_e164 is None or not hmac.compare_digest(
        _hash(challenge.id, digits), challenge.code_hash
    ):
        return False
    challenge.consumed_at = now
    return True


def resend_wait(db: Session, challenge_id: uuid.UUID | None) -> int:
    """Seconds until another code may be requested for this challenge's flow."""
    challenge = db.get(OtpChallenge, challenge_id) if challenge_id else None
    if challenge is None:
        return 0
    left = (challenge.created_at + RESEND_AFTER - utcnow()).total_seconds()
    return max(0, int(left))


def purge(db: Session, before: datetime) -> int:
    result = db.execute(delete(OtpChallenge).where(OtpChallenge.expires_at < before))
    return int(result.rowcount)  # type: ignore[attr-defined]
