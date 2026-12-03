"""Fixed-window counters and escalating lockouts, stored in the database (SECURITY § 3.2).

Shared by all worker processes; counters live in the caller's transaction.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from airlock.portal.models import RateCounter
from airlock.shared.db import utcnow


@dataclass(frozen=True, slots=True)
class Limit:
    count: int
    per: timedelta


@dataclass(frozen=True, slots=True)
class Lockout:
    limit: Limit
    first: timedelta  # first lock; doubles per strike
    longest: timedelta


LOGIN = Lockout(Limit(5, timedelta(minutes=15)), timedelta(minutes=15), timedelta(hours=24))
LOGIN_ACCOUNT = Limit(20, timedelta(minutes=15))  # across IPs: slows distributed guessing
TOTP = Lockout(Limit(5, timedelta(minutes=15)), timedelta(minutes=15), timedelta(hours=24))


def _row(session: Session, key: str, now: datetime) -> RateCounter:
    row = session.get(RateCounter, key, with_for_update=True)
    if row is not None:
        return row
    try:
        with session.begin_nested():
            row = RateCounter(key=key, window_start=now, count=0, strikes=0)
            session.add(row)
    except IntegrityError:  # created concurrently
        row = session.get(RateCounter, key, with_for_update=True)
        assert row is not None
    return row


def hit(session: Session, key: str, limit: Limit, *, now: datetime | None = None) -> bool:
    """Count one event. False once the window's limit is exceeded."""
    now = now or utcnow()
    row = _row(session, key, now)
    if now - row.window_start >= limit.per:
        row.window_start, row.count = now, 0
    row.count += 1
    return row.count <= limit.count


def locked_until(session: Session, key: str, *, now: datetime | None = None) -> datetime | None:
    now = now or utcnow()
    row = session.get(RateCounter, key)
    if row is not None and row.locked_until is not None and row.locked_until > now:
        return row.locked_until
    return None


def failure(session: Session, key: str, policy: Lockout, *, now: datetime | None = None) -> datetime | None:
    """Record a failed attempt; returns the lock end when this failure triggers a lockout."""
    now = now or utcnow()
    if hit(session, key, policy.limit, now=now):
        return None
    row = _row(session, key, now)
    row.strikes += 1
    duration = min(policy.first * 2 ** (row.strikes - 1), policy.longest)
    row.locked_until = now + duration
    row.window_start, row.count = now, 0
    return row.locked_until


def success(session: Session, key: str) -> None:
    row = session.get(RateCounter, key)
    if row is not None:
        session.delete(row)
