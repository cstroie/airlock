"""Rate limits with escalating lockout; server-side session expiry and rotation."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy.orm import Session
from starlette.requests import Request

from airlock.portal import ratelimit
from airlock.portal.models import WebSession
from airlock.portal.sessions import AuthLevel, SessionPolicy, Sessions, purge_expired
from airlock.shared.db import utcnow


def test_lockout_after_limit_and_doubling(db: Session) -> None:
    now = utcnow()
    key = "login:a:1.2.3.4"
    for _ in range(5):
        assert ratelimit.failure(db, key, ratelimit.LOGIN, now=now) is None
    first = ratelimit.failure(db, key, ratelimit.LOGIN, now=now)
    assert first == now + timedelta(minutes=15)
    assert ratelimit.locked_until(db, key, now=now + timedelta(minutes=14)) == first
    assert ratelimit.locked_until(db, key, now=now + timedelta(minutes=15)) is None
    later = now + timedelta(minutes=16)
    for _ in range(5):
        ratelimit.failure(db, key, ratelimit.LOGIN, now=later)
    second = ratelimit.failure(db, key, ratelimit.LOGIN, now=later)
    assert second == later + timedelta(minutes=30)


def test_lockout_is_capped(db: Session) -> None:
    now = utcnow()
    durations = []
    for _ in range(10):
        end = None
        for _ in range(6):
            end = ratelimit.failure(db, "k", ratelimit.LOGIN, now=now) or end
        assert end is not None
        durations.append(end - now)
        now = end
    assert durations[:3] == [timedelta(minutes=15), timedelta(minutes=30), timedelta(minutes=60)]
    assert durations[-1] == timedelta(hours=24)


def test_success_clears_counter(db: Session) -> None:
    for _ in range(4):
        ratelimit.failure(db, "k2", ratelimit.LOGIN)
    ratelimit.success(db, "k2")
    for _ in range(5):
        assert ratelimit.failure(db, "k2", ratelimit.LOGIN) is None


def test_window_resets(db: Session) -> None:
    limit = ratelimit.Limit(2, timedelta(minutes=1))
    now = utcnow()
    assert ratelimit.hit(db, "w", limit, now=now)
    assert ratelimit.hit(db, "w", limit, now=now)
    assert not ratelimit.hit(db, "w", limit, now=now)
    assert ratelimit.hit(db, "w", limit, now=now + timedelta(minutes=1))


POLICY = SessionPolicy("staff", timedelta(minutes=30), timedelta(hours=8), secure=True)


def _request(cookie: str | None) -> Request:
    headers = [(b"cookie", f"{POLICY.cookie}={cookie}".encode())] if cookie else []
    return Request({"type": "http", "method": "GET", "path": "/", "headers": headers, "query_string": b""})


def test_session_roundtrip_and_cookie_name(db: Session) -> None:
    sessions = Sessions(POLICY)
    assert POLICY.cookie == "__Host-airlock-staff"
    ws, token = sessions.start(db)
    db.flush()
    assert ws.id != token and sessions.load(db, _request(token)) is ws
    assert sessions.load(db, _request("forged")) is None


def test_idle_and_absolute_expiry(db: Session) -> None:
    sessions = Sessions(POLICY)
    ws, token = sessions.start(db)
    ws.last_seen_at = utcnow() - timedelta(minutes=31)
    db.flush()
    assert sessions.load(db, _request(token)) is None
    ws2, token2 = sessions.start(db)
    ws2.expires_at = utcnow() - timedelta(seconds=1)
    db.flush()
    assert sessions.load(db, _request(token2)) is None


def test_elevation_replaces_token(db: Session) -> None:
    import uuid

    sessions = Sessions(POLICY)
    ws, token = sessions.start(db)
    db.flush()
    new, new_token = sessions.elevate(db, ws, subject_id=uuid.uuid4(), auth_level=AuthLevel.MFA, ip=None)
    db.flush()
    assert new_token != token and new.csrf_token != ws.csrf_token
    assert sessions.load(db, _request(token)) is None
    assert sessions.load(db, _request(new_token)) is new


def test_kind_mismatch_is_refused(db: Session) -> None:
    requester = Sessions(SessionPolicy("requester", timedelta(minutes=15), timedelta(hours=8), secure=False))
    _ws, token = requester.start(db)
    db.flush()
    assert Sessions(POLICY).load(db, _request(token)) is None


def test_purge_expired(db: Session) -> None:
    sessions = Sessions(POLICY)
    ws, _ = sessions.start(db)
    ws.expires_at = utcnow() - timedelta(seconds=1)
    sessions.start(db)
    db.flush()
    assert purge_expired(db) == 1
    assert db.query(WebSession).count() == 1
