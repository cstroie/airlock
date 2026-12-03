"""Helpers for staff-vhost tests: accounts with an enrolled second factor, a controllable
TOTP clock, and a login that goes through the real forms."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from airlock.portal.crypto import SecretBox, hash_password
from airlock.portal.models import Role, Staff, StaffRole
from airlock.portal.services.staff_accounts import TOTP_INTERVAL, TOTP_PURPOSE
from airlock.shared.db import utcnow

PASSWORD = "correct horse battery staple"
KEY = base64.b64encode(bytes(range(32))).decode()

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')


def csrf_of(html: str) -> str:
    match = CSRF_RE.search(html)
    assert match, "no CSRF field on the page"
    return match.group(1)


@dataclass
class Clock:
    """Stands in for ``utcnow`` in the TOTP code: each ``code()`` moves one time step on."""

    now: datetime = field(default_factory=utcnow)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float = TOTP_INTERVAL) -> None:
        self.now += timedelta(seconds=seconds)

    def code(self, secret: str) -> str:
        self.advance()
        return pyotp.TOTP(secret, interval=TOTP_INTERVAL).at(self.now)


def make_staff(
    factory: sessionmaker[Session],
    username: str,
    roles: list[Role],
    *,
    enrolled: bool = True,
    must_change: bool = False,
) -> tuple[Staff, str]:
    secret = pyotp.random_base32()
    with factory.begin() as db:
        staff = Staff(
            username=username,
            display_name=username.title(),
            password_hash=hash_password(PASSWORD),
            must_change_password=must_change,
            roles=[StaffRole(role=r, granted_by="test") for r in roles],
        )
        db.add(staff)
        db.flush()
        if enrolled:
            staff.totp_secret_enc = SecretBox(KEY).seal(secret.encode(), TOTP_PURPOSE + str(staff.id))
        db.flush()
        db.expunge(staff)
    return staff, secret


def login(client: TestClient, username: str, secret: str, clock: Clock) -> str:
    """Password + TOTP through the forms. Returns the CSRF token of the authenticated session."""
    page = client.get("/login")
    r = client.post(
        "/login",
        data={"csrf": csrf_of(page.text), "username": username, "password": PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/login/totp"), r.text
    page = client.get("/login/totp")
    r = client.post(
        "/login/totp", data={"csrf": csrf_of(page.text), "code": clock.code(secret)}, follow_redirects=False
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/"), r.text
    home = client.get("/")
    assert home.status_code == 200
    return csrf_of(home.text)
