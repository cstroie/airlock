"""Staff login end to end: password, forced change, TOTP enrolment, replay, lockout, CSRF."""

from __future__ import annotations

import re
from collections.abc import Callable

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal import audit
from airlock.portal.models import AuditLog, Role, Staff
from airlock.portal.services import staff_accounts
from tests.portal.staff_support import PASSWORD, Clock, csrf_of, login, make_staff


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


@pytest.fixture
def staff_client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client(vhost=Vhost.STAFF)


def _actions(db_factory: sessionmaker[Session]) -> list[str]:
    with db_factory() as db:
        return list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))


def test_login_with_totp(staff_client: TestClient, db_factory: sessionmaker[Session], clock: Clock) -> None:
    _s, secret = make_staff(db_factory, "ana", [Role.FRONT_DESK])
    login(staff_client, "ana", secret, clock)
    assert "staff.login" in _actions(db_factory)
    cookie = staff_client.cookies.get("airlock-staff")
    assert cookie
    # Logout ends the session server-side.
    csrf = csrf_of(staff_client.get("/").text)
    r = staff_client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    staff_client.cookies.set("airlock-staff", cookie)
    assert staff_client.get("/", follow_redirects=False).headers["location"].endswith("/login")


def test_password_alone_does_not_open_the_back_office(
    staff_client: TestClient, db_factory: sessionmaker[Session]
) -> None:
    make_staff(db_factory, "ana", [Role.HEAD])
    page = staff_client.get("/login")
    staff_client.post("/login", data={"csrf": csrf_of(page.text), "username": "ana", "password": PASSWORD})
    r = staff_client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/login")
    assert staff_client.get("/patients/lookup", follow_redirects=False).status_code == 303


def test_totp_code_cannot_be_replayed(
    staff_client: TestClient,
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    clock: Clock,
) -> None:
    _s, secret = make_staff(db_factory, "ana", [Role.FRONT_DESK])
    login(staff_client, "ana", secret, clock)
    used = pyotp.TOTP(secret).at(clock.now)
    other = make_client(vhost=Vhost.STAFF)
    page = other.get("/login")
    other.post("/login", data={"csrf": csrf_of(page.text), "username": "ana", "password": PASSWORD})
    page = other.get("/login/totp")
    r = other.post("/login/totp", data={"csrf": csrf_of(page.text), "code": used}, follow_redirects=False)
    assert r.status_code == 401
    assert "staff.totp_failed" in _actions(db_factory)


def test_wrong_password_and_lockout(staff_client: TestClient, db_factory: sessionmaker[Session]) -> None:
    make_staff(db_factory, "ana", [Role.FRONT_DESK])
    csrf = csrf_of(staff_client.get("/login").text)
    for _ in range(6):
        r = staff_client.post("/login", data={"csrf": csrf, "username": "ana", "password": "wrong password"})
        assert r.status_code == 401
    # Locked: even the right password is refused now.
    r = staff_client.post("/login", data={"csrf": csrf, "username": "ana", "password": PASSWORD})
    assert r.status_code == 401
    assert "Prea multe" in r.text or "Too many" in r.text
    assert "staff.login_locked" in _actions(db_factory)


def test_unknown_user_gets_the_same_answer(
    staff_client: TestClient, db_factory: sessionmaker[Session]
) -> None:
    make_staff(db_factory, "ana", [Role.FRONT_DESK])
    csrf = csrf_of(staff_client.get("/login").text)
    a = staff_client.post("/login", data={"csrf": csrf, "username": "nobody", "password": PASSWORD})
    b = staff_client.post("/login", data={"csrf": csrf, "username": "ana", "password": "wrong password"})
    assert a.status_code == b.status_code == 401
    strip = lambda t: re.sub(r'value="[^"]*"', "", t)  # noqa: E731
    assert strip(a.text) == strip(b.text)


def test_disabled_account_cannot_log_in(staff_client: TestClient, db_factory: sessionmaker[Session]) -> None:
    s, _ = make_staff(db_factory, "ana", [Role.FRONT_DESK])
    with db_factory.begin() as db:
        staff = db.get(Staff, s.id)
        assert staff is not None
        staff.active = False
    csrf = csrf_of(staff_client.get("/login").text)
    assert (
        staff_client.post("/login", data={"csrf": csrf, "username": "ana", "password": PASSWORD}).status_code
        == 401
    )


def test_first_login_changes_password_and_enrols_totp(
    staff_client: TestClient, db_factory: sessionmaker[Session], clock: Clock
) -> None:
    make_staff(db_factory, "ana", [Role.FRONT_DESK], enrolled=False, must_change=True)
    csrf = csrf_of(staff_client.get("/login").text)
    r = staff_client.post(
        "/login", data={"csrf": csrf, "username": "ana", "password": PASSWORD}, follow_redirects=False
    )
    assert r.headers["location"].endswith("/login/password")
    # TOTP pages refuse to be skipped to.
    assert (
        staff_client.get("/login/totp/enrol", follow_redirects=False)
        .headers["location"]
        .endswith("/login/password")
    )

    page = staff_client.get("/login/password")
    csrf = csrf_of(page.text)
    bad = staff_client.post("/login/password", data={"csrf": csrf, "password": "short", "confirm": "short"})
    assert bad.status_code == 400
    named = staff_client.post(
        "/login/password",
        data={"csrf": csrf, "password": "ana-is-my-password", "confirm": "ana-is-my-password"},
    )
    assert named.status_code == 400
    new = "plum river lantern 1987"
    r = staff_client.post(
        "/login/password", data={"csrf": csrf, "password": new, "confirm": new}, follow_redirects=False
    )
    assert r.headers["location"].endswith("/login/totp/enrol")

    page = staff_client.get("/login/totp/enrol")
    secret = re.search(r'class="secret">([A-Z2-7 ]+)<', page.text)
    assert secret and 'src="data:image/svg+xml' in page.text and "xmlns" in page.text
    secret_value = secret.group(1).replace(" ", "")
    csrf, sealed = csrf_of(page.text), re.search(r'name="sealed" value="([^"]+)"', page.text)
    assert sealed
    wrong = staff_client.post(
        "/login/totp/enrol", data={"csrf": csrf, "sealed": sealed.group(1), "code": "000000"}
    )
    assert wrong.status_code == 400
    forged = staff_client.post(
        "/login/totp/enrol",
        data={"csrf": csrf, "sealed": "AAAA" + sealed.group(1)[4:], "code": clock.code(secret_value)},
    )
    assert forged.status_code == 403
    r = staff_client.post(
        "/login/totp/enrol",
        data={"csrf": csrf, "sealed": sealed.group(1), "code": clock.code(secret_value)},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/")
    assert staff_client.get("/").status_code == 200

    with db_factory() as db:
        staff = staff_accounts.by_username(db, "ana")
        assert staff is not None and not staff.must_change_password and staff.totp_secret_enc is not None
        assert secret_value.encode() not in staff.totp_secret_enc  # encrypted at rest
        assert audit.verify(db).ok
    actions = _actions(db_factory)
    assert (
        actions.index("staff.password_change")
        < actions.index("staff.totp_enrol")
        < actions.index("staff.login")
    )


def test_post_without_csrf_is_refused(
    staff_client: TestClient, db_factory: sessionmaker[Session], clock: Clock
) -> None:
    make_staff(db_factory, "ana", [Role.FRONT_DESK])
    staff_client.get("/login")
    assert staff_client.post("/login", data={"username": "ana", "password": PASSWORD}).status_code == 403
    assert (
        staff_client.post(
            "/login", data={"csrf": "x" * 43, "username": "ana", "password": PASSWORD}
        ).status_code
        == 403
    )


def test_post_from_foreign_origin_is_refused(
    staff_client: TestClient, db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _s, secret = make_staff(db_factory, "ana", [Role.FRONT_DESK])
    csrf = login(staff_client, "ana", secret, clock)
    r = staff_client.post("/logout", data={"csrf": csrf}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403
    r = staff_client.post(
        "/logout", data={"csrf": csrf}, headers={"origin": "http://testserver"}, follow_redirects=False
    )
    assert r.status_code == 303


def test_session_rotates_at_each_step(
    staff_client: TestClient, db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _s, secret = make_staff(db_factory, "ana", [Role.FRONT_DESK])
    page = staff_client.get("/login")
    t0 = staff_client.cookies.get("airlock-staff")
    staff_client.post("/login", data={"csrf": csrf_of(page.text), "username": "ana", "password": PASSWORD})
    t1 = staff_client.cookies.get("airlock-staff")
    page = staff_client.get("/login/totp")
    staff_client.post("/login/totp", data={"csrf": csrf_of(page.text), "code": clock.code(secret)})
    t2 = staff_client.cookies.get("airlock-staff")
    assert len({t0, t1, t2}) == 3


def test_null_origin_is_refused_and_pages_keep_origin_header(
    staff_client: TestClient, db_factory: sessionmaker[Session]
) -> None:
    """Browsers send ``Origin: null`` under ``Referrer-Policy: no-referrer``; the policy must
    be ``same-origin`` so real form posts carry the origin, and ``null`` must stay refused."""
    make_staff(db_factory, "ana", [Role.FRONT_DESK])
    page = staff_client.get("/login")
    assert page.headers["referrer-policy"] == "same-origin"
    assert '<meta name="referrer" content="same-origin">' in page.text
    data = {"csrf": csrf_of(page.text), "username": "ana", "password": PASSWORD}
    assert staff_client.post("/login", data=data, headers={"origin": "null"}).status_code == 403
    r = staff_client.post(
        "/login", data=data, headers={"origin": "http://testserver"}, follow_redirects=False
    )
    assert r.status_code == 303
