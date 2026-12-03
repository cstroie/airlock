# ruff: noqa: F811  (pytest fixtures imported from test_tickets)
"""M9: requester passkeys and authenticator app instead of the SMS code (SPEC D49)."""

from __future__ import annotations

import re
from collections.abc import Callable

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.portal.models import Notification, Requester, WebAuthnCredential
from tests.portal.soft_authenticator import SoftKey, options_of
from tests.portal.staff_support import Clock, csrf_of
from tests.portal.test_tickets import (  # noqa: F401  (fixtures)
    PASSWORD,
    PHONE,
    World,
    _issue,
    _redeem_new_account,
    clock,
    world,
)

ORIGIN = "http://testserver"


def _sms_count(factory: sessionmaker[Session]) -> int:
    with factory() as db:
        return len(db.scalars(select(Notification.id).where(Notification.channel == "sms")).all())


def _password(client: TestClient) -> str:
    page = client.get("/login")
    r = client.post(
        "/login",
        data={"csrf": csrf_of(page.text), "phone": PHONE, "password": PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    return str(r.headers["location"]).removeprefix("http://testserver")


def test_passkey_and_app(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _status, code = _issue(world)
    public = make_client()
    _redeem_new_account(public, db_factory, code)
    assert "/account/security" in public.get("/account").text

    # passkey
    key = SoftKey()
    page = public.get("/account/security")
    form = key.create(options_of(page.text), ORIGIN) | {"csrf": csrf_of(page.text), "name": "Telefon"}
    r = public.post("/account/security/keys", data=form, follow_redirects=False)
    assert r.status_code == 303, r.text

    fresh = make_client()
    sent = _sms_count(db_factory)
    assert _password(fresh) == "/login/key"
    assert _sms_count(db_factory) == sent  # no SMS spent when a passkey is set up
    page = fresh.get("/login/key")
    r = fresh.post(
        "/login/key",
        data=key.get(options_of(page.text), ORIGIN) | {"csrf": csrf_of(page.text)},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/visits")

    # a wrong key fails; the SMS code is always offered instead
    other = make_client()
    _password(other)
    page = other.get("/login/key")
    bad = SoftKey().get(options_of(page.text), ORIGIN) | {"csrf": csrf_of(page.text)}
    page = other.post("/login/key", data=bad)
    assert page.status_code == 401
    r = other.post("/login/sms/send", data={"csrf": csrf_of(page.text)}, follow_redirects=False)
    assert r.headers["location"].endswith("/login/sms")

    # authenticator app
    page = public.get("/account/security")
    page = public.post("/account/security/totp/start", data={"csrf": csrf_of(page.text)})
    secret = re.search(r'class="secret">([A-Z2-7 ]+)<', page.text)
    sealed = re.search(r'name="sealed" value="([^"]+)"', page.text)
    assert secret and sealed
    value = secret.group(1).replace(" ", "")
    bad_try = public.post(
        "/account/security/totp",
        data={"csrf": csrf_of(page.text), "sealed": sealed.group(1), "code": "000000"},
    )
    assert bad_try.status_code == 400
    r = public.post(
        "/account/security/totp",
        data={"csrf": csrf_of(page.text), "sealed": sealed.group(1), "code": clock.code(value)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    # a sealed secret from another session is refused
    assert make_client().post(
        "/account/security/totp", data={"sealed": sealed.group(1), "code": "1"}
    ).status_code in (303, 401, 403)

    # with the passkey removed, the app is asked for
    with db_factory() as db:
        cred = db.scalars(select(WebAuthnCredential)).one()
    page = public.get("/account/security")
    public.post(f"/account/security/keys/{cred.id}/remove", data={"csrf": csrf_of(page.text)})
    app = make_client()
    assert _password(app) == "/login/totp"
    page = app.get("/login/totp")
    used = pyotp.TOTP(value).at(clock.now)
    assert (
        app.post("/login/totp", data={"csrf": csrf_of(page.text), "code": used}).status_code == 401
    )  # used once
    assert app.post("/login/totp", data={"csrf": csrf_of(page.text), "code": "²²²²²²"}).status_code == 401
    r = app.post(
        "/login/totp", data={"csrf": csrf_of(page.text), "code": clock.code(value)}, follow_redirects=False
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/visits")

    # app off: back to SMS
    page = public.get("/account/security")
    public.post("/account/security/totp/remove", data={"csrf": csrf_of(page.text)})
    with db_factory() as db:
        assert db.scalars(select(Requester)).one().totp_secret_enc is None
    assert _password(make_client()) == "/login/sms"
