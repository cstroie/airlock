"""M9: WebAuthn relying party (in-house) and staff security keys (SPEC D47)."""

from __future__ import annotations

import contextlib
import random
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal import webauthn
from airlock.portal.models import AuditLog, Role, WebAuthnCredential
from airlock.portal.services import staff_accounts
from airlock.portal.webauthn import WebAuthnError, b64url_decode
from tests.portal.soft_authenticator import SoftKey, options_of
from tests.portal.staff_support import PASSWORD, Clock, csrf_of, login, make_staff

ORIGIN = "https://airlock-staff.internal"
RP = "airlock-staff.internal"


def _register(key: SoftKey, challenge: str = "c1", **kw: object) -> webauthn.Registered:
    form = key.create({"rp": {"id": RP}, "challenge": challenge}, ORIGIN)
    return webauthn.verify_registration(
        client_data_json=b64url_decode(form["client_data"]),
        attestation_object=b64url_decode(form["attestation"]),
        challenge=challenge,
        origin=ORIGIN,
        rp_id=RP,
        **kw,  # type: ignore[arg-type]
    )


def _assert(
    key: SoftKey,
    reg: webauthn.Registered,
    form: dict[str, str],
    *,
    challenge: str = "c2",
    stored: int = 0,
    origin: str = ORIGIN,
) -> int:
    return webauthn.verify_assertion(
        public_key=reg.public_key,
        stored_count=stored,
        client_data_json=b64url_decode(form["client_data"]),
        authenticator_data=b64url_decode(form["authenticator_data"]),
        signature=b64url_decode(form["signature"]),
        challenge=challenge,
        origin=origin,
        rp_id=RP,
    )


@pytest.mark.parametrize("alg", [-7, -257, -8])
def test_ceremonies_per_algorithm(alg: int) -> None:
    key = SoftKey(alg)
    reg = _register(key)
    assert reg.credential_id == key.cred_id and reg.user_verified
    assert _assert(key, reg, key.get({"rpId": RP, "challenge": "c2"}, ORIGIN)) == 1


def test_refusals() -> None:
    key = SoftKey()
    reg = _register(key)
    opts = {"rpId": RP, "challenge": "c2"}
    with pytest.raises(WebAuthnError, match="challenge"):
        _assert(key, reg, key.get(opts, ORIGIN), challenge="other")
    with pytest.raises(WebAuthnError, match="origin"):
        _assert(key, reg, key.get(opts, "https://evil.example"))
    with pytest.raises(WebAuthnError, match="relying party"):
        _assert(key, reg, key.get({"rpId": "evil.example", "challenge": "c2"}, ORIGIN))
    with pytest.raises(WebAuthnError, match="not present"):
        _assert(key, reg, key.get(opts, ORIGIN, flags=0x00))
    with pytest.raises(WebAuthnError, match="counter"):
        _assert(key, reg, key.get(opts, ORIGIN), stored=50)  # a clone behind the real key
    other = SoftKey()
    form = other.get(opts, ORIGIN)
    with pytest.raises(WebAuthnError, match="signature"):
        _assert(key, reg, form)
    with pytest.raises(WebAuthnError, match="ceremony type"):
        webauthn.verify_registration(
            client_data_json=b64url_decode(key.get(opts, ORIGIN)["client_data"]),
            attestation_object=b"\xa0",
            challenge="c2",
            origin=ORIGIN,
            rp_id=RP,
        )
    with pytest.raises(WebAuthnError, match="not verified"):
        webauthn.verify_registration(
            client_data_json=b64url_decode(
                SoftKey().create({"rp": {"id": RP}, "challenge": "c"}, ORIGIN)["client_data"]
            ),
            attestation_object=b64url_decode(
                SoftKey().create({"rp": {"id": RP}, "challenge": "c"}, ORIGIN, flags=0x41)["attestation"]
            ),
            challenge="c",
            origin=ORIGIN,
            rp_id=RP,
            require_uv=True,
        )


def test_hostile_attestation_objects() -> None:
    """Mutated attestation objects are refused with WebAuthnError, never anything else."""
    rng = random.Random(9)
    key = SoftKey()
    form = key.create({"rp": {"id": RP}, "challenge": "c"}, ORIGIN)
    good = b64url_decode(form["attestation"])
    cd = b64url_decode(form["client_data"])
    for _ in range(1000):
        buf = bytearray(good)
        for _ in range(rng.randint(1, 4)):
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        if rng.random() < 0.3:
            del buf[rng.randrange(len(buf)) :]
        with contextlib.suppress(WebAuthnError):
            webauthn.verify_registration(
                client_data_json=cd, attestation_object=bytes(buf), challenge="c", origin=ORIGIN, rp_id=RP
            )
    for raw in (b"", b"\x9f", b"\xbf", b"\xc0\x00", b"\x5b" + b"\xff" * 8, b"\x81" * 50 + b"\x00"):
        with pytest.raises(WebAuthnError):
            webauthn.cbor_decode(raw)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def _password(client: TestClient, username: str) -> str:
    page = client.get("/login")
    r = client.post(
        "/login",
        data={"csrf": csrf_of(page.text), "username": username, "password": PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return str(r.headers["location"])


def test_staff_security_key(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    origin = "http://testserver"
    _s, secret = make_staff(db_factory, "ana", [Role.FRONT_DESK])
    client = make_client(vhost=Vhost.STAFF)
    login(client, "ana", secret, clock)
    assert "/me/keys" in client.get("/me").text

    key = SoftKey()
    page = client.get("/me/keys")
    form = key.create(options_of(page.text), origin) | {"csrf": csrf_of(page.text), "name": "YubiKey"}
    r = client.post("/me/keys", data=form, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert client.post("/me/keys", data=form).status_code == 400  # challenge used once
    page = client.get("/me/keys")
    assert "YubiKey" in page.text
    again = key.create(options_of(page.text), origin) | {"csrf": csrf_of(page.text), "name": "same"}
    assert client.post("/me/keys", data=again).status_code == 400  # the same key twice

    # next sign-in: password, then the key
    fresh = make_client(vhost=Vhost.STAFF)
    assert _password(fresh, "ana").endswith("/login/key")
    page = fresh.get("/login/key")
    signed = key.get(options_of(page.text), origin) | {"csrf": csrf_of(page.text)}
    r = fresh.post("/login/key", data=signed, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/")
    assert fresh.get("/").status_code == 200

    # a replayed answer, or another key, is refused
    third = make_client(vhost=Vhost.STAFF)
    _password(third, "ana")
    page = third.get("/login/key")
    assert third.post("/login/key", data=signed | {"csrf": csrf_of(page.text)}).status_code == 401
    page = third.get("/login/key")
    stranger = SoftKey().get(options_of(page.text), origin) | {"csrf": csrf_of(page.text)}
    assert third.post("/login/key", data=stranger).status_code == 401
    # the authenticator app still works as the fallback
    assert "/login/totp" in third.get("/login/key").text

    with db_factory() as db:
        cred = db.scalars(select(WebAuthnCredential)).one()
        assert cred.sign_count == 1 and cred.last_used_at is not None
        actions = set(db.scalars(select(AuditLog.action)))
        assert {"webauthn.register", "staff.key_used", "staff.key_failed"} <= actions

    # removing the key: back to the app code
    page = client.get("/me/keys")
    r = client.post(f"/me/keys/{cred.id}/remove", data={"csrf": csrf_of(page.text)}, follow_redirects=False)
    assert r.status_code == 303
    assert _password(make_client(vhost=Vhost.STAFF), "ana").endswith("/login/totp")

    # one cannot remove someone else's key
    _s, other_secret = make_staff(db_factory, "bob", [Role.FRONT_DESK])
    bob = make_client(vhost=Vhost.STAFF)
    bcsrf = login(bob, "bob", other_secret, clock)
    page = bob.get("/me/keys")
    bob.post(
        "/me/keys",
        data=SoftKey().create(options_of(page.text), origin) | {"csrf": csrf_of(page.text), "name": "b"},
    )
    with db_factory() as db:
        bob_key = db.scalars(select(WebAuthnCredential)).one()
    page = client.get("/me/keys")
    assert client.post(f"/me/keys/{bob_key.id}/remove", data={"csrf": csrf_of(page.text)}).status_code == 404
    assert bcsrf
