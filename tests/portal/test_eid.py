"""M8a: ROeID sign-in against a fake OpenID provider (PKCE, state, nonce, signature,
account creation, re-use, linking), then the own-records grant once the bridge matched."""

from __future__ import annotations

import base64
import json
import time
import uuid
from collections.abc import Callable
from datetime import date
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal.app import create_app
from airlock.portal.models import (
    AccessGrant,
    Basis,
    EidFlow,
    EidFlowStatus,
    EidIdentity,
    Job,
    Patient,
    Relation,
    Requester,
)
from airlock.portal.oidc import OidcError, b64url
from airlock.portal.services import eid
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.uploads import cnp_valid
from tests.portal.staff_support import csrf_of

ISSUER = "https://idp.test"
CNP = "1800101400125"


def _cnp() -> str:
    """A CNP with a valid check digit for a man born 1980-01-01."""
    return next(c for c in (CNP[:12] + str(d) for d in range(10)) if cnp_valid(c))


class FakeIdp:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.claims: dict[str, Any] = {}
        self.nonce = ""
        self.verifier_seen = ""
        self.sign_with: rsa.RSAPrivateKey | None = None

    def jwks(self) -> dict[str, Any]:
        n = self.key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "k1",
                    "use": "sig",
                    "n": b64url(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")),
                    "e": b64url(n.e.to_bytes(3, "big")),
                }
            ]
        }

    def token(self) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": "airlock",
            "exp": now + 300,
            "iat": now,
            "nonce": self.nonce,
        } | self.claims
        head = b64url(json.dumps({"alg": "RS256", "kid": "k1"}).encode())
        body = b64url(json.dumps(claims).encode())
        key = self.sign_with or self.key
        sig = key.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{head}.{body}.{b64url(sig)}"

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/jwks":
            return httpx.Response(200, json=self.jwks())
        if request.url.path == "/token":
            form = parse_qs(request.content.decode())
            self.verifier_seen = form["code_verifier"][0]
            expected = "Basic " + base64.b64encode(b"airlock:s3cret").decode()
            if request.headers.get("authorization") != expected:
                return httpx.Response(401)
            return httpx.Response(200, json={"id_token": self.token(), "token_type": "Bearer"})
        return httpx.Response(404)


@pytest.fixture
def idp() -> FakeIdp:
    return FakeIdp()


@pytest.fixture
def eid_client(
    settings: PortalSettings, db_factory: sessionmaker[Session], idp: FakeIdp
) -> Callable[[], TestClient]:
    configured = settings.model_copy(
        update={
            "eid_enabled": True,
            "eid_issuer": ISSUER,
            "eid_authorize_url": f"{ISSUER}/authorize",
            "eid_token_url": f"{ISSUER}/token",
            "eid_jwks_url": f"{ISSUER}/jwks",
            "eid_client_id": "airlock",
            "eid_client_secret": SecretStr("s3cret"),
            "eid_key": SecretStr(base64.b64encode(bytes(range(40, 72))).decode()),
        }
    )

    def make() -> TestClient:
        app = create_app(Vhost.PUBLIC, configured, db=db_factory)
        app.state.oidc.http = httpx.Client(transport=httpx.MockTransport(idp.handler))
        return TestClient(app)

    return make


def _start(client: TestClient, idp: FakeIdp, purpose: str = "login", page: str = "/login") -> str:
    html = client.get(page).text
    assert "eid/start" in html
    r = client.post("/eid/start", data={"csrf": csrf_of(html), "purpose": purpose}, follow_redirects=False)
    assert r.status_code == 303, r.text
    url = urlsplit(r.headers["location"])
    q = parse_qs(url.query)
    assert url.netloc == "idp.test" and q["code_challenge_method"] == ["S256"]
    assert q["redirect_uri"] == ["http://testserver/eid/callback"]
    idp.nonce = q["nonce"][0]
    return q["state"][0]


def _back(client: TestClient, state: str) -> httpx.Response:
    return client.get(f"/eid/callback?code=abc&state={state}", follow_redirects=False)


def test_eid_sign_in_match_and_grant(
    eid_client: Callable[[], TestClient], db_factory: sessionmaker[Session], idp: FakeIdp
) -> None:
    cnp = _cnp()
    with db_factory.begin() as db:
        db.add(Patient(hospital_key="P0001", display_name="Ion Popescu", birth_date=date(1980, 1, 1)))
    idp.claims = {
        "sub": "roeid-1",
        "family_name": "Popescu",
        "given_name": "Ion",
        "birthdate": "1980-01-01",
        "cnp": cnp,
    }

    client = eid_client()
    state = _start(client, idp)
    r = _back(client, state)
    assert r.status_code == 303 and "/eid/wait?flow=" in r.headers["location"], r.text
    assert idp.verifier_seen  # PKCE verifier sent with the code
    wait = r.headers["location"].removeprefix("http://testserver")
    flow_id = uuid.UUID(wait.split("flow=")[1])
    page = client.get(wait)
    assert page.status_code == 200 and page.headers["refresh"] == "3"
    assert _back(client, state).status_code == 400  # a state is used once

    with db_factory() as db:
        flow = db.get(EidFlow, flow_id)
        assert flow is not None and flow.status == EidFlowStatus.MATCHING
        assert flow.identity_enc is not None and cnp.encode() not in flow.identity_enc
        assert db.scalars(select(Job).where(Job.type == "eid.match")).one().payload == {
            "flow_id": str(flow_id)
        }
        account = db.scalars(select(Requester)).one()
        assert account.display_name == "Ion Popescu"

    # the bridge answers (M8b does this through the bridge API)
    with db_factory.begin() as db:
        eid.record_match(db, flow_id, "P0001")
    r = client.get(wait, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("?eid=granted")
    with db_factory() as db:
        flow = db.get(EidFlow, flow_id)
        assert flow is not None and flow.identity_enc is None  # CNP erased
        grant = db.scalars(select(AccessGrant)).one()
        assert (grant.relation, grant.basis) == (Relation.SELF, Basis.EID)
    assert client.get("/visits").status_code == 200

    # a second sign-in with the same identity reuses the account and grants nothing new
    again = eid_client()
    r = _back(again, _start(again, idp))
    with db_factory.begin() as db:
        eid.record_match(db, uuid.UUID(r.headers["location"].split("flow=")[1]), "P0001")
    again.get(r.headers["location"].removeprefix("http://testserver"))
    with db_factory() as db:
        assert len(db.scalars(select(Requester)).all()) == 1
        assert len(db.scalars(select(AccessGrant)).all()) == 1
        assert len(db.scalars(select(EidIdentity)).all()) == 1


def test_eid_refusals(
    eid_client: Callable[[], TestClient], db_factory: sessionmaker[Session], idp: FakeIdp
) -> None:
    idp.claims = {"sub": "roeid-2", "family_name": "Ionescu", "given_name": "Ana", "birthdate": "2010-05-05"}
    client = eid_client()

    # a token signed by another key is refused
    idp.sign_with = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert _back(client, _start(client, idp)).status_code == 502
    idp.sign_with = None

    # a replayed nonce (the token was minted for another flow) is refused
    state = _start(client, idp)
    idp.nonce = "something else"
    assert _back(client, state).status_code == 502

    # the person cancels at the provider
    state = _start(client, idp)
    assert client.get(f"/eid/callback?error=access_denied&state={state}").status_code == 400

    # a state from another browser is not accepted
    state = _start(client, idp)
    assert _back(eid_client(), state).status_code == 400

    # no CNP (foreign eIDAS): an account, but no records
    state = _start(client, idp)
    r = _back(client, state)
    page = client.get(r.headers["location"].removeprefix("http://testserver"))
    assert page.status_code == 200 and "refresh" not in page.headers
    with db_factory() as db:
        assert db.scalars(select(AccessGrant)).all() == []
        assert db.scalars(select(Job)).all() == []
    with db_factory() as db:  # closed: an open transaction would block teardown on MariaDB
        assert not any(f.status == EidFlowStatus.MATCHING for f in db.scalars(select(EidFlow)))


def test_eid_link_and_min_age(
    eid_client: Callable[[], TestClient], db_factory: sessionmaker[Session], idp: FakeIdp
) -> None:
    from tests.portal.test_tickets import _patient  # a child born 2016

    _patient(db_factory)
    cnp = "5160411400129"
    idp.claims = {
        "sub": "roeid-3",
        "family_name": "Marinescu",
        "given_name": "Matei",
        "birthdate": "2016-04-11",
        "cnp": cnp,
    }
    client = eid_client()
    r = _back(client, _start(client, idp))
    flow_id = uuid.UUID(r.headers["location"].split("flow=")[1])
    with db_factory.begin() as db:
        eid.record_match(db, flow_id, "P0048213")
    page = client.get(r.headers["location"].removeprefix("http://testserver"))
    assert page.status_code == 200
    with db_factory() as db:
        assert db.get(EidFlow, flow_id).result == "too_young"  # type: ignore[union-attr]
        assert db.scalars(select(AccessGrant)).all() == []

    # linking from the account page: the same identity cannot go to a second account
    with db_factory.begin() as db:
        other = Requester(display_name="Alt cont", locale="ro", active=True)
        db.add(other)
    with db_factory() as db, pytest.raises(RuleViolation, match="linked_elsewhere"):
        flow = eid.start(
            db,
            session_id="s",
            purpose="link",
            requester_id=db.scalars(select(Requester.id).where(Requester.display_name == "Alt cont")).one(),
        ).flow
        eid.finish_signin(db, client.app.state.settings, flow, idp.claims, locale="ro", ip=None)  # type: ignore[attr-defined]
    with pytest.raises(OidcError):
        client.app.state.oidc.verify("a.b.c", nonce="x")  # type: ignore[attr-defined]
