"""M5b: method R — an account without a ticket, documents sent from home, the verifier
queue, deletion after the decision, and recovery by documents (SPEC § 4.1, 4.2, 13)."""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from datetime import date

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal.crypto import generate_document_keypair, hash_password, open_document
from airlock.portal.models import (
    AccessGrant,
    AuditLog,
    Basis,
    GrantScope,
    IdentityDocument,
    IdentitySubmission,
    Notification,
    Patient,
    Requester,
    Role,
    SubmissionStatus,
)
from airlock.portal.services import remote, staff_accounts
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow
from tests.portal.staff_support import Clock, csrf_of, login, make_staff
from tests.portal.test_tickets import _cells, _deliver, _last_sms_code

PRIVATE, PUBLIC = generate_document_keypair()
JPEG = b"\xff\xd8\xff\xe0" + b"identity-card-scan" * 20
PNG = b"\x89PNG\r\n\x1a\n" + b"birth-certificate" * 20
PHONE, E164 = "0744 100 200", "+40744100200"
PASSWORD = "a long enough parent passphrase"
CHILD_BORN = date(2016, 4, 11)


@pytest.fixture
def settings(settings: PortalSettings) -> PortalSettings:
    return settings.model_copy(
        update={"document_public_key": PUBLIC, "document_private_key": SecretStr(PRIVATE)}
    )


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


@pytest.fixture
def patient_id(db_factory: sessionmaker[Session]) -> uuid.UUID:
    with db_factory.begin() as db:
        p = Patient(hospital_key="P0048213", display_name="Matei Marinescu", birth_date=CHILD_BORN)
        db.add(p)
        db.flush()
        return p.id


@pytest.fixture
def verifier(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> tuple[TestClient, str]:
    _s, secret = make_staff(db_factory, "ver", [Role.VERIFIER])
    staff = make_client(vhost=Vhost.STAFF)
    return staff, login(staff, "ver", secret, clock)


def _phone_check(client: TestClient, factory: sessionmaker[Session], phone: str, goal: str) -> str:
    page = client.get("/register", params={"goal": goal})
    r = client.post(
        "/register", data={"csrf": csrf_of(page.text), "phone": phone, "goal": goal}, follow_redirects=False
    )
    assert r.status_code == 303, r.text
    page = client.get(r.headers["location"])
    r = client.post(
        f"/register/{goal}/sms",
        data={"csrf": csrf_of(page.text), **_cells(_last_sms_code(factory))},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    return r.headers["location"]


def _register(client: TestClient, factory: sessionmaker[Session]) -> None:
    location = _phone_check(client, factory, PHONE, "account")
    assert location.endswith("/register/account")
    page = client.get(location)
    r = client.post(
        location,
        data={
            "csrf": csrf_of(page.text),
            "name": "Andreea Marinescu",
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/access"), r.text


def _send(client: TestClient, **overrides: object) -> object:
    page = client.get("/access")
    data = {
        "csrf": csrf_of(page.text),
        "relation": "parent",
        "patient_key": "p0048213",
        "patient_name": "Matei Marinescu",
        "birth_date": CHILD_BORN.isoformat(),
    } | {k: v for k, v in overrides.items() if k != "files"}
    files = overrides.get(
        "files", [("id_card", ("id.jpg", JPEG, "image/jpeg")), ("proof", ("bc.png", PNG, "image/png"))]
    )
    return client.post("/access", data=data, files=files, follow_redirects=False)  # type: ignore[arg-type]


def _submission(factory: sessionmaker[Session]) -> IdentitySubmission:
    with factory() as db:
        sub = db.scalars(select(IdentitySubmission)).one()
        db.expunge(sub)
        return sub


def test_registered_parent_gets_full_access_after_the_verifier(
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    patient_id: uuid.UUID,
    verifier: tuple[TestClient, str],
) -> None:
    public = make_client()
    _register(public, db_factory)
    assert "Matei" not in public.get("/visits").text  # an account alone sees nothing

    r = _send(public)
    assert r.status_code == 303, r.text  # type: ignore[attr-defined]
    sub = _submission(db_factory)
    assert sub.status == SubmissionStatus.PENDING and sub.patient_key == "P0048213"
    with db_factory() as db:
        docs = list(db.scalars(select(IdentityDocument)))
        assert sorted(d.kind for d in docs) == ["birth_certificate", "id_card"]
        assert all(b"identity-card" not in d.sealed and b"birth-cert" not in d.sealed for d in docs)
    assert _send(public).status_code == 400  # type: ignore[attr-defined]  # one pending per patient

    staff, csrf = verifier
    queue = staff.get("/verify")
    assert queue.status_code == 200 and "Andreea Marinescu" in queue.text
    page = staff.get(f"/verify/{sub.id}")
    assert page.status_code == 200 and "Matei Marinescu" in page.text
    with db_factory() as db:
        id_doc = db.scalars(select(IdentityDocument).where(IdentityDocument.kind == "id_card")).one()
    r = staff.get(f"/verify/{sub.id}/documents/{id_doc.id}")
    assert r.status_code == 200 and r.content == JPEG and r.headers["content-type"] == "image/jpeg"
    assert r.headers["cache-control"] == "no-store" and "sandbox" in r.headers["content-security-policy"]

    r = staff.post(f"/verify/{sub.id}/approve", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    with db_factory() as db:
        done = db.get(IdentitySubmission, sub.id)
        assert done is not None and done.status == SubmissionStatus.APPROVED and done.documents_deleted_at
        assert db.scalars(select(IdentityDocument)).all() == []  # deleted with the decision
        grant = db.scalars(select(AccessGrant)).one()
        assert (grant.basis, grant.scope, grant.relation, grant.patient_id) == (
            Basis.REMOTE,
            GrantScope.WINDOW,
            "parent",
            patient_id,
        )
        assert "sms.remote_approved" in set(db.scalars(select(Notification.template)))
        actions = set(db.scalars(select(AuditLog.action)))
        assert {
            "remote.submit",
            "remote.view",
            "remote.document_view",
            "remote.approve",
            "grant.create",
        } <= actions
    assert "Matei M." in public.get("/visits").text
    assert staff.get(f"/verify/{sub.id}/documents/{id_doc.id}").status_code == 404


def test_mismatch_is_refused_and_rejection_reaches_the_sender(
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    patient_id: uuid.UUID,
    verifier: tuple[TestClient, str],
) -> None:
    public = make_client()
    _register(public, db_factory)
    assert _send(public, birth_date="2016-04-12").status_code == 303  # type: ignore[attr-defined]
    sub = _submission(db_factory)
    staff, csrf = verifier
    r = staff.post(f"/verify/{sub.id}/approve", data={"csrf": csrf})
    assert r.status_code == 400  # date of birth differs from the hospital's
    r = staff.post(f"/verify/{sub.id}/reject", data={"csrf": csrf, "reason": "no"})
    assert r.status_code == 400
    r = staff.post(
        f"/verify/{sub.id}/reject",
        data={"csrf": csrf, "reason": "Date of birth does not match; send the birth certificate."},
        follow_redirects=False,
    )
    assert r.status_code == 303
    with db_factory() as db:
        assert db.scalars(select(IdentityDocument)).all() == []
        assert db.scalars(select(AccessGrant)).all() == []
    page = public.get("/access")
    assert "send the birth certificate" in page.text
    assert _send(public).status_code == 303  # type: ignore[attr-defined]  # may send again


def test_submission_rules(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], patient_id: uuid.UUID
) -> None:
    public = make_client()
    _register(public, db_factory)
    r = _send(public, relation="self")
    assert r.status_code == 400  # no remote own access for a minor (SPEC § 4.4)
    r = _send(public, files=[("id_card", ("id.jpg", JPEG, "image/jpeg"))])
    assert r.status_code == 400  # proof of the relationship missing
    r = _send(
        public,
        files=[
            ("id_card", ("id.exe", b"MZ\x90\x00" * 10, "image/jpeg")),
            ("proof", ("b.png", PNG, "image/png")),
        ],
    )
    assert r.status_code == 400  # not an image or PDF, whatever the browser says
    r = _send(public, relation="guardian")
    assert r.status_code == 400  # decision reference required
    assert _send(public).status_code == 303  # type: ignore[attr-defined]
    sub = _submission(db_factory)
    page = public.get("/access")
    r = public.post(f"/access/{sub.id}/withdraw", data={"csrf": csrf_of(page.text)}, follow_redirects=False)
    assert r.status_code == 303
    with db_factory() as db:
        assert db.scalars(select(IdentityDocument)).all() == []
        assert db.get(IdentitySubmission, sub.id).status == SubmissionStatus.WITHDRAWN  # type: ignore[union-attr]


def test_documents_need_the_key(settings: PortalSettings, db_factory: sessionmaker[Session]) -> None:
    with db_factory.begin() as db:
        r = Requester(display_name="A B", phone_e164=E164, locale="ro", active=True)
        db.add(r)
        db.flush()
        with pytest.raises(RuleViolation) as exc:
            remote.submit_access(
                db,
                requester=r,
                relation="parent",
                patient_key="P1",
                patient_name="C D",
                patient_birth_date=CHILD_BORN,
                decision_ref="",
                decision_until=None,
                note="",
                files=[remote.Upload("id_card", JPEG), remote.Upload("birth_certificate", PNG)],
                settings=settings.model_copy(update={"document_public_key": ""}),
                ip=None,
            )
        assert exc.value.code == "remote.unavailable"
    with pytest.raises(ValueError):
        open_document(PRIVATE, b"\x01" + bytes(80), "identity-document:x:y")


def test_lost_phone_recovery_by_documents(
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    verifier: tuple[TestClient, str],
) -> None:
    with db_factory.begin() as db:
        db.add(
            Requester(
                display_name="Andreea Marinescu",
                phone_e164="+40722124107",
                phone_verified_at=utcnow(),
                password_hash=hash_password("the forgotten old passphrase"),
                locale="ro",
                active=True,
            )
        )
    device = make_client()
    location = _phone_check(device, db_factory, PHONE, "recovery")
    assert location.endswith("/recover/documents")
    page = device.get(location)
    r = device.post(
        location,
        data={"csrf": csrf_of(page.text), "name": "Andreea Marinescu", "old_phone": "0722 124 107"},
        files=[("document", ("id.jpg", JPEG, "image/jpeg"))],
    )
    assert r.status_code == 200, r.text
    sub = _submission(db_factory)
    assert sub.kind == "recovery" and sub.requester_id is not None and sub.new_phone == E164

    staff, csrf = verifier
    assert (
        staff.post(f"/verify/{sub.id}/approve", data={"csrf": csrf}, follow_redirects=False).status_code
        == 303
    )
    sent = _deliver(db_factory).sent
    text = next(t for to, _subject, t in sent if to == E164 and "-" in t)
    code = re.search(r"([A-Z0-9]{4}(?:-[A-Z0-9]{4}){2})", text)
    assert code

    home = device.get("/")
    r = device.post(
        "/ticket",
        data={"csrf": csrf_of(home.text), **_cells(code.group(1).replace("-", ""))},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/recover")
    page = device.get("/recover")
    r = device.post(
        "/recover",
        data={
            "csrf": csrf_of(page.text),
            **_cells(_last_sms_code(db_factory)),
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/visits")
    with db_factory() as db:
        account = db.scalars(select(Requester)).one()
        assert account.phone_e164 == E164
        assert db.scalars(select(IdentityDocument)).all() == []
