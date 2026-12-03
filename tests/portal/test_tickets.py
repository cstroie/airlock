"""Tickets end to end (ROADMAP M3 exit): at the radiology desk a verified parent receives a
ticket and sees that visit on the portal. Plus the abuse controls around it."""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal import notify
from airlock.portal.app import create_app
from airlock.portal.crypto import hash_password
from airlock.portal.models import (
    AccessGrant,
    AuditLog,
    Basis,
    GrantScope,
    Notification,
    NotificationStatus,
    Patient,
    Requester,
    Restriction,
    Role,
    Study,
    Ticket,
    TicketStatus,
)
from airlock.portal.services import staff_accounts
from airlock.shared.db import utcnow
from tests.portal.staff_support import Clock, csrf_of, login, make_staff

PHONE = "0722 124 107"
E164 = "+40722124107"
PASSWORD = "a long enough parent passphrase"


@dataclass
class World:
    patient_id: uuid.UUID
    desk: TestClient
    desk_csrf: str


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def _patient(factory: sessionmaker[Session], *, born: date = date(2016, 4, 11)) -> uuid.UUID:
    with factory.begin() as db:
        p = Patient(hospital_key="P0048213", display_name="Matei Marinescu", birth_date=born)
        db.add(p)
        db.flush()
        today = utcnow().date()
        db.add_all(
            [
                Study(
                    patient_id=p.id,
                    study_uid="1.2.3.1",
                    accession="A26-118734",
                    study_date=today,
                    modality="MR",
                    description="RM genunchi drept",
                    complete=True,
                    report_status="none",
                ),
                Study(
                    patient_id=p.id,
                    study_uid="1.2.3.2",
                    accession="A26-118701",
                    study_date=today,
                    modality="DX",
                    description="Rx genunchi drept",
                    complete=True,
                    report_status="final",
                ),
                Study(
                    patient_id=p.id,
                    study_uid="1.2.3.3",
                    accession="A25-000111",
                    study_date=today - timedelta(days=200),
                    modality="CT",
                    description="CT torace",
                    complete=True,
                    report_status="final",
                ),
            ]
        )
        return p.id


@pytest.fixture
def world(make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock) -> World:
    patient_id = _patient(db_factory)
    _staff, secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    desk = make_client(vhost=Vhost.STAFF)
    return World(patient_id, desk, login(desk, "desk", secret, clock))


def _issue(w: World, **overrides: object) -> tuple[int, str]:
    data: dict[str, object] = {
        "csrf": w.desk_csrf,
        "receiver_name": "Andreea Marinescu",
        "relation": "parent",
        "id_document": "id_card",
        "id_last4": "8812",
        "phone": PHONE,
        "locale": "ro",
        "desk": "radiology",
        "paper": "80mm",
        "accession": ["A26-118734", "A26-118701"],
        "check_id": "1",
        "check_relation": "1",
        "check_restriction": "1",
        "check_phone": "1",
    } | overrides
    r = w.desk.post(f"/patients/{w.patient_id}/tickets", data=data)
    match = re.search(r'class="pt-code">(.*?)</div>', r.text, re.S)
    code = re.sub(r"<br>|\s", "", match.group(1)) if match else ""
    return r.status_code, code


def _cells(code: str) -> dict[str, list[str]]:
    return {"code[]": list(code)}


def _deliver(factory: sessionmaker[Session]) -> notify.ConsoleBackend:
    backend = notify.ConsoleBackend()
    notify.deliver_once(factory, {notify.SMS: backend, notify.EMAIL: backend}, public_origin="https://x")
    return backend


def _last_sms_code(factory: sessionmaker[Session]) -> str:
    sent = _deliver(factory).sent
    assert sent, "no SMS sent"
    found = re.search(r"\b(\d{6})\b", sent[-1][2])
    assert found
    return found.group(1)


def _start(public: TestClient, code: str) -> TestClient:
    home = public.get("/")
    r = public.post("/ticket", data={"csrf": csrf_of(home.text), **_cells(code)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/ticket/sms"), r.text
    return public


def _confirm_sms(public: TestClient, sms: str) -> None:
    page = public.get("/ticket/sms")
    r = public.post("/ticket/sms", data={"csrf": csrf_of(page.text), **_cells(sms)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/ticket/account"), r.text


def _redeem_new_account(
    public: TestClient, factory: sessionmaker[Session], code: str, email: str = ""
) -> None:
    _start(public, code)
    _confirm_sms(public, _last_sms_code(factory))
    page = public.get("/ticket/account")
    assert "Andreea Marinescu" in page.text  # name prefilled from the desk record
    r = public.post(
        "/ticket/account",
        data={
            "csrf": csrf_of(page.text),
            "name": "Andreea Marinescu",
            "email": email,
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/visits"), r.text


# -- the exit criterion -------------------------------------------------------------------------


def test_parent_receives_ticket_and_sees_the_visit(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    status, code = _issue(world)
    assert status == 200 and len(code) == 12
    public = make_client()
    _redeem_new_account(public, db_factory, code)

    visits = public.get("/visits")
    assert visits.status_code == 200
    assert "Matei M." in visits.text and "Matei Marinescu" not in visits.text  # short name only
    assert "RM genunchi drept" in visits.text and "Rx genunchi drept" in visits.text
    assert "CT torace" not in visits.text  # not on this ticket
    assert "Raport în lucru" in visits.text  # MR: no report yet
    assert "Disponibilă" in visits.text  # DX: final report

    with db_factory() as db:
        ticket = db.scalars(select(Ticket)).one()
        assert ticket.status == TicketStatus.REDEEMED
        assert ticket.code_hash != code and code not in ticket.code_hash
        grant = db.get(AccessGrant, ticket.grant_id)
        assert grant is not None
        assert (grant.basis, grant.scope, grant.relation) == (Basis.TICKET, GrantScope.VISIT, "parent")
        assert grant.accession_set == {"A26-118734", "A26-118701"}
        requester = db.get(Requester, grant.requester_id)
        assert requester is not None and requester.phone_e164 == E164 and requester.phone_verified_at
        actions = set(db.scalars(select(AuditLog.action)))
        assert {
            "ticket.issue",
            "ticket.redeem",
            "grant.create",
            "account.create",
            "requester.login",
        } <= actions
        sms = db.scalars(select(Notification).where(Notification.channel == "sms")).all()
        assert sms and all(n.params == {} for n in sms)  # the code does not outlive delivery

    # The ticket is single use.
    other = make_client()
    home = other.get("/")
    r = other.post("/ticket", data={"csrf": csrf_of(home.text), **_cells(code)})
    assert r.status_code == 400


def test_login_with_phone_password_and_sms(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _status, code = _issue(world)
    _redeem_new_account(make_client(), db_factory, code)

    public = make_client()
    assert public.get("/visits", follow_redirects=False).headers["location"].endswith("/login")
    page = public.get("/login")
    bad = public.post(
        "/login", data={"csrf": csrf_of(page.text), "phone": PHONE, "password": "wrong password!"}
    )
    assert bad.status_code == 401
    unknown = public.post(
        "/login", data={"csrf": csrf_of(page.text), "phone": "0733 000 000", "password": PASSWORD}
    )
    assert unknown.status_code == 401 and unknown.text.count("alert") == bad.text.count("alert")
    r = public.post(
        "/login",
        data={"csrf": csrf_of(page.text), "phone": PHONE, "password": PASSWORD},
        follow_redirects=False,
    )
    assert r.headers["location"].endswith("/login/sms")
    assert public.get("/visits", follow_redirects=False).status_code == 303  # second factor pending
    sms = _last_sms_code(db_factory)
    page = public.get("/login/sms")
    wrong = public.post(
        "/login/sms", data={"csrf": csrf_of(page.text), **_cells("000000" if sms != "000000" else "111111")}
    )
    assert wrong.status_code == 401
    r = public.post("/login/sms", data={"csrf": csrf_of(page.text), **_cells(sms)}, follow_redirects=False)
    assert r.headers["location"].endswith("/visits")
    visits = public.get("/visits")
    assert "RM genunchi drept" in visits.text
    r = public.post("/logout", data={"csrf": csrf_of(visits.text)}, follow_redirects=False)
    assert r.status_code == 303
    assert public.get("/visits", follow_redirects=False).status_code == 303


def test_second_ticket_joins_the_existing_account_with_its_password(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _s, first = _issue(world)
    _redeem_new_account(make_client(), db_factory, first)
    _s, second = _issue(world, accession=["A25-000111"])

    public = _start(make_client(), second)
    _confirm_sms(public, _last_sms_code(db_factory))
    page = public.get("/ticket/account")
    assert 'name="confirm"' not in page.text  # password of the existing account only
    bad = public.post("/ticket/account", data={"csrf": csrf_of(page.text), "password": "not the password"})
    assert bad.status_code == 401
    r = public.post(
        "/ticket/account", data={"csrf": csrf_of(page.text), "password": PASSWORD}, follow_redirects=False
    )
    assert r.headers["location"].endswith("/visits")
    assert "CT torace" in public.get("/visits").text
    with db_factory() as db:
        assert len(db.scalars(select(Requester)).all()) == 1
        assert len(db.scalars(select(AccessGrant)).all()) == 2


# -- desk rules -----------------------------------------------------------------------------------


def test_ticket_prints_in_its_own_language(world: World) -> None:
    r = world.desk.post(
        f"/patients/{world.patient_id}/tickets",
        data={
            "csrf": world.desk_csrf,
            "receiver_name": "Kovács Anna",
            "relation": "parent",
            "id_document": "passport",
            "id_last4": "ab12",
            "phone": PHONE,
            "locale": "hu",
            "desk": "orthopedics",
            "paper": "a5",
            "accession": ["A26-118734"],
            "check_id": "1",
            "check_relation": "1",
            "check_restriction": "1",
            "check_phone": "1",
        },
    )
    assert r.status_code == 200
    assert "printticket--a5" in r.text and "Tartsa meg a jegyet" in r.text and "Ortopédia" in r.text
    assert "Tichet emis" in r.text  # the desk's own screen stays in the desk's language
    assert 'src="data:image/svg+xml' in r.text  # QR inline, no request leaves the page


def test_desk_needs_every_check_and_a_mobile_number(world: World) -> None:
    status, code = _issue(world, check_phone="")
    assert status == 400 and not code
    status, _ = _issue(world, phone="021 345 6789")
    assert status == 400
    status, _ = _issue(world, accession=[])
    assert status == 400
    status, _ = _issue(world, accession=["NOT-THIS-PATIENT"])
    assert status == 400


def test_no_parent_ticket_for_an_adult_patient(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    patient_id = _patient(db_factory, born=date(2000, 1, 1))
    _staff, secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    desk = make_client(vhost=Vhost.STAFF)
    w = World(patient_id, desk, login(desk, "desk", secret, clock))
    status, _ = _issue(w)
    assert status == 400
    status, code = _issue(w, relation="self")
    assert status == 200 and code


def test_restricted_account_gets_no_ticket(world: World, db_factory: sessionmaker[Session]) -> None:
    with db_factory.begin() as db:
        father = Requester(
            display_name="Radu Marinescu", phone_e164=E164, password_hash=hash_password(PASSWORD)
        )
        db.add(father)
        db.flush()
        staff_id = db.execute(select(AuditLog.actor_id).where(AuditLog.action == "staff.login")).scalar()
        db.add(
            Restriction(
                patient_id=world.patient_id,
                requester_id=father.id,
                person_name="Radu Marinescu",
                person_relation="tată",
                reason="Ordin de protecție",
                document_ref="OP 1/2026",
                created_by=uuid.UUID(str(staff_id)),
            )
        )
    page = world.desk.get(f"/patients/{world.patient_id}/tickets/new")
    assert "Radu Marinescu" in page.text  # the desk sees the restriction before issuing
    status, code = _issue(world)
    assert status == 400 and not code


def test_staff_without_ticket_permission_cannot_issue(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    patient_id = _patient(db_factory)
    _staff, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    rad = make_client(vhost=Vhost.STAFF)
    csrf = login(rad, "rad", secret, clock)
    assert rad.get(f"/patients/{patient_id}/tickets/new").status_code == 403
    assert rad.post(f"/patients/{patient_id}/tickets", data={"csrf": csrf}).status_code == 403


def test_revoked_ticket_cannot_be_redeemed(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _s, code = _issue(world)
    with db_factory() as db:
        ticket_id = db.scalars(select(Ticket.id)).one()
    r = world.desk.post(
        f"/tickets/{ticket_id}/revoke", data={"csrf": world.desk_csrf}, follow_redirects=False
    )
    assert r.status_code == 303
    public = make_client()
    home = public.get("/")
    assert public.post("/ticket", data={"csrf": csrf_of(home.text), **_cells(code)}).status_code == 400


# -- public abuse controls ------------------------------------------------------------------------------


def test_wrong_sms_codes_lock_the_ticket(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _s, code = _issue(world)
    public = _start(make_client(), code)
    real = _last_sms_code(db_factory)
    wrong = "000000" if real != "000000" else "111111"
    for _ in range(4):
        page = public.get("/ticket/sms")
        assert (
            public.post("/ticket/sms", data={"csrf": csrf_of(page.text), **_cells(wrong)}).status_code == 400
        )
    page = public.get("/ticket/sms")
    last = public.post("/ticket/sms", data={"csrf": csrf_of(page.text), **_cells(wrong)})
    assert last.status_code == 400 and "blocat" in last.text
    with db_factory() as db:
        assert db.scalars(select(Ticket.status)).one() == TicketStatus.LOCKED


def test_honeypot_and_proof_of_work(
    world: World, settings: PortalSettings, db_factory: sessionmaker[Session]
) -> None:
    _s, code = _issue(world)
    hard = TestClient(create_app(Vhost.PUBLIC, settings.model_copy(update={"pow_bits": 8}), db=db_factory))
    home = hard.get("/")
    challenge = re.search(r'name="pow" value="([^"]+)"', home.text)
    assert challenge and challenge.group(1)
    no_work = hard.post("/ticket", data={"csrf": csrf_of(home.text), **_cells(code)})
    assert no_work.status_code == 400

    import hashlib
    import itertools

    from airlock.portal.services.codes import leading_zero_bits

    home = hard.get("/")
    pow_value = re.search(r'name="pow" value="([^"]+)"', home.text).group(1)  # type: ignore[union-attr]
    nonce = next(
        format(i, "x")
        for i in itertools.count()
        if leading_zero_bits(hashlib.sha256(f"{pow_value}:{format(i, 'x')}".encode()).digest()) >= 8
    )
    data = {"csrf": csrf_of(home.text), "pow": pow_value, "pow_nonce": nonce, **_cells(code)}
    trap = hard.post("/ticket", data=data | {"website": "http://spam"})
    assert trap.status_code == 400  # honeypot filled (and the challenge is now spent)
    replay = hard.post("/ticket", data=data)
    assert replay.status_code == 400  # one challenge, one use
    home = hard.get("/")
    pow_value = re.search(r'name="pow" value="([^"]+)"', home.text).group(1)  # type: ignore[union-attr]
    nonce = next(
        format(i, "x")
        for i in itertools.count()
        if leading_zero_bits(hashlib.sha256(f"{pow_value}:{format(i, 'x')}".encode()).digest()) >= 8
    )
    ok = hard.post(
        "/ticket",
        data={"csrf": csrf_of(home.text), "pow": pow_value, "pow_nonce": nonce, **_cells(code)},
        follow_redirects=False,
    )
    assert ok.status_code == 303


def test_ticket_guessing_is_rate_limited_per_ip(world: World, make_client: Callable[..., TestClient]) -> None:
    public = make_client()
    statuses = []
    for _ in range(11):
        home = public.get("/")
        statuses.append(
            public.post("/ticket", data={"csrf": csrf_of(home.text), **_cells("ABCDEFGHJKLM")}).status_code
        )
    assert statuses[:10] == [400] * 10 and statuses[10] == 429


def test_sms_budget_and_per_ticket_limit(
    world: World,
    settings: PortalSettings,
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
) -> None:
    _s, code = _issue(world)
    public = _start(make_client(), code)
    # Resend is refused within a minute of the last code; then per-ticket limits apply.
    page = public.get("/ticket/sms")
    public.post("/ticket/sms/resend", data={"csrf": csrf_of(page.text)})
    with db_factory() as db:
        assert db.query(Notification).count() == 1

    broke = TestClient(
        create_app(Vhost.PUBLIC, settings.model_copy(update={"sms_daily_budget": 1}), db=db_factory)
    )
    _s, code2 = _issue(world, accession=["A25-000111"])
    home = broke.get("/")
    r = broke.post("/ticket", data={"csrf": csrf_of(home.text), **_cells(code2)})
    assert r.status_code == 429 and "indisponibil" in r.text


def test_expired_sms_is_not_sent(db_factory: sessionmaker[Session]) -> None:
    with db_factory.begin() as db:
        n = notify.queue(
            db,
            channel=notify.SMS,
            recipient=E164,
            template="sms.code",
            locale="ro",
            params={"code": "123456", "minutes": 10},
            ttl=timedelta(minutes=10),
        )
        n.expires_at = utcnow() - timedelta(seconds=1)
    backend = notify.ConsoleBackend()
    notify.deliver_once(db_factory, {notify.SMS: backend})
    assert backend.sent == []
    with db_factory() as db:
        row = db.scalars(select(Notification)).one()
        assert row.status == NotificationStatus.FAILED and row.params == {}


def test_temporary_failure_is_retried_later(db_factory: sessionmaker[Session]) -> None:
    class Flaky:
        calls = 0

        def send(self, recipient: str, subject: str, body: str) -> None:
            Flaky.calls += 1
            raise notify.DeliveryError("gateway 503")

    with db_factory.begin() as db:
        notify.queue(
            db,
            channel=notify.SMS,
            recipient=E164,
            template="sms.code",
            locale="en",
            params={"code": "123456", "minutes": 10},
        )
    notify.deliver_once(db_factory, {notify.SMS: Flaky()})
    notify.deliver_once(db_factory, {notify.SMS: Flaky()})  # not due yet
    assert Flaky.calls == 1
    with db_factory() as db:
        row = db.scalars(select(Notification)).one()
        assert row.status == NotificationStatus.QUEUED and row.attempts == 1 and row.send_after > utcnow()


def test_sms_text_has_no_patient_data_and_follows_language() -> None:
    _subject, ro = notify.render_text("sms.code", "ro", {"code": "123456", "minutes": 10})
    _subject, hu = notify.render_text("sms.code", "hu", {"code": "123456", "minutes": 10})
    assert "123456" in ro and "123456" in hu and ro != hu
    assert ro.isascii() and hu.isascii()  # one GSM-7 segment, no Unicode surcharge
    assert len(ro) <= 160 and len(hu) <= 160


def test_email_is_verified_by_link(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _s, code = _issue(world)
    public = make_client()
    _redeem_new_account(public, db_factory, code, email="andreea@example.org")
    assert "Confirmați adresa" in public.get("/visits").text
    sent = _deliver(db_factory).sent
    mail = next(m for m in sent if m[0] == "andreea@example.org")
    path = re.search(r"https://x(/email/verify\?t=[\w-]+)", mail[2])
    assert path
    assert public.get(path.group(1)).status_code == 200
    assert public.get(path.group(1)).status_code == 400  # single use
    with db_factory() as db:
        assert db.scalars(select(Requester.email_verified_at)).one() is not None
