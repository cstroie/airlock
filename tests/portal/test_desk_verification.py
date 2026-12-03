# ruff: noqa: F811  (pytest fixtures imported from test_tickets)
"""M5a: full access verified at the desk (method D), grants ended at the desk, account
recovery through the desk, and account closure by the holder (SPEC § 4.1, 4.2)."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import date, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.portal.models import (
    AccessGrant,
    AccountRecovery,
    AuditLog,
    Basis,
    GrantScope,
    GrantStatus,
    Patient,
    RecoveryStatus,
    Requester,
    RequestStatus,
    RetrievalRequest,
    Ticket,
    WebSession,
)
from airlock.portal.services.codes import mask_phone
from airlock.shared.db import utcnow
from tests.portal.staff_support import csrf_of
from tests.portal.test_tickets import (  # noqa: F401  (fixtures)
    E164,
    PASSWORD,
    PHONE,
    World,
    _cells,
    _issue,
    _last_sms_code,
    _redeem_new_account,
    clock,
    world,
)

NEW_PHONE = "0733 555 010"
NEW_E164 = "+40733555010"
NEW_PASSWORD = "another quite long passphrase"


def _window(w: World, **overrides: object) -> tuple[int, str]:
    return _issue(w, **({"scope": "window", "accession": []} | overrides))


def _login(client: TestClient, factory: sessionmaker[Session], phone: str, password: str) -> int:
    page = client.get("/login")
    r = client.post(
        "/login",
        data={"csrf": csrf_of(page.text), "phone": phone, "password": password},
        follow_redirects=False,
    )
    if not r.headers.get("location", "").endswith("/login/sms"):
        return r.status_code
    page = client.get("/login/sms")
    r = client.post(
        "/login/sms",
        data={"csrf": csrf_of(page.text), **_cells(_last_sms_code(factory))},
        follow_redirects=False,
    )
    return r.status_code


def _grant(factory: sessionmaker[Session]) -> AccessGrant:
    with factory() as db:
        g = db.scalars(select(AccessGrant)).one()
        db.expunge(g)
        return g


# -- method D ------------------------------------------------------------------------------------------


def test_window_ticket_gives_full_access_with_basis_d(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    status, code = _window(world)
    assert status == 200 and code
    public = make_client()
    _redeem_new_account(public, db_factory, code)
    g = _grant(db_factory)
    assert (g.basis, g.scope, g.valid_until) == (Basis.DESK, GrantScope.WINDOW, None)
    visits = public.get("/visits").text
    assert "CT torace" in visits  # every study in the window, not only today's visit


def test_guardian_needs_the_decision_and_access_ends_with_it(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    status, _code = _window(world, relation="guardian")
    assert status == 400  # decision reference missing
    past = (utcnow() - timedelta(days=1)).date().isoformat()
    status, _code = _window(world, relation="guardian", decision_ref="Sentința 123/2026", valid_until=past)
    assert status == 400
    until = (utcnow() + timedelta(days=90)).date().isoformat()
    status, code = _window(world, relation="guardian", decision_ref="Sentința 123/2026", valid_until=until)
    assert status == 200
    with db_factory() as db:
        ticket = db.scalars(select(Ticket).where(Ticket.scope == "window")).one()
        assert ticket.decision_ref == "Sentința 123/2026" and ticket.valid_until is not None
    _redeem_new_account(make_client(), db_factory, code)
    g = _grant(db_factory)
    assert g.relation == "guardian" and g.valid_until is not None
    assert g.valid_until.date().isoformat() in (
        until,
        (date.fromisoformat(until) + timedelta(days=1)).isoformat(),
    )


def test_teen_gets_own_access_only_at_the_desk(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    with db_factory.begin() as db:
        patient = db.get(Patient, world.patient_id)
        assert patient is not None
        today = utcnow().date()
        patient.birth_date = today.replace(year=today.year - 16) - timedelta(days=10)
    status, _code = _issue(world, relation="self")
    assert status == 400  # a visit ticket is method T: not for minors
    status, code = _window(world, relation="self")
    assert status == 200
    _redeem_new_account(make_client(), db_factory, code)
    g = _grant(db_factory)
    assert (g.relation, g.basis) == ("self", Basis.DESK)


def test_desk_revokes_a_grant_with_a_reason(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _status, code = _window(world)
    public = make_client()
    _redeem_new_account(public, db_factory, code)
    g = _grant(db_factory)
    page = world.desk.get(f"/patients/{world.patient_id}")
    assert "Andreea Marinescu" in page.text and f"/accounts/{g.requester_id}" in page.text
    r = world.desk.post(f"/grants/{g.id}/revoke", data={"csrf": world.desk_csrf, "reason": "x"})
    assert r.status_code == 400
    r = world.desk.post(
        f"/grants/{g.id}/revoke",
        data={"csrf": world.desk_csrf, "reason": "relationship not confirmed"},
        follow_redirects=False,
    )
    assert r.status_code == 303 and _grant(db_factory).status == GrantStatus.REVOKED
    assert "CT torace" not in public.get("/visits").text


# -- recovery ------------------------------------------------------------------------------------------


def _recovery_code(w: World, account_id: object, phone: str = NEW_PHONE) -> tuple[int, str]:
    r = w.desk.post(
        f"/accounts/{account_id}/recovery",
        data={
            "csrf": w.desk_csrf,
            "phone": phone,
            "id_document": "id_card",
            "id_last4": "8812",
            "check_id": "1",
            "check_phone": "1",
        },
    )
    match = re.search(r'class="pt-code">(.*?)</div>', r.text, re.S)
    return r.status_code, re.sub(r"<br>|\s", "", match.group(1)) if match else ""


def test_recovery_at_the_desk_sets_a_new_phone_and_password(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _status, code = _issue(world)
    old_device = make_client()
    _redeem_new_account(old_device, db_factory, code)
    assert old_device.get("/visits").status_code == 200

    r = world.desk.get("/accounts", params={"phone": "0799 000 000"})
    assert r.status_code == 400
    r = world.desk.get("/accounts", params={"phone": PHONE}, follow_redirects=False)
    assert r.status_code == 303
    account_url = r.headers["location"]
    account_id = account_url.rstrip("/").split("/")[-1]
    page = world.desk.get(account_url)
    assert "Andreea Marinescu" in page.text and "Matei Marinescu" in page.text

    status, first = _recovery_code(world, account_id)
    assert status == 200 and first
    status, rcode = _recovery_code(world, account_id)  # a second code revokes the first
    assert status == 200
    with db_factory() as db:
        assert sorted(r.status for r in db.scalars(select(AccountRecovery))) == ["issued", "revoked"]

    device = make_client()
    home = device.get("/")
    r = device.post("/ticket", data={"csrf": csrf_of(home.text), **_cells(first)})
    assert r.status_code == 400  # revoked: same answer as an unknown code
    r = device.post("/ticket", data={"csrf": csrf_of(home.text), **_cells(rcode)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/recover")
    sms = _last_sms_code(db_factory)
    page = device.get("/recover")
    assert mask_phone(NEW_E164) in page.text
    r = device.post(
        "/recover",
        data={"csrf": csrf_of(page.text), **_cells(sms), "password": "short", "confirm": "short"},
    )
    assert r.status_code == 400  # the weak password does not use up the SMS code
    r = device.post(
        "/recover",
        data={"csrf": csrf_of(page.text), **_cells(sms), "password": NEW_PASSWORD, "confirm": NEW_PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/visits")
    assert device.get("/visits").status_code == 200
    assert old_device.get("/visits", follow_redirects=False).status_code in (303, 401)  # signed out

    with db_factory() as db:
        account = db.scalars(select(Requester)).one()
        assert account.phone_e164 == NEW_E164
        assert db.scalars(select(AccountRecovery.status)).all().count(RecoveryStatus.USED) == 1
        actions = set(db.scalars(select(AuditLog.action)))
        assert {"recovery.issue", "account.recover", "account.view"} <= actions
        assert db.scalars(select(AccessGrant)).one().status == GrantStatus.ACTIVE  # grants unchanged

    assert _login(make_client(), db_factory, PHONE, PASSWORD) != 303  # old phone and password are gone
    assert _login(make_client(), db_factory, NEW_PHONE, NEW_PASSWORD) == 303


def test_recovery_phone_must_be_free(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _status, code = _issue(world)
    _redeem_new_account(make_client(), db_factory, code)
    with db_factory.begin() as db:
        db.add(Requester(display_name="Other Person", phone_e164=NEW_E164, locale="ro", active=True))
        account = db.scalars(select(Requester).where(Requester.phone_e164 == E164)).one()
        account_id = account.id
    status, rcode = _recovery_code(world, account_id)
    assert status == 400 and not rcode


# -- the holder's account page -------------------------------------------------------------------------


def test_password_change_and_closure(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    _status, code = _window(world)
    public = make_client()
    _redeem_new_account(public, db_factory, code)
    with db_factory.begin() as db:
        account = db.scalars(select(Requester)).one()
        db.add(
            RetrievalRequest(
                channel="online",
                requester_id=account.id,
                patient_id=world.patient_id,
                wants_preview=True,
                wants_pack=False,
                variant="original",
                with_viewer=False,
                wants_iso=False,
                status=RequestStatus.PENDING,
                received_at=utcnow(),
                due_at=utcnow() + timedelta(days=30),
            )
        )

    page = public.get("/account")
    assert page.status_code == 200 and "Andreea Marinescu" in page.text
    csrf = csrf_of(page.text)
    r = public.post(
        "/account/password",
        data={
            "csrf": csrf,
            "current": "wrong password here",
            "password": NEW_PASSWORD,
            "confirm": NEW_PASSWORD,
        },
    )
    assert r.status_code == 401
    r = public.post(
        "/account/password",
        data={"csrf": csrf, "current": PASSWORD, "password": NEW_PASSWORD, "confirm": NEW_PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303
    page = public.get("/account")
    assert page.status_code == 200  # still signed in on this device

    csrf = csrf_of(page.text)
    r = public.post("/account/close", data={"csrf": csrf, "password": NEW_PASSWORD})
    assert r.status_code == 400  # not confirmed
    r = public.post("/account/close", data={"csrf": csrf, "password": NEW_PASSWORD, "understood": "1"})
    assert r.status_code == 200
    assert public.get("/visits", follow_redirects=False).status_code in (303, 401)
    with db_factory() as db:
        account = db.scalars(select(Requester)).one()
        assert not account.active and account.closed_at is not None
        assert account.phone_e164 is None and account.password_hash is None and account.email is None
        assert account.display_name == "Andreea Marinescu"  # kept on decisions and audit entries
        assert all(g.status == GrantStatus.REVOKED for g in db.scalars(select(AccessGrant)))
        assert db.scalars(select(RetrievalRequest.status)).one() == RequestStatus.CANCELLED
        assert db.scalars(select(WebSession).where(WebSession.subject_id == account.id)).all() == []
        assert "account.close" in set(db.scalars(select(AuditLog.action)))

    # The phone is free again: a new ticket makes a new account.
    _status, code = _issue(world)
    _redeem_new_account(make_client(), db_factory, code)
    with db_factory() as db:
        assert len(db.scalars(select(Requester)).all()) == 2
