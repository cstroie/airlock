"""Restrictions: placing suspends the person's grants; lifting needs a second person and a
fresh second-factor code; approval restores exactly the grants it suspended."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import date

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal import audit
from airlock.portal.models import (
    AccessGrant,
    Basis,
    GrantScope,
    GrantStatus,
    Patient,
    Relation,
    Requester,
    Restriction,
    Role,
)
from airlock.portal.services import restrictions, staff_accounts
from airlock.portal.services.errors import RuleViolation
from tests.portal.staff_support import Clock, login, make_staff


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def _family(factory: sessionmaker[Session]) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    """Patient with two parents holding grants. Returns (patient, father, mother, father's grant)."""
    with factory.begin() as db:
        p = Patient(hospital_key="H-100", display_name="Copil Test", birth_date=date(2016, 3, 3))
        father = Requester(display_name="Tată Test")
        mother = Requester(display_name="Mamă Test")
        db.add_all([p, father, mother])
        db.flush()
        g1 = AccessGrant(
            patient_id=p.id,
            requester_id=father.id,
            relation=Relation.PARENT,
            basis=Basis.DESK,
            scope=GrantScope.WINDOW,
            status=GrantStatus.ACTIVE,
        )
        g2 = AccessGrant(
            patient_id=p.id,
            requester_id=mother.id,
            relation=Relation.PARENT,
            basis=Basis.DESK,
            scope=GrantScope.WINDOW,
            status=GrantStatus.ACTIVE,
        )
        db.add_all([g1, g2])
        db.flush()
        return p.id, father.id, mother.id, g1.id


def test_service_dual_control(db_factory: sessionmaker[Session]) -> None:
    patient_id, father, mother, g1 = _family(db_factory)
    desk, head, other = (make_staff(db_factory, n, [Role.FRONT_DESK])[0].id for n in ("d", "h", "o"))
    with db_factory.begin() as db:
        p = db.get(Patient, patient_id)
        assert p is not None
        with pytest.raises(RuleViolation, match=r"restriction.fields_required"):
            restrictions.place(
                db,
                patient=p,
                person_name="Tată",
                person_relation="parent",
                requester_id=father,
                reason=" ",
                document_ref="x",
                staff_id=desk,
            )
        r = restrictions.place(
            db,
            patient=p,
            person_name="Tată Test",
            person_relation="parent",
            requester_id=father,
            reason="Ordin de protecție",
            document_ref="OP 12/2026",
            staff_id=desk,
        )
        rid = r.id
    with db_factory.begin() as db:
        statuses = {g.requester_id: g.status for g in db.scalars(select(AccessGrant))}
        assert statuses == {father: GrantStatus.SUSPENDED, mother: GrantStatus.ACTIVE}
        r = db.get(Restriction, rid)
        assert r is not None
        with pytest.raises(RuleViolation, match=r"restriction.no_lift_request"):
            restrictions.approve_lift(db, r, staff_id=head)
        restrictions.request_lift(db, r, reason="Hotărâre revocată", staff_id=desk)
        with pytest.raises(RuleViolation, match=r"restriction.lift_already_requested"):
            restrictions.request_lift(db, r, reason="again", staff_id=desk)
        with pytest.raises(RuleViolation, match=r"restriction.same_person"):
            restrictions.approve_lift(db, r, staff_id=desk)
        assert restrictions.approve_lift(db, r, staff_id=head) == 1
        with pytest.raises(RuleViolation, match=r"restriction.already_lifted"):
            restrictions.approve_lift(db, r, staff_id=other)
    with db_factory() as db:
        g = db.get(AccessGrant, g1)
        assert g is not None and g.status == GrantStatus.ACTIVE and g.suspended_by is None
        assert audit.verify(db).ok


def test_revoked_grant_is_not_revived_by_lift(db_factory: sessionmaker[Session]) -> None:
    patient_id, father, _m, g1 = _family(db_factory)
    a, b, c = (make_staff(db_factory, n, [Role.FRONT_DESK])[0].id for n in ("a", "b", "c"))
    with db_factory.begin() as db:
        p = db.get(Patient, patient_id)
        assert p is not None
        r = restrictions.place(
            db,
            patient=p,
            person_name="T",
            person_relation="parent",
            requester_id=father,
            reason="r",
            document_ref="d",
            staff_id=a,
        )
        g = db.get(AccessGrant, g1)
        assert g is not None
        g.status = GrantStatus.REVOKED  # revoked meanwhile, for another reason
        restrictions.request_lift(db, r, reason="x", staff_id=b)
        assert restrictions.approve_lift(db, r, staff_id=c) == 0
        assert g.status == GrantStatus.REVOKED


def test_web_dual_control(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    patient_id, father, _mother, g1 = _family(db_factory)
    _d, desk_secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    _h, head_secret = make_staff(db_factory, "head", [Role.HEAD])
    _b, both_secret = make_staff(db_factory, "both", [Role.FRONT_DESK, Role.HEAD])

    desk = make_client(vhost=Vhost.STAFF)
    csrf = login(desk, "desk", desk_secret, clock)
    page = desk.get(f"/patients/{patient_id}")
    assert page.status_code == 200 and "Tată Test" in page.text
    r = desk.post(
        f"/patients/{patient_id}/restrictions",
        follow_redirects=False,
        data={
            "csrf": csrf,
            "person_name": "Tată Test",
            "person_relation": "tată",
            "reason": "Ordin",
            "document_ref": "OP 1/2026",
            "requester_id": str(father),
        },
    )
    assert r.status_code == 303
    # An account that holds no grant for this patient cannot be named.
    bad = desk.post(
        f"/patients/{patient_id}/restrictions",
        data={
            "csrf": csrf,
            "person_name": "X",
            "person_relation": "x",
            "reason": "r",
            "document_ref": "d",
            "requester_id": str(uuid.uuid4()),
        },
    )
    assert bad.status_code == 400

    with db_factory() as db:
        restriction = db.scalars(select(Restriction)).one()
        g = db.get(AccessGrant, g1)
        assert g is not None and g.status == GrantStatus.SUSPENDED and g.suspended_by == restriction.id
    rid = restriction.id

    # front_desk may request but not approve.
    assert (
        desk.post(
            f"/restrictions/{rid}/lift-request",
            data={"csrf": csrf, "reason": "Revocat"},
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert (
        desk.post(f"/restrictions/{rid}/lift-approve", data={"csrf": csrf, "code": "123456"}).status_code
        == 403
    )

    # A person holding both roles who requested cannot approve their own request.
    both = make_client(vhost=Vhost.STAFF)
    both_csrf = login(both, "both", both_secret, clock)
    with db_factory.begin() as db:
        r2 = db.get(Restriction, rid)
        assert r2 is not None
        both_id = staff_accounts.by_username(db, "both")
        assert both_id is not None
        r2.lift_requested_by = both_id.id
    r = both.post(
        f"/restrictions/{rid}/lift-approve",
        data={"csrf": both_csrf, "code": clock.code(both_secret)},
        follow_redirects=False,
    )
    assert r.headers["location"].endswith("error=restriction.same_person")

    head = make_client(vhost=Vhost.STAFF)
    head_csrf = login(head, "head", head_secret, clock)
    queue = head.get("/restrictions")
    assert "Copil Test" in queue.text
    # Approval needs a fresh code: a wrong one changes nothing.
    r = head.post(
        f"/restrictions/{rid}/lift-approve",
        data={"csrf": head_csrf, "code": "000000"},
        follow_redirects=False,
    )
    assert r.headers["location"].endswith("error=staff.totp.invalid")
    r = head.post(
        f"/restrictions/{rid}/lift-approve",
        data={"csrf": head_csrf, "code": clock.code(head_secret)},
        follow_redirects=False,
    )
    assert r.status_code == 303 and "error" not in r.headers["location"]

    with db_factory() as db:
        lifted = db.get(Restriction, rid)
        g = db.get(AccessGrant, g1)
        assert lifted is not None and lifted.lifted_at is not None
        assert g is not None and g.status == GrantStatus.ACTIVE
        assert audit.verify(db).ok
