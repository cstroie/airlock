"""Age, representation and release rules (SPEC § 4, § 5) as pure functions."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta

import pytest

from airlock.portal.access.policy import (
    age_on,
    birthday,
    grant_effective,
    local_date,
    may_create_grant,
    study_access,
)
from airlock.portal.models import (
    AccessGrant,
    Basis,
    GrantAccession,
    GrantScope,
    GrantStatus,
    Patient,
    Relation,
    ReportStatus,
    Restriction,
    Study,
)

TZ = "Europe/Bucharest"


def patient(born: date) -> Patient:
    return Patient(id=uuid.uuid4(), hospital_key="P1", display_name="Pacient Test", birth_date=born)


def test_leap_day_birthday_is_first_of_march_in_common_years() -> None:
    born = date(2008, 2, 29)
    assert birthday(born, 18) == date(2026, 3, 1)
    assert birthday(born, 16) == date(2024, 2, 29)
    assert age_on(born, date(2026, 2, 28)) == 17
    assert age_on(born, date(2026, 3, 1)) == 18


def test_local_date_uses_hospital_time() -> None:
    # 22:30 UTC on 31 Dec is already 1 Jan in Bucharest (UTC+2).
    assert local_date(datetime(2026, 12, 31, 22, 30, tzinfo=UTC), TZ) == date(2027, 1, 1)


@pytest.mark.parametrize(
    ("age_days_offset", "relation", "basis", "expected"),
    [
        # self, by age
        (("16", -1), Relation.SELF, Basis.DESK, "too_young_for_own_access"),
        (("16", 0), Relation.SELF, Basis.DESK, "ok"),
        (("16", 0), Relation.SELF, Basis.EID, "ok"),
        (("16", 0), Relation.SELF, Basis.TICKET, "minor_needs_desk_or_eid"),
        (("16", 0), Relation.SELF, Basis.REMOTE, "minor_needs_desk_or_eid"),
        (("18", 0), Relation.SELF, Basis.TICKET, "ok"),
        (("18", 0), Relation.SELF, Basis.REMOTE, "ok"),
        # representatives end at 18
        (("18", -1), Relation.PARENT, Basis.DESK, "ok"),
        (("18", -1), Relation.GUARDIAN, Basis.REMOTE, "ok"),
        (("18", -1), Relation.INSTITUTION, Basis.TICKET, "ok"),
        (("18", 0), Relation.PARENT, Basis.DESK, "patient_adult"),
        (("10", 0), Relation.PARENT, Basis.EID, "eid_is_own_access_only"),
    ],
)
def test_may_create_grant(
    age_days_offset: tuple[str, int], relation: Relation, basis: Basis, expected: str
) -> None:
    years, offset = int(age_days_offset[0]), age_days_offset[1]
    born = date(2010, 6, 15)
    today = birthday(born, years) + timedelta(days=offset)
    decision = may_create_grant(
        relation=relation, basis=basis, patient=patient(born), today=today, restricted=False
    )
    assert decision.reason == expected
    assert bool(decision) is (expected == "ok")


def test_restriction_denies_every_new_grant() -> None:
    p = patient(date(2015, 1, 1))
    d = may_create_grant(
        relation=Relation.PARENT, basis=Basis.DESK, patient=p, today=date(2026, 1, 1), restricted=True
    )
    assert not d and d.reason == "restricted"


def _grant(p: Patient, relation: Relation, requester: uuid.UUID, **kw: object) -> AccessGrant:
    g = AccessGrant(
        id=uuid.uuid4(),
        patient_id=p.id,
        requester_id=requester,
        relation=relation,
        basis=Basis.DESK,
        scope=kw.pop("scope", GrantScope.WINDOW),
        status=kw.pop("status", GrantStatus.ACTIVE),
        valid_from=kw.pop("valid_from", datetime(2020, 1, 1, tzinfo=UTC)),
        valid_until=kw.pop("valid_until", None),
    )
    for acc in kw.pop("accessions", []):  # type: ignore[attr-defined]
        g.accessions.append(GrantAccession(accession=acc))
    return g


def test_parent_access_ends_at_midnight_local_on_18th_birthday() -> None:
    p = patient(date(2008, 7, 1))
    g = _grant(p, Relation.PARENT, uuid.uuid4())
    before = datetime(2026, 6, 30, 20, 59, tzinfo=UTC)  # 23:59 local (UTC+3 in summer)
    after = datetime(2026, 6, 30, 21, 0, tzinfo=UTC)  # 00:00 local on the birthday
    assert grant_effective(g, p, [], now=before, tz=TZ)
    assert grant_effective(g, p, [], now=after, tz=TZ).reason == "patient_adult"
    own = _grant(p, Relation.SELF, uuid.uuid4())
    assert grant_effective(own, p, [], now=after, tz=TZ)


def test_grant_effective_status_validity_and_restriction() -> None:
    p = patient(date(2015, 1, 1))
    rid = uuid.uuid4()
    now = datetime(2026, 5, 1, tzinfo=UTC)
    assert (
        grant_effective(
            _grant(p, Relation.PARENT, rid, status=GrantStatus.SUSPENDED), p, [], now=now, tz=TZ
        ).reason
        == "grant_suspended"
    )
    assert (
        grant_effective(_grant(p, Relation.PARENT, rid, valid_until=now), p, [], now=now, tz=TZ).reason
        == "grant_expired"
    )
    assert (
        grant_effective(
            _grant(p, Relation.PARENT, rid, valid_from=now + timedelta(seconds=1)), p, [], now=now, tz=TZ
        ).reason
        == "grant_not_yet_valid"
    )
    other = patient(date(2015, 1, 1))
    assert (
        grant_effective(_grant(other, Relation.PARENT, rid), p, [], now=now, tz=TZ).reason == "wrong_patient"
    )
    active = Restriction(patient_id=p.id, requester_id=rid)
    lifted = Restriction(patient_id=p.id, requester_id=rid, lifted_at=now)
    unrelated = Restriction(patient_id=p.id, requester_id=uuid.uuid4())
    g = _grant(p, Relation.PARENT, rid)
    assert grant_effective(g, p, [lifted, unrelated], now=now, tz=TZ)
    assert grant_effective(g, p, [active], now=now, tz=TZ).reason == "restricted"


def _study(p: Patient, **kw: object) -> Study:
    return Study(
        id=uuid.uuid4(),
        patient_id=p.id,
        study_uid="1.2.3",
        accession=kw.pop("accession", "A1"),
        study_date=kw.pop("study_date", date(2026, 4, 1)),
        complete=kw.pop("complete", True),
        report_status=kw.pop("report_status", ReportStatus.FINAL),
        withdrawn_at=kw.pop("withdrawn_at", None),
    )


@pytest.mark.parametrize(
    ("study_kw", "flags", "expected"),
    [
        ({}, {}, (True, True, "ok")),
        ({"withdrawn_at": datetime(2026, 4, 2, tzinfo=UTC)}, {}, (False, False, "withdrawn")),
        ({}, {"held": True}, (False, False, "held")),
        ({"study_date": date(2021, 4, 30)}, {}, (True, False, "outside_window")),
        ({"study_date": date(2021, 4, 30)}, {"history_approved": True}, (True, True, "ok")),
        ({"study_date": date(2021, 5, 1)}, {}, (True, True, "ok")),
        ({"complete": False}, {}, (True, False, "incomplete")),
        ({"report_status": ReportStatus.PRELIMINARY}, {}, (True, False, "report_pending")),
        ({"report_status": ReportStatus.NONE}, {"exception": True}, (True, True, "released_without_report")),
    ],
)
def test_study_access(
    study_kw: dict[str, object], flags: dict[str, bool], expected: tuple[bool, bool, str]
) -> None:
    p = patient(date(2015, 1, 1))
    g = _grant(p, Relation.PARENT, uuid.uuid4())
    opts = {"held": False, "exception": False, "history_approved": False} | flags
    a = study_access(g, _study(p, **study_kw), today=date(2026, 5, 1), window_years=5, **opts)
    assert (a.listed, a.released, a.reason) == expected


def test_visit_scope_lists_only_its_accessions() -> None:
    p = patient(date(2015, 1, 1))
    g = _grant(p, Relation.PARENT, uuid.uuid4(), scope=GrantScope.VISIT, accessions=["A1"])
    common = {
        "held": False,
        "exception": False,
        "history_approved": False,
        "today": date(2026, 5, 1),
        "window_years": 5,
    }
    assert study_access(g, _study(p, accession="A1"), **common).released
    assert study_access(g, _study(p, accession="A2"), **common).reason == "outside_visit"
    assert study_access(g, _study(p, accession=None), **common).reason == "outside_visit"
