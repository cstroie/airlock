# ruff: noqa: F811  (pytest fixtures imported from test_sync_e2e)
"""Staff find a patient by Hipocrate id, CNP or name (SPEC D94): the staff form, the
``patient.search`` job on the real bridge worker against the HippoBridge fake, the
candidates page, and loading the chosen patient."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import date
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.worker import Worker
from airlock.config import Vhost
from airlock.portal.models import AuditLog, Patient, PatientKey, PatientSearch, Role, Study
from airlock.portal.services import staff_accounts
from airlock.staging.synthetic import make_cnp
from tests.bridge.fake_pacs import FakePacs, synthetic_study
from tests.bridge.test_sync_e2e import Clock as BridgeClock
from tests.bridge.test_sync_e2e import pacs, world  # noqa: F401  (fixtures)
from tests.portal.staff_support import Clock, csrf_of, login, make_staff

CNP = "5160411400129"  # Matei Marinescu in test_sync_e2e (PATIENT_ID)


@pytest.fixture
def desk(
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[TestClient, str]:
    clock = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", clock)
    _s, secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    client = make_client(vhost=Vhost.STAFF)
    return client, login(client, "desk", secret, clock)


def _search(desk: tuple[TestClient, str], worker: Worker, query: str) -> str:
    client, csrf = desk
    r = client.post("/patients/search", data={"csrf": csrf, "query": query}, follow_redirects=False)
    assert r.status_code == 303, r.text
    page = r.headers["location"]
    assert query not in page  # the query is never in a URL
    for _ in range(5):
        if not worker.run_once():
            break
    return client.get(page).text


def test_search_by_cnp_and_by_name(
    world: tuple[Worker, Any, BridgeClock], desk: tuple[TestClient, str], db_factory: sessionmaker[Session]
) -> None:
    catalog_worker, hippo, _clock = world
    worker = Worker(catalog_worker.ctx, heartbeat_seconds=0.05)  # every handler
    hippo.set_cnp("P0048213", CNP)
    hippo.add_patient("P0048999", "Marinescu", "Ana", "2019-02-03", "female")

    html = _search(desk, worker, CNP)
    assert "P0048213" in html and "Matei Marinescu" in html and CNP not in html
    assert "P0048999" not in html

    html = _search(desk, worker, "marinescu")  # two patients: both offered
    assert "P0048213" in html and "P0048999" in html

    with db_factory() as db:
        searches = list(db.scalars(select(PatientSearch)))
        assert len(searches) == 2 and all(s.query_enc is None for s in searches)  # erased at the answer
        details = " ".join(str(a.details) + str(a.subject_id) for a in db.scalars(select(AuditLog)))
        assert CNP not in details and "marinescu" not in details.lower()


def test_load_a_candidate(
    world: tuple[Worker, Any, BridgeClock], desk: tuple[TestClient, str], db_factory: sessionmaker[Session]
) -> None:
    worker = Worker(world[0].ctx, heartbeat_seconds=0.05)  # every handler
    client, _csrf = desk
    html = _search(desk, worker, "Matei")
    assert "P0048213" in html
    r = client.post(
        "/patients/fetch", data={"csrf": csrf_of(html), "key": "P0048213"}, follow_redirects=False
    )
    assert r.status_code == 303
    worker.run_once()  # catalog.refresh
    html = _search(desk, worker, "Matei")
    assert re.search(r'href="/patients/[0-9a-f-]{36}"', html)  # now an "Open" link
    # a known hospital key opens the patient directly, without asking the bridge
    r = client.post(
        "/patients/search", data={"csrf": csrf_of(html), "query": "P0048213"}, follow_redirects=False
    )
    assert r.status_code == 303 and "/patients/search/" not in r.headers["location"]


def test_nobody_found_and_other_staff_cannot_look(
    world: tuple[Worker, Any, BridgeClock],
    desk: tuple[TestClient, str],
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker = Worker(world[0].ctx, heartbeat_seconds=0.05)  # every handler
    client, csrf = desk
    r = client.post(
        "/patients/search", data={"csrf": csrf, "query": "Nimeni Nicaieri"}, follow_redirects=False
    )
    page = r.headers["location"]
    worker.run_once()
    assert client.get(page).status_code == 200
    clock = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", clock)
    _s, secret = make_staff(db_factory, "other", [Role.FRONT_DESK])
    other = make_client(vhost=Vhost.STAFF)
    login(other, "other", secret, clock)
    assert other.get(page).status_code == 404
    assert client.post("/patients/search", data={"csrf": csrf, "query": "ab"}).status_code == 400


# -- patients known only to the PACS (orthopedics, outpatients: the PACS files them under the CNP)

ORTHO_CNP = make_cnp(date(1958, 3, 14), "M", 40, 123)


def _ortho_study(pacs: FakePacs, uid: str = "1.2.826.0.1.3680043.8.498.20001") -> None:
    for i, ds in enumerate(synthetic_study(), start=1):
        ds.PatientID = ORTHO_CNP
        ds.PatientName = "POPESCU^ION"
        ds.PatientBirthDate = ""  # the CNP gives it
        ds.StudyInstanceUID = uid
        ds.AccessionNumber = ""
        ds.SeriesInstanceUID = f"{uid}.{i}"
        ds.SOPInstanceUID = f"{uid}.{i}.1"
        pacs.instances.append(ds)


def _fetch(desk: tuple[TestClient, str], worker: Worker, html: str, key: str) -> None:
    client, _csrf = desk
    r = client.post("/patients/fetch", data={"csrf": csrf_of(html), "key": key}, follow_redirects=False)
    assert r.status_code == 303
    worker.run_once()  # catalog.refresh


def test_pacs_only_patient_by_cnp_and_by_name(
    world: tuple[Worker, Any, BridgeClock],
    pacs: FakePacs,
    desk: tuple[TestClient, str],
    db_factory: sessionmaker[Session],
) -> None:
    worker = Worker(world[0].ctx, heartbeat_seconds=0.05)  # every handler
    _ortho_study(pacs)

    html = _search(desk, worker, ORTHO_CNP)
    keys = re.findall(r"\bX[0-9A-F]{16}\b", html)
    assert keys and ORTHO_CNP not in html and "Ion Popescu" in html and "1958-03-14" in html
    key = keys[0]
    assert "PACS" in html  # marked as known to the PACS only

    html = _search(desk, worker, "popescu ion")  # by name: the same surrogate key
    assert key in html and ORTHO_CNP not in html
    html = _search(desk, worker, "Marinescu")  # a PatientID that is not a CNP is never offered
    assert not re.search(r"\bX[0-9A-F]{16}\b", html)

    _fetch(desk, worker, html, key)
    with db_factory() as db:
        patient = db.scalar(select(Patient).where(Patient.hospital_key == key))
        assert patient is not None and patient.cnp_hash is not None
        assert (patient.display_name, patient.birth_date, patient.sex) == (
            "Ion Popescu",
            date(1958, 3, 14),
            "M",
        )
        assert [s.study_uid for s in db.scalars(select(Study).where(Study.patient_id == patient.id))] == [
            "1.2.826.0.1.3680043.8.498.20001"
        ]
        assert ORTHO_CNP not in " ".join(
            str(a.details) + str(a.subject_id) for a in db.scalars(select(AuditLog))
        )


def test_pacs_only_patient_later_in_hipocrate_keeps_the_surrogate(
    world: tuple[Worker, Any, BridgeClock],
    pacs: FakePacs,
    desk: tuple[TestClient, str],
    db_factory: sessionmaker[Session],
) -> None:
    catalog_worker, hippo, _clock = world
    worker = Worker(catalog_worker.ctx, heartbeat_seconds=0.05)
    _ortho_study(pacs)
    html = _search(desk, worker, ORTHO_CNP)
    key = re.findall(r"\bX[0-9A-F]{16}\b", html)[0]
    _fetch(desk, worker, html, key)

    hippo.add_patient("P0050001", "Popescu", "Ion", "1958-03-14", cnp=ORTHO_CNP)  # registered later
    _fetch(desk, worker, html, key)  # the surrogate key refreshes through Hipocrate now
    with db_factory() as db:
        patient = db.scalar(select(Patient).where(Patient.hospital_key == key))
        assert patient is not None  # still the surrogate key
        keys = set(db.scalars(select(PatientKey.hospital_key).where(PatientKey.patient_id == patient.id)))
        assert keys == {key, "P0050001"}  # the Hipocrate id is linked to it
        assert db.scalar(select(func.count()).select_from(Patient)) == 1  # no second patient

    html = _search(desk, worker, ORTHO_CNP)  # Hipocrate answers now: its id, already open-able
    assert "P0050001" in html and key not in html
    assert re.search(r'href="/patients/[0-9a-f-]{36}"', html)


def test_a_cnp_is_never_a_hospital_key(desk: tuple[TestClient, str]) -> None:
    client, csrf = desk
    r = client.post("/patients/fetch", data={"csrf": csrf, "key": ORTHO_CNP}, follow_redirects=False)
    assert r.status_code == 400
