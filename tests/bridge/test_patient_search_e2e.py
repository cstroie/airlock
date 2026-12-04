# ruff: noqa: F811  (pytest fixtures imported from test_sync_e2e)
"""Staff find a patient by Hipocrate id, CNP or name (SPEC D94): the staff form, the
``patient.search`` job on the real bridge worker against the HippoBridge fake, the
candidates page, and loading the chosen patient."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.worker import Worker
from airlock.config import Vhost
from airlock.portal.models import AuditLog, PatientSearch, Role
from airlock.portal.services import staff_accounts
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
