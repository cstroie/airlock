# ruff: noqa: F811  (pytest fixtures imported from test_sync_e2e)
"""M8b end to end: a ROeID sign-in's CNP goes to the real bridge worker (``eid.match``),
which finds the person in HippoBridge, publishes them in the catalog and answers with the
hospital key only; the portal then grants own records."""

from __future__ import annotations

import base64
from collections.abc import Iterator
from datetime import date
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.worker import Worker
from airlock.config import PortalSettings
from airlock.portal.models import AccessGrant, Basis, EidFlow, EidFlowStatus, Patient
from airlock.portal.services import eid
from tests.bridge.test_sync_e2e import Clock, pacs, world  # noqa: F401  (fixtures)

CNP = "1800101400120"


@pytest.fixture
def settings(settings: PortalSettings) -> PortalSettings:
    return settings.model_copy(update={"eid_key": SecretStr(base64.b64encode(bytes(range(40, 72))).decode())})


@pytest.fixture
def worker(world: tuple[Worker, Any, Clock]) -> Iterator[Worker]:
    catalog_worker, hippo, _clock = world
    hippo.add_patient("P0077001", "Popescu", "Ion-Andrei", "1980-01-01")
    hippo.patients["P0077001"]["identifier"].append({"system": "urn:ro:cnp", "value": _cnp()})
    yield Worker(catalog_worker.ctx, heartbeat_seconds=0.05)


def _cnp() -> str:
    from airlock.portal.services.uploads import cnp_valid

    return next(c for c in (CNP[:12] + str(d) for d in range(10)) if cnp_valid(c))


def _drain(worker: Worker) -> None:
    for _ in range(20):
        if not worker.run_once():
            return
    raise AssertionError("queue did not drain")


def _signed_in(factory: sessionmaker[Session], settings: PortalSettings, **claims: str) -> EidFlow:
    base = {
        "sub": claims.get("sub", "s1"),
        "cnp": _cnp(),
        "family_name": "Popescu",
        "given_name": "Ion Andrei",
    }
    with factory.begin() as db:
        flow = eid.start(db, session_id="sess", purpose="login", requester_id=None).flow
        eid.finish_signin(
            db, settings, flow, base | {"birthdate": "1980-01-01"} | claims, locale="ro", ip=None
        )
        assert flow.status == EidFlowStatus.MATCHING
        db.expunge(flow)
    return flow


def _flow(factory: sessionmaker[Session], flow_id: object) -> EidFlow:
    with factory() as db:
        flow = db.get(EidFlow, flow_id)
        assert flow is not None
        db.expunge(flow)
        return flow


def test_eid_match_grants_own_records(
    worker: Worker, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    flow = _signed_in(db_factory, settings)
    _drain(worker)
    done = _flow(db_factory, flow.id)
    assert (done.status, done.result, done.hospital_key) == (EidFlowStatus.DONE, "matched", "P0077001")
    assert done.identity_enc is None  # CNP erased once the bridge answered
    with db_factory.begin() as db:
        patient = db.scalars(select(Patient).where(Patient.hospital_key == "P0077001")).one()
        assert patient.birth_date == date(1980, 1, 1)  # published by the bridge for the grant
        assert eid.settle(db, settings, db.get(EidFlow, flow.id)) == "granted"  # type: ignore[arg-type]
        assert db.scalars(select(AccessGrant)).one().basis == Basis.EID


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "s2", "family_name": "Ionescu"},  # same CNP, another name
        {"sub": "s3", "birthdate": "1980-01-02"},  # another birth date
        {"sub": "s4", "cnp": "2900202400123"},  # nobody with this CNP
    ],
)
def test_eid_no_exact_match(
    worker: Worker, db_factory: sessionmaker[Session], settings: PortalSettings, claims: dict[str, str]
) -> None:
    from airlock.portal.services.uploads import cnp_valid

    if "cnp" in claims:
        claims["cnp"] = next(c for c in (claims["cnp"][:12] + str(d) for d in range(10)) if cnp_valid(c))
    flow = _signed_in(db_factory, settings, **claims)
    _drain(worker)
    done = _flow(db_factory, flow.id)
    assert (done.result, done.hospital_key, done.identity_enc) == ("no_match", None, None)
    with db_factory() as db:
        assert db.scalars(select(Patient).where(Patient.hospital_key == "P0077001")).first() is None


def test_eid_claim_gone(worker: Worker, db_factory: sessionmaker[Session], settings: PortalSettings) -> None:
    """The flow was answered (or purged) before the bridge got to it: nothing is looked up."""
    flow = _signed_in(db_factory, settings)
    with db_factory.begin() as db:
        eid.match_failed(db, flow.id)
    _drain(worker)
    assert _flow(db_factory, flow.id).result == "match_failed"
