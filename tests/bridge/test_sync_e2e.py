"""M2 exit criteria end to end: the real portal bridge API (signed, behind a simulated
nginx), the real bridge worker, a DICOM PACS (pynetdicom SCP) and a FHIR HippoBridge.

- synthetic patients sync end to end;
- a study moved in the PACS disappears from the portal within one cycle;
- a killed bridge releases its jobs.
"""

from __future__ import annotations

import base64
import copy
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pydicom.uid import generate_uid
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.api import BridgeApi, HmacAuth
from airlock.bridge.dicom.pacs import PacsClient
from airlock.bridge.handlers.context import BridgeContext
from airlock.bridge.hippo import HippoClient
from airlock.bridge.state import BridgeState
from airlock.bridge.worker import HANDLERS, Worker
from airlock.config import BridgeSettings, Vhost
from airlock.portal import audit
from airlock.portal.models import Patient, Study
from airlock.shared import jobs
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job, JobStatus
from tests.bridge.fake_hippo import FakeExam, FakeHippo, FakeReport
from tests.bridge.fake_pacs import PATIENT_ID, STUDY_UID, FakePacs
from tests.conftest import BRIDGE_KEY, BRIDGE_KEY_ID

REQUEST_ID = "1800001"


class Clock:
    def __init__(self) -> None:
        self.now = utcnow()

    def __call__(self) -> datetime:
        return self.now


def fresh(clock: Clock) -> None:
    """The fake PACS study started 2026-11-27 12:00 (Bucharest, UTC+2): look at it 5 minutes later."""
    clock.now = datetime(2026, 11, 27, 10, 5, tzinfo=UTC)


def nginx(portal: TestClient) -> httpx.MockTransport:
    """Forward the bridge's (signed) request to the portal app as nginx would after mTLS."""

    def handle(request: httpx.Request) -> httpx.Response:
        headers = dict(request.headers) | {"x-client-verify": "SUCCESS"}
        r = portal.request(
            request.method, request.url.raw_path.decode(), content=request.content, headers=headers
        )
        return httpx.Response(
            r.status_code,
            content=r.content,
            headers={"content-type": r.headers.get("content-type", "application/json")},
        )

    return httpx.MockTransport(handle)


@pytest.fixture
def pacs() -> Iterator[FakePacs]:
    fake = FakePacs()
    yield fake
    fake.stop()


@pytest.fixture
def world(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], pacs: FakePacs, tmp_path: Path
) -> Iterator[tuple[Worker, FakeHippo, Clock]]:
    pacs_settings = pacs.start()
    hippo = FakeHippo()
    hippo.add_patient(PATIENT_ID, "Marinescu", "Matei", "2016-04-11")
    # The PACS study (CT/MR, 2026-11-27) belongs to this CT request: same modality and day.
    hippo.add_exam(PATIENT_ID, REQUEST_ID, reports=[FakeReport()])
    hippo.add_exam(PATIENT_ID, "1700001", kind="lab")  # lab requests are not imaging: skipped

    settings = BridgeSettings(
        worker_name="bridge-test",
        hmac_key_id=BRIDGE_KEY_ID,
        hmac_key=SecretStr(base64.b64encode(BRIDGE_KEY).decode()),
        cnp_hash_key=SecretStr(base64.b64encode(b"c" * 32).decode()),
        metrics_textfile=tmp_path / "airlock.prom",
        work_dir=tmp_path / "work",
        pacs=pacs_settings,
        hippo=hippo.settings(),
    )
    portal = make_client(vhost=Vhost.BRIDGEAPI)
    http = httpx.Client(
        base_url="https://bridge.portal.test",
        transport=nginx(portal),
        auth=HmacAuth(BRIDGE_KEY_ID, BRIDGE_KEY),
    )
    clock = Clock()
    ctx = BridgeContext(
        settings=settings,
        api=BridgeApi(http, "bridge-test"),
        pacs=PacsClient(pacs_settings),
        hippo=HippoClient(hippo.client(), hippo.settings()),
        state=BridgeState.open(tmp_path / "state.sqlite"),
        clock=clock,
    )
    catalog_only = {t: h for t, h in HANDLERS.items() if t.value.startswith("catalog.")}
    yield Worker(ctx, catalog_only, heartbeat_seconds=0.05), hippo, clock


def _enqueue(factory: sessionmaker[Session], type_: str, key: str = PATIENT_ID) -> object:
    with factory.begin() as db:
        return jobs.enqueue(db, type_, {"hospital_key": key}).id


def _studies(factory: sessionmaker[Session]) -> dict[str, Study]:
    with factory() as db:
        return {s.study_uid: s for s in db.scalars(select(Study))}


def test_patient_syncs_end_to_end(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    worker, _hippo, clock = world
    fresh(clock)
    job_id = _enqueue(db_factory, "catalog.refresh")
    assert worker.run_once() == 1
    with db_factory() as db:
        patient = db.scalars(select(Patient)).one()
        assert (patient.hospital_key, patient.display_name, patient.sex) == (
            PATIENT_ID,
            "Matei Marinescu",
            "M",
        )
        assert db.get(Job, job_id).status == JobStatus.DONE  # type: ignore[union-attr]
    study = _studies(db_factory)[STUDY_UID]
    assert study.report_status == "final" and study.modality in ("CT/MR", "MR/CT")
    assert study.accession == REQUEST_ID  # the Hipocrate request, not the PACS accession
    assert not study.complete  # SPEC § 5.4: new instances may still arrive

    clock.now += timedelta(minutes=31)
    _enqueue(db_factory, "catalog.reconcile")
    assert worker.run_once() == 1
    assert _studies(db_factory)[STUDY_UID].complete
    assert worker.counts == {"done": 2, "failed": 0, "lost": 0}
    with db_factory() as db:
        assert audit.verify(db).ok
    metrics = (tmp_path / "airlock.prom").read_text()
    assert 'airlock_bridge_jobs_total{outcome="done"} 2' in metrics and "airlock_studies" in metrics
    assert worker.run_once() == 0  # queue empty


def test_ris_order_not_completed_keeps_study_incomplete(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    worker, hippo, clock = world
    exam: FakeExam = hippo.exams[0]
    exam.performed = None  # not executed in the RIS, no report yet: HippoBridge says registered
    exam.reports.clear()
    _enqueue(db_factory, "catalog.refresh")
    worker.run_once()
    clock.now += timedelta(hours=2)
    _enqueue(db_factory, "catalog.reconcile")
    worker.run_once()
    assert not _studies(db_factory)[STUDY_UID].complete


def test_study_moved_in_pacs_disappears_within_one_cycle(
    world: tuple[Worker, FakeHippo, Clock], pacs: FakePacs, db_factory: sessionmaker[Session]
) -> None:
    worker, hippo, _clock = world
    # A second study for the same patient.
    second_uid = generate_uid()
    extra = copy.deepcopy(pacs.instances[0])
    extra.StudyInstanceUID, extra.AccessionNumber, extra.SOPInstanceUID = (
        second_uid,
        "A26-200001",
        generate_uid(),
    )
    pacs.instances.append(extra)
    _enqueue(db_factory, "catalog.refresh")
    worker.run_once()
    assert set(_studies(db_factory)) == {STUDY_UID, second_uid}

    # Radiology moves the second study to another patient in the PACS.
    extra.PatientID, extra.PatientName = "P0099999", "POPESCU^ANA"
    _enqueue(db_factory, "catalog.reconcile")
    worker.run_once()
    after = _studies(db_factory)
    assert after[second_uid].withdrawn_at is not None and after[second_uid].withdraw_reason == "missing"
    assert after[STUDY_UID].withdrawn_at is None

    # When the other patient is refreshed, the study is attached there but stays hidden.
    hippo.add_patient("P0099999", "Popescu", "Ana", "2012-01-05", "female")
    _enqueue(db_factory, "catalog.refresh", "P0099999")
    worker.run_once()
    with db_factory() as db:
        moved = db.scalars(select(Study).where(Study.study_uid == second_uid)).one()
        other = db.scalars(select(Patient).where(Patient.hospital_key == "P0099999")).one()
        assert moved.patient_id == other.id and moved.withdrawn_at is not None


def test_patient_with_cnp_is_published_by_hash_only(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    worker, hippo, _clock = world
    hippo.add_patient("P0088888", "Pop", "Ana", "2012-01-05", "female", cnp="6120105400011")
    _enqueue(db_factory, "catalog.refresh", "P0088888")
    worker.run_once()
    with db_factory() as db:
        patient = db.scalars(select(Patient).where(Patient.hospital_key == "P0088888")).one()
        assert patient.cnp_hash is not None and len(patient.cnp_hash) == 64
        assert "6120105400011" not in patient.cnp_hash


def test_killed_bridge_releases_its_jobs(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    worker, _hippo, _clock = world
    job_id = _enqueue(db_factory, "catalog.refresh")
    dead = BridgeApi(worker.api.http, "bridge-dead")
    (claimed,) = dead.claim(list(worker.handlers), lease_seconds=30)
    assert claimed.id == job_id
    assert worker.run_once() == 0  # leased to the dead bridge
    # The dead bridge never heartbeats; its lease runs out.
    with db_factory.begin() as db:
        db.execute(update(Job).where(Job.id == job_id).values(lease_until=utcnow() - timedelta(seconds=1)))
    assert worker.run_once() == 1
    assert not dead.complete(job_id)  # a late answer from the dead bridge is refused
    with db_factory() as db:
        job = db.get(Job, job_id)
        assert job is not None and job.status == JobStatus.DONE and job.attempts == 2


def test_hippobridge_outage_retries_and_sends_nothing(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    worker, hippo, _clock = world
    hippo.fail_with = 503
    job_id = _enqueue(db_factory, "catalog.refresh")
    worker.run_once()
    with db_factory() as db:
        job = db.get(Job, job_id)
        assert job is not None and job.status == JobStatus.QUEUED and "HippoError" in (job.last_error or "")
        assert db.scalars(select(Patient)).first() is None


def test_invalid_payload_fails_permanently(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    worker, _hippo, _clock = world
    job_id = _enqueue(db_factory, "catalog.refresh", "bad key with spaces")
    worker.run_once()
    with db_factory() as db:
        job = db.get(Job, job_id)
        assert job is not None and job.status == JobStatus.FAILED and job.last_error.startswith("permanent")  # type: ignore[union-attr]


def test_unknown_patient_is_not_created(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    worker, _hippo, _clock = world
    _enqueue(db_factory, "catalog.refresh", "P0000000")
    worker.run_once()
    with db_factory() as db:
        assert db.scalars(select(Patient)).first() is None


def test_lost_lease_discards_result(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    worker, _hippo, _clock = world
    job_id = _enqueue(db_factory, "catalog.refresh")
    original = worker.handlers

    def slow_handler(ctx: BridgeContext, payload: dict[str, object]) -> dict[str, object]:
        # Meanwhile another bridge took the job over.
        with db_factory.begin() as db:
            db.execute(update(Job).where(Job.id == job_id).values(lease_owner="bridge-other"))
        return {}

    worker.handlers = {t: slow_handler for t in original}
    worker.run_once()
    assert worker.counts["lost"] == 1


def test_study_without_request_is_complete_but_has_no_report(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    """Orthopedics room or emergency: no Hipocrate request. Complete after the quiet period,
    report none, so it is released only without report (§ 5.2) or with an attached
    orthopedic report (SPEC D93)."""
    worker, hippo, clock = world
    hippo.exams.clear()
    fresh(clock)
    _enqueue(db_factory, "catalog.refresh")
    worker.run_once()
    study = _studies(db_factory)[STUDY_UID]
    assert study.accession is None and study.report_status == "none" and not study.complete
    clock.now += timedelta(minutes=31)
    _enqueue(db_factory, "catalog.reconcile")
    worker.run_once()
    study = _studies(db_factory)[STUDY_UID]
    assert study.complete and study.report_status == "none"


def test_old_study_is_complete_when_first_seen(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    """The quiet period is about images still arriving, not about when we first looked: a study
    the PACS has held for days is complete on the first pass (the clock is real time, the study
    is from 2026-11-27)."""
    worker, hippo, _clock = world
    hippo.exams.clear()  # no RIS request: only the quiet period counts
    _enqueue(db_factory, "catalog.refresh")
    worker.run_once()
    assert _studies(db_factory)[STUDY_UID].complete


def test_study_seen_as_new_becomes_complete_once_its_age_is_known(
    world: tuple[Worker, FakeHippo, Clock], db_factory: sessionmaker[Session]
) -> None:
    """A row recorded as 'new' by an earlier pass is corrected when the instance count has not
    moved and the PACS says the study is old."""
    worker, hippo, clock = world
    hippo.exams.clear()
    fresh(clock)
    _enqueue(db_factory, "catalog.refresh")
    worker.run_once()
    assert not _studies(db_factory)[STUDY_UID].complete
    clock.now += timedelta(hours=3)  # past the 2 h margin
    _enqueue(db_factory, "catalog.reconcile")
    worker.run_once()
    assert _studies(db_factory)[STUDY_UID].complete
