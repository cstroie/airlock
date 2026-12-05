# ruff: noqa: F811
"""M13: live status over SSE (SPEC D96). Job progress from the bridge, the streams of a
request and of a staff search, and the rules they share with the pages they serve."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge import progress
from airlock.config import PortalSettings, Vhost
from airlock.portal import sse
from airlock.portal.models import (
    PatientSearch,
    PatientSearchStatus,
    Requester,
    RequestStatus,
    RetrievalRequest,
    Role,
)
from airlock.portal.services import patient_search, staff_accounts
from airlock.shared import jobs
from airlock.shared.bridge_protocol import JobType, PatientCandidate, PatientSearchResult, Stage
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job
from tests.portal.bridge_support import BridgeClient
from tests.portal.staff_support import Clock, login, make_staff
from tests.portal.test_retrieval import (  # noqa: F401  (fixtures)
    World,
    _deliver_all,
    _only_request,
    _request,
    no_access_cache,
    world,
)


@pytest.fixture
def settings(settings: PortalSettings, tmp_path: Path) -> PortalSettings:
    return settings.model_copy(
        update={
            "files_dir": tmp_path / "files",
            "accel_redirect": False,
            "sse_interval": 0.02,
            "sse_keepalive": 0.05,
            "sse_lifetime": 0.4,
        }
    )


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def _events(client: TestClient, path: str) -> tuple[int, dict[str, str], list[dict[str, object]], str]:
    """Open a stream, read it to its end: (status, headers, state events, raw text)."""
    with client.stream("GET", path) as r:
        raw = "".join(r.iter_text())
        status, headers = r.status_code, dict(r.headers)
    states = [
        json.loads(line.removeprefix("data: ")) for line in raw.splitlines() if line.startswith("data: ")
    ]
    return status, headers, states, raw


def _claim(factory: sessionmaker[Session], type_: JobType) -> uuid.UUID:
    with factory.begin() as db:
        job = jobs.claim(db, "w1", [type_.value])
        assert job is not None
        return job.id


def _progress(w: World, job_id: uuid.UUID, **body: object) -> object:
    return BridgeClient(w.bridge).post(
        f"/bridge/jobs/{job_id}/progress", {"worker": "w1", "stage": "retrieving", **body}
    )


# -- progress from the bridge ----------------------------------------------------------------------


def test_progress_is_recorded_for_the_job_that_runs(world: World) -> None:
    w = world
    assert _request(w, "DX").status_code == 303  # type: ignore[attr-defined]
    job_id = _claim(w.factory, JobType.PACK_BUILD)

    r = _progress(w, job_id, done=5, total=20, part=1, parts=2)
    assert r.status_code == 200  # type: ignore[attr-defined]
    with w.factory() as db:
        assert db.get(Job, job_id).progress == {  # type: ignore[union-attr]
            "stage": "retrieving",
            "done": 5,
            "total": 20,
            "part": 1,
            "parts": 2,
        }

    bad_worker = BridgeClient(w.bridge).post(
        f"/bridge/jobs/{job_id}/progress", {"worker": "someone-else", "stage": "building"}
    )
    assert bad_worker.status_code == 409  # lease lost, like a heartbeat
    for body in (
        {"worker": "w1", "stage": "make-coffee"},  # codes only
        {"worker": "w1", "stage": "building", "done": -1},
        {"worker": "w1", "stage": "building", "patient": "Matei"},  # nothing else is accepted
    ):
        assert BridgeClient(w.bridge).post(f"/bridge/jobs/{job_id}/progress", body).status_code == 422
    unsigned = BridgeClient(w.bridge).post(
        f"/bridge/jobs/{job_id}/progress", {"worker": "w1", "stage": "building"}, signer=False
    )
    assert unsigned.status_code == 401


def test_a_retry_starts_without_the_old_progress(world: World) -> None:
    w = world
    _request(w, "DX")
    job_id = _claim(w.factory, JobType.PACK_BUILD)
    _progress(w, job_id, done=9, total=10)
    with w.factory.begin() as db:
        assert jobs.fail(db, job_id, "w1", "boom")
    with w.factory.begin() as db:
        db.get(Job, job_id).run_after = utcnow()  # type: ignore[union-attr]
    again = _claim(w.factory, JobType.PACK_BUILD)
    assert again == job_id
    with w.factory() as db:
        assert db.get(Job, job_id).progress is None  # type: ignore[union-attr]


def test_request_stream_says_when_an_earlier_attempt_failed(world: World) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    job_id = _claim(w.factory, JobType.PACK_BUILD)
    with w.factory.begin() as db:
        assert jobs.fail(db, job_id, "w1", "ValueError: secret detail")
    _status, _h, states, raw = _events(w.public, f"/requests/{req.id}/events")
    assert states[0]["delayed"] is True and states[0]["status"] == "approved"
    assert "secret detail" not in raw and "ValueError" not in raw  # the cause is for staff only


# -- the request stream ----------------------------------------------------------------------------


def test_request_stream_follows_the_bridge_until_ready(world: World) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    url = f"/requests/{req.id}/events"

    status, headers, states, raw = _events(w.public, url)  # nobody has claimed a job yet
    assert status == 200 and headers["content-type"].startswith("text/event-stream")
    assert headers["cache-control"] == "no-store" and headers["x-accel-buffering"] == "no"
    assert raw.startswith("retry: 3000")
    assert states[0] == {"status": "approved", "live": True, "bridge": "queued", "queued": 2}

    job_id = _claim(w.factory, JobType.PACK_BUILD)
    _progress(w, job_id, done=120, total=340, part=2, parts=3)
    _status, _h, states, raw = _events(w.public, url)
    assert states == [  # one event: a stream sends a state only when it changed
        {
            "status": "approved",
            "live": True,
            "bridge": "working",
            "stage": "retrieving",
            "done": 120,
            "total": 340,
            "part": 2,
            "parts": 3,
        }
    ]
    assert ": keepalive" in raw  # idle streams are kept open through proxies
    assert "Matei" not in raw and "Marinescu" not in raw and "1.2.3" not in raw  # codes and counts only

    _deliver_all(w, req)
    assert _only_request(w.factory).status == RequestStatus.READY
    _status, _h, states, _raw = _events(w.public, url)
    assert states == [{"status": "ready", "live": False}]  # final: the stream ends by itself


def test_request_stream_has_the_pages_access_rule(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]
) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)

    assert w.public.get(f"/requests/{uuid.uuid4()}/events").status_code == 404
    anonymous = make_client()
    r = anonymous.get(f"/requests/{req.id}/events", follow_redirects=False)
    assert r.status_code in (303, 401) and "text/event-stream" not in r.headers.get("content-type", "")

    with db_factory.begin() as db:  # someone else's request is a 404, as for the page
        other = Requester(
            display_name="Other Person",
            phone_e164="+40722000111",
            phone_verified_at=utcnow(),
            password_hash="x",
            locale="ro",
            active=True,
        )
        db.add(other)
        db.flush()
        db.get(RetrievalRequest, req.id).requester_id = other.id  # type: ignore[union-attr]
    assert w.public.get(f"/requests/{req.id}/events").status_code == 404


def test_streams_are_capped_per_process(world: World, settings: PortalSettings) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    w.public.app.state.settings = settings.model_copy(update={"sse_max_streams": 0})  # type: ignore[attr-defined]
    r = w.public.get(f"/requests/{req.id}/events")
    assert r.status_code == 503 and r.headers["retry-after"] == "5"
    assert sse.GATE.open == 0  # a refused stream holds nothing

    w.public.app.state.settings = settings  # type: ignore[attr-defined]
    _events(w.public, f"/requests/{req.id}/events")
    assert sse.GATE.open == 0  # and an ended one gives its place back


# -- the staff search stream -----------------------------------------------------------------------


def test_staff_search_stream_ends_with_the_answer(
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    settings: PortalSettings,
    clock: Clock,
) -> None:
    _me, secret = make_staff(db_factory, "u-me", [Role.VERIFIER])
    _other, secret2 = make_staff(db_factory, "u-other", [Role.VERIFIER])
    mine, theirs = make_client(vhost=Vhost.STAFF), make_client(vhost=Vhost.STAFF)
    login(mine, "u-me", secret, clock)
    login(theirs, "u-other", secret2, clock)
    with db_factory.begin() as db:
        from airlock.portal.models import Staff

        me = db.scalars(select(Staff).where(Staff.username == "u-me")).one()
        search = patient_search.start(db, settings, me.id, "Popescu Ion")
        search_id = search.id
    url = f"/patients/search/{search_id}/events"

    _status, _h, states, raw = _events(mine, url)
    assert states[0] == {"status": "pending", "live": True, "bridge": "queued", "queued": 1}
    assert "Popescu" not in raw  # the query is sealed; events never repeat it
    assert theirs.get(url).status_code == 404  # one's own searches only (D94)
    assert mine.get(f"/patients/search/{uuid.uuid4()}/events").status_code == 404

    job_id = _claim(db_factory, JobType.PATIENT_SEARCH)
    with db_factory.begin() as db:
        jobs.progress(db, job_id, "w1", Stage.SEARCHING.value)
    _status, _h, states, _raw = _events(mine, url)
    assert states[0]["stage"] == "searching" and states[0]["bridge"] == "working"

    with db_factory.begin() as db:
        patient_search.record_result(
            db,
            search_id,
            PatientSearchResult(candidates=[PatientCandidate(hospital_key="P1", display_name="Popescu Ion")]),
        )
    _status, _h, states, _raw = _events(mine, url)
    assert states == [{"status": "done", "live": False}]
    with db_factory() as db:
        assert db.get(PatientSearch, search_id).status == PatientSearchStatus.DONE  # type: ignore[union-attr]


# -- the bridge side -------------------------------------------------------------------------------


def test_reporter_limits_the_rate_and_never_fails_the_job() -> None:
    sent: list[tuple[Stage, int | None, int | None]] = []
    now = [0.0]
    reporter = progress.Reporter(
        lambda stage, done, total, part, parts: sent.append((stage, done, total)) or True,
        interval=1.0,
        clock=lambda: now[0],
    )
    with progress.reporting(reporter):
        for n in range(100):  # a loop of one call per DICOM instance
            now[0] += 0.01
            progress.report(Stage.RETRIEVING, n, 100)
        progress.report(Stage.BUILDING)  # a new stage is always sent
        progress.report(Stage.RETRIEVING, 100, 100)  # and so is the last step of a stage
    assert sent[0] == (Stage.RETRIEVING, 0, 100)
    assert sent[1:] == [(Stage.BUILDING, None, None), (Stage.RETRIEVING, 100, 100)]

    def refuse(*_args: object) -> bool:
        raise RuntimeError("portal unreachable")

    broken = progress.Reporter(refuse)
    with progress.reporting(broken):
        progress.report(Stage.UPLOADING)  # swallowed
    lost = progress.Reporter(lambda *_a: False)
    lost.report(Stage.UPLOADING)
    assert lost.lost
    progress.report(Stage.UPLOADING)  # outside a job: nothing to do, nothing raised
