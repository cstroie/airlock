"""Portal side of the bridge channel: authentication, jobs, catalogue, withdrawals, metrics."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal import audit
from airlock.portal.access.deps import iter_api_routes, route_policy
from airlock.portal.models import Study
from airlock.shared import jobs
from airlock.shared.jobs import Job, JobStatus
from tests.portal.bridge_support import BridgeClient, Signer


@pytest.fixture
def api(make_client: Callable[..., TestClient]) -> BridgeClient:
    return BridgeClient(make_client(vhost=Vhost.BRIDGEAPI))


def _study(uid: str, **kw: object) -> dict[str, object]:
    return {
        "study_uid": uid,
        "accession": kw.get("accession", "A" + uid[-3:]),
        "study_date": "2026-11-27",
        "modality": "CT",
        "description": "Test",
        "complete": kw.get("complete", True),
        "report_status": kw.get("report_status", "final"),
    }


def _update(key: str, studies: list[dict[str, object]], snapshot: bool = True) -> dict[str, object]:
    return {
        "patient": {
            "hospital_key": key,
            "display_name": "Copil Test",
            "birth_date": "2016-04-11",
            "sex": "M",
        },
        "studies": studies,
        "snapshot": snapshot,
    }


def test_every_bridge_route_uses_the_bridge_policy(api: BridgeClient) -> None:
    marks = {path: route_policy(r) for path, r in iter_api_routes(api.app.routes)}  # type: ignore[attr-defined]
    bridge_paths = [p for p in marks if p.startswith("/bridge/")]
    assert len(bridge_paths) == 15  # the job progress route joined in M13
    assert all(marks[p] == ["bridge"] for p in bridge_paths)


@pytest.mark.parametrize(
    "auth",
    [
        None,
        Signer(mtls=None),
        Signer(mtls="FAILED:self signed"),
        Signer(key=b"0" * 32),
        Signer(key_id="other"),
    ],
    ids=["unsigned", "no-mtls", "mtls-failed", "wrong-key", "unknown-key"],
)
def test_unauthenticated_requests_get_401(
    make_client: Callable[..., TestClient], auth: Signer | None
) -> None:
    c = BridgeClient(make_client(vhost=Vhost.BRIDGEAPI))
    for method, path, data in (
        ("GET", "/bridge/metrics", None),
        ("POST", "/bridge/jobs/claim", {"worker": "w", "types": ["catalog.refresh"]}),
    ):
        r = c.request(method, path, data, signer=auth)
        assert r.status_code == 401 and r.text == "401"


def test_replayed_request_is_refused(api: BridgeClient) -> None:
    headers = Signer().headers("GET", "/bridge/metrics", b"")
    assert api.client.get("/bridge/metrics", headers=headers).status_code == 200
    assert api.client.get("/bridge/metrics", headers=headers).status_code == 401


def test_pinned_fingerprint(make_client: Callable[..., TestClient], settings: object) -> None:
    from airlock.portal.app import create_app

    pinned = settings.model_copy(update={"bridge_client_fingerprints": ["AA:BB:CC"]})  # type: ignore[attr-defined]
    db = make_client(vhost=Vhost.BRIDGEAPI).app.state.db  # type: ignore[attr-defined]
    c = BridgeClient(TestClient(create_app(Vhost.BRIDGEAPI, pinned, db=db)))
    assert c.get("/bridge/metrics").status_code == 401
    assert c.get("/bridge/metrics", headers={"x-client-fingerprint": "aabbcc"}).status_code == 200


def test_pinned_certificate_name_for_lighttpd(
    make_client: Callable[..., TestClient], settings: object
) -> None:
    """lighttpd reports the verified certificate's common name as ``Forwarded: remote_user``."""
    from airlock.portal.app import create_app

    pinned = settings.model_copy(  # type: ignore[attr-defined]
        update={"web_server": "lighttpd", "bridge_client_cns": ["airlock-bridge"]}
    )
    db = make_client(vhost=Vhost.BRIDGEAPI).app.state.db  # type: ignore[attr-defined]
    c = BridgeClient(TestClient(create_app(Vhost.BRIDGEAPI, pinned, db=db)))
    assert c.get("/bridge/metrics").status_code == 401  # no name
    other = 'for=10.20.0.15;proto=https;remote_user="somebody-else"'
    assert c.get("/bridge/metrics", headers={"forwarded": other}).status_code == 401
    ok = 'for=10.20.0.15;proto=https;host="portal.internal:8443";remote_user="airlock-bridge"'
    assert c.get("/bridge/metrics", headers={"forwarded": ok}).status_code == 200
    # The web server removes what the client sent; were one left, the last element, the web server's, counts.
    spoofed = 'remote_user="airlock-bridge", ' + other
    assert c.get("/bridge/metrics", headers={"forwarded": spoofed}).status_code == 401


@pytest.mark.parametrize(
    ("header", "name"),
    [
        ('for=1.2.3.4;remote_user="airlock-bridge"', "airlock-bridge"),
        ('remote_user="a", for=1.2.3.4;remote_user="b"', "b"),
        ('remote_user="with \\"quote\\""', 'with "quote"'),
        ("for=1.2.3.4", ""),
        ('xremote_user="sneaky"', ""),
        ("", ""),
    ],
)
def test_verified_client_name(header: str, name: str) -> None:
    from airlock.portal.access.deps import verified_client_cn

    assert verified_client_cn({"forwarded": header} if header else {}) == name


def test_job_lifecycle(api: BridgeClient, db_factory: sessionmaker[Session]) -> None:
    with db_factory.begin() as db:
        job_id = jobs.enqueue(db, "catalog.refresh", {"hospital_key": "P1"}).id
    r = api.post("/bridge/jobs/claim", {"worker": "b1", "types": ["catalog.refresh"], "max_jobs": 5})
    assert r.status_code == 200
    claimed = r.json()["jobs"]
    assert [j["id"] for j in claimed] == [str(job_id)] and claimed[0]["payload"] == {"hospital_key": "P1"}
    assert api.post(f"/bridge/jobs/{job_id}/heartbeat", {"worker": "b1"}).status_code == 200
    assert api.post(f"/bridge/jobs/{job_id}/heartbeat", {"worker": "b2"}).status_code == 409
    assert api.post(f"/bridge/jobs/{job_id}/complete", {"worker": "b1"}).status_code == 200
    assert api.post(f"/bridge/jobs/{job_id}/complete", {"worker": "b1"}).status_code == 409
    with db_factory() as db:
        assert db.get(Job, job_id).status == JobStatus.DONE  # type: ignore[union-attr]


def test_claim_rejects_unknown_types_and_fields(api: BridgeClient) -> None:
    assert api.post("/bridge/jobs/claim", {"worker": "b1", "types": ["shell"]}).status_code == 422
    assert (
        api.post("/bridge/jobs/claim", {"worker": "b1", "types": ["pack.build"], "x": 1}).status_code == 422
    )


def test_catalog_upsert_snapshot_and_move(api: BridgeClient, db_factory: sessionmaker[Session]) -> None:
    uid1, uid2, uid3 = "1.2.3.101", "1.2.3.102", "1.2.3.103"
    r = api.post("/bridge/catalog", _update("P1", [_study(uid1), _study(uid2, complete=False)]))
    assert r.status_code == 200 and r.json() | {"patient_id": None} == {
        "patient_id": None,
        "added": 2,
        "updated": 0,
        "withdrawn": 0,
        "moved": 0,
    }
    # Next refresh: uid2 gone from PACS, uid3 new.
    r = api.post("/bridge/catalog", _update("P1", [_study(uid1), _study(uid3)]))
    assert r.json()["withdrawn"] == 1 and r.json()["added"] == 1
    # uid1 now belongs to another patient: moved and hidden.
    r = api.post("/bridge/catalog", _update("P2", [_study(uid1)]))
    assert r.json()["moved"] == 1
    with db_factory() as db:
        studies = {s.study_uid: s for s in db.scalars(select(Study))}
        assert studies[uid2].withdraw_reason == "missing" and studies[uid2].withdrawn_at is not None
        assert studies[uid1].withdraw_reason == "moved" and studies[uid3].withdrawn_at is None
        assert studies[uid1].study_date == date(2026, 11, 27)
        assert audit.verify(db).ok
    # Non-snapshot update never withdraws.
    r = api.post("/bridge/catalog", _update("P1", [], snapshot=False))
    assert r.json()["withdrawn"] == 0


def test_withdrawals(api: BridgeClient) -> None:
    api.post("/bridge/catalog", _update("P1", [_study("1.2.9.1")]))
    r = api.post("/bridge/withdrawals", {"study_uids": ["1.2.9.1", "1.2.9.2"], "reason": "corrected"})
    assert r.json() == {"withdrawn": 1, "unknown": 1}


def test_metrics(api: BridgeClient, db_factory: sessionmaker[Session]) -> None:
    with db_factory.begin() as db:
        jobs.enqueue(db, "pack.build", {})
    text = api.get("/bridge/metrics").text
    assert 'airlock_jobs{status="queued",type="pack.build"} 1' in text
    assert "airlock_job_queue_oldest_seconds" in text and "airlock_audit_entries" in text


def test_bridge_app_refuses_to_start_without_keys(settings: object) -> None:
    from airlock.portal.app import create_app

    with pytest.raises(RuntimeError, match="HMAC"):
        create_app(Vhost.BRIDGEAPI, settings.model_copy(update={"bridge_hmac_keys": {}}))  # type: ignore[attr-defined]
