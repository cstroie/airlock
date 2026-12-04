"""Release and retrieval (M4): requests, bridge deliveries, downloads, preview, staff
decisions. Access is re-decided at every file request."""

from __future__ import annotations

import hashlib
import io
import json
import uuid
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal.crypto import hash_password
from airlock.portal.models import (
    AccessGrant,
    AuditLog,
    Basis,
    GrantScope,
    Notification,
    Pack,
    Patient,
    Relation,
    ReportFile,
    Requester,
    RequestStatus,
    RetrievalRequest,
    Role,
    Staff,
    Study,
)
from airlock.portal.services import catalog, release, retrieval, staff_accounts
from airlock.portal.web import requests_public
from airlock.shared.bridge_protocol import CatalogPatient, CatalogStudy, CatalogUpdate, JobType, sign
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job, JobStatus
from tests.conftest import BRIDGE_KEY, BRIDGE_KEY_ID
from tests.portal.staff_support import Clock, csrf_of, login, make_staff
from tests.portal.test_tickets import _cells, _deliver, _last_sms_code

PHONE = "0722 124 107"
E164 = "+40722124107"
PASSWORD = "a long enough parent passphrase"
WEBP = b"RIFF\x24\x00\x00\x00WEBPVP8 " + bytes(24)
PDF = b"%PDF-1.7\n% test report\n%%EOF\n"


@pytest.fixture
def settings(settings: PortalSettings, tmp_path: Path) -> PortalSettings:
    return settings.model_copy(update={"files_dir": tmp_path / "files", "accel_redirect": False})


@pytest.fixture(autouse=True)
def no_access_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(requests_public, "_ACCESS_TTL", 0.0)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


@dataclass
class World:
    patient_id: uuid.UUID
    studies: dict[str, uuid.UUID]  # MR (no report), DX (final), OLD (final, outside the window)
    requester_id: uuid.UUID
    public: TestClient
    bridge: TestClient
    factory: sessionmaker[Session]


def _setup(factory: sessionmaker[Session]) -> tuple[uuid.UUID, dict[str, uuid.UUID], uuid.UUID]:
    today = utcnow().date()
    with factory.begin() as db:
        p = Patient(hospital_key="P0048213", display_name="Matei Marinescu", birth_date=date(2016, 4, 11))
        db.add(p)
        db.flush()
        rows = {
            "MR": Study(
                patient_id=p.id,
                study_uid="1.2.3.1",
                accession="A1",
                study_date=today,
                modality="MR",
                description="RM genunchi",
                complete=True,
                report_status="none",
            ),
            "DX": Study(
                patient_id=p.id,
                study_uid="1.2.3.2",
                accession="A2",
                study_date=today,
                modality="DX",
                description="Rx genunchi",
                complete=True,
                report_status="final",
                report_source="radiology",
            ),
            "OLD": Study(
                patient_id=p.id,
                study_uid="1.2.3.3",
                accession="A3",
                study_date=today - timedelta(days=365 * 8),
                modality="CT",
                description="CT vechi",
                complete=True,
                report_status="final",
                report_source="radiology",
            ),
        }
        db.add_all(rows.values())
        r = Requester(
            display_name="Andreea Marinescu",
            phone_e164=E164,
            phone_verified_at=utcnow(),
            password_hash=hash_password(PASSWORD),
            locale="ro",
            active=True,
        )
        db.add(r)
        db.flush()
        db.add(
            AccessGrant(
                requester_id=r.id,
                patient_id=p.id,
                relation=Relation.PARENT,
                basis=Basis.DESK,
                scope=GrantScope.WINDOW,
            )
        )
        return p.id, {k: v.id for k, v in rows.items()}, r.id


def _login(public: TestClient, factory: sessionmaker[Session]) -> None:
    page = public.get("/login")
    r = public.post(
        "/login",
        data={"csrf": csrf_of(page.text), "phone": PHONE, "password": PASSWORD},
        follow_redirects=False,
    )
    assert r.headers["location"].endswith("/login/sms")
    sms = _last_sms_code(factory)
    page = public.get("/login/sms")
    r = public.post("/login/sms", data={"csrf": csrf_of(page.text), **_cells(sms)}, follow_redirects=False)
    assert r.headers["location"].endswith("/visits")


@pytest.fixture
def world(make_client: Callable[..., TestClient], db_factory: sessionmaker[Session]) -> World:
    patient_id, studies, requester_id = _setup(db_factory)
    public = make_client()
    _login(public, db_factory)
    return World(patient_id, studies, requester_id, public, make_client(vhost=Vhost.BRIDGEAPI), db_factory)


def _put(bridge: TestClient, path: str, body: bytes, headers: dict[str, str] | None = None) -> object:
    h = sign(BRIDGE_KEY_ID, BRIDGE_KEY, "PUT", path, body) | {"x-client-verify": "SUCCESS"}
    return bridge.put(path, content=body, headers=h | (headers or {}))


def _request(w: World, *keys: str, **form: object) -> object:
    page = w.public.get("/visits")
    data: dict[str, object] = {
        "csrf": csrf_of(page.text),
        "patient_id": str(w.patient_id),
        "study[]": [str(w.studies[k]) for k in keys],
        "preview": "true",
        "pack": "true",
    }
    return w.public.post("/requests", data=data | form, follow_redirects=False)


def _only_request(factory: sessionmaker[Session]) -> RetrievalRequest:
    with factory() as db:
        req = db.scalars(select(RetrievalRequest)).one()
        db.expunge(req)
        return req


def _preview_zip(frames: int = 3, extra: dict[str, bytes] | None = None, index: object = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "index.json",
            json.dumps(
                index or {"series": [{"label": "AX T2", "frames": frames, "width": 512, "height": 512}]}
            ),
        )
        for f in range(1, frames + 1):
            z.writestr(f"1/{f}.webp", WEBP)
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()


def _upload_pack(w: World, req: RetrievalRequest, data: bytes, chunk: int = 7) -> None:
    sha = hashlib.sha256(data).hexdigest()
    path = f"/bridge/packs/{req.id}/zip?sha256={sha}"
    for start in range(0, len(data), chunk):
        part = data[start : start + chunk]
        r = _put(
            w.bridge, path, part, {"content-range": f"bytes {start}-{start + len(part) - 1}/{len(data)}"}
        )
        assert r.status_code == 200, r.text  # type: ignore[attr-defined]


def _deliver_all(w: World, req: RetrievalRequest, pack: bytes = b"PK-pack-bytes-for-test") -> None:
    r = _put(w.bridge, f"/bridge/previews/{req.id}/1.2.3.2", _preview_zip())
    assert r.status_code == 200, r.text  # type: ignore[attr-defined]
    _upload_pack(w, req, pack)


def _reauth(w: World, next_: str) -> None:
    page = w.public.get(f"/reauth?next={next_}")
    r = w.public.post(
        "/reauth",
        data={"csrf": csrf_of(page.text), "password": PASSWORD, "next": next_},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == next_


# -- the exit path ---------------------------------------------------------------------------------


def test_request_build_notify_download_and_preview(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    w = world
    r = _request(w, "DX")
    assert r.status_code == 303  # type: ignore[attr-defined]
    req = _only_request(w.factory)
    assert req.status == RequestStatus.APPROVED
    assert req.due_at.date() in {(req.received_at + timedelta(days=d)).date() for d in range(28, 32)}
    with w.factory() as db:
        types = sorted(db.scalars(select(Job.type).where(Job.status == JobStatus.QUEUED)))
        assert types == [JobType.PACK_BUILD, JobType.PREVIEW_RENDER]
        pack_job = db.scalars(select(Job).where(Job.type == JobType.PACK_BUILD.value)).one()
        assert pack_job.payload["study_uids"] == ["1.2.3.2"] and pack_job.payload["variant"] == "original"

    page = w.public.get(f"/requests/{req.id}")
    assert page.status_code == 200 and req.number in page.text and "/pack" not in page.text

    # Pack in chunks; a chunk at the wrong offset is told where to resume.
    data = b"PK" + bytes(range(256)) * 3
    sha = hashlib.sha256(data).hexdigest()
    bad = _put(
        w.bridge,
        f"/bridge/packs/{req.id}/zip?sha256={sha}",
        data[10:20],
        {"content-range": f"bytes 10-19/{len(data)}"},
    )
    assert bad.status_code == 409 and bad.json() == {"error": "offset mismatch", "offset": 0}  # type: ignore[attr-defined]
    _deliver_all(w, req, data)
    assert _only_request(w.factory).status == RequestStatus.READY
    sent = _deliver(w.factory).sent
    assert any(req.number in text and "gata" in text for _ch, _to, text in sent)
    assert not any("Matei" in text or "Rx" in text for _ch, _to, text in sent)  # no clinical content

    # Download: a password entered within the last 10 minutes (login counts).
    later = utcnow() + timedelta(minutes=11)
    monkeypatch.setattr(requests_public, "utcnow", lambda: later)
    url = f"/requests/{req.id}/pack"
    r = w.public.get(url, follow_redirects=False)
    assert r.status_code == 303 and "/reauth?next=" in r.headers["location"]
    page = w.public.get(f"/reauth?next={url}")
    wrong = w.public.post("/reauth", data={"csrf": csrf_of(page.text), "password": "nope nope", "next": url})
    assert wrong.status_code == 401
    _reauth(w, url)
    got = w.public.get(url)
    assert got.status_code == 200 and got.content == data
    assert f"AIRLOCK_{req.number}.zip" in got.headers["content-disposition"]
    resumed = w.public.get(url, headers={"range": "bytes=100-"})
    assert resumed.status_code == 206 and resumed.content == data[100:]  # does not count
    assert w.public.get(url).status_code == 200
    assert w.public.get(url).status_code == 200
    assert w.public.get(url).status_code == 410  # 3 downloads
    with w.factory() as db:
        assert db.scalars(select(Pack)).one().downloads == 3
        assert db.scalar(select(func.count()).where(AuditLog.action == "pack.download")) == 3

    # Preview: page, frames, bounds.
    pv = w.public.get(f"/requests/{req.id}/preview/{w.studies['DX']}")
    assert pv.status_code == 200 and "nu pentru diagnostic" in pv.text and 'data-source="url"' in pv.text
    frame = w.public.get(f"/requests/{req.id}/preview/{w.studies['DX']}/1/2.webp")
    assert (
        frame.status_code == 200 and frame.content == WEBP and frame.headers["content-type"] == "image/webp"
    )
    assert w.public.get(f"/requests/{req.id}/preview/{w.studies['DX']}/1/4.webp").status_code == 404
    assert w.public.get(f"/requests/{req.id}/preview/{w.studies['DX']}/2/1.webp").status_code == 404

    # Report: from the bridge, then shown to the requester.
    assert _put(w.bridge, "/bridge/reports/1.2.3.2", b"not a pdf").status_code == 400  # type: ignore[attr-defined]
    assert _put(w.bridge, "/bridge/reports/1.2.3.2", PDF).status_code == 200  # type: ignore[attr-defined]
    rep = w.public.get(f"/requests/{req.id}/report/{w.studies['DX']}")
    assert (
        rep.status_code == 200
        and rep.content == PDF
        and rep.headers["content-disposition"].startswith("inline")
    )


def test_hold_and_withdrawal_block_files_at_once(world: World) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    _deliver_all(w, req)
    frame = f"/requests/{req.id}/preview/{w.studies['DX']}/1/1.webp"
    assert w.public.get(frame).status_code == 200
    with w.factory.begin() as db:
        staff = Staff(username="rad", display_name="Rad", password_hash="x")
        db.add(staff)
        db.flush()
        study = db.get(Study, w.studies["DX"])
        assert study is not None
        release.place_hold(db, study, reason="clinical discussion", staff_id=staff.id)
    assert w.public.get(frame).status_code == 404
    page = w.public.get(f"/requests/{req.id}")
    assert "/pack" not in page.text and "nu mai este disponibilă" in page.text
    _reauth(w, f"/requests/{req.id}/pack")
    assert w.public.get(f"/requests/{req.id}/pack").status_code == 404

    with w.factory.begin() as db:
        study = db.get(Study, w.studies["DX"])
        assert study is not None
        release.lift_hold(db, study, staff_id=staff.id)
    assert w.public.get(frame).status_code == 200
    with w.factory.begin() as db:
        update = CatalogUpdate(
            patient=CatalogPatient(
                hospital_key="P0048213", display_name="Matei Marinescu", birth_date=date(2016, 4, 11)
            ),
            studies=[
                CatalogStudy(study_uid="1.2.3.1", study_date=utcnow().date(), modality="MR", complete=True)
            ],
        )
        catalog.apply_update(db, update, actor="bridge:test")
    assert _only_request(w.factory).status == RequestStatus.CANCELLED
    assert w.public.get(frame).status_code == 404


def test_only_releasable_studies_and_limits(world: World, settings: PortalSettings) -> None:
    w = world
    assert _request(w, "MR").status_code == 400  # type: ignore[attr-defined]  # no report yet
    assert _request(w, "DX", preview="", pack="").status_code == 400  # type: ignore[attr-defined]
    first = _request(w, "DX")
    again = _request(w, "DX")
    assert first.headers["location"] == again.headers["location"]  # type: ignore[attr-defined]  # merged
    assert settings.max_open_requests == 5
    for keys, form in [
        (("DX",), {"pack": ""}),
        (("DX",), {"preview": ""}),
        (("DX",), {"preview": "", "variant": "j2k"}),
        (("OLD",), {}),
    ]:
        assert _request(w, *keys, **form).status_code == 303  # type: ignore[attr-defined]
    assert _request(w, "DX", "OLD").status_code == 400  # type: ignore[attr-defined]  # 5 open already
    with w.factory() as db:
        assert db.scalar(select(func.count(RetrievalRequest.id))) == 5


def test_old_studies_wait_for_radiology(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    assert _request(w, "OLD").status_code == 303  # type: ignore[attr-defined]
    req = _only_request(w.factory)
    assert req.status == RequestStatus.PENDING
    with w.factory() as db:
        assert db.scalar(select(func.count(Job.id))) == 0

    _s, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "rad", secret, clock)
    board = staff.get("/requests")
    assert board.status_code == 200 and req.number in board.text
    r = staff.post(f"/requests/{req.id}/approve", data={"csrf": csrf, "note": "ok"}, follow_redirects=False)
    assert r.status_code == 303
    assert _only_request(w.factory).status == RequestStatus.APPROVED
    with w.factory() as db:
        assert db.scalar(select(func.count(Job.id))) == 2
    _deliver_all_old = _put(w.bridge, f"/bridge/previews/{req.id}/1.2.3.3", _preview_zip())
    assert _deliver_all_old.status_code == 200  # type: ignore[attr-defined]
    # Outside the window but approved for this request: visible in it.
    assert w.public.get(f"/requests/{req.id}").status_code == 200

    # Front desk may see requests but not decide.
    _f, fsecret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    desk = make_client(vhost=Vhost.STAFF)
    dcsrf = login(desk, "desk", fsecret, clock)
    assert (
        desk.post(f"/requests/{req.id}/reject", data={"csrf": dcsrf, "note": "no no no"}).status_code == 403
    )


def test_reject_and_extend_tell_the_requester(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    _request(w, "OLD")
    req = _only_request(w.factory)
    _s, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "rad", secret, clock)
    too_far = (req.due_at + timedelta(days=70)).date().isoformat()
    r = staff.post(
        f"/requests/{req.id}/extend", data={"csrf": csrf, "until": too_far, "reason": "archive tier is slow"}
    )
    assert r.status_code == 400
    until = (req.due_at + timedelta(days=30)).date().isoformat()
    r = staff.post(f"/requests/{req.id}/extend", data={"csrf": csrf, "until": until, "reason": "short"})
    assert r.status_code == 400
    r = staff.post(
        f"/requests/{req.id}/extend",
        data={"csrf": csrf, "until": until, "reason": "archive tier is slow"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert _only_request(w.factory).extended_until is not None
    r = staff.post(
        f"/requests/{req.id}/reject",
        data={"csrf": csrf, "note": "study belongs elsewhere"},
        follow_redirects=False,
    )
    assert r.status_code == 303 and _only_request(w.factory).status == RequestStatus.REJECTED
    with w.factory() as db:
        templates = set(db.scalars(select(Notification.template)))
    assert {"sms.extended", "sms.rejected"} <= templates
    assert "study belongs elsewhere" in w.public.get(f"/requests/{req.id}").text


def test_other_requesters_see_nothing(world: World, make_client: Callable[..., TestClient]) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    with w.factory.begin() as db:
        db.add(
            Requester(
                display_name="Other",
                phone_e164="+40733000000",
                phone_verified_at=utcnow(),
                password_hash=hash_password(PASSWORD),
                locale="ro",
                active=True,
            )
        )
    other = make_client()
    page = other.get("/login")
    other.post("/login", data={"csrf": csrf_of(page.text), "phone": "0733000000", "password": PASSWORD})
    sms = _last_sms_code(w.factory)
    page = other.get("/login/sms")
    other.post("/login/sms", data={"csrf": csrf_of(page.text), **_cells(sms)})
    assert other.get(f"/requests/{req.id}").status_code == 404
    assert other.get(f"/requests/{req.id}/preview/{w.studies['DX']}/1/1.webp").status_code == 404
    assert make_client().get(f"/requests/{req.id}", follow_redirects=False).status_code == 303  # to login


# -- bridge deliveries ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "archive",
    [
        _preview_zip(extra={"../evil.webp": WEBP}),
        _preview_zip(extra={"1/9.webp": WEBP}),
        _preview_zip(index={"series": [{"label": "x", "frames": 5, "width": 512, "height": 512}]}),
        _preview_zip(index={"series": "nope"}),
        b"not a zip at all",
    ],
)
def test_bad_preview_archives_are_refused(world: World, archive: bytes) -> None:
    _request(world, "DX")
    req = _only_request(world.factory)
    r = _put(world.bridge, f"/bridge/previews/{req.id}/1.2.3.2", archive)
    assert r.status_code == 400  # type: ignore[attr-defined]
    assert not list((Path(world.public.app.state.settings.files_dir) / "previews").rglob("*.webp"))  # type: ignore[attr-defined]


def test_preview_frames_must_be_webp(world: World) -> None:
    _request(world, "DX")
    req = _only_request(world.factory)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "index.json", json.dumps({"series": [{"label": "x", "frames": 1, "width": 8, "height": 8}]})
        )
        z.writestr("1/1.webp", b"<html>")
    assert _put(world.bridge, f"/bridge/previews/{req.id}/1.2.3.2", buf.getvalue()).status_code == 400  # type: ignore[attr-defined]


def test_pack_checksum_mismatch_restarts(world: World) -> None:
    _request(world, "DX")
    req = _only_request(world.factory)
    data = b"0123456789"
    r = _put(
        world.bridge,
        f"/bridge/packs/{req.id}/zip?sha256={'0' * 64}",
        data,
        {"content-range": f"bytes 0-9/{len(data)}"},
    )
    assert r.status_code == 422 and r.json()["offset"] == 0  # type: ignore[attr-defined]
    with world.factory() as db:
        assert db.scalar(select(func.count(Pack.id))) == 0
    _upload_pack(world, req, data, chunk=4)
    with world.factory() as db:
        assert db.scalars(select(Pack)).one().sha256 == hashlib.sha256(data).hexdigest()


def test_uploads_need_a_building_request_and_a_signature(world: World) -> None:
    _request(world, "DX")
    req = _only_request(world.factory)
    body = _preview_zip()
    unsigned = world.bridge.put(f"/bridge/previews/{req.id}/1.2.3.2", content=body)
    assert unsigned.status_code == 401
    assert _put(world.bridge, f"/bridge/previews/{uuid.uuid4()}/1.2.3.2", body).status_code == 409  # type: ignore[attr-defined]
    assert _put(world.bridge, f"/bridge/previews/{req.id}/1.2.3.1", body).status_code == 409  # type: ignore[attr-defined]  # not in request
    assert (
        _put(
            world.bridge,
            f"/bridge/packs/{req.id}/iso?sha256={'0' * 64}",
            b"x",
            {"content-range": "bytes 0-0/1"},
        ).status_code
        == 409
    )  # type: ignore[attr-defined]


def test_failed_job_fails_the_request_and_staff_retry(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    with w.factory.begin() as db:
        job = db.scalars(select(Job).where(Job.type == JobType.PACK_BUILD.value)).one()
        job.max_attempts = 1
    claim = json.dumps({"worker": "w1", "types": ["pack.build"]}).encode()
    h = sign(BRIDGE_KEY_ID, BRIDGE_KEY, "POST", "/bridge/jobs/claim", claim) | {
        "x-client-verify": "SUCCESS",
        "content-type": "application/json",
    }
    job_id = w.bridge.post("/bridge/jobs/claim", content=claim, headers=h).json()["jobs"][0]["id"]
    fail = json.dumps({"worker": "w1", "error": "C-GET refused", "retryable": True}).encode()
    path = f"/bridge/jobs/{job_id}/fail"
    h = sign(BRIDGE_KEY_ID, BRIDGE_KEY, "POST", path, fail) | {
        "x-client-verify": "SUCCESS",
        "content-type": "application/json",
    }
    assert w.bridge.post(path, content=fail, headers=h).status_code == 200
    failed = _only_request(w.factory)
    assert failed.status == RequestStatus.FAILED and "C-GET" in (failed.last_error or "")

    _s, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "rad", secret, clock)
    assert "C-GET" in staff.get("/requests").text
    r = staff.post(f"/requests/{req.id}/retry", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and _only_request(w.factory).status == RequestStatus.APPROVED


# -- reports ----------------------------------------------------------------------------------------


def test_orthopedic_report_releases_the_study_and_survives_sync(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    _s, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "rad", secret, clock)
    mr = w.studies["MR"]
    page = staff.get(f"/patients/{w.patient_id}/studies")
    assert page.status_code == 200 and "RM genunchi" in page.text
    bad = staff.post(
        f"/studies/{mr}/report",
        data={"csrf": csrf},
        files={"report": ("r.pdf", b"GIF89a", "application/pdf")},
    )
    assert bad.status_code == 400
    r = staff.post(
        f"/studies/{mr}/report",
        data={"csrf": csrf},
        files={"report": ("r.pdf", PDF, "application/pdf")},
        follow_redirects=False,
    )
    assert r.status_code == 303
    with w.factory.begin() as db:
        study = db.get(Study, mr)
        assert study is not None and (study.report_status, study.report_source) == ("final", "orthopedic")
        update = CatalogUpdate(
            patient=CatalogPatient(
                hospital_key="P0048213", display_name="Matei Marinescu", birth_date=date(2016, 4, 11)
            ),
            studies=[
                CatalogStudy(
                    study_uid=s.study_uid,
                    accession=s.accession,
                    study_date=s.study_date,
                    modality=s.modality,
                    complete=True,
                    report_status="none" if s.id == mr else s.report_status,  # type: ignore[arg-type]
                    report_source=None if s.id == mr else s.report_source,
                )  # type: ignore[arg-type]
                for s in db.scalars(select(Study))
            ],
        )
        catalog.apply_update(db, update, actor="bridge:test")
    with w.factory() as db:
        study = db.get(Study, mr)
        assert study is not None and study.report_status == "final"
        # Final radiology reports without a file are fetched; the orthopedic one is not.
        payloads = [j.payload for j in db.scalars(select(Job).where(Job.type == JobType.REPORT_FETCH.value))]
        assert sorted(p["study_uid"] for p in payloads) == ["1.2.3.2", "1.2.3.3"]
        assert db.scalars(select(ReportFile)).one().source == "orthopedic"
    assert _request(w, "MR").status_code == 303  # type: ignore[attr-defined]
    assert staff.get(f"/studies/{mr}/report").content == PDF


def test_release_exception_and_hold_from_the_back_office(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    _s, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "rad", secret, clock)
    mr = w.studies["MR"]
    r = staff.post(
        f"/studies/{mr}/exception",
        data={"csrf": csrf, "category": "urgent_consultation", "motivation": "short"},
    )
    assert r.status_code == 400
    r = staff.post(
        f"/studies/{mr}/exception",
        data={
            "csrf": csrf,
            "category": "urgent_consultation",
            "motivation": "consult at the county hospital tomorrow",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert _request(w, "MR").status_code == 303  # type: ignore[attr-defined]
    r = staff.post(
        f"/studies/{w.studies['DX']}/hold",
        data={"csrf": csrf, "reason": "awaiting discussion"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "Rx genunchi" not in w.public.get("/visits").text  # held: hidden
    r = staff.post(f"/studies/{w.studies['DX']}/hold/lift", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and "Rx genunchi" in w.public.get("/visits").text


# -- small pieces -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("start", "months", "expected"),
    [
        (datetime(2026, 1, 31, 10, tzinfo=UTC), 1, datetime(2026, 2, 28, 10, tzinfo=UTC)),
        (datetime(2026, 12, 15, tzinfo=UTC), 1, datetime(2027, 1, 15, tzinfo=UTC)),
        (datetime(2028, 1, 31, tzinfo=UTC), 1, datetime(2028, 2, 29, tzinfo=UTC)),
        (datetime(2026, 11, 30, tzinfo=UTC), 3, datetime(2027, 2, 28, tzinfo=UTC)),
    ],
)
def test_add_months(start: datetime, months: int, expected: datetime) -> None:
    assert retrieval.add_months(start, months) == expected


def test_lighttpd_sends_the_file_in_production(world: World, settings: PortalSettings) -> None:
    """X-Sendfile with the file's absolute path, under lighttpd's x-sendfile-docroot (SPEC D97)."""
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    _deliver_all(w, req)
    w.public.app.state.settings = settings.model_copy(  # type: ignore[attr-defined]
        update={"accel_redirect": True, "web_server": "lighttpd"}
    )
    r = w.public.get(f"/requests/{req.id}/preview/{w.studies['DX']}/1/1.webp")
    assert r.status_code == 200 and r.content == b"" and "x-accel-redirect" not in r.headers
    sent = Path(r.headers["x-sendfile"])
    assert (
        sent.is_absolute()
        and sent.is_relative_to(settings.files_dir)
        and sent.read_bytes().startswith(b"RIFF")
    )
    assert (
        r.headers["content-disposition"].startswith("inline")
        or "attachment" in r.headers["content-disposition"]
    )


def test_nginx_sends_the_file_in_production(world: World, settings: PortalSettings) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    _deliver_all(w, req)
    w.public.app.state.settings = settings.model_copy(update={"accel_redirect": True})  # type: ignore[attr-defined]
    r = w.public.get(f"/requests/{req.id}/preview/{w.studies['DX']}/1/1.webp")
    assert r.status_code == 200 and r.content == b""
    accel = r.headers["x-accel-redirect"]
    assert accel.startswith("/_protected/previews/") and accel.endswith("/1/1.webp")
