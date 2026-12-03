# ruff: noqa: F811  (pytest fixtures imported from test_retrieval)
"""M4c: desk media requests, file expiry, the deadline digest, the access history and the
request metrics."""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal import files, metrics
from airlock.portal.models import (
    Notification,
    Pack,
    Preview,
    RequestStatus,
    RetrievalRequest,
    Role,
)
from airlock.portal.services import housekeeping
from airlock.shared.jobs import Job
from tests.portal.staff_support import Clock, login, make_staff
from tests.portal.test_retrieval import (  # noqa: F401  (fixtures)
    World,
    _deliver_all,
    _only_request,
    _put,
    _request,
    clock,
    no_access_cache,
    settings,
    world,
)


def _upload(w: World, req: RetrievalRequest, kind: str, data: bytes) -> None:
    sha = hashlib.sha256(data).hexdigest()
    r = _put(
        w.bridge,
        f"/bridge/packs/{req.id}/{kind}?sha256={sha}",
        data,
        {"content-range": f"bytes 0-{len(data) - 1}/{len(data)}"},
    )
    assert r.status_code == 200, r.text  # type: ignore[attr-defined]


def _desk(
    w: World, make_client: Callable[..., TestClient], factory: sessionmaker[Session], clock: Clock
) -> tuple[TestClient, str]:
    _s, secret = make_staff(factory, "desk", [Role.FRONT_DESK])
    staff = make_client(vhost=Vhost.STAFF)
    return staff, login(staff, "desk", secret, clock)


# -- desk media (SPEC § 7.3) ---------------------------------------------------------------------------


def test_desk_cd_is_built_downloaded_and_handed_over(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    staff, csrf = _desk(w, make_client, db_factory, clock)
    page = staff.get(f"/patients/{w.patient_id}/studies")
    assert page.status_code == 200
    assert f'value="{w.studies["DX"]}"' in page.text and f'value="{w.studies["OLD"]}"' in page.text
    assert f'value="{w.studies["MR"]}"' not in page.text  # no final report: not offered

    form = {"csrf": csrf, "recipient_name": "Andreea  Marinescu", "media": "cd"}
    r = staff.post(f"/patients/{w.patient_id}/desk-requests", data=form | {"study[]": [str(w.studies["MR"])]})
    assert r.status_code == 400  # the report gate applies at the desk too
    r = staff.post(f"/patients/{w.patient_id}/desk-requests", data=form)
    assert r.status_code == 400  # nothing chosen
    r = staff.post(
        f"/patients/{w.patient_id}/desk-requests",
        data=form | {"recipient_name": " ", "study[]": [str(w.studies["DX"])]},
    )
    assert r.status_code == 400
    r = staff.post(
        f"/patients/{w.patient_id}/desk-requests",
        data=form | {"study[]": [str(w.studies["DX"]), str(w.studies["OLD"])]},  # the window does not apply
        follow_redirects=False,
    )
    assert r.status_code == 303
    req = _only_request(w.factory)
    assert req.channel == "desk" and req.status == RequestStatus.APPROVED
    assert req.wants_iso and not req.wants_pack and not req.wants_preview
    assert req.recipient_name == "Andreea Marinescu"
    with w.factory() as db:
        job = db.scalars(select(Job)).one()
        assert job.type == "pack.build" and job.payload["iso"] and not job.payload["zip"]

    assert staff.get(f"/requests/{req.id}/media/iso").status_code == 404  # not ready yet
    r = staff.post(f"/requests/{req.id}/delivered", data={"csrf": csrf})
    assert r.status_code == 400

    iso = b"CD001-image-bytes" * 10
    _upload(w, req, "iso", iso)
    assert _only_request(w.factory).status == RequestStatus.READY
    page = staff.get(f"/requests/{req.id}")
    assert f"/requests/{req.id}/media/iso" in page.text
    r = staff.get(f"/requests/{req.id}/media/iso")
    assert r.status_code == 200 and r.content == iso
    assert staff.get(f"/requests/{req.id}/media/zip").status_code == 404
    with w.factory() as db:
        templates = set(db.scalars(select(Notification.template)))
    assert not templates & {"sms.ready", "email.ready"}  # in person: nobody to notify

    r = staff.post(f"/requests/{req.id}/delivered", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and _only_request(w.factory).status == RequestStatus.DELIVERED
    assert staff.get(f"/requests/{req.id}/media/iso").status_code == 404


def test_radiology_cannot_make_desk_media(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    _s, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "rad", secret, clock)
    r = staff.post(
        f"/patients/{w.patient_id}/desk-requests",
        data={"csrf": csrf, "recipient_name": "X Y", "media": "usb", "study[]": [str(w.studies["DX"])]},
    )
    assert r.status_code == 403


# -- file expiry (SPEC § 13) -------------------------------------------------------------------------


def test_purge_removes_expired_files_and_closes_the_request(world: World, settings: PortalSettings) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    _deliver_all(w, req)
    assert _only_request(w.factory).status == RequestStatus.READY
    with w.factory() as db:
        pack = db.scalars(select(Pack)).one()
        preview = db.scalars(select(Preview)).one()
    pack_file = files.path(settings, "packs", req.id.hex, pack.file_name)
    preview_dir = files.path(settings, "previews", preview.id.hex)
    assert pack_file.exists() and preview_dir.exists()
    stale = files.root(settings, "staging") / "old.part"
    stale.write_bytes(b"x")
    old = time.time() - 3 * 86400
    os.utime(stale, (old, old))

    with w.factory.begin() as db:
        assert housekeeping.purge_files(db, settings) == housekeeping.Purged(staging=1)
    assert pack_file.exists()

    with w.factory.begin() as db:
        out = housekeeping.purge_files(db, settings, now=pack.expires_at + timedelta(seconds=1))
    assert (out.packs, out.previews, out.expired_requests) == (1, 1, 1)
    assert not pack_file.exists() and not preview_dir.exists()
    assert not files.path(settings, "packs", req.id.hex).exists()
    assert _only_request(w.factory).status == RequestStatus.EXPIRED
    assert w.public.get(f"/requests/{req.id}/pack").status_code == 404


def test_used_up_pack_is_purged(world: World, settings: PortalSettings) -> None:
    w = world
    _request(w, "DX")
    req = _only_request(w.factory)
    _deliver_all(w, req)
    with w.factory.begin() as db:
        pack = db.scalars(select(Pack)).one()
        pack.downloads = pack.max_downloads
    with w.factory.begin() as db:
        out = housekeeping.purge_files(db, settings)
    assert out.packs == 1 and out.previews == 0 and out.expired_requests == 0  # preview still live


# -- deadline digest (SPEC § 8) ----------------------------------------------------------------------


def test_digest_counts_and_escalates_when_overdue(world: World, settings: PortalSettings) -> None:
    w = world
    settings = settings.model_copy(
        update={"digest_recipients": ["rad@example.org"], "escalation_recipients": ["head@example.org"]}
    )
    _request(w, "OLD")  # waits for radiology
    req = _only_request(w.factory)
    with w.factory.begin() as db:
        d = housekeeping.queue_digest(db, settings)
    assert (d.open, d.pending, d.overdue) == (1, 1, 0)
    with w.factory() as db:
        emails = db.scalars(select(Notification).where(Notification.channel == "email"))
        sent = [(n.recipient, n.template) for n in emails]
    assert sent == [("rad@example.org", "email.digest")]

    with w.factory.begin() as db:
        d = housekeeping.queue_digest(db, settings, now=req.due_at + timedelta(days=1))
    assert d.overdue == 1
    with w.factory() as db:
        rows = list(db.scalars(select(Notification).where(Notification.template == "email.escalation")))
    assert [n.recipient for n in rows] == ["head@example.org"]
    assert str(req.number) not in str(rows[0].params)  # counts only


# -- access history and metrics ----------------------------------------------------------------------


def test_history_shows_who_saw_the_patient(
    world: World, make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    w = world
    staff, _csrf = _desk(w, make_client, db_factory, clock)
    assert staff.get(f"/patients/{w.patient_id}/studies").status_code == 200
    _request(w, "DX")
    page = w.public.get(f"/patients/{w.patient_id}/history")
    assert page.status_code == 200
    with w.factory() as db:
        lines = housekeeping.access_history(db, w.patient_id, viewer_id=w.requester_id)
    whos = {(line.who, line.action) for line in lines}
    assert ("you", "request.create") in whos
    assert any(who == "staff" for who, _ in whos)
    assert all(line.name is None for line in lines if line.who == "staff")  # no staff names
    assert "desk" not in page.text  # staff username never shown

    other = make_client()
    assert other.get(f"/patients/{w.patient_id}/history", follow_redirects=False).status_code in (303, 401)


def test_request_metrics(world: World) -> None:
    w = world
    _request(w, "DX")
    with w.factory() as db:
        text = metrics.render(db, files_used_percent=12.34)
    assert 'airlock_requests{channel="online",status="approved"} 1' in text
    assert "airlock_requests_overdue 0" in text
    assert "airlock_files_used_percent 12.3" in text
