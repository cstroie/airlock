# ruff: noqa: F811  (pytest fixtures imported from test_retrieval)
"""M6a: uploads on the portal (SPEC § 10.1-10.3): tus, sealed staging, scanning, archive
limits, the three channels (patient, one-time provider link, desk CD ingest) and the
bridge's read of a scanned file."""

from __future__ import annotations

import base64
import io
import uuid
import zipfile
from collections.abc import Callable, Iterable
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal import files
from airlock.portal.models import Role, Upload, UploadLink, UploadStatus
from airlock.portal.services import uploads
from airlock.shared.bridge_protocol import sign
from airlock.shared.jobs import Job
from tests.conftest import BRIDGE_KEY, BRIDGE_KEY_ID
from tests.portal.staff_support import Clock, login, make_staff
from tests.portal.test_retrieval import (  # noqa: F401  (fixtures)
    World,
    clock,
    no_access_cache,
    settings,
    world,
)

DICOM = bytes(128) + b"DICM" + b"\x02\x00\x10\x00UI\x14\x001.2.840.10008.1.2.1\x00" + b"pixel data " * 2000


class FakeScanner:
    def __init__(self, found: str | None = None) -> None:
        self.found, self.seen = found, b""

    def scan(self, chunks: Iterable[bytes]) -> str | None:
        for c in chunks:
            self.seen += c
        return self.found


def _csrf(client: TestClient, url: str) -> str:
    page = client.get(url)
    assert page.status_code == 200, page.text
    return page.text.split('name="csrf" value="')[1].split('"')[0]


def _send(client: TestClient, create: str, csrf: str, name: str, data: bytes, chunk: int = 7000) -> str:
    h = {"tus-resumable": "1.0.0", "x-csrf-token": csrf}
    meta = "filename " + base64.b64encode(name.encode()).decode()
    r = client.post(create, headers=h | {"upload-length": str(len(data)), "upload-metadata": meta})
    assert r.status_code == 201, r.text
    url = r.headers["location"]
    offset = 0
    while offset < len(data):
        r = client.patch(
            url,
            content=data[offset : offset + chunk],
            headers=h | {"upload-offset": str(offset), "content-type": "application/offset+octet-stream"},
        )
        assert r.status_code == 204, r.text
        offset = int(r.headers["upload-offset"])
    return url


def _upload(factory: sessionmaker[Session]) -> Upload:
    with factory() as db:
        up = db.scalars(select(Upload).order_by(Upload.created_at.desc())).first()
        assert up is not None
        db.expunge(up)
        return up


def _scan(
    factory: sessionmaker[Session], settings: PortalSettings, scanner: FakeScanner | None
) -> dict[str, int]:
    with factory() as db:
        out = uploads.scan_pending(db, settings, uploads.box_for(settings), scanner)
        db.commit()
        return out


def _bridge_get(bridge: TestClient, path: str) -> object:
    h = sign(BRIDGE_KEY_ID, BRIDGE_KEY, "GET", path, b"") | {"x-client-verify": "SUCCESS"}
    return bridge.get(path, headers=h)


def test_patient_upload_is_staged_sealed_scanned_and_queued(
    world: World,
    settings: PortalSettings,
    db_factory: sessionmaker[Session],
    make_client: Callable[..., TestClient],
) -> None:
    w = world
    csrf = _csrf(w.public, f"/patients/{w.patient_id}/uploads")
    r = w.public.post(f"/patients/{w.patient_id}/uploads", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    page = r.headers["location"]
    upload_id = page.rsplit("/", 1)[1]
    create = f"/uploads/{upload_id}/files"

    h = {"tus-resumable": "1.0.0", "x-csrf-token": csrf}
    r = w.public.post(
        create,
        headers=h
        | {
            "upload-length": "10",
            "upload-metadata": "filename " + base64.b64encode(b"CD/setup.exe").decode(),
        },
    )
    assert r.status_code == 415  # programs are never accepted
    assert w.public.post(create, headers={"upload-length": "10"}).status_code == 403  # no CSRF token

    url = _send(w.public, create, csrf, "CD/DICOM/IM0001", DICOM)
    head = w.public.head(url, headers={"tus-resumable": "1.0.0"})
    assert head.headers["upload-offset"] == str(len(DICOM))
    r = w.public.patch(
        url,
        content=b"x",
        headers=h | {"upload-offset": "5", "content-type": "application/offset+octet-stream"},
    )
    assert r.status_code == 409 and r.headers["upload-offset"] == str(len(DICOM))
    _send(w.public, create, csrf, "report.pdf", b"%PDF-1.4 external report")
    _send(w.public, create, csrf, "CD/README.TXT", b"burned with some tool")

    sealed = b"".join(
        p.read_bytes() for p in files.path(settings, "uploads", uuid.UUID(upload_id).hex).iterdir()
    )
    assert b"pixel data" not in sealed and b"%PDF" not in sealed  # sealed at rest

    # Another account holder, or a browser without a session, cannot touch it.
    stranger = make_client()
    assert stranger.get(page).status_code == 404
    assert stranger.head(url).status_code == 404

    r = w.public.post(
        f"/uploads/{upload_id}/submit",
        data={
            "csrf": csrf,
            "summary": '{"studies": [{"patient": "MARINESCU MATEI", "modality": "MR"}]}',
            "note": "RMN din 2025",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    up = _upload(db_factory)
    assert (
        up.status == UploadStatus.SUBMITTED
        and up.file_count == 3
        and up.summary["studies"][0]["modality"] == "MR"
    )
    assert w.public.post(create, headers=h | {"upload-length": "3"}).status_code == 409  # closed

    scanner = FakeScanner()
    assert _scan(db_factory, settings, scanner) == {"scanned": 1}
    assert b"pixel data" in scanner.seen
    up = _upload(db_factory)
    assert up.status == UploadStatus.SCANNED and up.provenance == "EXT-PAT"
    with db_factory() as db:
        job = db.scalars(select(Job)).one()
        kinds = {f["name"]: f["kind"] for f in job.payload["files"]}
    assert job.type == "upload.import" and job.payload["automatic"] is False
    assert kinds == {"CD/DICOM/IM0001": "dicom", "report.pdf": "pdf"}  # the README is not forwarded

    dicom_id = next(f.id for f in up.files if f.name == "CD/DICOM/IM0001")
    got = _bridge_get(w.bridge, f"/bridge/uploads/{up.id}/files/{dicom_id}")
    assert got.status_code == 200 and got.content == DICOM  # type: ignore[attr-defined]


def test_malware_and_archive_limits_reject_and_delete(
    world: World, settings: PortalSettings, db_factory: sessionmaker[Session]
) -> None:
    w = world
    csrf = _csrf(w.public, f"/patients/{w.patient_id}/uploads")

    def one(name: str, data: bytes) -> Upload:
        r = w.public.post(f"/patients/{w.patient_id}/uploads", data={"csrf": csrf}, follow_redirects=False)
        upload_id = r.headers["location"].rsplit("/", 1)[1]
        _send(w.public, f"/uploads/{upload_id}/files", csrf, name, data)
        w.public.post(f"/uploads/{upload_id}/submit", data={"csrf": csrf})
        return _upload(db_factory)

    one("IM1", DICOM)
    assert _scan(db_factory, settings, FakeScanner("Eicar-Signature")) == {"rejected": 1}
    up = _upload(db_factory)
    assert up.status == UploadStatus.REJECTED and up.scan_result == "malware:Eicar-Signature"
    assert not files.path(settings, "uploads", up.id.hex).exists()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../etc/cron.d/x", "boom")
    one("cd.zip", buf.getvalue())
    _scan(db_factory, settings, FakeScanner())
    assert _upload(db_factory).scan_result == "archive:path"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("bomb.bin", bytes(5_000_000))
    one("bomb.zip", buf.getvalue())
    _scan(db_factory, settings, FakeScanner())
    assert _upload(db_factory).scan_result == "archive:ratio"

    one("notes.txt", b"only text")
    _scan(db_factory, settings, FakeScanner())
    assert _upload(db_factory).scan_result == "nothing_usable"


def test_provider_link_and_desk_ingest(
    world: World,
    settings: PortalSettings,
    db_factory: sessionmaker[Session],
    make_client: Callable[..., TestClient],
    clock: Clock,
) -> None:
    w = world
    _s, secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "desk", secret, clock)
    page = staff.get(f"/patients/{w.patient_id}/studies")
    assert (
        f"/patients/{w.patient_id}/upload-links" in page.text
        and f"/patients/{w.patient_id}/ingest" in page.text
    )

    r = staff.post(
        f"/patients/{w.patient_id}/upload-links",
        data={"csrf": csrf, "provider_name": "Clinica Medicis", "days": "3"},
    )
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    link_url = r.text.split('<dd class="mono">')[1].split("<")[0]
    pin = r.text.split('<span class="pt-code">')[1].split("<")[0]
    path = link_url.removeprefix("http://testserver")

    provider = make_client()
    c = _csrf(provider, path)
    assert (
        provider.post(path, data={"csrf": c, "pin": "999999" if pin != "999999" else "111111"}).status_code
        == 400
    )
    r = provider.post(path, data={"csrf": c, "pin": pin}, follow_redirects=False)
    assert r.status_code == 303
    page = r.headers["location"]
    upload_id = page.rsplit("/", 1)[1]
    assert "Clinica Medicis" in provider.get(page).text
    _send(provider, f"/uploads/{upload_id}/files", c, "IM0001", DICOM)
    assert (
        provider.post(f"/uploads/{upload_id}/submit", data={"csrf": c}, follow_redirects=False).status_code
        == 303
    )
    assert provider.get(path).status_code == 404  # used once
    with db_factory() as db:
        link = db.scalars(select(UploadLink)).one()
        assert link.used_at is not None
    _scan(db_factory, settings, None)
    with db_factory() as db:
        job = db.scalars(select(Job)).one()
    assert job.payload["automatic"] is True and job.payload["provenance"] == "EXT-PRV"

    # Desk CD ingest on the staff site: the patient is fixed by staff.
    r = staff.post(f"/patients/{w.patient_id}/ingest", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    ingest = r.headers["location"]
    upload_id = ingest.rsplit("/", 1)[1]
    assert staff.get(ingest).status_code == 200
    _send(staff, f"/ingest/{upload_id}/files", csrf, "DICOM/IM1", DICOM)
    r = staff.post(
        f"/ingest/{upload_id}/submit", data={"csrf": csrf, "summary": "not json"}, follow_redirects=False
    )
    assert r.status_code == 303
    up = _upload(db_factory)
    assert up.channel == "desk" and up.status == UploadStatus.SUBMITTED and up.provenance == "EXT-CD"

    _r, rad_secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    rad = make_client(vhost=Vhost.STAFF)
    rad_csrf = login(rad, "rad", rad_secret, clock)
    assert rad.post(f"/patients/{w.patient_id}/ingest", data={"csrf": rad_csrf}).status_code == 403


def test_unfinished_uploads_are_discarded(
    world: World, settings: PortalSettings, db_factory: sessionmaker[Session]
) -> None:
    w = world
    csrf = _csrf(w.public, f"/patients/{w.patient_id}/uploads")
    r = w.public.post(f"/patients/{w.patient_id}/uploads", data={"csrf": csrf}, follow_redirects=False)
    upload_id = r.headers["location"].rsplit("/", 1)[1]
    h = {"tus-resumable": "1.0.0", "x-csrf-token": csrf}
    meta = "filename " + base64.b64encode(b"IM1").decode()
    r = w.public.post(
        f"/uploads/{upload_id}/files", headers=h | {"upload-length": "100", "upload-metadata": meta}
    )
    assert r.status_code == 201
    assert (
        w.public.post(f"/uploads/{upload_id}/submit", data={"csrf": csrf}).status_code == 200
    )  # incomplete: refused
    with db_factory.begin() as db:
        up = db.get(Upload, uuid.UUID(upload_id))
        assert up is not None and up.status == UploadStatus.OPEN
        up.created_at -= timedelta(hours=settings.upload_open_hours + 1)
    with db_factory.begin() as db:
        assert uploads.purge(db, settings)["abandoned"] == 1
    assert _upload(db_factory).status == UploadStatus.DISCARDED


def _in_review(
    factory: sessionmaker[Session], settings: PortalSettings, patient_id: uuid.UUID, staff_id: uuid.UUID
) -> Upload:
    """A desk ingest that the bridge sent to review: one matching study, one that differs."""
    from airlock.portal.models import Patient

    box = uploads.box_for(settings)
    with factory.begin() as db:
        patient = db.get(Patient, patient_id)
        assert patient is not None
        up = uploads.start_desk(db, staff_id=staff_id, patient=patient, settings=settings, ip=None)
        db.flush()
        f = uploads.create_file(db, settings, up, name="IM1", length=len(DICOM))
        db.flush()
        uploads.append(db, settings, box, up, f, offset=0, data=DICOM)
        db.flush()
        db.refresh(up)
        uploads.submit(db, up, summary={}, note="", ip=None)
        upload_id = up.id
    _scan(factory, settings, None)
    study = {"study_date": "20261101", "modality": "CT", "instances": 3, "id_equal": False}
    with factory.begin() as db:
        uploads.record_result(
            db,
            settings,
            upload_id,
            {
                "outcome": "review",
                "reason": "always_reviewed",
                "documents": 1,
                "studies": [
                    study
                    | {"study_uid": "1.2.3.1", "source_name": "MARINESCU MATEI", "thumbnail": "UklGRg=="},
                    study
                    | {
                        "study_uid": "1.2.3.2",
                        "differences": ["birth_date"],
                        "source_patient_id": "*********3456",
                    },
                    study | {"study_uid": "1.2.3.3", "exists": True},
                ],
            },
        )
    return _upload(factory)


def test_review_queue_approve_and_discard(
    world: World,
    settings: PortalSettings,
    db_factory: sessionmaker[Session],
    make_client: Callable[..., TestClient],
    clock: Clock,
) -> None:
    w = world
    desk_staff, desk_secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    rad_staff, rad_secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    desk, rad = make_client(vhost=Vhost.STAFF), make_client(vhost=Vhost.STAFF)
    desk_csrf = login(desk, "desk", desk_secret, clock)
    rad_csrf = login(rad, "rad", rad_secret, clock)

    up = _in_review(db_factory, settings, w.patient_id, desk_staff.id)
    assert up.status == UploadStatus.REVIEW
    assert desk.get("/uploads/review").status_code == 403
    queue = rad.get("/uploads/review")
    assert f"/uploads/{up.id}/review" in queue.text

    page = desk.get(f"/uploads/{up.id}/review")
    assert page.status_code == 200 and "data:image/webp;base64,UklGRg==" in page.text
    assert 'value="1.2.3.1"' in page.text and 'value="1.2.3.2"' not in page.text  # desk: exact only
    assert 'value="1.2.3.3"' not in page.text  # already in the PACS
    assert "*********3456" in page.text
    # the desk cannot take the differing study, nor one already in the PACS
    for uid in ("1.2.3.2", "1.2.3.3"):
        r = desk.post(f"/uploads/{up.id}/approve", data={"csrf": desk_csrf, "study": uid})
        assert r.status_code == 400
    assert desk.post(f"/uploads/{up.id}/approve", data={"csrf": desk_csrf}).status_code == 400  # nothing

    # a reviewer may take the differing study and the documents
    r = rad.post(
        f"/uploads/{up.id}/approve",
        data={
            "csrf": rad_csrf,
            "study": ["1.2.3.1", "1.2.3.2"],
            "documents": "1",
            "note": "same child, typo",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    with db_factory() as db:
        done = db.get(Upload, up.id)
        assert done is not None and done.status == UploadStatus.SCANNED
        assert done.reviewed_by == rad_staff.id and done.review_note == "same child, typo"
        approved = [j for j in db.scalars(select(Job)) if "approved" in j.payload]
        assert len(approved) == 1
        assert approved[0].payload["approved"] == {"studies": ["1.2.3.1", "1.2.3.2"], "documents": True}
    assert (
        rad.post(f"/uploads/{up.id}/approve", data={"csrf": rad_csrf, "study": "1.2.3.1"}).status_code == 400
    )

    # discard: reason required, files deleted
    up2 = _in_review(db_factory, settings, w.patient_id, desk_staff.id)
    assert desk.post(f"/uploads/{up2.id}/reject", data={"csrf": desk_csrf, "note": ""}).status_code == 400
    r = desk.post(
        f"/uploads/{up2.id}/reject", data={"csrf": desk_csrf, "note": "wrong CD"}, follow_redirects=False
    )
    assert r.status_code == 303
    with db_factory() as db:
        gone = db.get(Upload, up2.id)
        assert (
            gone is not None and gone.status == UploadStatus.DISCARDED and gone.files_deleted_at is not None
        )
    assert not files.path(settings, "uploads", up2.id.hex).exists()


def test_the_uploader_is_told_what_became_of_each_study(
    world: World, settings: PortalSettings, db_factory: sessionmaker[Session]
) -> None:
    """M17: new, partly new, already there and refused studies each carry an explanation."""
    w = world
    csrf = _csrf(w.public, f"/patients/{w.patient_id}/uploads")
    r = w.public.post(f"/patients/{w.patient_id}/uploads", data={"csrf": csrf}, follow_redirects=False)
    page = r.headers["location"]
    upload_id = uuid.UUID(page.rsplit("/", 1)[1])
    _send(w.public, f"/uploads/{upload_id}/files", csrf, "CD/DICOM/IM0001", DICOM)
    w.public.post(f"/uploads/{upload_id}/submit", data={"csrf": csrf}, follow_redirects=False)
    _scan(db_factory, settings, None)

    def study(uid: str, status: str, **more: object) -> dict[str, object]:
        return {
            "study_uid": uid,
            "study_date": "20261101",
            "modality": "CT",
            "instances": 3,
            "status": status,
            "exists": status in ("present", "conflict"),
            **more,
        }

    with db_factory.begin() as db:
        uploads.record_result(
            db,
            settings,
            upload_id,
            {
                "outcome": "review",
                "reason": "conflict",
                "studies": [
                    study("1.2.3.1", "new", imported=True),
                    study("1.2.3.2", "partial", series_new=1, series_skipped=2),
                    study("1.2.3.3", "present", series_skipped=2),
                    study("1.2.3.4", "conflict", conflicts=["study_date", "instance"]),
                ],
            },
        )
    text = w.public.get(page).text
    for label in ("Nouă", "Parțial nouă", "Deja în arhiva", "Refuzată", "altă dată a investigației"):
        assert label in text, label
    assert "1 serii noi, 2 deja existente" in text
