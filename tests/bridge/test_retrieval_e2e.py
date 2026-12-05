"""M4 end to end: a released study goes from the PACS through the real bridge worker to
a preview and an IHE PDI pack on the portal, with the radiology report from HippoBridge."""

from __future__ import annotations

import hashlib
import io
import zipfile
from collections.abc import Iterator
from datetime import date, timedelta
from pathlib import Path

import pytest
from pydicom import dcmread
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.worker import Worker
from airlock.config import PortalSettings
from airlock.portal import files
from airlock.portal.crypto import hash_password
from airlock.portal.models import (
    AccessGrant,
    Basis,
    GrantScope,
    Notification,
    Pack,
    Patient,
    Preview,
    Relation,
    ReportFile,
    Requester,
    RequestStatus,
    RetrievalRequest,
    Study,
)
from airlock.portal.services import retrieval
from airlock.shared import jobs
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job, JobStatus
from tests.bridge.fake_hippo import FakeHippo
from tests.bridge.fake_pacs import PATIENT_ID, STUDY_UID, FakePacs
from tests.bridge.test_sync_e2e import Clock, pacs, world  # noqa: F401  (fixtures)

REQUEST_ID = "1800001"  # the CT request of the fake patient (test_sync_e2e)


@pytest.fixture
def settings(settings: PortalSettings, tmp_path: Path) -> PortalSettings:
    return settings.model_copy(update={"files_dir": tmp_path / "files", "accel_redirect": False})


def _drain(worker: Worker) -> None:
    for _ in range(20):
        if not worker.run_once():
            return
    raise AssertionError("queue did not drain")


@pytest.fixture
def released(
    world: tuple[Worker, FakeHippo, Clock],  # noqa: F811
    db_factory: sessionmaker[Session],
) -> Iterator[tuple[Worker, Requester]]:
    """The fake patient synced and complete, with a final report PDF, and a parent account."""
    catalog_worker, _hippo, clock = world
    worker = Worker(catalog_worker.ctx, heartbeat_seconds=0.05)  # every handler
    with db_factory.begin() as db:
        jobs.enqueue(db, "catalog.refresh", {"hospital_key": PATIENT_ID})
    _drain(worker)
    clock.now += timedelta(minutes=31)
    with db_factory.begin() as db:
        jobs.enqueue(db, "catalog.reconcile", {"hospital_key": PATIENT_ID})
    _drain(worker)  # also runs report.fetch, queued when the study turned final
    with db_factory.begin() as db:
        patient = db.scalars(select(Patient)).one()
        r = Requester(
            display_name="Andreea Marinescu",
            phone_e164="+40722124107",
            phone_verified_at=utcnow(),
            password_hash=hash_password("a long enough parent passphrase"),
            locale="ro",
            active=True,
        )
        db.add(r)
        db.flush()
        db.add(
            AccessGrant(
                requester_id=r.id,
                patient_id=patient.id,
                relation=Relation.PARENT,
                basis=Basis.DESK,
                scope=GrantScope.WINDOW,
            )
        )
        db.flush()
        db.expunge(r)
    yield worker, r


def _create(
    factory: sessionmaker[Session], settings: PortalSettings, requester: Requester, **options: object
) -> RetrievalRequest:
    with factory.begin() as db:
        study = db.scalars(select(Study).where(Study.study_uid == STUDY_UID)).one()
        assert study.complete and study.report_status == "final"
        req = retrieval.create_online(
            db,
            requester=requester,
            patient_id=study.patient_id,
            study_ids=[study.id],
            wants_preview=bool(options.get("preview", True)),
            wants_pack=bool(options.get("pack", True)),
            variant=str(options.get("variant", "original")),
            with_viewer=False,
            settings=settings,
            ip=None,
        ).request
        if options.get("iso"):
            req.wants_iso = True
            for job in db.scalars(select(Job).where(Job.type == "pack.build")):
                job.payload = job.payload | {"iso": True}
        db.flush()
        db.expunge(req)
        return req


def test_report_preview_and_pack_end_to_end(
    released: tuple[Worker, Requester], db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    worker, requester = released
    with db_factory() as db:
        report = db.scalars(select(ReportFile)).one()
        assert report.source == "radiology"
        report_sha = report.sha256  # rendered by the bridge from the validated text (SPEC D92)

    req = _create(db_factory, settings, requester)
    _drain(worker)
    with db_factory() as db:
        done = db.get(RetrievalRequest, req.id)
        assert done is not None and done.status == RequestStatus.READY, done.last_error if done else None
        preview = db.scalars(select(Preview)).one()
        pack = db.scalars(select(Pack)).one()
        assert [s["frames"] for s in preview.series] == [1, 1]  # the CT and the MR sample
        assert all(s["label"] for s in preview.series)
        assert db.scalars(select(Job).where(Job.status != JobStatus.DONE)).all() == []

    frame = files.path(settings, "previews", preview.id.hex, "1", "1.webp").read_bytes()
    assert frame[:4] == b"RIFF" and frame[8:12] == b"WEBP"

    data = files.path(settings, "packs", req.id.hex, pack.file_name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == pack.sha256
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
        assert {"DICOMDIR", "README.html", "MANIFEST.txt", "REPORTS/R0000001.PDF"} <= names
        pdf = z.read("REPORTS/R0000001.PDF")
        assert pdf.startswith(b"%PDF-") and hashlib.sha256(pdf).hexdigest() == report_sha
        dicom = [n for n in names if n.split("/")[0] not in ("REPORTS",) and "." not in n and n != "DICOMDIR"]
        assert len(dicom) == 2 and all(len(part) <= 8 for n in dicom for part in n.split("/"))
        manifest = z.read("MANIFEST.txt").decode()
        for n in [*dicom, "DICOMDIR", "REPORTS/R0000001.PDF", "README.html"]:
            assert f"{hashlib.sha256(z.read(n)).hexdigest()}  {n}" in manifest
        readme = z.read("README.html").decode()
        assert "Investigații imagistice" in readme and "Imaging studies" in readme and req.number in readme
        ds = dcmread(io.BytesIO(z.read(dicom[0])))
        assert ds.StudyInstanceUID == STUDY_UID and not ds.file_meta.TransferSyntaxUID.is_compressed
        assert dcmread(io.BytesIO(z.read("DICOMDIR"))).DirectoryRecordSequence
    assert not list(worker.ctx.settings.work_dir.glob("*"))  # work directories cleaned up


def test_the_bridge_reports_what_it_is_doing(
    released: tuple[Worker, Requester], db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    """SPEC D96: stages and counts reach the portal while the job runs, ending with the upload."""
    worker, requester = released
    seen: list[tuple[str, str, int | None, int | None]] = []
    real = worker.api.progress

    def spy(job_id, stage, done=None, total=None, part=None, parts=None):  # type: ignore[no-untyped-def]
        with db_factory() as db:
            job = db.get(Job, job_id)
            seen.append((job.type if job else "?", stage.value, done, total))
        return real(job_id, stage, done, total, part, parts)

    worker.api.progress = spy  # type: ignore[method-assign]
    _create(db_factory, settings, requester, variant="j2k")
    _drain(worker)

    pack = [(stage, done, total) for kind, stage, done, total in seen if kind == "pack.build"]
    stages = [stage for stage, _d, _t in pack]
    assert stages[0] == "retrieving" and stages[-1] == "uploading"
    assert {"retrieving", "compressing", "building", "uploading"} <= set(stages)
    assert any(stage == "retrieving" and total for stage, _d, total in pack)  # the PACS says how many
    assert {"rendering", "uploading"} <= {s for kind, s, _d, _t in seen if kind == "preview.render"}
    with db_factory() as db:
        job = db.scalars(select(Job).where(Job.type == "pack.build")).one()
        assert job.status == JobStatus.DONE and job.progress and job.progress["stage"] == "uploading"


def test_jpeg2000_pack_with_iso_for_the_desk(
    released: tuple[Worker, Requester], db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    import pycdlib

    worker, requester = released
    req = _create(db_factory, settings, requester, preview=False, variant="j2k", iso=True)
    _drain(worker)
    with db_factory() as db:
        assert db.get(RetrievalRequest, req.id).status == RequestStatus.READY  # type: ignore[union-attr]
        packs = {p.kind: p for p in db.scalars(select(Pack))}
    assert set(packs) == {"zip", "iso"}
    with zipfile.ZipFile(files.path(settings, "packs", req.id.hex, packs["zip"].file_name)) as z:
        dicom = [n for n in z.namelist() if "." not in n and n != "DICOMDIR"]
        syntaxes = {str(dcmread(io.BytesIO(z.read(n))).file_meta.TransferSyntaxUID) for n in dicom}
    assert syntaxes == {"1.2.840.10008.1.2.4.90"}  # JPEG 2000 lossless only, never lossy

    iso = pycdlib.PyCdlib()
    iso.open(str(files.path(settings, "packs", req.id.hex, packs["iso"].file_name)))
    try:
        top = {c.file_identifier().decode() for c in iso.list_children(iso_path="/")}
        assert "DICOMDIR.;1" in top and "README.HTML;1" in top and "REPORTS" in top
        out = io.BytesIO()
        iso.get_file_from_iso_fp(out, joliet_path="/REPORTS/R0000001.PDF")
        assert out.getvalue().startswith(b"%PDF-")
    finally:
        iso.close()


def test_foreign_instance_fails_the_build_and_nothing_is_uploaded(
    released: tuple[Worker, Requester],
    pacs: FakePacs,  # noqa: F811
    db_factory: sessionmaker[Session],
    settings: PortalSettings,
) -> None:
    worker, requester = released
    pacs.rogue = True
    req = _create(db_factory, settings, requester, preview=False)
    worker.run_once()
    with db_factory() as db:
        job = db.scalars(select(Job).where(Job.type == "pack.build")).one()
        assert job.status == JobStatus.QUEUED and "incomplete" in (job.last_error or "")  # retried later
        assert db.scalars(select(Pack)).all() == []
        assert db.get(RetrievalRequest, req.id).status == RequestStatus.APPROVED  # type: ignore[union-attr]


def test_data_error_in_the_build_fails_the_request_at_once_and_tells_the_parent(
    released: tuple[Worker, Requester],
    db_factory: sessionmaker[Session],
    settings: PortalSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ValueError while building cannot succeed on retry: one attempt, request failed, the
    parent told (reference number only) and the staff dashboard shows it."""

    def broken(*_args: object, **_kwargs: object) -> None:
        raise ValueError("The instance's (0020,0010) 'Study ID' element cannot be empty")

    monkeypatch.setattr("airlock.bridge.handlers.retrieval.build_fileset", broken)
    worker, requester = released
    req = _create(db_factory, settings, requester, preview=False)
    worker.run_once()
    with db_factory() as db:
        job = db.scalars(select(Job).where(Job.type == "pack.build")).one()
        assert job.status == JobStatus.FAILED and job.attempts == 1
        assert (job.last_error or "").startswith("permanent: ValueError")
        stored = db.get(RetrievalRequest, req.id)
        assert stored is not None and stored.status == RequestStatus.FAILED
        sent = [(n.channel, n.template) for n in db.scalars(select(Notification))]
        assert ("sms", "sms.failed") in sent
        texts = [n.params for n in db.scalars(select(Notification)) if n.template == "sms.failed"]
        assert texts == [{"number": stored.number}]  # no error text, no clinical content


def test_upstream_errors_are_still_retried() -> None:
    from airlock.bridge.dicom.pacs import PacsError
    from airlock.bridge.worker import retryable
    from airlock.shared.bridge_protocol import JobType

    assert not retryable(JobType.PACK_BUILD, ValueError("bad element"))
    assert not retryable(JobType.PREVIEW_RENDER, KeyError("Rows"))
    assert retryable(JobType.PACK_BUILD, PacsError("association lost"))
    assert retryable(JobType.PACK_BUILD, OSError("disk"))
    assert retryable(JobType.CATALOG_REFRESH, ValueError("flaky upstream"))  # only request builds


def test_report_not_validated_is_retried(
    world: tuple[Worker, FakeHippo, Clock],  # noqa: F811
    db_factory: sessionmaker[Session],
) -> None:
    worker = Worker(world[0].ctx, heartbeat_seconds=0.05)
    world[1].exams[0].reports.clear()  # performed, no report text yet: preliminary
    with db_factory.begin() as db:
        patient = Patient(hospital_key=PATIENT_ID, display_name="X", birth_date=date(2016, 4, 11))
        db.add(patient)
        jobs.enqueue(
            db,
            "report.fetch",
            {"study_uid": STUDY_UID, "accession": REQUEST_ID, "hospital_key": PATIENT_ID},
        )
    worker.run_once()
    with db_factory() as db:
        job = db.scalars(select(Job)).one()
        assert job.status == JobStatus.QUEUED and "not validated" in (job.last_error or "")
        assert db.scalars(select(ReportFile)).all() == []
