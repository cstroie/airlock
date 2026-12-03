# ruff: noqa: F811  (pytest fixtures imported from test_sync_e2e)
"""M6b end to end: a scanned upload goes through the real bridge worker (``upload.import``):
download and hash check, ZIP expansion, matching against HippoBridge, reconciliation to the
hospital patient, provenance mark, C-STORE to the PACS and C-FIND verification; or review."""

from __future__ import annotations

import copy
import io
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydicom import dcmread, examples
from pydicom.uid import generate_uid
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.bridge.dicom.provenance import read_mark
from airlock.bridge.worker import Worker
from airlock.config import PortalSettings
from airlock.portal.models import Patient, Role, Upload, UploadStatus
from airlock.portal.services import uploads
from airlock.shared import jobs
from airlock.shared.jobs import Job, JobStatus
from tests.bridge.fake_pacs import PATIENT_ID, STUDY_UID, FakePacs
from tests.bridge.test_sync_e2e import Clock, pacs, world  # noqa: F401  (fixtures)
from tests.portal.staff_support import make_staff

CNP = "5160411400123"
PDF = b"%PDF-1.7\n% external report\n%%EOF\n"


@pytest.fixture
def settings(settings: PortalSettings, tmp_path: Path) -> PortalSettings:
    return settings.model_copy(update={"files_dir": tmp_path / "files", "accel_redirect": False})


def _drain(worker: Worker) -> None:
    for _ in range(20):
        if not worker.run_once():
            return
    raise AssertionError("queue did not drain")


@pytest.fixture
def synced(world: tuple[Worker, object, Clock], db_factory: sessionmaker[Session]) -> Iterator[Worker]:
    catalog_worker, hippo, _clock = world
    hippo.patients[PATIENT_ID]["identifier"].append({"system": "urn:ro:cnp", "value": CNP})  # type: ignore[attr-defined]
    with db_factory.begin() as db:
        jobs.enqueue(db, "catalog.refresh", {"hospital_key": PATIENT_ID})
    _drain(catalog_worker)
    yield Worker(catalog_worker.ctx, heartbeat_seconds=0.05)


def external_study(
    *, patient_id: str = "EXT-998877", name: str = "MARINESCU^MATEI", birth: str = "20160411", uid: str = ""
) -> list[bytes]:
    """Two instances of another hospital's study, with their own patient ID."""
    study = uid or generate_uid()
    out = []
    for sample in (examples.ct, examples.mr):
        ds = copy.deepcopy(sample)
        ds.PatientID, ds.PatientName, ds.PatientBirthDate, ds.PatientSex = patient_id, name, birth, "M"
        ds.IssuerOfPatientID = "OTHERHOSP"
        ds.StudyInstanceUID, ds.SeriesInstanceUID = study, generate_uid()
        ds.SOPInstanceUID = generate_uid()
        ds.file_meta.MediaStorageSOPInstanceUID = ds.SOPInstanceUID
        ds.InstitutionName = "Spitalul Extern"
        buf = io.BytesIO()
        ds.save_as(buf, enforce_file_format=True)
        out.append(buf.getvalue())
    return out


def _zip(items: list[bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, data in enumerate(items):
            z.writestr(f"DICOM/IM{n:04d}", data)
    return buf.getvalue()


def _stage(
    factory: sessionmaker[Session], settings: PortalSettings, items: list[tuple[str, bytes]], *, link: bool
) -> Upload:
    staff, _ = make_staff(factory, f"staff{len(items)}{int(link)}", [Role.FRONT_DESK])
    box = uploads.box_for(settings)
    with factory.begin() as db:
        patient = db.scalars(select(Patient).where(Patient.hospital_key == PATIENT_ID)).one()
        if link:
            new = uploads.create_link(
                db,
                patient=patient,
                provider_name="Spitalul Extern",
                note="",
                days=3,
                staff_id=staff.id,
                settings=settings,
                ip=None,
            )
            up = uploads.upload_for_link(db, new.link, settings=settings, ip=None)
        else:
            up = uploads.start_desk(db, staff_id=staff.id, patient=patient, settings=settings, ip=None)
        db.flush()
        for name, data in items:
            f = uploads.create_file(db, settings, up, name=name, length=len(data))
            db.flush()
            uploads.append(db, settings, box, up, f, offset=0, data=data)
        db.flush()
        db.refresh(up)
        uploads.submit(db, up, summary={}, note="", ip=None)
        upload_id = up.id
    with factory() as db:
        uploads.scan_pending(db, settings, box, None)
        db.commit()
        up = db.get(Upload, upload_id)
        assert up is not None and up.status == UploadStatus.SCANNED
        db.expunge(up)
        return up


def _reload(factory: sessionmaker[Session], upload_id: object) -> Upload:
    with factory() as db:
        up = db.get(Upload, upload_id)
        assert up is not None
        db.expunge(up)
        return up


def test_provider_link_imports_automatically(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    study = external_study(patient_id=CNP)
    uid = str(dcmread(io.BytesIO(study[0])).StudyInstanceUID)
    up = _stage(db_factory, settings, [("cd.zip", _zip(study))], link=True)
    _drain(synced)

    done = _reload(db_factory, up.id)
    assert done.status == UploadStatus.IMPORTED, done.match_result
    assert done.imported_study_uids == [uid]
    assert done.files_deleted_at is not None
    assert len(pacs.stored) == 2
    for ds in pacs.stored:
        assert ds.PatientID == PATIENT_ID
        assert ds.PatientName == "MARINESCU^MATEI"
        assert ds.InstitutionName == "Spitalul Extern"  # untouched
        assert ds.StudyInstanceUID == uid  # kept: re-uploads are recognised
        others = {(str(i.PatientID), str(i.get("IssuerOfPatientID", ""))) for i in ds.OtherPatientIDsSequence}
        assert (CNP, "OTHERHOSP") in others
        assert str(ds.StudyDescription).startswith("EXT-PRV")
        assert read_mark(ds) is not None and read_mark(ds)[:2] == ("PROVIDER", str(up.id))
    assert synced.ctx.state.imported(str(up.id)) == {uid}
    with db_factory() as db:
        refresh = db.scalars(select(Job).where(Job.type == "catalog.refresh")).all()
        assert len(refresh) >= 2  # the initial sync and the one after the import


def test_desk_and_mismatches_go_to_review(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    # desk ingest is always reviewed, even when everything matches
    up = _stage(db_factory, settings, [(f"IM{n}", d) for n, d in enumerate(external_study())], link=False)
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert r.status == UploadStatus.REVIEW
    assert r.match_result["reason"] == "always_reviewed"
    assert r.match_result["studies"][0]["instances"] == 2

    # provider link, but another child's birth date and a national ID: review, ID masked
    up = _stage(
        db_factory,
        settings,
        [("a.zip", _zip(external_study(patient_id="5160411123456", birth="20160412"))), ("r.pdf", PDF)],
        link=True,
    )
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert r.status == UploadStatus.REVIEW
    assert r.match_result["reason"] == "not_dicom_only"
    s = r.match_result["studies"][0]
    assert s["differences"] == ["birth_date"]
    assert s["source_patient_id"] == "*********3456"
    assert r.match_result["documents"] == 1

    # provider link carrying a study already in the PACS
    up = _stage(
        db_factory,
        settings,
        [("x.zip", _zip(external_study(patient_id=PATIENT_ID, uid=STUDY_UID)))],
        link=True,
    )
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert (r.status, r.match_result["reason"]) == (UploadStatus.REVIEW, "already_in_pacs")
    assert pacs.stored == []


def test_approved_review_imports_documents(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    study = external_study(name="MARINESCU^MATEI ANDREI")
    up = _stage(db_factory, settings, [("s.zip", _zip(study)), ("bilet.pdf", PDF)], link=False)
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert r.status == UploadStatus.REVIEW
    uid = r.match_result["studies"][0]["study_uid"]
    assert r.match_result["studies"][0]["thumbnail"]  # rendered for the reviewer
    staff, _ = make_staff(db_factory, "reviewer", [Role.RADIOLOGY])
    with db_factory.begin() as db:
        pending = db.get(Upload, up.id)
        assert pending is not None
        uploads.approve(
            db, pending, staff_id=staff.id, studies=[uid], documents=True, note="", exact_only=False
        )
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert r.status == UploadStatus.IMPORTED, r.match_result
    assert len(r.imported_study_uids) == 2
    assert len(pacs.stored) == 3
    pdf = [ds for ds in pacs.stored if ds.SOPClassUID == "1.2.840.10008.5.1.4.1.1.104.1"]
    assert len(pdf) == 1 and pdf[0].PatientID == PATIENT_ID
    assert bytes(pdf[0].EncapsulatedDocument).rstrip(b"\0") == PDF


def test_import_failure_marks_upload(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    up = _stage(db_factory, settings, [("cd.zip", _zip(external_study()))], link=True)
    with db_factory.begin() as db:
        job = db.scalars(select(Job).where(Job.type == "upload.import")).one()
        job.payload = job.payload | {"hospital_key": "UNKNOWN1"}
        job.max_attempts = 1
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert r.status == UploadStatus.FAILED
    with db_factory() as db:
        assert db.scalars(select(Job).where(Job.type == "upload.import")).one().status == JobStatus.FAILED
