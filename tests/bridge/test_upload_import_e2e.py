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
from uuid import uuid4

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
from airlock.portal.services.errors import RuleViolation
from airlock.shared import jobs
from airlock.shared.jobs import Job, JobStatus
from tests.bridge.fake_pacs import PATIENT_ID, STUDY_UID, FakePacs
from tests.bridge.test_sync_e2e import Clock, pacs, world  # noqa: F401  (fixtures)
from tests.portal.staff_support import make_staff

CNP = "5160411400129"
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
    hippo.set_cnp(PATIENT_ID, CNP)  # type: ignore[attr-defined]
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
        assert ds.PatientID == CNP  # the hospital PACS files patients under the CNP (SPEC D90)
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
    # (other date, other patient ID: the same UID with other content is a conflict, M17)
    assert (r.status, r.match_result["reason"]) == (UploadStatus.REVIEW, "conflict")
    assert r.match_result["studies"][0]["status"] == "conflict"
    assert {"study_date", "modality"} & set(r.match_result["studies"][0]["conflicts"])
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
    assert len(pdf) == 1 and pdf[0].PatientID == CNP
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


# -- provider accounts (M7b) --------------------------------------------------------------------------


def _stage_provider(
    factory: sessionmaker[Session],
    settings: PortalSettings,
    items: list[tuple[str, bytes]],
    declared: dict[str, str],
) -> Upload:
    from datetime import date

    from airlock.portal.models import ProviderInstitution, ProviderUser

    staff, _ = make_staff(factory, f"padmin{uuid4().hex[:6]}", [Role.PROVIDER_ADMIN])
    box = uploads.box_for(settings)
    with factory.begin() as db:
        inst = ProviderInstitution(name="Centrul Imagistic Nord", created_by=staff.id)
        db.add(inst)
        db.flush()
        user = ProviderUser(
            institution_id=inst.id,
            username=f"dr{uuid4().hex[:6]}@cin.example",
            display_name="Dr. Pop",
            password_hash="x",
            created_by=staff.id,
        )
        db.add(user)
        db.flush()
        identity = uploads.declare(
            id_kind=declared["kind"],
            id_value=declared["id"],
            family=declared["family"],
            given=declared["given"],
            birth=date.fromisoformat(declared["birth"]),
        )
        up = uploads.start_provider(db, settings, provider_user_id=user.id, declared=identity, ip=None)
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
        job = db.scalars(
            select(Job).where(Job.type == "upload.import").order_by(Job.created_at.desc())
        ).first()
        assert job is not None and job.payload["declared"] is True and job.payload["hospital_key"] == ""
        assert CNP not in str(job.payload)  # the declared identity is not in the queue
    return _reload(factory, upload_id)


def test_provider_account_declared_identity(
    synced: Worker,
    world: tuple[Worker, object, Clock],
    pacs: FakePacs,
    db_factory: sessionmaker[Session],
    settings: PortalSettings,
) -> None:
    _w, hippo, _c = world
    matei = {"kind": "cnp", "id": CNP, "family": "Mărinescu", "given": "Matei", "birth": "2016-04-11"}

    # exact match by CNP: automatic import, attached to the portal's patient, declaration erased
    up = _stage_provider(db_factory, settings, [("a.zip", _zip(external_study(patient_id=CNP)))], matei)
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert r.status == UploadStatus.IMPORTED, r.match_result
    assert r.hospital_key == PATIENT_ID and r.patient_id is not None and r.declared_enc is None
    assert CNP not in str(r.match_result)
    assert all(ds.PatientID == CNP for ds in pacs.stored)

    # the CNP is valid but belongs to nobody here: review, no patient, cannot be approved
    nobody = matei | {"id": "6160411400550"}
    up = _stage_provider(db_factory, settings, [("b.zip", _zip(external_study(patient_id=CNP)))], nobody)
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert (r.status, r.match_result["reason"], r.patient_id) == (
        UploadStatus.REVIEW,
        "unknown_patient",
        None,
    )
    staff, _ = make_staff(db_factory, "rev", [Role.RADIOLOGY])
    with db_factory.begin() as db:
        pending = db.get(Upload, up.id)
        assert pending is not None
        with pytest.raises(RuleViolation, match=r"upload\.no_patient"):
            uploads.approve(
                db,
                pending,
                staff_id=staff.id,
                studies=[r.match_result["studies"][0]["study_uid"]],
                documents=False,
                note="",
                exact_only=False,
            )

    # right CNP, wrong child's birth date: the ID must not pick another patient
    up = _stage_provider(
        db_factory, settings, [("c.zip", _zip(external_study()))], matei | {"birth": "2016-04-12"}
    )
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert (r.match_result["reason"], r.hospital_key) == ("declared_mismatch", None)

    # a hospital patient not yet on the portal: imported, then the catalog brings the patient
    # and the upload is attached to it
    hippo.add_patient("P0099001", "Ionescu", "Ana", "2019-02-03", gender="female")  # type: ignore[attr-defined]
    ana = {"kind": "hospital", "id": "P0099001", "family": "Ionescu", "given": "Ana", "birth": "2019-02-03"}
    study = external_study(patient_id="P0099001", name="IONESCU^ANA", birth="20190203")
    for i in range(len(study)):
        ds = dcmread(io.BytesIO(study[i]))
        ds.PatientSex = "F"
        buf = io.BytesIO()
        ds.save_as(buf, enforce_file_format=True)
        study[i] = buf.getvalue()
    up = _stage_provider(db_factory, settings, [("d.zip", _zip(study))], ana)
    _drain(synced)
    r = _reload(db_factory, up.id)
    assert r.status == UploadStatus.IMPORTED, r.match_result
    assert r.hospital_key == "P0099001" and r.patient_id is not None
    with db_factory() as db:
        patient = db.get(Patient, r.patient_id)
        assert patient is not None and patient.hospital_key == "P0099001"


# -- M17: deduplication against the PACS (SPEC D100) ----------------------------------------------


def _file(ds: object) -> bytes:
    buf = io.BytesIO()
    ds.save_as(buf, enforce_file_format=True)  # type: ignore[attr-defined]
    return buf.getvalue()


def _from_pacs(pacs: FakePacs, *, series: int, sop: str | None = None, **over: str) -> bytes:
    """An instance of the PACS's own series (re-sent by the provider), optionally changed."""
    src = pacs.instances[series - 1]
    ds = copy.deepcopy(src)
    ds.PatientSex = "M"
    for key, value in over.items():
        setattr(ds, key, value)
    if sop:
        ds.SOPInstanceUID = sop
        ds.file_meta.MediaStorageSOPInstanceUID = sop
    return _file(ds)


def _new_series(pacs: FakePacs, *, number: int = 3) -> bytes:
    ds = copy.deepcopy(pacs.instances[0])
    ds.PatientSex = "M"
    ds.SeriesInstanceUID = f"{STUDY_UID}.{number}"
    ds.SOPInstanceUID = generate_uid()
    ds.file_meta.MediaStorageSOPInstanceUID = ds.SOPInstanceUID
    return _file(ds)


def _run(
    synced: Worker, factory: sessionmaker[Session], settings: PortalSettings, items: list[bytes]
) -> Upload:
    up = _stage(factory, settings, [(f"IM{n}", d) for n, d in enumerate(items)], link=True)
    _drain(synced)
    return _reload(factory, up.id)


def test_study_already_there_is_skipped_with_an_explanation(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    before = len(pacs.instances)
    items = [_from_pacs(pacs, series=1), _from_pacs(pacs, series=2)]
    done = _run(synced, db_factory, settings, items)
    assert done.status == UploadStatus.IMPORTED, done.match_result
    study = done.match_result["studies"][0]
    assert (study["status"], study["series_new"], study["series_skipped"]) == ("present", 0, 2)
    assert study["exists"] and not study["imported"] and done.imported_study_uids == []
    assert pacs.stored == [] and len(pacs.instances) == before


def test_partly_present_study_imports_only_the_new_whole_series(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    items = [_from_pacs(pacs, series=1), _new_series(pacs, number=3), _new_series(pacs, number=3)]
    done = _run(synced, db_factory, settings, items)
    assert done.status == UploadStatus.IMPORTED, done.match_result
    study = done.match_result["studies"][0]
    assert (study["status"], study["series_new"], study["series_skipped"]) == ("partial", 1, 1)
    assert study["instances_new"] == 2 and study["imported"]
    assert len(pacs.stored) == 2
    assert {str(d.SeriesInstanceUID) for d in pacs.stored} == {f"{STUDY_UID}.3"}
    assert all(str(d.PatientID) == CNP for d in pacs.stored)


def test_a_present_series_is_never_extended(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    # the upload has an instance of series 1 that the PACS lacks: the series is skipped whole
    items = [_from_pacs(pacs, series=1), _from_pacs(pacs, series=1, sop=generate_uid())]
    done = _run(synced, db_factory, settings, items)
    assert done.status == UploadStatus.IMPORTED, done.match_result
    assert done.match_result["studies"][0]["status"] == "present"
    assert pacs.stored == []


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"StudyDate": "20200101"}, "study_date"),
        ({"Modality": "US"}, "modality"),
        ({"sop": "1.2.3.4.5.6"}, "instance"),  # same count, another instance in a present series
    ],
)
def test_conflicting_content_is_refused_and_flagged(
    synced: Worker,
    pacs: FakePacs,
    db_factory: sessionmaker[Session],
    settings: PortalSettings,
    change: dict[str, str],
    expected: str,
) -> None:
    sop = change.pop("sop", None)
    items = [_from_pacs(pacs, series=1, sop=sop, **change), _new_series(pacs)]
    done = _run(synced, db_factory, settings, items)
    assert done.status == UploadStatus.REVIEW, done.match_result
    assert done.match_result["reason"] == "conflict"
    study = done.match_result["studies"][0]
    assert study["status"] == "conflict" and expected in study["conflicts"] and study["exists"]
    assert pacs.stored == []  # the new series of a conflicting study is not imported either
    # a reviewer cannot force it: the study is not importable
    assert uploads.importable(done) == []


def test_a_conflict_in_another_patient_is_refused(
    synced: Worker, pacs: FakePacs, db_factory: sessionmaker[Session], settings: PortalSettings
) -> None:
    for ds in pacs.instances:
        ds.PatientID = "SOMEONE-ELSE"
    done = _run(synced, db_factory, settings, [_from_pacs(pacs, series=1, PatientID=PATIENT_ID)])
    assert done.status == UploadStatus.REVIEW
    assert done.match_result["studies"][0]["conflicts"] == ["patient"]
    assert pacs.stored == []
