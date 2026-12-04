"""Catalogue published by the bridge (ARCHITECTURE § 3, SPEC § 5.4, § 11).

The bridge is trusted for content, not for authority: it updates patient stubs and
study listings and reports withdrawals, but cannot create or change grants.

Withdrawal is the privacy-safe direction and happens at once: a study that disappears
from the PACS, or turns up under another patient, is hidden for every grant. It is not
reinstated automatically; staff review it (M4).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.models import Patient, PatientKey, ReportFile, Study
from airlock.portal.services import uploads
from airlock.portal.services.patients import patient_by_key
from airlock.shared.bridge_protocol import (
    CatalogPatient,
    CatalogResult,
    CatalogUpdate,
    WithdrawalReason,
    WithdrawalResult,
)
from airlock.shared.db import Base, utcnow


def _withdraw(db: Session, study: Study, reason: WithdrawalReason, actor: str) -> None:
    study.withdrawn_at = utcnow()
    study.withdraw_reason = reason.value
    audit.record(
        db,
        actor_type="bridge",
        actor_id=actor,
        action="study.withdraw",
        subject_type="study",
        subject_id=study.id,
        details={"reason": reason.value, "patient": str(study.patient_id)},
    )
    # Requests holding the study are cancelled; their files go with the next purge (SPEC § 11).
    from airlock.portal.services.retrieval import cancel_for_study

    cancel_for_study(db, study.id, f"withdrawn:{reason.value}")


def merge_patients(db: Session, keep: Patient, drop: Patient, *, actor: str) -> None:
    """The same person registered twice in the HIS (SPEC D95): everything of ``drop`` moves to
    ``keep``, whose studies keep the Hipocrate id their requests belong to."""
    db.execute(
        update(Study)
        .where(Study.patient_id == drop.id, Study.source_key.is_(None))
        .values(source_key=drop.hospital_key)
    )
    target = Patient.__table__.c.id
    for table in Base.metadata.sorted_tables:
        for fk in table.foreign_keys:
            if fk.column is target:
                db.execute(update(table).where(fk.parent == drop.id).values({fk.parent.name: keep.id}))
    db.flush()
    audit.record(
        db,
        actor_type="bridge",
        actor_id=actor,
        action="patient.merge",
        subject_type="patient",
        subject_id=keep.id,
        details={"merged": str(drop.id), "key": drop.hospital_key},
    )
    db.expire(keep)
    db.delete(drop)
    db.flush()


def resolve_patient(db: Session, p: CatalogPatient, *, actor: str) -> Patient:
    """The portal patient for a catalogue update: by the CNP hash, else by Hipocrate id. A new
    Hipocrate id of a known person is added to them; a patient first seen without a CNP gets
    their hash when it appears; two patients that turn out to be one are merged (SPEC D95)."""
    by_hash = (
        db.scalar(select(Patient).where(Patient.cnp_hash == p.cnp_hash).with_for_update())
        if p.cnp_hash
        else None
    )
    by_key = patient_by_key(db, p.hospital_key, lock=True)
    if by_hash is not None and by_key is not None and by_hash.id != by_key.id:
        merge_patients(db, by_hash, by_key, actor=actor)
        by_key = by_hash
    patient = by_hash or by_key
    if patient is None:
        patient = Patient(
            hospital_key=p.hospital_key,
            cnp_hash=p.cnp_hash,
            display_name=p.display_name,
            birth_date=p.birth_date,
            sex=p.sex,
        )
        db.add(patient)
        db.flush()  # the first Hipocrate id is recorded with the patient (models.py)
        uploads.attach_waiting(db, patient)  # provider uploads verified before the patient existed here
        return patient
    if by_key is None:  # a further Hipocrate id of a known person
        db.add(PatientKey(hospital_key=p.hospital_key, patient_id=patient.id))
        db.flush()
        uploads.attach_waiting(db, patient)
    if p.cnp_hash and patient.cnp_hash is None:
        patient.cnp_hash = p.cnp_hash
    elif p.cnp_hash and patient.cnp_hash != p.cnp_hash:  # this id now carries another CNP
        audit.record(
            db,
            actor_type="bridge",
            actor_id=actor,
            action="patient.cnp_changed",
            subject_type="patient",
            subject_id=patient.id,
            details={"key": p.hospital_key},
        )
    patient.display_name, patient.birth_date, patient.sex = p.display_name, p.birth_date, p.sex
    return patient


def apply_update(db: Session, update: CatalogUpdate, *, actor: str) -> CatalogResult:
    p = update.patient
    patient = resolve_patient(db, p, actor=actor)
    key = p.hospital_key

    incoming = {s.study_uid: s for s in update.studies}
    existing = (
        {
            s.study_uid: s
            for s in db.scalars(select(Study).where(Study.study_uid.in_(incoming)).with_for_update())
        }
        if incoming
        else {}
    )
    added = updated = moved = withdrawn = 0

    for uid, s in incoming.items():
        study = existing.get(uid)
        if study is None:
            db.add(
                Study(
                    patient_id=patient.id,
                    study_uid=uid,
                    accession=s.accession,
                    study_date=s.study_date,
                    modality=s.modality,
                    description=s.description,
                    complete=s.complete,
                    report_status=s.report_status,
                    report_source=s.report_source,
                    source_key=key,
                )
            )
            added += 1
            continue
        if study.patient_id != patient.id:
            # Moved to this patient: hidden from both until staff review (SPEC § 11).
            previous = study.patient_id
            study.patient_id = patient.id
            if study.withdrawn_at is None:
                _withdraw(db, study, WithdrawalReason.MOVED, actor)
            audit.record(
                db,
                actor_type="bridge",
                actor_id=actor,
                action="study.moved",
                subject_type="study",
                subject_id=study.id,
                details={"from": str(previous), "to": str(patient.id)},
            )
            moved += 1
        study.study_date, study.modality, study.description = s.study_date, s.modality, s.description
        if s.accession is None and study.source_key not in (None, key):
            # another Hipocrate id of this person owns the request of this study: its word stands
            updated += 1
            continue
        study.accession, study.complete = s.accession, s.complete
        if s.accession is not None or study.source_key is None:
            study.source_key = key
        if study.report_source != "orthopedic" or study.report_status != "final":
            # An orthopedic report attached by staff stays: HippoBridge does not know it (SPEC § 5.1).
            study.report_status, study.report_source = s.report_status, s.report_source
        updated += 1

    if update.snapshot:
        stale = db.scalars(
            select(Study)
            .where(
                Study.patient_id == patient.id,
                Study.withdrawn_at.is_(None),
                or_(Study.source_key.is_(None), Study.source_key == key),
                Study.study_uid.not_in(incoming) if incoming else Study.id.is_not(None),
            )
            .with_for_update()
        )
        for study in stale:
            _withdraw(db, study, WithdrawalReason.MISSING, actor)
            withdrawn += 1

    db.flush()
    _fetch_reports(db, [uid for uid, s in incoming.items() if s.report_status == "final"])
    audit.record(
        db,
        actor_type="bridge",
        actor_id=actor,
        action="catalog.update",
        subject_type="patient",
        subject_id=patient.id,
        details={
            "added": added,
            "updated": updated,
            "moved": moved,
            "withdrawn": withdrawn,
            "snapshot": update.snapshot,
        },
    )
    return CatalogResult(
        patient_id=patient.id, added=added, updated=updated, withdrawn=withdrawn, moved=moved
    )


def _fetch_reports(db: Session, uids: list[str]) -> None:
    """Final radiology reports not yet on the portal are fetched by the bridge (report.fetch)."""
    if not uids:
        return
    from airlock.portal.services.jobs_portal import enqueue_once
    from airlock.shared.bridge_protocol import JobType

    stmt = (
        select(Study.study_uid, Study.accession, func.coalesce(Study.source_key, Patient.hospital_key))
        .join(Patient, Patient.id == Study.patient_id)
        .outerjoin(ReportFile, ReportFile.study_id == Study.id)
        .where(
            Study.study_uid.in_(uids),
            Study.accession.is_not(None),
            ReportFile.id.is_(None),
            Study.report_source.is_distinct_from("orthopedic"),
        )
    )
    for uid, accession, key in db.execute(stmt):
        enqueue_once(
            db, JobType.REPORT_FETCH, {"study_uid": uid, "accession": accession, "hospital_key": key}
        )


def withdraw(
    db: Session, study_uids: Iterable[str], reason: WithdrawalReason, *, actor: str
) -> WithdrawalResult:
    uids = set(study_uids)
    found = list(db.scalars(select(Study).where(Study.study_uid.in_(uids)).with_for_update()))
    for study in found:
        if study.withdrawn_at is None:
            _withdraw(db, study, reason, actor)
    return WithdrawalResult(withdrawn=len(found), unknown=len(uids) - len(found))


def patient_keys_with_open_grants(db: Session) -> list[str]:
    """Patients whose catalogue the nightly reconcile checks (ARCHITECTURE § 4)."""
    from airlock.portal.models import AccessGrant, GrantStatus

    stmt = (
        select(PatientKey.hospital_key)
        .join(AccessGrant, AccessGrant.patient_id == PatientKey.patient_id)
        .where(AccessGrant.status == GrantStatus.ACTIVE)
        .distinct()
        .order_by(PatientKey.hospital_key)
    )
    return list(db.scalars(stmt))


def patient_id_for(db: Session, hospital_key: str) -> uuid.UUID | None:
    return db.scalar(select(PatientKey.patient_id).where(PatientKey.hospital_key == hospital_key))
