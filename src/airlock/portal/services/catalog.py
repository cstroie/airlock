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

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.models import Patient, ReportFile, Study
from airlock.portal.services import uploads
from airlock.shared.bridge_protocol import CatalogResult, CatalogUpdate, WithdrawalReason, WithdrawalResult
from airlock.shared.db import utcnow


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


def apply_update(db: Session, update: CatalogUpdate, *, actor: str) -> CatalogResult:
    p = update.patient
    patient = db.scalar(select(Patient).where(Patient.hospital_key == p.hospital_key).with_for_update())
    if patient is None:
        patient = Patient(
            hospital_key=p.hospital_key, display_name=p.display_name, birth_date=p.birth_date, sex=p.sex
        )
        db.add(patient)
        db.flush()
        uploads.attach_waiting(db, patient)  # provider uploads verified before the patient existed here
    else:
        patient.display_name, patient.birth_date, patient.sex = p.display_name, p.birth_date, p.sex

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
        study.accession, study.study_date, study.modality = s.accession, s.study_date, s.modality
        study.description, study.complete = s.description, s.complete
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
        select(Study.study_uid, Study.accession, Patient.hospital_key)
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
        select(Patient.hospital_key)
        .join(AccessGrant, AccessGrant.patient_id == Patient.id)
        .where(AccessGrant.status == GrantStatus.ACTIVE)
        .distinct()
        .order_by(Patient.hospital_key)
    )
    return list(db.scalars(stmt))


def patient_id_for(db: Session, hospital_key: str) -> uuid.UUID | None:
    return db.scalar(select(Patient.id).where(Patient.hospital_key == hospital_key))
