"""Finding a portal patient by a Hipocrate id: any id known for the person counts (SPEC D95)."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal.models import Patient, PatientKey


def patient_by_key(db: Session, hospital_key: str, *, lock: bool = False) -> Patient | None:
    stmt = select(Patient).join(PatientKey, PatientKey.patient_id == Patient.id)
    stmt = stmt.where(PatientKey.hospital_key == hospital_key)
    return db.scalar(stmt.with_for_update() if lock else stmt)


def known_keys(db: Session, keys: list[str]) -> dict[str, uuid.UUID]:
    """Hipocrate id -> portal patient id, for those of ``keys`` the portal knows."""
    if not keys:
        return {}
    rows = db.execute(
        select(PatientKey.hospital_key, PatientKey.patient_id).where(PatientKey.hospital_key.in_(keys))
    )
    return {k: pid for k, pid in rows}
