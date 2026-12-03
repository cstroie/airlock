"""Creating and ending grants (SPEC § 4.3). Access checks themselves live in access.policy."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.access.policy import local_date, may_create_grant
from airlock.portal.models import (
    AccessGrant,
    Basis,
    GrantAccession,
    GrantScope,
    GrantStatus,
    Patient,
    Relation,
    Restriction,
)
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow


def is_restricted(db: Session, patient_id: uuid.UUID, requester_id: uuid.UUID) -> bool:
    stmt = select(Restriction.id).where(
        Restriction.patient_id == patient_id,
        Restriction.requester_id == requester_id,
        Restriction.lifted_at.is_(None),
    )
    return db.scalar(stmt.limit(1)) is not None


def create_grant(
    db: Session,
    *,
    requester_id: uuid.UUID,
    patient: Patient,
    relation: Relation,
    basis: Basis,
    scope: GrantScope,
    accessions: Iterable[str] = (),
    valid_until: datetime | None = None,
    staff_id: uuid.UUID | None,
    tz: str,
) -> AccessGrant:
    decision = may_create_grant(
        relation=relation,
        basis=basis,
        patient=patient,
        today=local_date(utcnow(), tz),
        restricted=is_restricted(db, patient.id, requester_id),
    )
    if not decision:
        raise RuleViolation(f"grant.{decision.reason}")
    accession_list = sorted(set(accessions))
    if scope is GrantScope.VISIT and not accession_list:
        raise RuleViolation("grant.visit_without_studies")
    grant = AccessGrant(
        requester_id=requester_id,
        patient_id=patient.id,
        relation=relation,
        basis=basis,
        scope=scope,
        valid_until=valid_until,
        status=GrantStatus.ACTIVE,
        created_by_staff=staff_id,
        accessions=[GrantAccession(accession=a) for a in accession_list],
    )
    db.add(grant)
    db.flush()
    audit.record(
        db,
        actor_type="staff" if staff_id else "requester",
        actor_id=staff_id or requester_id,
        action="grant.create",
        subject_type="patient",
        subject_id=patient.id,
        details={
            "grant": str(grant.id),
            "requester": str(requester_id),
            "relation": relation,
            "basis": basis,
            "scope": scope,
            "accessions": accession_list,
        },
    )
    return grant


def revoke_grant(db: Session, grant: AccessGrant, *, reason: str, actor_type: str, actor_id: object) -> None:
    grant.status = GrantStatus.REVOKED
    grant.revoked_at = utcnow()
    grant.revoke_reason = reason[:200]
    audit.record(
        db,
        actor_type=actor_type,
        actor_id=actor_id,
        action="grant.revoke",
        subject_type="patient",
        subject_id=grant.patient_id,
        details={"grant": str(grant.id), "reason": reason},
    )
