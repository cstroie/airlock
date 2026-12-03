"""Restrictions (SPEC § 4.3): placed by front_desk, lifted only with dual control.

Placing suspends the restricted person's grants for the patient at once. Lifting needs
a request by front_desk and an approval by a *different* member of staff with the head
role; on approval the grants suspended by this restriction become active again (they
were suspended, not revoked, and both people have reviewed the case).
"""

from __future__ import annotations

import uuid

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.models import AccessGrant, GrantStatus, Patient, Restriction
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow


def place(
    db: Session,
    *,
    patient: Patient,
    person_name: str,
    person_relation: str,
    requester_id: uuid.UUID | None,
    reason: str,
    document_ref: str,
    staff_id: uuid.UUID,
    ip: str | None = None,
) -> Restriction:
    if not person_name.strip() or not reason.strip() or not document_ref.strip():
        raise RuleViolation("restriction.fields_required")
    r = Restriction(
        patient_id=patient.id,
        requester_id=requester_id,
        person_name=person_name.strip()[:200],
        person_relation=person_relation.strip()[:40],
        reason=reason.strip(),
        document_ref=document_ref.strip()[:200],
        created_by=staff_id,
    )
    db.add(r)
    db.flush()
    suspended = 0
    if requester_id is not None:
        result = db.execute(
            update(AccessGrant)
            .where(
                AccessGrant.patient_id == patient.id,
                AccessGrant.requester_id == requester_id,
                AccessGrant.status == GrantStatus.ACTIVE,
            )
            .values(status=GrantStatus.SUSPENDED, suspended_by=r.id)
        )
        suspended = int(result.rowcount)  # type: ignore[attr-defined]
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="restriction.place",
        subject_type="patient",
        subject_id=patient.id,
        ip=ip,
        details={"restriction": str(r.id), "document_ref": r.document_ref, "grants_suspended": suspended},
    )
    return r


def request_lift(
    db: Session, r: Restriction, *, reason: str, staff_id: uuid.UUID, ip: str | None = None
) -> None:
    if not r.active:
        raise RuleViolation("restriction.already_lifted")
    if r.lift_requested_at is not None:
        raise RuleViolation("restriction.lift_already_requested")
    if not reason.strip():
        raise RuleViolation("restriction.fields_required")
    r.lift_requested_by, r.lift_requested_at, r.lift_reason = staff_id, utcnow(), reason.strip()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="restriction.lift_request",
        subject_type="patient",
        subject_id=r.patient_id,
        ip=ip,
        details={"restriction": str(r.id)},
    )


def approve_lift(db: Session, r: Restriction, *, staff_id: uuid.UUID, ip: str | None = None) -> int:
    if not r.active:
        raise RuleViolation("restriction.already_lifted")
    if r.lift_requested_at is None or r.lift_requested_by is None:
        raise RuleViolation("restriction.no_lift_request")
    if staff_id in (r.lift_requested_by, r.created_by):
        raise RuleViolation("restriction.same_person")  # dual control: a second person decides
    r.lifted_by, r.lifted_at = staff_id, utcnow()
    result = db.execute(
        update(AccessGrant)
        .where(AccessGrant.suspended_by == r.id, AccessGrant.status == GrantStatus.SUSPENDED)
        .values(status=GrantStatus.ACTIVE, suspended_by=None)
    )
    restored = int(result.rowcount)  # type: ignore[attr-defined]
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="restriction.lift_approve",
        subject_type="patient",
        subject_id=r.patient_id,
        ip=ip,
        details={"restriction": str(r.id), "grants_restored": restored},
    )
    return restored


def for_patient(db: Session, patient_id: uuid.UUID) -> list[Restriction]:
    return list(
        db.scalars(
            select(Restriction)
            .where(Restriction.patient_id == patient_id)
            .order_by(Restriction.created_at.desc())
        )
    )


def pending_lifts(db: Session) -> list[Restriction]:
    return list(
        db.scalars(
            select(Restriction)
            .where(Restriction.lift_requested_at.is_not(None), Restriction.lifted_at.is_(None))
            .order_by(Restriction.lift_requested_at)
        )
    )
