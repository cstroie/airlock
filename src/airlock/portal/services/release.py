"""Holds and release exceptions (SPEC § 5.2, § 5.3). Both are per study and audited."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.models import ReleaseException, Study, StudyHold
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow

EXCEPTION_CATEGORIES = (
    "urgent_consultation",
    "transfer_of_care",
    "parent_request_clinical_agreement",
    "other",
)


def active_hold(db: Session, study_id: uuid.UUID) -> StudyHold | None:
    return db.scalar(
        select(StudyHold).where(StudyHold.study_id == study_id, StudyHold.lifted_at.is_(None)).limit(1)
    )


def has_exception(db: Session, study_id: uuid.UUID) -> bool:
    stmt = select(ReleaseException.id).where(
        ReleaseException.study_id == study_id, ReleaseException.revoked_at.is_(None)
    )
    return db.scalar(stmt.limit(1)) is not None


def place_hold(db: Session, study: Study, *, reason: str, staff_id: uuid.UUID) -> StudyHold:
    if not reason.strip():
        raise RuleViolation("hold.reason_required")
    if active_hold(db, study.id) is not None:
        raise RuleViolation("hold.already_held")
    hold = StudyHold(study_id=study.id, reason=reason.strip(), placed_by=staff_id)
    db.add(hold)
    db.flush()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="hold.place",
        subject_type="study",
        subject_id=study.id,
        details={"hold": str(hold.id)},
    )
    return hold


def lift_hold(db: Session, study: Study, *, staff_id: uuid.UUID) -> None:
    hold = active_hold(db, study.id)
    if hold is None:
        raise RuleViolation("hold.not_held")
    hold.lifted_by, hold.lifted_at = staff_id, utcnow()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="hold.lift",
        subject_type="study",
        subject_id=study.id,
        details={"hold": str(hold.id)},
    )


def grant_exception(
    db: Session,
    study: Study,
    *,
    category: str,
    motivation: str,
    document_ref: str | None,
    staff_id: uuid.UUID,
) -> ReleaseException:
    if category not in EXCEPTION_CATEGORIES:
        raise RuleViolation("exception.bad_category")
    if len(motivation.strip()) < 10:
        raise RuleViolation("exception.motivation_required")
    exc = ReleaseException(
        study_id=study.id,
        reason_category=category,
        motivation=motivation.strip(),
        document_ref=(document_ref or "").strip() or None,
        decided_by=staff_id,
    )
    db.add(exc)
    db.flush()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="release.exception",
        subject_type="study",
        subject_id=study.id,
        details={"exception": str(exc.id), "category": category},
    )
    return exc
