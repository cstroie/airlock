"""Hash-chained audit log: any edit, deletion or truncation is detected."""

from __future__ import annotations

from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.models import AuditHead, AuditLog


def _fill(db: Session, n: int = 5) -> list[AuditLog]:
    entries = [
        audit.record(
            db,
            actor_type="staff",
            actor_id=f"s{i}",
            action="patient.view",
            subject_type="patient",
            subject_id=f"p{i}",
            details={"i": i},
        )
        for i in range(n)
    ]
    db.commit()
    return entries


def test_intact_chain_verifies(db: Session) -> None:
    _fill(db)
    result = audit.verify(db, batch=2)  # crosses batch boundaries
    assert result.ok and result.checked == 5


def test_empty_log_verifies(db: Session) -> None:
    assert audit.verify(db).ok


def test_edited_entry_is_detected(db: Session) -> None:
    entries = _fill(db)
    db.execute(update(AuditLog).where(AuditLog.id == entries[2].id).values(action="patient.viewX"))
    db.commit()
    db.expire_all()
    result = audit.verify(db)
    assert not result.ok and result.bad_id == entries[2].id and result.problem == "content changed"


def test_deleted_entry_is_detected(db: Session) -> None:
    entries = _fill(db)
    db.execute(delete(AuditLog).where(AuditLog.id == entries[1].id))
    db.commit()
    result = audit.verify(db)
    assert not result.ok and result.bad_id == entries[2].id


def test_truncated_tail_is_detected(db: Session) -> None:
    entries = _fill(db)
    db.execute(delete(AuditLog).where(AuditLog.id == entries[-1].id))
    db.commit()
    result = audit.verify(db)
    assert not result.ok and "tip" in (result.problem or "")


def test_head_tracks_the_tip(db: Session) -> None:
    entries = _fill(db, 2)
    head = db.get(AuditHead, 1)
    assert head is not None and head.last_id == entries[-1].id and head.last_hash == entries[-1].hash


def test_details_are_json_safe(db: Session) -> None:
    import uuid
    from datetime import UTC, datetime

    e = audit.record(
        db,
        actor_type="system",
        actor_id=None,
        action="x",
        details={"id": uuid.uuid4(), "at": datetime(2026, 1, 1, tzinfo=UTC), "n": {1, 2}},
    )
    db.commit()
    assert isinstance(e.details["id"], str) and audit.verify(db).ok
