"""Hash-chained audit log: any edit, deletion or truncation is detected."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, update
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal import audit
from airlock.portal.models import AuditHead, AuditLog, Patient, Role
from airlock.portal.services import staff_accounts
from tests.portal.staff_support import Clock, login, make_staff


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


def test_staff_audit_page_shows_names_not_identifiers(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", clock)
    auditor, secret = make_staff(db_factory, "mara.audit", [Role.AUDITOR])
    with db_factory.begin() as db:
        patient = Patient(hospital_key="P0000042", display_name="Ionescu Vlad", birth_date=date(1980, 1, 2))
        db.add(patient)
        db.flush()
        audit.record(
            db,
            actor_type="staff",
            actor_id=auditor.id,
            action="patient.view",
            subject_type="patient",
            subject_id=patient.id,
        )
    client = make_client(Vhost.STAFF)
    login(client, "mara.audit", secret, clock)
    page = client.get("/audit?lang=en").text
    assert "Mara.Audit" in page and "Ionescu Vlad" in page
    assert f">{patient.id}<" not in page  # the identifier is kept in a title, not shown
