"""M9: management indicators (KPI.md): aggregates for a month, page for head and auditor,
CSV export (audited), CLI."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal.models import (
    AuditLog,
    Patient,
    RetrievalRequest,
    Role,
    Ticket,
    TicketStatus,
    Upload,
    UploadChannel,
    UploadStatus,
)
from airlock.portal.services import indicators, staff_accounts
from airlock.portal.services.indicators import Month
from airlock.shared.jobs import Job, JobStatus
from tests.portal.staff_support import Clock, login, make_staff

NOW = datetime(2026, 11, 20, 10, 0, tzinfo=UTC)
TZ = "Europe/Bucharest"


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def _seed(factory: sessionmaker[Session]) -> None:
    issuer, _ = make_staff(factory, "issuer", [Role.FRONT_DESK])
    with factory.begin() as db:
        p = Patient(hospital_key="P1", display_name="X", birth_date=date(2015, 1, 1))
        db.add(p)
        db.flush()
        day = NOW - timedelta(days=5)
        for channel, ready_min, closed_late in (
            ("online", 20, False),
            ("online", 40, True),
            ("desk", 600, False),
        ):
            db.add(
                RetrievalRequest(
                    patient_id=p.id,
                    channel=channel,
                    variant="zip",
                    status="ready",
                    received_at=day,
                    due_at=day + timedelta(hours=1 if closed_late else 720),
                    decided_at=day,
                    ready_at=day + timedelta(minutes=ready_min),
                    closed_at=day + timedelta(days=1),
                )
            )
        # open and overdue now
        db.add(
            RetrievalRequest(
                patient_id=p.id,
                channel="desk",
                variant="zip",
                status="approved",
                received_at=NOW - timedelta(days=40),
                due_at=NOW - timedelta(days=10),
            )
        )
        for status in (
            TicketStatus.REDEEMED,
            TicketStatus.ISSUED,
            TicketStatus.REDEEMED,
            TicketStatus.REVOKED,
        ):
            db.add(
                Ticket(
                    code_hash=uuid.uuid4().hex,
                    patient_id=p.id,
                    desk="D1",
                    receiver_name="-",
                    relation="mother",
                    id_document="ci",
                    id_last4="1234",
                    phone_e164="+40700000000",
                    issued_by=issuer.id,
                    issued_at=day,
                    expires_at=day + timedelta(days=14),
                    status=status,
                )
            )
        for channel, status, reviewed in (
            (UploadChannel.PROVIDER, UploadStatus.IMPORTED, None),
            (UploadChannel.PROVIDER, UploadStatus.IMPORTED, day),
            (UploadChannel.LINK, UploadStatus.REVIEW, None),
            (UploadChannel.PATIENT, UploadStatus.REJECTED, None),
        ):
            db.add(
                Upload(
                    channel=channel,
                    status=status,
                    reviewed_at=reviewed,
                    created_at=day,
                    submitted_at=day,
                    patient_id=p.id,
                )
            )
        db.add_all(
            [
                Job(type="pack.build", status=JobStatus.DONE, created_at=day),
                Job(type="pack.build", status=JobStatus.FAILED, created_at=day),
                Job(type="pack.build", status=JobStatus.DONE, created_at=NOW - timedelta(days=60)),
            ]
        )


def test_month_bounds_in_local_time() -> None:
    start, end = Month(2026, 11).bounds(TZ)
    assert start == datetime(2026, 10, 31, 22, 0, tzinfo=UTC) and end == datetime(
        2026, 11, 30, 22, 0, tzinfo=UTC
    )
    assert str(Month(2026, 1).previous()) == "2025-12" and str(Month(2026, 12).next()) == "2027-01"
    for bad in ("2026-13", "26-01", "x"):
        with pytest.raises(ValueError):
            Month.parse(bad)


def test_compute(db_factory: sessionmaker[Session]) -> None:
    _seed(db_factory)
    with db_factory() as db:
        rows = {r.code: r for r in indicators.compute(db, Month(2026, 11), TZ, now=NOW)}
    assert rows["K1"].value == "67 %" and rows["K1"].detail == {"online": 2, "desk": 1}
    assert rows["K2"].value == "50 %"
    assert rows["K6"].value == "40 min / 10.0 h"
    assert rows["K7"].value == "67 %"
    assert rows["K8"].value == "1"
    assert rows["K12"].value == "4" and rows["K12"].detail["provider"] == 2
    assert rows["K13"].value == "33 %"  # one automatic of three decided
    assert rows["K14"].detail == {"pending": 1}
    assert rows["K15"].value == "1"
    assert rows["K22"].value == "50 %"  # the job from September is not counted
    with db_factory() as db:
        empty = {r.code: r.value for r in indicators.compute(db, Month(2025, 1), TZ, now=NOW)}
    assert empty["K1"] == "—" and empty["K6"] == "—"


def test_page_access_and_csv(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _seed(db_factory)
    _s, secret = make_staff(db_factory, "sef", [Role.HEAD])
    head = make_client(vhost=Vhost.STAFF)
    login(head, "sef", secret, clock)
    assert "/indicators" in head.get("/").text
    page = head.get("/indicators?month=2026-11")
    assert page.status_code == 200 and "K13" in page.text and "2026-10" in page.text
    assert head.get("/indicators?month=garbage").status_code == 200  # falls back to this month
    csv = head.get("/indicators.csv?month=2026-11")
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")
    assert csv.text.splitlines()[0] == "month,code,value,detail"
    assert "2026-11,K1,67 %,desk=1;online=2" in csv.text
    with db_factory() as db:
        assert db.scalars(select(AuditLog).where(AuditLog.action == "indicators.export")).one()

    _s, secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    desk = make_client(vhost=Vhost.STAFF)
    login(desk, "desk", secret, clock)
    assert desk.get("/indicators").status_code == 403
    assert desk.get("/indicators.csv").status_code == 403
