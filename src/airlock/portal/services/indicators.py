"""Management indicators (docs/KPI.md; M9). Aggregates only: counts, shares and durations,
never a name, an ID or a study. One calendar month in the hospital's time zone, plus the
state now for queue indicators (overdue, review age, restrictions)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from statistics import median
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import InstrumentedAttribute, Session
from sqlalchemy.sql.elements import ColumnElement

from airlock.portal.models import (
    OPEN_REQUEST,
    EidIdentity,
    Notification,
    Requester,
    Restriction,
    RetrievalRequest,
    Study,
    ThirdPartyRelease,
    Ticket,
    TicketStatus,
    Upload,
    UploadChannel,
    UploadStatus,
)
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job, JobStatus


@dataclass(frozen=True, slots=True)
class Indicator:
    code: str  # K1…K26, or E1 for additions
    value: str  # formatted for the page and the CSV
    detail: dict[str, int] = field(default_factory=dict)  # breakdown, by category


@dataclass(frozen=True, slots=True)
class Month:
    year: int
    month: int

    @classmethod
    def parse(cls, text: str) -> Month:
        """``YYYY-MM``; ValueError otherwise."""
        y, m = text.split("-")
        if len(y) != 4 or len(m) != 2:
            raise ValueError(text)
        month = cls(int(y), int(m))
        date(month.year, month.month, 1)  # range check
        return month

    @classmethod
    def containing(cls, when: datetime, tz: str) -> Month:
        local = when.astimezone(ZoneInfo(tz))
        return cls(local.year, local.month)

    def previous(self) -> Month:
        return Month(self.year - 1, 12) if self.month == 1 else Month(self.year, self.month - 1)

    def next(self) -> Month:
        return Month(self.year + 1, 1) if self.month == 12 else Month(self.year, self.month + 1)

    def bounds(self, tz: str) -> tuple[datetime, datetime]:
        """[start, end) in UTC."""
        zone = ZoneInfo(tz)
        start = datetime(self.year, self.month, 1, tzinfo=zone)
        nxt = self.next()
        end = datetime(nxt.year, nxt.month, 1, tzinfo=zone)
        return start.astimezone(UTC), end.astimezone(UTC)

    def __str__(self) -> str:
        return f"{self.year:04d}-{self.month:02d}"


def _share(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f} %" if whole else "—"


def _hours(values: list[timedelta]) -> str:
    if not values:
        return "—"
    ordered = sorted(v.total_seconds() for v in values)
    p90 = ordered[min(len(ordered) - 1, int(0.9 * len(ordered)))]
    return f"{_fmt(median(ordered))} / {_fmt(p90)}"


def _fmt(seconds: float) -> str:
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    if seconds < 3 * 86400:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.1f} d"


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def compute(db: Session, month: Month, tz: str, *, now: datetime | None = None) -> list[Indicator]:
    start, end = month.bounds(tz)
    now = now or utcnow()

    def within(column: InstrumentedAttribute[Any]) -> ColumnElement[bool]:
        return (column >= start) & (column < end)

    out: list[Indicator] = []

    # K1 online share
    channels = Counter(
        db.scalars(select(RetrievalRequest.channel).where(within(RetrievalRequest.received_at))).all()
    )
    served = channels["online"] + channels["desk"]
    out.append(Indicator("K1", _share(channels["online"], served), dict(channels)))

    # K2 ticket uptake (tickets issued this month that were redeemed)
    issued = db.scalars(select(Ticket.status).where(within(Ticket.issued_at))).all()
    redeemed = sum(1 for s in issued if s == TicketStatus.REDEEMED)
    out.append(Indicator("K2", _share(redeemed, len(issued)), {"issued": len(issued), "redeemed": redeemed}))

    # K3 active requesters (last sign-in in the month: a lower bound for past months)
    active = (
        db.scalar(select(func.count()).select_from(Requester).where(within(Requester.last_login_at))) or 0
    )
    out.append(Indicator("K3", str(active)))

    # K6 time to ready (decision → ready), median / 90th percentile
    ready = db.execute(
        select(RetrievalRequest.decided_at, RetrievalRequest.received_at, RetrievalRequest.ready_at).where(
            within(RetrievalRequest.ready_at)
        )
    ).all()
    out.append(Indicator("K6", _hours([_aware(r) - _aware(d or rc) for d, rc, r in ready if r])))

    # K7 closed within the statutory deadline; K8 open beyond it now
    closed = db.execute(
        select(RetrievalRequest.closed_at, RetrievalRequest.due_at, RetrievalRequest.extended_until).where(
            within(RetrievalRequest.closed_at)
        )
    ).all()
    on_time = sum(1 for c, due, ext in closed if c is not None and _aware(c) <= _aware(ext or due))
    out.append(Indicator("K7", _share(on_time, len(closed)), {"closed": len(closed), "on_time": on_time}))
    open_rows = db.execute(
        select(RetrievalRequest.due_at, RetrievalRequest.extended_until).where(
            RetrievalRequest.status.in_(OPEN_REQUEST)
        )
    ).all()
    out.append(Indicator("K8", str(sum(1 for due, ext in open_rows if _aware(ext or due) < now))))

    # K12 to K15: uploads
    uploads = db.execute(
        select(Upload.channel, Upload.status, Upload.reviewed_at).where(within(Upload.created_at))
    ).all()
    out.append(Indicator("K12", str(len(uploads)), dict(Counter(u.channel for u in uploads))))
    provider = [u for u in uploads if u.channel in (UploadChannel.PROVIDER, UploadChannel.LINK)]
    automatic = sum(1 for u in provider if u.status == UploadStatus.IMPORTED and u.reviewed_at is None)
    decided = sum(
        1
        for u in provider
        if u.status in (UploadStatus.IMPORTED, UploadStatus.REVIEW, UploadStatus.DISCARDED)
    )
    out.append(Indicator("K13", _share(automatic, decided), {"automatic": automatic, "decided": decided}))
    waiting = db.scalars(select(Upload.submitted_at).where(Upload.status == UploadStatus.REVIEW)).all()
    ages = [now - _aware(s) for s in waiting if s]
    oldest = _fmt(max(ages).total_seconds()) if ages else "—"
    out.append(Indicator("K14", f"{_hours(ages).split(' / ')[0]} / max {oldest}", {"pending": len(waiting)}))
    out.append(Indicator("K15", str(sum(1 for u in uploads if u.status == UploadStatus.REJECTED))))

    # K16 withdrawals, K18 third-party releases, K19 restrictions
    withdrawn = db.scalar(select(func.count()).select_from(Study).where(within(Study.withdrawn_at))) or 0
    out.append(Indicator("K16", str(withdrawn)))
    kinds = Counter(
        db.scalars(select(ThirdPartyRelease.recipient_kind).where(within(ThirdPartyRelease.created_at))).all()
    )
    out.append(Indicator("K18", str(sum(kinds.values())), dict(kinds)))
    active_r = (
        db.scalar(select(func.count()).select_from(Restriction).where(Restriction.lifted_at.is_(None))) or 0
    )
    new_r = (
        db.scalar(select(func.count()).select_from(Restriction).where(within(Restriction.created_at))) or 0
    )
    out.append(Indicator("K19", str(active_r), {"new": new_r}))

    # K22 job failures, K24 SMS sent
    job_states = Counter(db.scalars(select(Job.status).where(within(Job.created_at))).all())
    failed = job_states[JobStatus.FAILED]
    out.append(
        Indicator(
            "K22",
            _share(failed, sum(job_states.values())),
            {"jobs": sum(job_states.values()), "failed": failed},
        )
    )
    channels_sent = Counter(
        db.scalars(select(Notification.channel).where(within(Notification.sent_at))).all()
    )
    out.append(Indicator("K24", str(channels_sent["sms"]), dict(channels_sent)))

    # E1 ROeID identities linked this month (M8)
    linked = (
        db.scalar(select(func.count()).select_from(EidIdentity).where(within(EidIdentity.linked_at))) or 0
    )
    out.append(Indicator("E1", str(linked)))
    return out


def csv_lines(month: Month, rows: list[Indicator]) -> list[str]:
    lines = ["month,code,value,detail"]
    for r in rows:
        detail = ";".join(f"{k}={v}" for k, v in sorted(r.detail.items()))
        lines.append(f"{month},{r.code},{r.value},{detail}")
    return lines
