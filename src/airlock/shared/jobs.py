"""Job queue in the portal database (ARCHITECTURE § 4).

The bridge claims jobs through the bridge API; the API calls :func:`claim`, which uses
``SELECT … FOR UPDATE SKIP LOCKED`` (MariaDB ≥ 10.6), so concurrent claims never block
each other or return the same job. A claimed job carries a lease; a bridge that dies
stops renewing it and the job becomes claimable again.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from sqlalchemy import JSON, Index, Integer, String, Text, Uuid, and_, or_, select, update
from sqlalchemy.orm import Mapped, Session, mapped_column

from airlock.shared.db import Base, UTCDateTime, utcnow
from airlock.shared.ids import uuid7

CANDIDATES = 20  # rows considered per claim


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class Job(Base):
    __tablename__ = "job"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    type: Mapped[str] = mapped_column(String(40))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default=JobStatus.QUEUED)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=5)
    run_after: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    lease_owner: Mapped[str | None] = mapped_column(String(64))
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str | None] = mapped_column(Text)
    progress: Mapped[dict[str, Any] | None] = mapped_column(JSON)  # {stage, done, total}; SPEC D96
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    __table_args__ = (Index(None, "status", "run_after"),)


def enqueue(session: Session, type_: str, payload: dict[str, Any], *, max_attempts: int = 5) -> Job:
    job = Job(id=uuid7(), type=type_, payload=payload, max_attempts=max_attempts, run_after=utcnow())
    session.add(job)
    return job


def claim(
    session: Session,
    worker: str,
    types: Sequence[str],
    *,
    lease: timedelta = timedelta(minutes=5),
    now: datetime | None = None,
) -> Job | None:
    """Claim the oldest runnable job of ``types``; the caller commits."""
    now = now or utcnow()
    runnable = or_(
        and_(Job.status == JobStatus.QUEUED, Job.run_after <= now),
        and_(Job.status == JobStatus.RUNNING, Job.lease_until < now),  # abandoned
    )
    # Two steps. InnoDB locks every row it reads before a filesort, so
    # "ORDER BY run_after LIMIT 1 FOR UPDATE SKIP LOCKED" would lock all runnable rows and
    # leave nothing for a concurrent claimer. First read the oldest candidates without
    # locks; then lock one of them by primary key, re-checking that it is still runnable.
    candidates = list(
        session.scalars(
            select(Job.id).where(Job.type.in_(types), runnable).order_by(Job.run_after).limit(CANDIDATES)
        )
    )
    if not candidates:
        return None
    job = None
    for job_id in candidates:  # oldest first; each lookup locks at most one row
        job = session.scalars(
            select(Job).where(Job.id == job_id, runnable).with_for_update(skip_locked=True)
        ).first()
        if job is not None:
            break
    if job is None:
        return None
    if job.attempts >= job.max_attempts:
        job.status, job.finished_at = JobStatus.FAILED, now
        job.last_error = (job.last_error or "") + "\nlease expired after the last attempt"
        return None
    job.status = JobStatus.RUNNING
    job.attempts += 1
    job.lease_owner, job.lease_until = worker, now + lease
    job.progress = None  # a retry starts from the beginning
    return job


def heartbeat(
    session: Session, job_id: uuid.UUID, worker: str, *, lease: timedelta = timedelta(minutes=5)
) -> bool:
    """Extend the lease. False means the job is no longer ours: stop working on it."""
    result = session.execute(
        update(Job)
        .where(Job.id == job_id, Job.lease_owner == worker, Job.status == JobStatus.RUNNING)
        .values(lease_until=utcnow() + lease)
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


def progress(
    session: Session,
    job_id: uuid.UUID,
    worker: str,
    stage: str,
    done: int | None = None,
    total: int | None = None,
    part: int | None = None,
    parts: int | None = None,
) -> bool:
    """Record what the job is doing. False means the job is no longer ours, as for a heartbeat."""
    result = session.execute(
        update(Job)
        .where(Job.id == job_id, Job.lease_owner == worker, Job.status == JobStatus.RUNNING)
        .values(progress={"stage": stage, "done": done, "total": total, "part": part, "parts": parts})
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


def complete(session: Session, job_id: uuid.UUID, worker: str) -> bool:
    result = session.execute(
        update(Job)
        .where(Job.id == job_id, Job.lease_owner == worker, Job.status == JobStatus.RUNNING)
        .values(status=JobStatus.DONE, finished_at=utcnow(), lease_until=None)
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


def fail(session: Session, job_id: uuid.UUID, worker: str, error: str, *, retryable: bool = True) -> bool:
    """Record a failure; retry with exponential backoff (1, 2, 4 … min, max 1 h) while attempts remain."""
    job = session.get(Job, job_id, with_for_update=True)
    if job is None or job.lease_owner != worker or job.status != JobStatus.RUNNING:
        return False
    now = utcnow()
    job.last_error = error[:4000]
    job.lease_until = None
    if retryable and job.attempts < job.max_attempts:
        job.status = JobStatus.QUEUED
        job.run_after = now + timedelta(minutes=min(60, 2 ** (job.attempts - 1)))
    else:
        job.status, job.finished_at = JobStatus.FAILED, now
    return True
