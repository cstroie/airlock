"""Creating bridge jobs from the portal, without duplicates."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.shared import jobs
from airlock.shared.bridge_protocol import JobType
from airlock.shared.jobs import Job, JobStatus


def open_jobs(db: Session, types: Iterable[JobType], key: str, value: str) -> list[Job]:
    """Queued or running jobs of ``types`` whose payload has ``key == value``."""
    rows = db.scalars(
        select(Job).where(
            Job.type.in_([t.value for t in types]), Job.status.in_((JobStatus.QUEUED, JobStatus.RUNNING))
        )
    )
    return [j for j in rows if j.payload.get(key) == value]


def enqueue_once(db: Session, type_: JobType, payload: dict[str, Any]) -> tuple[Job, bool]:
    """Enqueue unless an equal job is already queued or running. Returns (job, created)."""
    pending = db.scalars(
        select(Job).where(Job.type == type_.value, Job.status.in_((JobStatus.QUEUED, JobStatus.RUNNING)))
    )
    for job in pending:
        if job.payload == payload:
            return job, False
    return jobs.enqueue(db, type_.value, payload), True
