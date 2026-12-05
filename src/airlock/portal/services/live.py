"""What a waiting page shows: the state of a request or a search and what the bridge is doing
about it (SPEC D96). Plain dictionaries of codes and counts, safe to stream: no names, no
identifiers, no study data.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from airlock.portal.models import PatientSearch, PatientSearchStatus, RequestStatus, RetrievalRequest
from airlock.portal.services.jobs_portal import open_jobs
from airlock.shared.bridge_protocol import JobType
from airlock.shared.jobs import Job, JobStatus

REQUEST_JOBS = (JobType.PREVIEW_RENDER, JobType.PACK_BUILD)


def _activity(jobs: list[Job]) -> dict[str, Any]:
    """The busiest open job decides: one that reports progress, else a running one, else
    the jobs are waiting for the bridge."""
    running = [j for j in jobs if j.status == JobStatus.RUNNING]
    with_progress = [j for j in running if j.progress]
    # A job that has failed before is waiting for another try: say it takes longer than usual,
    # never why (the error text stays with staff).
    delayed: dict[str, Any] = {"delayed": True} if any(j.last_error for j in jobs) else {}
    if with_progress:
        p = with_progress[0].progress or {}
        return {
            "bridge": "working",
            "stage": p.get("stage"),
            "done": p.get("done"),
            "total": p.get("total"),
            "part": p.get("part"),
            "parts": p.get("parts"),
            **delayed,
        }
    if running:
        return {"bridge": "working", **delayed}
    if jobs:
        return {"bridge": "queued", "queued": len(jobs), **delayed}
    return {"bridge": "idle"}


def request_state(db: Session, request_id: uuid.UUID, requester_id: uuid.UUID) -> dict[str, Any] | None:
    """None unless the request is this requester's (no existence oracle, as for the page)."""
    req = db.get(RetrievalRequest, request_id)
    if req is None or req.requester_id != requester_id:
        return None
    live = req.status == RequestStatus.APPROVED
    state: dict[str, Any] = {"status": str(req.status), "live": live}
    if live:
        state |= _activity(open_jobs(db, REQUEST_JOBS, "request_id", str(req.id)))
    return state


def search_state(db: Session, search_id: uuid.UUID, staff_id: uuid.UUID) -> dict[str, Any] | None:
    """None unless the search is this staff member's own (SPEC D94)."""
    search = db.get(PatientSearch, search_id)
    if search is None or search.staff_id != staff_id:
        return None
    live = search.status == PatientSearchStatus.PENDING
    state: dict[str, Any] = {"status": str(search.status), "live": live}
    if live:
        state |= _activity(open_jobs(db, (JobType.PATIENT_SEARCH,), "search_id", str(search.id)))
    return state
