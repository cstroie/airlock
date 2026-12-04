"""Staff search for a patient in HippoBridge by Hipocrate id, CNP or name (SPEC D94).

The portal never reaches HippoBridge: the query is sealed with the upload key (the staff and
bridge-API roles both hold it), a ``patient.search`` job asks the bridge, the bridge reads the
query over the bridge channel and answers with candidates (no CNP). The query is erased at
the answer; searches are purged after an hour.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal.models import PatientSearch, PatientSearchStatus
from airlock.portal.services.jobs_portal import enqueue_once
from airlock.portal.services.uploads import box_for
from airlock.shared.bridge_protocol import JobType, PatientSearchResult
from airlock.shared.db import utcnow

KEEP = timedelta(hours=1)
MIN_QUERY = 3


def _purpose(search_id: uuid.UUID) -> str:
    return f"patient-search:{search_id}"


def normalise(query: str) -> str:
    return " ".join(query.split())[:100]


def start(db: Session, settings: PortalSettings, staff_id: uuid.UUID, query: str) -> PatientSearch:
    query = normalise(query)
    if len(query) < MIN_QUERY:
        raise ValueError("query too short")
    search = PatientSearch(staff_id=staff_id)
    db.add(search)
    db.flush()
    search.query_enc = box_for(settings).seal(query.encode(), _purpose(search.id))
    enqueue_once(db, JobType.PATIENT_SEARCH, {"search_id": str(search.id)})
    return search


def query_for_bridge(settings: PortalSettings, search: PatientSearch) -> str | None:
    if search.query_enc is None or search.status != PatientSearchStatus.PENDING:
        return None
    return box_for(settings).open(search.query_enc, _purpose(search.id)).decode()


def record_result(db: Session, search_id: uuid.UUID, result: PatientSearchResult) -> None:
    search = db.get(PatientSearch, search_id, with_for_update=True)
    if search is None:
        return
    search.query_enc = None
    if search.status == PatientSearchStatus.PENDING:
        search.status = PatientSearchStatus.DONE
        search.candidates = [c.model_dump(mode="json") for c in result.candidates]
        search.truncated = result.truncated


def failed(db: Session, search_id: uuid.UUID) -> None:
    search = db.get(PatientSearch, search_id, with_for_update=True)
    if search is not None:
        search.query_enc = None
        if search.status == PatientSearchStatus.PENDING:
            search.status = PatientSearchStatus.FAILED


def purge(db: Session) -> int:
    result = db.execute(delete(PatientSearch).where(PatientSearch.created_at < utcnow() - KEEP))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]
