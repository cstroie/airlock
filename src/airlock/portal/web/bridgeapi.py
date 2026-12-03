"""Portal side of the bridge channel (ARCHITECTURE § 3). Reached only through nginx with
mutual TLS; every request is HMAC-signed (``access.deps.bridge``)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

from airlock.portal import metrics, notify
from airlock.portal.access.deps import bridge
from airlock.portal.database import DB
from airlock.portal.services import catalog, otp
from airlock.shared import jobs
from airlock.shared.bridge_protocol import (
    Ack,
    CatalogResult,
    CatalogUpdate,
    ClaimRequest,
    ClaimResponse,
    Complete,
    Fail,
    Heartbeat,
    JobOut,
    JobType,
    WithdrawalResult,
    Withdrawals,
)
from airlock.shared.db import utcnow

router = APIRouter(prefix="/bridge")
Bridge = Annotated[str, Depends(bridge())]


@router.post("/jobs/claim", name="bridge_claim")
def claim(body: ClaimRequest, db: DB, key: Bridge) -> ClaimResponse:
    lease = timedelta(seconds=body.lease_seconds)
    claimed: list[JobOut] = []
    for _ in range(body.max_jobs):
        job = jobs.claim(db, body.worker, [t.value for t in body.types], lease=lease)
        if job is None:
            break
        db.flush()
        assert job.lease_until is not None
        claimed.append(
            JobOut(
                id=job.id,
                type=JobType(job.type),
                payload=job.payload,
                attempts=job.attempts,
                lease_until=job.lease_until,
            )
        )
    return ClaimResponse(jobs=claimed)


def _lost() -> HTTPException:
    # The job is no longer this worker's (lease expired and re-claimed, or finished).
    return HTTPException(status_code=409)


@router.post("/jobs/{job_id}/heartbeat", name="bridge_heartbeat")
def heartbeat(job_id: uuid.UUID, body: Heartbeat, db: DB, key: Bridge) -> Ack:
    if not jobs.heartbeat(db, job_id, body.worker, lease=timedelta(seconds=body.lease_seconds)):
        raise _lost()
    return Ack(ok=True)


@router.post("/jobs/{job_id}/complete", name="bridge_complete")
def complete(job_id: uuid.UUID, body: Complete, db: DB, key: Bridge) -> Ack:
    if not jobs.complete(db, job_id, body.worker):
        raise _lost()
    return Ack(ok=True)


@router.post("/jobs/{job_id}/fail", name="bridge_fail")
def fail(job_id: uuid.UUID, body: Fail, db: DB, key: Bridge) -> Ack:
    if not jobs.fail(db, job_id, body.worker, body.error, retryable=body.retryable):
        raise _lost()
    return Ack(ok=True)


@router.post("/catalog", name="bridge_catalog")
def catalog_update(body: CatalogUpdate, db: DB, key: Bridge) -> CatalogResult:
    return catalog.apply_update(db, body, actor=f"bridge:{key}")


@router.post("/withdrawals", name="bridge_withdrawals")
def withdrawals(body: Withdrawals, db: DB, key: Bridge) -> WithdrawalResult:
    return catalog.withdraw(db, body.study_uids, body.reason, actor=f"bridge:{key}")


@router.get("/metrics", name="bridge_metrics", response_class=PlainTextResponse)
def metrics_text(request: Request, db: DB, key: Bridge) -> PlainTextResponse:
    settings = request.app.state.settings
    today = notify.sms_sent_since(db, otp.local_midnight(utcnow(), settings.timezone))
    body = metrics.render(db, sms_budget=settings.sms_daily_budget, sms_today=today)
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4")
