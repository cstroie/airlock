"""Portal side of the bridge channel (ARCHITECTURE § 3). Reached only through nginx with
mutual TLS; every request is HMAC-signed (``access.deps.bridge``)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import ValidationError
from sqlalchemy import select

from airlock.portal import files, metrics, notify
from airlock.portal.access.deps import bridge
from airlock.portal.database import DB
from airlock.portal.models import EidFlow, PatientSearch, Study, Upload, UploadFile, UploadStatus
from airlock.portal.services import catalog, deliveries, eid, otp, patient_search, retrieval, uploads
from airlock.shared import jobs
from airlock.shared.bridge_protocol import (
    Ack,
    CatalogResult,
    CatalogUpdate,
    ClaimRequest,
    ClaimResponse,
    Complete,
    DeclaredIdentity,
    EidClaim,
    EidMatchResult,
    Fail,
    Heartbeat,
    JobOut,
    JobProgress,
    JobType,
    PatientQuery,
    PatientSearchResult,
    Uid,
    WithdrawalResult,
    Withdrawals,
)
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job, JobStatus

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


@router.post("/jobs/{job_id}/progress", name="bridge_progress")
def progress(job_id: uuid.UUID, body: JobProgress, db: DB, key: Bridge) -> Ack:
    if not jobs.progress(
        db, job_id, body.worker, body.stage.value, body.done, body.total, body.part, body.parts
    ):
        raise _lost()
    return Ack(ok=True)


@router.post("/jobs/{job_id}/complete", name="bridge_complete")
def complete(job_id: uuid.UUID, body: Complete, request: Request, db: DB, key: Bridge) -> Ack:
    if not jobs.complete(db, job_id, body.worker):
        raise _lost()
    job = db.get(Job, job_id)
    if job is not None and job.type == JobType.UPLOAD_IMPORT:
        upload_id = _upload_of(job)
        if upload_id is not None:
            try:
                uploads.record_result(db, request.app.state.settings, upload_id, body.result)
            except ValidationError:
                uploads.import_failed(db, upload_id, "invalid import result")
    if job is not None and job.type == JobType.EID_MATCH and (flow_id := _flow_of(job)) is not None:
        try:
            eid.record_match(db, flow_id, EidMatchResult.model_validate(body.result).hospital_key)
        except ValidationError:
            eid.match_failed(db, flow_id)
    if job is not None and job.type == JobType.PATIENT_SEARCH and (search_id := _search_of(job)) is not None:
        try:
            patient_search.record_result(db, search_id, PatientSearchResult.model_validate(body.result))
        except ValidationError:
            patient_search.failed(db, search_id)
    return Ack(ok=True)


def _search_of(job: Job) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(job.payload.get("search_id", "")))
    except ValueError:
        return None


def _upload_of(job: Job) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(job.payload.get("upload_id", "")))
    except ValueError:
        return None


def _flow_of(job: Job) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(job.payload.get("flow_id", "")))
    except ValueError:
        return None


@router.post("/jobs/{job_id}/fail", name="bridge_fail")
def fail(job_id: uuid.UUID, body: Fail, db: DB, key: Bridge) -> Ack:
    if not jobs.fail(db, job_id, body.worker, body.error, retryable=body.retryable):
        raise _lost()
    job = db.get(Job, job_id)
    if job is not None and job.status == JobStatus.FAILED:
        retrieval.job_failed(db, job)
        if job.type == JobType.UPLOAD_IMPORT and (upload_id := _upload_of(job)) is not None:
            uploads.import_failed(db, upload_id, body.error)
        if job.type == JobType.EID_MATCH and (flow_id := _flow_of(job)) is not None:
            eid.match_failed(db, flow_id)
        if job.type == JobType.PATIENT_SEARCH and (search_id := _search_of(job)) is not None:
            patient_search.failed(db, search_id)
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
    try:
        used: float | None = files.used_percent(settings)
    except OSError:
        used = None
    body = metrics.render(db, sms_budget=settings.sms_daily_budget, sms_today=today, files_used_percent=used)
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4")


# -- deliveries (SPEC § 7) -------------------------------------------------------------------------


def _refused(exc: deliveries.UploadError) -> JSONResponse:
    body: dict[str, object] = {"error": exc.reason}
    if exc.offset is not None:
        body["offset"] = exc.offset
    return JSONResponse(body, status_code=exc.status)


@router.put("/packs/{request_id}/{kind}", name="bridge_pack_put")
def pack_put(
    request: Request, db: DB, request_id: uuid.UUID, kind: str, sha256: str, key: Bridge
) -> Response:
    """One chunk of a pack (zip or ISO); ``Content-Range`` and the SHA-256 of the whole file."""
    try:
        result = deliveries.pack_chunk(
            db,
            request.app.state.settings,
            request_id=request_id,
            kind=kind,
            content_range=request.headers.get("content-range", ""),
            sha256=sha256,
            body=request.state.bridge_body,
        )
    except deliveries.UploadError as exc:
        db.rollback()
        return _refused(exc)
    return JSONResponse({"received": result.received, "complete": result.complete})


@router.put("/previews/{request_id}/{study_uid}", name="bridge_preview_put")
def preview_put(request: Request, db: DB, request_id: uuid.UUID, study_uid: Uid, key: Bridge) -> Response:
    try:
        deliveries.preview_zip(
            db,
            request.app.state.settings,
            request_id=request_id,
            study_uid=study_uid,
            body=request.state.bridge_body,
        )
    except deliveries.UploadError as exc:
        db.rollback()
        return _refused(exc)
    return JSONResponse({"ok": True})


@router.put("/reports/{study_uid}", name="bridge_report_put")
def report_put(request: Request, db: DB, study_uid: Uid, key: Bridge) -> Response:
    try:
        deliveries.report_from_bridge(db, request.app.state.settings, study_uid, request.state.bridge_body)
    except deliveries.UploadError as exc:
        db.rollback()
        return _refused(exc)
    return JSONResponse({"ok": True})


@router.get("/reports/{study_uid}", name="bridge_report_get")
def report_get(request: Request, db: DB, study_uid: Uid, key: Bridge) -> Response:
    """The report PDF for the pack's REPORTS/ folder (radiology or orthopedic)."""
    study = db.scalar(select(Study).where(Study.study_uid == study_uid))
    row = deliveries.report_for(db, study.id) if study is not None else None
    if row is None:
        return Response(status_code=404)
    data = files.path(request.app.state.settings, "reports", row.file_name).read_bytes()
    return Response(data, media_type="application/pdf", headers={"x-airlock-sha256": row.sha256})


# -- uploads (SPEC § 10.4) ----------------------------------------------------------------------------


@router.get("/uploads/{upload_id}/declared", name="bridge_upload_declared")
def upload_declared(request: Request, db: DB, upload_id: uuid.UUID, key: Bridge) -> DeclaredIdentity:
    """The identity a provider declared, for the bridge to resolve; only while it waits for it."""
    upload = db.get(Upload, upload_id)
    if upload is None or upload.status != UploadStatus.SCANNED or upload.declared_enc is None:
        raise HTTPException(status_code=404)
    declared = uploads.declared_identity(request.app.state.settings, upload)
    return DeclaredIdentity.model_validate(declared)


@router.get("/eid/{flow_id}", name="bridge_eid_claim")
def eid_claim(request: Request, db: DB, flow_id: uuid.UUID, key: Bridge) -> EidClaim:
    """The identity of a ROeID sign-in, only while the flow waits for the match (M8)."""
    flow = db.get(EidFlow, flow_id)
    claim = eid.identity_for_bridge(request.app.state.settings, flow) if flow is not None else None
    if claim is None:
        raise HTTPException(status_code=404)
    return EidClaim.model_validate(claim)


@router.get("/searches/{search_id}", name="bridge_patient_query")
def patient_query(request: Request, db: DB, search_id: uuid.UUID, key: Bridge) -> PatientQuery:
    """What staff typed to find a patient, only while the search waits for the bridge."""
    search = db.get(PatientSearch, search_id)
    query = patient_search.query_for_bridge(request.app.state.settings, search) if search else None
    if query is None:
        raise HTTPException(status_code=404)
    return PatientQuery(query=query)


@router.get("/uploads/{upload_id}/files/{file_id}", name="bridge_upload_file")
def upload_file(request: Request, db: DB, upload_id: uuid.UUID, file_id: uuid.UUID, key: Bridge) -> Response:
    """A scanned file, in clear, for ``upload.import``; only while the upload waits for it."""
    upload = db.get(Upload, upload_id)
    f = db.get(UploadFile, file_id)
    if (
        upload is None
        or f is None
        or f.upload_id != upload.id
        or upload.status != UploadStatus.SCANNED
        or upload.files_deleted_at is not None
    ):
        return Response(status_code=404)
    settings = request.app.state.settings
    return StreamingResponse(
        uploads.read(settings, uploads.box_for(settings), f),
        media_type="application/octet-stream",
        headers={"x-airlock-sha256": f.sha256 or "", "content-length": str(f.length)},
    )
