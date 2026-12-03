"""Back-office release work (SPEC § 5, § 6, § 8): a patient's studies with holds, release
exceptions and orthopedic reports; retrieval requests with approval, extension and the
deadline dashboard."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import date, datetime, time, timedelta
from typing import Annotated
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, files
from airlock.portal.access.deps import StaffContext, client_ip, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import (
    OPEN_REQUEST,
    Patient,
    ReleaseException,
    Requester,
    RequestStatus,
    RetrievalRequest,
    Staff,
    Study,
    StudyHold,
)
from airlock.portal.services import deliveries, release, retrieval, thirdparty, uploads
from airlock.portal.services.errors import RuleViolation
from airlock.portal.templating import render
from airlock.shared.db import utcnow

router = APIRouter()

DUE_SOON = timedelta(days=7)


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _page(
    request: Request, template: str, ctx: StaffContext, status_code: int = 200, **context: object
) -> HTMLResponse:
    desk = {"badge": sorted(ctx.roles), "staff": ctx.staff.display_name, "csrf": ctx.session.csrf_token}
    return render(request, template, status_code=status_code, desk=desk, ctx=ctx, Perm=Perm, **context)


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _study(db: Session, study_id: uuid.UUID) -> Study:
    study = db.get(Study, study_id)
    if study is None:
        raise HTTPException(status_code=404)
    return study


def _names(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return {s.id: s.display_name for s in db.scalars(select(Staff).where(Staff.id.in_(wanted)))}


# -- a patient's studies ---------------------------------------------------------------------------


def _studies_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    patient: Patient,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    studies = list(
        db.scalars(select(Study).where(Study.patient_id == patient.id).order_by(Study.study_date.desc()))
    )
    ids = [s.id for s in studies]
    holds = {
        h.study_id: h
        for h in db.scalars(
            select(StudyHold).where(StudyHold.study_id.in_(ids), StudyHold.lifted_at.is_(None))
        )
    }
    exceptions = {
        e.study_id: e
        for e in db.scalars(
            select(ReleaseException).where(
                ReleaseException.study_id.in_(ids), ReleaseException.revoked_at.is_(None)
            )
        )
    }
    reports = {s.id: deliveries.report_for(db, s.id) for s in studies}
    reqs = retrieval.for_patient(db, patient.id)
    names = _names(
        db,
        set[uuid.UUID | None]({h.placed_by for h in holds.values()})
        | {e.decided_by for e in exceptions.values()}
        | {r.attached_by for r in reports.values() if r},
    )
    return _page(
        request,
        "staff/studies.html",
        ctx,
        status_code=status_code,
        patient=patient,
        studies=studies,
        holds=holds,
        exceptions=exceptions,
        reports=reports,
        requests=reqs,
        categories=release.EXCEPTION_CATEGORIES,
        recipient_kinds=thirdparty.RECIPIENT_KINDS,
        uploads=uploads.for_patient(db, patient.id, limit=20),
        upload_links=uploads.links_for_patient(db, patient.id),
        legal_bases=thirdparty.LEGAL_BASES,
        releasable={
            s.id
            for s in studies
            if s.withdrawn_at is None
            and s.complete
            and s.id not in holds
            and (s.report_status == "final" or s.id in exceptions)
        },
        staff_names=names,
        error=error,
    )


@router.get("/patients/{patient_id}/studies", name="staff_studies", response_class=HTMLResponse)
def studies(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
) -> HTMLResponse:
    patient = db.get(Patient, patient_id)
    if patient is None:
        raise HTTPException(status_code=404)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="patient.studies_view",
        subject_type="patient",
        subject_id=patient.id,
        ip=client_ip(request),
    )
    return _studies_page(request, db, ctx, patient)


def _back(request: Request, study: Study) -> RedirectResponse:
    return _see_other(str(request.url_for("staff_studies", patient_id=study.patient_id)))


def _refused(request: Request, db: Session, ctx: StaffContext, study: Study, code: str) -> HTMLResponse:
    patient = db.get(Patient, study.patient_id)
    assert patient is not None
    return _studies_page(request, db, ctx, patient, error=code, status_code=400)


@router.post("/studies/{study_id}/hold", name="staff_hold_place")
def hold_place(
    request: Request,
    db: DB,
    study_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.HOLD_MANAGE))],
    reason: Annotated[str, Form(max_length=2000)],
) -> Response:
    study = _study(db, study_id)
    try:
        release.place_hold(db, study, reason=reason, staff_id=ctx.staff.id)
    except RuleViolation as exc:
        return _refused(request, db, ctx, study, exc.code)
    return _back(request, study)


@router.post("/studies/{study_id}/hold/lift", name="staff_hold_lift")
def hold_lift(
    request: Request,
    db: DB,
    study_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.HOLD_MANAGE))],
) -> Response:
    study = _study(db, study_id)
    try:
        release.lift_hold(db, study, staff_id=ctx.staff.id)
    except RuleViolation as exc:
        return _refused(request, db, ctx, study, exc.code)
    return _back(request, study)


@router.post("/studies/{study_id}/exception", name="staff_exception")
def exception(
    request: Request,
    db: DB,
    study_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.RELEASE_EXCEPTION))],
    category: Annotated[str, Form(max_length=40)],
    motivation: Annotated[str, Form(max_length=4000)],
    document_ref: Annotated[str, Form(max_length=200)] = "",
) -> Response:
    study = _study(db, study_id)
    try:
        release.grant_exception(
            db,
            study,
            category=category,
            motivation=motivation,
            document_ref=document_ref,
            staff_id=ctx.staff.id,
        )
    except RuleViolation as exc:
        return _refused(request, db, ctx, study, exc.code)
    return _back(request, study)


@router.post("/studies/{study_id}/report", name="staff_report_attach")
def report_attach(
    request: Request,
    db: DB,
    study_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.ORTHO_REPORT_ATTACH))],
    report: Annotated[UploadFile, File()],
) -> Response:
    study = _study(db, study_id)
    data = report.file.read(deliveries.MAX_REPORT + 1)
    try:
        deliveries.attach_orthopedic(
            db, _settings(request), study, data, staff_id=ctx.staff.id, ip=client_ip(request)
        )
    except RuleViolation as exc:
        return _refused(request, db, ctx, study, exc.code)
    return _back(request, study)


@router.get("/studies/{study_id}/report", name="staff_report_view")
def report_view(
    request: Request,
    db: DB,
    study_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.PATIENT_VIEW))],
) -> Response:
    study = _study(db, study_id)
    row = deliveries.report_for(db, study.id)
    if row is None:
        raise HTTPException(status_code=404)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="report.view",
        subject_type="study",
        subject_id=study.id,
        ip=client_ip(request),
    )
    return files.send(
        _settings(request),
        "reports",
        row.file_name,
        download_name=f"report_{study.study_date.isoformat()}.pdf",
        media_type="application/pdf",
        inline=True,
    )


# -- requests and deadlines ------------------------------------------------------------------------


def _request(db: Session, request_id: uuid.UUID) -> RetrievalRequest:
    req = db.get(RetrievalRequest, request_id)
    if req is None:
        raise HTTPException(status_code=404)
    return req


@router.get("/requests", name="staff_requests", response_class=HTMLResponse)
def requests_dashboard(
    request: Request,
    db: DB,
    ctx: Annotated[StaffContext, Depends(require(Perm.REQUEST_VIEW))],
) -> HTMLResponse:
    """SPEC § 8: open requests by deadline; failed builds; pending approvals."""
    rows = list(
        db.scalars(
            select(RetrievalRequest)
            .where(RetrievalRequest.status.in_((*OPEN_REQUEST, RequestStatus.FAILED)))
            .order_by(RetrievalRequest.due_at)
            .limit(500)
        )
    )
    rows.sort(key=lambda r: r.deadline)
    now = utcnow()
    patients = (
        {p.id: p for p in db.scalars(select(Patient).where(Patient.id.in_({r.patient_id for r in rows})))}
        if rows
        else {}
    )
    return _page(
        request,
        "staff/requests.html",
        ctx,
        rows=rows,
        patients=patients,
        now=now,
        soon=now + DUE_SOON,
    )


def _request_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    req: RetrievalRequest,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    patient = db.get(Patient, req.patient_id)
    requester = db.get(Requester, req.requester_id) if req.requester_id else None
    studies = [s for s in (db.get(Study, i) for i in req.study_ids) if s is not None]
    studies.sort(key=lambda s: s.study_date, reverse=True)
    names = _names(db, {req.decided_by, req.extended_by, req.created_by_staff})
    tz = ZoneInfo(_settings(request).timezone)
    latest = (retrieval.add_months(req.due_at, retrieval.MAX_EXTENSION_MONTHS)).astimezone(tz).date()
    return _page(
        request,
        "staff/request.html",
        ctx,
        status_code=status_code,
        req=req,
        patient=patient,
        requester=requester,
        studies=studies,
        missing=retrieval.parts_missing(db, req),
        staff_names=names,
        release=thirdparty.for_request(db, req.id),
        latest_extension=latest.isoformat(),
        error=error,
    )


@router.get("/requests/{request_id}", name="staff_request", response_class=HTMLResponse)
def request_view(
    request: Request,
    db: DB,
    request_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.REQUEST_VIEW))],
) -> HTMLResponse:
    return _request_page(request, db, ctx, _request(db, request_id))


def _decide(
    request: Request, db: Session, ctx: StaffContext, req: RetrievalRequest, action: Callable[[], None]
) -> Response:
    try:
        action()
    except RuleViolation as exc:
        db.rollback()
        return _request_page(request, db, ctx, _request(db, req.id), error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_request", request_id=req.id)))


@router.post("/requests/{request_id}/approve", name="staff_request_approve")
def approve(
    request: Request,
    db: DB,
    request_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.REQUEST_APPROVE))],
    note: Annotated[str, Form(max_length=2000)] = "",
) -> Response:
    req = _request(db, request_id)
    return _decide(
        request,
        db,
        ctx,
        req,
        lambda: retrieval.approve(db, req, staff_id=ctx.staff.id, note=note, settings=_settings(request)),
    )


@router.post("/requests/{request_id}/reject", name="staff_request_reject")
def reject(
    request: Request,
    db: DB,
    request_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.REQUEST_APPROVE))],
    note: Annotated[str, Form(max_length=2000)],
) -> Response:
    req = _request(db, request_id)
    return _decide(request, db, ctx, req, lambda: retrieval.reject(db, req, staff_id=ctx.staff.id, note=note))


@router.post("/requests/{request_id}/retry", name="staff_request_retry")
def retry(
    request: Request,
    db: DB,
    request_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.REQUEST_APPROVE))],
) -> Response:
    req = _request(db, request_id)
    return _decide(
        request,
        db,
        ctx,
        req,
        lambda: retrieval.retry(db, req, staff_id=ctx.staff.id, settings=_settings(request)),
    )


@router.post("/requests/{request_id}/extend", name="staff_request_extend")
def extend(
    request: Request,
    db: DB,
    request_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.REQUEST_EXTEND))],
    until: Annotated[date, Form()],
    reason: Annotated[str, Form(max_length=2000)],
) -> Response:
    req = _request(db, request_id)
    tz = ZoneInfo(_settings(request).timezone)
    end_of_day = datetime.combine(until, time(23, 59), tz)
    return _decide(
        request,
        db,
        ctx,
        req,
        lambda: retrieval.extend(db, req, staff_id=ctx.staff.id, until=end_of_day, reason=reason),
    )


# -- desk media (SPEC § 7.3) ---------------------------------------------------------------------------


@router.post("/patients/{patient_id}/desk-requests", name="staff_desk_request")
def desk_request(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.MEDIA_DESK))],
    recipient_name: Annotated[str, Form(max_length=200)],
    media: Annotated[str, Form(max_length=8)],
    study: Annotated[list[str] | None, Form(alias="study[]")] = None,
    variant: Annotated[str, Form(max_length=16)] = "original",
) -> Response:
    patient = db.get(Patient, patient_id)
    if patient is None:
        raise HTTPException(status_code=404)
    try:
        ids = [uuid.UUID(s) for s in (study or [])[:100]]
        req = retrieval.create_desk(
            db,
            patient_id=patient.id,
            study_ids=ids,
            recipient_name=recipient_name,
            media=media,
            variant=variant,
            staff_id=ctx.staff.id,
            settings=_settings(request),
        )
    except ValueError:
        raise HTTPException(status_code=400) from None
    except RuleViolation as exc:
        db.rollback()
        return _studies_page(request, db, ctx, patient, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_request", request_id=req.id)))


@router.get("/requests/{request_id}/media/{kind}", name="staff_media")
def media_download(
    request: Request,
    db: DB,
    request_id: uuid.UUID,
    kind: str,
    ctx: Annotated[StaffContext, Depends(require(Perm.MEDIA_DESK))],
) -> Response:
    req = _request(db, request_id)
    if req.channel != "desk":
        raise HTTPException(status_code=404)
    return send_media(request, db, ctx, req, kind)


def send_media(
    request: Request, db: Session, ctx: StaffContext, req: RetrievalRequest, kind: str
) -> Response:
    """The built pack or ISO, for staff to burn or copy (desk and third-party media)."""
    if req.status != RequestStatus.READY or kind not in ("zip", "iso"):
        raise HTTPException(status_code=404)
    pack = retrieval.live_pack(db, req, kind)
    if pack is None:
        raise HTTPException(status_code=404)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="media.download",
        subject_type="patient",
        subject_id=req.patient_id,
        ip=client_ip(request),
        details={"request": str(req.id), "kind": kind, "sha256": pack.sha256},
    )
    media_type = "application/x-iso9660-image" if kind == "iso" else "application/zip"
    return files.send(
        _settings(request),
        "packs",
        req.id.hex,
        pack.file_name,
        download_name=pack.file_name,
        media_type=media_type,
    )


@router.post("/requests/{request_id}/delivered", name="staff_request_delivered")
def delivered(
    request: Request,
    db: DB,
    request_id: uuid.UUID,
    ctx: Annotated[StaffContext, Depends(require(Perm.MEDIA_DESK))],
) -> Response:
    req = _request(db, request_id)
    return _decide(request, db, ctx, req, lambda: retrieval.mark_delivered(db, req, staff_id=ctx.staff.id))
