"""Uploads on the public site (SPEC § 10.1): an account holder for a patient they hold an
effective grant on (always reviewed), or an outside provider through a one-time link
opened with its PIN. The files go through tus (``web.tus``)."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import ratelimit
from airlock.portal.access.deps import RequesterContext, client_ip, load_requester, public, requester
from airlock.portal.database import DB
from airlock.portal.models import Patient, Upload, UploadChannel, UploadLink, UploadStatus, WebSession
from airlock.portal.services import requesters, uploads
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.requesters import short_name
from airlock.portal.sessions import Sessions
from airlock.portal.templating import render
from airlock.portal.web import tus
from airlock.shared.db import utcnow

router = APIRouter()
Account = Annotated[RequesterContext, Depends(requester())]
PreLogin = Annotated[WebSession | None, Depends(public(session_csrf=True))]
PIN_PER_IP = ratelimit.Limit(20, timedelta(hours=1))


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _patient_for(request: Request, db: Session, ctx: RequesterContext, patient_id: uuid.UUID) -> Patient:
    settings = _settings(request)
    patient = db.get(Patient, patient_id)
    if patient is None or (
        requesters.patient_view(
            db,
            ctx.requester.id,
            patient,
            now=utcnow(),
            tz=settings.timezone,
            window_years=settings.window_years,
        )
        is None
    ):
        raise HTTPException(status_code=404)
    return patient


@router.get("/patients/{patient_id}/uploads", name="patient_uploads", response_class=HTMLResponse)
def patient_uploads(request: Request, db: DB, ctx: Account, patient_id: uuid.UUID) -> HTMLResponse:
    patient = _patient_for(request, db, ctx, patient_id)
    return render(
        request,
        "uploads.html",
        patient=patient,
        patient_name=short_name(patient.display_name),
        rows=uploads.for_requester(db, ctx.requester.id, patient.id),
        error=None,
        who={"name": ctx.requester.display_name, "csrf": ctx.session.csrf_token},
    )


@router.post("/patients/{patient_id}/uploads", name="patient_upload_start")
def patient_upload_start(request: Request, db: DB, ctx: Account, patient_id: uuid.UUID) -> Response:
    patient = _patient_for(request, db, ctx, patient_id)
    try:
        upload = uploads.start_patient(
            db,
            requester_id=ctx.requester.id,
            patient=patient,
            settings=_settings(request),
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return render(
            request,
            "uploads.html",
            status_code=400,
            patient=patient,
            patient_name=short_name(patient.display_name),
            rows=uploads.for_requester(db, ctx.requester.id, patient.id),
            error=exc.code,
            who={"name": ctx.requester.display_name, "csrf": ctx.session.csrf_token},
        )
    return _see_other(str(request.url_for("upload_page", upload_id=upload.id)))


# -- who may write to an upload ---------------------------------------------------------------------------


def _writer(
    request: Request, db: Session, ws: WebSession | None, upload_id: uuid.UUID, *, lock: bool = False
) -> Upload:
    upload = db.get(Upload, upload_id, with_for_update=lock)
    if upload is None or ws is None:
        raise HTTPException(status_code=404, headers=tus.BASE)
    if upload.channel == UploadChannel.PATIENT:
        ctx = load_requester(request, db)
        if ctx is None or ctx.requester.id != upload.requester_id:
            raise HTTPException(status_code=404, headers=tus.BASE)
        patient = db.get(Patient, upload.patient_id)
        settings = _settings(request)
        if patient is None or (
            requesters.patient_view(
                db,
                ctx.requester.id,
                patient,
                now=utcnow(),
                tz=settings.timezone,
                window_years=settings.window_years,
            )
            is None
        ):
            raise HTTPException(status_code=404, headers=tus.BASE)
        return upload
    if (
        upload.channel == UploadChannel.LINK
        and upload.link_id is not None
        and ws.upload_link_id == upload.link_id
    ):
        link = db.get(UploadLink, upload.link_id)
        if link is not None and link.revoked_at is None and link.locked_at is None:
            return upload
    raise HTTPException(status_code=404, headers=tus.BASE)


@router.get("/uploads/{upload_id}", name="upload_page", response_class=HTMLResponse)
def upload_page(request: Request, db: DB, ws: PreLogin, upload_id: uuid.UUID) -> Response:
    upload = _writer(request, db, ws, upload_id)
    assert ws is not None
    patient = db.get(Patient, upload.patient_id)
    link = db.get(UploadLink, upload.link_id) if upload.link_id else None
    response = render(
        request,
        "upload.html",
        upload=upload,
        patient_name=short_name(patient.display_name) if patient else "—",
        provider=link.provider_name if link else None,
        csrf=ws.csrf_token,
        max_bytes=_settings(request).upload_max_bytes,
        chunk=min(_settings(request).upload_chunk_max, 8 * 1024 * 1024),
        error=request.query_params.get("error"),
        who=None,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.post("/uploads/{upload_id}/files", name="upload_files")
def upload_create_file(request: Request, db: DB, ws: PreLogin, upload_id: uuid.UUID) -> Response:
    upload = _writer(request, db, ws, upload_id, lock=True)
    return tus.create(
        request,
        db,
        upload,
        lambda fid: str(request.url_for("upload_file", upload_id=upload.id, file_id=fid).path),
    )


@router.head("/uploads/{upload_id}/files/{file_id}", name="upload_file")
def upload_head(request: Request, db: DB, ws: PreLogin, upload_id: uuid.UUID, file_id: uuid.UUID) -> Response:
    return tus.head(db, _writer(request, db, ws, upload_id), file_id)


@router.patch("/uploads/{upload_id}/files/{file_id}", name="upload_patch")
async def upload_patch(
    request: Request, db: DB, ws: PreLogin, upload_id: uuid.UUID, file_id: uuid.UUID
) -> Response:
    upload = _writer(request, db, ws, upload_id)
    return await tus.patch(request, db, upload, file_id)


@router.post("/uploads/{upload_id}/submit", name="upload_submit")
def upload_submit(
    request: Request,
    db: DB,
    ws: PreLogin,
    upload_id: uuid.UUID,
    summary: Annotated[str, Form(max_length=32000)] = "{}",
    note: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    upload = _writer(request, db, ws, upload_id, lock=True)
    try:
        parsed = json.loads(summary)
    except ValueError:
        parsed = {}
    try:
        uploads.submit(
            db, upload, summary=parsed if isinstance(parsed, dict) else {}, note=note, ip=client_ip(request)
        )
    except RuleViolation as exc:
        return _see_other(str(request.url_for("upload_page", upload_id=upload.id)) + f"?error={exc.code}")
    return _see_other(str(request.url_for("upload_page", upload_id=upload.id)))


@router.post("/uploads/{upload_id}/discard", name="upload_discard")
def upload_discard(request: Request, db: DB, ws: PreLogin, upload_id: uuid.UUID) -> Response:
    upload = _writer(request, db, ws, upload_id, lock=True)
    if upload.status != UploadStatus.OPEN:
        raise HTTPException(status_code=409)
    actor = ("requester", upload.requester_id) if upload.requester_id else ("anonymous", None)
    uploads.discard(db, _settings(request), upload, actor=actor, ip=client_ip(request))
    return _see_other(str(request.url_for("upload_page", upload_id=upload.id)))


# -- one-time provider links --------------------------------------------------------------------------


def _link_page(
    request: Request,
    db: Session,
    ws: WebSession | None,
    token: str,
    link: UploadLink,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    fresh = None
    if ws is None:
        sessions: Sessions = request.app.state.sessions
        ws, fresh = sessions.start(db, ip=client_ip(request))
    response = render(
        request,
        "upload_link.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        token=token,
        provider=link.provider_name,
        error=error,
        who=None,
    )
    if fresh:
        request.app.state.sessions.set_cookie(response, fresh)
    response.headers["cache-control"] = "no-store"
    return response


def _gone(request: Request) -> HTMLResponse:
    return render(
        request,
        "message.html",
        status_code=404,
        title="upload.link_gone.title",
        text="upload.link_gone.text",
        who=None,
    )


@router.get("/u/{token}", name="upload_link_open", response_class=HTMLResponse)
def upload_link_open(request: Request, db: DB, ws: PreLogin, token: str) -> Response:
    link = uploads.link_by_token(db, token)
    if link is None:
        return _gone(request)
    if ws is not None and ws.upload_link_id == link.id:
        upload = uploads.upload_for_link(db, link, settings=_settings(request), ip=client_ip(request))
        return _see_other(str(request.url_for("upload_page", upload_id=upload.id)))
    return _link_page(request, db, ws, token, link)


@router.post("/u/{token}", name="upload_link_pin")
def upload_link_pin(
    request: Request, db: DB, ws: PreLogin, token: str, pin: Annotated[str, Form(max_length=16)]
) -> Response:
    assert ws is not None  # the CSRF check needs a session
    if not ratelimit.hit(db, f"upload-link-ip:{client_ip(request) or '-'}", PIN_PER_IP):
        return _gone(request)
    link = uploads.link_by_token(db, token)
    if link is None:
        return _gone(request)
    if not uploads.check_link_pin(db, link, pin, ip=client_ip(request)):
        code = "upload.link_locked" if link.locked_at is not None else "release.bad_pin"
        return _link_page(request, db, ws, token, link, error=code, status_code=400)
    ws.upload_link_id = link.id
    try:
        upload = uploads.upload_for_link(db, link, settings=_settings(request), ip=client_ip(request))
    except RuleViolation as exc:
        return _link_page(request, db, ws, token, link, error=exc.code, status_code=503)
    return _see_other(str(request.url_for("upload_page", upload_id=upload.id)))
