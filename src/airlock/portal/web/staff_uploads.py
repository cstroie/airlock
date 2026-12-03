"""Back-office uploads (SPEC § 10.1): front-desk CD ingest (the patient is fixed by staff;
the match is confirmed in place) and one-time links for outside providers."""

from __future__ import annotations

import json
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from airlock.portal.access.deps import StaffContext, client_ip, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import Patient, Upload, UploadChannel, UploadLink, UploadStatus
from airlock.portal.services import uploads
from airlock.portal.services.errors import RuleViolation
from airlock.portal.web import tus
from airlock.portal.web.staff_release import _page, _see_other, _settings, _studies_page

router = APIRouter()
Ingest = Annotated[StaffContext, Depends(require(Perm.UPLOAD_INGEST))]
Linker = Annotated[StaffContext, Depends(require(Perm.UPLOAD_LINK))]


def _patient(db: Session, patient_id: uuid.UUID) -> Patient:
    patient = db.get(Patient, patient_id)
    if patient is None:
        raise HTTPException(status_code=404)
    return patient


def _desk_upload(db: Session, upload_id: uuid.UUID, *, lock: bool = False) -> Upload:
    upload = db.get(Upload, upload_id, with_for_update=lock)
    if upload is None or upload.channel != UploadChannel.DESK:
        raise HTTPException(status_code=404, headers=tus.BASE)
    return upload


@router.post("/patients/{patient_id}/ingest", name="staff_ingest_start")
def ingest_start(request: Request, db: DB, patient_id: uuid.UUID, ctx: Ingest) -> Response:
    patient = _patient(db, patient_id)
    try:
        upload = uploads.start_desk(
            db, staff_id=ctx.staff.id, patient=patient, settings=_settings(request), ip=client_ip(request)
        )
    except RuleViolation as exc:
        return _studies_page(request, db, ctx, patient, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_ingest", upload_id=upload.id)))


@router.get("/ingest/{upload_id}", name="staff_ingest", response_class=HTMLResponse)
def ingest_page(request: Request, db: DB, upload_id: uuid.UUID, ctx: Ingest) -> HTMLResponse:
    upload = _desk_upload(db, upload_id)
    response = _page(
        request,
        "staff/ingest.html",
        ctx,
        upload=upload,
        patient=db.get(Patient, upload.patient_id),
        max_bytes=_settings(request).upload_max_bytes,
        chunk=min(_settings(request).upload_chunk_max, 8 * 1024 * 1024),
        error=request.query_params.get("error"),
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.post("/ingest/{upload_id}/files", name="staff_ingest_files")
def ingest_create_file(request: Request, db: DB, upload_id: uuid.UUID, ctx: Ingest) -> Response:
    upload = _desk_upload(db, upload_id, lock=True)
    return tus.create(
        request,
        db,
        upload,
        lambda fid: str(request.url_for("staff_ingest_file", upload_id=upload.id, file_id=fid).path),
    )


@router.head("/ingest/{upload_id}/files/{file_id}", name="staff_ingest_file")
def ingest_head(request: Request, db: DB, upload_id: uuid.UUID, file_id: uuid.UUID, ctx: Ingest) -> Response:
    return tus.head(db, _desk_upload(db, upload_id), file_id)


@router.patch("/ingest/{upload_id}/files/{file_id}", name="staff_ingest_patch")
async def ingest_patch(
    request: Request, db: DB, upload_id: uuid.UUID, file_id: uuid.UUID, ctx: Ingest
) -> Response:
    return await tus.patch(request, db, _desk_upload(db, upload_id), file_id)


@router.post("/ingest/{upload_id}/submit", name="staff_ingest_submit")
def ingest_submit(
    request: Request,
    db: DB,
    upload_id: uuid.UUID,
    ctx: Ingest,
    summary: Annotated[str, Form(max_length=32000)] = "{}",
    note: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    upload = _desk_upload(db, upload_id, lock=True)
    try:
        parsed = json.loads(summary)
    except ValueError:
        parsed = {}
    try:
        uploads.submit(
            db, upload, summary=parsed if isinstance(parsed, dict) else {}, note=note, ip=client_ip(request)
        )
    except RuleViolation as exc:
        return _see_other(str(request.url_for("staff_ingest", upload_id=upload.id)) + f"?error={exc.code}")
    return _see_other(str(request.url_for("staff_studies", patient_id=upload.patient_id)))


@router.post("/ingest/{upload_id}/discard", name="staff_ingest_discard")
def ingest_discard(request: Request, db: DB, upload_id: uuid.UUID, ctx: Ingest) -> Response:
    upload = _desk_upload(db, upload_id, lock=True)
    if upload.status != UploadStatus.OPEN:
        raise HTTPException(status_code=409)
    uploads.discard(db, _settings(request), upload, actor=("staff", ctx.staff.id), ip=client_ip(request))
    return _see_other(str(request.url_for("staff_studies", patient_id=upload.patient_id)))


# -- one-time provider links ---------------------------------------------------------------------------


@router.post("/patients/{patient_id}/upload-links", name="staff_upload_link_create")
def upload_link_create(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Linker,
    provider_name: Annotated[str, Form(max_length=200)],
    note: Annotated[str, Form(max_length=500)] = "",
    days: Annotated[int, Form(ge=1, le=60)] = 7,
) -> Response:
    patient = _patient(db, patient_id)
    settings = _settings(request)
    try:
        new = uploads.create_link(
            db,
            patient=patient,
            provider_name=provider_name,
            note=note,
            days=days,
            staff_id=ctx.staff.id,
            settings=settings,
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _studies_page(request, db, ctx, patient, error=exc.code, status_code=400)
    response = _page(
        request,
        "staff/upload_link_print.html",
        ctx,
        patient=patient,
        link=new.link,
        url=f"{settings.public_origin}/u/{new.token}",  # the public site's route, not this vhost
        pin=new.pin,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.post("/upload-links/{link_id}/revoke", name="staff_upload_link_revoke")
def upload_link_revoke(request: Request, db: DB, link_id: uuid.UUID, ctx: Linker) -> Response:
    link = db.get(UploadLink, link_id)
    if link is None:
        raise HTTPException(status_code=404)
    uploads.revoke_link(db, link, staff_id=ctx.staff.id, ip=client_ip(request))
    return _see_other(str(request.url_for("staff_studies", patient_id=link.patient_id)))
