"""Upload review (SPEC § 10.5): the queue of uploads the bridge could not import on its own,
with the file's demographics beside the hospital's, a thumbnail per study and the reason.

A reviewer (``upload.review``) approves studies or discards the upload. The front desk
(``upload.ingest``) confirms its own CD in place, but only studies whose name, birth date and
sex match the patient; any difference goes to a reviewer.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal.access.deps import StaffContext, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import Patient, ProviderUser, Staff, Upload, UploadChannel, UploadLink
from airlock.portal.services import uploads
from airlock.portal.services.errors import RuleViolation
from airlock.portal.web.staff_release import _page, _see_other, _settings

router = APIRouter()
Reviewer = Annotated[StaffContext, Depends(require(Perm.UPLOAD_REVIEW))]
Decider = Annotated[StaffContext, Depends(require(Perm.UPLOAD_REVIEW, Perm.UPLOAD_INGEST))]


def _upload(db: Session, upload_id: uuid.UUID, ctx: StaffContext, *, lock: bool = False) -> Upload:
    """Reviewers see every upload; the front desk only desk ingests."""
    upload = db.get(Upload, upload_id, with_for_update=lock)
    if upload is None:
        raise HTTPException(status_code=404)
    if not ctx.can(Perm.UPLOAD_REVIEW) and upload.channel != UploadChannel.DESK:
        raise HTTPException(status_code=404)
    return upload


def _exact_only(ctx: StaffContext) -> bool:
    return not ctx.can(Perm.UPLOAD_REVIEW)


@router.get("/uploads/review", name="staff_upload_queue", response_class=HTMLResponse)
def queue(request: Request, db: DB, ctx: Reviewer) -> HTMLResponse:
    rows = uploads.review_queue(db)
    ids = {u.patient_id for u in rows if u.patient_id}
    patients = {p.id: p for p in db.scalars(select(Patient).where(Patient.id.in_(ids)))} if ids else {}
    return _page(request, "staff/upload_queue.html", ctx, rows=rows, patients=patients)


def _review_page(
    request: Request,
    db: Session,
    ctx: StaffContext,
    upload: Upload,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    link = db.get(UploadLink, upload.link_id) if upload.link_id else None
    reviewer = db.get(Staff, upload.reviewed_by) if upload.reviewed_by else None
    response = _page(
        request,
        "staff/upload_review.html",
        ctx,
        status_code=status_code,
        upload=upload,
        patient=db.get(Patient, upload.patient_id) if upload.patient_id else None,
        declared=uploads.masked(d) if (d := uploads.declared_identity(_settings(request), upload)) else None,
        provider_user=db.get(ProviderUser, upload.provider_user_id) if upload.provider_user_id else None,
        result=upload.match_result or {},
        importable={s["study_uid"] for s in uploads.importable(upload)},
        link=link,
        reviewer=reviewer,
        exact_only=_exact_only(ctx),
        error=error,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/uploads/{upload_id}/review", name="staff_upload_review", response_class=HTMLResponse)
def review(request: Request, db: DB, upload_id: uuid.UUID, ctx: Decider) -> HTMLResponse:
    return _review_page(request, db, ctx, _upload(db, upload_id, ctx))


@router.post("/uploads/{upload_id}/approve", name="staff_upload_approve")
def approve(
    request: Request,
    db: DB,
    upload_id: uuid.UUID,
    ctx: Decider,
    study: Annotated[list[str] | None, Form()] = None,
    documents: Annotated[str, Form()] = "",
    note: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    upload = _upload(db, upload_id, ctx, lock=True)
    try:
        uploads.approve(
            db,
            upload,
            staff_id=ctx.staff.id,
            studies=study or [],
            documents=documents == "1",
            note=note,
            exact_only=_exact_only(ctx),
        )
    except RuleViolation as exc:
        db.rollback()
        return _review_page(request, db, ctx, _upload(db, upload_id, ctx), error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_upload_review", upload_id=upload.id)))


@router.post("/uploads/{upload_id}/reject", name="staff_upload_reject")
def reject(
    request: Request,
    db: DB,
    upload_id: uuid.UUID,
    ctx: Decider,
    note: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    upload = _upload(db, upload_id, ctx, lock=True)
    try:
        uploads.discard_review(db, _settings(request), upload, staff_id=ctx.staff.id, note=note)
    except RuleViolation as exc:
        db.rollback()
        return _review_page(request, db, ctx, _upload(db, upload_id, ctx), error=exc.code, status_code=400)
    target = "staff_upload_queue" if ctx.can(Perm.UPLOAD_REVIEW) else "staff_home"
    return _see_other(str(request.url_for(target)))
