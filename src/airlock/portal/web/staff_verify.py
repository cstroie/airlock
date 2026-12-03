"""Back-office: the verifier queue for documents sent from home (SPEC § 4.1, method R).

Documents are opened only here, with the private key held by the staff process; each view
is audited. The decision deletes them."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from airlock.portal import audit
from airlock.portal.access.deps import StaffContext, client_ip, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import IdentityDocument, IdentitySubmission, Requester, SubmissionKind
from airlock.portal.services import remote
from airlock.portal.services.codes import mask_phone, ticket_key
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.jobs_portal import enqueue_once
from airlock.portal.web.staff import HOSPITAL_KEY_RE, _page, _see_other
from airlock.shared.bridge_protocol import JobType
from airlock.shared.db import utcnow

router = APIRouter()
CSP_DOCUMENT = "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"
Verifier = Annotated[StaffContext, Depends(require(Perm.IDENTITY_REMOTE))]


def _submission(db: Session, submission_id: uuid.UUID, *, lock: bool = False) -> IdentitySubmission:
    sub = db.get(IdentitySubmission, submission_id, with_for_update=lock)
    if sub is None:
        raise HTTPException(status_code=404)
    return sub


@router.get("/verify", name="staff_verify", response_class=HTMLResponse)
def verify_queue(request: Request, db: DB, ctx: Verifier) -> HTMLResponse:
    now = utcnow()
    rows = [(s, (now - s.submitted_at).days) for s in remote.queue(db)]
    return _page(
        request,
        "staff/verify_queue.html",
        ctx,
        rows=rows,
        target_days=request.app.state.settings.remote_review_days,
    )


def _detail(
    request: Request,
    db: Session,
    ctx: StaffContext,
    sub: IdentitySubmission,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    account = db.get(Requester, sub.requester_id) if sub.requester_id else None
    return _page(
        request,
        "staff/verify.html",
        ctx,
        status_code=status_code,
        sub=sub,
        account=account,
        account_phone=mask_phone(account.phone_e164) if account and account.phone_e164 else None,
        old_phone=mask_phone(sub.old_phone) if sub.old_phone else None,
        new_phone=mask_phone(sub.new_phone) if sub.new_phone else None,
        patient=remote.matching_patient(db, sub),
        is_access=sub.kind == SubmissionKind.ACCESS,
        error=error,
    )


@router.get("/verify/{submission_id}", name="staff_verify_one", response_class=HTMLResponse)
def verify_one(request: Request, db: DB, submission_id: uuid.UUID, ctx: Verifier) -> HTMLResponse:
    sub = _submission(db, submission_id)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="remote.view",
        subject_type="submission",
        subject_id=sub.id,
        ip=client_ip(request),
    )
    return _detail(request, db, ctx, sub)


@router.get("/verify/{submission_id}/documents/{document_id}", name="staff_verify_document")
def verify_document(
    request: Request, db: DB, submission_id: uuid.UUID, document_id: uuid.UUID, ctx: Verifier
) -> Response:
    sub = _submission(db, submission_id)
    doc = db.get(IdentityDocument, document_id)
    if doc is None or doc.submission_id != sub.id:
        raise HTTPException(status_code=404)
    data = remote.document(sub, doc, request.app.state.settings)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="remote.document_view",
        subject_type="submission",
        subject_id=sub.id,
        ip=client_ip(request),
        details={"document": str(doc.id), "kind": doc.kind},
    )
    return Response(
        data,
        media_type=doc.content_type,
        headers={
            "content-disposition": f'inline; filename="{doc.kind}-{str(doc.id)[:8]}"',
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "content-security-policy": CSP_DOCUMENT,
        },
    )


@router.post("/verify/{submission_id}/fetch", name="staff_verify_fetch")
def verify_fetch(request: Request, db: DB, submission_id: uuid.UUID, ctx: Verifier) -> Response:
    """Load the named patient from the hospital systems (the catalogue may not have them yet)."""
    sub = _submission(db, submission_id)
    key = sub.patient_key or ""
    if not HOSPITAL_KEY_RE.fullmatch(key):
        return _detail(request, db, ctx, sub, error="remote.bad_patient_key", status_code=400)
    job, created = enqueue_once(db, JobType.CATALOG_REFRESH, {"hospital_key": key})
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="catalog.refresh_request",
        subject_type="hospital_key",
        subject_id=key,
        ip=client_ip(request),
        details={"job": str(job.id), "created": created, "submission": str(sub.id)},
    )
    return _see_other(str(request.url_for("staff_verify_one", submission_id=sub.id)))


@router.post("/verify/{submission_id}/approve", name="staff_verify_approve")
def verify_approve(request: Request, db: DB, submission_id: uuid.UUID, ctx: Verifier) -> Response:
    sub = _submission(db, submission_id, lock=True)
    settings = request.app.state.settings
    try:
        with db.begin_nested():
            if sub.kind == SubmissionKind.ACCESS:
                remote.approve_access(
                    db, sub, staff_id=ctx.staff.id, settings=settings, ip=client_ip(request)
                )
            else:
                remote.approve_recovery(
                    db,
                    sub,
                    staff_id=ctx.staff.id,
                    key=ticket_key(settings.ticket_key.get_secret_value()),
                    ip=client_ip(request),
                )
    except RuleViolation as exc:
        return _detail(request, db, ctx, sub, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_verify")))


@router.post("/verify/{submission_id}/reject", name="staff_verify_reject")
def verify_reject(
    request: Request,
    db: DB,
    submission_id: uuid.UUID,
    ctx: Verifier,
    reason: Annotated[str, Form(max_length=2000)],
) -> Response:
    sub = _submission(db, submission_id, lock=True)
    try:
        remote.reject(db, sub, staff_id=ctx.staff.id, reason=reason, ip=client_ip(request))
    except RuleViolation as exc:
        return _detail(request, db, ctx, sub, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_verify")))
