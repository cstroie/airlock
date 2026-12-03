"""Back-office: third-party release (SPEC § 9). A ``release_officer`` creates it from the
patient's studies page; recipients named in ``third_party_dual_kinds`` wait for a ``head``
(a different person, with a fresh second factor). The supporting document opens only here."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from airlock.portal import audit, ratelimit
from airlock.portal.access.deps import StaffContext, client_ip, require
from airlock.portal.access.permissions import Perm
from airlock.portal.database import DB
from airlock.portal.models import Patient, Study, ThirdPartyRelease
from airlock.portal.services import retrieval, staff_accounts, thirdparty
from airlock.portal.services.codes import mask_phone, normalise_phone
from airlock.portal.services.errors import RuleViolation
from airlock.portal.web.staff import _box
from airlock.portal.web.staff_release import _names, _page, _see_other, _settings, _studies_page, send_media
from airlock.portal.web.staff_verify import CSP_DOCUMENT

router = APIRouter()
Officer = Annotated[StaffContext, Depends(require(Perm.THIRD_PARTY_CREATE))]
Head = Annotated[StaffContext, Depends(require(Perm.THIRD_PARTY_APPROVE))]
Viewer = Annotated[StaffContext, Depends(require(Perm.THIRD_PARTY_CREATE, Perm.THIRD_PARTY_APPROVE))]


def _release(db: Session, release_id: uuid.UUID, *, lock: bool = False) -> ThirdPartyRelease:
    rel = db.get(ThirdPartyRelease, release_id, with_for_update=lock)
    if rel is None:
        raise HTTPException(status_code=404)
    return rel


@router.post("/patients/{patient_id}/releases", name="staff_release_create")
def release_create(
    request: Request,
    db: DB,
    patient_id: uuid.UUID,
    ctx: Officer,
    recipient_kind: Annotated[str, Form(max_length=24)],
    institution: Annotated[str, Form(max_length=200)],
    legal_basis: Annotated[str, Form(max_length=32)],
    motivation: Annotated[str, Form(max_length=4000)],
    delivery: Annotated[str, Form(max_length=8)],
    document: Annotated[UploadFile, File()],
    person: Annotated[str, Form(max_length=200)] = "",
    email: Annotated[str, Form(max_length=254)] = "",
    phone: Annotated[str, Form(max_length=32)] = "",
    variant: Annotated[str, Form(max_length=16)] = "original",
    confidential: Annotated[str, Form(max_length=4)] = "",
    study: Annotated[list[str] | None, Form(alias="study[]")] = None,
) -> Response:
    settings = _settings(request)
    data = document.file.read(settings.document_max_bytes + 1)
    try:
        ids = [uuid.UUID(s) for s in (study or [])[:100]]
    except ValueError:
        raise HTTPException(status_code=400) from None
    patient = db.get(Patient, patient_id)
    if patient is None:
        raise HTTPException(status_code=404)
    try:
        e164 = normalise_phone(phone, settings.sms_allowed_prefixes) if phone.strip() else None
        if phone.strip() and e164 is None:
            raise RuleViolation("ticket.bad_phone")
        with db.begin_nested():
            rel = thirdparty.create(
                db,
                patient=patient,
                study_ids=ids,
                recipient=thirdparty.Recipient(recipient_kind, institution, person, email, e164),
                legal_basis=legal_basis,
                motivation=motivation,
                document=data,
                delivery=delivery,
                variant=variant,
                confidential=bool(confidential),
                staff_id=ctx.staff.id,
                settings=settings,
                ip=client_ip(request),
            )
    except RuleViolation as exc:
        return _studies_page(request, db, ctx, patient, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_release_one", release_id=rel.id)))


@router.get("/releases", name="staff_releases", response_class=HTMLResponse)
def releases(request: Request, db: DB, ctx: Viewer) -> HTMLResponse:
    rows = thirdparty.listing(db)
    patients = {q.patient_id: db.get(Patient, q.patient_id) for _, q in rows}
    return _page(request, "staff/releases.html", ctx, rows=rows, patients=patients)


def _detail(
    request: Request,
    db: Session,
    ctx: StaffContext,
    rel: ThirdPartyRelease,
    *,
    error: str | None = None,
    pin: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    req = thirdparty.request_of(db, rel)
    studies = [s for s in (db.get(Study, i) for i in req.study_ids) if s is not None]
    studies.sort(key=lambda s: s.study_date, reverse=True)
    return _page(
        request,
        "staff/release.html",
        ctx,
        status_code=status_code,
        rel=rel,
        req=req,
        patient=db.get(Patient, req.patient_id),
        studies=studies,
        phone=mask_phone(rel.recipient_phone) if rel.recipient_phone else None,
        missing=retrieval.parts_missing(db, req),
        staff_names=_names(db, {rel.created_by, rel.approved_by, req.decided_by}),
        can_decide=ctx.can(Perm.THIRD_PARTY_APPROVE) and ctx.staff.id != rel.created_by,
        pin=pin,
        error=error,
    )


@router.get("/releases/{release_id}", name="staff_release_one", response_class=HTMLResponse)
def release_one(request: Request, db: DB, release_id: uuid.UUID, ctx: Viewer) -> HTMLResponse:
    return _detail(request, db, ctx, _release(db, release_id))


@router.get("/releases/{release_id}/document", name="staff_release_document")
def release_document(request: Request, db: DB, release_id: uuid.UUID, ctx: Viewer) -> Response:
    rel = _release(db, release_id)
    data = thirdparty.document(rel, _settings(request))
    req = thirdparty.request_of(db, rel)
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="release.document_view",
        subject_type="patient",
        subject_id=req.patient_id,
        ip=client_ip(request),
        details={"release": str(rel.id), "confidential": rel.confidential},
    )
    return Response(
        data,
        media_type=rel.document_type,
        headers={
            "content-disposition": f'inline; filename="release-{str(rel.id)[:8]}"',
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "content-security-policy": CSP_DOCUMENT,
        },
    )


@router.post("/releases/{release_id}/approve", name="staff_release_approve")
def release_approve(
    request: Request,
    db: DB,
    release_id: uuid.UUID,
    ctx: Head,
    code: Annotated[str, Form(max_length=12)],
) -> Response:
    rel = _release(db, release_id, lock=True)
    # Dual control needs a fresh second factor (SECURITY § 4: re-authentication before approvals).
    if not staff_accounts.check_totp(ctx.staff, code, _box(request)):
        ratelimit.failure(db, f"totp:{ctx.staff.id}", ratelimit.TOTP)
        return _detail(request, db, ctx, rel, error="staff.totp.invalid", status_code=400)
    try:
        with db.begin_nested():
            thirdparty.approve(db, rel, staff_id=ctx.staff.id, ip=client_ip(request))
    except RuleViolation as exc:
        return _detail(request, db, ctx, rel, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_release_one", release_id=rel.id)))


@router.post("/releases/{release_id}/reject", name="staff_release_reject")
def release_reject(
    request: Request,
    db: DB,
    release_id: uuid.UUID,
    ctx: Head,
    reason: Annotated[str, Form(max_length=2000)],
) -> Response:
    rel = _release(db, release_id, lock=True)
    try:
        thirdparty.reject(db, rel, staff_id=ctx.staff.id, reason=reason, ip=client_ip(request))
    except RuleViolation as exc:
        return _detail(request, db, ctx, rel, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_release_one", release_id=rel.id)))


@router.post("/releases/{release_id}/pin", name="staff_release_pin")
def release_pin(request: Request, db: DB, release_id: uuid.UUID, ctx: Officer) -> Response:
    rel = _release(db, release_id, lock=True)
    try:
        pin = thirdparty.new_pin(db, rel, staff_id=ctx.staff.id, ip=client_ip(request))
    except RuleViolation as exc:
        return _detail(request, db, ctx, rel, error=exc.code, status_code=400)
    response = _detail(request, db, ctx, rel, pin=pin)
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/releases/{release_id}/media/{kind}", name="staff_release_media")
def release_media(request: Request, db: DB, release_id: uuid.UUID, kind: str, ctx: Officer) -> Response:
    rel = _release(db, release_id)
    if rel.delivery not in ("cd", "usb"):
        raise HTTPException(status_code=404)
    return send_media(request, db, ctx, thirdparty.request_of(db, rel), kind)


@router.post("/releases/{release_id}/delivered", name="staff_release_delivered")
def release_delivered(request: Request, db: DB, release_id: uuid.UUID, ctx: Officer) -> Response:
    rel = _release(db, release_id)
    req = thirdparty.request_of(db, rel)
    try:
        if rel.delivery not in ("cd", "usb"):
            raise RuleViolation("request.not_ready")
        retrieval.mark_delivered(db, req, staff_id=ctx.staff.id)
    except RuleViolation as exc:
        return _detail(request, db, ctx, rel, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("staff_release_one", release_id=rel.id)))
