"""The requester's requests (SPEC § 6, § 7): create, follow, download, preview.

Every file route decides access again through ``access.policy`` (via
``retrieval.access_for``): ownership of the request is not enough. Downloads also need a
fresh password (``reauth_minutes``, SECURITY § 4). Files are sent by nginx.
"""

from __future__ import annotations

import time
import uuid
from datetime import timedelta
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from airlock.config import PortalSettings
from airlock.portal import audit, files, ratelimit, sse
from airlock.portal.access.deps import RequesterContext, client_ip, requester
from airlock.portal.crypto import verify_password
from airlock.portal.database import DB
from airlock.portal.models import Patient, RequestStatus, RetrievalRequest, Study
from airlock.portal.services import deliveries, housekeeping, live, requesters, retrieval
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.requesters import short_name
from airlock.portal.templating import render
from airlock.shared.db import utcnow

router = APIRouter()

Account = Annotated[RequesterContext, Depends(requester())]
StudyIds = Annotated[list[str], Form(alias="study[]")]


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _who(ctx: RequesterContext) -> dict[str, str]:
    return {"name": ctx.requester.display_name, "csrf": ctx.session.csrf_token}


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _own(db: DB, ctx: RequesterContext, request_id: uuid.UUID) -> RetrievalRequest:
    """The request, if it is this requester's; 404 otherwise (no existence oracle)."""
    req = db.get(RetrievalRequest, request_id)
    if req is None or req.requester_id != ctx.requester.id:
        raise HTTPException(status_code=404)
    return req


def _audit(
    request: Request, db: DB, ctx: RequesterContext, action: str, req: RetrievalRequest, **details: object
) -> None:
    audit.record(
        db,
        actor_type="requester",
        actor_id=ctx.requester.id,
        action=action,
        subject_type="patient",
        subject_id=req.patient_id,
        ip=client_ip(request),
        details={"request": str(req.id), **details},
    )


def _fresh(ctx: RequesterContext, settings: PortalSettings) -> bool:
    at = ctx.session.reauth_at
    return at is not None and utcnow() - at < timedelta(minutes=settings.reauth_minutes)


# -- create and follow -------------------------------------------------------------------------


@router.post("/requests", name="request_create")
def create(
    request: Request,
    db: DB,
    ctx: Account,
    patient_id: Annotated[uuid.UUID, Form()],
    study: StudyIds,
    preview: Annotated[bool, Form()] = False,
    pack: Annotated[bool, Form()] = False,
    variant: Annotated[str, Form(max_length=16)] = "original",
    viewer: Annotated[bool, Form()] = False,
) -> Response:
    try:
        ids = [uuid.UUID(s) for s in study[:100]]
    except ValueError:
        raise HTTPException(status_code=400) from None
    try:
        created = retrieval.create_online(
            db,
            requester=ctx.requester,
            patient_id=patient_id,
            study_ids=ids,
            wants_preview=preview,
            wants_pack=pack,
            variant=variant,
            with_viewer=viewer,
            settings=_settings(request),
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return render(
            request,
            "message.html",
            status_code=400,
            title="request.refused.title",
            text=exc.code,
            who=_who(ctx),
            back=str(request.url_for("visits")),
        )
    return _see_other(str(request.url_for("request_view", request_id=created.request.id)))


@router.get("/requests/{request_id}", name="request_view", response_class=HTMLResponse)
def view(request: Request, db: DB, ctx: Account, request_id: uuid.UUID) -> HTMLResponse:
    req = _own(db, ctx, request_id)
    settings = _settings(request)
    allowed = retrieval.access_for(db, req, ctx.requester.id, settings)
    studies = sorted(
        (s for s in (db.get(Study, sid) for sid in req.study_ids) if s is not None),
        key=lambda s: s.study_date,
        reverse=True,
    )
    patient = db.get(Patient, req.patient_id)
    pack = retrieval.live_pack(db, req) if req.status == RequestStatus.READY else None
    previews = (
        {s.id: retrieval.live_preview(db, req, s.id) for s in studies}
        if req.status == RequestStatus.READY
        else {}
    )
    reports = {s.id: deliveries.report_for(db, s.id) is not None for s in studies}
    _audit(request, db, ctx, "request.view", req)
    return render(
        request,
        "request.html",
        req=req,
        patient_name=short_name(patient.display_name) if patient else "",
        studies=studies,
        allowed=allowed,
        all_allowed=bool(allowed) and all(allowed.values()),
        pack=pack,
        previews=previews,
        reports=reports,
        viewer_url=settings.viewer_download_url,
        who=_who(ctx),
    )


# -- re-authentication -----------------------------------------------------------------------------

REAUTH = ratelimit.LOGIN


@router.get("/requests/{request_id}/events", name="request_events")
def events(request: Request, db: DB, ctx: Account, request_id: uuid.UUID) -> Response:
    """Live state of one request for its open page (SPEC D96): what the bridge is doing, how
    far it is, and the status. Same ownership rule as the page; ends when the request is no
    longer being built."""
    _own(db, ctx, request_id)
    requester_id = ctx.requester.id
    session_factory = request.app.state.db

    def read() -> dict[str, object] | None:
        with session_factory() as session:
            return live.request_state(session, request_id, requester_id)

    return sse.stream(request, read)


def _safe_next(next_: str) -> str:
    return next_ if next_.startswith("/requests/") and "//" not in next_ and "\\" not in next_ else "/visits"


@router.get("/reauth", name="reauth", response_class=HTMLResponse)
def reauth_form(request: Request, ctx: Account, next: str = "") -> HTMLResponse:
    return render(request, "reauth.html", next=_safe_next(next[:200]), error=None, who=_who(ctx))


@router.post("/reauth", name="reauth_post")
def reauth(
    request: Request,
    db: DB,
    ctx: Account,
    password: Annotated[str, Form(max_length=256)],
    next: Annotated[str, Form(max_length=200)] = "",
) -> Response:
    target = _safe_next(next)
    key = f"reauth:{ctx.requester.id}"
    if ratelimit.locked_until(db, key):
        return render(
            request, "reauth.html", status_code=429, next=target, error="login.locked", who=_who(ctx)
        )
    if not verify_password(ctx.requester.password_hash, password):
        ratelimit.failure(db, key, REAUTH)
        audit.record(
            db,
            actor_type="requester",
            actor_id=ctx.requester.id,
            action="requester.reauth_failed",
            ip=client_ip(request),
        )
        return render(
            request, "reauth.html", status_code=401, next=target, error="login.invalid", who=_who(ctx)
        )
    ratelimit.success(db, key)
    ctx.session.reauth_at = utcnow()
    return _see_other(target)


# -- files -------------------------------------------------------------------------------------------


def _whole_file_request(request: Request) -> bool:
    """A download counts when it starts at byte 0; resumed ranges do not count again."""
    rng = request.headers.get("range", "")
    return not rng or rng.replace(" ", "").startswith("bytes=0-")


@router.get("/requests/{request_id}/pack", name="request_pack")
def pack_download(request: Request, db: DB, ctx: Account, request_id: uuid.UUID) -> Response:
    req = _own(db, ctx, request_id)
    settings = _settings(request)
    if not _fresh(ctx, settings):
        target = str(request.url_for("request_pack", request_id=req.id).path)
        return _see_other(str(request.url_for("reauth")) + "?next=" + quote(target))
    pack = retrieval.live_pack(db, req) if req.status == RequestStatus.READY else None
    if pack is None or not retrieval.fully_allowed(db, req, ctx.requester.id, settings):
        raise HTTPException(status_code=404)
    counts = _whole_file_request(request)
    if counts and pack.downloads >= pack.max_downloads:
        raise HTTPException(status_code=410)
    if counts:
        pack.downloads += 1
        _audit(request, db, ctx, "pack.download", req, n=pack.downloads, sha256=pack.sha256)
    return files.send(
        settings,
        "packs",
        req.id.hex,
        pack.file_name,
        download_name=pack.file_name,
        media_type="application/zip",
    )


# A preview has hundreds of frames; the access decision is kept for a few seconds per
# session and request, so a scroll through a series costs one policy evaluation.
_ACCESS_TTL = 15.0
_access_cache: dict[tuple[str, uuid.UUID], tuple[float, dict[uuid.UUID, bool]]] = {}


def _study_allowed(
    db: DB, ctx: RequesterContext, req: RetrievalRequest, study_id: uuid.UUID, request: Request
) -> None:
    key = (ctx.session.id, req.id)
    now = time.monotonic()
    hit = _access_cache.get(key)
    if hit is None or hit[0] <= now:
        if len(_access_cache) > 2000:
            _access_cache.clear()
        allowed = retrieval.access_for(db, req, ctx.requester.id, _settings(request))
        _access_cache[key] = (now + _ACCESS_TTL, allowed)
    else:
        allowed = hit[1]
    if study_id not in req.study_ids or not allowed.get(study_id):
        raise HTTPException(status_code=404)


@router.get("/requests/{request_id}/report/{study_id}", name="request_report")
def report(request: Request, db: DB, ctx: Account, request_id: uuid.UUID, study_id: uuid.UUID) -> Response:
    req = _own(db, ctx, request_id)
    _study_allowed(db, ctx, req, study_id, request)
    row = deliveries.report_for(db, study_id)
    study = db.get(Study, study_id)
    if row is None or study is None or study.report_status != "final":
        raise HTTPException(status_code=404)
    _audit(request, db, ctx, "report.view", req, study=str(study_id))
    name = f"report_{study.study_date.isoformat()}.pdf"
    return files.send(
        _settings(request),
        "reports",
        row.file_name,
        download_name=name,
        media_type="application/pdf",
        inline=True,
    )


@router.get("/requests/{request_id}/preview/{study_id}", name="request_preview", response_class=HTMLResponse)
def preview(
    request: Request, db: DB, ctx: Account, request_id: uuid.UUID, study_id: uuid.UUID
) -> HTMLResponse:
    req = _own(db, ctx, request_id)
    _study_allowed(db, ctx, req, study_id, request)
    found = retrieval.live_preview(db, req, study_id)
    study = db.get(Study, study_id)
    if found is None or study is None:
        raise HTTPException(status_code=404)
    patient = db.get(Patient, req.patient_id)
    _audit(request, db, ctx, "preview.view", req, study=str(study_id))
    frames_url = str(request.url_for("request_preview", request_id=req.id, study_id=study_id).path)
    return render(
        request,
        "preview.html",
        req=req,
        study=study,
        series=found.series,
        frames_url=frames_url + "/{series}/{frame}.webp",
        patient_name=short_name(patient.display_name) if patient else "",
        has_report=study.report_status == "final" and deliveries.report_for(db, study_id) is not None,
        who=_who(ctx),
    )


@router.get("/requests/{request_id}/preview/{study_id}/{series}/{frame}.webp", name="request_frame")
def frame(
    request: Request,
    db: DB,
    ctx: Account,
    request_id: uuid.UUID,
    study_id: uuid.UUID,
    series: int,
    frame: int,
) -> Response:
    req = _own(db, ctx, request_id)
    _study_allowed(db, ctx, req, study_id, request)
    found = retrieval.live_preview(db, req, study_id)
    if (
        found is None
        or not 1 <= series <= len(found.series)
        or not 1 <= frame <= found.series[series - 1]["frames"]
    ):
        raise HTTPException(status_code=404)
    return files.send(
        _settings(request),
        "previews",
        found.id.hex,
        str(series),
        f"{frame}.webp",
        media_type="image/webp",
        inline=True,
    )


# -- access history (SPEC § 6) -----------------------------------------------------------------------


@router.get("/patients/{patient_id}/history", name="patient_history", response_class=HTMLResponse)
def history(request: Request, db: DB, ctx: Account, patient_id: uuid.UUID) -> HTMLResponse:
    """Who opened, requested or downloaded this patient's data: for any account holder
    with an effective grant on the patient."""
    settings = _settings(request)
    patient = db.get(Patient, patient_id)
    view = (
        requesters.patient_view(
            db,
            ctx.requester.id,
            patient,
            now=utcnow(),
            tz=settings.timezone,
            window_years=settings.window_years,
        )
        if patient is not None
        else None
    )
    if view is None or patient is None:
        raise HTTPException(status_code=404)
    lines = housekeeping.access_history(db, patient.id, viewer_id=ctx.requester.id)
    audit.record(
        db,
        actor_type="requester",
        actor_id=ctx.requester.id,
        action="history.view",
        subject_type="patient",
        subject_id=patient.id,
        ip=client_ip(request),
    )
    return render(
        request, "history.html", patient_name=short_name(patient.display_name), lines=lines, who=_who(ctx)
    )
