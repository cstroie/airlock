"""Share with the doctor (SPEC D99, M16).

The parent side (``/requests/{id}/share``) needs the signed-in account and a fresh password;
the doctor side (``/d/{token}``) needs no account: the link from the email and the PIN the
parent passed on bind the browser session to the share. Every file route decides access again
through ``shares.live`` (the parent's own access, holds, withdrawals, expiry, revocation).
"""

from __future__ import annotations

import time
import uuid
from datetime import timedelta
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from airlock.portal import files, ratelimit
from airlock.portal.access.deps import RequesterContext, client_ip, public, requester
from airlock.portal.database import DB
from airlock.portal.models import DoctorShare, Patient, RetrievalRequest, Study, WebSession
from airlock.portal.services import deliveries, retrieval, shares
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.requesters import short_name
from airlock.portal.sessions import Sessions
from airlock.portal.templating import render
from airlock.portal.web import requests_public
from airlock.portal.web.requests_public import _fresh, _own, _see_other, _settings, _who, _whole_file_request
from airlock.shared.db import utcnow

router = APIRouter()
Account = Annotated[RequesterContext, Depends(requester())]
PreLogin = Annotated[WebSession | None, Depends(public(session_csrf=True))]
StudyIds = Annotated[list[str], Form(alias="study[]")]
PIN_PER_IP = ratelimit.Limit(20, timedelta(hours=1))
CREATE_LIMIT = ratelimit.Limit(shares.CREATE_PER_DAY, timedelta(days=1))


# -- the parent -----------------------------------------------------------------------------------------


def _need_fresh(request: Request, ctx: RequesterContext, req: RetrievalRequest) -> Response | None:
    if _fresh(ctx, _settings(request)):
        return None
    target = f"/requests/{req.id}/shares"
    return _see_other(str(request.url_for("reauth")) + "?next=" + quote(target))


def _pin_page(
    request: Request, ctx: RequesterContext, req: RetrievalRequest, share: DoctorShare, pin: str
) -> Response:
    response = render(
        request,
        "share_pin.html",
        req=req,
        share=share,
        pin=pin,
        who=_who(ctx),
    )
    response.headers["cache-control"] = "no-store"
    return response


def _manage(
    request: Request,
    db: Session,
    ctx: RequesterContext,
    req: RetrievalRequest,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    settings = _settings(request)
    allowed = retrieval.access_for(db, req, ctx.requester.id, settings)
    studies = sorted(
        (s for s in (db.get(Study, sid) for sid in req.study_ids) if s is not None and allowed.get(s.id)),
        key=lambda s: s.study_date,
        reverse=True,
    )
    now = utcnow()
    rows = [
        {
            "share": s,
            "events": shares.events(db, s.id),
            "active": s.revoked_at is None and s.valid_until > now,
            "studies": [db.get(Study, i) for i in sorted(s.study_ids, key=str)],
        }
        for s in shares.listing(db, req.id)
    ]
    ready = req.status == "ready"
    return render(
        request,
        "share.html",
        status_code=status_code,
        req=req,
        studies=studies,
        rows=rows,
        can_share=ready and bool(studies),
        max_days=settings.share_max_days,
        default_days=min(7, settings.share_max_days),
        error=error,
        who=_who(ctx),
    )


@router.get("/requests/{request_id}/shares", name="share_manage", response_class=HTMLResponse)
def manage(request: Request, db: DB, ctx: Account, request_id: uuid.UUID) -> Response:
    req = _own(db, ctx, request_id)
    return _need_fresh(request, ctx, req) or _manage(request, db, ctx, req)


@router.post("/requests/{request_id}/shares", name="share_create")
def create(
    request: Request,
    db: DB,
    ctx: Account,
    request_id: uuid.UUID,
    study: StudyIds,
    email: Annotated[str, Form(max_length=254)],
    days: Annotated[int, Form(ge=1, le=365)] = 7,
) -> Response:
    req = _own(db, ctx, request_id)
    if (redirect := _need_fresh(request, ctx, req)) is not None:
        return redirect
    try:
        ids = [uuid.UUID(s) for s in study[:100]]
    except ValueError:
        raise HTTPException(status_code=400) from None
    if not ratelimit.hit(db, f"share-create:{ctx.requester.id}", CREATE_LIMIT):
        return _manage(request, db, ctx, req, error="share.rate_limited", status_code=429)
    try:
        share, pin = shares.create(
            db,
            requester=ctx.requester,
            req=req,
            study_ids=ids,
            email=email,
            days=days,
            settings=_settings(request),
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _manage(request, db, ctx, req, error=exc.code, status_code=400)
    return _pin_page(request, ctx, req, share, pin)


@router.post("/requests/{request_id}/shares/{share_id}/revoke", name="share_revoke")
def revoke(request: Request, db: DB, ctx: Account, request_id: uuid.UUID, share_id: uuid.UUID) -> Response:
    req = _own(db, ctx, request_id)
    share = shares.owned(db, share_id, ctx.requester.id, req.id)
    if share is None:
        raise HTTPException(status_code=404)
    shares.revoke(db, share, requester_id=ctx.requester.id, ip=client_ip(request))
    return _see_other(str(request.url_for("share_manage", request_id=req.id)))


@router.post("/requests/{request_id}/shares/{share_id}/pin", name="share_new_pin")
def new_pin(request: Request, db: DB, ctx: Account, request_id: uuid.UUID, share_id: uuid.UUID) -> Response:
    req = _own(db, ctx, request_id)
    share = shares.owned(db, share_id, ctx.requester.id, req.id)
    if share is None:
        raise HTTPException(status_code=404)
    if (redirect := _need_fresh(request, ctx, req)) is not None:
        return redirect
    try:
        pin = shares.new_pin(db, share, requester_id=ctx.requester.id, ip=client_ip(request))
    except RuleViolation as exc:
        return _manage(request, db, ctx, req, error=exc.code, status_code=400)
    return _pin_page(request, ctx, req, share, pin)


# -- the doctor -----------------------------------------------------------------------------------------


def _gone(request: Request) -> HTMLResponse:
    return render(
        request, "message.html", status_code=404, title="share.gone.title", text="share.gone.text", who=None
    )


def _doctor_pin_page(
    request: Request,
    db: Session,
    ws: WebSession | None,
    token: str,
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
        "share_open.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        token=token,
        error=error,
        who=None,
    )
    if fresh:
        request.app.state.sessions.set_cookie(response, fresh)
    response.headers["cache-control"] = "no-store"
    return response


def _found(
    request: Request, db: Session, token: str
) -> tuple[DoctorShare, RetrievalRequest, frozenset[uuid.UUID]] | None:
    share = shares.by_token(db, token)
    state = shares.live(db, share, _settings(request)) if share is not None else None
    if share is None or state is None:
        return None
    return share, state[0], state[1]


@router.get("/d/{token}", name="share_open", response_class=HTMLResponse)
def open_(request: Request, db: DB, ws: PreLogin, token: str) -> Response:
    found = _found(request, db, token)
    if found is None:
        return _gone(request)
    if ws is not None and ws.share_id == found[0].id:
        return _see_other(str(request.url_for("share_files", token=token)))
    return _doctor_pin_page(request, db, ws, token)


@router.post("/d/{token}", name="share_pin")
def pin(
    request: Request, db: DB, ws: PreLogin, token: str, pin: Annotated[str, Form(max_length=16)]
) -> Response:
    assert ws is not None  # the CSRF check needs a session
    ip = client_ip(request)
    if not ratelimit.hit(db, f"share-ip:{ip or '-'}", PIN_PER_IP):
        return _gone(request)
    found = _found(request, db, token)
    if found is None:
        return _gone(request)
    share = found[0]
    if share.locked_at is not None:
        return _doctor_pin_page(request, db, ws, token, error="share.locked", status_code=403)
    if not shares.check_pin(db, share, pin, ip=ip):
        code = "share.locked" if share.locked_at is not None else "share.bad_pin"
        return _doctor_pin_page(request, db, ws, token, error=code, status_code=400)
    ws.share_id = share.id
    shares.record(db, share, "open", None, ip=ip)
    return _see_other(str(request.url_for("share_files", token=token)))


def _bound(
    request: Request, db: Session, ws: WebSession | None, token: str
) -> tuple[DoctorShare, RetrievalRequest, frozenset[uuid.UUID]]:
    found = _found(request, db, token)
    if found is None or ws is None or ws.share_id != found[0].id:
        raise HTTPException(status_code=404)
    return found


# A preview has hundreds of frames: the parent's access is evaluated once per few seconds and
# share; revocation and expiry are read from the share row every time.
_cache: dict[uuid.UUID, tuple[float, frozenset[uuid.UUID]]] = {}


def _frame_studies(
    request: Request, db: Session, ws: WebSession | None, token: str
) -> tuple[DoctorShare, RetrievalRequest, frozenset[uuid.UUID]]:
    share = shares.by_token(db, token)
    if share is None or ws is None or ws.share_id != share.id:
        raise HTTPException(status_code=404)
    now = time.monotonic()
    hit = _cache.get(share.id)
    if share.revoked_at is not None or share.valid_until <= utcnow():
        raise HTTPException(status_code=404)
    req = db.get(RetrievalRequest, share.request_id)
    if hit is not None and hit[0] > now and req is not None:
        return share, req, hit[1]
    found = _found(request, db, token)
    if found is None:
        raise HTTPException(status_code=404)
    if len(_cache) > 2000:
        _cache.clear()
    _cache[share.id] = (now + requests_public._ACCESS_TTL, found[2])
    return found


@router.get("/d/{token}/files", name="share_files", response_class=HTMLResponse)
def files_page(request: Request, db: DB, ws: PreLogin, token: str) -> Response:
    found = _found(request, db, token)
    if found is None:
        return _gone(request)
    share, req, ids = found
    if ws is None or ws.share_id != share.id:
        return _see_other(str(request.url_for("share_open", token=token)))
    settings = _settings(request)
    studies = sorted(
        (s for s in (db.get(Study, i) for i in ids) if s is not None),
        key=lambda s: s.study_date,
        reverse=True,
    )
    patient = db.get(Patient, req.patient_id)
    pack = retrieval.live_pack(db, req)
    whole = ids == req.study_ids == share.study_ids
    response = render(
        request,
        "share_files.html",
        token=token,
        share=share,
        number=req.number,
        patient_name=short_name(patient.display_name) if patient else "",
        studies=studies,
        previews={s.id: retrieval.live_preview(db, req, s.id) is not None for s in studies},
        reports={
            s.id: s.report_status == "final" and deliveries.report_for(db, s.id) is not None for s in studies
        },
        pack=pack if whole else None,
        viewer_url=settings.viewer_download_url if req.with_viewer else "",
        who=None,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/d/{token}/pack", name="share_pack")
def pack(request: Request, db: DB, ws: PreLogin, token: str) -> Response:
    share, req, ids = _bound(request, db, ws, token)
    pack_ = retrieval.live_pack(db, req)
    if pack_ is None or not ids == req.study_ids == share.study_ids:
        raise HTTPException(status_code=404)  # the pack holds every study of the request
    counts = _whole_file_request(request)
    if counts and pack_.downloads >= pack_.max_downloads:
        raise HTTPException(status_code=410)
    if counts:
        pack_.downloads += 1
        shares.record(db, share, "pack", None, ip=client_ip(request), n=pack_.downloads, sha256=pack_.sha256)
    return files.send(
        _settings(request),
        "packs",
        req.id.hex,
        pack_.file_name,
        download_name=pack_.file_name,
        media_type="application/zip",
    )


@router.get("/d/{token}/report/{study_id}", name="share_report")
def report(request: Request, db: DB, ws: PreLogin, token: str, study_id: uuid.UUID) -> Response:
    share, _req, ids = _bound(request, db, ws, token)
    row = deliveries.report_for(db, study_id)
    study = db.get(Study, study_id)
    if study_id not in ids or row is None or study is None or study.report_status != "final":
        raise HTTPException(status_code=404)
    shares.record(db, share, "report", study_id, ip=client_ip(request))
    return files.send(
        _settings(request),
        "reports",
        row.file_name,
        download_name=f"report_{study.study_date.isoformat()}.pdf",
        media_type="application/pdf",
        inline=True,
    )


@router.get("/d/{token}/preview/{study_id}", name="share_preview", response_class=HTMLResponse)
def preview(request: Request, db: DB, ws: PreLogin, token: str, study_id: uuid.UUID) -> Response:
    share, req, ids = _bound(request, db, ws, token)
    found = retrieval.live_preview(db, req, study_id)
    study = db.get(Study, study_id)
    if study_id not in ids or found is None or study is None:
        raise HTTPException(status_code=404)
    patient = db.get(Patient, req.patient_id)
    shares.record(db, share, "preview", study_id, ip=client_ip(request))
    base = str(request.url_for("share_preview", token=token, study_id=study_id).path)
    has_report = study.report_status == "final" and deliveries.report_for(db, study_id) is not None
    response = render(
        request,
        "preview.html",
        study=study,
        series=found.series,
        frames_url=base + "/{series}/{frame}.webp",
        patient_name=short_name(patient.display_name) if patient else "",
        has_report=has_report,
        back_url=str(request.url_for("share_files", token=token).path),
        report_url=str(request.url_for("share_report", token=token, study_id=study_id).path),
        who=None,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/d/{token}/preview/{study_id}/{series}/{frame}.webp", name="share_frame")
def frame(
    request: Request, db: DB, ws: PreLogin, token: str, study_id: uuid.UUID, series: int, frame: int
) -> Response:
    _share, req, ids = _frame_studies(request, db, ws, token)
    found = retrieval.live_preview(db, req, study_id)
    if (
        study_id not in ids
        or found is None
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
