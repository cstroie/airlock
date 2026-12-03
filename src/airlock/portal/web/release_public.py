"""The recipient side of a third-party release (SPEC § 9): ``/r/{token}`` from the email,
the PIN from the SMS (or read by the release officer), then the pack. No account; the PIN
binds the browser session to the release. Holds and withdrawals are checked again at
every download."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, files, ratelimit
from airlock.portal.access.deps import client_ip, public
from airlock.portal.database import DB
from airlock.portal.models import RequestStatus, RetrievalRequest, ThirdPartyRelease, WebSession
from airlock.portal.services import retrieval, thirdparty
from airlock.portal.sessions import Sessions
from airlock.portal.templating import render
from airlock.portal.web.requests_public import _whole_file_request

router = APIRouter()
PreLogin = Annotated[WebSession | None, Depends(public(session_csrf=True))]
PIN_PER_IP = ratelimit.Limit(20, timedelta(hours=1))


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _gone(request: Request) -> HTMLResponse:
    return render(
        request,
        "message.html",
        status_code=404,
        title="release.gone.title",
        text="release.gone.text",
        who=None,
    )


def _live(db: Session, token: str) -> tuple[ThirdPartyRelease, RetrievalRequest] | None:
    rel = thirdparty.by_token(db, token)
    if rel is None:
        return None
    req = thirdparty.request_of(db, rel)
    if req.status != RequestStatus.READY:
        return None
    return rel, req


def _pin_page(
    request: Request,
    db: Session,
    ws: WebSession | None,
    token: str,
    req: RetrievalRequest,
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
        "release_pin.html",
        status_code=status_code,
        csrf=ws.csrf_token,
        token=token,
        number=req.number,
        error=error,
        who=None,
    )
    if fresh:
        request.app.state.sessions.set_cookie(response, fresh)
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/r/{token}", name="release_open", response_class=HTMLResponse)
def release_open(request: Request, db: DB, ws: PreLogin, token: str) -> Response:
    found = _live(db, token)
    if found is None:
        return _gone(request)
    rel, req = found
    if ws is not None and ws.release_id == rel.id:
        return RedirectResponse(str(request.url_for("release_files", token=token)), status_code=303)
    return _pin_page(request, db, ws, token, req)


@router.post("/r/{token}", name="release_pin")
def release_pin(
    request: Request, db: DB, ws: PreLogin, token: str, pin: Annotated[str, Form(max_length=16)]
) -> Response:
    assert ws is not None  # the CSRF check needs a session
    ip = client_ip(request) or "-"
    if not ratelimit.hit(db, f"release-ip:{ip}", PIN_PER_IP):
        return _gone(request)
    found = _live(db, token)
    if found is None:
        return _gone(request)
    rel, req = found
    if rel.locked_at is not None:
        return _pin_page(request, db, ws, token, req, error="release.locked", status_code=403)
    if not thirdparty.check_pin(db, rel, pin, ip=client_ip(request)):
        code = "release.locked" if rel.locked_at is not None else "release.bad_pin"
        return _pin_page(request, db, ws, token, req, error=code, status_code=400)
    ws.release_id = rel.id
    return RedirectResponse(str(request.url_for("release_files", token=token)), status_code=303)


def _bound(
    request: Request, db: Session, ws: WebSession | None, token: str
) -> tuple[ThirdPartyRelease, RetrievalRequest]:
    found = _live(db, token)
    if found is None or ws is None or ws.release_id != found[0].id:
        raise HTTPException(status_code=404)
    return found


@router.get("/r/{token}/files", name="release_files", response_class=HTMLResponse)
def release_files(request: Request, db: DB, ws: PreLogin, token: str) -> Response:
    found = _live(db, token)
    if found is None:
        return _gone(request)
    if ws is None or ws.release_id != found[0].id:
        return RedirectResponse(str(request.url_for("release_open", token=token)), status_code=303)
    rel, req = found
    pack = retrieval.live_pack(db, req)
    response = render(
        request,
        "release_files.html",
        number=req.number,
        token=token,
        institution=rel.recipient_institution,
        studies=len(req.study_ids),
        pack=pack,
        available=thirdparty.still_releasable(db, req),
        who=None,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/r/{token}/pack", name="release_pack")
def release_pack(request: Request, db: DB, ws: PreLogin, token: str) -> Response:
    rel, req = _bound(request, db, ws, token)
    pack = retrieval.live_pack(db, req)
    if pack is None or not thirdparty.still_releasable(db, req):
        raise HTTPException(status_code=404)
    counts = _whole_file_request(request)
    if counts and pack.downloads >= pack.max_downloads:
        raise HTTPException(status_code=410)
    if counts:
        pack.downloads += 1
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="release.download",
            subject_type="patient",
            subject_id=req.patient_id,
            ip=client_ip(request),
            details={
                "request": str(req.id),
                "release": str(rel.id),
                "n": pack.downloads,
                "sha256": pack.sha256,
                "confidential": rel.confidential,
            },
        )
    return files.send(
        _settings(request),
        "packs",
        req.id.hex,
        pack.file_name,
        download_name=pack.file_name,
        media_type="application/zip",
    )
