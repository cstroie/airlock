"""ROeID sign-in on the public site (SPEC § 4.1 method E; M8).

``POST /eid/start`` (login or link) → the provider → ``GET /eid/callback`` → signed in →
``GET /eid/wait`` while the bridge matches the CNP → own-records grant → visits.
"""

from __future__ import annotations

import logging
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from airlock.config import PortalSettings
from airlock.portal import audit, ratelimit
from airlock.portal.access.deps import client_ip, load_requester, public
from airlock.portal.database import DB
from airlock.portal.i18n import current_locale
from airlock.portal.models import EidFlow, EidFlowStatus, WebSession
from airlock.portal.oidc import Client, OidcError
from airlock.portal.services import eid
from airlock.portal.services.errors import RuleViolation
from airlock.portal.sessions import AuthLevel, Sessions
from airlock.portal.templating import render

router = APIRouter(prefix="/eid")
PreLogin = Annotated[WebSession | None, Depends(public(session_csrf=True))]
log = logging.getLogger(__name__)


def _client(request: Request) -> Client:
    client: Client | None = getattr(request.app.state, "oidc", None)
    if client is None or not client.ready:
        raise HTTPException(status_code=404)
    return client


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _sessions(request: Request) -> Sessions:
    sessions: Sessions = request.app.state.sessions
    return sessions


def _message(request: Request, text: str, status_code: int = 400, who: object = None) -> HTMLResponse:
    return render(request, "message.html", status_code=status_code, title="eid.title", text=text, who=who)


@router.post("/start", name="eid_start")
def start(
    request: Request, db: DB, ws: PreLogin, purpose: Annotated[str, Form(max_length=8)] = "login"
) -> Response:
    client = _client(request)
    if ws is None:
        raise HTTPException(status_code=403)
    requester_id = None
    if purpose == "link":
        ctx = load_requester(request, db)
        if ctx is None:
            raise HTTPException(status_code=403)
        requester_id = ctx.requester.id
    if not ratelimit.hit(db, f"eid-start:{client_ip(request) or '-'}", ratelimit.LOGIN_ACCOUNT):
        return _message(request, "login.locked", 429)
    try:
        started = eid.start(db, session_id=ws.id, purpose=purpose, requester_id=requester_id)
    except RuleViolation as exc:
        return _message(request, exc.code)
    url = client.authorize_url(
        state=started.state,
        nonce=started.flow.nonce,
        challenge=started.challenge,
        locale=current_locale.get(),
    )
    return RedirectResponse(url, status_code=303)


@router.get("/callback", name="eid_callback")
def callback(request: Request, db: DB, ws: PreLogin) -> Response:
    client = _client(request)
    params = request.query_params
    flow = eid.by_state(db, params.get("state", ""), ws.id if ws else "")
    if ws is None or flow is None:
        return _message(request, "eid.expired")
    if params.get("error") or not params.get("code"):
        flow.status, flow.result = EidFlowStatus.FAILED, "cancelled"
        return _message(request, "eid.cancelled")
    try:
        token = client.exchange(params["code"][:2000], flow.verifier)
        claims = client.verify(token, nonce=flow.nonce)
    except OidcError as exc:
        log.warning("ROeID sign-in refused: %s", exc)
        flow.status, flow.result = EidFlowStatus.FAILED, "provider_error"
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="eid.refused",
            ip=client_ip(request),
            details={"why": str(exc)[:200]},
        )
        return _message(request, "eid.failed", 502)
    try:
        account = eid.finish_signin(
            db, _settings(request), flow, claims, locale=current_locale.get(), ip=client_ip(request)
        )
    except RuleViolation as exc:
        flow.status, flow.result = EidFlowStatus.FAILED, exc.code.removeprefix("eid.")[:32]
        return _message(request, exc.code, 409)
    target = str(request.url_for("eid_wait")) + f"?flow={flow.id}"
    response = RedirectResponse(target, status_code=303)
    if flow.purpose == "login":
        _ws, token_ = _sessions(request).elevate(
            db, ws, subject_id=account.id, auth_level=AuthLevel.MFA, ip=client_ip(request)
        )
        _sessions(request).set_cookie(response, token_)
    return response


@router.get("/wait", name="eid_wait", response_class=HTMLResponse)
def wait(request: Request, db: DB, ws: PreLogin) -> Response:
    ctx = load_requester(request, db)
    if ctx is None:
        return RedirectResponse(str(request.url_for("login")), status_code=303)
    who = {"name": ctx.requester.display_name, "csrf": ctx.session.csrf_token}
    try:
        flow = db.get(EidFlow, uuid.UUID(request.query_params.get("flow", "")))
    except ValueError:
        flow = None
    if flow is None or flow.requester_id != ctx.requester.id:
        return RedirectResponse(str(request.url_for("visits")), status_code=303)
    if flow.status == EidFlowStatus.MATCHING:
        response = render(request, "eid_wait.html", who=who, flow=flow)
        response.headers["refresh"] = "3"
        response.headers["cache-control"] = "no-store"
        return response
    outcome = eid.settle(db, _settings(request), flow)
    if outcome == "granted":
        return RedirectResponse(str(request.url_for("visits")) + "?eid=granted", status_code=303)
    return render(request, "eid_done.html", who=who, outcome=outcome)
