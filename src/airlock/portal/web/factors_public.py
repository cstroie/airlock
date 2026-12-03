"""Requester second factors besides the SMS code (SPEC D49; M9): passkeys (WebAuthn) and an
authenticator app. Set up from *Account → Sign-in security*; at sign-in the one set up is
asked for after the password, with the SMS code always available instead."""

from __future__ import annotations

import base64
import uuid
from typing import Annotated

import pyotp
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from airlock.portal import audit, ratelimit
from airlock.portal.access.deps import RequesterContext, client_ip
from airlock.portal.crypto import SecretBox
from airlock.portal.database import DB
from airlock.portal.models import Requester, WebSession
from airlock.portal.services import passkeys, requesters, uploads
from airlock.portal.services.errors import RuleViolation
from airlock.portal.templating import render
from airlock.portal.web.public import (
    Account,
    PreLogin,
    _complete_login,
    _pending_login,
    _see_other,
    _sessions,
    _settings,
    _who,
    send_login_sms,
)
from airlock.portal.web.staff import _qr_data_uri

router = APIRouter()
KIND = "requester"


def _origin(request: Request) -> str:
    return _settings(request).public_origin


def _box(request: Request) -> SecretBox:
    return uploads.box_for(_settings(request))


def _locked_out(request: Request, db: Session, ws: WebSession, key: str) -> Response | None:
    if not ratelimit.locked_until(db, key):
        return None
    _sessions(request).end(db, ws)
    response = _see_other(str(request.url_for("login")))
    _sessions(request).clear_cookie(response)
    return response


def _pending(request: Request, db: Session, ws: WebSession | None) -> tuple[WebSession, Requester]:
    account = _pending_login(db, ws)
    if account is None or ws is None:
        raise HTTPException(status_code=303, headers={"Location": str(request.url_for("login"))})
    return ws, account


# -- sign-in ---------------------------------------------------------------------------------------


@router.post("/login/sms/send", name="login_sms_send")
def sms_instead(request: Request, db: DB, ws: PreLogin) -> Response:
    ws_, account = _pending(request, db, ws)
    return send_login_sms(request, db, ws_, account)


def _key_page(
    request: Request, db: Session, ws: WebSession, account: Requester, error: str | None, status: int = 200
) -> Response:
    options = passkeys.request_options(
        db, session_id=ws.id, kind=KIND, owner_id=account.id, origin=_origin(request)
    )
    return render(
        request,
        "login_key.html",
        status_code=status,
        csrf=ws.csrf_token,
        error=error,
        options=passkeys.options_json(options),
        who=None,
    )


@router.get("/login/key", name="login_key", response_class=HTMLResponse)
def key_form(request: Request, db: DB, ws: PreLogin) -> Response:
    ws_, account = _pending(request, db, ws)
    return _key_page(request, db, ws_, account, None)


@router.post("/login/key", name="login_key_post")
def key_login(
    request: Request,
    db: DB,
    ws: PreLogin,
    credential_id: Annotated[str, Form(max_length=1400)] = "",
    client_data: Annotated[str, Form(max_length=4000)] = "",
    authenticator_data: Annotated[str, Form(max_length=4000)] = "",
    signature: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    ws_, account = _pending(request, db, ws)
    key = f"otp-r:{account.id}"  # one budget for every second factor
    if (out := _locked_out(request, db, ws_, key)) is not None:
        return out
    form = {
        "credential_id": credential_id,
        "client_data": client_data,
        "authenticator_data": authenticator_data,
        "signature": signature,
    }
    try:
        passkeys.authenticate(
            db, session_id=ws_.id, kind=KIND, owner_id=account.id, form=form, origin=_origin(request)
        )
    except RuleViolation as exc:
        ratelimit.failure(db, key, ratelimit.TOTP)
        audit.record(
            db, actor_type=KIND, actor_id=account.id, action="requester.key_failed", ip=client_ip(request)
        )
        return _key_page(request, db, ws_, account, exc.code, 401)
    ratelimit.success(db, key)
    return _complete_login(request, db, ws_, account)


def _totp_page(request: Request, ws: WebSession, error: str | None, status: int = 200) -> HTMLResponse:
    return render(request, "login_totp.html", status_code=status, csrf=ws.csrf_token, error=error, who=None)


@router.get("/login/totp", name="login_totp", response_class=HTMLResponse)
def totp_form(request: Request, db: DB, ws: PreLogin) -> Response:
    ws_, account = _pending(request, db, ws)
    if account.totp_secret_enc is None:
        return send_login_sms(request, db, ws_, account)
    return _totp_page(request, ws_, None)


@router.post("/login/totp", name="login_totp_post")
def totp_login(
    request: Request, db: DB, ws: PreLogin, code: Annotated[str, Form(max_length=12)] = ""
) -> Response:
    ws_, account = _pending(request, db, ws)
    key = f"otp-r:{account.id}"
    if (out := _locked_out(request, db, ws_, key)) is not None:
        return out
    if not requesters.check_totp(account, code, _box(request)):
        ratelimit.failure(db, key, ratelimit.TOTP)
        return _totp_page(request, ws_, "staff.totp.invalid", 401)
    ratelimit.success(db, key)
    return _complete_login(request, db, ws_, account)


# -- account: sign-in security ---------------------------------------------------------------------


def _security(
    request: Request,
    db: Session,
    ctx: RequesterContext,
    *,
    error: str | None = None,
    status: int = 200,
    enrol: tuple[str, str] | None = None,  # (secret, sealed) while setting up the app
) -> HTMLResponse:
    account = ctx.requester
    options = passkeys.creation_options(
        db,
        session_id=ctx.session.id,
        kind=KIND,
        owner_id=account.id,
        user_name=account.phone_e164 or str(account.id),
        display_name=account.display_name,
        origin=_origin(request),
    )
    qr = grouped = sealed = ""
    if enrol is not None:
        secret, sealed = enrol
        uri = pyotp.TOTP(secret).provisioning_uri(
            name=account.display_name, issuer_name=_settings(request).totp_issuer
        )
        qr = _qr_data_uri(uri)
        grouped = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    response = render(
        request,
        "account_security.html",
        status_code=status,
        who=_who(ctx),
        csrf=ctx.session.csrf_token,
        keys=passkeys.keys(db, KIND, account.id),
        options=passkeys.options_json(options),
        totp=account.totp_secret_enc is not None,
        error=error,
        qr=qr,
        secret=grouped,
        sealed=sealed,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/account/security", name="account_security", response_class=HTMLResponse)
def security(request: Request, db: DB, ctx: Account) -> HTMLResponse:
    return _security(request, db, ctx)


@router.post("/account/security/keys", name="account_key_add")
def key_add(
    request: Request,
    db: DB,
    ctx: Account,
    name: Annotated[str, Form(max_length=60)] = "",
    client_data: Annotated[str, Form(max_length=4000)] = "",
    attestation: Annotated[str, Form(max_length=8000)] = "",
) -> Response:
    try:
        passkeys.register(
            db,
            session_id=ctx.session.id,
            kind=KIND,
            owner_id=ctx.requester.id,
            name=name,
            form={"client_data": client_data, "attestation": attestation},
            origin=_origin(request),
            ip=client_ip(request),
        )
    except RuleViolation as exc:
        return _security(request, db, ctx, error=exc.code, status=400)
    return _see_other(str(request.url_for("account_security")))


@router.post("/account/security/keys/{key_id}/remove", name="account_key_remove")
def key_remove(request: Request, db: DB, ctx: Account, key_id: uuid.UUID) -> Response:
    try:
        passkeys.remove(db, kind=KIND, owner_id=ctx.requester.id, key_id=key_id, ip=client_ip(request))
    except RuleViolation:
        raise HTTPException(status_code=404) from None
    return _see_other(str(request.url_for("account_security")))


def _seal(request: Request, ctx: RequesterContext, secret: str) -> str:
    return base64.urlsafe_b64encode(_box(request).seal(secret.encode(), "renrol" + ctx.session.id)).decode()


@router.post("/account/security/totp/start", name="account_totp_start")
def totp_start(request: Request, db: DB, ctx: Account) -> Response:
    secret = pyotp.random_base32()
    return _security(request, db, ctx, enrol=(secret, _seal(request, ctx, secret)))


@router.post("/account/security/totp", name="account_totp")
def totp_enrol(
    request: Request,
    db: DB,
    ctx: Account,
    sealed: Annotated[str, Form(max_length=512)] = "",
    code: Annotated[str, Form(max_length=12)] = "",
) -> Response:
    try:
        secret = (
            _box(request).open(base64.urlsafe_b64decode(sealed.encode()), "renrol" + ctx.session.id).decode()
        )
    except Exception as exc:  # tampered or from another session
        raise HTTPException(status_code=403) from exc
    if not requesters.enrol_totp(db, ctx.requester, secret, code, _box(request)):
        return _security(request, db, ctx, error="staff.totp.invalid", status=400, enrol=(secret, sealed))
    return _see_other(str(request.url_for("account_security")))


@router.post("/account/security/totp/remove", name="account_totp_remove")
def totp_remove(request: Request, db: DB, ctx: Account) -> Response:
    requesters.remove_totp(db, ctx.requester)
    return _see_other(str(request.url_for("account_security")))
