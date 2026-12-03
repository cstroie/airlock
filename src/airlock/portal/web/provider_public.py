"""Provider sign-in on the public site (M7a): password → (change) → (enrol TOTP) → TOTP.

Same state machine as the staff login, on a separate session kind and cookie
(``airlock-provider``), so a parent's session and a provider's never mix.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import date
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, ratelimit
from airlock.portal.access.deps import ProviderContext, client_ip, provider, public
from airlock.portal.crypto import SecretBox, verify_password
from airlock.portal.database import DB
from airlock.portal.models import ProviderUser, Upload, UploadStatus, WebSession
from airlock.portal.services import providers, uploads
from airlock.portal.services.errors import RuleViolation
from airlock.portal.sessions import AuthLevel, Sessions
from airlock.portal.templating import render
from airlock.portal.web import tus
from airlock.portal.web.staff import _qr_data_uri
from airlock.shared.db import utcnow

router = APIRouter(prefix="/provider")
PreLogin = Annotated[WebSession | None, Depends(public(session_csrf=True, sessions_attr="provider_sessions"))]
Provider = Annotated[ProviderContext, Depends(provider())]


def _sessions(request: Request) -> Sessions:
    sessions: Sessions = request.app.state.provider_sessions
    return sessions


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _box(request: Request) -> SecretBox:
    return uploads.box_for(_settings(request))


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _page(request: Request, template: str, status_code: int = 200, **context: object) -> HTMLResponse:
    response = render(request, template, status_code=status_code, **context)
    response.headers["cache-control"] = "no-store"
    return response


def _available(request: Request) -> None:
    """Without the upload key the public site cannot seal TOTP secrets: provider sign-in is off."""
    if not _settings(request).upload_key.get_secret_value():
        raise HTTPException(status_code=404)


@router.get("/login", name="provider_login", response_class=HTMLResponse)
def login_form(request: Request, db: DB, ws: PreLogin) -> Response:
    _available(request)
    if ws is not None and ws.auth_level == AuthLevel.MFA:
        return _see_other(str(request.url_for("provider_home")))
    token = None
    if ws is None:
        ws, token = _sessions(request).start(db, ip=client_ip(request))
    response = _page(request, "provider/login.html", csrf=ws.csrf_token, error=None)
    if token:
        _sessions(request).set_cookie(response, token)
    return response


@router.post("/login", name="provider_login_post")
def login(
    request: Request,
    db: DB,
    ws: PreLogin,
    username: Annotated[str, Form(max_length=254)],
    password: Annotated[str, Form(max_length=256)],
) -> Response:
    _available(request)
    if ws is None:
        raise HTTPException(status_code=403)
    ip = client_ip(request) or "-"
    name = username.strip().lower()
    key = f"plogin:{name}:{ip}"

    def fail(error: str) -> HTMLResponse:
        assert ws is not None
        return _page(
            request, "provider/login.html", status_code=401, csrf=ws.csrf_token, error=error, username=name
        )

    if ratelimit.locked_until(db, key) or not ratelimit.hit(
        db, f"plogin-acct:{name}", ratelimit.LOGIN_ACCOUNT
    ):
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="provider.login_locked",
            ip=ip,
            details={"username": name},
        )
        return fail("staff.login.locked")
    user = providers.by_username(db, name)
    ok = verify_password(user.password_hash if user else None, password)
    if not ok or user is None or not user.usable:
        ratelimit.failure(db, key, ratelimit.LOGIN)
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="provider.login_failed",
            ip=ip,
            details={"username": name},
        )
        return fail("staff.login.invalid")
    ratelimit.success(db, key)
    _ws, token = _sessions(request).elevate(db, ws, subject_id=user.id, auth_level=AuthLevel.PASSWORD, ip=ip)
    if user.must_change_password:
        target = "provider_password"
    elif user.totp_secret_enc is None:
        target = "provider_enrol"
    else:
        target = "provider_totp"
    response = _see_other(str(request.url_for(target)))
    _sessions(request).set_cookie(response, token)
    return response


def _pending(request: Request, db: Session, ws: WebSession | None) -> ProviderUser:
    if ws is None or ws.auth_level != AuthLevel.PASSWORD or ws.subject_id is None:
        raise HTTPException(status_code=303, headers={"Location": str(request.url_for("provider_login"))})
    user = db.get(ProviderUser, ws.subject_id)
    if user is None or not user.usable:
        raise HTTPException(status_code=303, headers={"Location": str(request.url_for("provider_login"))})
    return user


@router.get("/login/password", name="provider_password", response_class=HTMLResponse)
def password_form(request: Request, db: DB, ws: PreLogin) -> Response:
    user = _pending(request, db, ws)
    assert ws is not None
    return _page(request, "provider/password.html", csrf=ws.csrf_token, error=None, name=user.display_name)


@router.post("/login/password", name="provider_password_post")
def password_change(
    request: Request,
    db: DB,
    ws: PreLogin,
    password: Annotated[str, Form(max_length=256)],
    confirm: Annotated[str, Form(max_length=256)],
) -> Response:
    user = _pending(request, db, ws)
    assert ws is not None
    error = "password.mismatch" if password != confirm else None
    if error is None:
        try:
            providers.change_password(db, user, password)
        except RuleViolation as exc:
            error = exc.code
    if error:
        return _page(
            request,
            "provider/password.html",
            status_code=400,
            csrf=ws.csrf_token,
            error=error,
            name=user.display_name,
        )
    return _see_other(
        str(request.url_for("provider_enrol" if user.totp_secret_enc is None else "provider_totp"))
    )


def _enrol_page(
    request: Request, ws: WebSession, user: ProviderUser, secret: str, error: str | None, status: int
) -> HTMLResponse:
    sealed = base64.urlsafe_b64encode(_box(request).seal(secret.encode(), "penrol" + ws.id)).decode()
    uri = providers.provisioning_uri(secret, user, _settings(request).totp_issuer)
    grouped = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    return _page(
        request,
        "provider/enrol.html",
        status_code=status,
        csrf=ws.csrf_token,
        error=error,
        qr=_qr_data_uri(uri),
        secret=grouped,
        sealed=sealed,
    )


@router.get("/login/totp/enrol", name="provider_enrol", response_class=HTMLResponse)
def enrol_form(request: Request, db: DB, ws: PreLogin) -> Response:
    user = _pending(request, db, ws)
    assert ws is not None
    if user.must_change_password:
        return _see_other(str(request.url_for("provider_password")))
    if user.totp_secret_enc is not None:
        return _see_other(str(request.url_for("provider_totp")))
    return _enrol_page(request, ws, user, providers.new_totp_secret(), None, 200)


@router.post("/login/totp/enrol", name="provider_enrol_post")
def enrol(
    request: Request,
    db: DB,
    ws: PreLogin,
    sealed: Annotated[str, Form(max_length=512)],
    code: Annotated[str, Form(max_length=12)],
) -> Response:
    user = _pending(request, db, ws)
    assert ws is not None
    if user.must_change_password or user.totp_secret_enc is not None:
        raise HTTPException(status_code=403)
    try:
        secret = _box(request).open(base64.urlsafe_b64decode(sealed.encode()), "penrol" + ws.id).decode()
    except Exception as exc:
        raise HTTPException(status_code=403) from exc
    if not providers.enrol_totp(db, user, secret, code, _box(request)):
        return _enrol_page(request, ws, user, secret, "staff.totp.invalid", 400)
    return _complete(request, db, ws, user)


@router.get("/login/totp", name="provider_totp", response_class=HTMLResponse)
def totp_form(request: Request, db: DB, ws: PreLogin) -> Response:
    user = _pending(request, db, ws)
    assert ws is not None
    if user.totp_secret_enc is None:
        return _see_other(str(request.url_for("provider_enrol")))
    return _page(request, "provider/totp.html", csrf=ws.csrf_token, error=None)


@router.post("/login/totp", name="provider_totp_post")
def totp(request: Request, db: DB, ws: PreLogin, code: Annotated[str, Form(max_length=12)]) -> Response:
    user = _pending(request, db, ws)
    assert ws is not None
    key = f"ptotp:{user.id}"
    if ratelimit.locked_until(db, key):
        _sessions(request).end(db, ws)
        response = _see_other(str(request.url_for("provider_login")))
        _sessions(request).clear_cookie(response)
        return response
    if not providers.check_totp(user, code, _box(request)):
        ratelimit.failure(db, key, ratelimit.TOTP)
        audit.record(
            db, actor_type="provider", actor_id=user.id, action="provider.totp_failed", ip=client_ip(request)
        )
        return _page(
            request, "provider/totp.html", status_code=401, csrf=ws.csrf_token, error="staff.totp.invalid"
        )
    ratelimit.success(db, key)
    return _complete(request, db, ws, user)


def _complete(request: Request, db: Session, ws: WebSession, user: ProviderUser) -> Response:
    _ws, token = _sessions(request).elevate(
        db, ws, subject_id=user.id, auth_level=AuthLevel.MFA, ip=client_ip(request)
    )
    user.last_login_at = utcnow()
    audit.record(
        db,
        actor_type="provider",
        actor_id=user.id,
        action="provider.login",
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={"institution": str(user.institution_id)},
    )
    response = _see_other(str(request.url_for("provider_home")))
    _sessions(request).set_cookie(response, token)
    return response


@router.post("/logout", name="provider_logout")
def logout(request: Request, db: DB, ctx: Provider) -> Response:
    _sessions(request).end(db, ctx.session)
    audit.record(
        db, actor_type="provider", actor_id=ctx.user.id, action="provider.logout", ip=client_ip(request)
    )
    response = _see_other(str(request.url_for("provider_login")))
    _sessions(request).clear_cookie(response)
    return response


def provider_nav(ctx: ProviderContext) -> dict[str, str]:
    return {
        "name": ctx.user.display_name,
        "institution": ctx.user.institution.name,
        "csrf": ctx.session.csrf_token,
    }


def _home(
    request: Request, db: Session, ctx: ProviderContext, *, error: str | None = None, status_code: int = 200
) -> HTMLResponse:
    return _page(
        request,
        "provider/home.html",
        status_code=status_code,
        pro_nav=provider_nav(ctx),
        ctx=ctx,
        rows=uploads.for_institution(db, ctx.user.institution_id),
        error=error,
        today=utcnow().date().isoformat(),
    )


@router.get("", name="provider_home", response_class=HTMLResponse)
def home(request: Request, db: DB, ctx: Provider) -> HTMLResponse:
    return _home(request, db, ctx)


@router.post("/uploads", name="provider_upload_start")
def upload_start(
    request: Request,
    db: DB,
    ctx: Provider,
    id_kind: Annotated[str, Form(max_length=16)] = "",
    id_value: Annotated[str, Form(max_length=64)] = "",
    family: Annotated[str, Form(max_length=64)] = "",
    given: Annotated[str, Form(max_length=64)] = "",
    birth: Annotated[str, Form(max_length=10)] = "",
) -> Response:
    try:
        try:
            born = date.fromisoformat(birth)
        except ValueError as exc:
            raise RuleViolation("upload.bad_birth_date") from exc
        declared = uploads.declare(id_kind=id_kind, id_value=id_value, family=family, given=given, birth=born)
        upload = uploads.start_provider(
            db, _settings(request), provider_user_id=ctx.user.id, declared=declared, ip=client_ip(request)
        )
    except RuleViolation as exc:
        db.rollback()
        return _home(request, db, ctx, error=exc.code, status_code=400)
    return _see_other(str(request.url_for("provider_upload", upload_id=upload.id)))


def _own(db: Session, ctx: ProviderContext, upload_id: uuid.UUID, *, lock: bool = False) -> Upload:
    """Uploads of the user's own institution only."""
    upload = db.get(Upload, upload_id, with_for_update=lock)
    if upload is None or upload.provider_user_id is None:
        raise HTTPException(status_code=404, headers=tus.BASE)
    author = upload.provider_user_id == ctx.user.id or (
        (other := db.get(ProviderUser, upload.provider_user_id)) is not None
        and other.institution_id == ctx.user.institution_id
    )
    if not author:
        raise HTTPException(status_code=404, headers=tus.BASE)
    return upload


@router.get("/uploads/{upload_id}", name="provider_upload", response_class=HTMLResponse)
def upload_page(request: Request, db: DB, ctx: Provider, upload_id: uuid.UUID) -> HTMLResponse:
    upload = _own(db, ctx, upload_id)
    declared = uploads.declared_identity(_settings(request), upload)
    return _page(
        request,
        "provider/upload.html",
        pro_nav=provider_nav(ctx),
        upload=upload,
        declared=uploads.masked(declared) if declared else None,
        csrf=ctx.session.csrf_token,
        writable=upload.provider_user_id == ctx.user.id and upload.status == UploadStatus.OPEN,
        max_bytes=_settings(request).upload_max_bytes,
        chunk=min(_settings(request).upload_chunk_max, 8 * 1024 * 1024),
        error=request.query_params.get("error"),
    )


def _writer(db: Session, ctx: ProviderContext, upload_id: uuid.UUID, *, lock: bool = False) -> Upload:
    upload = _own(db, ctx, upload_id, lock=lock)
    if upload.provider_user_id != ctx.user.id:
        raise HTTPException(status_code=404, headers=tus.BASE)
    return upload


@router.post("/uploads/{upload_id}/files", name="provider_upload_files")
def upload_create_file(request: Request, db: DB, ctx: Provider, upload_id: uuid.UUID) -> Response:
    upload = _writer(db, ctx, upload_id, lock=True)
    return tus.create(
        request,
        db,
        upload,
        lambda fid: str(request.url_for("provider_upload_file", upload_id=upload.id, file_id=fid).path),
    )


@router.head("/uploads/{upload_id}/files/{file_id}", name="provider_upload_file")
def upload_head(
    request: Request, db: DB, ctx: Provider, upload_id: uuid.UUID, file_id: uuid.UUID
) -> Response:
    return tus.head(db, _writer(db, ctx, upload_id), file_id)


@router.patch("/uploads/{upload_id}/files/{file_id}", name="provider_upload_patch")
async def upload_patch(
    request: Request, db: DB, ctx: Provider, upload_id: uuid.UUID, file_id: uuid.UUID
) -> Response:
    upload = _writer(db, ctx, upload_id)
    return await tus.patch(request, db, upload, file_id)


@router.post("/uploads/{upload_id}/submit", name="provider_upload_submit")
def upload_submit(
    request: Request,
    db: DB,
    ctx: Provider,
    upload_id: uuid.UUID,
    summary: Annotated[str, Form(max_length=32000)] = "{}",
    note: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    upload = _writer(db, ctx, upload_id, lock=True)
    try:
        parsed = json.loads(summary)
    except ValueError:
        parsed = {}
    target = str(request.url_for("provider_upload", upload_id=upload.id))
    try:
        uploads.submit(
            db, upload, summary=parsed if isinstance(parsed, dict) else {}, note=note, ip=client_ip(request)
        )
    except RuleViolation as exc:
        return _see_other(f"{target}?error={exc.code}")
    return _see_other(target)


@router.post("/uploads/{upload_id}/discard", name="provider_upload_discard")
def upload_discard(request: Request, db: DB, ctx: Provider, upload_id: uuid.UUID) -> Response:
    upload = _writer(db, ctx, upload_id, lock=True)
    if upload.status != UploadStatus.OPEN:
        raise HTTPException(status_code=409)
    upload.declared_enc = None
    uploads.discard(db, _settings(request), upload, actor=("provider", ctx.user.id), ip=client_ip(request))
    return _see_other(str(request.url_for("provider_home")))
