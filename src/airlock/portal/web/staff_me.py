"""My account on the staff site (M15, SPEC D98): every staff member's own details, password,
second factor and sessions, and the fresh-password check that sensitive actions share."""

from __future__ import annotations

import base64
from datetime import timedelta
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, ratelimit
from airlock.portal.access.deps import StaffContext, client_ip, require
from airlock.portal.access.permissions import Perm
from airlock.portal.crypto import SecretBox, verify_password
from airlock.portal.database import DB
from airlock.portal.i18n import LOCALE_COOKIE
from airlock.portal.locale_middleware import ONE_YEAR
from airlock.portal.models import AuditLog, WebSession
from airlock.portal.services import passkeys, staff_accounts
from airlock.portal.services.errors import RuleViolation
from airlock.portal.web.staff import _qr_data_uri
from airlock.portal.web.staff_release import _page, _see_other
from airlock.shared.db import utcnow

router = APIRouter()
Me = Annotated[StaffContext, Depends(require(Perm.STAFF_HOME))]

REAUTH = ratelimit.LOGIN  # the same lockout as the login form
SIGN_IN_EVENTS = (
    "staff.login",
    "staff.totp_failed",
    "staff.password_change",
    "staff.totp_enrol",
    "staff.profile",
)


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def fresh(ctx: StaffContext, settings: PortalSettings) -> bool:
    at = ctx.session.reauth_at
    return at is not None and utcnow() - at < timedelta(minutes=settings.reauth_minutes)


def need_fresh(request: Request, ctx: StaffContext, back: str) -> Response | None:
    """A redirect to the password check (returning to the page ``back``), or None when fresh."""
    if fresh(ctx, _settings(request)):
        return None
    return _see_other(str(request.url_for("staff_reauth")) + "?next=" + quote(back, safe="/"))


def safe_next(value: str) -> str:
    """Only paths on this site: starts with one slash, no scheme, no backslash."""
    if value.startswith("/") and not value.startswith("//") and "\\" not in value and len(value) <= 200:
        return value
    return "/me"


def _box(request: Request) -> SecretBox:
    box: SecretBox = request.app.state.box
    return box


def _set_locale_cookie(request: Request, response: Response, locale: str) -> None:
    response.set_cookie(
        LOCALE_COOKIE,
        locale,
        path="/",
        max_age=ONE_YEAR,
        secure=_settings(request).cookie_secure,
        httponly=True,
        samesite="lax",
    )


# -- the fresh-password check ------------------------------------------------------------------


@router.get("/reauth", name="staff_reauth", response_class=HTMLResponse)
def reauth_form(request: Request, ctx: Me, next: str = "") -> HTMLResponse:
    return _page(request, "staff/reauth.html", ctx, next=safe_next(next), error=None)


@router.post("/reauth", name="staff_reauth_post")
def reauth(
    request: Request,
    db: DB,
    ctx: Me,
    password: Annotated[str, Form(max_length=256)],
    next: Annotated[str, Form(max_length=200)] = "",
) -> Response:
    target = safe_next(next)
    key = f"staff-reauth:{ctx.staff.id}"
    if ratelimit.locked_until(db, key):
        return _page(
            request, "staff/reauth.html", ctx, status_code=429, next=target, error="staff.login.locked"
        )
    if not verify_password(ctx.staff.password_hash, password):
        ratelimit.failure(db, key, REAUTH)
        audit.record(
            db, actor_type="staff", actor_id=ctx.staff.id, action="staff.reauth_failed", ip=client_ip(request)
        )
        return _page(
            request, "staff/reauth.html", ctx, status_code=401, next=target, error="staff.login.invalid"
        )
    ratelimit.success(db, key)
    ctx.session.reauth_at = utcnow()
    return _see_other(target)


# -- the page ------------------------------------------------------------------------------------


def _own_sessions(db: Session, ctx: StaffContext) -> list[WebSession]:
    return list(
        db.scalars(
            select(WebSession)
            .where(
                WebSession.subject_id == ctx.staff.id,
                WebSession.kind == "staff",
                WebSession.auth_level == "mfa",
            )
            .order_by(WebSession.last_seen_at.desc())
        )
    )


def _account(
    request: Request,
    db: Session,
    ctx: StaffContext,
    *,
    section: str = "",
    error: str | None = None,
    status_code: int = 200,
    done: str = "",
) -> HTMLResponse:
    events = list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.actor_id == str(ctx.staff.id), AuditLog.action.in_(SIGN_IN_EVENTS))
            .order_by(AuditLog.id.desc())
            .limit(10)
        )
    )
    return _page(
        request,
        "staff/me.html",
        ctx,
        status_code=status_code,
        section=section,
        error=error,
        done=done,
        sessions=_own_sessions(db, ctx),
        events=events,
        key_count=len(passkeys.keys(db, "staff", ctx.staff.id)),
        has_totp=ctx.staff.totp_secret_enc is not None,
        fresh=fresh(ctx, _settings(request)),
    )


@router.get("/me", name="staff_me", response_class=HTMLResponse)
def me(request: Request, db: DB, ctx: Me, done: str = "") -> HTMLResponse:
    return _account(
        request, db, ctx, done=done if done in {"profile", "password", "totp", "sessions"} else ""
    )


@router.post("/me/profile", name="staff_me_profile")
def profile(
    request: Request,
    db: DB,
    ctx: Me,
    display_name: Annotated[str, Form(max_length=200)],
    locale: Annotated[str, Form(max_length=2)],
) -> Response:
    try:
        staff_accounts.set_profile(db, ctx.staff, display_name=display_name, locale=locale)
    except RuleViolation as exc:
        db.rollback()
        return _account(request, db, ctx, section="profile", error=exc.code, status_code=400)
    response = _see_other(str(request.url_for("staff_me")) + "?done=profile")
    _set_locale_cookie(request, response, ctx.staff.locale)
    return response


@router.post("/me/password", name="staff_me_password")
def password(
    request: Request,
    db: DB,
    ctx: Me,
    current: Annotated[str, Form(max_length=256)],
    password: Annotated[str, Form(max_length=256)],
    confirm: Annotated[str, Form(max_length=256)],
) -> Response:
    key = f"staff-pw:{ctx.staff.id}"
    if ratelimit.locked_until(db, key):
        return _account(request, db, ctx, section="password", error="staff.login.locked", status_code=429)
    if not verify_password(ctx.staff.password_hash, current):
        ratelimit.failure(db, key, REAUTH)
        return _account(request, db, ctx, section="password", error="staff.login.invalid", status_code=401)
    ratelimit.success(db, key)
    try:
        if password != confirm:
            raise RuleViolation("password.mismatch")
        staff_accounts.change_password(db, ctx.staff, password)
    except RuleViolation as exc:
        db.rollback()
        return _account(request, db, ctx, section="password", error=exc.code, status_code=400)
    # Everything else signed in with the old password ends here.
    db.execute(
        delete(WebSession).where(WebSession.subject_id == ctx.staff.id, WebSession.id != ctx.session.id)
    )
    ctx.session.reauth_at = utcnow()
    return _see_other(str(request.url_for("staff_me")) + "?done=password")


@router.post("/me/sessions/end", name="staff_me_sessions_end")
def end_others(request: Request, db: DB, ctx: Me) -> Response:
    db.execute(
        delete(WebSession).where(WebSession.subject_id == ctx.staff.id, WebSession.id != ctx.session.id)
    )
    audit.record(
        db,
        actor_type="staff",
        actor_id=ctx.staff.id,
        action="staff.sessions_ended",
        subject_type="staff",
        subject_id=ctx.staff.id,
        ip=client_ip(request),
    )
    return _see_other(str(request.url_for("staff_me")) + "?done=sessions")


# -- a new authenticator app ----------------------------------------------------------------------


def _totp_page(
    request: Request, ctx: StaffContext, secret: str, error: str | None, status_code: int
) -> HTMLResponse:
    sealed = base64.urlsafe_b64encode(
        _box(request).seal(secret.encode(), "enrol-me" + ctx.session.id)
    ).decode()
    uri = staff_accounts.provisioning_uri(secret, ctx.staff, _settings(request).totp_issuer)
    grouped = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    response = _page(
        request,
        "staff/me_totp.html",
        ctx,
        status_code=status_code,
        error=error,
        qr=_qr_data_uri(uri),
        secret=grouped,
        sealed=sealed,
    )
    response.headers["cache-control"] = "no-store"
    return response


@router.get("/me/totp", name="staff_me_totp", response_class=HTMLResponse)
def totp_form(request: Request, ctx: Me) -> Response:
    if (redirect := need_fresh(request, ctx, "/me/totp")) is not None:
        return redirect
    return _totp_page(request, ctx, staff_accounts.new_totp_secret(), None, 200)


@router.post("/me/totp", name="staff_me_totp_post")
def totp(
    request: Request,
    db: DB,
    ctx: Me,
    sealed: Annotated[str, Form(max_length=512)],
    code: Annotated[str, Form(max_length=12)],
) -> Response:
    if (redirect := need_fresh(request, ctx, "/me/totp")) is not None:
        return redirect
    try:
        secret = (
            _box(request)
            .open(base64.urlsafe_b64decode(sealed.encode()), "enrol-me" + ctx.session.id)
            .decode()
        )
    except Exception as exc:
        raise HTTPException(status_code=403) from exc
    if not staff_accounts.enrol_totp(db, ctx.staff, secret, code, _box(request)):
        return _totp_page(request, ctx, secret, "staff.totp.invalid", 400)
    db.execute(
        delete(WebSession).where(WebSession.subject_id == ctx.staff.id, WebSession.id != ctx.session.id)
    )
    return _see_other(str(request.url_for("staff_me")) + "?done=totp")
