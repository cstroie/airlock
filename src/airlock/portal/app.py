"""Portal application factory. One ASGI app per virtual host, each in its own process.

uvicorn --factory airlock.portal.app:public_app --uds /run/airlock/public.sock
"""

from __future__ import annotations

from datetime import timedelta

import httpx
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import PlainTextResponse, RedirectResponse, Response

from airlock import __version__
from airlock.config import Env, PortalSettings, Vhost, portal_settings
from airlock.portal import oidc
from airlock.portal.access.deps import (
    LoginRequired,
    ProviderLoginRequired,
    RequesterLoginRequired,
    assert_every_route_has_policy,
)
from airlock.portal.crypto import SecretBox
from airlock.portal.locale_middleware import LocaleMiddleware
from airlock.portal.security import SecurityHeadersMiddleware
from airlock.portal.sessions import SessionPolicy, Sessions
from airlock.portal.settings_live import SettingsRefresh
from airlock.portal.templating import STATIC_DIR
from airlock.portal.web import (
    bridgeapi,
    design,
    eid_public,
    factors_public,
    health,
    provider_public,
    public,
    release_public,
    remote_public,
    requests_public,
    shares_public,
    staff,
    staff_admin,
    staff_identity,
    staff_indicators,
    staff_me,
    staff_providers,
    staff_release,
    staff_review,
    staff_staging,
    staff_thirdparty,
    staff_uploads,
    staff_verify,
    uploads_public,
)
from airlock.shared.db import make_engine, make_sessionmaker


def create_app(
    vhost: Vhost, settings: PortalSettings | None = None, db: sessionmaker[Session] | None = None
) -> FastAPI:
    settings = settings or portal_settings()
    app = FastAPI(
        title=f"airlock-{vhost}",
        version=__version__,
        debug=settings.debug,
        docs_url=None,  # no schema or docs exposed on any vhost
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.base_settings = settings  # the environment; the database overrides sit on top (D98)
    app.state.vhost = vhost
    app.state.db = db or make_sessionmaker(make_engine(settings.database_url.get_secret_value()))

    app.include_router(health.router)
    match vhost:
        case Vhost.PUBLIC:
            app.state.sessions = Sessions(
                SessionPolicy(
                    "requester",
                    timedelta(minutes=settings.public_session_idle_minutes),
                    timedelta(hours=settings.session_absolute_hours),
                    settings.cookie_secure,
                )
            )
            app.state.provider_sessions = Sessions(
                SessionPolicy(
                    "provider",
                    timedelta(minutes=settings.public_session_idle_minutes),
                    timedelta(hours=settings.session_absolute_hours),
                    settings.cookie_secure,
                )
            )
            if not settings.ticket_key.get_secret_value():
                raise RuntimeError("public site needs AIRLOCK_TICKET_KEY")
            app.include_router(public.router)
            app.include_router(provider_public.router)
            app.include_router(eid_public.router)
            app.include_router(factors_public.router)
            app.state.oidc = oidc.Client(settings, httpx.Client())
            app.include_router(requests_public.router)
            app.include_router(remote_public.router)
            app.include_router(release_public.router)
            app.include_router(shares_public.router)
            app.include_router(uploads_public.router)
            if settings.env in (Env.DEV, Env.TEST):
                app.include_router(design.router)
        case Vhost.STAFF:
            app.state.sessions = Sessions(
                SessionPolicy(
                    "staff",
                    timedelta(minutes=settings.staff_session_idle_minutes),
                    timedelta(hours=settings.session_absolute_hours),
                    settings.cookie_secure,
                )
            )
            app.state.box = SecretBox(settings.data_key.get_secret_value())  # fails fast without a key
            if not settings.ticket_key.get_secret_value():
                raise RuntimeError("staff site needs AIRLOCK_TICKET_KEY")
            app.include_router(staff.router)
            app.include_router(staff_release.router)
            app.include_router(staff_identity.router)
            app.include_router(staff_verify.router)
            app.include_router(staff_thirdparty.router)
            app.include_router(staff_uploads.router)
            app.include_router(staff_review.router)
            app.include_router(staff_providers.router)
            app.include_router(staff_indicators.router)
            app.include_router(staff_me.router)
            app.include_router(staff_admin.router)
            if settings.staging:
                app.include_router(staff_staging.router)
        case Vhost.BRIDGEAPI:
            if not settings.bridge_hmac_keys:
                raise RuntimeError("bridge API needs AIRLOCK_BRIDGE_HMAC_KEYS")
            app.include_router(bridgeapi.router)

    if settings.serve_static:
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException) -> Response:
        # Same terse body for every error: nothing about routes, roles or internals.
        return PlainTextResponse(f"{exc.status_code}", status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequesterLoginRequired)
    async def requester_login_required(request: Request, _exc: RequesterLoginRequired) -> Response:
        return RedirectResponse(str(request.url_for("login")), status_code=303)

    @app.exception_handler(ProviderLoginRequired)
    async def provider_login_required(request: Request, _exc: ProviderLoginRequired) -> Response:
        return RedirectResponse(str(request.url_for("provider_login")), status_code=303)

    @app.exception_handler(LoginRequired)
    async def login_required(request: Request, _exc: LoginRequired) -> Response:
        return RedirectResponse(str(request.url_for("staff_login")), status_code=303)

    # Deny by default: refuse to start if any route lacks exactly one access policy.
    assert_every_route_has_policy(app)

    # Order: the last added runs first. Security headers wrap everything, errors included.
    app.add_middleware(SettingsRefresh, fastapi=app)
    app.add_middleware(LocaleMiddleware, secure_cookie=settings.cookie_secure, fastapi=app)
    app.add_middleware(SecurityHeadersMiddleware)
    return app


def public_app() -> FastAPI:
    return create_app(Vhost.PUBLIC)


def staff_app() -> FastAPI:
    return create_app(Vhost.STAFF)


def bridgeapi_app() -> FastAPI:
    return create_app(Vhost.BRIDGEAPI)
