"""Portal application factory. One ASGI app per virtual host, each in its own process.

uvicorn --factory airlock.portal.app:public_app --uds /run/airlock/public.sock
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import PlainTextResponse, Response

from airlock import __version__
from airlock.config import Env, PortalSettings, Vhost, portal_settings
from airlock.portal.locale_middleware import LocaleMiddleware
from airlock.portal.security import SecurityHeadersMiddleware
from airlock.portal.templating import STATIC_DIR
from airlock.portal.web import design, health, public


def create_app(vhost: Vhost, settings: PortalSettings | None = None) -> FastAPI:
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
    app.state.vhost = vhost

    app.include_router(health.router)
    match vhost:
        case Vhost.PUBLIC:
            app.include_router(public.router)
            if settings.env in (Env.DEV, Env.TEST):
                app.include_router(design.router)
        case Vhost.STAFF:
            pass  # M1: staff login, desk, queues
        case Vhost.BRIDGEAPI:
            pass  # M2: /bridge/jobs/claim … (mTLS terminated by nginx, HMAC checked here)

    if settings.serve_static:
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException) -> Response:
        # Same terse body for every error: nothing about routes, roles or internals.
        return PlainTextResponse(f"{exc.status_code}", status_code=exc.status_code, headers=exc.headers)

    # Order: the last added runs first. Security headers wrap everything, errors included.
    app.add_middleware(LocaleMiddleware, secure_cookie=settings.cookie_secure)
    app.add_middleware(SecurityHeadersMiddleware)
    return app


def public_app() -> FastAPI:
    return create_app(Vhost.PUBLIC)


def staff_app() -> FastAPI:
    return create_app(Vhost.STAFF)


def bridgeapi_app() -> FastAPI:
    return create_app(Vhost.BRIDGEAPI)
