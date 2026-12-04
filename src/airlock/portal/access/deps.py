"""Route guards. Every route declares exactly one policy dependency — :func:`require`
for staff permissions, or :func:`public` — and the app refuses to start otherwise
(:func:`assert_every_route_has_policy`). Unsafe methods are CSRF-checked here as well,
so no state-changing route can forget it.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Coroutine, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException
from fastapi.routing import APIRoute
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.routing import BaseRoute, Mount, Route

from airlock.portal.access.permissions import Perm, permissions
from airlock.portal.crypto import same
from airlock.portal.database import get_db
from airlock.portal.models import ProviderUser, Requester, Role, Staff, WebSession
from airlock.portal.sessions import AuthLevel, Sessions
from airlock.shared.bridge_protocol import SignatureError, verify

log = logging.getLogger("airlock.portal.access")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
POLICY_MARK = "__airlock_policy__"


class LoginRequired(Exception):
    """Turned into a redirect to the login page by the app."""


@dataclass(frozen=True, slots=True)
class StaffContext:
    session: WebSession
    staff: Staff
    perms: frozenset[Perm]

    @property
    def roles(self) -> frozenset[Role]:
        return self.staff.role_set

    def can(self, perm: Perm) -> bool:
        return perm in self.perms


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _form_csrf(request: Request) -> str:
    if request.method in SAFE_METHODS:
        return ""
    content_type = request.headers.get("content-type", "")
    if not content_type.startswith(("multipart/form-data", "application/x-www-form-urlencoded")):
        # tus requests carry the token in a header; the body is file data, never parsed.
        return request.headers.get("x-csrf-token", "")[:128]
    form = await request.form()
    value = form.get("csrf")
    return value if isinstance(value, str) else ""


def _origin_ok(request: Request, allowed: str) -> bool:
    origin = request.headers.get("origin")
    return origin is None or origin == allowed


def check_csrf(request: Request, ws: WebSession | None, submitted: str, allowed_origin: str) -> None:
    if request.method in SAFE_METHODS:
        return
    if (
        ws is None
        or not submitted
        or not same(submitted, ws.csrf_token)
        or not _origin_ok(request, allowed_origin)
    ):
        raise HTTPException(status_code=403)


def own_origin(request: Request) -> str:
    """The origin a form on this vhost must come from."""
    settings = request.app.state.settings
    origin: str = settings.staff_origin if request.app.state.vhost == "staff" else settings.public_origin
    return origin


def staff_sessions(request: Request) -> Sessions:
    sessions: Sessions = request.app.state.sessions
    return sessions


def load_staff(request: Request, db: Session) -> StaffContext | None:
    ws = staff_sessions(request).load(db, request)
    if ws is None or ws.auth_level != AuthLevel.MFA or ws.subject_id is None:
        return None
    staff = db.get(Staff, ws.subject_id)
    if staff is None or not staff.active:
        return None
    return StaffContext(ws, staff, permissions(staff.role_set))


def require(perm: Perm, *more: Perm) -> Callable[..., Coroutine[Any, Any, StaffContext]]:
    """Authenticated staff (password + second factor) holding ``perm`` (or any of ``more``);
    CSRF on unsafe methods."""
    perms = (perm, *more)

    async def dependency(
        request: Request, db: Annotated[Session, Depends(get_db, scope="function")]
    ) -> StaffContext:
        submitted = await _form_csrf(request)

        def check() -> StaffContext:
            ctx = load_staff(request, db)
            if ctx is None:
                if request.method in SAFE_METHODS:
                    raise LoginRequired
                raise HTTPException(status_code=403)
            check_csrf(request, ctx.session, submitted, request.app.state.settings.staff_origin)
            if not any(ctx.can(p) for p in perms):
                raise HTTPException(status_code=403)
            return ctx

        return await run_in_threadpool(check)

    setattr(dependency, POLICY_MARK, "staff:" + "|".join(perms))
    return dependency


def public(
    *, session_csrf: bool = False, sessions_attr: str = "sessions"
) -> Callable[..., Coroutine[Any, Any, WebSession | None]]:
    """No authentication.

    Plain: read-only (unsafe methods refused) and no database access, e.g. ``/healthz``.
    With ``session_csrf``: unsafe methods need the pre-login session's CSRF token (login
    forms); the loaded session, if any, is returned.
    """
    if not session_csrf:

        async def readonly(request: Request) -> WebSession | None:
            if request.method not in SAFE_METHODS:
                raise HTTPException(status_code=403)
            return None

        setattr(readonly, POLICY_MARK, "public")
        return readonly

    async def dependency(
        request: Request, db: Annotated[Session, Depends(get_db, scope="function")]
    ) -> WebSession | None:
        submitted = await _form_csrf(request)

        def check() -> WebSession | None:
            sessions: Sessions = getattr(request.app.state, sessions_attr)
            ws = sessions.load(db, request)
            check_csrf(request, ws, submitted, own_origin(request))
            return ws

        return await run_in_threadpool(check)

    setattr(dependency, POLICY_MARK, "public+csrf")
    return dependency


@dataclass(frozen=True, slots=True)
class RequesterContext:
    session: WebSession
    requester: Requester


def load_requester(request: Request, db: Session) -> RequesterContext | None:
    ws = staff_sessions(request).load(db, request)
    if ws is None or ws.kind != "requester" or ws.auth_level != AuthLevel.MFA or ws.subject_id is None:
        return None
    requester = db.get(Requester, ws.subject_id)
    if requester is None or not requester.active:
        return None
    return RequesterContext(ws, requester)


class RequesterLoginRequired(Exception):
    """Turned into a redirect to the requester login page."""


def requester() -> Callable[..., Coroutine[Any, Any, RequesterContext]]:
    """Authenticated requester (password + second factor); CSRF on unsafe methods.

    What the requester may see is decided per patient and study by ``access.policy``.
    """

    async def dependency(
        request: Request, db: Annotated[Session, Depends(get_db, scope="function")]
    ) -> RequesterContext:
        submitted = await _form_csrf(request)

        def check() -> RequesterContext:
            ctx = load_requester(request, db)
            if ctx is None:
                if request.method in SAFE_METHODS:
                    raise RequesterLoginRequired
                raise HTTPException(status_code=403)
            check_csrf(request, ctx.session, submitted, own_origin(request))
            return ctx

        return await run_in_threadpool(check)

    setattr(dependency, POLICY_MARK, "requester")
    return dependency


@dataclass(frozen=True, slots=True)
class ProviderContext:
    session: WebSession
    user: ProviderUser


class ProviderLoginRequired(Exception):
    """Turned into a redirect to the provider sign-in page."""


def load_provider(request: Request, db: Session) -> ProviderContext | None:
    sessions: Sessions | None = getattr(request.app.state, "provider_sessions", None)
    ws = sessions.load(db, request) if sessions is not None else None
    if ws is None or ws.kind != "provider" or ws.auth_level != AuthLevel.MFA or ws.subject_id is None:
        return None
    user = db.get(ProviderUser, ws.subject_id)
    if user is None or not user.usable:
        return None
    return ProviderContext(ws, user)


def provider() -> Callable[..., Coroutine[Any, Any, ProviderContext]]:
    """Signed-in user of a registered provider (password + TOTP); CSRF on unsafe methods.
    A provider sees only what its own institution uploaded."""

    async def dependency(
        request: Request, db: Annotated[Session, Depends(get_db, scope="function")]
    ) -> ProviderContext:
        submitted = await _form_csrf(request)

        def check() -> ProviderContext:
            ctx = load_provider(request, db)
            if ctx is None:
                if request.method in SAFE_METHODS:
                    raise ProviderLoginRequired
                raise HTTPException(status_code=403)
            check_csrf(request, ctx.session, submitted, own_origin(request))
            return ctx

        return await run_in_threadpool(check)

    setattr(dependency, POLICY_MARK, "provider")
    return dependency


MTLS_VERIFY_HEADER = "x-client-verify"  # set by nginx from $ssl_client_verify, never by clients
MTLS_FINGERPRINT_HEADER = "x-client-fingerprint"
_REMOTE_USER = re.compile(r'(?:^|[;,\s])remote_user="((?:[^"\\]|\\.)*)"', re.IGNORECASE)


def verified_client_cn(headers: Mapping[str, str]) -> str:
    """Common name of the client certificate lighttpd verified: ``Forwarded: remote_user="..."``.
    The web server removes any ``Forwarded`` header the client sent and adds its own, so the
    last element is the web server's (deploy/lighttpd/airlock-portal.conf)."""
    found = _REMOTE_USER.findall(headers.get("forwarded", ""))
    return found[-1].replace('\\"', '"').replace("\\\\", "\\") if found else ""


def _bridge_keys(request: Request) -> dict[str, bytes]:
    keys: dict[str, bytes] | None = getattr(request.app.state, "bridge_keys", None)
    if keys is None:
        import base64

        settings = request.app.state.settings
        keys = {k: base64.b64decode(v.get_secret_value()) for k, v in settings.bridge_hmac_keys.items()}
        request.app.state.bridge_keys = keys
    return keys


def bridge() -> Callable[..., Coroutine[Any, Any, str]]:
    """The internal bridge (ARCHITECTURE § 3): mutual TLS verified by nginx, then an HMAC
    signature over the request with a single-use nonce. Returns the key id used.

    Every failure is the same bare 401; the reason goes to the log only.
    """

    async def dependency(request: Request) -> str:
        body = await request.body()
        request.state.bridge_body = body  # for synchronous upload routes
        path = request.url.path + (f"?{request.url.query}" if request.url.query else "")

        def check() -> str:
            settings = request.app.state.settings
            try:
                if request.headers.get(MTLS_VERIFY_HEADER) != "SUCCESS":
                    raise SignatureError("no verified client certificate")
                pins = {f.lower().replace(":", "") for f in settings.bridge_client_fingerprints}
                presented = request.headers.get(MTLS_FINGERPRINT_HEADER, "").lower().replace(":", "")
                if pins and presented not in pins:
                    raise SignatureError("client certificate not pinned")
                if (
                    settings.bridge_client_cns
                    and verified_client_cn(request.headers) not in settings.bridge_client_cns
                ):
                    raise SignatureError("client certificate name not accepted")
                key_id, nonce = verify(request.headers, request.method, path, body, _bridge_keys(request))
                _use_nonce(request, nonce)
            except SignatureError as exc:
                log.warning("bridge request refused: %s", exc.reason)
                raise HTTPException(status_code=401) from exc
            return key_id

        return await run_in_threadpool(check)

    setattr(dependency, POLICY_MARK, "bridge")
    return dependency


def _use_nonce(request: Request, nonce: str) -> None:
    """Record the nonce in its own transaction, so a replay is refused even when the
    original request failed and rolled back."""
    from sqlalchemy.exc import IntegrityError

    from airlock.portal.models import BridgeNonce

    with request.app.state.db() as db:
        try:
            db.add(BridgeNonce(nonce=nonce))
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise SignatureError("nonce replayed") from exc


def route_policy(route: APIRoute) -> list[str]:
    return [
        getattr(dep.call, POLICY_MARK)
        for dep in route.dependant.dependencies
        if hasattr(dep.call, POLICY_MARK)
    ]


def iter_api_routes(routes: Iterable[BaseRoute], prefix: str = "") -> Iterator[tuple[str, APIRoute]]:
    """Every endpoint with its full path, including routes of included routers.

    FastAPI ≥ 0.13x wraps ``include_router`` in an internal route object that holds the
    original router; it is walked here by duck typing. Router-level dependencies are
    refused: a policy must be visible on the route itself.
    """
    for route in routes:
        if isinstance(route, APIRoute):
            yield prefix + route.path, route
            continue
        included = getattr(route, "original_router", None)
        if included is not None:
            context = getattr(route, "include_context", None)
            if getattr(context, "dependencies", None):
                raise RuntimeError("router-level dependencies are not allowed; declare the policy per route")
            yield from iter_api_routes(included.routes, prefix + str(getattr(context, "prefix", "") or ""))
        elif (
            isinstance(route, Route) and not isinstance(route, Mount) and route.name not in _FRAMEWORK_ROUTES
        ):
            # A plain Starlette route bypasses dependency injection and so every policy.
            raise RuntimeError(f"plain route {route.path} has no access policy")


_FRAMEWORK_ROUTES = frozenset({"openapi", "swagger_ui_html", "swagger_ui_redirect", "redoc_html"})


def assert_every_route_has_policy(app: FastAPI) -> None:
    count = 0
    for path, route in iter_api_routes(app.routes):
        marks = route_policy(route)
        if len(marks) != 1:
            raise RuntimeError(f"route {path} declares {len(marks)} access policies; exactly one needed")
        count += 1
    if count == 0 and app.router.routes and any(getattr(r, "original_router", None) for r in app.routes):
        raise RuntimeError("no routes found to check; FastAPI internals changed")
