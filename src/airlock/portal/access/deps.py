"""Route guards. Every route declares exactly one policy dependency — :func:`require`
for staff permissions, or :func:`public` — and the app refuses to start otherwise
(:func:`assert_every_route_has_policy`). Unsafe methods are CSRF-checked here as well,
so no state-changing route can forget it.
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine, Iterable, Iterator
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
from airlock.portal.models import Role, Staff, WebSession
from airlock.portal.sessions import AuthLevel, Sessions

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


def require(perm: Perm) -> Callable[..., Coroutine[Any, Any, StaffContext]]:
    """Authenticated staff (password + second factor) holding ``perm``; CSRF on unsafe methods."""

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
            if not ctx.can(perm):
                raise HTTPException(status_code=403)
            return ctx

        return await run_in_threadpool(check)

    setattr(dependency, POLICY_MARK, f"staff:{perm}")
    return dependency


def public(*, session_csrf: bool = False) -> Callable[..., Coroutine[Any, Any, WebSession | None]]:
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
            sessions: Sessions = request.app.state.sessions
            ws = sessions.load(db, request)
            check_csrf(request, ws, submitted, request.app.state.settings.staff_origin)
            return ws

        return await run_in_threadpool(check)

    setattr(dependency, POLICY_MARK, "public+csrf")
    return dependency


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
