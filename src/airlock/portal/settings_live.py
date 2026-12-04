"""Applies the parameters changed in the portal to a running process (SPEC D98).

Each web process reads the ``setting`` table at most every :data:`REFRESH` seconds, on a request,
and swaps ``app.state.settings`` for the environment settings with the overrides applied. Code
reads ``request.app.state.settings`` per request, so it follows without a restart. A failed read
keeps what the process has.
"""

from __future__ import annotations

import logging
import time
from datetime import timedelta

from fastapi import FastAPI
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Receive, Scope, Send

from airlock.config import PortalSettings
from airlock.portal.services import app_settings
from airlock.portal.sessions import SessionPolicy, Sessions

log = logging.getLogger("airlock.portal.settings")


def session_policy(kind: str, settings: PortalSettings) -> SessionPolicy:
    idle = settings.staff_session_idle_minutes if kind == "staff" else settings.public_session_idle_minutes
    return SessionPolicy(
        kind,
        timedelta(minutes=idle),
        timedelta(hours=settings.session_absolute_hours),
        settings.cookie_secure,
    )


def refresh(app: FastAPI, *, force: bool = False) -> bool:
    """Read the table now when it is due (or forced); True when the settings changed."""
    state = app.state
    now = time.monotonic()
    if not force and now - getattr(state, "settings_checked", -1e9) < app_settings.REFRESH:
        return False
    state.settings_checked = now
    try:
        with state.db() as db:
            rows = app_settings.overrides(db)
    except Exception:
        log.exception("settings table unreadable; keeping the current settings")
        return False
    current: PortalSettings = state.settings
    base: PortalSettings = state.base_settings
    gone: set[str] = getattr(state, "settings_applied", set()) - set(rows)
    restored = current.model_copy(update={k: getattr(base, k) for k in gone})
    new = app_settings.effective(restored, rows)
    state.settings_applied = set(rows)
    if new == current:
        return False
    state.settings = new
    for attr, kind in (("sessions", None), ("provider_sessions", "provider")):
        sessions: Sessions | None = getattr(state, attr, None)
        if sessions is not None:
            sessions.policy = session_policy(kind or sessions.policy.kind, new)
    return True


class SettingsRefresh:
    def __init__(self, app: ASGIApp, fastapi: FastAPI) -> None:
        self.app = app
        self.fastapi = fastapi

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and (
            time.monotonic() - getattr(self.fastapi.state, "settings_checked", -1e9) >= app_settings.REFRESH
        ):
            await run_in_threadpool(refresh, self.fastapi)
        await self.app(scope, receive, send)
