"""Jinja2 rendering: autoescaped, translated, with cache-busted asset URLs."""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, pass_context, select_autoescape
from jinja2.runtime import Context
from starlette.requests import Request
from starlette.responses import HTMLResponse

from airlock.portal.access.permissions import Perm
from airlock.portal.form_errors import error_field
from airlock.portal.i18n import current_locale, gettext, overrides
from airlock.portal.languages import ActiveLocales, StaffLocales, direction_of, name_of

PORTAL_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = PORTAL_DIR / "templates"
STATIC_DIR = PORTAL_DIR / "static"
STATIC_PREFIX = "/static/"


@lru_cache(maxsize=256)
def asset(path: str) -> str:
    """URL of a static file with a content hash, so it can be cached for a year."""
    file = (STATIC_DIR / path).resolve()
    if not file.is_relative_to(STATIC_DIR) or not file.is_file():
        raise ValueError(f"unknown asset: {path}")
    digest = hashlib.sha256(file.read_bytes()).hexdigest()[:10]
    return f"{STATIC_PREFIX}{path}?v={digest}"


@lru_cache(maxsize=8)
def _zone(name: str) -> ZoneInfo:
    return ZoneInfo(name)


@pass_context
def local_time(context: Context, value: datetime | date | None) -> str:
    """UTC timestamp → hospital-local ``YYYY-MM-DD HH:MM``; dates unchanged."""
    if value is None:
        return "—"
    if isinstance(value, datetime):
        return value.astimezone(_zone(context.get("tz", "Europe/Bucharest"))).strftime("%Y-%m-%d %H:%M")
    return value.isoformat()


def _environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(default=True, default_for_string=True),
        trim_blocks=True,
        lstrip_blocks=True,
        auto_reload=False,
    )
    env.globals.update(
        _=gettext,
        asset=asset,
        locales=ActiveLocales(),
        staff_locales=StaffLocales(),
        lang_name=name_of,
        Perm=Perm,
        error_field=error_field,
    )
    env.filters["local"] = local_time
    return env


ENV = _environment()


def render(request: Request, template: str, status_code: int = 200, **context: Any) -> HTMLResponse:
    locale: str = request.scope.get("state", {}).get("locale", "en")
    token = current_locale.set(locale)
    names = getattr(request.app.state, "settings", None)
    wording = {
        key: text
        for key, field in (
            ("site.institution", "institution_name"),
            ("site.institution_short", "institution_short"),
        )
        if (text := (getattr(names, field, None) or {}).get(locale))
    }
    over = overrides.set(wording)
    try:
        html = ENV.get_template(template).render(
            request=request,
            locale=locale,
            dir=direction_of(locale),
            tz=getattr(getattr(request.app.state, "settings", None), "timezone", "Europe/Bucharest"),
            path=lambda name, **params: str(request.app.url_path_for(name, **params)),
            **context,
        )
    finally:
        overrides.reset(over)
        current_locale.reset(token)
    return HTMLResponse(html, status_code=status_code)
