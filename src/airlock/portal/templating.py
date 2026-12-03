"""Jinja2 rendering: autoescaped, translated, with cache-busted asset URLs."""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.requests import Request
from starlette.responses import HTMLResponse

from airlock.config import LOCALES
from airlock.portal.i18n import current_locale, gettext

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


def _environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(default=True, default_for_string=True),
        trim_blocks=True,
        lstrip_blocks=True,
        auto_reload=False,
    )
    env.globals.update(_=gettext, asset=asset, locales=LOCALES)
    return env


ENV = _environment()


def render(request: Request, template: str, status_code: int = 200, **context: Any) -> HTMLResponse:
    locale: str = request.scope.get("state", {}).get("locale", "ro")
    token = current_locale.set(locale)
    try:
        html = ENV.get_template(template).render(
            request=request,
            locale=locale,
            path=lambda name, **params: str(request.app.url_path_for(name, **params)),
            **context,
        )
    finally:
        current_locale.reset(token)
    return HTMLResponse(html, status_code=status_code)
