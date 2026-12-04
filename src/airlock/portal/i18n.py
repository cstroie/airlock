"""Translations and locale selection.

Catalogs are gettext ``.po`` files under ``locale/<lang>/LC_MESSAGES``; message ids are
keys (``home.title``), so a missing translation is visible instead of silently English.
The ``.po`` files are read directly: no compile step to forget on deployment.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path

from babel.messages.pofile import read_po

from airlock.config import DEFAULT_LOCALE, LOCALES

LOCALE_DIR = Path(__file__).resolve().parent / "locale"
LOCALE_COOKIE = "lang"

current_locale: ContextVar[str] = ContextVar("current_locale", default=DEFAULT_LOCALE)
# Wording an administrator changed in the portal (institution names), by message key.
overrides: ContextVar[Mapping[str, str] | None] = ContextVar("overrides", default=None)


@lru_cache
def catalog(locale: str) -> Mapping[str, str]:
    path = LOCALE_DIR / locale / "LC_MESSAGES" / "messages.po"
    with path.open("rb") as f:
        cat = read_po(f, locale=locale)
    return {str(m.id): str(m.string) for m in cat if m.id and m.string}


def gettext(key: str, **params: object) -> str:
    """Translate ``key`` in the current locale; Romanian is the fallback, then the key itself."""
    text = (
        (overrides.get() or {}).get(key)
        or catalog(current_locale.get()).get(key)
        or catalog(DEFAULT_LOCALE).get(key)
        or key
    )
    return text % params if params else text


def negotiate(query_lang: str | None, cookie_lang: str | None, accept_language: str | None) -> str:
    """``?lang=`` (then remembered in a cookie) → cookie → ``Accept-Language`` → Romanian."""
    for candidate in (query_lang, cookie_lang):
        if candidate in LOCALES:
            return candidate
    for lang, _q in _parse_accept_language(accept_language or ""):
        primary = lang.split("-", 1)[0].lower()
        if primary in LOCALES:
            return primary
    return DEFAULT_LOCALE


def _parse_accept_language(header: str) -> list[tuple[str, float]]:
    items: list[tuple[str, float]] = []
    for part in header.split(",")[:20]:  # bounded: the header is client-controlled
        lang, _, params = part.strip().partition(";")
        q = 1.0
        if params.strip().startswith("q="):
            try:
                q = float(params.strip()[2:])
            except ValueError:
                q = 0.0
        if lang and q > 0:
            items.append((lang, q))
    return sorted(items, key=lambda item: item[1], reverse=True)
