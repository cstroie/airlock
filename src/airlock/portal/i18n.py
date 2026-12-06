"""Translations and locale selection.

Catalogs are gettext ``.po`` files, ``locale/<lang>/messages.po``; message ids are keys
(``home.title``). English is the source of the keys and the fallback: a key a pack lacks shows
the English text, never the bare key (M18). The ``.po`` files are read directly: no compile
step to forget on deployment.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from functools import lru_cache

from babel.messages.pofile import read_po

from airlock.portal import languages
from airlock.portal.languages import LOCALE_DIR, SOURCE

LOCALE_COOKIE = "lang"

current_locale: ContextVar[str] = ContextVar("current_locale", default=SOURCE)
# Wording an administrator changed in the portal (institution names), by message key.
overrides: ContextVar[Mapping[str, str] | None] = ContextVar("overrides", default=None)


@lru_cache
def catalog(locale: str) -> Mapping[str, str]:
    path = LOCALE_DIR / locale / "messages.po"
    with path.open("rb") as f:
        cat = read_po(f, locale=locale)
    return {str(m.id): str(m.string) for m in cat if m.id and m.string}


def gettext(key: str, **params: object) -> str:
    """Translate ``key`` in the current locale; English is the fallback, then the key itself."""
    text = (
        (overrides.get() or {}).get(key)
        or catalog(current_locale.get()).get(key)
        or catalog(SOURCE).get(key)
        or key
    )
    return text % params if params else text


def negotiate(
    query_lang: str | None,
    cookie_lang: str | None,
    accept_language: str | None,
    active: tuple[str, ...] | None = None,
    default: str = SOURCE,
) -> str:
    """``?lang=`` (then remembered in a cookie) → cookie → ``Accept-Language`` → the default
    language. Only active packs count; without an active list every pack on disk does."""
    allowed = active if active is not None else tuple(languages.packs())
    for candidate in (query_lang, cookie_lang):
        if candidate in allowed:
            return str(candidate)
    for lang, _q in _parse_accept_language(accept_language or ""):
        primary = lang.split("-", 1)[0].lower()
        if primary in allowed:
            return primary
    return default if default in allowed else SOURCE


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
