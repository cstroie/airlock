"""Language packs (M18, SPEC D101).

A pack is a folder ``locale/<code>/`` with ``messages.po`` (message ids are keys) and
``pack.json`` (code, English and native name, direction, review status, default state).
English is built in: it is the source of the keys, the fallback for anything a pack lacks,
and always on. Every other pack is activated or deactivated by an administrator; the
active list and the default language live in the settings table (``languages_active``,
``language_default``).

The active list of the request being served is kept in a context variable set by the locale
middleware, so templates, negotiation and notifications read one source.
"""

from __future__ import annotations

import json
import re
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

LOCALE_DIR = Path(__file__).resolve().parent / "locale"
SOURCE = "en"  # the source of keys and the fallback
CODE_RE = re.compile(r"^[a-z]{2}$")  # two letters: the stored columns are String(2)
STATUSES = ("draft", "reviewed")


@dataclass(frozen=True, slots=True)
class Pack:
    code: str
    name_en: str
    name_native: str
    dir: str  # ltr | rtl
    status: str  # draft | reviewed
    default_active: bool
    staff: bool = False  # the staff interface is translated: offered in staff language pickers


class PackError(ValueError):
    pass


def load_pack(folder: Path) -> Pack:
    """Read and validate one pack's metadata; PackError says what is wrong."""
    try:
        raw = json.loads((folder / "pack.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PackError(f"{folder.name}: pack.json missing or not JSON") from exc
    if not isinstance(raw, dict):
        raise PackError(f"{folder.name}: pack.json must be an object")
    code = str(raw.get("code", ""))
    if code != folder.name or not CODE_RE.fullmatch(code):
        raise PackError(f"{folder.name}: code must equal the folder name (two lowercase letters)")
    names = [str(raw.get(k, "")).strip() for k in ("name_en", "name_native")]
    if not all(names) or any(len(n) > 40 or any(ord(c) < 32 for c in n) for n in names):
        raise PackError(f"{code}: name_en and name_native are required (at most 40 characters)")
    direction = str(raw.get("dir", "ltr"))
    if direction not in ("ltr", "rtl"):
        raise PackError(f"{code}: dir must be ltr or rtl")
    status = str(raw.get("status", "draft"))
    if status not in STATUSES:
        raise PackError(f"{code}: status must be draft or reviewed")
    if not (folder / "messages.po").is_file():
        raise PackError(f"{code}: messages.po missing")
    return Pack(
        code,
        names[0],
        names[1],
        direction,
        status,
        bool(raw.get("default_active", False)),
        bool(raw.get("staff", False)),
    )


@lru_cache
def packs() -> dict[str, Pack]:
    """Every pack on disk by code, English first. A pack that is broken is left out here and
    reported by ``airlock-admin lang-check``."""
    found: dict[str, Pack] = {}
    for folder in sorted(LOCALE_DIR.iterdir()):
        if folder.is_dir() and CODE_RE.fullmatch(folder.name):
            try:
                found[folder.name] = load_pack(folder)
            except PackError:
                continue
    if SOURCE not in found:
        raise PackError("the English pack is missing")
    return {SOURCE: found[SOURCE], **{c: p for c, p in found.items() if c != SOURCE}}


def default_active() -> tuple[str, ...]:
    """Packs on out of the box (English always; Ukrainian and others only after review)."""
    return tuple(c for c, p in packs().items() if p.default_active and c != SOURCE)


def normalise(codes: object) -> list[str]:
    """The stored list of optional packs: known, without English, in pack order."""
    wanted = {str(c) for c in codes} if isinstance(codes, (list, tuple, set)) else set()
    return [c for c in packs() if c != SOURCE and c in wanted]


def active_of(optional: object) -> tuple[str, ...]:
    """English plus the optional packs that are on."""
    return (SOURCE, *normalise(optional))


# Request-scoped: set by the locale middleware from the live settings. None outside a request.
active_languages: ContextVar[tuple[str, ...] | None] = ContextVar("active_languages", default=None)
default_language: ContextVar[str] = ContextVar("default_language", default=SOURCE)


def resolve(locale: str, active: tuple[str, ...] | None = None) -> str:
    """The locale to use for someone who chose ``locale``: theirs while active, else English."""
    current = active if active is not None else active_languages.get()
    if current is None:
        return locale if locale in packs() else SOURCE
    return locale if locale in current else SOURCE


class ActiveLocales:
    """Template global ``locales``: iterates the active codes of the current request."""

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(active_languages.get() or (SOURCE,))

    def __contains__(self, code: object) -> bool:
        return code in (active_languages.get() or (SOURCE,))


def name_of(code: str) -> str:
    pack = packs().get(code)
    return pack.name_native if pack else code


def direction_of(code: str) -> str:
    pack = packs().get(code)
    return pack.dir if pack else "ltr"


def selectable() -> tuple[str, ...]:
    """What someone may pick now: the active packs of this request (every pack outside one)."""
    return active_languages.get() or tuple(packs())


def staff_selectable() -> tuple[str, ...]:
    """Active packs that also translate the staff interface (English always)."""
    pk = packs()
    return tuple(c for c in selectable() if c == SOURCE or (c in pk and pk[c].staff))


class StaffLocales:
    """Template global ``staff_locales``: language choices for staff accounts."""

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(staff_selectable())
