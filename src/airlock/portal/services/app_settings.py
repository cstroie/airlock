"""Operational parameters kept in the database (SPEC D98).

The environment stays the source of defaults, of every secret, origin and path, and of anything that
widens what the network can reach. This module holds the closed list of parameters an administrator
may change from the staff site, each with a type and safe bounds. A row in ``setting`` overrides
the default of the same name; removing the row restores it.

A process reads the table at most every ``REFRESH`` seconds and applies it over the settings it
started with, so a change reaches the three web processes within a few seconds and never needs a
restart. Validation happens here, once, on the way in.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, languages
from airlock.portal.models import Setting
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow

REFRESH = 5.0  # seconds between two reads of the table in one process


class Kind(StrEnum):
    INT = "int"
    TEXT = "text"
    LIST = "list"  # one value per line or comma-separated
    LANGS = "langs"  # codes of optional language packs (M18)
    CODE = "code"  # one language code (M18)
    URL = "url"


@dataclass(frozen=True, slots=True)
class Spec:
    key: str  # a PortalSettings field, or institution_name / institution_short (one value per language)
    group: str
    kind: Kind
    low: int = 0
    high: int = 0
    unit: str = ""  # message key of the unit shown beside the value, '' for none
    localized: bool = False


GROUPS = ("institution", "retention", "limits", "sessions", "notices")
LANGUAGES_GROUP = "languages"  # its own page, not one of the parameter groups

SPECS: tuple[Spec, ...] = (
    Spec("institution_name", "institution", Kind.TEXT, 0, 120, localized=True),
    Spec("institution_short", "institution", Kind.TEXT, 0, 80, localized=True),
    Spec("viewer_download_url", "institution", Kind.URL, 0, 300),
    Spec("window_years", "retention", Kind.INT, 1, 10, "unit.years"),
    Spec("pack_days", "retention", Kind.INT, 1, 30, "unit.days"),
    Spec("pack_max_downloads", "retention", Kind.INT, 1, 20, "unit.times"),
    Spec("share_max_days", "retention", Kind.INT, 1, 90, "unit.days"),
    Spec("preview_days", "retention", Kind.INT, 1, 30, "unit.days"),
    Spec("ticket_valid_days", "retention", Kind.INT, 1, 90, "unit.days"),
    Spec("upload_keep_days", "retention", Kind.INT, 1, 30, "unit.days"),
    Spec("upload_link_days", "retention", Kind.INT, 1, 60, "unit.days"),
    Spec("upload_open_hours", "retention", Kind.INT, 1, 72, "unit.hours"),
    Spec("remote_review_days", "limits", Kind.INT, 1, 30, "unit.days"),
    Spec("max_studies_per_request", "limits", Kind.INT, 1, 100),
    Spec("max_open_requests", "limits", Kind.INT, 1, 20),
    Spec("max_requests_per_patient_day", "limits", Kind.INT, 1, 50),
    Spec("max_queued_packs", "limits", Kind.INT, 1, 500),
    Spec("sms_daily_budget", "limits", Kind.INT, 0, 10000, "unit.messages"),
    Spec("public_session_idle_minutes", "sessions", Kind.INT, 5, 60, "unit.minutes"),
    Spec("staff_session_idle_minutes", "sessions", Kind.INT, 5, 60, "unit.minutes"),
    Spec("session_absolute_hours", "sessions", Kind.INT, 1, 12, "unit.hours"),
    Spec("reauth_minutes", "sessions", Kind.INT, 1, 60, "unit.minutes"),
    Spec("otp_minutes", "sessions", Kind.INT, 3, 30, "unit.minutes"),
    Spec("digest_recipients", "notices", Kind.LIST, 0, 20),
    Spec("escalation_recipients", "notices", Kind.LIST, 0, 20),
    Spec("sms_allowed_prefixes", "notices", Kind.LIST, 1, 10),
    Spec("languages_active", LANGUAGES_GROUP, Kind.LANGS),
    Spec("language_default", LANGUAGES_GROUP, Kind.CODE),
)
BY_KEY = {s.key: s for s in SPECS}

_EMAIL = re.compile(r"^[^@\s,;<>]{1,64}@[^@\s,;<>]{1,255}\.[^@\s,;<>]{2,}$")
_PREFIX = re.compile(r"^\+[0-9]{1,6}$")


def field_names(spec: Spec) -> list[str]:
    """Form field names of a parameter: one per language for the localized ones."""
    return [f"{spec.key}.{loc}" for loc in languages.packs()] if spec.localized else [spec.key]


def parse(spec: Spec, raw: str) -> Any:
    """Typed value from a form string; RuleViolation('settings.invalid.<why>') when out of bounds."""
    text = raw.strip()
    if spec.kind is Kind.INT:
        if not re.fullmatch(r"[0-9]{1,9}", text):
            raise RuleViolation("settings.invalid.number")
        value = int(text)
        if not spec.low <= value <= spec.high:
            raise RuleViolation("settings.invalid.range")
        return value
    if spec.kind is Kind.URL:
        if text and not re.fullmatch(rf"https://[^\s<>\"']{{3,{spec.high}}}", text):
            raise RuleViolation("settings.invalid.url")
        return text
    if spec.kind is Kind.LANGS:
        items = [i.strip() for i in re.split(r"[\n,;\s]+", text) if i.strip()]
        if any(i not in languages.packs() for i in items):
            raise RuleViolation("settings.invalid.language")
        return languages.normalise(items)
    if spec.kind is Kind.CODE:
        if text not in languages.packs():
            raise RuleViolation("settings.invalid.language")
        return text
    if spec.kind is Kind.LIST:
        items = [i.strip() for i in re.split(r"[\n,;]+", text) if i.strip()]
        if len(items) > spec.high or len(set(items)) != len(items):
            raise RuleViolation("settings.invalid.list")
        check = _PREFIX if spec.key == "sms_allowed_prefixes" else _EMAIL
        if any(not check.match(i) for i in items) or len(items) < spec.low:
            raise RuleViolation("settings.invalid.list")
        return items
    if len(text) > spec.high or any(ord(c) < 32 for c in text):
        raise RuleViolation("settings.invalid.text")
    return text


def default_of(base: PortalSettings, spec: Spec) -> Any:
    """The environment default: a value, or for the localized names a dict by language."""
    if spec.localized:
        return dict(getattr(base, spec.key))
    return getattr(base, spec.key)


def display(spec: Spec, value: Any) -> str:
    """A value as the form shows it."""
    if spec.kind in (Kind.LIST, Kind.LANGS):
        return "\n".join(value)
    return "" if value is None else str(value)


def overrides(db: Session) -> dict[str, Setting]:
    return {row.key: row for row in db.scalars(select(Setting)) if row.key in BY_KEY}


def effective(base: PortalSettings, rows: dict[str, Setting]) -> PortalSettings:
    """``base`` with the stored overrides applied; unknown or invalid rows are ignored."""
    update: dict[str, Any] = {}
    for key, row in rows.items():
        spec = BY_KEY.get(key)
        if spec is None:
            continue
        try:
            update[key] = _typed(spec, row.value)
        except (RuleViolation, TypeError, ValueError):
            continue
    return base.model_copy(update=update)


def _typed(spec: Spec, value: Any) -> Any:
    if spec.localized:
        if not isinstance(value, dict):
            raise ValueError(spec.key)
        return {loc: parse(spec, str(value.get(loc, ""))) for loc in languages.packs() if value.get(loc)}
    if spec.kind in (Kind.LIST, Kind.LANGS):
        return parse(spec, "\n".join(value))
    return parse(spec, str(value))


def save(db: Session, base: PortalSettings, form: dict[str, str], group: str, *, actor: str) -> list[str]:
    """Apply one group's form. A value equal to the default removes the override.

    Returns the keys that changed. Nothing is written when any value is invalid.
    """
    rows = overrides(db)
    cleaned: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for spec in (s for s in SPECS if s.group == group):
        try:
            if spec.localized:
                value: Any = {
                    loc: parse(spec, form.get(f"{spec.key}.{loc}", "")) for loc in languages.packs()
                }
            else:
                value = parse(spec, form.get(spec.key, ""))
        except RuleViolation as exc:
            errors[spec.key] = exc.code
            continue
        cleaned[spec.key] = value
    if errors:
        key, code = next(iter(errors.items()))
        raise RuleViolation(code, field=key)
    changed: list[str] = []
    for key, value in cleaned.items():
        spec = BY_KEY[key]
        default = default_of(base, spec)
        if spec.localized:
            value = {loc: v for loc, v in value.items() if v}
            default = {loc: v for loc, v in default.items() if v}
        current = rows[key].value if key in rows else default
        if value == (current if not isinstance(current, dict) else {k: v for k, v in current.items() if v}):
            continue
        row = rows.get(key)
        if value == default:
            if row is not None:
                db.execute(delete(Setting).where(Setting.key == key))
        elif row is None:
            db.add(Setting(key=key, value=value, updated_by=actor, updated_at=utcnow()))
        else:
            row.value, row.updated_by, row.updated_at = value, actor, utcnow()
        changed.append(key)
        audit.record(
            db,
            actor_type="staff",
            actor_id=actor,
            action="settings.change",
            subject_type="setting",
            subject_id=key,
            details={"key": key, "to": _audit_value(value), "default": value == default},
        )
    db.flush()
    return changed


def _audit_value(value: Any) -> Any:
    return value if isinstance(value, (int, bool)) else str(value)[:200]
