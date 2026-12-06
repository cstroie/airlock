"""Tools for translators (M18): ``airlock-admin lang-template`` and ``lang-check``.

A translator works in the repository: writes the template for a language, translates it, and
the check (which CI runs on every pack) says what is wrong before anything reaches a user.
"""

from __future__ import annotations

import io
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from babel.messages.catalog import Catalog, Message
from babel.messages.pofile import PoFileError, read_po, write_po

from airlock.portal import languages
from airlock.portal.languages import LOCALE_DIR, SOURCE, PackError

PLACEHOLDER = re.compile(r"%\((\w+)\)s")

# What each family of keys is, for the translator (a context comment on every message).
CONTEXT = {
    "notify": "Email or SMS to a parent or doctor: short, no patient name, no diagnosis, no modality",
    "staff": "Staff site (hospital employees)",
    "settings": "Administrator settings page",
    "admin": "Administrator page",
    "me": "Staff member's own account page",
    "release": "Page opened by an outside party that received images from the hospital",
    "share": "Parent shares a result with a doctor; the doctor's page",
    "upload": "Upload of external images by a parent or a provider",
    "request": "A parent's request for images and its page",
    "visits": "A parent's list of visits and studies",
    "login": "Sign-in page",
    "register": "Account creation",
    "recover": "Account recovery",
    "history": "Who opened the patient's data",
    "preview": "Reduced preview of images; not for diagnosis",
    "a11y": "Screen-reader text; not visible",
    "ph": "Placeholder text inside an input",
    "role": "Name of a staff role",
}


def source_catalog() -> Mapping[str, str]:
    from airlock.portal.i18n import catalog

    return catalog(SOURCE)


def placeholders(text: str) -> set[str]:
    return set(PLACEHOLDER.findall(text))


def template(code: str | None = None) -> str:
    """The full template: every key in English order, with the English reference text and a
    context comment; with ``code``, that pack's translations are kept and the rest left empty."""
    english = source_catalog()
    own: Mapping[str, str] = {}
    if code is not None:
        from airlock.portal.i18n import catalog

        own = catalog(code) if (LOCALE_DIR / code / "messages.po").is_file() else {}
    cat = Catalog(
        locale=code or SOURCE,
        project="Airlock",
        version="",
        msgid_bugs_address="",
        last_translator="",
        language_team="",
        creation_date=None,
        revision_date=None,
        fuzzy=False,
        charset="utf-8",
    )
    cat.header_comment = (
        f"# Airlock Imaging Exchange: language pack {code or '<code>'}.\n"
        "# Message ids are keys. Translate every msgstr; keep %(name)s placeholders exactly as they are."
    )
    for key, text in english.items():
        notes = [f"EN: {text}"]
        prefix = key.split(".", 1)[0]
        notes.append(f"Context: {CONTEXT.get(prefix, 'Interface text (' + prefix + ')')}")
        if found := sorted(placeholders(text)):
            notes.append("Keep: " + ", ".join(f"%({n})s" for n in found))
        cat.add(key, string=own.get(key, ""), auto_comments=notes)
    out = io.BytesIO()
    write_po(out, cat, width=0, no_location=True, include_previous=False)
    return out.getvalue().decode("utf-8")


@dataclass(slots=True)
class Report:
    code: str
    total: int = 0
    translated: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def percent(self) -> int:
        return round(100 * self.translated / self.total) if self.total else 0

    @property
    def ok(self) -> bool:
        return not self.errors


def check(code: str) -> Report:
    """Validate one pack: metadata, syntax, unknown keys, placeholders, formatting, completeness."""
    report = Report(code)
    folder = LOCALE_DIR / code
    try:
        languages.load_pack(folder)
    except PackError as exc:
        report.errors.append(str(exc))
        return report
    try:
        with (folder / "messages.po").open("rb") as f:
            cat = read_po(f, locale=code, abort_invalid=True)
    except (PoFileError, ValueError, UnicodeDecodeError) as exc:
        report.errors.append(f"messages.po: cannot be read ({exc})")
        return report
    english = source_catalog()
    report.total = len(english)
    seen: set[str] = set()
    for m in cat:
        if not isinstance(m, Message) or not m.id:
            continue
        key = str(m.id)
        if isinstance(m.string, (list, tuple)):
            report.errors.append(f"{key}: plural forms are not used")
            continue
        text = str(m.string)
        if key in seen:
            report.errors.append(f"{key}: defined twice")
        seen.add(key)
        if key not in english:
            report.errors.append(f"{key}: unknown key (not in English)")
            continue
        if not text:
            continue
        if placeholders(text) != placeholders(english[key]):
            report.errors.append(
                f"{key}: placeholders {sorted(placeholders(text))} differ from English "
                f"{sorted(placeholders(english[key]))}"
            )
            continue
        try:
            text % dict.fromkeys(placeholders(text), "x")
        except (ValueError, TypeError, KeyError):
            report.errors.append(f"{key}: a stray % sign (write %% for a literal one)")
            continue
        report.translated += 1
    return report


def check_all() -> list[Report]:
    codes = sorted(p.name for p in LOCALE_DIR.iterdir() if p.is_dir() and re.fullmatch(r"[a-z]{2}", p.name))
    return [check(c) for c in codes]


def completeness(code: str) -> tuple[int, int]:
    """(translated, total) for the Languages page: cheap, from the loaded catalogs."""
    from airlock.portal.i18n import catalog

    english = source_catalog()
    own = catalog(code)
    return sum(1 for k in english if own.get(k)), len(english)


def write_template(path: Path, code: str | None) -> None:
    path.write_text(template(code), encoding="utf-8")
