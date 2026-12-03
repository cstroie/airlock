from __future__ import annotations

import re
from pathlib import Path

import pytest

from airlock.config import LOCALES
from airlock.portal.i18n import catalog, current_locale, gettext, negotiate
from airlock.portal.templating import TEMPLATE_DIR


def test_catalogs_have_the_same_keys() -> None:
    keys = {locale: set(catalog(locale)) for locale in LOCALES}
    assert keys["ro"] == keys["en"] == keys["hu"]


def test_every_template_key_is_translated() -> None:
    used: set[str] = set()
    for template in TEMPLATE_DIR.rglob("*.html"):
        used |= set(re.findall(r"_\('([\w.]+)'", template.read_text(encoding="utf-8")))
    assert used
    # A key ending in "." is a prefix completed from an enum: checked below.
    used = {k for k in used if not k.endswith(".")}
    for locale in LOCALES:
        assert not used - set(catalog(locale)), locale


def test_enum_labels_are_translated() -> None:
    from airlock.portal.models import GrantScope, GrantStatus, Relation, Role

    keys = {f"role.{r}" for r in Role} | {f"relation.{r}" for r in Relation}
    keys |= {f"scope.{s}" for s in GrantScope} | {f"grant_status.{s}" for s in GrantStatus}
    for locale in LOCALES:
        assert not keys - set(catalog(locale)), locale


def test_rule_violation_codes_shown_to_staff_are_translated() -> None:
    src = Path(__file__).resolve().parents[2] / "src" / "airlock" / "portal"
    codes: set[str] = set()
    for file in (src / "services").glob("*.py"):
        codes |= set(re.findall(r'RuleViolation\("([\w.]+)"\)', file.read_text(encoding="utf-8")))
    codes |= set(re.findall(r'"(password\.\w+)"', (src / "crypto.py").read_text(encoding="utf-8")))
    assert codes
    for locale in LOCALES:
        assert not codes - set(catalog(locale)), locale


def test_placeholders_match_across_locales() -> None:
    def placeholders(text: str) -> set[str]:
        return set(re.findall(r"%\((\w+)\)s", text))

    for key, ro in catalog("ro").items():
        for locale in ("en", "hu"):
            assert placeholders(catalog(locale)[key]) == placeholders(ro), (locale, key)


def test_gettext_formats_and_falls_back() -> None:
    token = current_locale.set("en")
    try:
        assert gettext("code.cell", n=2, total=12) == "Character 2 of 12"
        assert gettext("no.such.key") == "no.such.key"
    finally:
        current_locale.reset(token)


@pytest.mark.parametrize(
    ("query", "cookie", "header", "expected"),
    [
        ("hu", "en", "en", "hu"),
        (None, "en", "hu", "en"),
        ("xx", None, "hu-HU,en;q=0.5", "hu"),
        (None, None, "de;q=1, en;q=0.3, hu;q=0.6", "hu"),
        (None, None, "en;q=0", "ro"),
        (None, None, "garbage;q=abc", "ro"),
        (None, None, None, "ro"),
    ],
)
def test_negotiate(query: str | None, cookie: str | None, header: str | None, expected: str) -> None:
    assert negotiate(query, cookie, header) == expected
