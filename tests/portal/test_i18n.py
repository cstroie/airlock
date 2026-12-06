from __future__ import annotations

import re
from pathlib import Path

import pytest

from airlock.portal import languages
from airlock.portal.i18n import catalog, current_locale, gettext, negotiate
from airlock.portal.templating import TEMPLATE_DIR

# Packs that carry every key. Others (a draft being translated) may lack some: English shows (M18).
LOCALES = ("ro", "en", "hu")


def test_complete_catalogs_have_the_same_keys() -> None:
    keys = {locale: set(catalog(locale)) for locale in LOCALES}
    assert keys["ro"] == keys["en"] == keys["hu"]


def test_no_pack_has_keys_english_lacks() -> None:
    source = set(catalog("en"))
    for code in languages.packs():
        assert not set(catalog(code)) - source, code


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

    for key, en in catalog("en").items():
        for locale in languages.packs():
            if key in catalog(locale):
                assert placeholders(catalog(locale)[key]) == placeholders(en), (locale, key)


def test_gettext_formats_and_falls_back() -> None:
    token = current_locale.set("en")
    try:
        assert gettext("code.cell", n=2, total=12) == "Character 2 of 12"
        assert gettext("no.such.key") == "no.such.key"
    finally:
        current_locale.reset(token)


def test_a_missing_key_shows_the_english_text() -> None:
    token = current_locale.set("hu")
    try:
        english = catalog("en")["share.title"]
        assert gettext("share.title") != english  # translated
        assert gettext("no.such.key") == "no.such.key"
    finally:
        current_locale.reset(token)
    # a key a pack lacks falls back to English, never to the bare key
    lacking = next(c for c in languages.packs() if c not in ("en", "ro", "hu"))
    key = next(k for k in catalog("en") if k not in catalog(lacking))
    token = current_locale.set(lacking)
    try:
        assert gettext(key) == catalog("en")[key]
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
        ("uk", None, "uk", "ro"),  # an inactive pack is never negotiated
        (None, "uk", "uk-UA,uk;q=0.9", "ro"),
    ],
)
def test_negotiate(query: str | None, cookie: str | None, header: str | None, expected: str) -> None:
    assert negotiate(query, cookie, header, ("en", "ro", "hu"), "ro") == expected


def test_negotiate_with_an_active_pack_and_another_default() -> None:
    active = ("en", "ro", "hu", "uk")
    assert negotiate(None, None, "uk-UA,uk;q=0.9", active, "ro") == "uk"
    assert negotiate("uk", None, None, active, "ro") == "uk"
    assert negotiate(None, None, "de", active, "en") == "en"
    assert negotiate(None, None, None, ("en",), "ro") == "en"  # the default must be active


def test_resolve_moves_the_deactivated_to_english() -> None:
    assert languages.resolve("uk", ("en", "ro")) == "en"
    assert languages.resolve("ro", ("en", "ro")) == "ro"
    assert languages.normalise(["uk", "en", "xx", "ro"]) == ["ro", "uk"]
