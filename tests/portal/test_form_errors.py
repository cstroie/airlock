"""M11b: every error code linked to a field names a control on a page that shows errors."""

from __future__ import annotations

import re

from airlock.portal.form_errors import ERROR_FIELDS, error_field
from airlock.portal.i18n import gettext
from airlock.portal.templating import TEMPLATE_DIR


def _names_on_error_pages() -> set[str]:
    names: set[str] = set()
    for template in TEMPLATE_DIR.rglob("*.html"):
        text = template.read_text()
        if "error.html" in text:
            names |= set(re.findall(r'name="([a-z_]+(?:\[\])?)"', text))
    return names


def test_linked_fields_exist() -> None:
    missing = {code: name for code, name in ERROR_FIELDS.items() if name not in _names_on_error_pages()}
    assert not missing


def test_linked_codes_are_translated() -> None:
    assert all(gettext(code) != code for code in ERROR_FIELDS), [c for c in ERROR_FIELDS if gettext(c) == c]


def test_error_field() -> None:
    assert error_field("account.bad_email") == "email"
    assert error_field("login.invalid") is None
    assert error_field(None) is None
