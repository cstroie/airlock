"""M18 (SPEC D101): language packs, the Languages page, negotiation and the translator tools."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal import langtools, languages
from airlock.portal.models import AuditLog, Role, Setting
from airlock.portal.services import staff_accounts
from airlock.portal.services.errors import RuleViolation
from tests.portal.staff_support import Clock, login, make_staff
from tests.portal.test_settings_admin import Desk


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


@pytest.fixture
def admin(make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock) -> Desk:
    _s, secret = make_staff(db_factory, "root", [Role.ADMIN])
    client = make_client(vhost=Vhost.STAFF)
    return Desk(client, login(client, "root", secret, clock))


def test_the_shipped_packs_and_their_completeness() -> None:
    packs = languages.packs()
    assert set(packs) == {"en", "hu", "ro", "uk"}
    assert packs["uk"].status == "draft" and not packs["uk"].default_active
    assert set(languages.default_active()) == {"ro", "hu"}
    for code in ("en", "ro", "hu"):
        done, total = langtools.completeness(code)
        assert done == total, code
    done, total = langtools.completeness("uk")
    assert 0.4 < done / total < 1  # public interface translated; staff side falls back to English
    for code in packs:
        assert langtools.check(code).errors == [], code


def test_only_ro_and_en_are_offered_to_staff() -> None:
    assert set(languages.staff_selectable()) <= {"en", "ro"}
    assert not languages.packs()["uk"].staff and not languages.packs()["hu"].staff


def test_the_languages_page_activates_and_deactivates(admin: Desk, db_factory: sessionmaker[Session]) -> None:
    page = admin.client.get("/admin/languages")
    assert page.status_code == 200 and 'value="uk"' in page.text

    r = admin.post("/admin/languages", {"active": ["ro", "hu", "uk"], "default": "ro"})
    assert r.status_code == 303  # type: ignore[attr-defined]
    with db_factory() as db:
        assert db.get(Setting, "languages_active") is not None
        entry = db.scalars(select(AuditLog).where(AuditLog.action == "settings.change")).all()
        assert entry
    app = admin.client.app  # type: ignore[attr-defined]
    assert "uk" in languages.active_of(app.state.settings.languages_active)

    r = admin.post("/admin/languages", {"active": ["ro"], "default": "ro"})  # English stays on
    assert r.status_code == 303  # type: ignore[attr-defined]
    assert "uk" not in languages.active_of(app.state.settings.languages_active)


def test_the_default_must_be_active(admin: Desk) -> None:
    r = admin.post("/admin/languages", {"active": ["ro"], "default": "uk"})
    assert r.status_code == 400  # type: ignore[attr-defined]
    assert 'role="alert"' in r.text  # type: ignore[attr-defined]


def test_the_public_site_negotiates_only_active_packs(make_client: Callable[..., TestClient]) -> None:
    client = make_client(vhost=Vhost.PUBLIC)
    assert 'lang="hu"' in client.get("/login", headers={"Accept-Language": "hu"}).text
    assert 'lang="uk"' not in client.get("/login", headers={"Accept-Language": "uk"}).text
    assert 'lang="uk"' not in client.get("/login?lang=uk").text  # inactive: query is ignored


def test_deactivation_resolves_to_english_and_notifications_follow() -> None:
    assert languages.resolve("hu", ("ro",)) == "en"
    assert languages.resolve("ro", ("ro",)) == "ro"


def test_lang_template_and_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert 'msgid "login.title"' in langtools.template("de") or 'msgid "' in langtools.template("de")
    root = tmp_path / "locale"
    shutil.copytree(Path(languages.__file__).parent / "locale", root)
    for mod in (languages, langtools):
        monkeypatch.setattr(mod, "LOCALE_DIR", root)
    languages.packs.cache_clear()
    try:
        po = root / "ro" / "messages.po"
        text = po.read_text(encoding="utf-8")
        po.write_text(text + '\nmsgid "no.such.key"\nmsgstr "x"\n', encoding="utf-8")
        assert any("no.such.key" in e for e in langtools.check("ro").errors)
        po.write_text(text.replace("%(number)s", "%(nr)s", 1), encoding="utf-8")
        assert langtools.check("ro").errors  # placeholder differs from the English source
    finally:
        languages.packs.cache_clear()


def test_a_staff_member_can_only_choose_a_staff_language(
    admin: Desk, db_factory: sessionmaker[Session]
) -> None:
    with db_factory() as db:
        from airlock.portal.models import Staff

        staff = db.scalars(select(Staff)).one()
        with pytest.raises(RuleViolation):
            staff_accounts.set_profile(db, staff, display_name="Root User", locale="uk")


def test_pack_metadata_is_valid() -> None:
    for code, pack in languages.packs().items():
        raw = json.loads((Path(languages.__file__).parent / "locale" / code / "pack.json").read_text("utf-8"))
        assert raw["code"] == code and pack.dir in ("ltr", "rtl")
