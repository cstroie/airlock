"""M15 (SPEC D98): parameters in the database, staff administration and My account."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal.models import AuditLog, Role, Setting, Staff, WebSession
from airlock.portal.services import app_settings, staff_accounts
from airlock.portal.services.errors import RuleViolation
from airlock.portal.settings_live import refresh
from airlock.shared.db import utcnow
from tests.portal.staff_support import PASSWORD, Clock, csrf_of, login, make_staff


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


class Desk:
    def __init__(self, client: TestClient, csrf: str) -> None:
        self.client, self.csrf = client, csrf

    def post(self, path: str, data: dict[str, object] | None = None, **kw: object) -> object:
        return self.client.post(path, data={"csrf": self.csrf, **(data or {})}, follow_redirects=False, **kw)  # type: ignore[arg-type]


@pytest.fixture
def admin(make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock) -> Desk:
    _s, secret = make_staff(db_factory, "root", [Role.ADMIN])
    client = make_client(vhost=Vhost.STAFF)
    return Desk(client, login(client, "root", secret, clock))


def _members(db_factory: sessionmaker[Session]) -> dict[str, Staff]:
    with db_factory() as db:
        return {s.username: s for s in db.scalars(select(Staff))}


# -- parameters ------------------------------------------------------------------------------------


def test_a_parameter_changes_in_the_database_and_applies_at_once(
    admin: Desk, db_factory: sessionmaker[Session]
) -> None:
    app = admin.client.app
    assert app.state.settings.pack_days == 7  # type: ignore[attr-defined]
    page = admin.client.get("/admin/settings")
    assert page.status_code == 200 and 'name="pack_days"' in page.text

    r = admin.post("/admin/settings/retention", _retention({"pack_days": "10"}))
    assert r.status_code == 303 and r.headers["location"].endswith("?saved=retention")  # type: ignore[attr-defined]
    with db_factory() as db:
        row = db.get(Setting, "pack_days")
        assert row is not None and row.value == 10 and row.updated_by == "root"
        assert db.get(Setting, "preview_days") is None  # only what differs from the default is stored
        entry = db.scalars(select(AuditLog).where(AuditLog.action == "settings.change")).one()
        assert entry.details == {"key": "pack_days", "to": 10, "default": False}
    assert app.state.settings.pack_days == 10  # type: ignore[attr-defined]  # this process follows at once

    r = admin.post("/admin/settings/retention", _retention({"pack_days": "7"}))  # back to the default
    assert r.status_code == 303  # type: ignore[attr-defined]
    with db_factory() as db:
        assert db.get(Setting, "pack_days") is None
    assert app.state.settings.pack_days == 7  # type: ignore[attr-defined]


def _retention(change: dict[str, str]) -> dict[str, str]:
    base = {
        "window_years": "5",
        "pack_days": "7",
        "pack_max_downloads": "3",
        "share_max_days": "30",
        "preview_days": "7",
        "ticket_valid_days": "30",
        "upload_keep_days": "7",
        "upload_link_days": "14",
        "upload_open_hours": "24",
    }
    return {**base, **change}


def test_values_are_checked_and_nothing_is_saved_when_one_is_wrong(
    admin: Desk, db_factory: sessionmaker[Session]
) -> None:
    for bad in ("0", "31", "x", "", "7.5", "-1"):
        r = admin.post("/admin/settings/retention", _retention({"pack_days": "5", "preview_days": bad}))
        assert r.status_code == 400, bad  # type: ignore[attr-defined]
        assert 'role="alert"' in r.text  # type: ignore[attr-defined]
    with db_factory() as db:
        assert db.scalars(select(Setting)).all() == []  # the valid pack_days was not kept either
    assert admin.post("/admin/settings/nonsense", {}).status_code == 404  # type: ignore[attr-defined]

    base = PortalSettings()
    for key, raw in (
        ("digest_recipients", "not-an-address"),
        ("digest_recipients", "a@b.ro\na@b.ro"),
        ("sms_allowed_prefixes", "0722"),
        ("sms_allowed_prefixes", ""),
        ("viewer_download_url", "http://insecure.example"),
        ("staff_session_idle_minutes", "600"),
    ):
        spec = app_settings.BY_KEY[key]
        with pytest.raises(RuleViolation):
            app_settings.parse(spec, raw)
    assert app_settings.parse(app_settings.BY_KEY["digest_recipients"], "a@b.ro, c@d.ro") == [
        "a@b.ro",
        "c@d.ro",
    ]
    assert base.pack_days == 7


def test_the_other_processes_pick_a_change_up_and_the_names_show(
    admin: Desk, db_factory: sessionmaker[Session], make_client: Callable[..., TestClient]
) -> None:
    other = make_client(vhost=Vhost.PUBLIC)
    other_app = other.app
    before = other.get("/login?lang=en").text
    assert "Children&#39;s Hospital" in before

    names = {f"institution_name.{loc}": f"Spital {loc}" for loc in ("ro", "en", "hu")}
    short = {f"institution_short.{loc}": "" for loc in ("ro", "en", "hu")}
    viewer = {"viewer_download_url": ""}
    assert admin.post("/admin/settings/institution", {**names, **short, **viewer}).status_code == 303  # type: ignore[attr-defined]
    assert "Spital en" in admin.client.get("/?lang=en").text  # the staff site, at once

    assert refresh(other_app, force=True)  # type: ignore[arg-type]  # the public site: within the refresh interval
    after = other.get("/login?lang=en").text
    assert "Spital en" in after and "Children&#39;s Hospital" not in after

    with db_factory.begin() as db:  # removing the row (default again) is followed too
        for row in db.scalars(select(Setting)):
            db.delete(row)
    assert refresh(other_app, force=True)  # type: ignore[arg-type]
    assert "Children&#39;s Hospital" in other.get("/login?lang=en").text


def test_session_lifetimes_follow_the_settings(admin: Desk, db_factory: sessionmaker[Session]) -> None:
    sessions = admin.client.app.state.sessions  # type: ignore[attr-defined]
    assert sessions.policy.idle == timedelta(minutes=30)
    row = {
        "public_session_idle_minutes": "15",
        "staff_session_idle_minutes": "20",
        "session_absolute_hours": "8",
        "reauth_minutes": "10",
        "otp_minutes": "10",
    }
    assert admin.post("/admin/settings/sessions", row).status_code == 303  # type: ignore[attr-defined]
    assert sessions.policy.idle == timedelta(minutes=20)


def test_only_administrators_reach_the_pages(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _s, secret = make_staff(db_factory, "desk", [Role.FRONT_DESK, Role.AUDITOR])
    client = make_client(vhost=Vhost.STAFF)
    login(client, "desk", secret, clock)
    for path in ("/admin/settings", "/admin/staff"):
        assert client.get(path).status_code == 403


# -- staff accounts --------------------------------------------------------------------------------


def test_create_an_account_and_sign_in_with_the_one_time_password(
    admin: Desk, db_factory: sessionmaker[Session], make_client: Callable[..., TestClient]
) -> None:
    r = admin.post("/admin/staff", {"username": "Ana.Pop", "display_name": "Ana Pop", "role": ["front_desk"]})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"  # type: ignore[attr-defined]
    password = re.search(r'class="secret">([0-9a-f-]+)<', r.text).group(1)  # type: ignore[attr-defined,union-attr]
    ana = _members(db_factory)["ana.pop"]
    assert ana.must_change_password and Role.FRONT_DESK in ana.role_set
    assert password not in ana.password_hash

    fresh = make_client(vhost=Vhost.STAFF)  # the new person: first sign-in leads to the password change
    page = fresh.get("/login")
    r2 = fresh.post(
        "/login",
        data={"csrf": csrf_of(page.text), "username": "ana.pop", "password": password},
        follow_redirects=False,
    )
    assert r2.status_code == 303 and r2.headers["location"].endswith("/login/password")

    for bad in (
        {"username": "Ana.Pop", "display_name": "Other One", "role": ["admin"]},  # taken
        {"username": "x y", "display_name": "Xavier Y", "role": ["admin"]},
        {"username": "nora", "display_name": "No", "role": ["admin"]},
        {"username": "nora", "display_name": "Nora Roles", "role": []},
        {"username": "nora", "display_name": "Nora Roles", "role": ["emperor"]},
    ):
        assert admin.post("/admin/staff", bad).status_code == 400, bad  # type: ignore[attr-defined]
    assert set(_members(db_factory)) == {"root", "ana.pop"}


def test_roles_reset_and_disable_end_the_persons_sessions(
    admin: Desk,
    db_factory: sessionmaker[Session],
    make_client: Callable[..., TestClient],
    clock: Clock,
) -> None:
    _s, secret = make_staff(db_factory, "ion", [Role.FRONT_DESK])
    ion = make_client(vhost=Vhost.STAFF)
    login(ion, "ion", secret, clock)
    ion_id = _members(db_factory)["ion"].id
    base = f"/admin/staff/{ion_id}"
    assert admin.client.get(base).status_code == 200

    r = admin.post(base + "/roles", {"role": ["radiology", "head"]})
    assert r.status_code == 303  # type: ignore[attr-defined]
    assert _members(db_factory)["ion"].role_set == {Role.RADIOLOGY, Role.HEAD}
    assert ion.get("/", follow_redirects=False).status_code in (
        303,
        401,
    )  # signed out: new rights at next login
    assert admin.post(base + "/roles", {"role": []}).status_code == 400  # type: ignore[attr-defined]

    r = admin.post(base + "/password")
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]  # type: ignore[attr-defined]
    assert _members(db_factory)["ion"].must_change_password

    assert admin.post(base + "/factor").status_code == 303  # type: ignore[attr-defined]
    assert _members(db_factory)["ion"].totp_secret_enc is None

    assert admin.post(base + "/active", {"active": "0"}).status_code == 303  # type: ignore[attr-defined]
    assert not _members(db_factory)["ion"].active
    assert admin.post(base + "/active", {"active": "1"}).status_code == 303  # type: ignore[attr-defined]
    assert admin.post(base + "/reviewed").status_code == 303  # type: ignore[attr-defined]
    assert admin.post(base + "/sessions").status_code == 303  # type: ignore[attr-defined]

    with db_factory() as db:
        actions = {a for a in db.scalars(select(AuditLog.action)) if a.startswith("staff.")}
        entry = db.scalars(select(AuditLog).where(AuditLog.action == "staff.roles")).one()
        assert entry.actor_type == "staff" and entry.actor_id == "root"
    assert {
        "staff.roles",
        "staff.password_reset",
        "staff.totp_reset",
        "staff.disable",
        "staff.enable",
        "staff.roles_reviewed",
    } <= actions


def test_nobody_edits_themselves_and_one_administrator_always_remains(
    admin: Desk, db_factory: sessionmaker[Session]
) -> None:
    me = _members(db_factory)["root"].id
    for tail, data in (
        ("/roles", {"role": ["admin", "head"]}),
        ("/password", {}),
        ("/factor", {}),
        ("/active", {"active": "0"}),
    ):
        assert admin.post(f"/admin/staff/{me}{tail}", data).status_code == 400, tail  # type: ignore[attr-defined]

    with db_factory.begin() as db:  # the service refuses too, whoever calls it (web or CLI)
        root = db.scalars(select(Staff).where(Staff.username == "root")).one()
        with pytest.raises(RuleViolation) as info:
            staff_accounts.set_active(db, root, False, actor="cli")
        assert info.value.code == "staff.last_admin"
        with pytest.raises(RuleViolation):
            staff_accounts.set_roles(db, root, [Role.HEAD], actor="cli")


def test_sensitive_actions_ask_for_the_password_again_after_a_while(
    admin: Desk, db_factory: sessionmaker[Session]
) -> None:
    with db_factory.begin() as db:
        for ws in db.scalars(select(WebSession)):
            ws.reauth_at = utcnow() - timedelta(hours=2)
    r = admin.post("/admin/settings/retention", _retention({"pack_days": "9"}))
    assert r.status_code == 303 and "/reauth?next=/admin/settings" in r.headers["location"]  # type: ignore[attr-defined]
    with db_factory() as db:
        assert db.get(Setting, "pack_days") is None  # nothing happened

    page = admin.client.get("/reauth?next=/admin/settings")
    assert page.status_code == 200
    wrong = admin.post("/reauth", {"password": "wrong password here", "next": "/admin/settings"})
    assert wrong.status_code == 401  # type: ignore[attr-defined]
    ok = admin.post("/reauth", {"password": PASSWORD, "next": "/admin/settings"})
    assert ok.status_code == 303 and ok.headers["location"] == "/admin/settings"  # type: ignore[attr-defined]
    assert admin.post("/admin/settings/retention", _retention({"pack_days": "9"})).status_code == 303  # type: ignore[attr-defined]
    for evil in ("//evil.example", "https://evil.example", "/\\evil"):
        r = admin.post("/reauth", {"password": PASSWORD, "next": evil})
        assert r.headers["location"] == "/me"  # type: ignore[attr-defined]


# -- my account --------------------------------------------------------------------------------------


@pytest.fixture
def me(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> tuple[Desk, str]:
    _s, secret = make_staff(db_factory, "mara", [Role.VERIFIER])
    client = make_client(vhost=Vhost.STAFF)
    return Desk(client, login(client, "mara", secret, clock)), secret


def test_my_account_page_and_profile(me: tuple[Desk, str], db_factory: sessionmaker[Session]) -> None:
    desk, _secret = me
    page = desk.client.get("/me?lang=en")
    assert page.status_code == 200 and "mara" in page.text and 'name="display_name"' in page.text
    r = desk.post("/me/profile", {"display_name": "Mara  Ionescu", "locale": "hu"})
    assert r.status_code == 303 and "lang=hu" in r.headers["set-cookie"]  # type: ignore[attr-defined]
    staff = _members(db_factory)["mara"]
    assert (staff.display_name, staff.locale) == ("Mara Ionescu", "hu")
    for bad in ({"display_name": "M", "locale": "ro"}, {"display_name": "Mara Ionescu", "locale": "xx"}):
        assert desk.post("/me/profile", bad).status_code == 400  # type: ignore[attr-defined]
    assert "Mara Ionescu" in desk.client.get("/").text  # the header shows the new name


def test_change_own_password_signs_the_other_sessions_out(
    me: tuple[Desk, str],
    db_factory: sessionmaker[Session],
    make_client: Callable[..., TestClient],
    clock: Clock,
) -> None:
    desk, secret = me
    other = make_client(vhost=Vhost.STAFF)
    login(other, "mara", secret, clock)
    new = "a much longer passphrase 2026"
    wrong = desk.post("/me/password", {"current": "not my password", "password": new, "confirm": new})
    assert wrong.status_code == 401  # type: ignore[attr-defined]
    mismatch = desk.post("/me/password", {"current": PASSWORD, "password": new, "confirm": new + "x"})
    assert mismatch.status_code == 400  # type: ignore[attr-defined]
    weak = desk.post("/me/password", {"current": PASSWORD, "password": "short", "confirm": "short"})
    assert weak.status_code == 400  # type: ignore[attr-defined]

    ok = desk.post("/me/password", {"current": PASSWORD, "password": new, "confirm": new})
    assert ok.status_code == 303  # type: ignore[attr-defined]
    assert desk.client.get("/me").status_code == 200  # this session stays
    assert other.get("/me", follow_redirects=False).status_code in (303, 401)  # the other does not
    with db_factory() as db:
        assert db.scalars(select(AuditLog).where(AuditLog.action == "staff.password_change")).one()


def test_replace_the_authenticator_app(
    me: tuple[Desk, str], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    desk, old_secret = me
    page = desk.client.get("/me/totp")
    assert page.status_code == 200 and 'class="enrol__qr"' in page.text
    sealed = re.search(r'name="sealed" value="([^"]+)"', page.text).group(1)  # type: ignore[union-attr]
    secret = "".join(re.search(r'class="secret">([^<]+)<', page.text).group(1).split())  # type: ignore[union-attr]
    assert secret != old_secret

    assert desk.post("/me/totp", {"sealed": sealed, "code": "000000"}).status_code == 400  # type: ignore[attr-defined]
    ok = desk.post("/me/totp", {"sealed": sealed, "code": clock.code(secret)})
    assert ok.status_code == 303  # type: ignore[attr-defined]
    assert desk.post("/me/totp", {"sealed": "garbage", "code": "123456"}).status_code == 403  # type: ignore[attr-defined]


def test_end_the_other_sessions(
    me: tuple[Desk, str], make_client: Callable[..., TestClient], clock: Clock
) -> None:
    desk, secret = me
    other = make_client(vhost=Vhost.STAFF)
    login(other, "mara", secret, clock)
    assert desk.client.get("/me").text.count('<td class="when">') >= 4  # two sessions listed
    assert desk.post("/me/sessions/end").status_code == 303  # type: ignore[attr-defined]
    assert other.get("/me", follow_redirects=False).status_code in (303, 401)
    assert desk.client.get("/me").status_code == 200
