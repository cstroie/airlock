"""M7a: provider registry on the staff site and provider sign-in on the public site
(one-time password, forced change, TOTP enrolment, replay, disabled institution, reset)."""

from __future__ import annotations

import re
from collections.abc import Callable

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal.models import ProviderInstitution, ProviderUser, Role
from airlock.portal.services import staff_accounts
from tests.portal.staff_support import Clock, csrf_of, login, make_staff

NEW_PASSWORD = "a long provider passphrase 2026"


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def _issued(html: str) -> str:
    match = re.search(r'<p class="pt-code">([^<]+)</p>', html)
    assert match, html
    return match.group(1)


def _sign_in(client: TestClient, username: str, password: str) -> object:
    page = client.get("/provider/login")
    assert page.status_code == 200
    return client.post(
        "/provider/login",
        data={"csrf": csrf_of(page.text), "username": username, "password": password},
        follow_redirects=False,
    )


def _first_sign_in(client: TestClient, username: str, temporary: str, clock: Clock) -> str:
    r = _sign_in(client, username, temporary)
    assert r.status_code == 303 and r.headers["location"].endswith("/provider/login/password")  # type: ignore[attr-defined]
    page = client.get("/provider/login/password")
    r = client.post(
        "/provider/login/password",
        data={"csrf": csrf_of(page.text), "password": NEW_PASSWORD, "confirm": NEW_PASSWORD},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/provider/login/totp/enrol")
    page = client.get("/provider/login/totp/enrol")
    secret = re.search(r'class="secret">([A-Z2-7 ]+)<', page.text)
    sealed = re.search(r'name="sealed" value="([^"]+)"', page.text)
    assert secret and sealed
    value = secret.group(1).replace(" ", "")
    r = client.post(
        "/provider/login/totp/enrol",
        data={"csrf": csrf_of(page.text), "sealed": sealed.group(1), "code": clock.code(value)},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"].endswith("/provider")
    return value


def test_registry_and_provider_sign_in(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _s, secret = make_staff(db_factory, "padmin", [Role.PROVIDER_ADMIN])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "padmin", secret, clock)
    assert "/providers" in staff.get("/").text

    r = staff.post("/providers", data={"csrf": csrf, "name": "x"})
    assert r.status_code == 400
    r = staff.post(
        "/providers",
        data={
            "csrf": csrf,
            "name": "Centrul Imagistic Nord",
            "code": "RO12345678",
            "email": "contact@cin.example",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    inst_path = r.headers["location"].removeprefix("http://testserver")
    assert staff.post("/providers", data={"csrf": csrf, "name": "Dup", "code": "12345678"}).status_code == 400

    r = staff.post(
        f"{inst_path}/users",
        data={"csrf": csrf, "username": "Dr.Pop@CIN.example", "display_name": "Dr. Ion Pop"},
    )
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    temporary = _issued(r.text)
    assert "dr.pop@cin.example" in staff.get(inst_path).text
    assert temporary not in staff.get(inst_path).text  # shown once

    public = make_client()
    assert public.get("/provider", follow_redirects=False).headers["location"].endswith("/provider/login")
    assert _sign_in(public, "dr.pop@cin.example", "wrong password").status_code == 401  # type: ignore[attr-defined]
    totp_secret = _first_sign_in(public, "dr.pop@cin.example", temporary, clock)
    home = public.get("/provider")
    assert home.status_code == 200 and "Centrul Imagistic Nord" in home.text
    assert public.get("/").status_code == 200  # the parents' site still works beside it
    with db_factory() as db:
        user = db.scalars(select(ProviderUser)).one()
        assert user.last_login_at is not None
        assert user.totp_secret_enc is not None and not user.must_change_password

    # sign out, then a normal sign-in: password, then TOTP (a used code is refused)
    r = public.post("/provider/logout", data={"csrf": csrf_of(home.text)}, follow_redirects=False)
    assert r.status_code == 303
    assert public.get("/provider", follow_redirects=False).status_code == 303
    r = _sign_in(public, "dr.pop@cin.example", NEW_PASSWORD)
    assert r.headers["location"].endswith("/provider/login/totp")  # type: ignore[attr-defined]
    page = public.get("/provider/login/totp")
    used = pyotp.TOTP(totp_secret).at(clock.now)
    assert (
        public.post("/provider/login/totp", data={"csrf": csrf_of(page.text), "code": used}).status_code
        == 401
    )
    r = public.post(
        "/provider/login/totp",
        data={"csrf": csrf_of(page.text), "code": clock.code(totp_secret)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert public.get("/provider").status_code == 200

    # disabling the institution ends access at the next request
    with db_factory() as db:
        inst = db.scalars(select(ProviderInstitution)).one()
    r = staff.post(f"/providers/{inst.id}/active", data={"csrf": csrf, "active": "0"}, follow_redirects=False)
    assert r.status_code == 303
    assert public.get("/provider", follow_redirects=False).status_code == 303
    assert _sign_in(make_client(), "dr.pop@cin.example", NEW_PASSWORD).status_code == 401  # type: ignore[attr-defined]
    staff.post(f"/providers/{inst.id}/active", data={"csrf": csrf, "active": "1"})

    # reset: new one-time password and a new enrolment
    with db_factory() as db:
        user = db.scalars(select(ProviderUser)).one()
    r = staff.post(f"/provider-users/{user.id}/reset", data={"csrf": csrf})
    again = make_client()
    _first_sign_in(again, "dr.pop@cin.example", _issued(r.text), clock)


def test_provider_admin_only(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _s, secret = make_staff(db_factory, "rad", [Role.RADIOLOGY])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "rad", secret, clock)
    assert staff.get("/providers").status_code == 403
    assert staff.post("/providers", data={"csrf": csrf, "name": "Clinica"}).status_code == 403
    # provider routes exist only on the public site, staff routes only on the staff site
    assert make_client().get("/providers").status_code == 404
    assert staff.get("/provider/login").status_code == 404


def test_provider_upload_flow_and_isolation(
    make_client: Callable[..., TestClient],
    db_factory: sessionmaker[Session],
    clock: Clock,
    settings: PortalSettings,
) -> None:
    from tests.portal.test_uploads import DICOM, _send

    _s, secret = make_staff(db_factory, "padmin", [Role.PROVIDER_ADMIN])
    staff = make_client(vhost=Vhost.STAFF)
    csrf = login(staff, "padmin", secret, clock)
    temps = {}
    for name in ("Clinica Unu", "Clinica Doi"):
        r = staff.post("/providers", data={"csrf": csrf, "name": name}, follow_redirects=False)
        inst = r.headers["location"].removeprefix("http://testserver")
        user = f"dr@{name.split()[1].lower()}.example"
        r = staff.post(f"{inst}/users", data={"csrf": csrf, "username": user, "display_name": "Dr. Test"})
        temps[user] = _issued(r.text)

    one, two = make_client(), make_client()
    _first_sign_in(one, "dr@unu.example", temps["dr@unu.example"], clock)
    _first_sign_in(two, "dr@doi.example", temps["dr@doi.example"], clock)
    home = one.get("/provider")
    c = csrf_of(home.text)
    form = {
        "csrf": c,
        "id_kind": "cnp",
        "id_value": "5160411400128",
        "family": "Pop",
        "given": "Ana",
        "birth": "2016-04-11",
    }
    assert one.post("/provider/uploads", data=form).status_code == 400  # bad check digit
    r = one.post("/provider/uploads", data=form | {"id_value": "5160411400129"}, follow_redirects=False)
    assert r.status_code == 303
    page = r.headers["location"].removeprefix("http://testserver")
    upload_id = page.rsplit("/", 1)[1]
    text = one.get(page).text
    assert "*********0129" in text and "5160411400129" not in text  # CNP not echoed back
    _send(one, f"/provider/uploads/{upload_id}/files", c, "IM0001", DICOM)
    r = one.post(f"/provider/uploads/{upload_id}/submit", data={"csrf": c}, follow_redirects=False)
    assert r.status_code == 303
    assert "upload_status" not in one.get("/provider").text and upload_id in one.get("/provider").text

    # another institution sees nothing of it and cannot write to it
    assert two.get(page).status_code == 404
    assert upload_id not in two.get("/provider").text
    h = {"tus-resumable": "1.0.0", "x-csrf-token": csrf_of(two.get("/provider").text)}
    assert (
        two.post(f"/provider/uploads/{upload_id}/files", headers=h | {"upload-length": "10"}).status_code
        == 404
    )
    # a parent's session is not a provider session
    assert make_client().get(page, follow_redirects=False).status_code == 303
