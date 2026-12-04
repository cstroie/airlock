"""Route-by-role matrix: every staff route, every role, plus anonymous.

The expected outcome is derived from the route's single declared policy and ROLE_PERMS,
and checked against the running app. A new route is covered automatically; a route
without a policy stops the app from starting.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Vhost
from airlock.portal.access.deps import (
    assert_every_route_has_policy,
    iter_api_routes,
    public,
    require,
    route_policy,
)
from airlock.portal.access.permissions import ROLE_PERMS, Perm
from airlock.portal.models import Role
from airlock.portal.services import staff_accounts
from tests.portal.staff_support import Clock, login, make_staff

ANONYMOUS = "anonymous"


def _routes(app: FastAPI) -> list[tuple[str, str, str]]:
    """(method, concrete path, policy mark) for every route."""
    out = []
    for full_path, route in iter_api_routes(app.routes):
        path = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), full_path)
        (mark,) = route_policy(route)
        for method in sorted(route.methods - {"HEAD"}):
            out.append((method, path, mark))
    return out


def _expect_allowed(mark: str, role: str) -> bool:
    if mark.startswith("public"):
        return True
    if role == ANONYMOUS:
        return False
    return any(Perm(p) in ROLE_PERMS[Role(role)] for p in mark.removeprefix("staff:").split("|"))


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def test_staff_route_role_matrix(
    make_client: Callable[..., TestClient], db_factory: sessionmaker[Session], clock: Clock
) -> None:
    clients: dict[str, tuple[TestClient, str]] = {}
    for role in Role:
        _s, secret = make_staff(db_factory, f"u-{role.value}", [role])
        c = make_client(vhost=Vhost.STAFF)
        clients[role.value] = (c, login(c, f"u-{role.value}", secret, clock))
    anon = make_client(vhost=Vhost.STAFF)
    clients[ANONYMOUS] = (anon, "")

    routes = _routes(anon.app)  # type: ignore[arg-type]
    staff_routes = [r for r in routes if r[2].startswith("staff:")]
    assert len(staff_routes) >= 10

    failures = []
    for method, path, mark in routes:
        if path == "/logout":
            continue  # would end the session mid-matrix; covered in test_staff_login
        for who, (client, csrf) in clients.items():
            data = (
                {
                    "csrf": csrf,
                    "code": "000000",
                    "reason": "x",
                    "person_name": "x",
                    "person_relation": "x",
                    "document_ref": "x",
                }
                if method == "POST"
                else None
            )
            headers = {"x-csrf-token": csrf} if method in ("PATCH", "PUT", "DELETE") else None
            r = client.request(method, path, data=data, headers=headers, follow_redirects=False)
            allowed = _expect_allowed(mark, who)
            if mark.startswith("public"):
                ok = r.status_code < 500
            elif allowed:
                ok = (
                    r.status_code not in (401, 403)
                    and r.status_code < 500
                    and not (r.status_code == 303 and r.headers["location"].endswith("/login"))
                )
            elif who == ANONYMOUS and method == "GET":
                ok = r.status_code == 303 and r.headers["location"].endswith("/login")
            else:
                ok = r.status_code == 403
            if not ok:
                failures.append(f"{who:16} {method:4} {path:60} {mark:32} -> {r.status_code}")
    assert not failures, "\n" + "\n".join(failures)


def test_admin_sees_no_patient_data() -> None:
    assert ROLE_PERMS[Role.ADMIN] == {Perm.STAFF_ADMIN, Perm.SETTINGS_ADMIN, Perm.STAFF_HOME}


def test_every_permission_except_future_ones_is_held_by_some_role() -> None:
    held = set().union(*ROLE_PERMS.values())
    assert held == set(Perm)


def test_app_refuses_router_level_dependencies() -> None:
    app = FastAPI()
    router = APIRouter()
    router.add_api_route("/x", lambda: "x", dependencies=[Depends(public())])
    app.include_router(router, dependencies=[Depends(public())])
    with pytest.raises(RuntimeError, match="router-level"):
        assert_every_route_has_policy(app)


def test_app_refuses_plain_starlette_route() -> None:
    app = FastAPI()
    app.add_route("/raw", lambda request: None)
    with pytest.raises(RuntimeError, match="/raw"):
        assert_every_route_has_policy(app)


def test_app_refuses_route_without_policy() -> None:
    app = FastAPI()
    router = APIRouter()

    @router.get("/open")
    def open_route() -> str:
        return "x"

    app.include_router(router)
    with pytest.raises(RuntimeError, match="/open"):
        assert_every_route_has_policy(app)


def test_app_refuses_route_with_two_policies() -> None:
    app = FastAPI()
    router = APIRouter()
    router.add_api_route(
        "/two", lambda: "x", dependencies=[Depends(public()), Depends(require(Perm.AUDIT_READ))]
    )
    app.include_router(router)

    with pytest.raises(RuntimeError, match="2 access policies"):
        assert_every_route_has_policy(app)


@pytest.mark.parametrize("vhost", list(Vhost))
def test_real_apps_start(make_client: Callable[..., TestClient], vhost: Vhost) -> None:
    assert make_client(vhost=vhost).get("/healthz").status_code == 200


def test_public_readonly_policy_refuses_unsafe_methods(make_client: Callable[..., TestClient]) -> None:
    assert make_client().post("/healthz").status_code in (403, 405)
