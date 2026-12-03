from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from airlock.config import Env, PortalSettings, Vhost
from airlock.portal.app import create_app


@pytest.fixture
def make_client() -> Callable[..., TestClient]:
    def make(vhost: Vhost = Vhost.PUBLIC, env: Env = Env.TEST) -> TestClient:
        settings = PortalSettings(env=env, serve_static=True, cookie_secure=False)
        return TestClient(create_app(vhost, settings))

    return make


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()
