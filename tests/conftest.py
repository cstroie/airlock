from __future__ import annotations

import base64
import os
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Env, PortalSettings, Vhost
from airlock.portal import models  # noqa: F401  (registers tables)
from airlock.portal.app import create_app
from airlock.shared.db import Base, make_engine, make_sessionmaker


@event.listens_for(Engine, "connect")
def _sqlite_no_fsync(dbapi_conn: Any, _record: Any) -> None:
    """Test databases are throwaway: no fsync per statement. On a spinning disk creating the
    schema otherwise takes ~5 s per test (39 tables), and the suite runs for over half an hour."""
    if isinstance(dbapi_conn, sqlite3.Connection):
        dbapi_conn.execute("PRAGMA synchronous=OFF")


TEST_KEY = base64.b64encode(bytes(range(32))).decode()
BRIDGE_KEY_ID = "k-test"
BRIDGE_KEY = bytes(range(100, 132))


@pytest.fixture
def db_factory(tmp_path: Path) -> Iterator[sessionmaker[Session]]:
    """A fresh database per test: SQLite in a temp dir, or MariaDB when configured (CI)."""
    url = os.environ.get("AIRLOCK_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'portal.sqlite'}"
    engine = make_engine(url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    try:
        yield make_sessionmaker(engine)
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture
def db(db_factory: sessionmaker[Session]) -> Iterator[Session]:
    with db_factory() as session:
        yield session


@pytest.fixture
def settings(tmp_path: Path) -> PortalSettings:
    return PortalSettings(
        files_dir=tmp_path / "files",
        env=Env.TEST,
        serve_static=True,
        cookie_secure=False,
        data_key=SecretStr(TEST_KEY),
        staff_origin="http://testserver",
        public_origin="http://testserver",
        ticket_key=SecretStr(base64.b64encode(bytes(range(200, 232))).decode()),
        pow_bits=0,
        upload_key=SecretStr(base64.b64encode(bytes(range(100, 132))).decode()),
        clamd_socket="",
        scan_required=False,
        bridge_hmac_keys={BRIDGE_KEY_ID: SecretStr(base64.b64encode(BRIDGE_KEY).decode())},
    )


@pytest.fixture
def make_client(settings: PortalSettings, db_factory: sessionmaker[Session]) -> Callable[..., TestClient]:
    def make(vhost: Vhost = Vhost.PUBLIC, env: Env = Env.TEST) -> TestClient:
        return TestClient(create_app(vhost, settings.model_copy(update={"env": env}), db=db_factory))

    return make


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()
