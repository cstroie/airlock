"""Alembic migrations produce exactly the model schema; admin CLI works end to end."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import inspect

from airlock.portal import cli, models  # noqa: F401
from airlock.portal.models import AuditHead, Role
from airlock.shared.db import Base, make_engine, make_sessionmaker

ROOT = Path(__file__).resolve().parents[2]


def _alembic(url: str) -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.attributes["url"] = url
    return cfg


@pytest.fixture
def migrated_url(tmp_path: Path) -> str:
    url = os.environ.get("AIRLOCK_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'migrated.sqlite'}"
    engine = make_engine(url)
    Base.metadata.drop_all(engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
    engine.dispose()
    command.upgrade(_alembic(url), "head")
    return url


def test_migrations_match_models(migrated_url: str) -> None:
    engine = make_engine(migrated_url)
    try:
        with engine.connect() as conn:
            diff = compare_metadata(
                MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata
            )
        assert diff == [], diff
        with make_sessionmaker(engine)() as db:
            head = db.get(AuditHead, 1)
            assert head is not None and head.last_hash == "0" * 64
    finally:
        engine.dispose()


def test_downgrade_removes_everything(migrated_url: str) -> None:
    command.downgrade(_alembic(migrated_url), "base")
    engine = make_engine(migrated_url)
    try:
        assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    finally:
        engine.dispose()


def test_cli_staff_lifecycle(migrated_url: str, capsys: pytest.CaptureFixture[str]) -> None:
    run = lambda *argv: cli.main(list(argv), database_url=migrated_url)  # noqa: E731
    assert run("staff-create", "ana", "--name", "Ana Pop", "--role", "front_desk", "--role", "head") == 0
    out = capsys.readouterr().out
    assert "one-time password" in out
    assert run("staff-create", "ana", "--name", "Again", "--role", "head") == 1
    assert run("staff-roles", "ana", "--role", "auditor") == 0
    assert "auditor" in capsys.readouterr().out
    assert run("staff-reset-totp", "ana") == 0
    assert run("staff-reset-password", "ana") == 0
    assert run("staff-disable", "ana") == 0
    assert run("staff-list") == 0
    assert "disabled" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        run("staff-roles", "ana", "--role", "superuser")
    assert run("audit-verify") == 0
    assert "intact: 5 entries" in capsys.readouterr().out
    assert run("purge-sessions") == 0


def test_cli_audit_verify_fails_on_tampering(migrated_url: str, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["staff-create", "bob", "--name", "Bob", "--role", Role.ADMIN.value], database_url=migrated_url)
    engine = make_engine(migrated_url)
    with engine.begin() as conn:
        conn.exec_driver_sql("UPDATE audit_log SET action = 'staff.nothing'")
    engine.dispose()
    assert cli.main(["audit-verify"], database_url=migrated_url) == 2
    assert "BROKEN" in capsys.readouterr().err


def test_generate_data_key(capsys: pytest.CaptureFixture[str]) -> None:
    import base64

    assert cli.main(["generate-data-key"]) == 0
    assert len(base64.b64decode(capsys.readouterr().out.strip())) == 32
