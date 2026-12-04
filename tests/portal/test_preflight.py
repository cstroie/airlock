"""M10: airlock-admin preflight finds misplaced keys, insecure flags and a stale schema."""

from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from pydantic import SecretStr

from airlock.config import Env, NotifySettings, PortalSettings
from airlock.portal import cli, preflight
from airlock.portal.crypto import generate_document_keypair

ROOT = Path(__file__).resolve().parents[2]


def _key(seed: int) -> SecretStr:
    return SecretStr(base64.b64encode(bytes(range(seed, seed + 32))).decode())


def _levels(findings: list[preflight.Finding]) -> dict[str, str]:
    return {f.what: f.level for f in findings}


def _fails(findings: list[preflight.Finding]) -> list[str]:
    return [f.what for f in findings if f.level == "FAIL"]


@pytest.fixture
def files(tmp_path: Path) -> Path:
    path = tmp_path / "files"
    path.mkdir()
    path.chmod(0o2770)
    return path


def _prod(files: Path, **update: object) -> PortalSettings:
    private, public = generate_document_keypair()
    base: dict[str, object] = {
        "env": Env.PROD,
        "database_url": SecretStr("mariadb+pymysql://airlock-x@localhost/airlock"),
        "public_origin": "https://imagistica.example.ro",
        "staff_origin": "https://airlock-staff.internal",
        "files_dir": files,
        "data_key": _key(1),
        "ticket_key": _key(2),
        "upload_key": _key(3),
        "document_public_key": public,
        "document_private_key": SecretStr(private),
        "clamd_socket": "",
        "scan_required": False,
    }
    return PortalSettings.model_validate(base | update)


def test_staff_process_well_configured(files: Path) -> None:
    findings = preflight.run("staff", settings=_prod(files), database=False)
    assert _fails(findings) == []
    assert _levels(findings)["document key pair matches"] == "OK"


def test_keys_in_the_wrong_process(files: Path) -> None:
    # the public site must not hold the data key or the document private key
    findings = preflight.run("public", settings=_prod(files), database=False)
    fails = _fails(findings)
    assert any("AIRLOCK_DATA_KEY is set" in f for f in fails)
    assert any("AIRLOCK_DOCUMENT_PRIVATE_KEY is set" in f for f in fails)

    # the bridge API needs its HMAC key, nobody else may hold one
    s = _prod(files, data_key=SecretStr(""), ticket_key=SecretStr(""), document_private_key=SecretStr(""))
    assert "AIRLOCK_BRIDGE_HMAC_KEYS empty" in _fails(preflight.run("bridgeapi", settings=s, database=False))
    s = _prod(files, bridge_hmac_keys={"k1": _key(9)})
    assert any("only the bridge API" in f for f in _fails(preflight.run("staff", settings=s, database=False)))

    # a short key, a reused key, a mismatched document pair
    s = _prod(
        files,
        upload_key=SecretStr(base64.b64encode(b"short").decode()),
        ticket_key=_key(1),
        document_public_key=generate_document_keypair()[1],
    )
    fails = _fails(preflight.run("staff", settings=s, database=False))
    assert "AIRLOCK_UPLOAD_KEY is not 32 bytes, base64" in fails
    assert "two keys have the same value" in fails
    assert "document public and private keys do not match" in fails

    # eID on: the public site needs the eID key
    s = _prod(
        files,
        data_key=SecretStr(""),
        document_private_key=SecretStr(""),
        eid_enabled=True,
        eid_issuer="https://idp",
        eid_authorize_url="https://idp/a",
        eid_token_url="https://idp/t",
        eid_jwks_url="http://idp/j",
        eid_client_id="x",
    )
    fails = _fails(preflight.run("public", settings=s, database=False))
    assert fails == ["eID endpoints are https", "AIRLOCK_EID_KEY missing"]


def test_lighttpd_pins_the_certificate_name_not_the_fingerprint(files: Path) -> None:
    s = _prod(files, web_server="lighttpd", bridge_client_fingerprints=["aa"])
    findings = preflight.run("bridgeapi", settings=s, database=False)
    text = "\n".join(str(f) for f in findings)
    assert "AIRLOCK_BRIDGE_CLIENT_CNS empty" in text and "reports no fingerprint" in text
    pinned = _prod(files, web_server="lighttpd", bridge_client_cns=["airlock-bridge"])
    assert "bridge client certificates pinned" in "\n".join(
        str(f) for f in preflight.run("bridgeapi", settings=pinned, database=False)
    )


def test_insecure_flags_and_files(files: Path) -> None:
    s = _prod(
        files,
        cookie_secure=False,
        accel_redirect=False,
        public_origin="http://imagistica.example.ro",
        database_url=SecretStr("sqlite:///x"),
        timezone="Mars/Olympus",
    )
    fails = _fails(preflight.run("staff", settings=s, database=False))
    for expected in (
        "public origin 'http://imagistica.example.ro'",
        "AIRLOCK_COOKIE_SECURE is off",
        "AIRLOCK_ACCEL_REDIRECT is off",
        "the database is not MariaDB (ADR 0017)",
        "unknown time zone 'Mars/Olympus'",
    ):
        assert expected in fails

    files.chmod(0o777)
    findings = preflight.run("staff", settings=_prod(files), database=False)
    assert any("open to others" in f for f in _fails(findings))
    assert (
        _levels(findings)[
            "files directory has no setgid bit: new files may not be readable by the web server"
        ]
        == "WARN"
    )
    missing = _prod(files / "nope")
    assert any("missing" in f for f in _fails(preflight.run("staff", settings=missing, database=False)))

    # admin scans uploads: a required but unreachable clamd is a failure
    s = _prod(files, clamd_socket=str(files / "clamd.ctl"), scan_required=True)
    assert any("clamd unreachable" in f for f in _fails(preflight.run("admin", settings=s, database=False)))


def test_notify_process() -> None:
    n = NotifySettings(env=Env.PROD, database_url=SecretStr("sqlite://"))
    fails = _fails(preflight.run("notify", notify=n, database=False))
    assert fails == ["SMS backend is console", "email backend is console"]


def test_database_revision(tmp_path: Path, files: Path) -> None:
    url = f"sqlite:///{tmp_path / 'p.sqlite'}"
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.attributes["url"] = url
    command.upgrade(cfg, "0012")
    s = _prod(files, database_url=SecretStr(url))
    findings = preflight.run("staff", settings=s)
    assert _levels(findings)["database reachable"] == "OK"
    assert any("run alembic upgrade head" in f for f in _fails(findings))
    command.upgrade(cfg, "head")
    assert not any("revision" in f or "database:" in f for f in _fails(preflight.run("staff", settings=s)))
    broken = _prod(files, database_url=SecretStr(f"sqlite:///{tmp_path / 'none' / 'x.sqlite'}"))
    assert any(f.startswith("database:") for f in _fails(preflight.run("staff", settings=broken)))


def test_cli_exit_status(
    monkeypatch: pytest.MonkeyPatch, files: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in list(os.environ):
        if name.startswith("AIRLOCK_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AIRLOCK_ENV", "dev")
    monkeypatch.setenv("AIRLOCK_FILES_DIR", str(files))
    monkeypatch.setenv("AIRLOCK_DATABASE_URL", "sqlite://")
    assert cli.main(["preflight", "--role", "staff"]) == 1  # no keys
    out = capsys.readouterr().out
    assert "FAIL AIRLOCK_DATA_KEY missing" in out and "staff: " in out
