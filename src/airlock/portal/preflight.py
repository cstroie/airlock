"""Checks a portal-host process's configuration before it is enabled (``airlock-admin
preflight --role <role>``; INSTALL § 2.9, M10).

Run as the service's own Unix user with its own environment file, so the database account,
file permissions and keys are the ones the service will use. Nothing is changed. Each line
is ``OK``, ``WARN`` or ``FAIL``; any ``FAIL`` gives exit status 1.
"""

from __future__ import annotations

import base64
import os
import shutil
import socket
import stat
from dataclasses import dataclass
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import SecretStr

from airlock.config import Env, NotifySettings, PortalSettings, WebServer

ROLES = ("public", "staff", "bridgeapi", "admin", "notify")

# Which process holds which key (INSTALL § 2.4). "need": missing is a failure; "deny": present
# is a failure (a key where it does not belong widens what a compromise of that process gives).
KEYS: dict[str, dict[str, str]] = {
    "data_key": {"staff": "need", "admin": "need", "public": "deny", "bridgeapi": "deny"},
    "ticket_key": {"public": "need", "staff": "need", "bridgeapi": "deny", "admin": "deny"},
    "upload_key": {"public": "need", "staff": "need", "bridgeapi": "need", "admin": "need"},
    "document_private_key": {"staff": "need", "public": "deny", "bridgeapi": "deny", "admin": "deny"},
    "eid_key": {"staff": "deny", "admin": "deny"},  # public and bridgeapi: needed when eID is on
}
FILES_ROLES = ("public", "staff", "bridgeapi", "admin")


@dataclass(frozen=True, slots=True)
class Finding:
    level: str  # OK, WARN, FAIL
    what: str

    def __str__(self) -> str:
        return f"{self.level:<4} {self.what}"


class _Report:
    def __init__(self) -> None:
        self.items: list[Finding] = []

    def ok(self, what: str) -> None:
        self.items.append(Finding("OK", what))

    def warn(self, what: str) -> None:
        self.items.append(Finding("WARN", what))

    def fail(self, what: str) -> None:
        self.items.append(Finding("FAIL", what))

    def check(self, good: bool, what: str, *, bad: str = "", soft: bool = False) -> None:
        if good:
            self.ok(what)
        elif soft:
            self.warn(bad or what)
        else:
            self.fail(bad or what)


def _key32(value: str) -> bool:
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except ValueError:
        return False


def _https(origin: str) -> bool:
    parts = urlsplit(origin)
    return parts.scheme == "https" and bool(parts.hostname) and parts.path in ("", "/")


def _keys(r: _Report, s: PortalSettings, role: str) -> None:
    for name, rule in KEYS.items():
        env = "AIRLOCK_" + name.upper()
        value = getattr(s, name).get_secret_value()
        want = rule.get(role, "")
        if name == "eid_key" and role in ("public", "bridgeapi") and s.eid_enabled:
            want = "need"
        if want == "deny":
            r.check(not value, f"{env} absent", bad=f"{env} is set but this process must not hold it")
        elif want == "need":
            if not value:
                r.fail(f"{env} missing")
            else:
                r.check(_key32(value), f"{env} well formed", bad=f"{env} is not 32 bytes, base64")
    # Distinct keys: one leaked key must not open another's data.
    values = [
        getattr(s, n).get_secret_value()
        for n in ("data_key", "ticket_key", "upload_key", "eid_key")
        if getattr(s, n).get_secret_value()
    ]
    r.check(len(values) == len(set(values)), "keys are distinct", bad="two keys have the same value")

    if role == "public":
        pub = s.document_public_key
        if not pub:
            r.warn("AIRLOCK_DOCUMENT_PUBLIC_KEY missing: identity documents from home (method R) fail")
        else:
            r.check(_key32(pub), "AIRLOCK_DOCUMENT_PUBLIC_KEY well formed")
    if role == "staff" and s.document_public_key and s.document_private_key.get_secret_value():
        from cryptography.exceptions import InvalidTag

        from airlock.portal.crypto import open_document, seal_document

        try:
            sealed = seal_document(s.document_public_key, b"preflight", "preflight")
            pair = (
                open_document(s.document_private_key.get_secret_value(), sealed, "preflight") == b"preflight"
            )
        except (ValueError, InvalidTag):
            pair = False
        r.check(pair, "document key pair matches", bad="document public and private keys do not match")

    if s.staging:
        r.warn("AIRLOCK_STAGING=true: the staging outbox page is mounted (staging hosts only)")

    if role == "bridgeapi":
        keys: dict[str, SecretStr] = s.bridge_hmac_keys
        if not keys:
            r.fail("AIRLOCK_BRIDGE_HMAC_KEYS empty")
        for kid, key in keys.items():
            r.check(_key32(key.get_secret_value()), f"bridge HMAC key {kid!r} well formed")
        lighttpd = s.web_server == WebServer.LIGHTTPD
        r.check(
            bool(s.bridge_client_cns if lighttpd else s.bridge_client_fingerprints),
            "bridge client certificates pinned",
            bad=(
                "AIRLOCK_BRIDGE_CLIENT_CNS empty" if lighttpd else "AIRLOCK_BRIDGE_CLIENT_FINGERPRINTS empty"
            )
            + ": any certificate from the bridge CA is accepted",
            soft=True,
        )
        if lighttpd and s.bridge_client_fingerprints:
            r.warn("AIRLOCK_BRIDGE_CLIENT_FINGERPRINTS is set, but lighttpd reports no fingerprint: use _CNS")
    elif s.bridge_hmac_keys:
        r.fail("AIRLOCK_BRIDGE_HMAC_KEYS is set but only the bridge API may hold it")


def _production(r: _Report, s: PortalSettings, role: str) -> None:
    r.check(s.env is Env.PROD, "AIRLOCK_ENV=prod", bad=f"AIRLOCK_ENV={s.env.value} (not prod)", soft=True)
    if s.env is not Env.PROD:
        return
    r.check(_https(s.public_origin), "public origin is https", bad=f"public origin {s.public_origin!r}")
    r.check(_https(s.staff_origin), "staff origin is https", bad=f"staff origin {s.staff_origin!r}")
    r.check(
        urlsplit(s.public_origin).hostname != urlsplit(s.staff_origin).hostname,
        "public and staff sites on different hosts",
    )
    r.check(s.cookie_secure, "secure cookies", bad="AIRLOCK_COOKIE_SECURE is off")
    r.check(
        not s.serve_static, "static files left to the web server", bad="AIRLOCK_SERVE_STATIC is on", soft=True
    )
    r.check(s.accel_redirect, "files sent by the web server", bad="AIRLOCK_ACCEL_REDIRECT is off")
    r.check(s.pow_bits >= 16, "proof of work on", bad=f"AIRLOCK_POW_BITS={s.pow_bits}", soft=True)
    r.check(
        s.database_url.get_secret_value().startswith("mariadb"),
        "MariaDB database",
        bad="the database is not MariaDB (ADR 0017)",
    )
    if role == "admin":
        r.check(s.scan_required, "upload scanning required", bad="AIRLOCK_SCAN_REQUIRED is off")
    if s.eid_enabled and role == "public":
        urls = (s.eid_issuer, s.eid_authorize_url, s.eid_token_url, s.eid_jwks_url)
        r.check(all(u.startswith("https://") for u in urls), "eID endpoints are https")
        r.check(bool(s.eid_client_id), "eID client id set")


def _timezone(r: _Report, tz: str) -> None:
    try:
        ZoneInfo(tz)
        r.ok(f"time zone {tz}")
    except (ZoneInfoNotFoundError, ValueError):
        r.fail(f"unknown time zone {tz!r}")


def _files(r: _Report, s: PortalSettings, role: str) -> None:
    path = s.files_dir
    if not path.is_dir():
        r.fail(f"files directory {path} missing")
        return
    r.check(os.access(path, os.R_OK | os.W_OK | os.X_OK), f"files directory {path} writable")
    mode = path.stat().st_mode
    r.check(
        not mode & stat.S_IRWXO,
        "files directory closed to others",
        bad=f"files directory is open to others ({stat.filemode(mode)})",
    )
    r.check(
        bool(mode & stat.S_ISGID),
        "files directory keeps its group (setgid)",
        bad="files directory has no setgid bit: new files may not be readable by the web server",
        soft=True,
    )
    usage = shutil.disk_usage(path)
    used = 100 * (usage.total - usage.free) / usage.total if usage.total else 0
    r.check(
        used < s.disk_refuse_percent,
        f"files volume {used:.0f} % used",
        bad=f"files volume {used:.0f} % used: new packs are refused (>= {s.disk_refuse_percent} %)",
        soft=True,
    )


def _clamd(r: _Report, s: PortalSettings) -> None:
    if not s.clamd_socket:
        r.check(not s.scan_required, "no scanner configured, scanning optional")
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(s.clamd_socket)
            sock.sendall(b"zPING\0")
            reply = sock.recv(64)
        r.check(reply.rstrip(b"\0") == b"PONG", "clamd answers", bad=f"clamd answered {reply[:20]!r}")
    except OSError as exc:
        r.check(
            not s.scan_required,
            "clamd",
            bad=f"clamd unreachable at {s.clamd_socket}: {exc.strerror or exc}",
            soft=not s.scan_required,
        )


def _database(r: _Report, url: str) -> None:
    from alembic.config import Config
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory
    from sqlalchemy import text
    from sqlalchemy.exc import SQLAlchemyError

    from airlock.shared.db import make_engine

    cfg = Config()
    cfg.set_main_option("script_location", "airlock.portal:migrations")
    heads = set(ScriptDirectory.from_config(cfg).get_heads())
    engine = make_engine(url)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            r.ok("database reachable")
            current = set(MigrationContext.configure(conn).get_current_heads())
        r.check(
            current == heads,
            f"database at revision {', '.join(sorted(heads))}",
            bad=f"database at {', '.join(sorted(current)) or 'nothing'}, code expects "
            f"{', '.join(sorted(heads))}: run alembic upgrade head",
        )
    except SQLAlchemyError as exc:
        r.fail(f"database: {str(exc.orig if hasattr(exc, 'orig') else exc).splitlines()[0][:200]}")
    finally:
        engine.dispose()


def _notify(r: _Report, n: NotifySettings) -> None:
    r.check(n.env is Env.PROD, "AIRLOCK_NOTIFY_ENV=prod", bad=f"AIRLOCK_NOTIFY_ENV={n.env.value}", soft=True)
    prod = n.env is Env.PROD
    r.check(
        n.sms_backend not in ("console", "staging") or not prod,
        "SMS gateway configured",
        bad=f"SMS backend is {n.sms_backend}",
    )
    if n.sms_backend == "http":
        r.check(n.sms_url.startswith("https://"), "SMS gateway is https")
        r.check(bool(n.sms_token.get_secret_value()), "SMS gateway token set")
    r.check(
        n.email_backend != "console" or not prod, "email relay configured", bad="email backend is console"
    )
    r.check(_https(n.public_origin) or not prod, "links point to an https origin")


def run(
    role: str,
    *,
    settings: PortalSettings | None = None,
    notify: NotifySettings | None = None,
    database: bool = True,
) -> list[Finding]:
    if role not in ROLES:
        raise ValueError(role)
    r = _Report()
    if role == "notify":
        n = notify or NotifySettings()
        _notify(r, n)
        if database:
            _database(r, n.database_url.get_secret_value())
        return r.items
    s = settings or PortalSettings()
    _production(r, s, role)
    _keys(r, s, role)
    _timezone(r, s.timezone)
    if role in FILES_ROLES:
        _files(r, s, role)
    if role == "admin":
        _clamd(r, s)
    if database:
        _database(r, s.database_url.get_secret_value())
    return r.items


def main(role: str) -> int:
    findings = run(role)
    for f in findings:
        print(f)
    failed = sum(1 for f in findings if f.level == "FAIL")
    warned = sum(1 for f in findings if f.level == "WARN")
    print(f"{role}: {failed} failed, {warned} warnings")
    return 1 if failed else 0
