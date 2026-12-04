"""M14: the lighttpd configuration (deploy/lighttpd) run for real.

lighttpd serves the three virtual hosts over TLS, with a dummy backend first (headers, mutual
TLS, streaming, static files), then in front of the real portal apps (files handed over with
X-Sendfile and ranges, the bridge pinned by certificate name, a live status stream). Skipped
without lighttpd or openssl.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session, sessionmaker

import airlock.portal
from airlock.config import PortalSettings, Vhost, WebServer
from airlock.portal.app import create_app
from airlock.portal.models import Preview
from airlock.shared.bridge_protocol import sign
from tests.a11y.support import building_request
from tests.conftest import BRIDGE_KEY, BRIDGE_KEY_ID
from tests.portal.test_retrieval import WEBP, _preview_zip, _setup

DEPLOY = Path(__file__).resolve().parents[2] / "deploy" / "lighttpd"
pytestmark = pytest.mark.skipif(
    shutil.which("lighttpd") is None or shutil.which("openssl") is None or shutil.which("curl") is None,
    reason="needs lighttpd, openssl and curl",
)

PUBLIC, STAFF = "public.test", "staff.test"
BRIDGE_CN = "airlock-bridge"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


@dataclass
class Tls:
    dir: Path

    def cert(self, name: str, cn: str, ca: bool = True) -> None:
        d = self.dir
        if not ca:  # self-signed, not from the bridge CA
            _openssl(
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                f"{d}/{name}.key",
                "-out",
                f"{d}/{name}.crt",
                "-subj",
                f"/CN={cn}",
                "-days",
                "2",
            )
            return
        _openssl(
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            f"{d}/{name}.key",
            "-out",
            f"{d}/{name}.csr",
            "-subj",
            f"/CN={cn}",
        )
        (d / "san.ext").write_text(
            f"subjectAltName=DNS:{PUBLIC},DNS:{STAFF},DNS:other.test,DNS:localhost,IP:127.0.0.1\n"
        )
        _openssl(
            "x509",
            "-req",
            "-in",
            f"{d}/{name}.csr",
            "-CA",
            f"{d}/bridge-ca.crt",
            "-CAkey",
            f"{d}/ca.key",
            "-CAcreateserial",
            "-out",
            f"{d}/{name}.crt",
            "-days",
            "2",
            "-extfile",
            f"{d}/san.ext",
        )


@pytest.fixture
def tls(tmp_path: Path) -> Tls:
    d = tmp_path / "tls"
    d.mkdir()
    _openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        f"{d}/ca.key",
        "-out",
        f"{d}/bridge-ca.crt",
        "-subj",
        "/CN=test-ca",
        "-days",
        "2",
    )
    t = Tls(d)
    for name in ("public", "staff", "bridge-server"):
        t.cert(name, "localhost")
    t.cert("bridge", BRIDGE_CN)
    t.cert("intruder", "intruder")  # signed by the bridge CA, but not the bridge
    t.cert("rogue", "rogue", ca=False)  # not signed by it at all
    return t


@dataclass
class Reply:
    status: int  # 0: no HTTP answer (the TLS handshake was refused)
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str = ""  # curl's own message when there was no answer


class Lighttpd:
    """The shipped configuration with the var.* lines pointed at a scratch directory."""

    def __init__(self, tmp: Path, tls: Tls, **overrides: str) -> None:
        self.tmp, self.tls = tmp, tls
        self.https, self.bridge = _free_port(), _free_port()
        self.run, self.files = tmp / "run", tmp / "files"
        self.run.mkdir(exist_ok=True)
        self.files.mkdir(exist_ok=True)
        values = {
            "run": self.run,
            "files": self.files,
            "tls": tls.dir,
            "log": tmp / "access.log",
            "static": Path(airlock.portal.__file__).parent / "static",
            "https_port": self.https,
            "bridge_port": self.bridge,
            "public_host": PUBLIC,
            "staff_host": STAFF,
            "staff_net": "127.0.0.0/8",
            "bridge_ip": "127.0.0.1",
        } | overrides
        text = (DEPLOY / "airlock-portal.conf").read_text()
        for key, value in values.items():
            text, n = re.subn(rf"^var\.{key}\s*=.*$", f'var.{key} = "{value}"', text, flags=re.M)
            assert n == 1, key
            if key.endswith("_port"):
                text = text.replace(f'var.{key} = "{value}"', f"var.{key} = {value}")
        text = re.sub(r"^server\.(username|groupname|pid-file)\s*=.*$", "", text, flags=re.M)
        text = re.sub(r"^server\.document-root\s*=.*$", f'server.document-root = "{tmp}"', text, flags=re.M)
        text = re.sub(r"^server\.bind\s*=.*$", 'server.bind = "127.0.0.1"', text, flags=re.M)
        (tmp / "airlock-portal.conf").write_text(text)
        (tmp / "airlock-static.conf").write_text((DEPLOY / "airlock-static.conf").read_text())
        check = subprocess.run(
            ["lighttpd", "-tt", "-f", str(tmp / "airlock-portal.conf")], capture_output=True, text=True
        )
        assert check.returncode == 0 and not check.stderr.strip(), check.stderr  # no warning either
        self.proc = subprocess.Popen(
            ["lighttpd", "-D", "-f", str(tmp / "airlock-portal.conf")], stderr=subprocess.PIPE
        )
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.bridge), 0.2).close()
                return
            except OSError:
                assert time.monotonic() < deadline and self.proc.poll() is None, "lighttpd did not start"
                time.sleep(0.05)

    def stop(self) -> None:
        self.proc.terminate()
        self.proc.wait(5)

    def curl(
        self,
        host: str,
        path: str,
        *,
        bridge: bool = False,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        client: str | None = None,
        cookie: tuple[str, str] | None = None,
        extra: tuple[str, ...] = (),
    ) -> Reply:
        port = self.bridge if bridge else self.https
        out, head, sent = self.tmp / "body", self.tmp / "head", self.tmp / "sent"
        cmd = [
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--max-time",
            "15",
            "--cacert",
            str(self.tls.dir / "bridge-ca.crt"),
            "--resolve",
            f"{host}:{port}:127.0.0.1",
            "-X",
            method,
            "-D",
            str(head),
            "-o",
            str(out),
            *extra,
        ]
        if client:
            cmd += [
                "--cert",
                str(self.tls.dir / f"{client}.crt"),
                "--key",
                str(self.tls.dir / f"{client}.key"),
            ]
        if cookie:
            cmd += ["-b", f"{cookie[0]}={cookie[1]}"]
        for k, v in (headers or {}).items():
            cmd += ["-H", f"{k}: {v}"]
        if data is not None:
            sent.write_bytes(data)
            cmd += ["--data-binary", f"@{sent}"]
        out.unlink(missing_ok=True)
        head.unlink(missing_ok=True)
        done = subprocess.run([*cmd, f"https://{host}:{port}{path}"], capture_output=True)
        if done.returncode != 0 or not head.exists():
            return Reply(
                0, error=done.stderr.decode(errors="replace").strip() or f"curl exit {done.returncode}"
            )
        blocks = [b for b in head.read_text().replace("\r\n", "\n").split("\n\n") if b.strip()]
        lines = blocks[-1].splitlines()  # the last response's header block (after redirects or 100-continue)
        status = int(lines[0].split()[1])
        pairs = (line.split(":", 1) for line in lines[1:] if ":" in line)
        return Reply(
            status,
            {k.strip().lower(): v.strip() for k, v in pairs},
            out.read_bytes() if out.exists() else b"",
        )


class Backend:
    def __init__(self, app: FastAPI, path: Path) -> None:
        self.server = uvicorn.Server(uvicorn.Config(app, uds=str(path), log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            assert time.monotonic() < deadline, "backend did not start"
            time.sleep(0.02)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(5)


def _echo_app() -> FastAPI:
    app = FastAPI()

    @app.get("/{path:path}")
    async def echo(request: Request, path: str) -> Response:
        if path == "sse":

            async def events() -> Iterator[str]:  # type: ignore[misc]
                import asyncio

                for i in range(5):
                    yield f"data: {i}\n\n"
                    await asyncio.sleep(0.4)

            return StreamingResponse(
                events(), media_type="text/event-stream", headers={"x-accel-buffering": "no"}
            )
        return Response(json.dumps(dict(request.headers)), media_type="application/json")

    return app


@pytest.fixture
def echo(tmp_path: Path, tls: Tls) -> Iterator[Lighttpd]:
    web = Lighttpd(tmp_path, tls)
    backends = [Backend(_echo_app(), web.run / f"{name}.sock") for name in ("public", "staff", "bridgeapi")]
    try:
        yield web
    finally:
        web.stop()
        for b in backends:
            b.stop()


def _seen(reply: Reply) -> dict[str, str]:
    return json.loads(reply.body)


# -- headers, hosts, networks, TLS -----------------------------------------------------------------


def test_forwarding_headers_come_from_the_web_server_only(echo: Lighttpd) -> None:
    forged = {
        "X-Forwarded-For": "6.6.6.6",
        "Forwarded": 'for=6.6.6.6;remote_user="evil"',
        "X-Client-Verify": "SUCCESS",
    }
    for host in (PUBLIC, STAFF):
        r = echo.curl(host, "/echo", headers=forged | {"X-Client-Fingerprint": "aa"})
        assert r.status == 200, (host, r.error)
        seen = _seen(r)
        assert seen["x-forwarded-for"] == "127.0.0.1" and seen["x-forwarded-proto"] == "https"
        assert "6.6.6.6" not in seen["forwarded"] and "evil" not in seen["forwarded"]
        assert (
            "x-client-verify" not in seen and "x-client-fingerprint" not in seen
        )  # only the bridge host sets them
        assert r.headers["strict-transport-security"].startswith("max-age=63072000")
        assert "server" not in r.headers or "lighttpd" not in r.headers["server"]


def test_unknown_hosts_and_the_staff_network(echo: Lighttpd, tmp_path: Path, tls: Tls) -> None:
    assert echo.curl("other.test", "/echo").status == 403  # nothing is served for a host we do not know
    echo.stop()
    outside = (
        Lighttpd(tmp_path / "outside", tls, staff_net="10.0.0.0/8")
        if (tmp_path / "outside").mkdir() is None
        else echo
    )
    backends = [Backend(_echo_app(), outside.run / f"{n}.sock") for n in ("public", "staff", "bridgeapi")]
    try:
        assert outside.curl(PUBLIC, "/echo").status == 200
        assert outside.curl(STAFF, "/echo").status == 403  # hospital LAN only
    finally:
        outside.stop()
        for b in backends:
            b.stop()


def test_bridge_host_wants_the_bridge_certificate(echo: Lighttpd) -> None:
    kw = {"bridge": True}
    assert echo.curl("localhost", "/bridge/jobs", **kw).status == 0  # no certificate: no connection
    assert (
        echo.curl("localhost", "/bridge/jobs", client="rogue", **kw).status == 0
    )  # not signed by the bridge CA
    assert (
        echo.curl("localhost", "/bridge/jobs", client="bridge", extra=("--tls-max", "1.2"), **kw).status == 0
    )

    r = echo.curl(
        "localhost",
        "/bridge/jobs",
        client="bridge",
        headers={
            "X-Client-Verify": "FAILED",
            "Forwarded": 'remote_user="evil"',
            "X-Client-Fingerprint": "aa",
        },
        **kw,
    )
    assert r.status == 200
    seen = _seen(r)
    assert seen["x-client-verify"] == "SUCCESS" and "x-client-fingerprint" not in seen
    assert re.findall(r'remote_user="([^"]*)"', seen["forwarded"]) == [
        BRIDGE_CN
    ]  # the certificate's, not the client's
    assert echo.curl("localhost", "/healthz", client="bridge", **kw).status == 200
    assert (
        echo.curl("localhost", "/staff/anything", client="bridge", **kw).status == 403
    )  # only /bridge/ and /healthz


def test_static_files_are_served_by_the_web_server(echo: Lighttpd) -> None:
    r = echo.curl(PUBLIC, "/static/css/airlock.css")
    assert r.status == 200 and r.headers["content-type"].startswith("text/css") and len(r.body) > 1000
    assert "immutable" in r.headers["cache-control"] and r.headers["x-content-type-options"] == "nosniff"
    escape = echo.curl(PUBLIC, "/static/../../etc/passwd", extra=("--path-as-is",))
    assert b"root:" not in escape.body  # normalised to /etc/passwd, which is the application's to refuse
    assert echo.curl(STAFF, "/static/js/live-status.js").status == 200


def test_events_reach_the_client_as_they_happen(echo: Lighttpd) -> None:
    """server.stream-response-body: a stream is not held back until it ends."""
    cmd = [
        "curl",
        "-sN",
        "--noproxy",
        "*",
        "--cacert",
        str(echo.tls.dir / "bridge-ca.crt"),
        "--resolve",
        f"{PUBLIC}:{echo.https}:127.0.0.1",
        f"https://{PUBLIC}:{echo.https}/sse",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    arrived: list[float] = []
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if line.startswith("data:"):
                arrived.append(time.monotonic())
    finally:
        proc.wait(10)
    assert len(arrived) == 5 and arrived[-1] - arrived[0] > 1.2  # sent 0.4 s apart, received 0.4 s apart


# -- in front of the real portal -------------------------------------------------------------------


@dataclass
class Portal:
    web: Lighttpd
    factory: sessionmaker[Session]
    settings: PortalSettings
    request_id: uuid.UUID
    cookie: tuple[str, str]


@pytest.fixture
def portal(
    tmp_path: Path, tls: Tls, settings: PortalSettings, db_factory: sessionmaker[Session]
) -> Iterator[Portal]:
    web = Lighttpd(tmp_path, tls)
    s = settings.model_copy(
        update={
            "files_dir": web.files,
            "accel_redirect": True,
            "web_server": WebServer.LIGHTTPD,
            "bridge_client_cns": [BRIDGE_CN],
            "cookie_secure": False,
            "public_origin": f"https://{PUBLIC}:{web.https}",
            "staff_origin": f"https://{STAFF}:{web.https}",
            "sse_interval": 0.05,
            "sse_keepalive": 0.2,
            "sse_lifetime": 1.0,
        }
    )
    patient_id, studies, requester_id = _setup(db_factory)
    request_id, _job = building_request(
        db_factory, patient_id, studies["DX"], requester_id, wants_preview=True
    )
    apps = {
        name: create_app(vhost, s, db=db_factory)
        for name, vhost in (("public", Vhost.PUBLIC), ("staff", Vhost.STAFF), ("bridgeapi", Vhost.BRIDGEAPI))
    }
    with db_factory.begin() as db:
        sessions = apps["public"].state.sessions  # type: ignore[attr-defined]
        from airlock.portal.sessions import AuthLevel

        _ws, token = sessions.start(db, subject_id=requester_id, auth_level=AuthLevel.MFA)
        cookie = (sessions.policy.cookie, token)
    backends = [Backend(app, web.run / f"{name}.sock") for name, app in apps.items()]
    try:
        yield Portal(web, db_factory, s, request_id, cookie)
    finally:
        web.stop()
        for b in backends:
            b.stop()


def _signed(method: str, path: str, body: bytes = b"") -> dict[str, str]:
    return sign(BRIDGE_KEY_ID, BRIDGE_KEY, method, path, body)


def test_bridge_is_pinned_by_certificate_name(portal: Portal) -> None:
    web = portal.web
    ok = web.curl(
        "localhost",
        "/bridge/metrics",
        bridge=True,
        client="bridge",
        headers=_signed("GET", "/bridge/metrics"),
    )
    assert ok.status == 200 and b"airlock_" in ok.body

    for name, headers in (
        ("intruder", _signed("GET", "/bridge/metrics")),  # the CA signed it, the pin does not name it
        (
            "intruder",
            _signed("GET", "/bridge/metrics") | {"Forwarded": f'remote_user="{BRIDGE_CN}"'},
        ),  # and cannot lend a name
    ):
        refused = web.curl("localhost", "/bridge/metrics", bridge=True, client=name, headers=headers)
        assert refused.status == 401, name


def test_previews_are_sent_by_the_web_server_with_ranges(portal: Portal) -> None:
    web, rid = portal.web, portal.request_id
    path = f"/bridge/previews/{rid}/1.2.3.2"
    body = _preview_zip(frames=3)
    up = web.curl(
        "localhost",
        path,
        bridge=True,
        client="bridge",
        method="PUT",
        data=body,
        headers=_signed("PUT", path, body),
    )
    assert up.status == 200, up.body
    with portal.factory() as db:
        assert db.query(Preview).count() == 1

    frame = f"/requests/{rid}/preview/{portal_study(portal)}/1/2.webp"
    r = web.curl(PUBLIC, frame, cookie=portal.cookie)
    assert r.status == 200 and r.body == WEBP  # X-Sendfile: lighttpd read the file, the app sent no body
    assert "x-sendfile" not in r.headers and r.headers["content-type"] == "image/webp"
    assert (
        r.headers["content-disposition"].startswith("inline")
        and r.headers["cache-control"] == "private, no-store"
    )
    part = web.curl(PUBLIC, frame, cookie=portal.cookie, headers={"Range": "bytes=4-7"})
    assert (
        part.status == 206
        and part.body == WEBP[4:8]
        and part.headers["content-range"] == f"bytes 4-7/{len(WEBP)}"
    )
    assert web.curl(PUBLIC, frame).status in (303, 401)  # the app still decides who may have it


def portal_study(p: Portal) -> uuid.UUID:
    from sqlalchemy import select

    from airlock.portal.models import Study

    with p.factory() as db:
        return db.scalars(select(Study.id).where(Study.study_uid == "1.2.3.2")).one()


def test_live_status_streams_through_lighttpd(portal: Portal) -> None:
    web, rid = portal.web, portal.request_id
    r = web.curl(PUBLIC, f"/requests/{rid}/events", cookie=portal.cookie)
    assert r.status == 200 and r.headers["content-type"].startswith("text/event-stream")
    text = r.body.decode()
    states = [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]
    assert states[0]["stage"] == "retrieving" and (states[0]["done"], states[0]["total"]) == (120, 340)
    assert ": keepalive" in text  # the stream stays open until its lifetime ends
    assert web.curl(PUBLIC, f"/requests/{uuid.uuid4()}/events", cookie=portal.cookie).status == 404


def test_public_pages_and_staff_login_through_lighttpd(portal: Portal) -> None:
    web = portal.web
    home = web.curl(PUBLIC, "/")
    assert home.status == 200 and "content-security-policy" in home.headers
    assert web.curl(STAFF, "/login").status == 200
    assert web.curl("localhost", "/", extra=()).status == 403  # not one of the two host names
