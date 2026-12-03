"""The bridge client presents its certificate in a real TLS handshake.

Regression: recent httpx versions ignore the old ``cert=`` argument, so the client went
out without a certificate and nginx answered 400. This test runs a TLS server that
requires a client certificate signed by its CA.
"""

from __future__ import annotations

import base64
import datetime as dt
import http.server
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from airlock.bridge.api import http_client, tls_context
from airlock.config import BridgeSettings


def _cert(
    name: str, issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None, *, ca: bool = False
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[0].subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        ).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    else:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    if issuer:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key()), critical=False
        )
    cert = builder.sign(issuer[1] if issuer else key, hashes.SHA256())
    return cert, key


def _write(
    dir_: Path, name: str, pair: tuple[x509.Certificate, ec.EllipticCurvePrivateKey]
) -> tuple[Path, Path]:
    crt, key = dir_ / f"{name}.crt", dir_ / f"{name}.key"
    crt.write_bytes(pair[0].public_bytes(serialization.Encoding.PEM))
    key.write_bytes(
        pair[1].private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return crt, key


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        peer = self.connection.getpeercert()  # type: ignore[attr-defined]
        cn = dict(x[0] for x in peer["subject"])["commonName"] if peer else "-"
        body = cn.encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def pki(tmp_path: Path) -> dict[str, Path]:
    ca = _cert("Test bridge CA", None, ca=True)
    paths = {"ca": _write(tmp_path, "ca", ca)[0]}
    paths["server_crt"], paths["server_key"] = _write(tmp_path, "server", _cert("localhost", ca))
    paths["client_crt"], paths["client_key"] = _write(tmp_path, "client", _cert("bridge-1", ca))
    rogue_ca = _cert("Rogue CA", None, ca=True)
    paths["rogue_crt"], paths["rogue_key"] = _write(tmp_path, "rogue", _cert("bridge-1", rogue_ca))
    return paths


@pytest.fixture
def server(pki: dict[str, Path]) -> Iterator[str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki["server_crt"], pki["server_key"])
    ctx.load_verify_locations(pki["ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://localhost:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _settings(url: str, pki: dict[str, Path], cert: str = "client") -> BridgeSettings:
    return BridgeSettings(
        portal_url=url,
        portal_ca=pki["ca"],
        client_cert=pki[f"{cert}_crt"],
        client_key=pki[f"{cert}_key"],
        hmac_key=base64.b64encode(bytes(32)).decode(),
    )


def test_client_certificate_is_presented(server: str, pki: dict[str, Path]) -> None:
    with http_client(_settings(server, pki)) as client:
        response = client.get("/")
    assert response.status_code == 200
    assert response.text == "bridge-1"


def test_certificate_from_another_ca_is_refused(server: str, pki: dict[str, Path]) -> None:
    with http_client(_settings(server, pki, cert="rogue")) as client, pytest.raises(httpx.HTTPError):
        client.get("/")


def test_server_must_chain_to_the_portal_ca(server: str, pki: dict[str, Path], tmp_path: Path) -> None:
    other = _write(tmp_path, "other-ca", _cert("Other CA", None, ca=True))[0]
    settings = _settings(server, pki).model_copy(update={"portal_ca": other})
    with http_client(settings) as client, pytest.raises(httpx.ConnectError):
        client.get("/")


def test_context_refuses_old_protocols(pki: dict[str, Path]) -> None:
    ctx = tls_context(_settings("https://x", pki))
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname
