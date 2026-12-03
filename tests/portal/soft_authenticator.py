"""A software WebAuthn authenticator for tests: builds the browser's answers with real
signatures, so the relying party code is checked against what a key would send."""

from __future__ import annotations

import hashlib
import html
import json
import re
import secrets
import struct
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from airlock.portal.webauthn import b64url, rp_id_for


def cbor(value: Any) -> bytes:
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for info, size, fmt in ((24, 1, ">B"), (25, 2, ">H"), (26, 4, ">I"), (27, 8, ">Q")):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + struct.pack(fmt, n)
        raise ValueError(n)

    if value is True or value is False:
        return bytes([0xF5 if value else 0xF4])
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(type(value))


def options_of(page: str) -> dict[str, Any]:
    match = re.search(r'data-options="([^"]+)"', page)
    assert match, "no WebAuthn options on the page"
    return dict(json.loads(html.unescape(match.group(1))))


class SoftKey:
    def __init__(self, alg: int = -7) -> None:
        self.alg = alg
        self.cred_id = secrets.token_bytes(32)
        self.count = 0
        if alg == -7:
            self.key: Any = ec.generate_private_key(ec.SECP256R1())
        elif alg == -257:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            self.key = ed25519.Ed25519PrivateKey.generate()

    def cose(self) -> bytes:
        pub = self.key.public_key()
        if self.alg == -7:
            n = pub.public_numbers()
            return cbor({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        if self.alg == -257:
            n = pub.public_numbers()
            return cbor({1: 3, 3: -257, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")})
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return cbor({1: 1, 3: -8, -1: 6, -2: raw})

    def _sign(self, data: bytes) -> bytes:
        if self.alg == -7:
            return bytes(self.key.sign(data, ec.ECDSA(hashes.SHA256())))
        if self.alg == -257:
            return bytes(self.key.sign(data, padding.PKCS1v15(), hashes.SHA256()))
        return bytes(self.key.sign(data))

    @staticmethod
    def client_data(kind: str, challenge: str, origin: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}
        ).encode()

    def create(self, options: dict[str, Any], origin: str, *, flags: int = 0x45) -> dict[str, str]:
        rp = hashlib.sha256(options["rp"]["id"].encode()).digest()
        auth = (
            rp
            + bytes([flags])
            + struct.pack(">I", self.count)
            + bytes(16)
            + struct.pack(">H", len(self.cred_id))
            + self.cred_id
            + self.cose()
        )
        att = cbor({"fmt": "none", "attStmt": {}, "authData": auth})
        cd = self.client_data("webauthn.create", options["challenge"], origin)
        return {"client_data": b64url(cd), "attestation": b64url(att)}

    def get(
        self, options: dict[str, Any], origin: str, *, flags: int = 0x05, count_step: int = 1
    ) -> dict[str, str]:
        self.count += count_step
        rp = hashlib.sha256(options.get("rpId", rp_id_for(origin)).encode()).digest()
        auth = rp + bytes([flags]) + struct.pack(">I", self.count)
        cd = self.client_data("webauthn.get", options["challenge"], origin)
        sig = self._sign(auth + hashlib.sha256(cd).digest())
        return {
            "credential_id": b64url(self.cred_id),
            "client_data": b64url(cd),
            "authenticator_data": b64url(auth),
            "signature": b64url(sig),
        }
