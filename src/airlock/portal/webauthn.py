"""WebAuthn relying party, written here rather than taken from a library (SPEC D47, D49; M9).

Only what a second factor needs: a strict CBOR reader, authenticator data, COSE public keys
(ES256, RS256, EdDSA) and the checks of WebAuthn Level 2 § 7.1 (registration) and § 7.2
(authentication). Attestation is requested as ``none`` and its statement is not evaluated:
the hospital does not restrict authenticator models (D86).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

FLAG_UP = 0x01  # user present
FLAG_UV = 0x04  # user verified
FLAG_AT = 0x40  # attested credential data
FLAG_ED = 0x80  # extensions
ALGORITHMS = (-7, -8, -257)  # ES256, EdDSA, RS256 — in order of preference
MAX_CREDENTIAL_ID = 1023


class WebAuthnError(Exception):
    """The browser's answer does not prove what it should; the step is refused."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as exc:
        raise WebAuthnError("bad base64url") from exc


def new_challenge() -> str:
    return b64url(secrets.token_bytes(32))


def rp_id_for(origin: str) -> str:
    host = urlsplit(origin).hostname
    if not host:
        raise ValueError(f"no host in {origin!r}")
    return host


# -- CBOR (RFC 8949), definite lengths only ------------------------------------------------------


class _Cbor:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise WebAuthnError("truncated CBOR")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def _length(self, info: int) -> int:
        if info < 24:
            return info
        if info == 24:
            return self._take(1)[0]
        if info == 25:
            return int(struct.unpack(">H", self._take(2))[0])
        if info == 26:
            return int(struct.unpack(">I", self._take(4))[0])
        if info == 27:
            return int(struct.unpack(">Q", self._take(8))[0])
        raise WebAuthnError("indefinite or reserved CBOR length")

    def item(self, depth: int = 0) -> Any:
        if depth > 8:
            raise WebAuthnError("CBOR nested too deeply")
        head = self._take(1)[0]
        major, info = head >> 5, head & 0x1F
        if major == 7:
            simple = {20: False, 21: True, 22: None}
            if info in simple:
                return simple[info]
            raise WebAuthnError("unsupported CBOR simple value")
        n = self._length(info)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            return self._take(n)
        if major == 3:
            try:
                return self._take(n).decode()
            except UnicodeDecodeError as exc:
                raise WebAuthnError("bad CBOR text") from exc
        if n > 256:
            raise WebAuthnError("CBOR container too large")
        if major == 4:
            return [self.item(depth + 1) for _ in range(n)]
        if major == 5:
            out: dict[Any, Any] = {}
            for _ in range(n):
                key = self.item(depth + 1)
                if not isinstance(key, int | str) or key in out:
                    raise WebAuthnError("bad CBOR map key")
                out[key] = self.item(depth + 1)
            return out
        raise WebAuthnError("CBOR tags are not accepted")


def cbor_decode(data: bytes) -> tuple[Any, int]:
    """(value, bytes consumed)."""
    reader = _Cbor(data)
    return reader.item(), reader.pos


# -- authenticator data ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuthData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    credential_id: bytes = b""
    public_key: bytes = b""  # COSE_Key, as sent


def parse_auth_data(data: bytes) -> AuthData:
    if len(data) < 37:
        raise WebAuthnError("authenticator data too short")
    rp_hash, flags, count = data[:32], data[32], int(struct.unpack(">I", data[33:37])[0])
    rest = data[37:]
    cred_id = key = b""
    if flags & FLAG_AT:
        if len(rest) < 18:
            raise WebAuthnError("attested data too short")
        n = int(struct.unpack(">H", rest[16:18])[0])
        if n > MAX_CREDENTIAL_ID or len(rest) < 18 + n:
            raise WebAuthnError("bad credential id length")
        cred_id = rest[18 : 18 + n]
        _value, used = cbor_decode(rest[18 + n :])
        key = rest[18 + n : 18 + n + used]
        rest = rest[18 + n + used :]
    if flags & FLAG_ED:
        _ext, used = cbor_decode(rest)
        rest = rest[used:]
    if rest:
        raise WebAuthnError("trailing bytes in authenticator data")
    return AuthData(rp_hash, flags, count, cred_id, key)


# -- COSE keys and signatures --------------------------------------------------------------------

PublicKey = ec.EllipticCurvePublicKey | rsa.RSAPublicKey | ed25519.Ed25519PublicKey


def cose_key(raw: bytes) -> tuple[int, PublicKey]:
    """(alg, key) from a COSE_Key; only the algorithms in ``ALGORITHMS``."""
    key, used = cbor_decode(raw)
    if used != len(raw) or not isinstance(key, dict):
        raise WebAuthnError("bad COSE key")
    kty, alg = key.get(1), key.get(3)
    try:
        if kty == 2 and alg == -7 and key.get(-1) == 1:
            x, y = key[-2], key[-3]
            if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32):
                raise WebAuthnError("bad EC2 coordinates")
            nums = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
            )
            return alg, nums.public_key()
        if kty == 3 and alg == -257:
            n, e = key[-1], key[-2]
            if not (isinstance(n, bytes) and isinstance(e, bytes)) or len(n) < 256:
                raise WebAuthnError("RSA key too small")
            return alg, rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
        if kty == 1 and alg == -8 and key.get(-1) == 6:
            x = key[-2]
            if not isinstance(x, bytes) or len(x) != 32:
                raise WebAuthnError("bad Ed25519 key")
            return alg, ed25519.Ed25519PublicKey.from_public_bytes(x)
    except (KeyError, ValueError) as exc:
        raise WebAuthnError("bad COSE key") from exc
    raise WebAuthnError("unsupported key type or algorithm")


def _verify(alg: int, key: PublicKey, signature: bytes, signed: bytes) -> None:
    try:
        if alg == -7 and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))  # DER, as WebAuthn sends it
        elif alg == -257 and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        elif alg == -8 and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, signed)
        else:
            raise WebAuthnError("algorithm and key do not fit")
    except InvalidSignature as exc:
        raise WebAuthnError("bad signature") from exc


# -- ceremonies ----------------------------------------------------------------------------------


def _client_data(raw: bytes, *, kind: str, challenge: str, origin: str) -> None:
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise WebAuthnError("bad client data") from exc
    if not isinstance(data, dict) or data.get("type") != kind:
        raise WebAuthnError("wrong ceremony type")
    if not secrets.compare_digest(str(data.get("challenge", "")), challenge):
        raise WebAuthnError("wrong challenge")
    if data.get("origin") != origin:
        raise WebAuthnError("wrong origin")
    if data.get("crossOrigin") is True:
        raise WebAuthnError("cross-origin ceremony")


def _flags(auth: AuthData, rp_id: str, *, require_uv: bool) -> None:
    if not secrets.compare_digest(auth.rp_id_hash, hashlib.sha256(rp_id.encode()).digest()):
        raise WebAuthnError("wrong relying party")
    if not auth.flags & FLAG_UP:
        raise WebAuthnError("user not present")
    if require_uv and not auth.flags & FLAG_UV:
        raise WebAuthnError("user not verified")


@dataclass(frozen=True, slots=True)
class Registered:
    credential_id: bytes
    public_key: bytes  # COSE_Key
    sign_count: int
    user_verified: bool


def verify_registration(
    *,
    client_data_json: bytes,
    attestation_object: bytes,
    challenge: str,
    origin: str,
    rp_id: str,
    require_uv: bool = False,
) -> Registered:
    _client_data(client_data_json, kind="webauthn.create", challenge=challenge, origin=origin)
    obj, used = cbor_decode(attestation_object)
    if (
        used != len(attestation_object)
        or not isinstance(obj, dict)
        or not isinstance(obj.get("authData"), bytes)
    ):
        raise WebAuthnError("bad attestation object")
    auth = parse_auth_data(obj["authData"])
    _flags(auth, rp_id, require_uv=require_uv)
    if not auth.flags & FLAG_AT or not auth.credential_id:
        raise WebAuthnError("no credential in the attestation")
    cose_key(auth.public_key)  # supported and well formed
    return Registered(auth.credential_id, auth.public_key, auth.sign_count, bool(auth.flags & FLAG_UV))


def verify_assertion(
    *,
    public_key: bytes,
    stored_count: int,
    client_data_json: bytes,
    authenticator_data: bytes,
    signature: bytes,
    challenge: str,
    origin: str,
    rp_id: str,
    require_uv: bool = False,
) -> int:
    """The new signature counter; WebAuthnError if anything is off, including a counter that
    went backwards (a cloned authenticator)."""
    _client_data(client_data_json, kind="webauthn.get", challenge=challenge, origin=origin)
    auth = parse_auth_data(authenticator_data)
    _flags(auth, rp_id, require_uv=require_uv)
    alg, key = cose_key(public_key)
    _verify(alg, key, signature, authenticator_data + hashlib.sha256(client_data_json).digest())
    if (auth.sign_count or stored_count) and auth.sign_count <= stored_count:
        raise WebAuthnError("signature counter did not increase")
    return auth.sign_count


def creation_options(
    *,
    rp_id: str,
    rp_name: str,
    user_id: bytes,
    user_name: str,
    display_name: str,
    challenge: str,
    exclude: list[bytes],
) -> dict[str, Any]:
    """``PublicKeyCredentialCreationOptions`` with binary values as base64url (the page script
    converts them)."""
    return {
        "rp": {"id": rp_id, "name": rp_name},
        "user": {"id": b64url(user_id), "name": user_name, "displayName": display_name},
        "challenge": challenge,
        "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in ALGORITHMS],
        "timeout": 120000,
        "attestation": "none",
        "authenticatorSelection": {"residentKey": "discouraged", "userVerification": "preferred"},
        "excludeCredentials": [{"type": "public-key", "id": b64url(c)} for c in exclude],
    }


def request_options(*, rp_id: str, challenge: str, allow: list[bytes]) -> dict[str, Any]:
    return {
        "rpId": rp_id,
        "challenge": challenge,
        "timeout": 120000,
        "userVerification": "preferred",
        "allowCredentials": [{"type": "public-key", "id": b64url(c)} for c in allow],
    }
