"""Passwords, tokens and secrets at rest."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from functools import cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# argon2-cffi defaults follow RFC 9106 (Argon2id, 64 MiB, t=3, p=4).
_hasher = PasswordHasher()
MIN_PASSWORD_LENGTH = 12


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    """Constant work whether or not the account exists (no user enumeration by timing)."""
    try:
        return _hasher.verify(stored or _dummy_hash(), password) and stored is not None
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(stored: str) -> bool:
    return _hasher.check_needs_rehash(stored)


@cache
def _dummy_hash() -> str:
    return _hasher.hash(secrets.token_urlsafe(16))


def password_problems(password: str, *, context: tuple[str, ...] = ()) -> list[str]:
    """Message keys for a weak password (SECURITY § 4). No external calls."""
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append("password.too_short")
    lowered = password.lower()
    if any(part and len(part) >= 3 and part.lower() in lowered for part in context):
        problems.append("password.contains_name")
    if len(set(password)) < 5:
        problems.append("password.too_simple")
    return problems


def new_token() -> str:
    """128+ bits, URL-safe."""
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


class SecretBox:
    """AES-256-GCM; nonce stored with the ciphertext; ``purpose`` bound as associated data."""

    def __init__(self, key_b64: str) -> None:
        key = base64.b64decode(key_b64, validate=True) if key_b64 else b""
        if len(key) != 32:
            raise ValueError("AIRLOCK_DATA_KEY must be 32 bytes, base64-encoded")
        self._aead = AESGCM(key)

    def seal(self, plaintext: bytes, purpose: str) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, plaintext, purpose.encode())

    def open(self, sealed: bytes, purpose: str) -> bytes:
        return self._aead.decrypt(sealed[:12], sealed[12:], purpose.encode())


def generate_data_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


# -- identity documents (SPEC § 4.1, method R) ------------------------------------------------------
# The public process seals with the public key only; it cannot read a document back. The
# staff process holds the private key (verifier view). Format: version, ephemeral X25519
# public key, nonce, AES-256-GCM(document) with the purpose bound as associated data.

_SEAL_V1 = b"\x01"


def _seal_key(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"airlock-doc" + eph_pub + recipient_pub
    ).derive(shared)


def _raw(key: object) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)  # type: ignore[attr-defined,no-any-return]


def seal_document(public_key_b64: str, data: bytes, purpose: str) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

    recipient = X25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
    eph = X25519PrivateKey.generate()
    eph_pub, recipient_pub = _raw(eph.public_key()), _raw(recipient)
    key = _seal_key(eph.exchange(recipient), eph_pub, recipient_pub)
    nonce = os.urandom(12)
    return _SEAL_V1 + eph_pub + nonce + AESGCM(key).encrypt(nonce, data, purpose.encode())


def open_document(private_key_b64: str, sealed: bytes, purpose: str) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

    if sealed[:1] != _SEAL_V1 or len(sealed) < 1 + 32 + 12 + 16:
        raise ValueError("not a sealed document")
    own = X25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64, validate=True))
    eph_pub, nonce, body = sealed[1:33], sealed[33:45], sealed[45:]
    key = _seal_key(own.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub, _raw(own.public_key()))
    return AESGCM(key).decrypt(nonce, body, purpose.encode())


def generate_document_keypair() -> tuple[str, str]:
    """(private, public), base64. The private key goes to the staff process only."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    key = X25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return base64.b64encode(private).decode(), base64.b64encode(_raw(key.public_key())).decode()
