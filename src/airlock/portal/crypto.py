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
