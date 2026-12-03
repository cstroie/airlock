"""Ticket codes, phone numbers and proof-of-work: small, pure helpers.

Ticket code: 12 characters from a 32-symbol alphabet without look-alikes (no I, O, 0, 1),
60 bits; printed in three groups of four. Only an HMAC of the code is stored, keyed with
``AIRLOCK_TICKET_KEY``, so a database copy alone does not reveal or test codes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from collections.abc import Sequence

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CODE_LENGTH = 12
_CODE_CHARS = frozenset(ALPHABET)


def ticket_key(key_b64: str) -> bytes:
    key = base64.b64decode(key_b64, validate=True) if key_b64 else b""
    if len(key) != 32:
        raise ValueError("AIRLOCK_TICKET_KEY must be 32 bytes, base64-encoded")
    return key


def new_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))


def format_code(code: str) -> str:
    return "-".join(code[i : i + 4] for i in range(0, len(code), 4))


def normalise_code(raw: str) -> str | None:
    """User input → canonical code, or None. Spaces, dashes and case do not matter."""
    cleaned = re.sub(r"[^A-Za-z0-9]", "", raw[:64]).upper()
    if len(cleaned) != CODE_LENGTH or not set(cleaned) <= _CODE_CHARS:
        return None
    return cleaned


def code_hash(key: bytes, code: str) -> str:
    return hmac.new(key, b"ticket:" + code.encode(), hashlib.sha256).hexdigest()


# -- phone numbers ------------------------------------------------------------------------

_E164 = re.compile(r"\+[1-9]\d{7,14}")


def normalise_phone(raw: str, allowed_prefixes: Sequence[str]) -> str | None:
    """Romanian-friendly input (``0722 123 456``, ``+40 722…``, ``0040…``) → E.164, or None
    when malformed or outside the allowed prefixes (SECURITY § 3.3: SMS pumping)."""
    digits = re.sub(r"[\s().\-/]", "", raw[:32])
    if digits.startswith("00"):
        digits = "+" + digits[2:]
    elif digits.startswith("0") and len(digits) == 10:
        digits = "+40" + digits[1:]
    if not _E164.fullmatch(digits):
        return None
    if allowed_prefixes and not any(digits.startswith(p) for p in allowed_prefixes):
        return None
    return digits


def mask_phone(phone: str) -> str:
    """Last four digits only, for screens and SMS confirmations: ``··· 41 07``."""
    return f"··· {phone[-4:-2]} {phone[-2:]}"


# -- proof of work (SECURITY § 3.3) -----------------------------------------------------------


def pow_challenge(key: bytes, session_id: str, seq: int, bits: int, issued: int) -> str:
    """Bound to the session and its counter, so each solved challenge is accepted once."""
    body = f"{seq}.{bits}.{issued}"
    mac = hmac.new(key, f"pow:{session_id}:{body}".encode(), hashlib.sha256).hexdigest()[:32]
    return f"{body}.{mac}"


def leading_zero_bits(digest: bytes) -> int:
    n = 0
    for byte in digest:
        if byte == 0:
            n += 8
            continue
        return n + 8 - byte.bit_length()
    return n


def pow_ok(
    key: bytes, session_id: str, seq: int, challenge: str, nonce: str, *, now: int, max_age: int = 900
) -> bool:
    try:
        seq_s, bits_s, issued_s, _mac = challenge.split(".")
        c_seq, bits, issued = int(seq_s), int(bits_s), int(issued_s)
    except ValueError:
        return False
    expected = pow_challenge(key, session_id, c_seq, bits, issued)
    if not hmac.compare_digest(expected, challenge) or c_seq != seq:
        return False
    if not 0 <= now - issued <= max_age or len(nonce) > 32:
        return False
    digest = hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()
    return leading_zero_bits(digest) >= bits
