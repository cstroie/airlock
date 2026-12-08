"""The patient's identity across systems is the CNP; the portal never sees it, only this HMAC
(SPEC D95). The key stays on the bridge host: without it the hash cannot be recomputed."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

from airlock.config import BridgeSettings

# The portal key of a patient known only to the PACS: "X" and 16 hex digits.
SURROGATE_RE = re.compile(r"X[0-9A-F]{16}")


def _key(settings: BridgeSettings) -> bytes | None:
    secret = settings.cnp_hash_key.get_secret_value()
    if not secret:
        return None
    try:
        return base64.b64decode(secret, validate=True)
    except binascii.Error as e:
        raise ValueError("AIRLOCK_BRIDGE_CNP_HASH_KEY is not base64") from e


def cnp_hash(settings: BridgeSettings, cnp: str | None) -> str | None:
    """HMAC-SHA256 (hex) of a CNP; None without a CNP or without a configured key."""
    key = _key(settings)
    if not cnp or key is None:
        return None
    return hmac.new(key, cnp.encode("ascii"), hashlib.sha256).hexdigest()


def surrogate_key(settings: BridgeSettings, cnp: str) -> str | None:
    """The hospital key the portal knows a PACS-only patient by (no Hipocrate id): derived from
    the CNP with the same secret, so the same person always gets the same key, and kept for good
    even after Hipocrate registers them (their Hipocrate id is linked to it through the CNP hash).
    The bridge state maps it back to the CNP. None without a configured key."""
    key = _key(settings)
    if key is None:
        return None
    digest = hmac.new(key, b"pacs-only:" + cnp.encode("ascii"), hashlib.sha256).hexdigest()
    return "X" + digest[:16].upper()
