"""The patient's identity across systems is the CNP; the portal never sees it, only this HMAC
(SPEC D95). The key stays on the bridge host: without it the hash cannot be recomputed."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from airlock.config import BridgeSettings


def cnp_hash(settings: BridgeSettings, cnp: str | None) -> str | None:
    """HMAC-SHA256 (hex) of a CNP; None without a CNP or without a configured key."""
    secret = settings.cnp_hash_key.get_secret_value()
    if not cnp or not secret:
        return None
    try:
        key = base64.b64decode(secret, validate=True)
    except binascii.Error as e:
        raise ValueError("AIRLOCK_BRIDGE_CNP_HASH_KEY is not base64") from e
    return hmac.new(key, cnp.encode("ascii"), hashlib.sha256).hexdigest()
