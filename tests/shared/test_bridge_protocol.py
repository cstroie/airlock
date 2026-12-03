from __future__ import annotations

import pytest
from pydantic import ValidationError

from airlock.shared.bridge_protocol import (
    MAX_SKEW,
    CatalogStudy,
    ClaimRequest,
    SignatureError,
    sign,
    verify,
)

KEYS = {"k1": b"k" * 32, "k2": b"x" * 32}


def test_sign_and_verify_roundtrip() -> None:
    h = sign("k1", KEYS["k1"], "POST", "/bridge/jobs/claim", b'{"a":1}', now=1000)
    assert verify(h, "POST", "/bridge/jobs/claim", b'{"a":1}', KEYS, now=1000) == ("k1", h["x-airlock-nonce"])


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"body": b'{"a":2}'}, "bad signature"),
        ({"path": "/bridge/jobs/claim?x=1"}, "bad signature"),
        ({"method": "PUT"}, "bad signature"),
        ({"now": 1000 + MAX_SKEW + 1}, "timestamp outside the window"),
        ({"now": 1000 - MAX_SKEW - 1}, "timestamp outside the window"),
        ({"keys": {"k2": KEYS["k2"]}}, "unknown key id"),
        ({"keys": {"k1": KEYS["k2"]}}, "bad signature"),
    ],
)
def test_verify_rejects(change: dict[str, object], reason: str) -> None:
    h = sign("k1", KEYS["k1"], "POST", "/bridge/jobs/claim", b'{"a":1}', now=1000)
    args: dict[str, object] = {
        "method": "POST",
        "path": "/bridge/jobs/claim",
        "body": b'{"a":1}',
        "keys": KEYS,
        "now": 1000,
    } | change
    with pytest.raises(SignatureError) as exc:
        verify(h, args["method"], args["path"], args["body"], args["keys"], now=args["now"])  # type: ignore[arg-type]
    assert exc.value.reason == reason


def test_malformed_headers() -> None:
    h = sign("k1", KEYS["k1"], "GET", "/", b"", now=1000) | {"x-airlock-nonce": "zz"}
    with pytest.raises(SignatureError, match="malformed"):
        verify(h, "GET", "/", b"", KEYS, now=1000)


def test_schemas_refuse_unknown_fields_and_bad_values() -> None:
    with pytest.raises(ValidationError):
        ClaimRequest.model_validate({"worker": "w", "types": ["catalog.refresh"], "grant": True})
    with pytest.raises(ValidationError):
        ClaimRequest.model_validate({"worker": "w; drop", "types": ["catalog.refresh"]})
    with pytest.raises(ValidationError):
        ClaimRequest.model_validate({"worker": "w", "types": ["shell.exec"]})
    with pytest.raises(ValidationError):
        CatalogStudy.model_validate(
            {"study_uid": "1.2.x", "study_date": "2026-01-01", "modality": "CT", "complete": True}
        )
