"""Signed requests to the bridge vhost, as nginx would forward them after mutual TLS."""

from __future__ import annotations

import json
from typing import Any

from fastapi.testclient import TestClient

from airlock.shared.bridge_protocol import sign
from tests.conftest import BRIDGE_KEY, BRIDGE_KEY_ID


class Signer:
    def __init__(
        self, key_id: str = BRIDGE_KEY_ID, key: bytes = BRIDGE_KEY, mtls: str | None = "SUCCESS"
    ) -> None:
        self.key_id, self.key, self.mtls = key_id, key, mtls

    def headers(self, method: str, path: str, content: bytes) -> dict[str, str]:
        h = sign(self.key_id, self.key, method, path, content)
        if self.mtls is not None:
            h["x-client-verify"] = self.mtls
        return h


class BridgeClient:
    """Wraps a TestClient; every request is signed unless ``signer`` is None."""

    def __init__(self, client: TestClient, signer: Signer | None = None) -> None:
        self.client, self.signer = client, signer if signer is not None else Signer()
        self.app = client.app

    def request(
        self,
        method: str,
        path: str,
        data: Any = None,
        *,
        signer: Signer | bool | None = True,
        headers: dict[str, str] | None = None,
    ) -> Any:
        content = json.dumps(data).encode() if data is not None else b""
        h = {"content-type": "application/json"} if data is not None else {}
        use = self.signer if signer is True else signer
        if use:
            h |= use.headers(method, path, content)
        return self.client.request(method, path, content=content, headers=h | (headers or {}))

    def get(self, path: str, **kw: Any) -> Any:
        return self.request("GET", path, **kw)

    def post(self, path: str, data: Any = None, **kw: Any) -> Any:
        return self.request("POST", path, data, **kw)
