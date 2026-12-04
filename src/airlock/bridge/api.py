"""Client for the portal's bridge API (ARCHITECTURE § 3): mutual TLS plus HMAC signing.

The bridge only ever opens connections outward to the portal; the portal never calls in.
"""

from __future__ import annotations

import base64
import hashlib
import ssl
import uuid
from collections.abc import Generator, Sequence
from pathlib import Path
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel

from airlock.config import BridgeSettings
from airlock.shared.bridge_protocol import (
    Ack,
    CatalogResult,
    CatalogUpdate,
    ClaimRequest,
    ClaimResponse,
    Complete,
    DeclaredIdentity,
    EidClaim,
    Fail,
    Heartbeat,
    JobOut,
    JobProgress,
    JobType,
    PatientQuery,
    Stage,
    WithdrawalReason,
    WithdrawalResult,
    Withdrawals,
    sign,
)

M = TypeVar("M", bound=BaseModel)


class BridgeApiError(RuntimeError):
    def __init__(self, status: int, path: str) -> None:
        super().__init__(f"bridge API {path}: HTTP {status}")
        self.status = status


class HmacAuth(httpx.Auth):
    requires_request_body = True

    def __init__(self, key_id: str, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("bridge HMAC key must be at least 32 bytes")
        self.key_id, self.key = key_id, key

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response]:
        request.headers.update(
            sign(self.key_id, self.key, request.method, request.url.raw_path.decode(), request.content)
        )
        yield request


def tls_context(settings: BridgeSettings) -> ssl.SSLContext:
    """Server verification against the portal CA, plus our client certificate.

    An explicit SSLContext: recent httpx versions ignore the old ``cert=`` argument.
    """
    ctx = ssl.create_default_context(cafile=str(settings.portal_ca) if settings.portal_ca else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if settings.client_cert and settings.client_key:
        ctx.load_cert_chain(str(settings.client_cert), str(settings.client_key))
    return ctx


def http_client(settings: BridgeSettings) -> httpx.Client:
    key = base64.b64decode(settings.hmac_key.get_secret_value())
    # trust_env=False: never route through an environment proxy. A TLS-inspecting proxy
    # would strip the client certificate, and the bridge must reach the portal directly.
    return httpx.Client(
        trust_env=False,
        base_url=settings.portal_url,
        verify=tls_context(settings),
        auth=HmacAuth(settings.hmac_key_id, key),
        timeout=httpx.Timeout(30, connect=10),
        headers={"user-agent": "airlock-bridge"},
        follow_redirects=False,
    )


PACK_CHUNK = 8 << 20  # below the portal's 16 MiB per request


class BridgeApi:
    def __init__(self, client: httpx.Client, worker: str) -> None:
        self.http, self.worker = client, worker

    def _post(self, path: str, message: BaseModel, out: type[M], *, lost_ok: bool = False) -> M | None:
        r = self.http.post(
            path, content=message.model_dump_json().encode(), headers={"content-type": "application/json"}
        )
        if lost_ok and r.status_code == 409:
            return None
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, path)
        return out.model_validate_json(r.content)

    def claim(self, types: Sequence[JobType], *, max_jobs: int = 1, lease_seconds: int = 300) -> list[JobOut]:
        req = ClaimRequest(
            worker=self.worker, types=list(types), max_jobs=max_jobs, lease_seconds=lease_seconds
        )
        res = self._post("/bridge/jobs/claim", req, ClaimResponse)
        assert res is not None
        return res.jobs

    def heartbeat(self, job_id: uuid.UUID, *, lease_seconds: int = 300) -> bool:
        """False: the job is no longer ours (lease lost); stop working on it."""
        return (
            self._post(
                f"/bridge/jobs/{job_id}/heartbeat",
                Heartbeat(worker=self.worker, lease_seconds=lease_seconds),
                Ack,
                lost_ok=True,
            )
            is not None
        )

    def progress(
        self,
        job_id: uuid.UUID,
        stage: Stage,
        done: int | None = None,
        total: int | None = None,
        part: int | None = None,
        parts: int | None = None,
    ) -> bool:
        """What the job is doing now (SPEC D96). False: the lease is lost."""
        return (
            self._post(
                f"/bridge/jobs/{job_id}/progress",
                JobProgress(worker=self.worker, stage=stage, done=done, total=total, part=part, parts=parts),
                Ack,
                lost_ok=True,
            )
            is not None
        )

    def complete(self, job_id: uuid.UUID, result: dict[str, Any] | None = None) -> bool:
        return (
            self._post(
                f"/bridge/jobs/{job_id}/complete",
                Complete(worker=self.worker, result=result or {}),
                Ack,
                lost_ok=True,
            )
            is not None
        )

    def fail(self, job_id: uuid.UUID, error: str, *, retryable: bool = True) -> bool:
        return (
            self._post(
                f"/bridge/jobs/{job_id}/fail",
                Fail(worker=self.worker, error=error[:4000], retryable=retryable),
                Ack,
                lost_ok=True,
            )
            is not None
        )

    def catalog(self, update: CatalogUpdate) -> CatalogResult:
        res = self._post("/bridge/catalog", update, CatalogResult)
        assert res is not None
        return res

    def withdraw(self, study_uids: Sequence[str], reason: WithdrawalReason) -> WithdrawalResult:
        res = self._post(
            "/bridge/withdrawals", Withdrawals(study_uids=list(study_uids), reason=reason), WithdrawalResult
        )
        assert res is not None
        return res

    def metrics(self) -> str:
        r = self.http.get("/bridge/metrics")
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, "/bridge/metrics")
        return r.text

    # -- deliveries (SPEC § 7) ------------------------------------------------------------------

    def report(self, study_uid: str) -> bytes | None:
        r = self.http.get(f"/bridge/reports/{study_uid}")
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, "/bridge/reports")
        return r.content

    def put_report(self, study_uid: str, pdf: bytes) -> None:
        r = self.http.put(
            f"/bridge/reports/{study_uid}", content=pdf, headers={"content-type": "application/pdf"}
        )
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, "/bridge/reports")

    def put_preview(self, request_id: str, study_uid: str, archive: bytes) -> None:
        r = self.http.put(
            f"/bridge/previews/{request_id}/{study_uid}",
            content=archive,
            headers={"content-type": "application/zip"},
        )
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, "/bridge/previews")

    def put_pack(self, request_id: str, kind: str, file: Path, *, chunk: int = PACK_CHUNK) -> None:
        """Upload in chunks; on 409 the portal says where to resume (one retry per chunk)."""
        size = file.stat().st_size
        digest = hashlib.sha256()
        with file.open("rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
        path = f"/bridge/packs/{request_id}/{kind}?sha256={digest.hexdigest()}"
        offset = 0
        resumed = False
        with file.open("rb") as f:
            while offset < size:
                f.seek(offset)
                body = f.read(chunk)
                end = offset + len(body) - 1
                r = self.http.put(
                    path,
                    content=body,
                    headers={
                        "content-range": f"bytes {offset}-{end}/{size}",
                        "content-type": "application/octet-stream",
                    },
                )
                if r.status_code == 409 and not resumed and "offset" in r.json():
                    offset, resumed = int(r.json()["offset"]), True
                    continue
                if r.status_code != 200:
                    raise BridgeApiError(r.status_code, "/bridge/packs")
                offset, resumed = end + 1, False

    # -- uploads (SPEC § 10.4) -----------------------------------------------------------------------------

    def get_declared(self, upload_id: str) -> DeclaredIdentity:
        path = f"/bridge/uploads/{upload_id}/declared"
        r = self.http.get(path)
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, "/bridge/uploads/declared")
        return DeclaredIdentity.model_validate_json(r.content)

    def get_eid_claim(self, flow_id: str) -> EidClaim | None:
        """The ROeID identity to match; None once the flow is gone or answered."""
        r = self.http.get(f"/bridge/eid/{flow_id}")
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, "/bridge/eid")
        return EidClaim.model_validate_json(r.content)

    def get_patient_query(self, search_id: str) -> PatientQuery | None:
        """What staff typed to find a patient; None once the search is gone or answered."""
        r = self.http.get(f"/bridge/searches/{search_id}")
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise BridgeApiError(r.status_code, "/bridge/searches")
        return PatientQuery.model_validate_json(r.content)

    def get_upload_file(self, upload_id: str, file_id: str, dest: Path, *, sha256: str | None) -> None:
        """Stream one scanned upload file to ``dest`` and check its hash."""
        path = f"/bridge/uploads/{upload_id}/files/{file_id}"
        digest = hashlib.sha256()
        with self.http.stream("GET", path) as r:
            if r.status_code != 200:
                raise BridgeApiError(r.status_code, "/bridge/uploads")
            with dest.open("wb") as out:
                for block in r.iter_bytes(1 << 20):
                    digest.update(block)
                    out.write(block)
        if sha256 and digest.hexdigest() != sha256:
            dest.unlink(missing_ok=True)
            raise BridgeApiError(502, "/bridge/uploads (hash mismatch)")
