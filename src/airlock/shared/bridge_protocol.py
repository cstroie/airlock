"""The bridge channel contract (ARCHITECTURE § 3): message schemas and request signing.

Shared by both roles, pydantic only: the DMZ host imports it without DICOM libraries.

Every request is signed with HMAC-SHA256 on top of mutual TLS, so a stolen client
certificate alone is not enough. The signature covers method, path with query, a
timestamp, a single-use nonce and the SHA-256 of the body:

    X-Airlock-Key:        key id (two keys may be valid during rotation)
    X-Airlock-Timestamp:  Unix seconds; accepted within ±MAX_SKEW
    X-Airlock-Nonce:      32 hex chars; each nonce is accepted once
    X-Airlock-Signature:  hex HMAC-SHA256(key, canonical request)
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
import uuid
from collections.abc import Mapping
from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

MAX_CANDIDATES = 25
KEY_HEADER = "x-airlock-key"
TS_HEADER = "x-airlock-timestamp"
NONCE_HEADER = "x-airlock-nonce"
SIG_HEADER = "x-airlock-signature"
MAX_SKEW = 60  # seconds
NONCE_RE = re.compile(r"[0-9a-f]{32}")
KEY_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")


class SignatureError(Exception):
    """Missing, stale or wrong signature. ``reason`` is for logs, never for the client."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def canonical(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    return "\n".join(
        ("airlock-bridge-v1", method.upper(), path, timestamp, nonce, hashlib.sha256(body).hexdigest())
    ).encode()


def sign(
    key_id: str, key: bytes, method: str, path: str, body: bytes, *, now: float | None = None
) -> dict[str, str]:
    timestamp = str(int(now if now is not None else time.time()))
    nonce = secrets.token_hex(16)
    mac = hmac.new(key, canonical(method, path, timestamp, nonce, body), hashlib.sha256).hexdigest()
    return {KEY_HEADER: key_id, TS_HEADER: timestamp, NONCE_HEADER: nonce, SIG_HEADER: mac}


def verify(
    headers: Mapping[str, str],
    method: str,
    path: str,
    body: bytes,
    keys: Mapping[str, bytes],
    *,
    now: float | None = None,
) -> tuple[str, str]:
    """Check the signature; returns (key id, nonce). The caller enforces nonce uniqueness."""
    key_id = headers.get(KEY_HEADER, "")
    timestamp = headers.get(TS_HEADER, "")
    nonce = headers.get(NONCE_HEADER, "")
    signature = headers.get(SIG_HEADER, "")
    if not (KEY_ID_RE.fullmatch(key_id) and timestamp.isdigit() and NONCE_RE.fullmatch(nonce) and signature):
        raise SignatureError("malformed headers")
    key = keys.get(key_id)
    if key is None:
        raise SignatureError("unknown key id")
    current = now if now is not None else time.time()
    if abs(current - int(timestamp)) > MAX_SKEW:
        raise SignatureError("timestamp outside the window")
    expected = hmac.new(key, canonical(method, path, timestamp, nonce, body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise SignatureError("bad signature")
    return key_id, nonce


# -- messages ---------------------------------------------------------------------------


class JobType(StrEnum):
    CATALOG_REFRESH = "catalog.refresh"
    CATALOG_RECONCILE = "catalog.reconcile"
    PREVIEW_RENDER = "preview.render"
    PACK_BUILD = "pack.build"
    REPORT_FETCH = "report.fetch"
    UPLOAD_IMPORT = "upload.import"
    TICKET_RESOLVE = "ticket.resolve"
    EID_MATCH = "eid.match"
    PATIENT_SEARCH = "patient.search"


class Stage(StrEnum):
    """What a running job is doing; shown to people waiting for it (SPEC D96). Codes only:
    the portal translates them, and no event carries patient data."""

    RETRIEVING = "retrieving"  # C-GET from the PACS; done/total are instances
    COMPRESSING = "compressing"  # JPEG 2000 lossless; instances
    RENDERING = "rendering"  # preview frames; series
    BUILDING = "building"  # DICOMDIR, reports, manifest, archive
    UPLOADING = "uploading"  # to the portal
    SEARCHING = "searching"  # HippoBridge or PACS lookup
    MATCHING = "matching"  # identity match of an upload or an eID
    IMPORTING = "importing"  # C-STORE to the PACS; instances


class _Msg(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


Worker = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")]
HospitalKey = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._/-]{1,64}$")]
Uid = Annotated[str, StringConstraints(pattern=r"^[0-9]+(\.[0-9]+)*$", max_length=64)]
ShortText = Annotated[str, StringConstraints(max_length=200, strip_whitespace=True)]


class ClaimRequest(_Msg):
    worker: Worker
    types: list[JobType] = Field(min_length=1)
    max_jobs: int = Field(default=1, ge=1, le=10)
    lease_seconds: int = Field(default=300, ge=30, le=3600)


class JobOut(_Msg):
    id: uuid.UUID
    type: JobType
    payload: dict[str, Any]
    attempts: int
    lease_until: datetime


class ClaimResponse(_Msg):
    jobs: list[JobOut]


class Heartbeat(_Msg):
    worker: Worker
    lease_seconds: int = Field(default=300, ge=30, le=3600)


class JobProgress(_Msg):
    worker: Worker
    stage: Stage
    done: int | None = Field(default=None, ge=0, le=10_000_000)
    total: int | None = Field(default=None, ge=0, le=10_000_000)
    part: int | None = Field(default=None, ge=1, le=1000)  # "study 2 of 3"
    parts: int | None = Field(default=None, ge=1, le=1000)


class Complete(_Msg):
    worker: Worker
    result: dict[str, Any] = Field(default_factory=dict)


class Fail(_Msg):
    worker: Worker
    error: str = Field(max_length=4000)
    retryable: bool = True


class Ack(_Msg):
    ok: bool


class CatalogPatient(_Msg):
    hospital_key: HospitalKey
    cnp_hash: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None = None  # HMAC of the CNP
    display_name: ShortText = Field(min_length=1)
    birth_date: date
    sex: Literal["M", "F"] | None = None


class CatalogStudy(_Msg):
    study_uid: Uid
    accession: Annotated[str, StringConstraints(max_length=64)] | None = None
    study_date: date
    modality: Annotated[str, StringConstraints(max_length=32)]
    description: ShortText = ""
    complete: bool
    report_status: Literal["none", "preliminary", "final"] = "none"
    report_source: Literal["radiology", "orthopedic"] | None = None


class CatalogUpdate(_Msg):
    """One patient's catalogue. With ``snapshot``, the list is complete: any study the
    portal holds for this patient and that is missing here is withdrawn (SPEC § 11)."""

    patient: CatalogPatient
    studies: list[CatalogStudy] = Field(max_length=2000)
    snapshot: bool = True


class CatalogResult(_Msg):
    patient_id: uuid.UUID
    added: int
    updated: int
    withdrawn: int
    moved: int


class WithdrawalReason(StrEnum):
    MISSING = "missing"  # not in PACS any more (deleted or moved)
    MOVED = "moved"  # now belongs to another patient
    MERGED = "merged"  # patient merged or split
    CORRECTED = "corrected"  # staff or RIS correction


class Withdrawals(_Msg):
    study_uids: list[Uid] = Field(min_length=1, max_length=500)
    reason: WithdrawalReason


class WithdrawalResult(_Msg):
    withdrawn: int
    unknown: int


# -- upload.import (SPEC § 10.4) ---------------------------------------------------------------------


class ImportedStudy(_Msg):
    """One study found in an upload, as the bridge read and matched it. ``source_*`` are the
    file's own demographics (shown to the reviewer beside the hospital's); a national ID in
    PatientID is masked by the bridge."""

    study_uid: Uid
    study_date: str = Field(default="", max_length=8)
    modality: str = Field(default="", max_length=64)
    description: str = Field(default="", max_length=64)
    instances: int = Field(ge=0)
    source_name: str = Field(default="", max_length=200)
    source_birth_date: str = Field(default="", max_length=8)
    source_patient_id: str = Field(default="", max_length=64)
    differences: list[str] = Field(default_factory=list, max_length=10)
    id_equal: bool = False
    exists: bool = False  # nothing of it can be imported: already in the PACS, or refused (conflict)
    # M17: what the PACS already holds of this study. new: absent; partial: some whole series are
    # new; present: every series is there; conflict: same UID, different content (refused).
    status: str = Field(default="new", pattern=r"^(new|partial|present|conflict)$")
    series_new: int = Field(default=0, ge=0)
    series_skipped: int = Field(default=0, ge=0)
    instances_new: int = Field(default=0, ge=0)  # instances of the series that would be imported
    conflicts: list[str] = Field(default_factory=list, max_length=10)
    imported: bool = False
    thumbnail: str = Field(default="", max_length=24000)  # base64 WebP of one image, for review


class UploadImportResult(_Msg):
    outcome: str = Field(pattern=r"^(imported|review)$")
    reason: str = Field(default="", max_length=64)  # why it went to review
    studies: list[ImportedStudy] = Field(default_factory=list, max_length=200)
    documents: int = Field(default=0, ge=0)  # PDF / images converted (one study)
    invalid: int = Field(default=0, ge=0)  # files that are not readable DICOM
    skipped: int = Field(default=0, ge=0)  # DICOMDIR, unknown types
    # Provider accounts: the hospital key the declared identity resolved to (exact match only).
    hospital_key: str = Field(default="", max_length=64)


class DeclaredIdentity(_Msg):
    """What a provider declared for the patient of an upload (M7b). Sent to the bridge only;
    the CNP never comes back to the portal."""

    id_kind: str = Field(pattern=r"^(cnp|hospital)$")
    id: str = Field(min_length=1, max_length=64)
    family: str = Field(min_length=1, max_length=64)
    given: str = Field(min_length=1, max_length=64)
    birth: date


class EidClaim(_Msg):
    """The identity from a ROeID sign-in (M8), for the bridge to match in HippoBridge.
    The CNP is erased on the portal as soon as the bridge answers."""

    cnp: str = Field(pattern=r"^[1-9][0-9]{12}$")
    family: str = Field(min_length=1, max_length=64)
    given: str = Field(min_length=1, max_length=64)
    birth: date


class EidMatchResult(_Msg):
    hospital_key: str = Field(default="", max_length=64)  # empty: no exact match


class PatientQuery(_Msg):
    """What staff typed to find a patient (Hipocrate id, CNP or name), for the bridge to look
    up in HippoBridge. Sealed on the portal and erased as soon as the bridge answers."""

    query: str = Field(min_length=3, max_length=100)


class PatientCandidate(_Msg):
    """A patient that fits the query: never the CNP. ``his`` comes from Hipocrate; ``pacs`` is
    known only to the PACS (e.g. orthopedics, outpatients) under a surrogate key."""

    hospital_key: str = Field(pattern=r"^[A-Za-z0-9]{1,64}$")
    display_name: str = Field(max_length=200)
    birth_date: date | None = None
    sex: Literal["M", "F"] | None = None
    source: Literal["his", "pacs"] = "his"


class PatientSearchResult(_Msg):
    candidates: list[PatientCandidate] = Field(default_factory=list, max_length=MAX_CANDIDATES)
    truncated: bool = False  # HippoBridge stops at 20, the PACS at its cap: ask for a narrower query
