"""Uploads (SPEC § 10.1-10.3): batches of files sent with tus, staged encrypted, scanned,
then handed to the bridge (``upload.import``). The portal never parses DICOM; it only
recognises file types by their first bytes and checks archives against limits.

Staging format: ``files/uploads/<upload>/<file>.sealed`` is a sequence of frames, each a
4-byte big-endian length and ``SecretBox.seal(chunk, "upload:<file>:<n>")``; the frame
number in the purpose keeps frames from being reordered or moved between files.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import socket
import struct
import tempfile
import uuid
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, files
from airlock.portal.crypto import SecretBox, new_token, token_hash
from airlock.portal.models import (
    OPEN_UPLOAD,
    Patient,
    PatientKey,
    ProviderUser,
    Upload,
    UploadChannel,
    UploadFile,
    UploadLink,
    UploadStatus,
)
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.jobs_portal import enqueue_once
from airlock.portal.services.patients import patient_by_key
from airlock.shared.bridge_protocol import JobType, UploadImportResult
from airlock.shared.db import utcnow

FRAME = struct.Struct(">I")
MAX_PIN_ATTEMPTS = 5
# Never forwarded (SPEC § 10.2); the browser drops them first, the server refuses them.
DROPPED_NAMES = re.compile(
    r"(^|/)(autorun\.inf|desktop\.ini|thumbs\.db|\.ds_store)$|"
    r"\.(exe|dll|com|bat|cmd|scr|msi|ps1|vbs|js|jar|sh|app|lnk|cpl|sys|drv|ocx)$",
    re.IGNORECASE,
)
_NAME_PART = re.compile(r"[^\w .()+,=@-]", re.UNICODE)


class UploadError(Exception):
    """A tus request that cannot be applied; ``status`` is the HTTP status for the client."""

    def __init__(self, status: int, reason: str, offset: int | None = None) -> None:
        super().__init__(reason)
        self.status, self.reason, self.offset = status, reason, offset


def clean_name(raw: str) -> str | None:
    """A relative path inside the batch: no drive, no ``..``, harmless characters."""
    parts = []
    for part in raw.replace("\\", "/").split("/"):
        part = _NAME_PART.sub("_", part.strip())[:100]
        if part in ("", ".", ".."):
            continue
        parts.append(part)
    while parts and len("/".join(parts)) > 255:
        parts.pop(0)  # keep the deepest folders, whole
    return "/".join(parts) or None


def _sealed_path(settings: PortalSettings, upload_id: uuid.UUID, file_id: uuid.UUID) -> Path:
    folder = files.path(settings, "uploads", upload_id.hex)
    folder.mkdir(parents=True, exist_ok=True)
    return folder / f"{file_id.hex}.sealed"


def box_for(settings: PortalSettings) -> SecretBox:
    key = settings.upload_key.get_secret_value()
    if not key:
        raise RuleViolation("upload.unavailable")
    return SecretBox(key)


def _purpose(file_id: uuid.UUID, n: int) -> str:
    return f"upload:{file_id}:{n}"


# -- creating uploads ------------------------------------------------------------------------------------


def _new(
    db: Session,
    *,
    channel: UploadChannel,
    patient: Patient | None,
    ip: str | None,
    requester_id: uuid.UUID | None = None,
    link_id: uuid.UUID | None = None,
    staff_id: uuid.UUID | None = None,
    provider_user_id: uuid.UUID | None = None,
    settings: PortalSettings,
) -> Upload:
    try:
        if files.used_percent(settings) >= settings.disk_refuse_percent:
            raise RuleViolation("upload.disk_full")
    except OSError:
        pass
    upload = Upload(
        id=uuid.uuid4(),
        channel=channel,
        status=UploadStatus.OPEN,
        patient_id=patient.id if patient else None,
        requester_id=requester_id,
        link_id=link_id,
        staff_id=staff_id,
        provider_user_id=provider_user_id,
        ip=ip,
        summary={},
        match_result={},
        imported_study_uids=[],
    )
    db.add(upload)
    db.flush()
    audit.record(
        db,
        actor_type="staff"
        if staff_id
        else ("requester" if requester_id else ("provider" if provider_user_id else "anonymous")),
        actor_id=staff_id or requester_id or provider_user_id,
        action="upload.start",
        subject_type="patient" if patient else "upload",
        subject_id=patient.id if patient else upload.id,
        ip=ip,
        details={
            "upload": str(upload.id),
            "channel": str(channel),
            "link": str(link_id) if link_id else None,
        },
    )
    return upload


def start_patient(
    db: Session, *, requester_id: uuid.UUID, patient: Patient, settings: PortalSettings, ip: str | None
) -> Upload:
    """An account holder with an effective grant (checked by the caller); always reviewed."""
    count = db.scalar(
        select(Upload.id)
        .where(Upload.requester_id == requester_id, Upload.status == UploadStatus.OPEN)
        .limit(1)
        .offset(2)
    )
    if count is not None:
        raise RuleViolation("upload.too_many_open")
    return _new(
        db,
        channel=UploadChannel.PATIENT,
        patient=patient,
        requester_id=requester_id,
        settings=settings,
        ip=ip,
    )


def start_desk(
    db: Session, *, staff_id: uuid.UUID, patient: Patient, settings: PortalSettings, ip: str | None
) -> Upload:
    return _new(db, channel=UploadChannel.DESK, patient=patient, staff_id=staff_id, settings=settings, ip=ip)


def create_file(
    db: Session, settings: PortalSettings, upload: Upload, *, name: str, length: int
) -> UploadFile:
    if upload.status != UploadStatus.OPEN:
        raise UploadError(409, "upload.closed")
    clean = clean_name(name)
    if clean is None:
        raise UploadError(400, "upload.bad_name")
    if DROPPED_NAMES.search(clean):
        raise UploadError(415, "upload.dropped_file")
    if length <= 0:
        raise UploadError(400, "upload.empty_file")
    if upload.file_count >= settings.upload_max_files:
        raise UploadError(413, "upload.too_many_files")
    quota = settings.upload_max_bytes
    if upload.link_id is not None:
        link = db.get(UploadLink, upload.link_id)
        quota = min(quota, link.quota_bytes) if link else quota
    if upload.total_bytes + length > quota:
        raise UploadError(413, "upload.too_large")
    f = UploadFile(
        id=uuid.uuid4(), upload_id=upload.id, name=clean, length=length, offset=0, frames=0, stored=0
    )
    db.add(f)
    upload.file_count += 1
    upload.total_bytes += length
    db.flush()
    _sealed_path(settings, upload.id, f.id).touch()
    return f


def append(
    db: Session,
    settings: PortalSettings,
    box: SecretBox,
    upload: Upload,
    f: UploadFile,
    *,
    offset: int,
    data: bytes,
) -> int:
    """tus PATCH: ``data`` goes at ``offset``, which must be where the file stands now."""
    if upload.status != UploadStatus.OPEN:
        raise UploadError(409, "upload.closed")
    if offset != f.offset:
        raise UploadError(409, "upload.offset", offset=f.offset)
    if not data:
        return f.offset
    if len(data) > settings.upload_chunk_max:
        raise UploadError(413, "upload.chunk_too_large")
    if f.offset + len(data) > f.length:
        raise UploadError(400, "upload.past_end", offset=f.offset)
    sealed = box.seal(data, _purpose(f.id, f.frames))
    target = _sealed_path(settings, upload.id, f.id)
    frame = FRAME.pack(len(sealed)) + sealed
    with target.open("r+b") as out:
        out.truncate(f.stored)  # drop a frame whose transaction did not commit
        out.seek(f.stored)
        out.write(frame)
        out.flush()
    f.stored += len(frame)
    f.frames += 1
    f.offset += len(data)
    return f.offset


def read(settings: PortalSettings, box: SecretBox, f: UploadFile) -> Iterator[bytes]:
    """The clear content, frame by frame."""
    target = _sealed_path(settings, f.upload_id, f.id)
    with target.open("rb") as src:
        for n in range(f.frames):
            head = src.read(FRAME.size)
            if len(head) != FRAME.size:
                raise ValueError("truncated staging file")
            (size,) = FRAME.unpack(head)
            yield box.open(src.read(size), _purpose(f.id, n))


def submit(db: Session, upload: Upload, *, summary: dict[str, Any], note: str, ip: str | None) -> None:
    if upload.status != UploadStatus.OPEN:
        raise RuleViolation("upload.closed")
    if not upload.files:
        raise RuleViolation("upload.no_files")
    if not all(f.complete for f in upload.files):
        raise RuleViolation("upload.incomplete")
    upload.status, upload.submitted_at = UploadStatus.SUBMITTED, utcnow()
    upload.summary = _bounded_summary(summary)
    upload.note = " ".join(note.split())[:1000] or None
    if upload.link_id is not None:
        link = db.get(UploadLink, upload.link_id)
        if link is not None:
            link.used_at = utcnow()
    audit.record(
        db,
        actor_type="staff" if upload.staff_id else ("requester" if upload.requester_id else "anonymous"),
        actor_id=upload.staff_id or upload.requester_id,
        action="upload.submit",
        subject_type="patient",
        subject_id=upload.patient_id,
        ip=ip,
        details={"upload": str(upload.id), "files": upload.file_count, "bytes": upload.total_bytes},
    )


def _bounded_summary(raw: dict[str, Any]) -> dict[str, Any]:
    """The browser's reading of the headers: kept small and of plain types (display only)."""
    studies = raw.get("studies") if isinstance(raw, dict) else None
    out: list[dict[str, str]] = []
    if isinstance(studies, list):
        for s in studies[:50]:
            if isinstance(s, dict):
                out.append({k: str(v)[:128] for k, v in list(s.items())[:12] if isinstance(k, str)})
    return {"studies": out}


def discard(
    db: Session,
    settings: PortalSettings,
    upload: Upload,
    *,
    actor: tuple[str, uuid.UUID | None],
    ip: str | None,
    reason: str = "",
) -> None:
    if upload.status not in (UploadStatus.OPEN, UploadStatus.REVIEW, UploadStatus.SUBMITTED):
        raise RuleViolation("upload.closed")
    upload.status, upload.closed_at = UploadStatus.DISCARDED, utcnow()
    delete_files(settings, upload)
    audit.record(
        db,
        actor_type=actor[0],
        actor_id=actor[1],
        action="upload.discard",
        subject_type="patient",
        subject_id=upload.patient_id,
        ip=ip,
        details={"upload": str(upload.id), "reason": reason[:200]},
    )


def delete_files(settings: PortalSettings, upload: Upload) -> None:
    files.remove(files.path(settings, "uploads", upload.id.hex))
    upload.files_deleted_at = utcnow()


def for_patient(db: Session, patient_id: uuid.UUID, limit: int = 50) -> list[Upload]:
    return list(
        db.scalars(
            select(Upload)
            .where(Upload.patient_id == patient_id)
            .order_by(Upload.created_at.desc())
            .limit(limit)
        )
    )


def for_requester(db: Session, requester_id: uuid.UUID, patient_id: uuid.UUID) -> list[Upload]:
    return list(
        db.scalars(
            select(Upload)
            .where(Upload.requester_id == requester_id, Upload.patient_id == patient_id)
            .order_by(Upload.created_at.desc())
            .limit(20)
        )
    )


# -- one-time provider links --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NewLink:
    link: UploadLink
    token: str
    pin: str


def _pin_hash(link_id: uuid.UUID, pin: str) -> str:
    return token_hash(f"upload-link:{link_id}:{pin}")


def create_link(
    db: Session,
    *,
    patient: Patient,
    provider_name: str,
    note: str,
    days: int,
    staff_id: uuid.UUID,
    settings: PortalSettings,
    ip: str | None,
) -> NewLink:
    name = " ".join(provider_name.split())[:200]
    if len(name) < 3:
        raise RuleViolation("upload.provider_required")
    if not 1 <= days <= settings.upload_link_days:
        raise RuleViolation("upload.bad_days")
    token, pin = new_token(), f"{secrets.randbelow(10**6):06d}"
    link = UploadLink(
        id=uuid.uuid4(),
        token_hash=token_hash(token),
        patient_id=patient.id,
        provider_name=name,
        note=" ".join(note.split())[:500] or None,
        quota_bytes=settings.upload_max_bytes,
        created_by=staff_id,
        expires_at=utcnow() + timedelta(days=days),
        pin_attempts=0,
    )
    link.pin_hash = _pin_hash(link.id, pin)
    db.add(link)
    db.flush()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="upload.link_create",
        subject_type="patient",
        subject_id=patient.id,
        ip=ip,
        details={"link": str(link.id), "provider": name, "days": days},
    )
    return NewLink(link, token, pin)


def link_usable(link: UploadLink | None) -> bool:
    return (
        link is not None
        and link.revoked_at is None
        and link.used_at is None
        and link.locked_at is None
        and link.expires_at > utcnow()
    )


def link_by_token(db: Session, token: str) -> UploadLink | None:
    if not token or len(token) > 128:
        return None
    link = db.scalar(select(UploadLink).where(UploadLink.token_hash == token_hash(token)))
    return link if link_usable(link) else None


def check_link_pin(db: Session, link: UploadLink, pin: str, *, ip: str | None) -> bool:
    digits = "".join(ch for ch in pin if ch.isdigit())[:6]
    if hmac.compare_digest(_pin_hash(link.id, digits), link.pin_hash):
        return True
    link.pin_attempts += 1
    if link.pin_attempts >= MAX_PIN_ATTEMPTS:
        link.locked_at = utcnow()
        audit.record(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="upload.link_locked",
            subject_type="patient",
            subject_id=link.patient_id,
            ip=ip,
            details={"link": str(link.id)},
        )
    return False


def upload_for_link(db: Session, link: UploadLink, *, settings: PortalSettings, ip: str | None) -> Upload:
    """The link's one upload: reopened while it is still being sent."""
    existing = db.scalar(select(Upload).where(Upload.link_id == link.id, Upload.status == UploadStatus.OPEN))
    if existing is not None:
        return existing
    patient = db.get(Patient, link.patient_id)
    assert patient is not None
    return _new(db, channel=UploadChannel.LINK, patient=patient, link_id=link.id, settings=settings, ip=ip)


def revoke_link(db: Session, link: UploadLink, *, staff_id: uuid.UUID, ip: str | None) -> None:
    if link.revoked_at is not None:
        return
    link.revoked_at = utcnow()
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="upload.link_revoke",
        subject_type="patient",
        subject_id=link.patient_id,
        ip=ip,
        details={"link": str(link.id)},
    )


def links_for_patient(db: Session, patient_id: uuid.UUID) -> list[UploadLink]:
    return list(
        db.scalars(
            select(UploadLink)
            .where(UploadLink.patient_id == patient_id)
            .order_by(UploadLink.created_at.desc())
            .limit(20)
        )
    )


# -- scanning (SPEC § 10.3) ------------------------------------------------------------------------------


class Scanner(Protocol):
    def scan(self, chunks: Iterable[bytes]) -> str | None:
        """The malware name, or None when clean. Raises OSError when the scanner is unreachable."""


class Clamd:
    """clamd INSTREAM over its Unix socket. clamd's ``StreamMaxLength`` must cover the
    largest single file (OPERATIONS § 14)."""

    def __init__(self, socket_path: str, timeout: float = 300.0) -> None:
        self.socket_path, self.timeout = socket_path, timeout

    def scan(self, chunks: Iterable[bytes]) -> str | None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect(self.socket_path)
            s.sendall(b"zINSTREAM\0")
            for chunk in chunks:
                for i in range(0, len(chunk), 1 << 20):
                    part = chunk[i : i + (1 << 20)]
                    s.sendall(FRAME.pack(len(part)) + part)
            s.sendall(FRAME.pack(0))
            reply = b""
            while not reply.endswith(b"\0"):
                more = s.recv(4096)
                if not more:
                    break
                reply += more
        text = reply.rstrip(b"\0").decode(errors="replace")
        if text.endswith("OK"):
            return None
        if text.endswith("FOUND"):
            return text.removeprefix("stream:").removesuffix("FOUND").strip()[:100] or "unknown"
        raise OSError(f"clamd: {text[:100]}")


def sniff(head: bytes) -> str:
    if len(head) >= 132 and head[128:132] == b"DICM":
        return "dicom"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    return "other"  # DICOMDIR-less raw DICOM, text, viewer files: not forwarded


def _archive_problem(path: Path, settings: PortalSettings) -> str | None:
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            if len(infos) > settings.archive_max_entries:
                return "archive:entries"
            expanded = 0
            for info in infos:
                name = info.filename.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/") or ":" in name.split("/")[0]:
                    return "archive:path"
                if info.flag_bits & 0x1:
                    return "archive:encrypted"
                expanded += info.file_size
                if info.compress_size and info.file_size / info.compress_size > settings.archive_max_ratio:
                    return "archive:ratio"
            if expanded > settings.archive_max_expanded:
                return "archive:size"
    except (zipfile.BadZipFile, OSError, ValueError):
        return "archive:unreadable"
    return None


class _Tap:
    """Passes the clear chunks through while hashing them and keeping the first bytes."""

    def __init__(self, source: Iterator[bytes]) -> None:
        self.source, self.digest, self.head = source, hashlib.sha256(), b""

    def __iter__(self) -> Iterator[bytes]:
        for chunk in self.source:
            if len(self.head) < 132:
                self.head += chunk[: 132 - len(self.head)]
            self.digest.update(chunk)
            yield chunk


def scan_one(
    db: Session, settings: PortalSettings, box: SecretBox, scanner: Scanner | None, upload: Upload
) -> str:
    """Scan a submitted upload. Returns the new status."""
    problem: str | None = None
    forwarded = 0
    for f in upload.files:
        tap = _Tap(read(settings, box, f))
        if scanner is not None:
            found = scanner.scan(tap)
            if found:
                problem = f"malware:{found}"
                break
        else:
            for _ in tap:
                pass
        f.sha256 = tap.digest.hexdigest()
        f.kind = sniff(tap.head)
        if f.kind == "zip":
            with tempfile.NamedTemporaryFile(dir=files.root(settings, "uploads"), suffix=".zip") as tmp:
                for chunk in read(settings, box, f):
                    tmp.write(chunk)
                tmp.flush()
                problem = _archive_problem(Path(tmp.name), settings)
            if problem:
                break
        if f.kind != "other":
            forwarded += 1
    if problem is None and forwarded == 0:
        problem = "nothing_usable"
    upload.scanned_at = utcnow()
    if problem:
        upload.status, upload.scan_result, upload.closed_at = UploadStatus.REJECTED, problem[:200], utcnow()
        delete_files(settings, upload)
        action = "upload.rejected"
    else:
        upload.status, upload.scan_result = UploadStatus.SCANNED, "clean" if scanner else "not_scanned"
        enqueue_import(db, upload)
        action = "upload.scanned"
    audit.record(
        db,
        actor_type="system",
        actor_id=None,
        action=action,
        subject_type="patient",
        subject_id=upload.patient_id,
        details={"upload": str(upload.id), "result": upload.scan_result},
    )
    return str(upload.status)


def enqueue_import(db: Session, upload: Upload, *, approved: dict[str, Any] | None = None) -> None:
    patient = db.get(Patient, upload.patient_id) if upload.patient_id else None
    key = patient.hospital_key if patient else (upload.hospital_key or "")
    payload: dict[str, Any] = {
        "upload_id": str(upload.id),
        "channel": upload.channel,
        "provenance": upload.provenance,
        "hospital_key": key,
        # a provider account's upload whose patient is not verified yet: the bridge fetches
        # the declared identity over the bridge channel and resolves it in HippoBridge
        "declared": not key,
        "automatic": upload.channel in (UploadChannel.LINK, UploadChannel.PROVIDER),
        "files": [
            {"id": str(f.id), "name": f.name, "length": f.length, "sha256": f.sha256, "kind": f.kind}
            for f in upload.files
            if f.kind not in (None, "other")
        ],
    }
    if approved is not None:
        payload["approved"] = approved
    enqueue_once(db, JobType.UPLOAD_IMPORT, payload)


def scan_pending(
    db: Session, settings: PortalSettings, box: SecretBox, scanner: Scanner | None, limit: int = 20
) -> dict[str, int]:
    """Portal worker (``airlock-admin scan-uploads``): one transaction per upload."""
    if scanner is None and settings.scan_required:
        raise RuntimeError("scanning required but no clamd socket configured")
    counts: dict[str, int] = {}
    ids = list(
        db.scalars(
            select(Upload.id)
            .where(Upload.status == UploadStatus.SUBMITTED)
            .order_by(Upload.submitted_at)
            .limit(limit)
        )
    )
    for upload_id in ids:
        upload = db.get(Upload, upload_id, with_for_update=True)
        if upload is None or upload.status != UploadStatus.SUBMITTED:
            continue
        status = scan_one(db, settings, box, scanner, upload)
        db.commit()
        counts[status] = counts.get(status, 0) + 1
    return counts


def scanner_for(settings: PortalSettings) -> Scanner | None:
    return Clamd(settings.clamd_socket) if settings.clamd_socket else None


# -- expiry (SPEC § 13) ----------------------------------------------------------------------------------


def purge(db: Session, settings: PortalSettings) -> dict[str, int]:
    now = utcnow()
    out = {"abandoned": 0, "files": 0}
    stale = db.scalars(
        select(Upload).where(
            Upload.status == UploadStatus.OPEN,
            Upload.created_at < now - timedelta(hours=settings.upload_open_hours),
        )
    )
    for upload in stale:
        upload.status, upload.closed_at = UploadStatus.DISCARDED, now
        delete_files(settings, upload)
        out["abandoned"] += 1
    done = db.scalars(
        select(Upload).where(
            Upload.status.not_in(OPEN_UPLOAD),
            Upload.files_deleted_at.is_(None),
            Upload.closed_at < now - timedelta(days=settings.upload_keep_days),
        )
    )
    for upload in done:
        delete_files(settings, upload)
        out["files"] += 1
    return out


# -- import results (SPEC § 10.4-10.5) --------------------------------------------------------------


def record_result(db: Session, settings: PortalSettings, upload_id: uuid.UUID, raw: dict[str, Any]) -> None:
    """``upload.import`` finished: either the studies are in the PACS (imported, the staged
    files are deleted and the catalog refreshed) or a reviewer has to decide (review)."""
    result = UploadImportResult.model_validate(raw)
    upload = db.get(Upload, upload_id, with_for_update=True)
    if upload is None or upload.status not in (UploadStatus.SCANNED, UploadStatus.REVIEW):
        return
    now = utcnow()
    upload.match_result = result.model_dump()
    if upload.patient_id is None and result.hospital_key:
        _attach(db, upload, result.hospital_key)
    if result.outcome == "imported":
        upload.status, upload.closed_at = UploadStatus.IMPORTED, now
        upload.imported_study_uids = [s.study_uid for s in result.studies if s.imported]
        upload.declared_enc = None
        delete_files(settings, upload)
        patient = db.get(Patient, upload.patient_id) if upload.patient_id else None
        key = patient.hospital_key if patient else upload.hospital_key
        if key and upload.imported_study_uids:
            enqueue_once(db, JobType.CATALOG_REFRESH, {"hospital_key": key})
        action = "upload.imported"
    else:
        upload.status = UploadStatus.REVIEW
        action = "upload.review"
    audit.record(
        db,
        actor_type="system",
        actor_id=None,
        action=action,
        subject_type="patient",
        subject_id=upload.patient_id,
        details={
            "upload": str(upload.id),
            "reason": result.reason,
            "studies": upload.imported_study_uids if result.outcome == "imported" else len(result.studies),
        },
    )


def import_failed(db: Session, upload_id: uuid.UUID, error: str) -> None:
    """The bridge gave up: the upload stays (files kept until purge) for an operator to look at."""
    upload = db.get(Upload, upload_id, with_for_update=True)
    if upload is None or upload.status not in (UploadStatus.SCANNED, UploadStatus.REVIEW):
        return
    upload.status = UploadStatus.FAILED
    upload.match_result = {"error": error[:500]}
    audit.record(
        db,
        actor_type="system",
        actor_id=None,
        action="upload.import_failed",
        subject_type="patient",
        subject_id=upload.patient_id,
        details={"upload": str(upload.id)},
    )


# -- review (SPEC § 10.5) ---------------------------------------------------------------------------


def review_queue(db: Session, limit: int = 200) -> list[Upload]:
    """Waiting for a decision, oldest first."""
    return list(
        db.scalars(
            select(Upload)
            .where(Upload.status == UploadStatus.REVIEW)
            .order_by(Upload.submitted_at)
            .limit(limit)
        )
    )


def importable(upload: Upload) -> list[dict[str, Any]]:
    """Studies of the bridge's reading that can still be imported (not already in the PACS)."""
    return [s for s in upload.match_result.get("studies", []) if not s.get("exists")]


def approve(
    db: Session,
    upload: Upload,
    *,
    staff_id: uuid.UUID,
    studies: list[str],
    documents: bool,
    note: str,
    exact_only: bool,
) -> None:
    """Import the chosen studies (and the converted documents). ``exact_only``: the front desk
    confirming its own CD may take only studies whose demographics match the patient; anything
    else needs a reviewer (``upload.review``)."""
    if upload.status != UploadStatus.REVIEW:
        raise RuleViolation("upload.not_in_review")
    allowed = {s["study_uid"]: s for s in importable(upload)}
    chosen = list(dict.fromkeys(studies))
    if any(uid not in allowed for uid in chosen):
        raise RuleViolation("upload.unknown_study")
    documents = documents and int(upload.match_result.get("documents", 0)) > 0
    if not chosen and not documents:
        raise RuleViolation("upload.nothing_chosen")
    if exact_only and any(allowed[uid].get("differences") for uid in chosen):
        raise RuleViolation("upload.needs_reviewer")
    if upload.patient_id is None and not upload.hospital_key:
        raise RuleViolation("upload.no_patient")  # the declared patient was not found (SPEC Q4)
    now = utcnow()
    upload.status = UploadStatus.SCANNED
    upload.reviewed_by, upload.reviewed_at = staff_id, now
    upload.review_note = " ".join(note.split())[:1000] or None
    enqueue_import(db, upload, approved={"studies": chosen, "documents": documents})
    audit.record(
        db,
        actor_type="staff",
        actor_id=str(staff_id),
        action="upload.approved",
        subject_type="patient",
        subject_id=upload.patient_id,
        details={"upload": str(upload.id), "studies": chosen, "documents": documents},
    )


def discard_review(
    db: Session, settings: PortalSettings, upload: Upload, *, staff_id: uuid.UUID, note: str
) -> None:
    if upload.status != UploadStatus.REVIEW:
        raise RuleViolation("upload.not_in_review")
    reason = " ".join(note.split())[:1000]
    if len(reason) < 3:
        raise RuleViolation("upload.reason_required")
    now = utcnow()
    upload.status, upload.closed_at = UploadStatus.DISCARDED, now
    upload.reviewed_by, upload.reviewed_at, upload.review_note = staff_id, now, reason
    upload.declared_enc = None
    delete_files(settings, upload)
    audit.record(
        db,
        actor_type="staff",
        actor_id=str(staff_id),
        action="upload.discarded",
        subject_type="patient",
        subject_id=upload.patient_id,
        details={"upload": str(upload.id)},
    )


# -- provider accounts (M7b) ------------------------------------------------------------------------

HOSPITAL_KEY_RE = re.compile(r"[A-Za-z0-9._/-]{1,64}")
CNP_WEIGHTS = (2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9)


def cnp_valid(value: str) -> bool:
    """Romanian personal numeric code: 13 digits, check digit (mod 11, 10 → 1)."""
    if not re.fullmatch(r"[1-9]\d{12}", value):
        return False
    total = sum(int(d) * w for d, w in zip(value[:12], CNP_WEIGHTS, strict=True)) % 11
    return int(value[12]) == (1 if total == 10 else total)


def declare(*, id_kind: str, id_value: str, family: str, given: str, birth: date) -> dict[str, str]:
    """The identity a provider gives for the patient; checked for shape only. The bridge
    resolves it in HippoBridge and imports only on an exact match."""
    value = id_value.strip().replace(" ", "")
    if id_kind == "cnp":
        if not cnp_valid(value):
            raise RuleViolation("upload.bad_cnp")
    elif id_kind == "hospital":
        if not HOSPITAL_KEY_RE.fullmatch(value):
            raise RuleViolation("upload.bad_hospital_id")
    else:
        raise RuleViolation("upload.bad_id_kind")
    family, given = " ".join(family.split())[:64], " ".join(given.split())[:64]
    if not family or not given:
        raise RuleViolation("upload.name_required")
    if not date(1900, 1, 1) <= birth <= utcnow().date():
        raise RuleViolation("upload.bad_birth_date")
    return {"id_kind": id_kind, "id": value, "family": family, "given": given, "birth": birth.isoformat()}


def _declared_purpose(upload_id: uuid.UUID) -> str:
    return f"declared:{upload_id}"


def start_provider(
    db: Session,
    settings: PortalSettings,
    *,
    provider_user_id: uuid.UUID,
    declared: dict[str, str],
    ip: str | None,
) -> Upload:
    count = db.scalar(
        select(Upload.id)
        .where(Upload.provider_user_id == provider_user_id, Upload.status == UploadStatus.OPEN)
        .limit(1)
        .offset(4)
    )
    if count is not None:
        raise RuleViolation("upload.too_many_open")
    upload = _new(
        db,
        channel=UploadChannel.PROVIDER,
        patient=None,
        provider_user_id=provider_user_id,
        settings=settings,
        ip=ip,
    )
    raw = json.dumps(declared, separators=(",", ":"), sort_keys=True).encode()
    upload.declared_enc = box_for(settings).seal(raw, _declared_purpose(upload.id))
    return upload


def declared_identity(settings: PortalSettings, upload: Upload) -> dict[str, str] | None:
    if upload.declared_enc is None:
        return None
    raw = box_for(settings).open(upload.declared_enc, _declared_purpose(upload.id))
    data: dict[str, str] = json.loads(raw)
    return data


def masked(declared: dict[str, str]) -> dict[str, str]:
    """For staff pages: a CNP shows only its last four digits."""
    out = dict(declared)
    if out.get("id_kind") == "cnp":
        out["id"] = "*********" + out["id"][-4:]
    return out


def for_institution(db: Session, institution_id: uuid.UUID, limit: int = 100) -> list[Upload]:
    return list(
        db.scalars(
            select(Upload)
            .join(ProviderUser, ProviderUser.id == Upload.provider_user_id)
            .where(ProviderUser.institution_id == institution_id)
            .order_by(Upload.created_at.desc())
            .limit(limit)
        )
    )


def _attach(db: Session, upload: Upload, key: str) -> None:
    """The bridge verified the declared patient: link the upload to the portal's patient,
    or ask the bridge to publish that patient first (the catalog update links it then)."""
    upload.hospital_key = key[:64]
    patient = patient_by_key(db, key)
    if patient is not None:
        upload.patient_id = patient.id
    else:
        enqueue_once(db, JobType.CATALOG_REFRESH, {"hospital_key": key})


def attach_waiting(db: Session, patient: Patient) -> int:
    """Called when the catalog creates a patient: uploads verified for that hospital key."""
    waiting = list(
        db.scalars(
            select(Upload).where(
                Upload.patient_id.is_(None),
                Upload.hospital_key.in_(
                    select(PatientKey.hospital_key).where(PatientKey.patient_id == patient.id)
                ),
            )
        )
    )
    for upload in waiting:
        upload.patient_id = patient.id
    return len(waiting)
