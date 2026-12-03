"""Files arriving from the bridge (packs, previews, radiology reports) and from staff
(orthopedic reports). Everything is checked before it is kept: sizes, hashes, file types
and, for previews, every name inside the archive (ARCHITECTURE § 3, SECURITY § 7).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, files
from airlock.portal.models import (
    Pack,
    Preview,
    ReportFile,
    ReportStatus,
    RequestStatus,
    RetrievalRequest,
    Study,
)
from airlock.portal.services import retrieval
from airlock.portal.services.errors import RuleViolation
from airlock.shared.db import utcnow

MAX_CHUNK = 16 << 20
MAX_PACK = 64 << 30
MAX_PREVIEW_ZIP = 128 << 20
MAX_PREVIEW_UNPACKED = 512 << 20
MAX_REPORT = 20 << 20
MAX_FRAMES = 2000
FRAME_RE = re.compile(r"([1-9][0-9]{0,2})/([1-9][0-9]{0,3})\.webp")
CONTENT_RANGE_RE = re.compile(r"bytes (\d+)-(\d+)/(\d+)")
SHA_RE = re.compile(r"[0-9a-f]{64}")
PACK_KINDS = ("zip", "iso")


class UploadError(Exception):
    """Refused upload. ``status`` is the HTTP status; ``offset`` tells the bridge where to resume."""

    def __init__(self, reason: str, status: int = 400, offset: int | None = None) -> None:
        super().__init__(reason)
        self.reason, self.status, self.offset = reason, status, offset


def _request(db: Session, request_id: uuid.UUID) -> RetrievalRequest:
    req = db.get(RetrievalRequest, request_id, with_for_update=True)
    if req is None or req.status != RequestStatus.APPROVED:
        raise UploadError("request not building", 409)
    return req


# -- packs (chunked, resumable) ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ChunkResult:
    received: int
    complete: bool


def pack_chunk(
    db: Session,
    settings: PortalSettings,
    *,
    request_id: uuid.UUID,
    kind: str,
    content_range: str,
    sha256: str,
    body: bytes,
) -> ChunkResult:
    """Append one chunk. ``Content-Range: bytes a-b/total``; ``a`` must equal what is stored,
    otherwise 409 with the current offset. The last chunk checks the SHA-256 of the whole file."""
    if kind not in PACK_KINDS or not SHA_RE.fullmatch(sha256):
        raise UploadError("bad parameters")
    m = CONTENT_RANGE_RE.fullmatch(content_range or "")
    if m is None:
        raise UploadError("bad content-range")
    start, end, total = (int(x) for x in m.groups())
    if (
        end < start
        or end >= total
        or total > MAX_PACK
        or len(body) != end - start + 1
        or len(body) > MAX_CHUNK
    ):
        raise UploadError("bad content-range")
    req = _request(db, request_id)
    if (kind == "zip" and not req.wants_pack) or (kind == "iso" and not req.wants_iso):
        raise UploadError("kind not requested", 409)
    part = files.path(settings, "staging", f"pack-{req.id.hex}-{kind}.part")
    have = part.stat().st_size if part.exists() else 0
    if start != have:
        raise UploadError("offset mismatch", 409, offset=have)
    with part.open("ab") as f:
        f.write(body)
    if end + 1 < total:
        return ChunkResult(end + 1, False)

    if files.sha256_file(part) != sha256:
        part.unlink(missing_ok=True)
        raise UploadError("checksum mismatch", 422, offset=0)
    name = f"AIRLOCK_{req.number}.{kind}"
    folder = files.path(settings, "packs", req.id.hex)
    folder.mkdir(exist_ok=True)
    final = folder / name
    os.replace(part, final)
    now = utcnow()
    pack = db.scalar(select(Pack).where(Pack.request_id == req.id, Pack.kind == kind))
    if pack is None:
        pack = Pack(request_id=req.id, kind=kind)
        db.add(pack)
    pack.file_name, pack.size, pack.sha256 = name, total, sha256
    pack.ready_at, pack.expires_at = now, now + timedelta(days=settings.pack_days)
    pack.downloads, pack.max_downloads, pack.deleted_at = 0, settings.pack_max_downloads, None
    db.flush()
    retrieval.refresh(db, req)
    return ChunkResult(total, True)


# -- previews ------------------------------------------------------------------------------------


def _index(raw: bytes) -> list[dict[str, Any]]:
    try:
        data = json.loads(raw)
        series = data["series"]
        assert isinstance(series, list) and 0 < len(series) <= 200
        out = []
        for s in series:
            label = str(s["label"])[:64]
            frames, width, height = int(s["frames"]), int(s["width"]), int(s["height"])
            assert 0 < frames <= MAX_FRAMES and 0 < width <= 2048 and 0 < height <= 2048
            out.append({"label": label, "frames": frames, "width": width, "height": height})
    except (ValueError, KeyError, TypeError, AssertionError) as exc:
        raise UploadError("bad index.json") from exc
    return out


def preview_zip(
    db: Session, settings: PortalSettings, *, request_id: uuid.UUID, study_uid: str, body: bytes
) -> Preview:
    """A zip of ``index.json`` and ``<series>/<frame>.webp``; nothing else is accepted."""
    if len(body) > MAX_PREVIEW_ZIP:
        raise UploadError("too large", 413)
    req = _request(db, request_id)
    if not req.wants_preview:
        raise UploadError("preview not requested", 409)
    study = db.scalar(select(Study).where(Study.study_uid == study_uid))
    if study is None or study.id not in req.study_ids:
        raise UploadError("study not in request", 409)
    try:
        archive = zipfile.ZipFile(io.BytesIO(body))
        infos = archive.infolist()
    except zipfile.BadZipFile as exc:
        raise UploadError("not a zip") from exc
    if sum(i.file_size for i in infos) > MAX_PREVIEW_UNPACKED:
        raise UploadError("too large unpacked", 413)
    names = {i.filename for i in infos}
    if "index.json" not in names:
        raise UploadError("index.json missing")
    series = _index(archive.read("index.json"))
    expected = {f"{s}/{f}.webp" for s, sr in enumerate(series, 1) for f in range(1, sr["frames"] + 1)}
    frames = names - {"index.json"}
    if frames != expected or any(FRAME_RE.fullmatch(n) is None for n in frames):
        raise UploadError("frames do not match index.json")

    preview = db.scalar(select(Preview).where(Preview.request_id == req.id, Preview.study_id == study.id))
    if preview is None:
        preview = Preview(request_id=req.id, study_id=study.id, series=[], expires_at=utcnow())
        db.add(preview)
        db.flush()
    target = files.path(settings, "previews", preview.id.hex)
    files.remove(target)
    for name in sorted(frames):
        data = archive.read(name)
        if not (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
            files.remove(target)
            raise UploadError("frame is not WebP")
        series_no, frame_name = name.split("/")
        out = files.path(settings, "previews", preview.id.hex, series_no, frame_name)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    now = utcnow()
    preview.series = series
    preview.ready_at, preview.expires_at, preview.deleted_at = (
        now,
        now + timedelta(days=settings.preview_days),
        None,
    )
    db.flush()
    retrieval.refresh(db, req)
    return preview


# -- reports -------------------------------------------------------------------------------------


def _store_report(
    db: Session,
    settings: PortalSettings,
    study: Study,
    data: bytes,
    *,
    source: str,
    staff_id: uuid.UUID | None,
) -> ReportFile:
    if len(data) > MAX_REPORT:
        raise RuleViolation("report.too_large")
    if not data.startswith(b"%PDF-"):
        raise RuleViolation("report.not_pdf")
    row = db.scalar(select(ReportFile).where(ReportFile.study_id == study.id))
    if row is None:
        row = ReportFile(study_id=study.id)
        db.add(row)
    name = f"{study.id.hex}.pdf"
    tmp = files.path(settings, "reports", f"{name}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, files.path(settings, "reports", name))
    row.source, row.file_name, row.size = source, name, len(data)
    row.sha256 = hashlib.sha256(data).hexdigest()
    row.attached_by, row.created_at = staff_id, utcnow()
    db.flush()
    return row


def report_from_bridge(db: Session, settings: PortalSettings, study_uid: str, data: bytes) -> ReportFile:
    study = db.scalar(select(Study).where(Study.study_uid == study_uid))
    if study is None:
        raise UploadError("unknown study", 404)
    if study.report_source == "orthopedic":
        raise UploadError("orthopedic report attached by staff", 409)
    try:
        row = _store_report(db, settings, study, data, source="radiology", staff_id=None)
    except RuleViolation as exc:
        raise UploadError(exc.code) from exc
    audit.record(
        db,
        actor_type="bridge",
        actor_id=None,
        action="report.store",
        subject_type="study",
        subject_id=study.id,
        details={"sha256": row.sha256, "size": row.size},
    )
    return row


def attach_orthopedic(
    db: Session, settings: PortalSettings, study: Study, data: bytes, *, staff_id: uuid.UUID, ip: str | None
) -> ReportFile:
    """Interim (SPEC § 5.1): orthopedics staff attach the report; the study becomes releasable."""
    if study.report_source == "radiology" and study.report_status == ReportStatus.FINAL:
        raise RuleViolation("report.radiology_exists")
    row = _store_report(db, settings, study, data, source="orthopedic", staff_id=staff_id)
    study.report_status, study.report_source = ReportStatus.FINAL, "orthopedic"
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action="report.attach_orthopedic",
        subject_type="study",
        subject_id=study.id,
        ip=ip,
        details={"sha256": row.sha256, "size": row.size},
    )
    return row


def report_for(db: Session, study_id: uuid.UUID) -> ReportFile | None:
    return db.scalar(select(ReportFile).where(ReportFile.study_id == study_id))
