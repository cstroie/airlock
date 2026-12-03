"""The tus 1.0.0 core protocol with the creation extension, shared by the public and staff
upload routes (SPEC § 10.2). Each vhost checks who may write to the upload; this module
only applies the protocol. CSRF: the ``X-CSRF-Token`` header (``access.deps``)."""

from __future__ import annotations

import base64
import binascii
import uuid
from collections.abc import Callable

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal.models import Upload, UploadFile
from airlock.portal.services import uploads
from airlock.portal.services.errors import RuleViolation

VERSION = "1.0.0"
BASE = {"tus-resumable": VERSION, "cache-control": "no-store"}


def _settings(request: Request) -> PortalSettings:
    settings: PortalSettings = request.app.state.settings
    return settings


def _refused(exc: uploads.UploadError) -> Response:
    headers = dict(BASE)
    if exc.offset is not None:
        headers["upload-offset"] = str(exc.offset)
    return JSONResponse({"error": exc.reason}, status_code=exc.status, headers=headers)


def _metadata(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in raw.split(",")[:20]:
        key, _, value = pair.strip().partition(" ")
        try:
            out[key] = base64.b64decode(value, validate=True).decode("utf-8", "replace") if value else ""
        except (binascii.Error, ValueError):
            continue
    return out


def _int_header(request: Request, name: str) -> int:
    raw = request.headers.get(name, "")
    if not (raw.isascii() and raw.isdigit()) or len(raw) > 15:  # not "²" or "١٢"
        raise HTTPException(status_code=400, headers=BASE)
    return int(raw)


def create(request: Request, db: Session, upload: Upload, location: Callable[[uuid.UUID], str]) -> Response:
    length = _int_header(request, "upload-length")
    name = _metadata(request.headers.get("upload-metadata", "")).get("filename", "")
    try:
        f = uploads.create_file(db, _settings(request), upload, name=name, length=length)
    except uploads.UploadError as exc:
        return _refused(exc)
    return Response(status_code=201, headers=BASE | {"location": location(f.id), "upload-offset": "0"})


def _file(db: Session, upload: Upload, file_id: uuid.UUID, *, lock: bool = False) -> UploadFile:
    f = db.get(UploadFile, file_id, with_for_update=lock)
    if f is None or f.upload_id != upload.id:
        raise HTTPException(status_code=404, headers=BASE)
    return f


def head(db: Session, upload: Upload, file_id: uuid.UUID) -> Response:
    f = _file(db, upload, file_id)
    return Response(
        status_code=200, headers=BASE | {"upload-offset": str(f.offset), "upload-length": str(f.length)}
    )


async def patch(request: Request, db: Session, upload: Upload, file_id: uuid.UUID) -> Response:
    if request.headers.get("content-type", "") != "application/offset+octet-stream":
        return Response(status_code=415, headers=BASE)
    offset = _int_header(request, "upload-offset")
    settings = _settings(request)
    body = bytearray()
    async for part in request.stream():
        body += part
        if len(body) > settings.upload_chunk_max:
            return _refused(uploads.UploadError(413, "upload.chunk_too_large"))
    f = _file(db, upload, file_id, lock=True)
    try:
        new_offset = uploads.append(
            db, settings, uploads.box_for(settings), upload, f, offset=offset, data=bytes(body)
        )
    except uploads.UploadError as exc:
        db.rollback()
        return _refused(exc)
    except RuleViolation as exc:
        return _refused(uploads.UploadError(503, exc.code))
    return Response(status_code=204, headers=BASE | {"upload-offset": str(new_offset)})
