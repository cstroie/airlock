"""Files on the portal's data volume: packs, previews, reports, staging (ARCHITECTURE § 9).

Names are generated here, never taken from a request. In production nginx sends files
(``X-Accel-Redirect`` to the internal ``/_protected/`` location, with Range support and
rate limits); the application only decides whether the caller may have them.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import quote

from starlette.responses import FileResponse, Response

from airlock.config import PortalSettings, WebServer

KINDS = ("packs", "previews", "reports", "staging", "uploads")
_SAFE = re.compile(r"[A-Za-z0-9._-]{1,80}")


def root(settings: PortalSettings, kind: str) -> Path:
    if kind not in KINDS:
        raise ValueError(kind)
    path = settings.files_dir / kind
    path.mkdir(parents=True, exist_ok=True)
    return path


def path(settings: PortalSettings, kind: str, *parts: str) -> Path:
    for part in parts:
        if not _SAFE.fullmatch(part) or part in (".", ".."):
            raise ValueError(f"unsafe file name: {part!r}")
    return root(settings, kind).joinpath(*parts)


def sha256_file(file: Path) -> str:
    digest = hashlib.sha256()
    with file.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def remove(target: Path) -> None:
    if target.is_dir():
        shutil.rmtree(target, ignore_errors=True)
    else:
        target.unlink(missing_ok=True)


def used_percent(settings: PortalSettings) -> float:
    settings.files_dir.mkdir(parents=True, exist_ok=True)
    st = os.statvfs(settings.files_dir)
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    return 100.0 * (total - free) / total if total else 0.0


def send(
    settings: PortalSettings,
    kind: str,
    *parts: str,
    download_name: str | None = None,
    media_type: str = "application/octet-stream",
    inline: bool = False,
) -> Response:
    """Hand the file to the web server (production) or stream it (development and tests)."""
    file = path(settings, kind, *parts)
    disposition = "inline" if inline else "attachment"
    headers = {"cache-control": "private, no-store", "content-disposition": disposition}
    if download_name:
        headers["content-disposition"] = f"{disposition}; filename*=UTF-8''{quote(download_name)}"
    if settings.accel_redirect:
        if settings.web_server == WebServer.LIGHTTPD:
            headers["x-sendfile"] = str(file)  # lighttpd checks it lies under its x-sendfile-docroot
        else:
            headers["x-accel-redirect"] = "/_protected/" + "/".join((kind, *parts))
        return Response(status_code=200, media_type=media_type, headers=headers)
    if not file.is_file():
        return Response(status_code=404)
    return FileResponse(file, media_type=media_type, headers=headers)


def walk(base: Path) -> Iterator[Path]:
    yield from (p for p in base.rglob("*") if p.is_file())
