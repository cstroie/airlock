"""M9: fuzzing of upload handling. Mutated archives, DICOM files, names and tus headers
must be refused cleanly, never crash a request or a job, and never write outside the work
directory. Seeded and repeatable; ``AIRLOCK_FUZZ_ITERATIONS`` runs longer (default 200)."""

from __future__ import annotations

import io
import os
import random
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException
from pydicom import examples

from airlock.bridge.handlers.context import PermanentError
from airlock.bridge.handlers.uploads import _expand, _sniff, read_header
from airlock.config import PortalSettings
from airlock.portal.services.uploads import _archive_problem, clean_name, sniff
from airlock.portal.web.tus import _int_header, _metadata

N = int(os.environ.get("AIRLOCK_FUZZ_ITERATIONS", "200"))
SEED = int(os.environ.get("AIRLOCK_FUZZ_SEED", "20261203"))


def _mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(5)
        pos = rng.randrange(len(buf)) if buf else 0
        if op == 0 and buf:  # flip bits
            buf[pos] ^= 1 << rng.randrange(8)
        elif op == 1 and buf:  # overwrite with an interesting byte
            buf[pos] = rng.choice((0x00, 0xFF, 0x7F, 0x80, 0x2F, 0x5C, 0x2E))
        elif op == 2:  # insert random bytes
            buf[pos:pos] = rng.randbytes(rng.randint(1, 16))
        elif op == 3 and len(buf) > 4:  # truncate
            del buf[rng.randrange(4, len(buf)) :]
        elif buf:  # duplicate a slice
            end = min(len(buf), pos + rng.randint(1, 64))
            buf[pos:pos] = buf[pos:end]
    return bytes(buf)


def _zip(entries: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return out.getvalue()


@pytest.fixture(scope="module")
def dicom() -> bytes:
    path = examples.get_path("ct")
    return Path(str(path)).read_bytes()


@pytest.fixture(scope="module")
def archive(dicom: bytes) -> bytes:
    return _zip({"IM0001": dicom, "sub/IM0002": dicom[:4000], "report.pdf": b"%PDF-1.7\n%%EOF\n"})


def test_clean_name() -> None:
    rng = random.Random(SEED)
    alphabet = "ab/\\.:..~$ \t\n\x00é字🙂%*?<>|\"'"
    for _ in range(N * 5):
        raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 300)))
        name = clean_name(raw)
        if name is None:
            continue
        parts = name.split("/")
        assert 0 < len(name) <= 255 and "\\" not in name and "\x00" not in name
        assert not name.startswith("/") and all(p not in ("", ".", "..") for p in parts), (raw, name)


def test_sniff_never_raises() -> None:
    rng = random.Random(SEED + 1)
    for _ in range(N * 5):
        head = rng.randbytes(rng.randint(0, 200))
        assert sniff(head) in ("dicom", "zip", "pdf", "jpeg", "png", "other")


def test_portal_archive_check(tmp_path: Path, archive: bytes, settings: PortalSettings) -> None:
    rng = random.Random(SEED + 2)
    path = tmp_path / "a.zip"
    for _ in range(N):
        path.write_bytes(_mutate(rng, archive))
        assert _archive_problem(path, settings) in (
            None,
            "archive:entries",
            "archive:path",
            "archive:encrypted",
            "archive:ratio",
            "archive:size",
            "archive:unreadable",
        )


def test_portal_archive_refuses_hostile_names(tmp_path: Path, settings: PortalSettings) -> None:
    for name in ("../evil", "/etc/passwd", "a/../../b", "C:/x", "ok/..\\..\\x"):
        path = tmp_path / "h.zip"
        path.write_bytes(_zip({name: b"x"}))
        verdict = _archive_problem(path, settings)
        assert verdict == "archive:path" or ".." not in name.replace("\\", "/").split("/"), (name, verdict)


def test_bridge_expand(tmp_path: Path, archive: bytes) -> None:
    rng = random.Random(SEED + 3)
    for i in range(N):
        work = tmp_path / f"w{i}"
        dest = work / "x"
        dest.mkdir(parents=True)
        src = work / "a.zip"
        src.write_bytes(_mutate(rng, archive))
        budget = [5, 300_000]
        try:
            found = _expand(src, dest, None, budget)  # type: ignore[arg-type]
        except PermanentError:
            found = []
        # nothing outside the folder, names are ours, the budget holds
        outside = {p for p in work.rglob("*") if p.is_file()} - {src} - {p for p in dest.iterdir()}
        assert not outside
        assert all(p.parent == dest and len(p.name) == 32 for p in found)
        assert sum(p.stat().st_size for p in found) <= 300_000
        for p in found:
            assert _sniff(p) in ("dicom", "zip", "pdf", "jpeg", "png", "other")


def test_bridge_expand_refuses_bombs(tmp_path: Path) -> None:
    bomb = _zip({f"f{i}": b"\0" * 200_000 for i in range(3)})
    (tmp_path / "x").mkdir()
    (tmp_path / "b.zip").write_bytes(bomb)
    with pytest.raises(PermanentError):
        _expand(tmp_path / "b.zip", tmp_path / "x", None, [10, 300_000])  # type: ignore[arg-type]
    with pytest.raises(PermanentError):
        _expand(tmp_path / "b.zip", tmp_path / "x", None, [2, 10_000_000])  # type: ignore[arg-type]


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_dicom_header_read(tmp_path: Path, dicom: bytes) -> None:
    rng = random.Random(SEED + 4)
    path = tmp_path / "im.dcm"
    readable = 0
    for _ in range(N):
        path.write_bytes(_mutate(rng, dicom))
        header = read_header(path)  # must not raise, whatever the bytes
        if header is not None:
            readable += 1
            assert len(header.uids) == 3 and all(isinstance(u, str) for u in header.uids)
    path.write_bytes(dicom)
    assert read_header(path) is not None and readable > 0


def _req(**headers: str) -> Any:
    return SimpleNamespace(headers=headers)


def test_tus_headers() -> None:
    rng = random.Random(SEED + 5)
    for value in ("", "-1", "1e3", " 5", "²", "١٢", "0x10", "9" * 16, "\uff11\uff12"):
        with pytest.raises(HTTPException):
            _int_header(_req(**{"upload-offset": value}), "upload-offset")
    assert _int_header(_req(**{"upload-offset": "0"}), "upload-offset") == 0
    for _ in range(N * 5):
        raw = "".join(chr(rng.randrange(0x20, 0x100)) for _ in range(rng.randint(0, 20)))
        try:
            value = _int_header(_req(**{"upload-length": raw}), "upload-length")
        except HTTPException:
            continue
        assert 0 <= value < 10**15
        meta = "".join(chr(rng.randrange(0x20, 0x100)) for _ in range(rng.randint(0, 200)))
        assert isinstance(_metadata(meta), dict)
    many = ",".join(f"k{i} YQ==" for i in range(100))
    assert len(_metadata(many)) == 20  # bounded
