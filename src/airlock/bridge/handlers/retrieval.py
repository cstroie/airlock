"""``report.fetch``, ``preview.render`` and ``pack.build`` (SPEC § 7, ARCHITECTURE § 4).

All work happens in a per-job directory under ``work_dir`` that is removed afterwards,
whatever the outcome. Studies are retrieved with C-GET, which refuses instances of any
other study; an incomplete retrieval raises, so no partial pack or preview is uploaded.
"""

from __future__ import annotations

import hashlib
import html
import io
import json
import re
import shutil
import uuid
import zipfile
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from pydicom import dcmread

from airlock.bridge import progress
from airlock.bridge.dicom.media import build_fileset, compress_lossless
from airlock.bridge.dicom.pacs import GetResult, valid_uid
from airlock.bridge.dicom.preview import render_series
from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.shared.bridge_protocol import Stage

KEY_RE = re.compile(r"[A-Za-z0-9._/-]{1,64}")
NUMBER_RE = re.compile(r"[0-9A-F]{8}")
MAX_SERIES = 200


@contextmanager
def _workdir(ctx: BridgeContext, kind: str) -> Iterator[Path]:
    path = ctx.settings.work_dir / f"{kind}-{uuid.uuid4().hex}"
    path.mkdir(parents=True)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _uid(payload: dict[str, Any], key: str = "study_uid") -> str:
    value = str(payload.get(key, ""))
    if not valid_uid(value):
        raise PermanentError(f"invalid {key}")
    return value


def _request_id(payload: dict[str, Any]) -> str:
    try:
        return str(uuid.UUID(str(payload.get("request_id", ""))))
    except ValueError as exc:
        raise PermanentError("invalid request_id") from exc


def _retrieve(
    ctx: BridgeContext, study_uid: str, dest: Path, part: int | None = None, parts: int | None = None
) -> GetResult:
    progress.report(Stage.RETRIEVING, 0, None, part, parts)
    result = ctx.pacs.get_study(
        study_uid,
        dest,
        on_progress=lambda done, total: progress.report(Stage.RETRIEVING, done, total, part, parts),
    )
    if not result.complete or not result.files:
        raise RuntimeError(
            f"C-GET of {study_uid} incomplete: {len(result.files)} files, "
            f"{result.failed} failed, {result.refused} refused"
        )
    return result


# -- report.fetch ------------------------------------------------------------------------------------


def report_fetch(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    """The validated radiology report, rendered as PDF, to the portal (SPEC § 5.1, D92).
    ``accession`` is the Hipocrate request id the catalog matched the study to."""
    study_uid = _uid(payload)
    key, accession = str(payload.get("hospital_key", "")), str(payload.get("accession", ""))
    if not KEY_RE.fullmatch(key) or not accession or len(accession) > 64:
        raise PermanentError("invalid hospital_key or accession")
    info = ctx.hippo.patient(key)
    if info is None:
        raise PermanentError("patient unknown to HippoBridge")
    pdf = ctx.hippo.report_pdf(info, accession)
    if pdf is None:
        raise RuntimeError("report not validated yet")  # retried with back-off
    ctx.api.put_report(study_uid, pdf)
    return {"size": len(pdf)}


# -- preview.render ----------------------------------------------------------------------------------


def _series(files: list[Path]) -> list[tuple[str, list[Path]]]:
    """Image series in series-number order, with a short label; non-image objects skipped."""
    groups: dict[str, list[Path]] = defaultdict(list)
    meta: dict[str, tuple[int, str]] = {}
    for f in files:
        ds = dcmread(f, stop_before_pixels=True)
        if "Rows" not in ds:  # SR, KO, PR …: nothing to show
            continue
        uid = str(ds.get("SeriesInstanceUID", ""))
        groups[uid].append(f)
        if uid not in meta:
            number = int(ds.get("SeriesNumber", 0) or 0)
            label = " ".join(
                str(x) for x in (ds.get("Modality", ""), ds.get("SeriesDescription", "")) if str(x).strip()
            )
            meta[uid] = (number, (label or f"Series {number}")[:64])
    order = sorted(groups, key=lambda u: (meta[u][0], u))
    return [(meta[u][1], groups[u]) for u in order][:MAX_SERIES]


def preview_render(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    request_id, study_uid = _request_id(payload), _uid(payload)
    with _workdir(ctx, "preview") as work:
        got = _retrieve(ctx, study_uid, work / "dicom")
        series = _series(got.files)
        if not series:
            raise PermanentError("study has no images to preview")
        index: list[dict[str, Any]] = []
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:  # WebP is already compressed
            for n, (label, files) in enumerate(series, 1):
                progress.report(Stage.RENDERING, n - 1, len(series))
                out = work / "frames" / str(n)
                rendered = render_series(files, out)
                if not rendered.frames:
                    continue
                k = len(index) + 1
                for i, frame in enumerate(sorted(out.glob("*.webp")), 1):
                    z.write(frame, f"{k}/{i}.webp")
                index.append(
                    {
                        "label": label,
                        "frames": rendered.frames,
                        "width": rendered.width,
                        "height": rendered.height,
                    }
                )
            if not index:
                raise PermanentError("no frame could be rendered")
            z.writestr("index.json", json.dumps({"series": index}))
        progress.report(Stage.UPLOADING)
        ctx.api.put_preview(request_id, study_uid, buf.getvalue())
    return {"series": len(index), "frames": sum(s["frames"] for s in index)}


# -- pack.build --------------------------------------------------------------------------------------

README = {
    "ro": (
        "Investigații imagistice",
        "Acest pachet conține imagini DICOM (standardul IHE PDI) și rezultatele. Deschideți-l cu "
        "un program de vizualizare DICOM; medicul dumneavoastră îl poate importa direct. "
        "MANIFEST.txt listează fiecare fișier cu suma de control SHA-256.",
    ),
    "en": (
        "Imaging studies",
        "This pack contains DICOM images (IHE PDI) and the reports. Open it with a DICOM viewer; "
        "your doctor can import it directly. MANIFEST.txt lists every file with its SHA-256 checksum.",
    ),
    "uk": (
        "Результати візуалізаційних досліджень",
        "Цей пакет містить зображення DICOM (IHE PDI) та висновки. Відкрийте його програмою для "
        "перегляду DICOM; ваш лікар може імпортувати його безпосередньо. MANIFEST.txt перелічує "
        "кожен файл із контрольною сумою SHA-256.",
    ),
    "hu": (
        "Képalkotó vizsgálatok",
        "A csomag DICOM-képeket (IHE PDI) és a leleteket tartalmazza. Nyissa meg DICOM-megjelenítővel; "
        "orvosa közvetlenül importálhatja. A MANIFEST.txt minden fájlt SHA-256 ellenőrzőösszeggel sorol fel.",
    ),
}


def _readme(number: str, locale: str, studies: list[dict[str, str]]) -> str:
    order = [locale] + [lang for lang in ("ro", "en", "hu", "uk") if lang != locale]
    rows = "".join(
        f"<tr><td>{html.escape(s['date'])}</td><td>{html.escape(s['modality'])}</td>"
        f"<td>{html.escape(s['description'])}</td><td>{html.escape(s['report'])}</td></tr>"
        for s in studies
    )
    sections = "".join(
        f'<section lang="{lang}"><h2>{html.escape(title)}</h2><p>{html.escape(text)}</p></section>'
        for lang in order
        for title, text in (README[lang],)
    )
    return (
        f'<!doctype html><html lang="{locale}"><head><meta charset="utf-8">'
        f"<title>AIRLOCK {number}</title></head>"
        f"<body><h1>AIRLOCK {number}</h1>{sections}"
        f"<table><thead><tr><th>Date</th><th>Modality</th><th>Study</th><th>Report</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>\n"
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _zip(root: Path, out: Path) -> None:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for f in sorted(p for p in root.rglob("*") if p.is_file()):
            z.write(f, f.relative_to(root).as_posix())


def _iso_name(part: str) -> str:
    return re.sub(r"[^A-Z0-9_.]", "_", part.upper())[:30]


def _iso(root: Path, out: Path, label: str) -> None:
    """ISO 9660 (level 3) with Joliet names; DICOM files keep their 8-character names."""
    import pycdlib

    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident=_iso_name(label)[:32])
    seen: set[str] = set()
    for item in sorted(root.rglob("*")):
        rel = item.relative_to(root)
        iso_path = "/" + "/".join(_iso_name(p) for p in rel.parts)
        if iso_path in seen:
            raise PermanentError(f"ISO name collision: {rel}")
        seen.add(iso_path)
        if item.is_dir():
            iso.add_directory(iso_path, joliet_path="/" + rel.as_posix())
        else:
            iso.add_file(
                str(item), iso_path + (";1" if "." in rel.name else ".;1"), joliet_path="/" + rel.as_posix()
            )
    iso.write(str(out))
    iso.close()


def pack_build(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    """IHE PDI pack: DICOMDIR + DICOM/, REPORTS/, README.html, MANIFEST.txt, optional VIEWER/."""
    request_id = _request_id(payload)
    number = str(payload.get("number", ""))
    if not NUMBER_RE.fullmatch(number):
        raise PermanentError("invalid number")
    uids = payload.get("study_uids")
    if not isinstance(uids, list) or not uids or len(uids) > 50 or not all(valid_uid(str(u)) for u in uids):
        raise PermanentError("invalid study_uids")
    variant = payload.get("variant", "original")
    if variant not in ("original", "j2k"):
        raise PermanentError("invalid variant")
    locale = payload.get("locale") if payload.get("locale") in README else "en"
    want_zip, want_iso = bool(payload.get("zip", True)), bool(payload.get("iso", False))

    with _workdir(ctx, "pack") as work:
        root = work / "pack"
        instances: list[Path] = []
        studies: list[dict[str, str]] = []
        (root / "REPORTS").mkdir(parents=True)
        for part, uid in enumerate(sorted(str(u) for u in uids), 1):
            got = _retrieve(ctx, uid, work / "get" / uid, part, len(uids))
            first = dcmread(got.files[0], stop_before_pixels=True)
            date = str(first.get("StudyDate", ""))[:8] or "00000000"
            report = ctx.api.report(uid)
            report_name = f"REPORTS/R{len(studies) + 1:07d}.PDF" if report else "—"  # 8.3 for CD media
            if report:
                (root / report_name).write_bytes(report)
            studies.append(
                {
                    "uid": uid,
                    "date": f"{date[:4]}-{date[4:6]}-{date[6:]}",
                    "modality": str(first.get("ModalitiesInStudy", "") or first.get("Modality", "")),
                    "description": str(first.get("StudyDescription", "")),
                    "report": report_name,
                }
            )
            for n, f in enumerate(got.files):
                if variant == "j2k":
                    progress.report(Stage.COMPRESSING, n, len(got.files), part, len(uids))
                    ds = dcmread(f)
                    if compress_lossless(ds):
                        ds.save_as(f, enforce_file_format=True)
                instances.append(f)
        progress.report(Stage.BUILDING)
        build_fileset(instances, root, fileset_id=f"AIRLOCK{number}")
        for f in instances:  # the file set holds copies; free the space early
            f.unlink(missing_ok=True)
        (root / "README.html").write_text(_readme(number, str(locale), studies), encoding="utf-8")
        viewer = ctx.settings.viewer_dir
        if payload.get("with_viewer") and viewer is not None and viewer.is_dir():
            shutil.copytree(viewer, root / "VIEWER")
        manifest = [f"AIRLOCK {number}", f"variant: {variant}", ""]
        manifest += [f"study {s['uid']} {s['date']} {s['modality']} report: {s['report']}" for s in studies]
        manifest.append("")
        for f in sorted(p for p in root.rglob("*") if p.is_file()):
            manifest.append(f"{_sha256(f)}  {f.relative_to(root).as_posix()}")
        (root / "MANIFEST.txt").write_text("\n".join(manifest) + "\n", encoding="utf-8")

        sizes: dict[str, int] = {}
        if want_zip:
            out = work / f"AIRLOCK_{number}.zip"
            _zip(root, out)
            progress.report(Stage.UPLOADING)
            ctx.api.put_pack(request_id, "zip", out)
            sizes["zip"] = out.stat().st_size
            out.unlink()
        if want_iso:
            out = work / f"AIRLOCK_{number}.iso"
            _iso(root, out, f"AIRLOCK_{number}")
            progress.report(Stage.UPLOADING)
            ctx.api.put_pack(request_id, "iso", out)
            sizes["iso"] = out.stat().st_size
    return {"studies": len(studies), "instances": len(instances), **sizes}
