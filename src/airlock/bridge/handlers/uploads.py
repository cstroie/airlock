"""``upload.import`` (SPEC § 10.4-10.5, ADR 0009, 0013).

Download the scanned files, expand ZIPs (with limits), read DICOM headers, match each study
against the one target patient from HippoBridge, and decide:

- **automatic** (provider channels only): DICOM only, no unreadable files, every study's
  PatientID or OtherPatientIDs equal to the hospital ID or the CNP, name and birth date
  equal, and not already in the PACS;
- **approved** (after review, M6c): the studies the reviewer chose, plus the converted
  documents if accepted;
- otherwise **review**: nothing is stored; the portal shows the differences.

Deduplication against the PACS (M17, SPEC D100): a study the PACS does not hold is imported as
before. For one it holds, only the series whose SeriesInstanceUID is absent are imported, as
whole series; a series already there is skipped whole and never extended. Same UID with other
content (patient, study date, modality, or the same number of instances but different ones) is
a conflict: that study is refused and flagged, never overwritten.

Imports are reconciled to the hospital patient, marked with their provenance, sent with
C-STORE and verified with C-FIND. Study UIDs are kept, so re-uploads are recognised.
"""

from __future__ import annotations

import base64
import logging
import re
import uuid
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from pydicom import Dataset, dcmread
from pydicom.uid import generate_uid

from airlock.bridge import progress
from airlock.bridge.dicom import importing, preview
from airlock.bridge.dicom.match import Expected, match, normalise_name
from airlock.bridge.dicom.pacs import valid_uid
from airlock.bridge.dicom.provenance import Source, mark
from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.bridge.handlers.retrieval import KEY_RE, _workdir
from airlock.bridge.hippo import PatientInfo
from airlock.shared.bridge_protocol import ImportedStudy, Stage, UploadImportResult

KINDS = ("dicom", "zip", "pdf", "jpeg", "png")
THUMB_SIZE = 160
log = logging.getLogger(__name__)
CNP_RE = re.compile(r"[1-9]\d{12}")


def _sniff(path: Path) -> str:
    with path.open("rb") as f:
        head = f.read(132)
    if len(head) == 132 and head[128:] == b"DICM":
        return "dicom"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    return "other"


@dataclass(slots=True)
class Series:
    modality: str
    paths: list[Path]
    sops: set[str]


@dataclass(frozen=True, slots=True)
class Dedup:
    status: str  # new | partial | present | conflict
    new: tuple[str, ...]  # series to import, whole
    skipped: int
    conflicts: tuple[str, ...]


def dedup(
    ctx: BridgeContext,
    study_uid: str,
    ds: Dataset,
    series: dict[str, Series],
    patient_ids: set[str],
    birth_date: str,
) -> Dedup:
    """Compare one uploaded study with what the PACS holds, by C-FIND at study, then series,
    then (equal counts only) instance level."""
    hits = ctx.pacs.find_studies(study_uid=study_uid)
    if not hits:
        return Dedup("new", tuple(series), 0, ())
    hit = hits[0]
    conflicts: list[str] = []
    if (patient_ids and hit.patient_id and hit.patient_id not in patient_ids) or (
        birth_date and hit.birth_date and hit.birth_date != birth_date
    ):
        conflicts.append("patient")
    upload_date = str(ds.get("StudyDate", "") or "")[:8]
    if upload_date and hit.study_date and hit.study_date[:8] != upload_date:
        conflicts.append("study_date")
    held = {s.series_uid: s for s in ctx.pacs.find_series(study_uid)}
    new: list[str] = []
    skipped = 0
    for uid, up in series.items():
        there = held.get(uid)
        if there is None:
            new.append(uid)
            continue
        skipped += 1
        if there.modality and up.modality and there.modality != up.modality:
            conflicts.append("modality")
        elif there.instances == len(up.sops) and ctx.pacs.find_instances(study_uid, uid) != up.sops:
            conflicts.append("instance")
    if conflicts:
        return Dedup("conflict", (), skipped, tuple(dict.fromkeys(conflicts)))
    if not new:
        return Dedup("present", (), skipped, ())
    return Dedup("partial" if skipped else "new", tuple(new), skipped, ())


@dataclass(frozen=True, slots=True)
class Header:
    ds: Dataset
    sop_class: str
    uids: tuple[str, str, str]  # study, series, instance
    identity: tuple[str, str, str]  # PatientID, PatientName, PatientBirthDate


def read_header(path: Path) -> Header | None:
    """The fields the import needs, or None for a file that is not readable DICOM. The
    elements are decoded here, so that a malformed value cannot fail the job later."""
    try:
        ds = dcmread(path, stop_before_pixels=True)
        sop_class = str(ds.get("SOPClassUID", "") or ds.file_meta.get("MediaStorageSOPClassUID", ""))
        uids = (
            str(ds.get("StudyInstanceUID", "") or ""),
            str(ds.get("SeriesInstanceUID", "") or ""),
            str(ds.get("SOPInstanceUID", "") or ""),
        )
        identity = (
            str(ds.get("PatientID", "")),
            str(ds.get("PatientName", "")),
            str(ds.get("PatientBirthDate", "")),
        )
    except Exception as exc:  # untrusted bytes: pydicom raises many kinds of errors on garbage
        log.info("unreadable DICOM file: %s", type(exc).__name__)
        return None
    return Header(ds, sop_class, uids, identity)


def _expand(archive: Path, dest: Path, ctx: BridgeContext, budget: list[int]) -> list[Path]:
    """Regular files only, flat names, within the file-count and size budget (shared per job).
    Whatever the archive's bytes make the decoders raise is a refusal, not a job failure."""
    out: list[Path] = []
    try:
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if info.is_dir() or info.flag_bits & 0x1:
                    continue
                budget[0] -= 1
                budget[1] -= info.file_size
                if budget[0] < 0 or budget[1] < 0:
                    raise PermanentError("upload exceeds the import limits")
                target = dest / uuid.uuid4().hex
                with z.open(info) as src, target.open("wb") as dst:
                    written = 0
                    while block := _read(src):
                        written += len(block)
                        if written > info.file_size:  # lying header
                            raise PermanentError("archive entry larger than declared")
                        dst.write(block)
                out.append(target)
    except PermanentError:
        raise
    except _ARCHIVE_ERRORS as exc:
        raise PermanentError("unreadable archive") from exc
    return out


class _Unreadable(Exception):
    """An archive member that cannot be decompressed."""


_ARCHIVE_ERRORS = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    NotImplementedError,
    RuntimeError,
    ValueError,
    EOFError,
    _Unreadable,
)


def _read(src: IO[bytes]) -> bytes:
    try:
        return src.read(1 << 20)
    except Exception as exc:  # zlib, bz2, lzma errors and bad CRCs on hostile input
        raise _Unreadable(type(exc).__name__) from exc


def _thumbnail(paths: list[Path]) -> str:
    """A small WebP of the middle instance, for the reviewer; empty when it cannot be rendered."""
    for path in (paths[len(paths) // 2], *paths[:3]):
        try:
            images = preview.frames(dcmread(path), max_size=THUMB_SIZE)
        except Exception as exc:  # any decoder problem: try another instance or give none
            log.info("no thumbnail from one instance: %s", type(exc).__name__)
            continue
        if images:
            data = base64.b64encode(preview.webp(images[len(images) // 2], quality=60)).decode()
            return data if len(data) <= 24000 else ""
    return ""


def _mask(patient_id: str) -> str:
    return "*********" + patient_id[-4:] if CNP_RE.fullmatch(patient_id) else patient_id[:64]


def _payload(
    payload: dict[str, Any],
) -> tuple[str, str, Source, bool, dict[str, Any] | None, list[dict[str, Any]]]:
    try:
        upload_id = str(uuid.UUID(str(payload.get("upload_id", ""))))
    except ValueError as exc:
        raise PermanentError("invalid upload_id") from exc
    key = str(payload.get("hospital_key", ""))
    if not KEY_RE.fullmatch(key) and not (payload.get("declared") and key == ""):
        raise PermanentError("invalid hospital_key")
    try:
        source = Source(str(payload.get("provenance", "")))
    except ValueError as exc:
        raise PermanentError("invalid provenance") from exc
    approved = payload.get("approved")
    files = payload.get("files")
    if not isinstance(files, list) or not files or len(files) > 20000:
        raise PermanentError("invalid file list")
    return (
        upload_id,
        key,
        source,
        bool(payload.get("automatic")),
        approved if isinstance(approved, dict) else None,
        files,
    )


def _resolve(ctx: BridgeContext, upload_id: str) -> tuple[PatientInfo | None, Expected, str]:
    """Provider account: find the declared patient in HippoBridge. Only an exact match on
    the ID *and* name and birth date counts (a mistyped ID must not point at another child);
    otherwise the reason for review."""
    declared = ctx.api.get_declared(upload_id)
    if declared.id_kind == "cnp":
        found = ctx.hippo.patient_by_cnp(declared.id)
    else:
        found = ctx.hippo.patient(declared.id) if KEY_RE.fullmatch(declared.id) else None
    expected = Expected(
        patient_id=None,
        family=declared.family,
        given=declared.given,
        birth_date=declared.birth.strftime("%Y%m%d"),
    )
    if found is None:
        return None, expected, "unknown_patient"
    same = (
        normalise_name(found.family) == normalise_name(declared.family)
        and normalise_name(found.given) == normalise_name(declared.given)
        and found.birth_date == declared.birth
    )
    return (found, expected, "") if same else (None, expected, "declared_mismatch")


def upload_import(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    upload_id, key, source, automatic, approved, listed = _payload(payload)
    unresolved = ""
    declared_expected: Expected | None = None
    if payload.get("declared"):
        patient, declared_expected, unresolved = _resolve(ctx, upload_id)
        key = patient.hospital_key if patient else ""
    else:
        patient = ctx.hippo.patient(key)
        if patient is None:
            raise PermanentError("patient not found in HippoBridge")
    now = ctx.clock()
    with _workdir(ctx, "import") as work:
        raw = work / "raw"
        raw.mkdir()
        budget = [ctx.settings.import_max_files, ctx.settings.import_max_expanded]
        candidates: list[Path] = []
        documents: list[tuple[str, Path, str]] = []
        skipped = 0
        for item in listed:
            try:
                file_id = str(uuid.UUID(str(item.get("id", ""))))
            except ValueError as exc:
                raise PermanentError("invalid file id") from exc
            if item.get("kind") not in KINDS:
                skipped += 1
                continue
            dest = raw / file_id.replace("-", "")
            ctx.api.get_upload_file(upload_id, file_id, dest, sha256=item.get("sha256") or None)
            found = [dest]
            if _sniff(dest) == "zip":
                folder = raw / f"{dest.name}-x"
                folder.mkdir()
                found = _expand(dest, folder, ctx, budget)
            for path in found:
                kind = _sniff(path)
                if kind == "dicom":
                    candidates.append(path)
                elif kind in ("pdf", "jpeg", "png"):
                    documents.append((kind, path, str(item.get("name", ""))[-64:]))
                else:
                    skipped += 1

        # -- read and group ---------------------------------------------------------------------------
        progress.report(Stage.MATCHING)
        by_study: dict[str, list[Path]] = defaultdict(list)
        by_series: dict[str, dict[str, Series]] = defaultdict(dict)
        headers: dict[str, Any] = {}
        variants: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
        invalid = 0
        for path in candidates:
            header = read_header(path)
            if header is None:
                invalid += 1
                continue
            if header.sop_class == importing.DICOMDIR_CLASS:
                skipped += 1
                continue
            if not all(valid_uid(u) for u in header.uids) or not valid_uid(header.sop_class):
                invalid += 1
                continue
            by_study[header.uids[0]].append(path)
            one = by_series[header.uids[0]].setdefault(
                header.uids[1], Series(str(header.ds.get("Modality", "") or "")[:16], [], set())
            )
            one.paths.append(path)
            one.sops.add(header.uids[2])
            headers.setdefault(header.uids[0], header.ds)
            variants[header.uids[0]].add(header.identity)

        if patient is not None:
            expected = Expected(
                patient_id=patient.pacs_id,
                family=patient.family,
                given=patient.given,
                birth_date=patient.birth_date.strftime("%Y%m%d"),
                sex=patient.sex,
            )
            ours = {key} | ({patient.cnp} if patient.cnp else set())
        else:  # unresolved provider declaration: compare with what the provider declared
            assert declared_expected is not None
            expected, ours = declared_expected, set()
        journal = ctx.state.imported(upload_id)
        studies: list[ImportedStudy] = []
        plan: dict[str, Dedup] = {}
        for uid, paths in sorted(by_study.items()):
            ds = headers[uid]
            found_match = match(ds, expected)
            differences = list(found_match.differences)
            if len(variants[uid]) > 1:
                differences.append("inconsistent")
            if uid in journal:  # a retry of this very upload: its own instances are not "already there"
                found_dedup = Dedup("new", tuple(by_series[uid]), 0, ())
            else:
                found_dedup = dedup(
                    ctx,
                    uid,
                    ds,
                    by_series[uid],
                    ours | ({patient.pacs_id} if patient is not None else set()),
                    expected.birth_date or "",
                )
            plan[uid] = found_dedup
            instances_new = sum(len(by_series[uid][u].paths) for u in found_dedup.new)
            studies.append(
                ImportedStudy(
                    study_uid=uid,
                    study_date=str(ds.get("StudyDate", "") or "")[:8],
                    modality=str(ds.get("Modality", "") or "")[:64],
                    description=str(ds.get("StudyDescription", "") or "")[:64],
                    instances=len(paths),
                    source_name=str(ds.get("PatientName", "") or "").replace("^", " ").strip()[:200],
                    source_birth_date=str(ds.get("PatientBirthDate", "") or "")[:8],
                    source_patient_id=_mask(str(ds.get("PatientID", "") or "")),
                    differences=differences[:10],
                    id_equal=bool(importing.source_ids(ds) & ours),
                    exists=found_dedup.status in ("present", "conflict"),
                    status=found_dedup.status,
                    series_new=len(found_dedup.new),
                    series_skipped=found_dedup.skipped,
                    instances_new=instances_new,
                    conflicts=list(found_dedup.conflicts),
                )
            )

        # -- decide ---------------------------------------------------------------------------------
        reason = ""
        if unresolved:
            reason = unresolved
            chosen, take_docs = set(), False
        elif approved is not None:
            chosen = {str(u) for u in approved.get("studies", []) if isinstance(u, str)}
            take_docs = bool(approved.get("documents"))
        else:
            chosen, take_docs = set(), False
            if not automatic:
                reason = "always_reviewed"
            elif documents:
                reason = "not_dicom_only"
            elif invalid:
                reason = "invalid_files"
            elif not studies:
                reason = "no_studies"
            elif any(s.status == "conflict" for s in studies):
                reason = "conflict"
            elif not all(s.id_equal for s in studies):
                reason = "id_mismatch"
            elif any(s.differences for s in studies):
                reason = "demographics"
            else:  # new, partly new, or entirely there (nothing to store: reported as skipped)
                chosen = {s.study_uid for s in studies}
        if reason:
            studies = [s.model_copy(update={"thumbnail": _thumbnail(by_study[s.study_uid])}) for s in studies]
            return UploadImportResult(
                outcome="review",
                reason=reason,
                studies=studies,
                documents=len(documents),
                invalid=invalid,
                skipped=skipped,
                hospital_key=key if patient is not None else "",
            ).model_dump()

        # -- import ---------------------------------------------------------------------------------
        assert patient is not None  # an unresolved declaration always goes to review
        out = work / "out"
        out.mkdir()
        stored: dict[str, list[Path]] = defaultdict(list)
        for s in studies:
            if s.study_uid not in chosen or s.exists:
                continue
            for series_uid in plan[s.study_uid].new:  # whole series only
                for path in by_series[s.study_uid][series_uid].paths:
                    ds = dcmread(path)
                    importing.reconcile(ds, patient, ctx.settings.issuer_of_patient_id)
                    mark(ds, source, upload_id, now)
                    stored[s.study_uid].append(importing.save(ds, out / f"{uuid.uuid4().hex}.dcm"))
        doc_study = ""
        if take_docs and documents:
            doc_study, series = generate_uid(), generate_uid()
            for n, (kind, path, name) in enumerate(documents, start=1):
                data = path.read_bytes()
                try:
                    convert = importing.pdf_to_dicom if kind == "pdf" else importing.image_to_dicom
                    doc = convert(data, name or kind.upper(), patient, doc_study, series, n, now)
                except (OSError, ValueError) as exc:
                    raise PermanentError(f"cannot convert {kind}: {exc}") from exc
                doc.StudyDescription = "Documente externe"
                mark(doc, source, upload_id, now)
                stored[doc_study].append(importing.save(doc, out / f"{uuid.uuid4().hex}.dcm"))

        total_instances, sent_instances = sum(len(p) for p in stored.values()), 0
        for uid, paths in stored.items():
            progress.report(Stage.IMPORTING, sent_instances, total_instances)
            sent_instances += len(paths)
            sent = ctx.pacs.store(paths)
            if sent.failed:
                raise RuntimeError(f"C-STORE failed for {len(sent.failed)} of {len(paths)} instances")
            hits = ctx.pacs.find_studies(study_uid=uid)
            if not hits or (hits[0].instances is not None and hits[0].instances < len(paths)):
                raise RuntimeError(f"study {uid} not verified in the PACS after C-STORE")
            ctx.state.record_import(upload_id, uid, now)

        imported = [s.model_copy(update={"imported": s.study_uid in stored}) for s in studies]
        if doc_study:
            imported.append(
                ImportedStudy(
                    study_uid=doc_study,
                    study_date=now.strftime("%Y%m%d"),
                    modality="DOC",
                    description=f"{source.value} Documente externe",
                    instances=len(stored[doc_study]),
                    imported=True,
                    id_equal=True,
                )
            )
        return UploadImportResult(
            outcome="imported",
            studies=imported,
            documents=len(documents),
            invalid=invalid,
            skipped=skipped,
            hospital_key=key,
        ).model_dump()
