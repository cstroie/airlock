"""PACS access over DIMSE with pynetdicom: C-ECHO, C-FIND, C-GET, C-STORE (ADR 0016).

The bridge is always the association requestor: no inbound DICOM port is opened
on the bridge host. Studies are retrieved with C-GET on the same association.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydicom import Dataset, dcmread
from pydicom.uid import ExplicitVRLittleEndian, ImplicitVRLittleEndian
from pynetdicom import AE, build_role, evt
from pynetdicom.sop_class import StudyRootQueryRetrieveInformationModelFind as FIND_MODEL  # type: ignore[attr-defined]
from pynetdicom.sop_class import StudyRootQueryRetrieveInformationModelGet as GET_MODEL  # type: ignore[attr-defined]
from pynetdicom.sop_class import Verification  # type: ignore[attr-defined]

from airlock.bridge.dicom.contexts import TRANSFER_SYNTAXES, storage_classes
from airlock.config import PacsSettings

log = logging.getLogger(__name__)

UID_RE = re.compile(r"^[0-9]+(\.[0-9]+)*$")
# C-FIND matching keys come from our own records, never from users; still, a "*" or "?"
# in a key would turn an exact lookup into a wildcard search across patients.
MAX_SERIES_INSTANCES = 50_000  # image-level C-FIND of one series (a long CT can exceed max_find_results)
WILDCARD_RE = re.compile(r"[*?\\]")
NAME_PATTERN_RE = re.compile(r"[A-Z-]{3}[A-Z -]*(\*[A-Z -]*)*")

# Status codes this SCP returns for refused instances.
STATUS_SUCCESS = 0x0000
STATUS_REFUSED = 0xC000  # cannot understand / not for this retrieve
STATUS_OUT_OF_RESOURCES = 0xA700


class PacsError(RuntimeError):
    pass


def valid_uid(value: str) -> bool:
    return len(value) <= 64 and UID_RE.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class StudyHit:
    study_uid: str
    accession: str
    study_date: str
    study_time: str
    modalities: tuple[str, ...]
    description: str
    patient_id: str
    patient_name: str
    birth_date: str
    sex: str
    series: int | None
    instances: int | None


@dataclass(frozen=True, slots=True)
class SeriesHit:
    series_uid: str
    modality: str
    instances: int | None


@dataclass(slots=True)
class GetResult:
    study_uid: str
    files: list[Path] = field(default_factory=list)
    completed: int = 0
    failed: int = 0
    warning: int = 0
    refused: int = 0  # instances we rejected (wrong study, bad UID, write error)
    status: int | None = None

    @property
    def complete(self) -> bool:
        return self.status == STATUS_SUCCESS and self.failed == 0 and self.refused == 0


@dataclass(slots=True)
class StoreResult:
    sent: int = 0
    failed: list[tuple[Path, str]] = field(default_factory=list)


class PacsClient:
    def __init__(self, settings: PacsSettings) -> None:
        self.s = settings

    # -- association -------------------------------------------------------------------

    def _ae(self) -> AE:
        ae = AE(ae_title=self.s.calling_aet)
        ae.acse_timeout = self.s.acse_timeout
        ae.dimse_timeout = self.s.dimse_timeout
        ae.network_timeout = self.s.network_timeout
        return ae

    def _associate(self, ae: AE, **kwargs: Any) -> Any:
        assoc = ae.associate(self.s.host, self.s.port, ae_title=self.s.called_aet, **kwargs)
        if not assoc.is_established:
            raise PacsError(f"association with {self.s.called_aet}@{self.s.host}:{self.s.port} failed")
        return assoc

    # -- C-ECHO --------------------------------------------------------------------------

    def echo(self) -> None:
        ae = self._ae()
        ae.add_requested_context(Verification)
        assoc = self._associate(ae)
        try:
            status = assoc.send_c_echo()
        finally:
            assoc.release()
        if not status or status.Status != STATUS_SUCCESS:
            raise PacsError(f"C-ECHO failed: {status!r}")

    # -- C-FIND --------------------------------------------------------------------------

    def find_studies(
        self,
        *,
        patient_id: str | None = None,
        study_uid: str | None = None,
        accession: str | None = None,
        study_date: str | None = None,
    ) -> list[StudyHit]:
        keys = {"PatientID": patient_id, "StudyInstanceUID": study_uid, "AccessionNumber": accession}
        if not any(keys.values()):
            raise ValueError("refusing an unbounded C-FIND: give a patient ID, study UID or accession")
        for name, value in keys.items():
            if value and WILDCARD_RE.search(value):
                raise ValueError(f"wildcard characters in {name}")
        if study_uid and not valid_uid(study_uid):
            raise ValueError("invalid StudyInstanceUID")

        q = Dataset()
        q.QueryRetrieveLevel = "STUDY"
        q.PatientID = patient_id or ""
        q.StudyInstanceUID = study_uid or ""
        q.AccessionNumber = accession or ""
        q.StudyDate = study_date or ""  # "YYYYMMDD-YYYYMMDD" range allowed
        hits, _more = self._find_study_level(q, self.s.max_find_results, strict=True)
        return hits

    def find_by_name(self, pattern: str, limit: int) -> tuple[list[StudyHit], bool]:
        """Studies whose PatientName matches ``pattern`` (staff search, SPEC D94): letters,
        hyphens, spaces and ``*`` only, at least three letters before the first wildcard. At
        most ``limit`` studies; the flag says the PACS had more (the query should be narrower)."""
        if not NAME_PATTERN_RE.fullmatch(pattern):
            raise ValueError("invalid PatientName pattern")
        q = Dataset()
        q.QueryRetrieveLevel = "STUDY"
        q.PatientName = pattern
        q.PatientID = ""
        q.StudyInstanceUID = ""
        q.AccessionNumber = ""
        q.StudyDate = ""
        return self._find_study_level(q, min(limit, self.s.max_find_results), strict=False)

    def _find_study_level(self, q: Dataset, cap: int, *, strict: bool) -> tuple[list[StudyHit], bool]:
        """Send a STUDY-level C-FIND. Past ``cap`` results the association is aborted: an error
        when ``strict``, else the first ``cap`` hits and True."""
        for key in (
            "StudyTime",
            "ModalitiesInStudy",
            "StudyDescription",
            "PatientName",
            "PatientBirthDate",
            "PatientSex",
            "NumberOfStudyRelatedSeries",
            "NumberOfStudyRelatedInstances",
        ):
            if key not in q:
                setattr(q, key, "")

        ae = self._ae()
        ae.add_requested_context(FIND_MODEL)
        assoc = self._associate(ae)
        hits: list[StudyHit] = []
        try:
            for status, ident in assoc.send_c_find(q, FIND_MODEL):
                if not status:
                    raise PacsError("C-FIND: connection timed out, aborted or invalid response")
                if status.Status in (0xFF00, 0xFF01) and ident is not None:
                    hits.append(_hit(ident))
                    if len(hits) > cap:
                        assoc.abort()
                        if strict:
                            raise PacsError(f"C-FIND returned more than {cap} studies")
                        return hits[:cap], True
                elif status.Status != STATUS_SUCCESS:
                    raise PacsError(f"C-FIND failed with status 0x{status.Status:04X}")
        finally:
            if assoc.is_established:
                assoc.release()
        return hits, False

    def _find_below(
        self, level: str, study_uid: str, series_uid: str | None, keys: tuple[str, ...], limit: int = 0
    ) -> list[Dataset]:
        """SERIES or IMAGE level C-FIND inside one study (M17: deduplication against the PACS)."""
        if not valid_uid(study_uid) or (series_uid and not valid_uid(series_uid)):
            raise ValueError("invalid UID")
        q = Dataset()
        q.QueryRetrieveLevel = level
        q.StudyInstanceUID = study_uid
        if series_uid is not None:
            q.SeriesInstanceUID = series_uid
        for key in keys:
            setattr(q, key, "")
        ae = self._ae()
        ae.add_requested_context(FIND_MODEL)
        assoc = self._associate(ae)
        found: list[Dataset] = []
        cap = limit or self.s.max_find_results
        try:
            for status, ident in assoc.send_c_find(q, FIND_MODEL):
                if not status:
                    raise PacsError("C-FIND: connection timed out, aborted or invalid response")
                if status.Status in (0xFF00, 0xFF01) and ident is not None:
                    found.append(ident)
                    if len(found) > cap:
                        assoc.abort()
                        raise PacsError(
                            f"C-FIND returned more than {limit or self.s.max_find_results} results"
                        )
                elif status.Status != STATUS_SUCCESS:
                    raise PacsError(f"C-FIND failed with status 0x{status.Status:04X}")
        finally:
            if assoc.is_established:
                assoc.release()
        return found

    def find_series(self, study_uid: str) -> list[SeriesHit]:
        keys = ("Modality", "NumberOfSeriesRelatedInstances")
        out = []
        for ds in self._find_below("SERIES", study_uid, "", keys):
            count = ds.get("NumberOfSeriesRelatedInstances")
            out.append(
                SeriesHit(
                    series_uid=str(ds.get("SeriesInstanceUID", "") or ""),
                    modality=str(ds.get("Modality", "") or ""),
                    instances=int(count) if count not in (None, "") else None,
                )
            )
        return out

    def find_instances(self, study_uid: str, series_uid: str) -> set[str]:
        found = self._find_below(
            "IMAGE", study_uid, series_uid, ("SOPInstanceUID",), limit=MAX_SERIES_INSTANCES
        )
        return {str(ds.get("SOPInstanceUID", "") or "") for ds in found} - {""}

    # -- C-GET ---------------------------------------------------------------------------

    def get_study(
        self, study_uid: str, dest: Path, on_progress: Callable[[int, int | None], None] | None = None
    ) -> GetResult:
        """Retrieve every instance of one study into ``dest`` (created if needed).

        Instances of any other study are refused, so a PACS fault can never put a
        different patient's images into a pack. ``on_progress(done, total)`` is called after
        each instance the PACS reports; ``total`` is known once the first status arrives.
        """
        if not valid_uid(study_uid):
            raise ValueError("invalid StudyInstanceUID")
        dest.mkdir(parents=True, exist_ok=True)
        result = GetResult(study_uid=study_uid)

        def on_store(event: evt.Event) -> int:
            try:
                ds = event.dataset
                sop_uid = str(ds.SOPInstanceUID)
                if not valid_uid(sop_uid):  # the UID becomes a file name
                    result.refused += 1
                    return STATUS_REFUSED
                if str(ds.get("StudyInstanceUID", "")) != study_uid:
                    log.warning("refused instance %s of another study during C-GET of %s", sop_uid, study_uid)
                    result.refused += 1
                    return STATUS_REFUSED
                path = dest / f"{sop_uid}.dcm"
                tmp = path.with_suffix(".part")
                with tmp.open("wb") as f:
                    f.write(event.encoded_dataset(include_meta=True))
                os.replace(tmp, path)
                if path not in result.files:
                    result.files.append(path)
                return STATUS_SUCCESS
            except OSError:
                log.exception("cannot write instance during C-GET of %s", study_uid)
                result.refused += 1
                return STATUS_OUT_OF_RESOURCES

        ae = self._ae()
        ae.add_requested_context(GET_MODEL)
        roles = []
        for uid in storage_classes(self.s.extra_sop_classes):
            ae.add_requested_context(uid, TRANSFER_SYNTAXES)
            roles.append(build_role(uid, scp_role=True))

        q = Dataset()
        q.QueryRetrieveLevel = "STUDY"
        q.StudyInstanceUID = study_uid

        assoc = self._associate(ae, ext_neg=roles, evt_handlers=[(evt.EVT_C_STORE, on_store)])
        try:
            for status, _ident in assoc.send_c_get(q, GET_MODEL):
                if not status:
                    raise PacsError("C-GET: connection timed out, aborted or invalid response")
                result.status = int(status.Status)
                result.completed = int(status.get("NumberOfCompletedSuboperations", result.completed))
                result.failed = int(status.get("NumberOfFailedSuboperations", result.failed))
                result.warning = int(status.get("NumberOfWarningSuboperations", result.warning))
                if on_progress is not None:
                    remaining = status.get("NumberOfRemainingSuboperations")
                    done = result.completed + result.failed + result.warning
                    on_progress(done, done + int(remaining) if remaining is not None else None)
        finally:
            if assoc.is_established:
                assoc.release()

        if result.status not in (STATUS_SUCCESS, 0xB000):
            raise PacsError(f"C-GET of {study_uid} failed with status 0x{(result.status or 0):04X}")
        return result

    # -- C-STORE -------------------------------------------------------------------------

    def store(self, files: Sequence[Path]) -> StoreResult:
        """Send files to the PACS (imports of external studies, ADR 0009/0013)."""
        result = StoreResult()
        classes = {path: str(dcmread(path, stop_before_pixels=True).SOPClassUID) for path in files}
        for batch in _context_batches(files):
            ae = self._ae()
            for sop, syntaxes in batch.items():
                ae.add_requested_context(sop, syntaxes)
            assoc = self._associate(ae)
            try:
                for path in (p for p in files if classes[p] in batch):
                    ds = dcmread(path)
                    status = assoc.send_c_store(ds)
                    if status and status.Status in (STATUS_SUCCESS, 0xB000, 0xB007, 0xB006):
                        result.sent += 1
                    else:
                        result.failed.append((path, f"0x{status.Status:04X}" if status else "no response"))
            finally:
                if assoc.is_established:
                    assoc.release()
        return result


def _hit(ds: Dataset) -> StudyHit:
    def text(key: str) -> str:
        value = ds.get(key, "")
        return str(value) if value is not None else ""

    def number(key: str) -> int | None:
        value = ds.get(key)
        return int(value) if value not in (None, "") else None

    modalities = ds.get("ModalitiesInStudy") or []
    if isinstance(modalities, str):
        modalities = [modalities]
    return StudyHit(
        study_uid=text("StudyInstanceUID"),
        accession=text("AccessionNumber"),
        study_date=text("StudyDate"),
        study_time=text("StudyTime"),
        modalities=tuple(str(m) for m in modalities),
        description=text("StudyDescription"),
        patient_id=text("PatientID"),
        patient_name=text("PatientName"),
        birth_date=text("PatientBirthDate"),
        sex=text("PatientSex"),
        series=number("NumberOfStudyRelatedSeries"),
        instances=number("NumberOfStudyRelatedInstances"),
    )


def _context_batches(files: Iterable[Path]) -> list[dict[str, list[str]]]:
    """Group files by SOP class; propose each file's own syntax plus the uncompressed ones."""
    by_class: dict[str, list[str]] = {}
    for path in files:
        meta = dcmread(path, stop_before_pixels=True)
        syntaxes = by_class.setdefault(str(meta.SOPClassUID), [])
        for ts in (str(meta.file_meta.TransferSyntaxUID), ExplicitVRLittleEndian, ImplicitVRLittleEndian):
            if ts not in syntaxes:
                syntaxes.append(ts)
    items = list(by_class.items())
    return [dict(items[i : i + 128]) for i in range(0, len(items), 128)]
