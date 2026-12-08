"""A PACS stand-in (pynetdicom SCP) serving the synthetic roster: C-ECHO, C-FIND (study
level), C-GET, and C-STORE for imports, which are kept in memory and in ``store_dir``.

Pixels come from the samples bundled with pydicom; patient, study, series and instance
attributes are replaced with the roster's, so every instance is fictional.
"""

from __future__ import annotations

import copy
import fnmatch
import logging
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydicom import Dataset, examples
from pydicom.uid import generate_uid
from pynetdicom import AE, StoragePresentationContexts, evt
from pynetdicom.sop_class import (  # type: ignore[attr-defined]
    StudyRootQueryRetrieveInformationModelFind,
    StudyRootQueryRetrieveInformationModelGet,
    Verification,
)

from airlock.bridge.dicom.contexts import STORAGE_SOP_CLASSES, TRANSFER_SYNTAXES
from airlock.staging.synthetic import Patient, Study, _ascii

log = logging.getLogger("airlock.staging.pacs")
FIND_KEYS = (
    "PatientID",
    "PatientName",
    "PatientBirthDate",
    "PatientSex",
    "StudyInstanceUID",
    "AccessionNumber",
    "StudyDate",
    "StudyTime",
    "StudyDescription",
)


def study_instances(patient: Patient, study: Study) -> list[Dataset]:
    sample: Dataset = getattr(examples, study.sample)
    out = []
    series_uid = f"{study.uid}.1"
    for n in range(1, study.instances + 1):
        ds = copy.deepcopy(sample)
        ds.PatientID = patient.cnp  # the hospital PACS files patients under the CNP (SPEC D90)
        ds.PatientName = f"{_ascii(patient.family).upper()}^{_ascii(patient.given).upper()}"
        ds.PatientBirthDate = f"{patient.birth:%Y%m%d}"
        ds.PatientSex = patient.sex
        ds.StudyInstanceUID = study.uid
        ds.StudyDate = ds.SeriesDate = ds.ContentDate = f"{study.when:%Y%m%d}"
        ds.StudyTime = "101500"
        ds.AccessionNumber = study.accession
        ds.StudyDescription = study.description
        ds.SeriesInstanceUID = series_uid
        ds.SeriesNumber = 1
        ds.InstanceNumber = n
        ds.Modality = study.modality
        ds.InstitutionName = "SYNTHETIC"
        ds.ReferringPhysicianName = ""
        ds.SOPInstanceUID = f"{study.uid}.1.{n}"
        ds.file_meta.MediaStorageSOPInstanceUID = ds.SOPInstanceUID
        for tag in ("OtherPatientIDs", "PatientAddress", "InstitutionAddress", "OperatorsName"):
            if tag in ds:
                delattr(ds, tag)
        out.append(ds)
    return out


@dataclass
class PacsStandIn:
    patients: list[Patient]
    ae_title: str = "STAGINGPACS"
    store_dir: Path | None = None
    instances: list[Dataset] = field(default_factory=list)
    server: Any = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if not self.instances:
            for p in self.patients:
                for s in p.studies:
                    self.instances.extend(study_instances(p, s))

    def start(self, host: str = "127.0.0.1", port: int = 11112, *, block: bool = False) -> int:
        ae = AE(ae_title=self.ae_title)
        ae.add_supported_context(Verification)
        ae.add_supported_context(StudyRootQueryRetrieveInformationModelFind)
        ae.add_supported_context(StudyRootQueryRetrieveInformationModelGet)
        for uid in STORAGE_SOP_CLASSES:  # C-GET: storage SCU on the same association
            ae.add_supported_context(uid, TRANSFER_SYNTAXES, scu_role=True, scp_role=True)
        for cx in StoragePresentationContexts:
            if cx.abstract_syntax and cx.abstract_syntax not in STORAGE_SOP_CLASSES:
                ae.add_supported_context(cx.abstract_syntax)
        handlers: list[Any] = [
            (evt.EVT_C_FIND, self._find),
            (evt.EVT_C_GET, self._get),
            (evt.EVT_C_STORE, self._store),
        ]
        if block:
            ae.start_server((host, port), block=True, evt_handlers=handlers)
            return port
        self.server = ae.start_server((host, port), block=False, evt_handlers=handlers)
        return int(self.server.server_address[1])

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()

    @staticmethod
    def _matches(query: Dataset, ds: Dataset) -> bool:
        for key in ("PatientID", "StudyInstanceUID", "AccessionNumber"):
            wanted = str(query.get(key, "") or "")
            if wanted and str(ds.get(key, "")) != wanted:
                return False
        name = str(query.get("PatientName", "") or "")
        return not name or fnmatch.fnmatchcase(str(ds.get("PatientName", "")), name)

    def _find(self, event: evt.Event) -> Iterator[tuple[int, Dataset | None]]:
        query = event.identifier
        with self._lock:
            instances = list(self.instances)
        level = str(query.get("QueryRetrieveLevel", "STUDY"))
        if level in ("SERIES", "IMAGE"):
            study_uid = str(query.get("StudyInstanceUID", "") or "")
            wanted = str(query.get("SeriesInstanceUID", "") or "")
            below = [
                d
                for d in instances
                if str(d.StudyInstanceUID) == study_uid and (not wanted or str(d.SeriesInstanceUID) == wanted)
            ]
            seen_series: set[str] = set()
            for ds in below:
                r = Dataset()
                r.QueryRetrieveLevel = level
                r.StudyInstanceUID = study_uid
                r.SeriesInstanceUID = ds.SeriesInstanceUID
                if level == "IMAGE":
                    r.SOPInstanceUID = ds.SOPInstanceUID
                elif str(ds.SeriesInstanceUID) in seen_series:
                    continue
                else:
                    seen_series.add(str(ds.SeriesInstanceUID))
                    r.Modality = ds.get("Modality", "")
                    r.NumberOfSeriesRelatedInstances = len(
                        [d for d in below if d.SeriesInstanceUID == ds.SeriesInstanceUID]
                    )
                yield 0xFF00, r
            yield 0x0000, None
            return
        seen: set[str] = set()
        for ds in instances:
            if not self._matches(query, ds) or ds.StudyInstanceUID in seen:
                continue
            seen.add(ds.StudyInstanceUID)
            study = [d for d in instances if d.StudyInstanceUID == ds.StudyInstanceUID]
            r = Dataset()
            r.QueryRetrieveLevel = "STUDY"
            for key in FIND_KEYS:
                setattr(r, key, ds.get(key, ""))
            r.ModalitiesInStudy = sorted({str(d.Modality) for d in study})
            r.NumberOfStudyRelatedSeries = len({d.SeriesInstanceUID for d in study})
            r.NumberOfStudyRelatedInstances = len(study)
            yield 0xFF00, r
        yield 0x0000, None

    def _get(self, event: evt.Event) -> Iterator[int | tuple[int, Dataset | None]]:
        uid = str(event.identifier.StudyInstanceUID)
        with self._lock:
            selected = [d for d in self.instances if d.StudyInstanceUID == uid]
        yield len(selected)
        for ds in selected:
            yield 0xFF00, ds

    def _store(self, event: evt.Event) -> int:
        ds = event.dataset
        ds.file_meta = event.file_meta
        if not str(ds.get("SOPInstanceUID", "")):
            ds.SOPInstanceUID = generate_uid()
        with self._lock:
            self.instances.append(ds)  # findable afterwards, as in a real PACS
        if self.store_dir:
            self.store_dir.mkdir(parents=True, exist_ok=True)
            name = "".join(c for c in str(ds.SOPInstanceUID) if c in "0123456789.")[:64] or "instance"
            ds.save_as(self.store_dir / f"{name}.dcm", enforce_file_format=True)
        log.info("stored %s for %s", ds.SOPInstanceUID, ds.get("PatientID", "?"))
        return 0x0000
