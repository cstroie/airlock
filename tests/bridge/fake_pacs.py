"""A small in-process PACS (pynetdicom SCP) for tests: C-ECHO, C-FIND, C-GET, C-STORE."""

from __future__ import annotations

import copy
import fnmatch
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from pydicom import Dataset, examples
from pydicom.uid import generate_uid
from pynetdicom import AE, StoragePresentationContexts, evt
from pynetdicom.sop_class import (
    StudyRootQueryRetrieveInformationModelFind,
    StudyRootQueryRetrieveInformationModelGet,
    Verification,
)

from airlock.bridge.dicom.contexts import STORAGE_SOP_CLASSES, TRANSFER_SYNTAXES
from airlock.config import PacsSettings

STUDY_UID = "1.2.826.0.1.3680043.8.498.10001"
OTHER_STUDY_UID = "1.2.826.0.1.3680043.8.498.10002"
PATIENT_ID = "P0048213"


def synthetic_study() -> list[Dataset]:
    """CT and MR samples bundled with pydicom, re-labelled as one fictional study."""
    instances = []
    for i, sample in enumerate((examples.ct, examples.mr), start=1):
        ds = copy.deepcopy(sample)
        ds.PatientID = PATIENT_ID
        ds.PatientName = "MARINESCU^MATEI"
        ds.PatientBirthDate = "20160411"
        ds.StudyInstanceUID = STUDY_UID
        ds.AccessionNumber = "A26-118734"
        ds.StudyDate, ds.StudyTime = "20261127", "235959"
        ds.StudyTime = "120000"
        ds.StudyDescription = "Test study"
        ds.SeriesInstanceUID = f"{STUDY_UID}.{i}"
        instances.append(ds)
    return instances


@dataclass
class FakePacs:
    instances: list[Dataset] = field(default_factory=synthetic_study)
    rogue: bool = False  # C-GET also sends an instance of another study
    stored: list[Dataset] = field(default_factory=list)
    server: Any = None

    def start(self) -> PacsSettings:
        ae = AE(ae_title="FAKEPACS")
        ae.add_supported_context(Verification)
        ae.add_supported_context(StudyRootQueryRetrieveInformationModelFind)
        ae.add_supported_context(StudyRootQueryRetrieveInformationModelGet)
        for uid in STORAGE_SOP_CLASSES:  # C-GET: we act as storage SCU on the same association
            ae.add_supported_context(uid, TRANSFER_SYNTAXES, scu_role=True, scp_role=True)
        for cx in StoragePresentationContexts:  # incoming C-STORE (imports)
            if cx.abstract_syntax not in STORAGE_SOP_CLASSES:
                ae.add_supported_context(cx.abstract_syntax)
        handlers = [
            (evt.EVT_C_FIND, self._find),
            (evt.EVT_C_GET, self._get),
            (evt.EVT_C_STORE, self._store),
        ]
        self.server = ae.start_server(("127.0.0.1", 0), block=False, evt_handlers=handlers)
        port = self.server.server_address[1]
        return PacsSettings(
            host="127.0.0.1",
            port=port,
            called_aet="FAKEPACS",
            calling_aet="AIRLOCKTEST",
            acse_timeout=5,
            dimse_timeout=10,
            network_timeout=10,
        )

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()

    def _matches(self, query: Dataset, ds: Dataset) -> bool:
        for key in ("PatientID", "StudyInstanceUID", "AccessionNumber"):
            wanted = str(query.get(key, "") or "")
            if wanted and str(ds.get(key, "")) != wanted:
                return False
        name = str(query.get("PatientName", "") or "")
        return not name or fnmatch.fnmatchcase(str(ds.get("PatientName", "")), name)

    def _find(self, event: evt.Event) -> Iterator[tuple[int, Dataset | None]]:
        query = event.identifier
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
        for ds in self.instances:
            if not self._matches(query, ds) or ds.StudyInstanceUID in seen:
                continue
            seen.add(ds.StudyInstanceUID)
            study = [d for d in self.instances if d.StudyInstanceUID == ds.StudyInstanceUID]
            r = Dataset()
            r.QueryRetrieveLevel = "STUDY"
            for key in (
                "PatientID",
                "PatientName",
                "PatientBirthDate",
                "PatientSex",
                "StudyInstanceUID",
                "AccessionNumber",
                "StudyDate",
                "StudyTime",
                "StudyDescription",
            ):
                setattr(r, key, ds.get(key, ""))
            r.ModalitiesInStudy = sorted({str(d.Modality) for d in study})
            r.NumberOfStudyRelatedSeries = len({d.SeriesInstanceUID for d in study})
            r.NumberOfStudyRelatedInstances = len(study)
            yield 0xFF00, r
        yield 0x0000, None

    def _get(self, event: evt.Event) -> Iterator[int | tuple[int, Dataset | None]]:
        uid = str(event.identifier.StudyInstanceUID)
        selected = [d for d in self.instances if d.StudyInstanceUID == uid]
        if self.rogue:
            other = copy.deepcopy(selected[0])
            other.StudyInstanceUID = OTHER_STUDY_UID
            other.SOPInstanceUID = generate_uid()
            other.file_meta.MediaStorageSOPInstanceUID = other.SOPInstanceUID
            selected.append(other)
        yield len(selected)
        for ds in selected:
            yield 0xFF00, ds

    def _store(self, event: evt.Event) -> int:
        ds = event.dataset
        ds.file_meta = event.file_meta
        self.stored.append(ds)
        self.instances.append(ds)  # findable afterwards, as in a real PACS
        return 0x0000
