"""Building blocks of ``upload.import`` (SPEC § 10.4-10.5): reconcile an external instance
to the hospital patient (IHE IRWF) and turn PDF / JPEG / PNG documents into DICOM."""

from __future__ import annotations

import io
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from PIL import Image
from pydicom import Dataset
from pydicom.dataset import FileMetaDataset
from pydicom.sequence import Sequence as DicomSequence
from pydicom.uid import UID, ExplicitVRLittleEndian, generate_uid

from airlock.bridge.hippo import PatientInfo

ENCAPSULATED_PDF = "1.2.840.10008.5.1.4.1.1.104.1"
SECONDARY_CAPTURE = "1.2.840.10008.5.1.4.1.1.7"
DICOMDIR_CLASS = "1.2.840.10008.1.3.10"
MAX_IMAGE_PIXELS = 60_000_000


def dicom_name(patient: PatientInfo) -> str:
    return f"{patient.family.upper()}^{patient.given.upper()}".strip("^")[:64]


def source_ids(ds: Dataset) -> set[str]:
    """PatientID and every OtherPatientIDs value the file carries."""
    ids = {str(ds.get("PatientID", "") or "").strip()}
    for item in ds.get("OtherPatientIDsSequence", []) or []:
        ids.add(str(item.get("PatientID", "") or "").strip())
    other = ds.get("OtherPatientIDs")
    if other:
        ids.update(
            str(v).strip()
            for v in (other if isinstance(other, Sequence) and not isinstance(other, str) else [other])
        )
    ids.discard("")
    return ids


def reconcile(ds: Dataset, patient: PatientInfo, issuer: str) -> None:
    """Hospital PatientID/Issuer, name, birth date and sex; the file's own ID and issuer are
    kept in OtherPatientIDsSequence. Institution and everything else stay as they were."""
    old_id = str(ds.get("PatientID", "") or "").strip()
    old_issuer = str(ds.get("IssuerOfPatientID", "") or "").strip()
    if old_id and (old_id, old_issuer) != (patient.hospital_key, issuer):
        items = list(ds.get("OtherPatientIDsSequence", []) or [])
        if not any(
            str(i.get("PatientID", "")) == old_id and str(i.get("IssuerOfPatientID", "")) == old_issuer
            for i in items
        ):
            item = Dataset()
            item.PatientID = old_id[:64]
            item.IssuerOfPatientID = old_issuer[:64]
            item.TypeOfPatientID = "TEXT"
            items.append(item)
        ds.OtherPatientIDsSequence = DicomSequence(items)
    ds.PatientID = patient.hospital_key
    ds.IssuerOfPatientID = issuer[:64]
    ds.PatientName = dicom_name(patient)
    ds.PatientBirthDate = patient.birth_date.strftime("%Y%m%d")
    if patient.sex:
        ds.PatientSex = patient.sex


def _base(
    sop_class: str, patient: PatientInfo, study_uid: str, series_uid: str, number: int, now: datetime
) -> Dataset:
    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = UID(sop_class)
    meta.MediaStorageSOPInstanceUID = generate_uid()
    meta.TransferSyntaxUID = ExplicitVRLittleEndian
    ds = Dataset()
    ds.file_meta = meta
    ds.SOPClassUID = sop_class
    ds.SOPInstanceUID = meta.MediaStorageSOPInstanceUID
    ds.StudyInstanceUID = study_uid
    ds.SeriesInstanceUID = series_uid
    ds.InstanceNumber = number
    ds.SeriesNumber = 1
    ds.StudyDate = ds.ContentDate = now.strftime("%Y%m%d")
    ds.StudyTime = ds.ContentTime = now.strftime("%H%M%S")
    ds.StudyID = "EXT"
    ds.AccessionNumber = ""
    ds.ReferringPhysicianName = ""
    ds.PatientID = patient.hospital_key
    ds.PatientName = dicom_name(patient)
    ds.PatientBirthDate = patient.birth_date.strftime("%Y%m%d")
    ds.PatientSex = patient.sex or ""
    ds.Manufacturer = "Airlock"
    return ds


def pdf_to_dicom(
    data: bytes, title: str, patient: PatientInfo, study_uid: str, series_uid: str, number: int, now: datetime
) -> Dataset:
    ds = _base(ENCAPSULATED_PDF, patient, study_uid, series_uid, number, now)
    ds.Modality = "DOC"
    ds.ConversionType = "WSD"
    ds.BurnedInAnnotation = "YES"
    ds.DocumentTitle = title[:64]
    ds.MIMETypeOfEncapsulatedDocument = "application/pdf"
    ds.EncapsulatedDocument = data + (b"\0" if len(data) % 2 else b"")
    ds.EncapsulatedDocumentLength = len(data)
    return ds


def image_to_dicom(
    data: bytes, title: str, patient: PatientInfo, study_uid: str, series_uid: str, number: int, now: datetime
) -> Dataset:
    """JPEG / PNG → Secondary Capture, decoded to uncompressed 8-bit RGB or grey."""
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    with Image.open(io.BytesIO(data)) as img:
        img.load()
        grey = img.mode in ("L", "1", "I;16", "I")
        frame = img.convert("L" if grey else "RGB")
    ds = _base(SECONDARY_CAPTURE, patient, study_uid, series_uid, number, now)
    ds.Modality = "OT"
    ds.ConversionType = "WSD"
    ds.BurnedInAnnotation = "YES"
    ds.SeriesDescription = title[:64]
    ds.Rows, ds.Columns = frame.height, frame.width
    ds.SamplesPerPixel = 1 if grey else 3
    ds.PhotometricInterpretation = "MONOCHROME2" if grey else "RGB"
    if not grey:
        ds.PlanarConfiguration = 0
    ds.BitsAllocated = ds.BitsStored = 8
    ds.HighBit = 7
    ds.PixelRepresentation = 0
    ds.PixelData = frame.tobytes()
    return ds


def save(ds: Dataset, path: Path) -> Path:
    ds.save_as(path, enforce_file_format=True)
    return path
