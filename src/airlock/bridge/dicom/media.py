"""Pack media: IHE PDI style file set with a DICOMDIR (ADR 0008), optional JPEG 2000 lossless."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path

from pydicom import Dataset, dcmread, fileset
from pydicom.fileset import FileSet
from pydicom.uid import JPEG2000Lossless

# Directory records copy these elements when the instance has them. pydicom's own creators refuse
# an instance where a type 2 element (Study ID, Study Time, Series Number, ...) is present but empty,
# which real PACS data often is; DICOM allows a zero-length value in the record, so we do too.
_RECORD_KEYWORDS: dict[str, tuple[str, ...]] = {
    "PATIENT": ("PatientName", "PatientID"),
    "STUDY": (
        "StudyDate",
        "StudyTime",
        "StudyDescription",
        "StudyInstanceUID",
        "StudyID",
        "AccessionNumber",
    ),
    "SERIES": ("Modality", "SeriesInstanceUID", "SeriesNumber"),
    "IMAGE": ("InstanceNumber",),
}


def _tolerant(record_type: str, strict: Callable[[Dataset], Dataset]) -> Callable[[Dataset], Dataset]:
    keywords = _RECORD_KEYWORDS.get(record_type)

    def define(ds: Dataset) -> Dataset:
        if keywords is None:  # other record types: pydicom's rules, else a bare record
            try:
                return strict(ds)
            except (ValueError, KeyError):
                record = Dataset()
                record.InstanceNumber = ds.get("InstanceNumber")
                return record
        record = Dataset()
        for keyword in keywords:
            setattr(record, keyword, ds.get(keyword))
        return record

    return define


@contextmanager
def _tolerant_records() -> Iterator[None]:
    saved = dict(fileset.DIRECTORY_RECORDERS)
    try:
        for record_type, strict in saved.items():
            fileset.DIRECTORY_RECORDERS[record_type] = _tolerant(record_type, strict)
        yield
    finally:
        fileset.DIRECTORY_RECORDERS.clear()
        fileset.DIRECTORY_RECORDERS.update(saved)


def build_fileset(files: Iterable[Path | Dataset], out_dir: Path, *, fileset_id: str = "AIRLOCK") -> Path:
    """Write the instances and a DICOMDIR into ``out_dir`` (8-character upper-case names)."""
    fs = FileSet()
    fs.ID = fileset_id[:16]
    with _tolerant_records():
        for item in files:
            fs.add(item)
    out_dir.mkdir(parents=True, exist_ok=True)
    fs.write(out_dir)
    return out_dir / "DICOMDIR"


def compress_lossless(ds: Dataset) -> bool:
    """Re-encode an uncompressed image as JPEG 2000 lossless in place.

    Returns False and leaves the dataset unchanged when there is nothing to gain:
    no pixel data, already compressed (lossy originals are never re-encoded), or
    a photometric interpretation the encoder does not take.
    """
    if "PixelData" not in ds or ds.file_meta.TransferSyntaxUID.is_compressed:
        return False
    if ds.get("PhotometricInterpretation") not in ("MONOCHROME1", "MONOCHROME2", "RGB"):
        return False
    ds.compress(JPEG2000Lossless)
    return True


def load(path: Path) -> Dataset:
    return dcmread(path)
