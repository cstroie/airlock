"""Pack media: IHE PDI style file set with a DICOMDIR (ADR 0008), optional JPEG 2000 lossless."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from pydicom import Dataset, dcmread
from pydicom.fileset import FileSet
from pydicom.uid import JPEG2000Lossless


def build_fileset(files: Iterable[Path | Dataset], out_dir: Path, *, fileset_id: str = "AIRLOCK") -> Path:
    """Write the instances and a DICOMDIR into ``out_dir`` (8-character upper-case names)."""
    fs = FileSet()
    fs.ID = fileset_id[:16]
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
