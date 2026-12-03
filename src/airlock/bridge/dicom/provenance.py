"""Provenance mark on imported external studies (ADR 0013)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydicom import Dataset

PRIVATE_GROUP = 0x0029
PRIVATE_CREATOR = "AIRLOCK"


class Source(StrEnum):
    PROVIDER = "EXT-PRV"
    PATIENT = "EXT-PAT"
    CD = "EXT-CD"


def mark(ds: Dataset, source: Source, upload_id: str, imported_at: datetime) -> None:
    """Prefix StudyDescription and add the private block. Idempotent."""
    description = str(ds.get("StudyDescription", "") or "")
    if not description.startswith(tuple(s.value for s in Source)):
        description = f"{source.value} {description}".strip()
    ds.StudyDescription = description[:64]  # LO

    block = ds.private_block(PRIVATE_GROUP, PRIVATE_CREATOR, create=True)
    block.add_new(0x01, "CS", source.name)
    block.add_new(0x02, "LO", upload_id[:64])
    block.add_new(0x03, "DT", imported_at.strftime("%Y%m%d%H%M%S%z"))


def read_mark(ds: Dataset) -> tuple[str, str, str] | None:
    try:
        block = ds.private_block(PRIVATE_GROUP, PRIVATE_CREATOR)
    except KeyError:
        return None
    return str(block[0x01].value), str(block[0x02].value), str(block[0x03].value)
