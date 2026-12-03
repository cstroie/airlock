"""Identity matching for uploads (ADR 0009, 0013): normalised, exact, explainable."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from pydicom import Dataset


def normalise_name(value: str) -> str:
    """``Mărginean-Ţuţu^Ana  Maria`` → ``MARGINEAN TUTU ANA MARIA``.

    Strips diacritics (incl. legacy cedilla ş ţ and Hungarian ő ű), case, DICOM ``^``
    separators, hyphens, punctuation and repeated spaces. Name order is kept.
    """
    decomposed = unicodedata.normalize("NFKD", value)
    ascii_only = "".join(c for c in decomposed if not unicodedata.combining(c))
    cleaned = re.sub(r"[\^\-_,.'`]+", " ", ascii_only.upper())
    return re.sub(r"\s+", " ", cleaned).strip()


@dataclass(frozen=True, slots=True)
class Expected:
    patient_id: str | None  # hospital patient ID, when the file carries ours (desk CD of our own study)
    family: str
    given: str
    birth_date: str  # YYYYMMDD
    sex: str | None = None


@dataclass(frozen=True, slots=True)
class MatchResult:
    exact: bool
    differences: tuple[str, ...]  # field names, shown to the reviewer


def match(ds: Dataset, expected: Expected) -> MatchResult:
    diffs: list[str] = []
    name = str(ds.get("PatientName", ""))
    family, _, rest = name.partition("^")
    given = rest.split("^", 1)[0]
    if normalise_name(family) != normalise_name(expected.family):
        diffs.append("family_name")
    if normalise_name(given) != normalise_name(expected.given):
        diffs.append("given_name")
    if str(ds.get("PatientBirthDate", "")) != expected.birth_date:
        diffs.append("birth_date")
    sex = str(ds.get("PatientSex", "") or "")
    if expected.sex and sex and sex != expected.sex:
        diffs.append("sex")
    return MatchResult(exact=not diffs, differences=tuple(diffs))
