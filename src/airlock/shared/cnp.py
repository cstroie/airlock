"""The Romanian personal numeric code (CNP): shape, check digit, and the birth date and sex it
encodes. Used on the bridge for patients known only to the PACS, whose PatientID is the CNP,
and on the portal to keep a CNP out of hospital keys."""

from __future__ import annotations

import re
from datetime import date
from typing import Literal

WEIGHTS = (2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9)
_SHAPE = re.compile(r"[1-9]\d{12}")
# First digit: sex and century of birth. 7/8 (residents) and 9 (foreigners) carry no century.
_CENTURY = {1: 1900, 2: 1900, 3: 1800, 4: 1800, 5: 2000, 6: 2000}


def valid(value: str) -> bool:
    """13 digits with a correct check digit (mod 11, 10 → 1)."""
    if not _SHAPE.fullmatch(value):
        return False
    total = sum(int(d) * w for d, w in zip(value[:12], WEIGHTS, strict=True)) % 11
    return int(value[12]) == (1 if total == 10 else total)


def birth_date(cnp: str) -> date | None:
    """The birth date a valid CNP encodes, when its first digit gives the century."""
    century = _CENTURY.get(int(cnp[0]))
    if century is None:
        return None
    try:
        return date(century + int(cnp[1:3]), int(cnp[3:5]), int(cnp[5:7]))
    except ValueError:
        return None


def sex(cnp: str) -> Literal["M", "F"] | None:
    first = int(cnp[0])
    if first == 9:
        return None
    return "M" if first % 2 else "F"
