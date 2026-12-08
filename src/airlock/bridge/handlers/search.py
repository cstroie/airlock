"""``patient.search`` (SPEC D94): staff look a patient up by Hipocrate id, CNP or name.
The query comes over the bridge channel; only candidates go back, never a CNP.

Hipocrate is asked first and stays the authority on identity. The PACS is asked too, for
patients Hipocrate does not know (orthopedics, outpatients: another system registers them, and
the PACS files every patient under the CNP). A PACS patient whose CNP Hipocrate knows is
offered under the Hipocrate id; one it does not know gets a surrogate key, with the birth date
and sex the CNP encodes."""

from __future__ import annotations

import logging
import re
import unicodedata
from datetime import date
from typing import Any

from airlock.bridge import progress
from airlock.bridge.dicom.pacs import PacsError, StudyHit
from airlock.bridge.handlers.catalog import dicom_date, dicom_name
from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.bridge.hippo import HippoError, PatientInfo
from airlock.bridge.identity import surrogate_key
from airlock.shared import cnp
from airlock.shared.bridge_protocol import MAX_CANDIDATES, PatientCandidate, PatientSearchResult, Stage

log = logging.getLogger(__name__)


def patient_search(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    search_id = str(payload.get("search_id", ""))
    if not search_id or len(search_id) > 40:
        raise PermanentError("patient.search without a search")
    query = ctx.api.get_patient_query(search_id)
    if query is None:  # expired or already answered
        return PatientSearchResult().model_dump(mode="json")
    progress.report(Stage.SEARCHING)
    text = " ".join(query.query.split())
    found, truncated = ctx.hippo.search(text)
    candidates = [_his(p) for p in found]
    try:
        extra, more = _from_pacs(ctx, text, {c.hospital_key for c in candidates})
    except (PacsError, HippoError) as e:  # Hipocrate's answer still stands
        log.warning("patient.search: the PACS part failed: %s", e)
        extra, more = [], False
    candidates += extra
    result = PatientSearchResult(
        candidates=candidates[:MAX_CANDIDATES],
        truncated=truncated or more or len(candidates) > MAX_CANDIDATES,
    )
    return result.model_dump(mode="json")


def _his(p: PatientInfo) -> PatientCandidate:
    return PatientCandidate(
        hospital_key=p.hospital_key,
        display_name=p.display_name[:200],
        birth_date=p.birth_date if p.birth_date != date.min else None,
        sex=p.sex if p.sex in ("M", "F") else None,  # type: ignore[arg-type]
    )


def name_pattern(text: str) -> str | None:
    """A PatientName C-FIND pattern for a name query, family name first: ``MARINESCU*MATEI*``.
    Diacritics are dropped (PACS names are plain ASCII); None for an id or a family name of
    fewer than three letters."""
    plain = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().upper()
    if any(c.isdigit() for c in plain):
        return None
    words = re.findall(r"[A-Z][A-Z-]*", plain)
    if not words or len(words[0]) < 3:
        return None
    return "*".join(words) + "*"


def _from_pacs(ctx: BridgeContext, text: str, offered: set[str]) -> tuple[list[PatientCandidate], bool]:
    if text.isdigit():
        if not cnp.valid(text) or offered:  # Hipocrate knows this CNP: nothing to add
            return [], False
        hits = [h for h in ctx.pacs.find_studies(patient_id=text) if h.patient_id == text]
        found = _pacs_only(ctx, text, hits)
        return ([found] if found else []), False
    pattern = name_pattern(text)
    if pattern is None:  # a Hipocrate id: Hipocrate's answer is the answer
        return [], False
    hits, more = ctx.pacs.find_by_name(pattern, limit=ctx.settings.pacs.max_find_results)
    by_person: dict[str, list[StudyHit]] = {}
    for h in hits:
        if cnp.valid(h.patient_id):  # the PACS files patients under the CNP; skip anything else
            by_person.setdefault(h.patient_id, []).append(h)
    out: list[PatientCandidate] = []
    for person, studies in by_person.items():
        if len(offered) + len(out) >= MAX_CANDIDATES:
            return out, True
        info = ctx.hippo.patient_by_cnp(person)
        if info is not None:  # Hipocrate knows them (the name differs there): its id
            if info.hospital_key not in offered:
                offered.add(info.hospital_key)
                out.append(_his(info))
            continue
        found = _pacs_only(ctx, person, studies)
        if found is not None:
            out.append(found)
    return out, more


def _pacs_only(ctx: BridgeContext, person: str, hits: list[StudyHit]) -> PatientCandidate | None:
    """A candidate for a CNP the PACS has and Hipocrate has not, under its surrogate key."""
    key = surrogate_key(ctx.settings, person)
    if key is None or not hits:  # without the hash key there is no safe key to offer
        return None
    ctx.state.remember_pacs_only(key, person, ctx.clock())
    latest = max(hits, key=lambda h: h.study_date)
    sex = cnp.sex(person) or (latest.sex if latest.sex in ("M", "F") else None)
    return PatientCandidate(
        hospital_key=key,
        display_name=(dicom_name(latest.patient_name) or key)[:200],
        birth_date=cnp.birth_date(person) or dicom_date(latest.birth_date),
        sex=sex,  # type: ignore[arg-type]
        source="pacs",
    )
