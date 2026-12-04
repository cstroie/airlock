"""``patient.search`` (SPEC D94): staff look a patient up by Hipocrate id, CNP or name.
The query comes over the bridge channel; only candidates go back, never a CNP."""

from __future__ import annotations

from datetime import date
from typing import Any

from airlock.bridge import progress
from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.shared.bridge_protocol import MAX_CANDIDATES, PatientCandidate, PatientSearchResult, Stage


def patient_search(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    search_id = str(payload.get("search_id", ""))
    if not search_id or len(search_id) > 40:
        raise PermanentError("patient.search without a search")
    query = ctx.api.get_patient_query(search_id)
    if query is None:  # expired or already answered
        return PatientSearchResult().model_dump(mode="json")
    progress.report(Stage.SEARCHING)
    found, truncated = ctx.hippo.search(query.query)
    candidates = [
        PatientCandidate(
            hospital_key=p.hospital_key,
            display_name=p.display_name[:200],
            birth_date=p.birth_date if p.birth_date != date.min else None,
            sex=p.sex if p.sex in ("M", "F") else None,  # type: ignore[arg-type]
        )
        for p in found[:MAX_CANDIDATES]
    ]
    result = PatientSearchResult(candidates=candidates, truncated=truncated or len(found) > MAX_CANDIDATES)
    return result.model_dump(mode="json")
