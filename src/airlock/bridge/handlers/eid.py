"""``eid.match`` (SPEC § 4.1 method E; M8): find the person who signed in with ROeID in
HippoBridge by CNP, with the same names and birth date, and publish them in the catalog.
Only the hospital key goes back to the portal."""

from __future__ import annotations

from typing import Any

from airlock.bridge.dicom.match import normalise_name
from airlock.bridge.handlers import catalog
from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.shared.bridge_protocol import EidMatchResult


def eid_match(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    flow_id = str(payload.get("flow_id", ""))
    if not flow_id or len(flow_id) > 40:
        raise PermanentError("eid.match without a flow")
    claim = ctx.api.get_eid_claim(flow_id)
    if claim is None:  # expired or already answered
        return EidMatchResult().model_dump()
    found = ctx.hippo.patient_by_cnp(claim.cnp)
    same = (
        found is not None
        and normalise_name(found.family) == normalise_name(claim.family)
        and normalise_name(found.given) == normalise_name(claim.given)
        and found.birth_date == claim.birth
    )
    if found is None or not same:
        return EidMatchResult().model_dump()
    # the portal must know the patient before it can grant access
    catalog.refresh(ctx, {"hospital_key": found.hospital_key})
    return EidMatchResult(hospital_key=found.hospital_key).model_dump()
