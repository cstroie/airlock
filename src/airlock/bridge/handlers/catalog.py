"""``catalog.refresh`` and ``catalog.reconcile`` (ARCHITECTURE § 4, SPEC § 5.4, § 11).

Studies come from the PACS (C-FIND, authoritative, covers orthopedics); demographics,
report status and RIS order status from HippoBridge. The result is a complete snapshot:
the portal withdraws whatever it lists for this patient and the PACS no longer has.
A failed C-FIND or FHIR call raises, so no partial snapshot is ever sent.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Any, Literal

from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.bridge.hippo import PatientInfo
from airlock.shared.bridge_protocol import CatalogPatient, CatalogStudy, CatalogUpdate

KEY_RE = re.compile(r"[A-Za-z0-9._/-]{1,64}")


def _sex(value: str | None) -> Literal["M", "F"] | None:
    return "M" if value == "M" else "F" if value == "F" else None


def _dicom_date(value: str) -> date | None:
    try:
        return date(int(value[:4]), int(value[4:6]), int(value[6:8])) if len(value) >= 8 else None
    except ValueError:
        return None


def _dicom_name(value: str) -> str:
    family, _, rest = value.partition("^")
    given = rest.split("^")[0] if rest else ""
    return " ".join(p.strip().title() for p in (given, family) if p.strip())


def refresh(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    key = str(payload.get("hospital_key", ""))
    if not KEY_RE.fullmatch(key):
        raise PermanentError("invalid hospital_key")
    now: datetime = ctx.clock()

    info: PatientInfo | None = ctx.hippo.patient(key)
    hits = [h for h in ctx.pacs.find_studies(patient_id=key) if h.patient_id == key]
    if info is None and not hits:
        return {"found": False}

    if info is not None:
        patient = CatalogPatient(
            hospital_key=key,
            display_name=info.display_name or key,
            birth_date=info.birth_date,
            sex=_sex(info.sex),
        )
        reports = ctx.hippo.report_status(info)
        orders_done = ctx.hippo.orders_completed(info) if ctx.settings.require_ris_completed else set()
    else:
        # Known to the PACS only (e.g. orthopedics, SPEC Q2): demographics from DICOM.
        first = hits[0]
        born = _dicom_date(first.birth_date)
        if born is None:
            raise PermanentError("patient has no birth date in PACS or HippoBridge")
        sex = first.sex if first.sex in ("M", "F") else None
        patient = CatalogPatient(
            hospital_key=key,
            display_name=_dicom_name(first.patient_name) or key,
            birth_date=born,
            sex=_sex(sex),
        )
        reports, orders_done = {}, set()

    quiet = timedelta(minutes=ctx.settings.completeness_quiet_minutes)
    studies = []
    for h in hits:
        study_date = _dicom_date(h.study_date)
        if study_date is None:
            raise PermanentError(f"study without a valid date: {h.study_uid}")
        stable_since = ctx.state.observe(h.study_uid, h.instances, now)
        ris_ok = (h.accession in orders_done) if (ctx.settings.require_ris_completed and info) else True
        report = reports.get(h.accession, "none") if h.accession else "none"
        studies.append(
            CatalogStudy(
                study_uid=h.study_uid,
                accession=h.accession or None,
                study_date=study_date,
                modality="/".join(h.modalities)[:32] or "OT",
                description=h.description[:200],
                complete=ris_ok and now - stable_since >= quiet,
                report_status=report,  # type: ignore[arg-type]
                report_source="radiology" if report != "none" else None,
            )
        )
    result = ctx.api.catalog(CatalogUpdate(patient=patient, studies=studies, snapshot=True))
    return {"found": True, **result.model_dump(mode="json", exclude={"patient_id"})}
