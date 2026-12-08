"""``catalog.refresh`` and ``catalog.reconcile`` (ARCHITECTURE § 4, SPEC § 5.4, § 11).

Studies come from the PACS (C-FIND by the CNP, authoritative, covers orthopedics);
demographics, report status and request status from HippoBridge. A study is tied to its
Hipocrate request by modality and day (SPEC D91); the request id is what the portal keeps
as the study's ``accession`` and sends back with ``report.fetch``. The result is a complete snapshot:
the portal withdraws whatever it lists for this patient and the PACS no longer has.
A failed C-FIND or FHIR call raises, so no partial snapshot is ever sent.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

from airlock.bridge import progress
from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.bridge.hippo import Exam, PatientInfo, match_studies
from airlock.bridge.identity import SURROGATE_RE, cnp_hash
from airlock.shared import cnp
from airlock.shared.bridge_protocol import CatalogPatient, CatalogStudy, CatalogUpdate, Stage

KEY_RE = re.compile(r"[A-Za-z0-9._/-]{1,64}")


def _sex(value: str | None) -> Literal["M", "F"] | None:
    return "M" if value == "M" else "F" if value == "F" else None


def dicom_date(value: str) -> date | None:
    try:
        return date(int(value[:4]), int(value[4:6]), int(value[6:8])) if len(value) >= 8 else None
    except ValueError:
        return None


def _started_at(date_: date, time_: str, tz: ZoneInfo) -> datetime:
    """DICOM StudyDate/StudyTime (hospital local time) as an aware datetime; no time = end of day."""
    digits = re.sub(r"\D", "", time_)[:6].ljust(6, "0") if time_ else ""
    hh, mm, ss = (int(digits[i : i + 2]) for i in (0, 2, 4)) if digits else (23, 59, 59)
    try:
        return datetime(date_.year, date_.month, date_.day, hh, mm, ss, tzinfo=tz)
    except ValueError:
        return datetime(date_.year, date_.month, date_.day, 23, 59, 59, tzinfo=tz)


def dicom_name(value: str) -> str:
    family, _, rest = value.partition("^")
    given = rest.split("^")[0] if rest else ""
    return " ".join(p.strip().title() for p in (given, family) if p.strip())


def refresh(ctx: BridgeContext, payload: dict[str, Any]) -> dict[str, Any]:
    key = str(payload.get("hospital_key", ""))
    if not KEY_RE.fullmatch(key):
        raise PermanentError("invalid hospital_key")
    if cnp.valid(key):  # a CNP never becomes a portal key (ARCHITECTURE § 5)
        raise PermanentError("a CNP is not a hospital key")
    now: datetime = ctx.clock()

    progress.report(Stage.SEARCHING)
    person: str | None = None  # the CNP behind a surrogate key
    if SURROGATE_RE.fullmatch(key):
        person = ctx.state.cnp_for(key)
        if person is None:
            raise PermanentError("unknown PACS-only key: search the patient again")
        info: PatientInfo | None = ctx.hippo.patient_by_cnp(person)
        pacs_id = person
    else:
        info = ctx.hippo.patient(key)
        pacs_id = info.pacs_id if info is not None else key
    hits = [h for h in ctx.pacs.find_studies(patient_id=pacs_id) if h.patient_id == pacs_id]
    if info is None and not hits:
        return {"found": False}

    if info is not None:
        patient = CatalogPatient(
            # A PACS-only patient Hipocrate has since registered: the update goes out under the
            # Hipocrate id, and the portal links it to the surrogate key by the CNP hash.
            hospital_key=info.hospital_key if person is not None else key,
            cnp_hash=cnp_hash(ctx.settings, info.cnp),
            display_name=info.display_name or key,
            birth_date=info.birth_date,
            sex=_sex(info.sex),
        )
        exams: list[Exam] = ctx.hippo.exams(info)
    else:
        # Known to the PACS only (e.g. orthopedics, outpatients, SPEC Q2): the name from DICOM,
        # the birth date and sex from the CNP when there is one.
        first = max(hits, key=lambda h: h.study_date)
        born = (cnp.birth_date(person) if person else None) or dicom_date(first.birth_date)
        if born is None:
            raise PermanentError("patient has no birth date in PACS or HippoBridge")
        sex = (cnp.sex(person) if person else None) or (first.sex if first.sex in ("M", "F") else None)
        patient = CatalogPatient(
            hospital_key=key,
            cnp_hash=cnp_hash(ctx.settings, person),
            display_name=dicom_name(first.patient_name) or key,
            birth_date=born,
            sex=_sex(sex),
        )
        exams = []

    quiet = timedelta(minutes=ctx.settings.completeness_quiet_minutes)
    # An exam that started long ago cannot still be receiving images, whenever we first look at it.
    margin = timedelta(hours=ctx.settings.completeness_study_age_hours)
    tz = ZoneInfo(ctx.settings.timezone)
    dates = {}
    for h in hits:
        study_date = dicom_date(h.study_date)
        if study_date is None:
            raise PermanentError(f"study without a valid date: {h.study_uid}")
        dates[h.study_uid] = study_date
    matched = match_studies(exams, [(h.study_uid, dates[h.study_uid], h.modalities) for h in hits])
    studies = []
    for h in hits:
        study_date = dates[h.study_uid]
        stable_since = ctx.state.observe(
            h.study_uid,
            h.instances,
            now,
            not_after=_started_at(study_date, h.study_time, tz) + margin,
        )
        exam = matched.get(h.study_uid)
        # With a request, the RIS must say done. Without one (orthopedics room, emergencies,
        # older studies, ambiguous days) only the quiet period counts: the report gate still
        # holds the study until radiology releases it without report or a report is attached
        # (SPEC D93).
        ris_ok = exam.done if (exam is not None and ctx.settings.require_ris_completed) else True
        report = exam.report_status if exam is not None else "none"
        studies.append(
            CatalogStudy(
                study_uid=h.study_uid,
                accession=exam.request_id if exam is not None else None,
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
