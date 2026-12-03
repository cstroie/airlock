"""Who may see which study: the single access-control path for patient data (SPEC § 4, § 5).

Pure functions over already-loaded rows, so every rule is unit-tested without a database.
Every decision carries a reason code for the audit log and for the requester's screen.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from zoneinfo import ZoneInfo

from airlock.portal.models import (
    AccessGrant,
    Basis,
    GrantScope,
    GrantStatus,
    Patient,
    Relation,
    ReportStatus,
    Restriction,
    Study,
)

ADULT = 18
TEEN_OWN_ACCESS = 16
REPRESENTATIVES = frozenset({Relation.PARENT, Relation.GUARDIAN, Relation.INSTITUTION})


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str

    def __bool__(self) -> bool:
        return self.allowed


def allow(reason: str = "ok") -> Decision:
    return Decision(True, reason)


def deny(reason: str) -> Decision:
    return Decision(False, reason)


# -- ages --------------------------------------------------------------------------------


def birthday(birth: date, years: int) -> date:
    """Date of the ``years``-th birthday; 29 February counts from 1 March in common years."""
    try:
        return birth.replace(year=birth.year + years)
    except ValueError:
        return date(birth.year + years, 3, 1)


def age_on(birth: date, day: date) -> int:
    years = day.year - birth.year
    return years if day >= birthday(birth, years) else years - 1


def local_date(moment: datetime, tz: str) -> date:
    return moment.astimezone(ZoneInfo(tz)).date()


# -- grants ------------------------------------------------------------------------------


def may_create_grant(
    *, relation: Relation, basis: Basis, patient: Patient, today: date, restricted: bool
) -> Decision:
    """Whether a new grant of this kind may be created at all (SPEC § 4.1 to 4.4)."""
    if restricted:
        return deny("restricted")
    age = age_on(patient.birth_date, today)
    if relation is Relation.SELF:
        if age < TEEN_OWN_ACCESS:
            return deny("too_young_for_own_access")
        if age < ADULT and basis not in (Basis.DESK, Basis.EID):
            return deny("minor_needs_desk_or_eid")  # no tickets and no remote documents for minors
        return allow()
    if relation in REPRESENTATIVES:
        if age >= ADULT:
            return deny("patient_adult")
        if basis is Basis.EID:
            return deny("eid_is_own_access_only")
        return allow()
    return deny("unknown_relation")


def grant_effective(
    grant: AccessGrant, patient: Patient, restrictions: Iterable[Restriction], *, now: datetime, tz: str
) -> Decision:
    if grant.patient_id != patient.id:
        return deny("wrong_patient")
    if grant.status != GrantStatus.ACTIVE:
        return deny(f"grant_{grant.status}")
    if now < grant.valid_from:
        return deny("grant_not_yet_valid")
    if grant.valid_until is not None and now >= grant.valid_until:
        return deny("grant_expired")
    if grant.relation in REPRESENTATIVES and local_date(now, tz) >= birthday(patient.birth_date, ADULT):
        return deny("patient_adult")  # parent, guardian and institution access ends at 18
    for r in restrictions:
        if r.active and r.patient_id == patient.id and r.requester_id == grant.requester_id:
            return deny("restricted")
    return allow()


# -- studies -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StudyAccess:
    """``listed``: the requester may see that the study exists; ``released``: may get it."""

    listed: bool
    released: bool
    reason: str


def study_access(
    grant: AccessGrant,
    study: Study,
    *,
    held: bool,
    exception: bool,
    history_approved: bool,
    today: date,
    window_years: int,
) -> StudyAccess:
    """Apply scope, window, holds, withdrawal, completeness and the report gate (SPEC § 5).

    The caller has already checked :func:`grant_effective`.
    """

    def hidden(reason: str) -> StudyAccess:
        return StudyAccess(False, False, reason)

    if study.patient_id != grant.patient_id:
        return hidden("wrong_patient")
    if study.withdrawn_at is not None:
        return hidden("withdrawn")
    if held:
        return hidden("held")  # hidden from all external grants (§ 5.3)
    if grant.scope == GrantScope.VISIT:
        if study.accession is None or study.accession not in grant.accession_set:
            return hidden("outside_visit")
    elif study.study_date < birthday(today, -window_years) and not history_approved:
        return StudyAccess(True, False, "outside_window")  # listed: may be requested (§ 5.5)
    if not study.complete:
        return StudyAccess(True, False, "incomplete")
    if study.report_status == ReportStatus.FINAL:
        return StudyAccess(True, True, "ok")
    if exception:
        return StudyAccess(True, True, "released_without_report")
    return StudyAccess(True, False, "report_pending")
