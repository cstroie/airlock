"""Retrieval requests (SPEC § 6, § 8): creation with limits and duplicate merging,
approval outside the window, bridge jobs, readiness, deadlines and extensions.

Access is decided again at every download (``access_for``): a request that was fine when
it was made is refused once a hold, a withdrawal, a restriction or the 18th birthday
intervenes.
"""

from __future__ import annotations

import calendar
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, files, notify
from airlock.portal.access.policy import local_date
from airlock.portal.models import (
    OPEN_REQUEST,
    Pack,
    Patient,
    Preview,
    ReleaseException,
    ReportStatus,
    RequestChannel,
    Requester,
    RequestStatus,
    RequestStudy,
    RetrievalRequest,
    Study,
    StudyHold,
    Variant,
)
from airlock.portal.services import requesters
from airlock.portal.services.errors import RuleViolation
from airlock.portal.services.jobs_portal import enqueue_once
from airlock.shared.bridge_protocol import JobType
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job, JobStatus

MAX_EXTENSION_MONTHS = 2  # GDPR Art. 12(3)
REQUESTABLE = ("ok", "released_without_report", "outside_window")


def add_months(moment: datetime, months: int) -> datetime:
    """Same day ``months`` later; the 31st becomes the last day of a shorter month."""
    month0 = moment.month - 1 + months
    year, month = moment.year + month0 // 12, month0 % 12 + 1
    day = min(moment.day, calendar.monthrange(year, month)[1])
    return moment.replace(year=year, month=month, day=day)


# -- access ------------------------------------------------------------------------------------


def approved_history(req: RetrievalRequest) -> frozenset[uuid.UUID]:
    """Studies outside the window count as approved once radiology approved the request."""
    return (
        req.study_ids if req.decided_by is not None and req.status != RequestStatus.REJECTED else frozenset()
    )


def access_for(
    db: Session, req: RetrievalRequest, requester_id: uuid.UUID, settings: PortalSettings
) -> dict[uuid.UUID, bool]:
    """For each study of the request: may this requester have it right now?"""
    if req.requester_id != requester_id:
        return dict.fromkeys(req.study_ids, False)
    patient = db.get(Patient, req.patient_id)
    view = (
        requesters.patient_view(
            db,
            requester_id,
            patient,
            now=utcnow(),
            tz=settings.timezone,
            window_years=settings.window_years,
            history_approved=approved_history(req),
        )
        if patient is not None
        else None
    )
    released = {line.study.id for line in view.studies if line.access.released} if view else set()
    return {sid: sid in released for sid in req.study_ids}


def fully_allowed(
    db: Session, req: RetrievalRequest, requester_id: uuid.UUID, settings: PortalSettings
) -> bool:
    allowed = access_for(db, req, requester_id, settings)
    return bool(allowed) and all(allowed.values())


# -- creation ----------------------------------------------------------------------------------


def _capacity(db: Session, settings: PortalSettings) -> None:
    """ARCHITECTURE § 9: refuse new builds when the data volume or the queue is full."""
    if files.used_percent(settings) >= settings.disk_refuse_percent:
        raise RuleViolation("request.capacity")
    queued = db.scalar(
        select(func.count(Job.id)).where(
            Job.type == JobType.PACK_BUILD.value, Job.status.in_((JobStatus.QUEUED, JobStatus.RUNNING))
        )
    )
    if (queued or 0) >= settings.max_queued_packs:
        raise RuleViolation("request.capacity")


def _same(req: RetrievalRequest, ids: frozenset[uuid.UUID], **options: object) -> bool:
    return req.study_ids == ids and all(getattr(req, k) == v for k, v in options.items())


@dataclass(frozen=True, slots=True)
class Created:
    request: RetrievalRequest
    merged: bool


def create_online(
    db: Session,
    *,
    requester: Requester,
    patient_id: uuid.UUID,
    study_ids: Iterable[uuid.UUID],
    wants_preview: bool,
    wants_pack: bool,
    variant: str,
    with_viewer: bool,
    settings: PortalSettings,
    ip: str | None,
) -> Created:
    ids = frozenset(study_ids)
    if not (wants_preview or wants_pack):
        raise RuleViolation("request.nothing_chosen")
    if not ids:
        raise RuleViolation("request.no_studies")
    if len(ids) > settings.max_studies_per_request:
        raise RuleViolation("request.too_many_studies")
    if variant not in tuple(Variant):
        raise RuleViolation("request.bad_variant")
    with_viewer = with_viewer and wants_pack
    if not wants_pack:
        variant = Variant.ORIGINAL
    patient = db.get(Patient, patient_id)
    now = utcnow()
    view = (
        requesters.patient_view(
            db, requester.id, patient, now=now, tz=settings.timezone, window_years=settings.window_years
        )
        if patient is not None
        else None
    )
    if view is None:
        raise RuleViolation("request.no_access")
    lines = {line.study.id: line for line in view.studies}
    if not ids <= lines.keys() or any(lines[i].access.reason not in REQUESTABLE for i in ids):
        raise RuleViolation("request.not_releasable")
    needs_approval = any(lines[i].access.reason == "outside_window" for i in ids)

    # Duplicate merging (SPEC § 6): the same request, still open or ready, is returned.
    options = {"wants_preview": wants_preview, "wants_pack": wants_pack, "variant": variant}
    mine = list(
        db.scalars(
            select(RetrievalRequest).where(
                RetrievalRequest.requester_id == requester.id,
                RetrievalRequest.patient_id == patient_id,
                RetrievalRequest.status.in_((*OPEN_REQUEST, RequestStatus.READY)),
            )
        )
    )
    for existing in mine:
        if _same(existing, ids, **options):
            return Created(existing, True)

    open_count = db.scalar(
        select(func.count(RetrievalRequest.id)).where(
            RetrievalRequest.requester_id == requester.id, RetrievalRequest.status.in_(OPEN_REQUEST)
        )
    )
    if (open_count or 0) >= settings.max_open_requests:
        raise RuleViolation("request.too_many_open")
    midnight = datetime.combine(local_date(now, settings.timezone), time(), ZoneInfo(settings.timezone))
    today_count = db.scalar(
        select(func.count(RetrievalRequest.id)).where(
            RetrievalRequest.patient_id == patient_id, RetrievalRequest.received_at >= midnight
        )
    )
    if (today_count or 0) >= settings.max_requests_per_patient_day:
        raise RuleViolation("request.too_many_today")
    if not needs_approval:
        _capacity(db, settings)

    req = RetrievalRequest(
        channel=RequestChannel.ONLINE,
        requester_id=requester.id,
        patient_id=patient_id,
        wants_preview=wants_preview,
        wants_pack=wants_pack,
        variant=variant,
        with_viewer=with_viewer,
        status=RequestStatus.PENDING if needs_approval else RequestStatus.APPROVED,
        received_at=now,
        due_at=add_months(now, 1),
        studies=[RequestStudy(study_id=i) for i in sorted(ids, key=str)],
    )
    db.add(req)
    db.flush()
    audit.record(
        db,
        actor_type="requester",
        actor_id=requester.id,
        action="request.create",
        subject_type="patient",
        subject_id=patient_id,
        ip=ip,
        details={
            "request": str(req.id),
            "studies": sorted(str(i) for i in ids),
            "preview": wants_preview,
            "pack": wants_pack,
            "variant": variant,
            "status": req.status,
        },
    )
    if req.status == RequestStatus.APPROVED:
        enqueue_jobs(db, req, locale=requester.locale)
    return Created(req, False)


def check_releasable(db: Session, patient_id: uuid.UUID, ids: frozenset[uuid.UUID]) -> list[Study]:
    """Staff-initiated release (desk, third party): the release rules apply (report gate,
    holds, completeness, withdrawal); the window does not."""
    studies = list(db.scalars(select(Study).where(Study.id.in_(ids), Study.patient_id == patient_id)))
    if len(studies) != len(ids):
        raise RuleViolation("request.no_studies")
    held = set(
        db.scalars(
            select(StudyHold.study_id).where(StudyHold.study_id.in_(ids), StudyHold.lifted_at.is_(None))
        )
    )
    excepted = set(
        db.scalars(
            select(ReleaseException.study_id).where(
                ReleaseException.study_id.in_(ids), ReleaseException.revoked_at.is_(None)
            )
        )
    )
    for s in studies:
        if (
            s.withdrawn_at is not None
            or s.id in held
            or not s.complete
            or (s.report_status != ReportStatus.FINAL and s.id not in excepted)
        ):
            raise RuleViolation("request.not_releasable")
    return studies


def create_desk(
    db: Session,
    *,
    patient_id: uuid.UUID,
    study_ids: Iterable[uuid.UUID],
    recipient_name: str,
    media: str,
    variant: str,
    staff_id: uuid.UUID,
    settings: PortalSettings,
    locale: str = "ro",
) -> RetrievalRequest:
    """SPEC § 7.3: walk-in request, identity checked in person. The release rules apply
    as online (report gate, holds, completeness); the window does not: the desk asks."""
    ids = frozenset(study_ids)
    name = " ".join(recipient_name.split())[:200]
    if not name:
        raise RuleViolation("request.recipient_required")
    if media not in ("cd", "usb"):
        raise RuleViolation("request.bad_media")
    if variant not in tuple(Variant):
        raise RuleViolation("request.bad_variant")
    if not ids:
        raise RuleViolation("request.no_studies")
    if len(ids) > settings.max_studies_per_request:
        raise RuleViolation("request.too_many_studies")
    check_releasable(db, patient_id, ids)
    _capacity(db, settings)
    now = utcnow()
    req = RetrievalRequest(
        channel=RequestChannel.DESK,
        patient_id=patient_id,
        wants_preview=False,
        wants_pack=media == "usb",
        wants_iso=media == "cd",
        variant=variant,
        status=RequestStatus.APPROVED,
        received_at=now,
        due_at=add_months(now, 1),
        created_by_staff=staff_id,
        recipient_name=name,
        decided_by=staff_id,
        decided_at=now,
        studies=[RequestStudy(study_id=i) for i in sorted(ids, key=str)],
    )
    db.add(req)
    db.flush()
    _staff_audit(db, req, staff_id, "request.desk_create", media=media, studies=len(ids))
    enqueue_jobs(db, req, locale=locale)
    return req


def mark_delivered(db: Session, req: RetrievalRequest, *, staff_id: uuid.UUID) -> None:
    if (
        req.channel not in (RequestChannel.DESK, RequestChannel.THIRD_PARTY)
        or req.status != RequestStatus.READY
    ):
        raise RuleViolation("request.not_ready")
    req.status, req.closed_at = RequestStatus.DELIVERED, utcnow()
    _staff_audit(db, req, staff_id, "request.delivered")


def enqueue_jobs(db: Session, req: RetrievalRequest, *, locale: str) -> None:
    uids = {s.id: s.study_uid for s in db.scalars(select(Study).where(Study.id.in_(req.study_ids)))}
    if req.wants_preview:
        for sid in sorted(req.study_ids, key=str):
            enqueue_once(db, JobType.PREVIEW_RENDER, {"request_id": str(req.id), "study_uid": uids[sid]})
    if req.wants_pack or req.wants_iso:
        enqueue_once(
            db,
            JobType.PACK_BUILD,
            {
                "request_id": str(req.id),
                "number": req.number,
                "study_uids": sorted(uids.values()),
                "variant": req.variant,
                "with_viewer": req.with_viewer,
                "zip": req.wants_pack,
                "iso": req.wants_iso,
                "locale": locale,
            },
        )


# -- staff decisions ---------------------------------------------------------------------------


def _staff_audit(
    db: Session, req: RetrievalRequest, staff_id: uuid.UUID, action: str, **details: object
) -> None:
    audit.record(
        db,
        actor_type="staff",
        actor_id=staff_id,
        action=action,
        subject_type="patient",
        subject_id=req.patient_id,
        details={"request": str(req.id), **details},
    )


def approve(
    db: Session, req: RetrievalRequest, *, staff_id: uuid.UUID, note: str, settings: PortalSettings
) -> None:
    if req.status != RequestStatus.PENDING:
        raise RuleViolation("request.not_pending")
    if req.channel == RequestChannel.THIRD_PARTY:
        raise RuleViolation("release.decide_on_release")  # dual control: services.thirdparty
    req.decided_by, req.decided_at, req.decision_note = staff_id, utcnow(), note.strip() or None
    if req.requester_id is not None and not fully_allowed(db, req, req.requester_id, settings):
        req.decided_by = req.decided_at = req.decision_note = None
        raise RuleViolation("request.not_releasable")
    _capacity(db, settings)
    req.status = RequestStatus.APPROVED
    _staff_audit(db, req, staff_id, "request.approve")
    requester = db.get(Requester, req.requester_id) if req.requester_id else None
    enqueue_jobs(db, req, locale=requester.locale if requester else "ro")


def reject(db: Session, req: RetrievalRequest, *, staff_id: uuid.UUID, note: str) -> None:
    if req.status != RequestStatus.PENDING:
        raise RuleViolation("request.not_pending")
    if req.channel == RequestChannel.THIRD_PARTY:
        raise RuleViolation("release.decide_on_release")
    if len(note.strip()) < 5:
        raise RuleViolation("request.note_required")
    now = utcnow()
    req.status, req.closed_at = RequestStatus.REJECTED, now
    req.decided_by, req.decided_at, req.decision_note = staff_id, now, note.strip()
    _staff_audit(db, req, staff_id, "request.reject")
    _tell(db, req, "rejected")


def extend(db: Session, req: RetrievalRequest, *, staff_id: uuid.UUID, until: datetime, reason: str) -> None:
    """SPEC § 8: up to two more months, with a reason; the requester is told at once."""
    if req.status not in OPEN_REQUEST:
        raise RuleViolation("request.not_open")
    if len(reason.strip()) < 10:
        raise RuleViolation("request.extension_reason")
    if until <= req.deadline or until > add_months(req.due_at, MAX_EXTENSION_MONTHS):
        raise RuleViolation("request.extension_range")
    if utcnow() >= req.due_at:
        raise RuleViolation("request.extension_late")  # must be decided within the first month
    req.extended_until, req.extension_reason, req.extended_by = until, reason.strip(), staff_id
    _staff_audit(db, req, staff_id, "request.extend", until=until.isoformat())
    _tell(db, req, "extended")


# -- progress from the bridge ------------------------------------------------------------------


def _tell(db: Session, req: RetrievalRequest, event: str) -> None:
    """Notify the requester (SPEC § 12): reference number only, no clinical content."""
    requester = db.get(Requester, req.requester_id) if req.requester_id else None
    if requester is None or not requester.active:
        return
    params = {"number": req.number}
    if requester.phone_e164 and requester.phone_verified_at:
        notify.queue(
            db,
            channel=notify.SMS,
            recipient=requester.phone_e164,
            template=f"sms.{event}",
            locale=requester.locale,
            params=params,
            ttl=timedelta(days=1),
        )
    if requester.email and requester.email_verified_at:
        notify.queue(
            db,
            channel=notify.EMAIL,
            recipient=requester.email,
            template=f"email.{event}",
            locale=requester.locale,
            params={**params, "path": f"/requests/{req.id}"},
            ttl=timedelta(days=3),
        )


def parts_missing(db: Session, req: RetrievalRequest) -> list[str]:
    missing: list[str] = []
    if req.wants_preview:
        have = set(
            db.scalars(
                select(Preview.study_id).where(Preview.request_id == req.id, Preview.deleted_at.is_(None))
            )
        )
        missing += [f"preview:{sid}" for sid in req.study_ids - have]
    kinds = set(db.scalars(select(Pack.kind).where(Pack.request_id == req.id, Pack.deleted_at.is_(None))))
    if req.wants_pack and "zip" not in kinds:
        missing.append("pack:zip")
    if req.wants_iso and "iso" not in kinds:
        missing.append("pack:iso")
    return missing


def refresh(db: Session, req: RetrievalRequest) -> None:
    """Called after each upload: the request is ready when every part has arrived."""
    if req.status != RequestStatus.APPROVED or parts_missing(db, req):
        return
    req.status, req.ready_at, req.last_error = RequestStatus.READY, utcnow(), None
    audit.record(
        db,
        actor_type="system",
        actor_id=None,
        action="request.ready",
        subject_type="patient",
        subject_id=req.patient_id,
        details={"request": str(req.id)},
    )
    if req.channel == RequestChannel.ONLINE:
        _tell(db, req, "ready")
    elif req.channel == RequestChannel.THIRD_PARTY:
        from airlock.portal.services import thirdparty  # thirdparty imports this module

        thirdparty.on_ready(db, req)


def job_failed(db: Session, job: Job) -> None:
    """A preview or pack job failed for good: the request fails; staff see it on the dashboard."""
    raw = job.payload.get("request_id") if isinstance(job.payload, dict) else None
    try:
        req = db.get(RetrievalRequest, uuid.UUID(str(raw))) if raw else None
    except ValueError:
        return
    if req is None or req.status != RequestStatus.APPROVED:
        return
    req.status = RequestStatus.FAILED
    req.last_error = (job.last_error or "")[:200]
    audit.record(
        db,
        actor_type="system",
        actor_id=None,
        action="request.failed",
        subject_type="patient",
        subject_id=req.patient_id,
        details={"request": str(req.id), "job": str(job.id), "type": job.type},
    )
    _tell(db, req, "failed")  # reference number only; the cause stays with staff


def retry(db: Session, req: RetrievalRequest, *, staff_id: uuid.UUID, settings: PortalSettings) -> None:
    if req.status != RequestStatus.FAILED:
        raise RuleViolation("request.not_failed")
    _capacity(db, settings)
    req.status, req.last_error = RequestStatus.APPROVED, None
    _staff_audit(db, req, staff_id, "request.retry")
    requester = db.get(Requester, req.requester_id) if req.requester_id else None
    enqueue_jobs(db, req, locale=requester.locale if requester else "ro")


def cancel_for_study(db: Session, study_id: uuid.UUID, reason: str) -> int:
    """A withdrawn study takes its requests with it (SPEC § 11). Files go with the next purge."""
    reqs = list(
        db.scalars(
            select(RetrievalRequest)
            .join(RequestStudy, RequestStudy.request_id == RetrievalRequest.id)
            .where(
                RequestStudy.study_id == study_id,
                RetrievalRequest.status.in_((*OPEN_REQUEST, RequestStatus.READY, RequestStatus.FAILED)),
            )
        )
    )
    now = utcnow()
    for req in reqs:
        req.status, req.closed_at, req.last_error = RequestStatus.CANCELLED, now, reason
    return len(reqs)


def for_requester(db: Session, requester_id: uuid.UUID, limit: int = 50) -> list[RetrievalRequest]:
    return list(
        db.scalars(
            select(RetrievalRequest)
            .where(RetrievalRequest.requester_id == requester_id)
            .order_by(RetrievalRequest.received_at.desc())
            .limit(limit)
        )
    )


def for_patient(db: Session, patient_id: uuid.UUID, limit: int = 100) -> list[RetrievalRequest]:
    return list(
        db.scalars(
            select(RetrievalRequest)
            .where(RetrievalRequest.patient_id == patient_id)
            .order_by(RetrievalRequest.received_at.desc())
            .limit(limit)
        )
    )


def live_pack(db: Session, req: RetrievalRequest, kind: str = "zip") -> Pack | None:
    pack = db.scalar(select(Pack).where(Pack.request_id == req.id, Pack.kind == kind))
    if pack is None or pack.deleted_at is not None or pack.expires_at <= utcnow():
        return None
    return pack


def live_preview(db: Session, req: RetrievalRequest, study_id: uuid.UUID) -> Preview | None:
    preview = db.scalar(select(Preview).where(Preview.request_id == req.id, Preview.study_id == study_id))
    if preview is None or preview.deleted_at is not None or preview.expires_at <= utcnow():
        return None
    return preview
