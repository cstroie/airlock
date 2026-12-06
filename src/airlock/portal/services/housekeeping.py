"""Timers on the portal host: file expiry (SPEC § 13), the deadline digest (SPEC § 8) and
the requester's access history (who saw what, from the audit log)."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings
from airlock.portal import audit, files, notify
from airlock.portal.models import (
    OPEN_REQUEST,
    AuditLog,
    Pack,
    Preview,
    Requester,
    RequestStatus,
    RetrievalRequest,
    Study,
    ThirdPartyRelease,
)
from airlock.shared.db import utcnow

GONE = (RequestStatus.CANCELLED, RequestStatus.EXPIRED, RequestStatus.DELIVERED, RequestStatus.REJECTED)
STAGING_MAX_AGE = timedelta(days=2)
DUE_SOON = timedelta(days=7)


# -- files -----------------------------------------------------------------------------------------


@dataclass
class Purged:
    packs: int = 0
    previews: int = 0
    expired_requests: int = 0
    staging: int = 0


def purge_files(db: Session, settings: PortalSettings, *, now: datetime | None = None) -> Purged:
    """Delete packs and previews that expired, were used up, or belong to a closed request;
    close ready requests with nothing left to download; remove stale partial uploads."""
    now = now or utcnow()
    out = Purged()
    gone_ids = select(RetrievalRequest.id).where(RetrievalRequest.status.in_(GONE))
    packs = db.scalars(
        select(Pack).where(
            Pack.deleted_at.is_(None),
            or_(
                Pack.expires_at <= now,
                Pack.downloads >= Pack.max_downloads,
                Pack.request_id.in_(gone_ids),
            ),
        )
    )
    for pack in packs:
        files.remove(files.path(settings, "packs", pack.request_id.hex, pack.file_name))
        pack.deleted_at = now
        out.packs += 1
    previews = db.scalars(
        select(Preview).where(
            Preview.deleted_at.is_(None),
            or_(Preview.expires_at <= now, Preview.request_id.in_(gone_ids)),
        )
    )
    for preview in previews:
        files.remove(files.path(settings, "previews", preview.id.hex))
        preview.deleted_at = now
        out.previews += 1
    db.flush()

    for req in db.scalars(select(RetrievalRequest).where(RetrievalRequest.status == RequestStatus.READY)):
        live_packs = db.scalar(
            select(Pack.id).where(Pack.request_id == req.id, Pack.deleted_at.is_(None)).limit(1)
        )
        live_previews = db.scalar(
            select(Preview.id).where(Preview.request_id == req.id, Preview.deleted_at.is_(None)).limit(1)
        )
        if live_packs is None and live_previews is None:
            req.status, req.closed_at = RequestStatus.EXPIRED, now
            out.expired_requests += 1

    cutoff = time.time() - STAGING_MAX_AGE.total_seconds()
    for part in files.root(settings, "staging").glob("*.part"):
        if part.stat().st_mtime < cutoff:
            part.unlink(missing_ok=True)
            out.staging += 1
    for folder in files.root(settings, "packs").iterdir():  # empty request folders
        if folder.is_dir() and not any(folder.iterdir()):
            folder.rmdir()
    if out.packs or out.previews or out.expired_requests:
        audit.record(
            db,
            actor_type="system",
            actor_id=None,
            action="files.purge",
            details={"packs": out.packs, "previews": out.previews, "requests": out.expired_requests},
        )
    return out


# -- deadline digest (SPEC § 8) --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Deadlines:
    open: int
    pending: int
    failed: int
    due_soon: int
    overdue: int


def deadlines(db: Session, *, now: datetime | None = None) -> Deadlines:
    now = now or utcnow()
    rows = list(
        db.scalars(
            select(RetrievalRequest).where(RetrievalRequest.status.in_((*OPEN_REQUEST, RequestStatus.FAILED)))
        )
    )
    return Deadlines(
        open=len(rows),
        pending=sum(r.status == RequestStatus.PENDING for r in rows),
        failed=sum(r.status == RequestStatus.FAILED for r in rows),
        due_soon=sum(now < r.deadline <= now + DUE_SOON for r in rows),
        overdue=sum(r.deadline <= now for r in rows),
    )


def queue_digest(db: Session, settings: PortalSettings, *, now: datetime | None = None) -> Deadlines:
    """Counts only, no patient data: to radiology every day, to the head when overdue."""
    d = deadlines(db, now=now)
    params = {
        "open": d.open,
        "pending": d.pending,
        "failed": d.failed,
        "due_soon": d.due_soon,
        "overdue": d.overdue,
    }
    recipients = [(r, "email.digest") for r in settings.digest_recipients]
    if d.overdue:
        recipients += [(r, "email.escalation") for r in settings.escalation_recipients]
    for recipient, template in recipients:
        notify.queue(
            db,
            channel=notify.EMAIL,
            recipient=recipient,
            template=template,
            locale="ro",
            params=params | {"path": "/requests"},
            ttl=timedelta(hours=20),
        )
    return d


# -- access history (requester view) ---------------------------------------------------------------------

HISTORY_ACTIONS = (
    "ticket.redeem",
    "grant.create",
    "grant.revoke",
    "request.create",
    "request.desk_create",
    "remote.approve",
    "request.approve",
    "request.reject",
    "request.ready",
    "request.delivered",
    "pack.download",
    "media.download",
    "release.create",
    "release.approve",
    "release.download",
    "share.create",
    "share.revoke",
    "share.open",
    "share.preview",
    "share.report",
    "share.pack",
    "preview.view",
    "report.view",
    "patient.view",
    "patient.studies_view",
)


@dataclass(frozen=True, slots=True)
class HistoryLine:
    ts: datetime
    action: str
    who: str  # you | account | staff | system
    name: str | None


def access_history(
    db: Session, patient_id: uuid.UUID, *, viewer_id: uuid.UUID, limit: int = 200
) -> list[HistoryLine]:
    """Who accessed or released this patient's data (SPEC § 6): account holders by short
    name, hospital staff as "hospital staff" without names."""
    from airlock.portal.services.requesters import short_name

    study_ids = [str(i) for i in db.scalars(select(Study.id).where(Study.patient_id == patient_id))]
    # SPEC § 9: a confidential release (e.g. a criminal investigation) is left out entirely.
    hidden = {
        str(i)
        for i in db.scalars(
            select(ThirdPartyRelease.request_id)
            .join(RetrievalRequest, RetrievalRequest.id == ThirdPartyRelease.request_id)
            .where(RetrievalRequest.patient_id == patient_id, ThirdPartyRelease.confidential.is_(True))
        )
    }
    rows = db.scalars(
        select(AuditLog)
        .where(
            AuditLog.action.in_(HISTORY_ACTIONS),
            or_(
                (AuditLog.subject_type == "patient") & (AuditLog.subject_id == str(patient_id)),
                (AuditLog.subject_type == "study") & (AuditLog.subject_id.in_(study_ids)),
            ),
        )
        .order_by(AuditLog.id.desc())
        .limit(limit)
    )
    names: dict[str, str] = {}
    out = []
    for row in rows:
        details = row.details if isinstance(row.details, dict) else {}
        if details.get("confidential") or details.get("request") in hidden:
            continue
        if row.actor_type == "requester" and row.actor_id:
            if row.actor_id == str(viewer_id):
                who, name = "you", None
            else:
                if row.actor_id not in names:
                    r = db.get(Requester, uuid.UUID(row.actor_id))
                    names[row.actor_id] = short_name(r.display_name) if r else "—"
                who, name = "account", names[row.actor_id]
        elif row.actor_type == "staff":
            who, name = "staff", None
        elif row.action.startswith("share."):
            who, name = "doctor", None
        else:
            who, name = "system", None
        out.append(HistoryLine(row.ts, row.action, who, name))
    return out
