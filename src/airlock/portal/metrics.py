"""Operational metrics in Prometheus text format (ARCHITECTURE § 11).

Counts and ages only: no identifiers, no health data. The bridge fetches them over the
signed channel and publishes them on the internal network; nothing scrapes the DMZ.
"""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from airlock.portal.models import (
    OPEN_REQUEST,
    AuditHead,
    Notification,
    Patient,
    RateCounter,
    RetrievalRequest,
    Study,
    Ticket,
    WebSession,
)
from airlock.shared.db import utcnow
from airlock.shared.jobs import Job, JobStatus


def _line(name: str, value: float, labels: dict[str, str] | None = None) -> str:
    if labels:
        inner = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
        return f"{name}{{{inner}}} {value:g}"
    return f"{name} {value:g}"


def render(
    db: Session,
    *,
    sms_budget: int | None = None,
    sms_today: int | None = None,
    files_used_percent: float | None = None,
) -> str:
    now = utcnow()
    out = [
        "# HELP airlock_jobs Jobs by type and status.",
        "# TYPE airlock_jobs gauge",
    ]
    for type_, status, n in db.execute(
        select(Job.type, Job.status, func.count()).group_by(Job.type, Job.status)
    ):
        out.append(_line("airlock_jobs", n, {"type": type_, "status": status}))

    out += [
        "# HELP airlock_job_queue_oldest_seconds Age of the oldest runnable queued job.",
        "# TYPE airlock_job_queue_oldest_seconds gauge",
    ]
    oldest = db.execute(
        select(Job.type, func.min(Job.run_after))
        .where(Job.status == JobStatus.QUEUED, Job.run_after <= now)
        .group_by(Job.type)
    )
    for type_, run_after in oldest:
        if run_after is not None:
            ra = run_after if run_after.tzinfo else run_after.replace(tzinfo=now.tzinfo)
            out.append(
                _line(
                    "airlock_job_queue_oldest_seconds", max(0.0, (now - ra).total_seconds()), {"type": type_}
                )
            )

    out += [
        "# HELP airlock_jobs_lease_expired Running jobs whose lease has expired (dead worker).",
        "# TYPE airlock_jobs_lease_expired gauge",
        _line(
            "airlock_jobs_lease_expired",
            db.scalar(
                select(func.count())
                .select_from(Job)
                .where(Job.status == JobStatus.RUNNING, Job.lease_until < now)
            )
            or 0,
        ),
    ]

    out += [
        "# HELP airlock_patients Patient stubs.",
        "# TYPE airlock_patients gauge",
        _line("airlock_patients", db.scalar(select(func.count()).select_from(Patient)) or 0),
        "# HELP airlock_studies Studies by state.",
        "# TYPE airlock_studies gauge",
    ]
    listed = db.scalar(select(func.count()).select_from(Study).where(Study.withdrawn_at.is_(None))) or 0
    gone = db.scalar(select(func.count()).select_from(Study).where(Study.withdrawn_at.is_not(None))) or 0
    out += [
        _line("airlock_studies", listed, {"state": "listed"}),
        _line("airlock_studies", gone, {"state": "withdrawn"}),
    ]

    sessions = db.execute(
        select(WebSession.kind, func.count()).where(WebSession.expires_at > now).group_by(WebSession.kind)
    )
    out += ["# HELP airlock_sessions Open sessions by kind.", "# TYPE airlock_sessions gauge"]
    out += [_line("airlock_sessions", n, {"kind": kind}) for kind, n in sessions]

    out += [
        "# HELP airlock_ratelimit_locked Keys currently locked out.",
        "# TYPE airlock_ratelimit_locked gauge",
        _line(
            "airlock_ratelimit_locked",
            db.scalar(select(func.count()).select_from(RateCounter).where(RateCounter.locked_until > now))
            or 0,
        ),
    ]

    out += ["# HELP airlock_tickets Tickets by status.", "# TYPE airlock_tickets gauge"]
    for status, n in db.execute(select(Ticket.status, func.count()).group_by(Ticket.status)):
        out.append(_line("airlock_tickets", n, {"status": status}))
    out += [
        "# HELP airlock_notifications Notifications by channel and status.",
        "# TYPE airlock_notifications gauge",
    ]
    for channel, status, n in db.execute(
        select(Notification.channel, Notification.status, func.count()).group_by(
            Notification.channel, Notification.status
        )
    ):
        out.append(_line("airlock_notifications", n, {"channel": channel, "status": status}))
    if sms_budget is not None and sms_today is not None:
        out += [
            "# HELP airlock_sms_today SMS queued since local midnight (alert at 80 % of the budget).",
            "# TYPE airlock_sms_today gauge",
            _line("airlock_sms_today", sms_today),
            "# HELP airlock_sms_budget Daily SMS budget.",
            "# TYPE airlock_sms_budget gauge",
            _line("airlock_sms_budget", sms_budget),
        ]

    out += [
        "# HELP airlock_requests Retrieval requests by channel and status.",
        "# TYPE airlock_requests gauge",
    ]
    for channel, status, n in db.execute(
        select(RetrievalRequest.channel, RetrievalRequest.status, func.count()).group_by(
            RetrievalRequest.channel, RetrievalRequest.status
        )
    ):
        out.append(_line("airlock_requests", n, {"channel": channel, "status": status}))
    open_rows = db.scalars(select(RetrievalRequest).where(RetrievalRequest.status.in_(OPEN_REQUEST)))
    overdue = sum(1 for r in open_rows if r.deadline <= now)
    out += [
        "# HELP airlock_requests_overdue Open requests past their legal deadline (SPEC § 8).",
        "# TYPE airlock_requests_overdue gauge",
        _line("airlock_requests_overdue", overdue),
    ]
    if files_used_percent is not None:
        out += [
            "# HELP airlock_files_used_percent Data volume use (alert at 80 %, refuse builds at 90 %).",
            "# TYPE airlock_files_used_percent gauge",
            _line("airlock_files_used_percent", round(files_used_percent, 1)),
        ]

    head = db.get(AuditHead, 1)
    out += [
        "# HELP airlock_audit_entries Entries in the audit chain.",
        "# TYPE airlock_audit_entries counter",
        _line("airlock_audit_entries", head.last_id if head else 0),
    ]
    return "\n".join(out) + "\n"
