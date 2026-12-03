"""Append-only, hash-chained audit log (ARCHITECTURE § 6).

Each entry stores the hash of the previous one; the hash covers every field. The
application accounts may only INSERT into ``audit_log`` (ADR 0017), so an entry is
written once, complete. ``audit_head`` holds the chain tip and is locked while
appending, which serialises writers into one chain.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.portal.models import AuditHead, AuditLog
from airlock.shared.db import utcnow

GENESIS = "0" * 64


def _canonical(prev_hash: str, ts: datetime, fields: dict[str, Any]) -> bytes:
    body = {"prev": prev_hash, "ts": ts.isoformat(timespec="microseconds"), **fields}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _fields(entry: AuditLog) -> dict[str, Any]:
    return {
        "actor_type": entry.actor_type,
        "actor_id": entry.actor_id,
        "action": entry.action,
        "subject_type": entry.subject_type,
        "subject_id": entry.subject_id,
        "ip": entry.ip,
        "ua_hash": entry.ua_hash,
        "details": entry.details or {},
    }


def ensure_head(session: Session) -> None:
    if session.get(AuditHead, 1) is None:
        session.add(AuditHead(id=1, last_id=0, last_hash=GENESIS))
        session.flush()


def ua_hash(user_agent: str | None) -> str | None:
    return hashlib.sha256(user_agent.encode()).hexdigest()[:16] if user_agent else None


def record(
    session: Session,
    *,
    actor_type: str,
    actor_id: object | None,
    action: str,
    subject_type: str | None = None,
    subject_id: object | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one entry in the caller's transaction (it commits or rolls back with the action)."""
    head = session.get(AuditHead, 1, with_for_update=True)
    if head is None:
        ensure_head(session)
        head = session.get(AuditHead, 1, with_for_update=True)
        assert head is not None
    entry = AuditLog(
        ts=utcnow(),
        actor_type=actor_type,
        actor_id=str(actor_id) if actor_id is not None else None,
        action=action,
        subject_type=subject_type,
        subject_id=str(subject_id) if subject_id is not None else None,
        ip=ip,
        ua_hash=ua_hash(user_agent),
        details=_json_safe(details or {}),
        prev_hash=head.last_hash,
        hash="",
    )
    entry.hash = hashlib.sha256(_canonical(entry.prev_hash, entry.ts, _fields(entry))).hexdigest()
    session.add(entry)
    session.flush()
    head.last_id, head.last_hash = entry.id, entry.hash
    return entry


def _json_safe(details: dict[str, Any]) -> dict[str, Any]:
    """Only strings, integers, booleans and None (floats and objects do not hash stably)."""
    out: dict[str, Any] = {}
    for key, value in details.items():
        if isinstance(value, dict):
            out[str(key)] = _json_safe(value)
        elif isinstance(value, (list, tuple)):
            out[str(key)] = [v if isinstance(v, (str, int, bool)) or v is None else str(v) for v in value]
        elif isinstance(value, (str, int, bool)) or value is None:
            out[str(key)] = value
        else:
            out[str(key)] = str(value)
    return out


@dataclass(frozen=True, slots=True)
class Verification:
    ok: bool
    checked: int
    bad_id: int | None = None
    problem: str | None = None


def verify(session: Session, *, batch: int = 1000) -> Verification:
    """Walk the whole chain. Detects edited, deleted, inserted or reordered entries."""
    prev = GENESIS
    checked = 0
    last_id = 0
    while True:
        rows = session.scalars(
            select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id).limit(batch)
        ).all()
        if not rows:
            break
        for entry in rows:
            if entry.prev_hash != prev:
                return Verification(False, checked, entry.id, "broken link (entry removed or inserted)")
            expected = hashlib.sha256(_canonical(entry.prev_hash, entry.ts, _fields(entry))).hexdigest()
            if entry.hash != expected:
                return Verification(False, checked, entry.id, "content changed")
            prev, last_id = entry.hash, entry.id
            checked += 1
    head = session.get(AuditHead, 1)
    if head is not None and (head.last_hash != prev or head.last_id != last_id):
        return Verification(False, checked, head.last_id, "tip does not match (latest entries removed)")
    return Verification(True, checked)
