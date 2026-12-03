"""Server-side sessions (SECURITY § 4).

The cookie carries a random token; the database stores its SHA-256, the subject, the
authentication level and the CSRF token. Idle and absolute expiry are enforced here.
The token is replaced whenever the authentication level changes (no fixation).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session
from starlette.requests import Request
from starlette.responses import Response

from airlock.portal.crypto import new_token, token_hash
from airlock.portal.models import WebSession
from airlock.shared.db import utcnow

TOUCH_EVERY = timedelta(seconds=60)


class AuthLevel:
    NONE = "none"
    PASSWORD = "password"  # noqa: S105  first factor done, second pending
    PHONE = "phone"  # requester redeeming a ticket: SMS code confirmed, no account yet
    MFA = "mfa"


@dataclass(frozen=True, slots=True)
class SessionPolicy:
    kind: str  # staff | requester | provider
    idle: timedelta
    absolute: timedelta
    secure: bool

    @property
    def cookie(self) -> str:
        base = {"staff": "airlock-staff", "provider": "airlock-provider"}.get(self.kind, "airlock")
        # __Host- prefix: Secure, Path=/, no Domain — the browser enforces all three.
        return f"__Host-{base}" if self.secure else base


class Sessions:
    def __init__(self, policy: SessionPolicy) -> None:
        self.policy = policy

    def load(self, db: Session, request: Request) -> WebSession | None:
        token = request.cookies.get(self.policy.cookie)
        if not token or len(token) > 100:
            return None
        ws = db.get(WebSession, token_hash(token))
        if ws is None or ws.kind != self.policy.kind:
            return None
        now = utcnow()
        if ws.expires_at <= now or ws.last_seen_at + self.policy.idle <= now:
            db.delete(ws)
            return None
        if now - ws.last_seen_at >= TOUCH_EVERY:
            ws.last_seen_at = now
        return ws

    def start(
        self,
        db: Session,
        *,
        subject_id: uuid.UUID | None = None,
        auth_level: str = AuthLevel.NONE,
        ip: str | None = None,
    ) -> tuple[WebSession, str]:
        token = new_token()
        now = utcnow()
        ws = WebSession(
            id=token_hash(token),
            kind=self.policy.kind,
            subject_id=subject_id,
            auth_level=auth_level,
            csrf_token=new_token(),
            created_at=now,
            last_seen_at=now,
            expires_at=now + self.policy.absolute,
            reauth_at=now if auth_level == AuthLevel.MFA else None,
            ip=ip,
            pow_seq=0,
        )
        db.add(ws)
        return ws, token

    def elevate(
        self,
        db: Session,
        old: WebSession | None,
        *,
        subject_id: uuid.UUID | None,
        auth_level: str,
        ip: str | None,
        pending_ticket_id: uuid.UUID | None = None,
        pending_recovery_id: uuid.UUID | None = None,
        pending_phone: str | None = None,
    ) -> tuple[WebSession, str]:
        if old is not None:
            db.delete(old)
        ws, token = self.start(db, subject_id=subject_id, auth_level=auth_level, ip=ip)
        ws.pending_ticket_id = pending_ticket_id
        ws.pending_recovery_id = pending_recovery_id
        ws.pending_phone = pending_phone
        return ws, token

    def end(self, db: Session, ws: WebSession | None) -> None:
        if ws is not None:
            db.delete(ws)

    def end_all(self, db: Session, subject_id: uuid.UUID) -> None:
        db.execute(delete(WebSession).where(WebSession.subject_id == subject_id))

    def set_cookie(self, response: Response, token: str) -> None:
        response.set_cookie(
            self.policy.cookie, token, path="/", secure=self.policy.secure, httponly=True, samesite="strict"
        )

    def clear_cookie(self, response: Response) -> None:
        response.delete_cookie(
            self.policy.cookie, path="/", secure=self.policy.secure, httponly=True, samesite="strict"
        )


def purge_expired(db: Session) -> int:
    """Timer job: drop sessions past their absolute expiry."""
    result = db.execute(delete(WebSession).where(WebSession.expires_at <= utcnow()))
    return int(result.rowcount)  # type: ignore[attr-defined]
