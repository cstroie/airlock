"""Notifications (SPEC § 12): an outbox in the database and a sender process.

Web processes only queue rows; ``python -m airlock.portal.notify`` delivers them with its
own database account and the gateway credentials, which the web processes never hold.
Texts come from the ``.po`` catalogs (``notify.*`` keys) in the recipient's language and
carry no patient name, diagnosis, modality or body part. Parameters (an SMS code, a
verification link) are wiped once the message is sent or given up.

    python -m airlock.portal.notify [--once]
"""

from __future__ import annotations

import argparse
import logging
import signal
import smtplib
import ssl
import threading
from collections.abc import Sequence
from datetime import datetime, timedelta
from email.message import EmailMessage
from typing import Any, Protocol

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Env, NotifySettings
from airlock.portal import languages
from airlock.portal.i18n import current_locale, gettext
from airlock.portal.models import Notification, NotificationStatus, StagingMessage
from airlock.shared.db import make_engine, make_sessionmaker, utcnow

log = logging.getLogger("airlock.notify")

SMS = "sms"
EMAIL = "email"
BATCH = 20


# -- queueing (web processes) -------------------------------------------------------------


def queue(
    db: Session,
    *,
    channel: str,
    recipient: str,
    template: str,
    locale: str,
    params: dict[str, Any] | None = None,
    ttl: timedelta | None = None,
) -> Notification:
    if languages.active_languages.get() is not None:
        locale = languages.resolve(locale)  # a deactivated pack falls back to English
    now = utcnow()
    n = Notification(
        channel=channel,
        recipient=recipient,
        template=template,
        locale=locale,
        params=params or {},
        status=NotificationStatus.QUEUED,
        created_at=now,
        send_after=now,
        expires_at=now + ttl if ttl else None,
    )
    db.add(n)
    db.flush()
    return n


def sms_sent_since(db: Session, since: datetime) -> int:
    """SMS queued since ``since`` (budget accounting counts attempts, not deliveries)."""
    stmt = (
        select(func.count())
        .select_from(Notification)
        .where(Notification.channel == SMS, Notification.created_at >= since)
    )
    return int(db.scalar(stmt) or 0)


# -- rendering ---------------------------------------------------------------------------------


def render_text(template: str, locale: str, params: dict[str, Any]) -> tuple[str, str]:
    """(subject, body) in ``locale``. SMS have no subject."""
    token = current_locale.set(locale)
    try:
        body = gettext(f"notify.{template}.body", **params)
        subject = gettext(f"notify.{template}.subject", **params) if template.startswith("email.") else ""
    finally:
        current_locale.reset(token)
    return subject, body


# -- backends ------------------------------------------------------------------------------------


class DeliveryError(Exception):
    """Temporary failure: retried with back-off."""


class Backend(Protocol):
    def send(self, recipient: str, subject: str, body: str) -> None: ...


class ConsoleBackend:
    """Development and tests only: logs the message (including codes)."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str]] = []

    def send(self, recipient: str, subject: str, body: str) -> None:
        self.sent.append((recipient, subject, body))
        log.info("notification to %s: %s %s", recipient, subject, body)


class HttpSmsBackend:
    def __init__(self, settings: NotifySettings, client: httpx.Client | None = None) -> None:
        self.s = settings
        self.http = client or httpx.Client(timeout=httpx.Timeout(15, connect=5), follow_redirects=False)

    def send(self, recipient: str, subject: str, body: str) -> None:
        try:
            r = self.http.post(
                self.s.sms_url,
                json={"to": recipient, "text": body, "sender": self.s.sms_sender},
                headers={"authorization": f"Bearer {self.s.sms_token.get_secret_value()}"},
            )
        except httpx.HTTPError as exc:
            raise DeliveryError(type(exc).__name__) from exc
        if r.status_code >= 500 or r.status_code == 429:
            raise DeliveryError(f"gateway {r.status_code}")
        if r.status_code >= 400:
            raise ValueError(f"gateway refused: {r.status_code}")


class SmtpBackend:
    def __init__(self, settings: NotifySettings) -> None:
        self.s = settings

    def send(self, recipient: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.s.email_from, recipient, subject
        msg.set_content(body)
        try:
            with smtplib.SMTP(self.s.smtp_host, self.s.smtp_port, timeout=20) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                if self.s.smtp_user:
                    smtp.login(self.s.smtp_user, self.s.smtp_password.get_secret_value())
                smtp.send_message(msg)
        except smtplib.SMTPRecipientsRefused as exc:
            raise ValueError("recipient refused") from exc
        except (OSError, smtplib.SMTPException) as exc:
            raise DeliveryError(type(exc).__name__) from exc


SYNTHETIC_PREFIX = "+40700000"  # the staging roster's numbers (airlock.staging.synthetic)
STAGING_KEEP = timedelta(hours=24)


class StagingBackend:
    """Staging only (M11c): keeps messages to synthetic numbers for the staff site's outbox
    and refuses every other number, so a staging host never texts a real phone."""

    def __init__(self) -> None:
        self.kept: list[StagingMessage] = []

    def send(self, recipient: str, subject: str, body: str) -> None:
        if not recipient.startswith(SYNTHETIC_PREFIX):
            raise ValueError("staging: not a synthetic number")
        self.kept.append(StagingMessage(channel=SMS, recipient=recipient, body=body[:1000]))
        log.info("staging outbox: message to %s kept", recipient)

    def record(self, db: Session, now: datetime) -> None:
        db.execute(delete(StagingMessage).where(StagingMessage.created_at < now - STAGING_KEEP))
        for m in self.kept:
            m.created_at = now
            db.add(m)
        self.kept.clear()


def backends(settings: NotifySettings) -> dict[str, Backend]:
    if settings.env is Env.PROD and "console" in (settings.sms_backend, settings.email_backend):
        raise RuntimeError("console notification backends are for development only")
    sms: Backend
    if settings.sms_backend == "http":
        sms = HttpSmsBackend(settings)
    elif settings.sms_backend == "staging":
        sms = StagingBackend()
    else:
        sms = ConsoleBackend()
    email: Backend = SmtpBackend(settings) if settings.email_backend == "smtp" else ConsoleBackend()
    return {SMS: sms, EMAIL: email}


# -- delivery ------------------------------------------------------------------------------------


def _claim(db: Session, now: datetime) -> list[Notification]:
    ids = list(
        db.scalars(
            select(Notification.id)
            .where(Notification.status == NotificationStatus.QUEUED, Notification.send_after <= now)
            .order_by(Notification.created_at)
            .limit(BATCH)
        )
    )
    out = []
    for nid in ids:  # lock by primary key (see shared.jobs: no filesort locks on MariaDB)
        n = db.scalar(
            select(Notification)
            .where(Notification.id == nid, Notification.status == NotificationStatus.QUEUED)
            .with_for_update(skip_locked=True)
        )
        if n is not None:
            out.append(n)
    return out


def deliver_once(
    factory: sessionmaker[Session],
    channels: dict[str, Backend],
    *,
    max_attempts: int = 5,
    public_origin: str = "",
    now: datetime | None = None,
) -> int:
    """Send what is due. Returns the number of messages handled."""
    now = now or utcnow()
    handled = 0
    with factory.begin() as db:
        for n in _claim(db, now):
            handled += 1
            if n.expires_at is not None and n.expires_at <= now:
                _finish(n, NotificationStatus.FAILED, "expired")
                continue
            backend = channels.get(n.channel)
            if backend is None:
                _finish(n, NotificationStatus.FAILED, "no backend")
                continue
            subject, body = render_text(n.template, n.locale, {"site": public_origin, **n.params})
            n.attempts += 1
            try:
                backend.send(n.recipient, subject, body)
            except DeliveryError as exc:
                if n.attempts >= max_attempts:
                    _finish(n, NotificationStatus.FAILED, str(exc))
                else:
                    n.last_error = str(exc)[:200]
                    n.send_after = now + timedelta(seconds=30 * 2 ** (n.attempts - 1))
                continue
            except ValueError as exc:  # permanent
                _finish(n, NotificationStatus.FAILED, str(exc))
                continue
            n.sent_at = now
            _finish(n, NotificationStatus.SENT, None)
        for b in channels.values():
            if isinstance(b, StagingBackend):
                b.record(db, now)
    return handled


def _finish(n: Notification, status: str, error: str | None) -> None:
    n.status = status
    n.params = {}  # codes and links do not outlive delivery
    n.last_error = error[:200] if error else None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="airlock.portal.notify")
    parser.add_argument("--once", action="store_true", help="one pass, then exit")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = NotifySettings()
    channels = backends(settings)
    factory = make_sessionmaker(make_engine(settings.database_url.get_secret_value()))
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    while True:
        try:
            n = deliver_once(
                factory, channels, max_attempts=settings.max_attempts, public_origin=settings.public_origin
            )
        except Exception:
            log.exception("delivery pass failed")
            n = 0
        if args.once or stop.is_set():
            return 0
        if n == 0:
            stop.wait(settings.poll_interval)
            if stop.is_set():
                return 0


if __name__ == "__main__":
    raise SystemExit(main())
