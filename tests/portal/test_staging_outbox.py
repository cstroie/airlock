"""M11c: the staging SMS outbox — kept for synthetic numbers only, shown on the staff site
only when ``AIRLOCK_STAGING=true``, pruned after 24 hours."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import Env, NotifySettings, PortalSettings, Vhost
from airlock.portal import notify, preflight
from airlock.portal.app import create_app
from airlock.portal.models import Notification, NotificationStatus, Role, StagingMessage
from airlock.portal.services import staff_accounts
from airlock.shared.db import utcnow
from tests.portal.staff_support import Clock, login, make_staff


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(staff_accounts, "utcnow", c)
    return c


def _queue(factory: sessionmaker[Session], phone: str) -> None:
    with factory.begin() as db:
        notify.queue(
            db,
            channel=notify.SMS,
            recipient=phone,
            template="sms.code",
            locale="en",
            params={"code": "123456", "minutes": 10},
        )


def test_backend_keeps_synthetic_numbers_and_refuses_others(db_factory: sessionmaker[Session]) -> None:
    channels = notify.backends(NotifySettings(env=Env.PROD, sms_backend="staging", email_backend="smtp"))
    assert isinstance(channels[notify.SMS], notify.StagingBackend)
    _queue(db_factory, "+40700000007")
    _queue(db_factory, "+40721234567")
    with db_factory.begin() as db:
        db.add(
            StagingMessage(
                channel="sms", recipient="+40700000001", body="old", created_at=utcnow() - timedelta(days=2)
            )
        )
    assert notify.deliver_once(db_factory, channels) == 2
    with db_factory() as db:
        kept = list(db.scalars(select(StagingMessage)))
        assert [(m.recipient, "123456" in m.body) for m in kept] == [("+40700000007", True)]  # old one pruned
        status = dict(db.execute(select(Notification.recipient, Notification.status)).all())
    assert status == {"+40700000007": NotificationStatus.SENT, "+40721234567": NotificationStatus.FAILED}


def test_page_only_on_staging(
    settings: PortalSettings, db_factory: sessionmaker[Session], clock: Clock
) -> None:
    _s, secret = make_staff(db_factory, "desk", [Role.FRONT_DESK])
    with db_factory.begin() as db:
        db.add(StagingMessage(channel="sms", recipient="+40700000003", body="Airlock code 482913"))
        db.add(StagingMessage(channel="sms", recipient="+40700000004", body="Airlock code 111111"))

    plain = TestClient(create_app(Vhost.STAFF, settings, db=db_factory))
    login(plain, "desk", secret, clock)
    assert plain.get("/staging/outbox").status_code == 404
    assert "/staging/outbox" not in plain.get("/").text

    staging = TestClient(
        create_app(Vhost.STAFF, settings.model_copy(update={"staging": True}), db=db_factory)
    )
    login(staging, "desk", secret, clock)
    assert "/staging/outbox" in staging.get("/").text
    page = staging.get("/staging/outbox")
    assert page.status_code == 200 and "482913" in page.text and "111111" in page.text
    one = staging.get("/staging/outbox", params={"phone": "+40700000003"})
    assert "482913" in one.text and "111111" not in one.text
    assert TestClient(
        create_app(Vhost.STAFF, settings.model_copy(update={"staging": True}), db=db_factory)
    ).get("/staging/outbox", follow_redirects=False).status_code in (302, 303, 401)


def test_preflight_flags_staging(settings: PortalSettings) -> None:
    n = preflight.run("notify", notify=NotifySettings(env=Env.PROD, sms_backend="staging"), database=False)
    assert any(f.level == "FAIL" and "SMS backend is staging" in f.what for f in n)
    s = preflight.run("staff", settings=settings.model_copy(update={"staging": True}), database=False)
    assert any(f.level == "WARN" and "AIRLOCK_STAGING" in f.what for f in s)
