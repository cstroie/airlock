"""Shared by the browser checks of M11: the apps under uvicorn, sessions, the crawl."""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urljoin, urlsplit

import pytest
import uvicorn
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal.app import create_app
from airlock.portal.crypto import hash_password
from airlock.portal.models import (
    ProviderInstitution,
    ProviderUser,
    RequestChannel,
    RequestStatus,
    RequestStudy,
    RetrievalRequest,
    Role,
    StagingMessage,
)
from airlock.portal.sessions import AuthLevel
from airlock.shared import jobs
from airlock.shared.bridge_protocol import JobType
from airlock.shared.db import utcnow
from tests.portal.staff_support import make_staff
from tests.portal.test_retrieval import _setup

playwright = pytest.importorskip("playwright.sync_api")

LOCALES = [x for x in os.environ.get("AIRLOCK_A11Y_LOCALES", "ro").split(",") if x]
MAX_PAGES = 150
VARIANTS = 2
SKIP = (
    ".csv",
    ".pdf",
    ".zip",
    "/logout",
    "/static/",
    "/files/",
    "/download",
    "/_protected/",
    "/healthz",
    "/metrics",
)


def building_request(
    factory: sessionmaker[Session],
    patient_id: uuid.UUID,
    study_id: uuid.UUID,
    requester_id: uuid.UUID,
    *,
    wants_preview: bool = False,
) -> tuple[uuid.UUID, uuid.UUID]:
    """An approved request whose pack job is running on the bridge (M13): the page that waits."""
    now = utcnow()
    with factory.begin() as db:
        req = RetrievalRequest(
            channel=RequestChannel.ONLINE,
            requester_id=requester_id,
            patient_id=patient_id,
            wants_pack=True,
            wants_preview=wants_preview,
            status=RequestStatus.APPROVED,
            received_at=now,
            due_at=now + timedelta(days=30),
            studies=[RequestStudy(study_id=study_id)],
        )
        db.add(req)
        db.flush()
        job = jobs.enqueue(db, JobType.PACK_BUILD.value, {"request_id": str(req.id)})
        db.flush()
        claimed = jobs.claim(db, "w1", [JobType.PACK_BUILD.value])
        assert claimed is not None and claimed.id == job.id
        jobs.progress(db, job.id, "w1", "retrieving", 120, 340, 1, 1)
        return req.id, job.id


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _Server:
    def __init__(self, app: object, port: int) -> None:
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))  # type: ignore[arg-type]
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> _Server:
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.05)
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(5)


@dataclass
class Site:
    name: str
    origin: str
    start: list[str]
    cookie: tuple[str, str] | None  # name, value


def serve_sites(settings: PortalSettings, db_factory: sessionmaker[Session]) -> Iterator[list[Site]]:
    pub_port, staff_port = _free_port(), _free_port()
    s = settings.model_copy(
        update={
            "public_origin": f"http://127.0.0.1:{pub_port}",
            "staff_origin": f"http://localhost:{staff_port}",  # another host name: own cookie jar
            "staging": True,  # the staging outbox page is checked too
            "languages_active": list(LOCALES),  # packs under test must be negotiable (M18)
        }
    )
    public_app, staff_app = (
        create_app(Vhost.PUBLIC, s, db=db_factory),
        create_app(Vhost.STAFF, s, db=db_factory),
    )

    patient_id, studies, requester_id = _setup(db_factory)
    staff, _secret = make_staff(db_factory, "ana.pop", list(Role))
    building_request(db_factory, patient_id, studies["DX"], requester_id)
    with db_factory.begin() as db:
        inst = ProviderInstitution(name="Clinica Test", code="RO123", created_by=staff.id)
        db.add(inst)
        db.flush()
        user = ProviderUser(
            institution_id=inst.id,
            username="doctor@clinica.test",
            display_name="Dr. Test",
            password_hash=hash_password("correct horse battery staple"),
            must_change_password=False,
            created_by=staff.id,
        )
        db.add(user)
        db.add(StagingMessage(channel="sms", recipient="+40700000001", body="Airlock: code 482913"))
        db.flush()

        def session(app: object, attr: str, subject: uuid.UUID) -> tuple[str, str]:
            sessions = getattr(app.state, attr)  # type: ignore[attr-defined]
            _ws, token = sessions.start(db, subject_id=subject, auth_level=AuthLevel.MFA)
            return sessions.policy.cookie, token

        requester = session(public_app, "sessions", requester_id)
        provider = session(public_app, "provider_sessions", user.id)
        staffer = session(staff_app, "sessions", staff.id)

    public_origin, staff_origin = s.public_origin, s.staff_origin
    with _Server(public_app, pub_port), _Server(staff_app, staff_port):
        yield [
            Site(
                "anonymous", public_origin, ["/", "/login", "/register", "/recover", "/provider/login"], None
            ),
            Site(
                "requester",
                public_origin,
                ["/visits", "/account", "/account/security", "/uploads"],
                requester,
            ),
            Site("provider", public_origin, ["/provider"], provider),
            Site("staff-anonymous", staff_origin, ["/login"], None),
            Site("staff", staff_origin, ["/"], staffer),
        ]


def crawl(page: object, site: Site) -> list[str]:
    """Same-origin pages reachable by links (GET only), breadth first. A path is visited with
    at most ``VARIANTS`` query strings, so paging and month links do not run on forever."""
    seen: list[str] = []
    variants: Counter[str] = Counter()
    queue = deque(site.start)
    while queue and len(seen) < MAX_PAGES:
        path = queue.popleft()
        if path in seen:
            continue
        try:
            r = page.goto(site.origin + path)  # type: ignore[attr-defined]
        except playwright.Error:  # a download, not a page
            continue
        if r is None or r.status >= 400 or not r.headers.get("content-type", "").startswith("text/html"):
            continue
        here = urlsplit(page.url)  # type: ignore[attr-defined]
        if f"{here.scheme}://{here.netloc}" != site.origin:
            continue
        final = here.path + (f"?{here.query}" if here.query else "")
        if final != path and final in seen:
            continue
        seen.append(path)
        for href in page.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))"):  # type: ignore[attr-defined]
            url = urlsplit(urljoin(page.url, href))  # type: ignore[attr-defined]
            target = url.path + (f"?{url.query}" if url.query else "")
            if (
                f"{url.scheme}://{url.netloc}" == site.origin
                and not any(target.startswith(x) or x in target for x in SKIP)
                and "lang=" not in url.query
                and target not in seen
                and target not in queue
                and (not url.query or variants[url.path] < VARIANTS)
            ):
                variants[url.path] += bool(url.query)
                queue.append(target)
    return seen


def browser() -> Iterator[object]:
    with playwright.sync_playwright() as p:
        executable = os.environ.get("AIRLOCK_A11Y_CHROMIUM")
        try:
            browser = p.chromium.launch(executable_path=executable) if executable else p.chromium.launch()
        except Exception as exc:  # no browser installed: not a failure of the portal
            if os.environ.get("AIRLOCK_A11Y_REQUIRED"):
                raise
            pytest.skip(f"no Chromium for Playwright: {str(exc).splitlines()[0]}")
        try:
            yield browser
        finally:
            browser.close()
