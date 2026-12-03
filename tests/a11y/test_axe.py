"""M11a: WCAG 2.1 A/AA checks with axe-core on every page a crawler reaches.

The real apps run under uvicorn; Chromium (Playwright) signs in as nobody, a requester, a
staff member holding every role and a provider user, follows same-origin links from each
home page, and runs axe (vendored, ``tests/a11y/axe.min.js``) on each page in light and
dark colour schemes. ``AIRLOCK_A11Y_LOCALES`` (default ``ro``; CI: ``ro,en,hu``) repeats
the pages per language. Skipped when Playwright or its browser is missing.

axe finds what a machine can (contrast, names, labels, landmarks, ARIA); keyboard use and
reading order need the manual review of ROADMAP M9.
"""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pytest
import uvicorn
from sqlalchemy.orm import Session, sessionmaker

from airlock.config import PortalSettings, Vhost
from airlock.portal.app import create_app
from airlock.portal.crypto import hash_password
from airlock.portal.models import ProviderInstitution, ProviderUser, Role
from airlock.portal.sessions import AuthLevel
from tests.portal.staff_support import make_staff
from tests.portal.test_retrieval import _setup

playwright = pytest.importorskip("playwright.sync_api")

AXE = (Path(__file__).parent / "axe.min.js").read_text()
TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]
LOCALES = [x for x in os.environ.get("AIRLOCK_A11Y_LOCALES", "ro").split(",") if x]
MAX_PAGES = 80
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


@pytest.fixture
def sites(settings: PortalSettings, db_factory: sessionmaker[Session]) -> Iterator[list[Site]]:
    pub_port, staff_port = _free_port(), _free_port()
    s = settings.model_copy(
        update={
            "public_origin": f"http://127.0.0.1:{pub_port}",
            "staff_origin": f"http://localhost:{staff_port}",  # another host name: own cookie jar
        }
    )
    public_app, staff_app = (
        create_app(Vhost.PUBLIC, s, db=db_factory),
        create_app(Vhost.STAFF, s, db=db_factory),
    )

    _patient_id, _studies, requester_id = _setup(db_factory)
    staff, _secret = make_staff(db_factory, "ana.pop", list(Role))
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


def _crawl(page: object, site: Site) -> list[str]:
    """Same-origin pages reachable by links (GET only), breadth first."""
    seen: list[str] = []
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
            ):
                queue.append(target)
    return seen


def _axe(page: object) -> list[dict[str, object]]:
    page.add_script_tag(content=AXE)  # type: ignore[attr-defined]
    result = page.evaluate(  # type: ignore[attr-defined]
        "tags => axe.run(document, {runOnly: {type: 'tag', values: tags}, resultTypes: ['violations']})",
        TAGS,
    )
    return list(result["violations"])


def _node(node: dict[str, object]) -> str:
    """Selector, plus colours and ratio for contrast failures."""
    out = str(node["target"])
    for check in node.get("any", []):  # type: ignore[attr-defined]
        data = check.get("data") or {}
        if isinstance(data, dict) and "contrastRatio" in data:
            out += f" {data.get('fgColor')} on {data.get('bgColor')} = {data.get('contrastRatio')}"
    return out


def _browser() -> Iterator[object]:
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


def test_pages_pass_axe(sites: list[Site], tmp_path: Path) -> None:
    report: list[str] = []
    checked = 0
    for browser in _browser():
        for site in sites:
            for scheme in ("light", "dark"):
                for locale in LOCALES:
                    context = browser.new_context(color_scheme=scheme, locale=locale, bypass_csp=True)  # type: ignore[attr-defined]
                    if site.cookie:
                        name, value = site.cookie
                        context.add_cookies([{"name": name, "value": value, "url": site.origin}])
                    page = context.new_page()
                    page.goto(f"{site.origin}{site.start[0]}?lang={locale}")
                    pages = _crawl(page, site)
                    assert pages, f"{site.name}: nothing reachable"
                    for path in pages:
                        page.goto(site.origin + path)
                        checked += 1
                        for v in _axe(page):
                            nodes = v["nodes"]  # type: ignore[index]
                            targets = "; ".join(_node(n) for n in nodes[:3])  # type: ignore[index]
                            report.append(
                                f"{site.name} {locale} {scheme} {path}: {v['id']} ({v['impact']}) "
                                f"x{len(nodes)}: {v['help']} — {targets}"  # type: ignore[arg-type]
                            )
                    context.close()
    (tmp_path / "axe-report.txt").write_text("\n".join(report))
    print(f"axe: {checked} page checks, {len(report)} violations")
    assert not report, "\n" + "\n".join(report)


def test_crawler_sees_the_main_pages(sites: list[Site]) -> None:
    """Guards the crawl itself: a broken session or link would make the axe test vacuous."""
    for browser in _browser():
        found: dict[str, list[str]] = {}
        for site in sites:
            context = browser.new_context()  # type: ignore[attr-defined]
            if site.cookie:
                context.add_cookies([{"name": site.cookie[0], "value": site.cookie[1], "url": site.origin}])
            found[site.name] = _crawl(context.new_page(), site)
            context.close()
        assert "/visits" in found["requester"] and "/account" in found["requester"]
        assert "/provider" in found["provider"]
        assert len(found["staff"]) >= 10, found["staff"]
