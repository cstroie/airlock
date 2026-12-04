"""M13 in a real browser: the open request page shows what the bridge reports as it happens and
turns into the finished page by itself (SPEC D96). Skipped when Chromium is missing."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from airlock.portal.models import RequestStatus, RetrievalRequest
from airlock.shared import jobs
from airlock.shared.jobs import Job
from tests.a11y.support import Site, browser

TIMEOUT = 8000


def test_waiting_page_follows_the_bridge_and_reloads_when_ready(
    sites: list[Site], db_factory: sessionmaker[Session]
) -> None:
    requester = next(s for s in sites if s.name == "requester")
    with db_factory() as db:
        req_id = db.scalars(select(RetrievalRequest.id)).one()
        job_id = db.scalars(select(Job.id)).one()
    errors: list[str] = []

    for b in browser():
        context = b.new_context(locale="en")  # type: ignore[attr-defined]  # the real CSP applies
        name, value = requester.cookie  # type: ignore[misc]
        context.add_cookies([{"name": name, "value": value, "url": requester.origin}])
        page = context.new_page()
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"{requester.origin}/requests/{req_id}?lang=en")

        live = page.locator("[data-live]")
        assert live.count() == 1
        page.wait_for_function(
            "() => document.querySelector('.live__text').textContent.startsWith('Retrieving the images')",
            timeout=TIMEOUT,
        )
        assert page.locator(".live__count").inner_text() == "120 / 340"
        assert page.locator(".live__bar").get_attribute("value") == "35"
        assert page.locator(".live__text").get_attribute("aria-live") == "polite"

        with db_factory.begin() as db:  # the bridge moves on
            assert jobs.progress(db, job_id, "w1", "building")
        page.wait_for_function(
            "() => document.querySelector('.live__text').textContent.startsWith('Assembling')",
            timeout=TIMEOUT,
        )
        assert page.locator(".live__count").is_hidden() and page.locator(".live__bar").is_hidden()

        with db_factory.begin() as db:  # the pack arrives: the portal marks the request ready
            db.get(RetrievalRequest, req_id).status = RequestStatus.READY  # type: ignore[union-attr]
        page.wait_for_selector("[data-live]", state="detached", timeout=TIMEOUT)  # reloaded by itself
        assert (
            "Ready" in page.locator("h1, .lock").first.inner_html()
            or page.locator(".lock[data-state='ready']").count() == 1
        )
        context.close()
    assert errors == []  # no CSP violation, no script error
