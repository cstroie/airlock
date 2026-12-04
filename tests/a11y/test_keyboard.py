"""M11b: keyboard and focus on every page the crawler reaches (WCAG 2.1.1, 2.1.2, 2.4.1,
2.4.3, 2.4.7, 3.3.1).

On each page: the first Tab lands on the skip link, which moves focus into ``main``; Tab
visits elements in document order, reaches every visible link and button and leaves the
page (no trap: the code cells, the uploader and the WebAuthn and TOTP forms included);
Shift+Tab walks the same way back; every focused element shows a focus indicator. A form
error takes focus and is linked to its field.
"""

from __future__ import annotations

from tests.a11y.support import Site, browser, crawl

MAX_STOPS = 400

# Numbers every element in document order; returns those a keyboard user must reach.
_INDEX = """() => {
    const all = Array.from(document.querySelectorAll('*'));
    all.forEach((el, i) => { el.dataset.kbd = String(i); });
    // The content of a closed <details> is not focusable, though Chromium still gives it client rects.
    const folded = (el) => {
        for (let d = el.closest('details'); d; d = d.parentElement && d.parentElement.closest('details')) {
            if (!d.open && !(el.tagName === 'SUMMARY' && el.parentElement === d)) return true;
        }
        return false;
    };
    const shown = (el) => el.getClientRects().length > 0
        && getComputedStyle(el).visibility !== 'hidden' && !folded(el);
    const must = Array.from(document.querySelectorAll('a[href], button:not([disabled]), summary'))
        .filter((el) => shown(el) && el.tabIndex >= 0 && !el.closest('[inert]'));
    return {
        must: must.map((el) => [Number(el.dataset.kbd), el.outerHTML.slice(0, 120)]),
        positive: Array.from(document.querySelectorAll('[tabindex]'))
            .filter((el) => el.tabIndex > 0).map((el) => el.outerHTML.slice(0, 120)),
    };
}"""

# The focused element: its index, a short description and whether it shows focus.
_ACTIVE = """() => {
    const el = document.activeElement;
    if (!el || el === document.body || el === document.documentElement) return null;
    const s = getComputedStyle(el);
    const ring = (s.boxShadow && s.boxShadow !== 'none')
        || (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0);
    return [Number(el.dataset.kbd ?? -1), el.outerHTML.slice(0, 120), Boolean(ring)];
}"""


def _walk(page: object, key: str) -> list[list[object]]:
    """Press ``key`` from the top of the page until focus leaves the document."""
    page.evaluate("() => { document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0); }")  # type: ignore[attr-defined]
    stops: list[list[object]] = []
    repeats = 0
    for _ in range(MAX_STOPS):
        page.keyboard.press(key)  # type: ignore[attr-defined]
        active = page.evaluate(_ACTIVE)  # type: ignore[attr-defined]
        if active is None or (stops and active[0] == stops[0][0]):
            return stops
        if stops and active[0] == stops[-1][0]:  # a date field's day, month, year segments
            repeats += 1
            if repeats > 4:
                raise AssertionError(f"focus trapped in {active[1]}")
            continue
        repeats = 0
        if any(active[0] == s[0] for s in stops):
            raise AssertionError(f"focus trapped: {[s[1] for s in [*stops[-3:], active]]}")
        stops.append(active)
    raise AssertionError(f"focus never left the page after {MAX_STOPS} stops")


def _pages(b: object, site: Site) -> tuple[object, object, list[str]]:
    context = b.new_context()  # type: ignore[attr-defined]
    if site.cookie:
        context.add_cookies([{"name": site.cookie[0], "value": site.cookie[1], "url": site.origin}])
    page = context.new_page()
    return context, page, crawl(page, site)


def test_keyboard_on_every_page(sites: list[Site]) -> None:
    problems: list[str] = []
    checked = 0
    for b in browser():
        for site in sites:
            context, page, paths = _pages(b, site)
            for path in paths:
                page.goto(site.origin + path)  # type: ignore[attr-defined]
                where = f"{site.name} {path}"
                index = page.evaluate(_INDEX)  # type: ignore[attr-defined]
                problems += [f"{where}: positive tabindex {x}" for x in index["positive"]]
                try:
                    forward = _walk(page, "Tab")
                    backward = _walk(page, "Shift+Tab")
                except AssertionError as exc:
                    problems.append(f"{where}: {exc}")
                    continue
                checked += 1
                if not forward or "skip" not in str(forward[0][1]):
                    problems.append(f"{where}: first Tab is not the skip link: {forward[:1]}")
                order = [int(s[0]) for s in forward]  # type: ignore[call-overload]
                if order != sorted(order):
                    problems.append(f"{where}: Tab order differs from document order")
                if [s[0] for s in backward] != [s[0] for s in reversed(forward)]:
                    problems.append(f"{where}: Shift+Tab does not retrace Tab")
                problems += [f"{where}: no visible focus on {s[1]}" for s in forward if not s[2]]
                reached = {s[0] for s in forward}
                problems += [
                    f"{where}: not reachable by Tab: {html}" for i, html in index["must"] if i not in reached
                ]
            context.close()  # type: ignore[attr-defined]
    print(f"keyboard: {checked} pages")
    assert checked >= 20, checked
    assert not problems, "\n" + "\n".join(problems)


def test_skip_link_moves_focus_to_main(sites: list[Site]) -> None:
    for b in browser():
        for site in sites:
            context, page, paths = _pages(b, site)
            page.goto(site.origin + paths[0])  # type: ignore[attr-defined]
            page.keyboard.press("Tab")  # type: ignore[attr-defined]
            box = page.evaluate("() => document.activeElement.getBoundingClientRect().top")  # type: ignore[attr-defined]
            assert box >= 0, f"{site.name}: skip link focused off screen"
            page.keyboard.press("Enter")  # type: ignore[attr-defined]
            assert page.evaluate("() => document.activeElement.id") == "main", site.name  # type: ignore[attr-defined]
            page.keyboard.press("Tab")  # type: ignore[attr-defined]
            inside = page.evaluate("() => document.getElementById('main').contains(document.activeElement)")  # type: ignore[attr-defined]
            assert inside, f"{site.name}: Tab after the skip link left main"
            context.close()  # type: ignore[attr-defined]


def test_form_error_takes_focus_and_points_at_its_field(sites: list[Site]) -> None:
    requester = next(s for s in sites if s.name == "requester")
    for b in browser():
        context, page, _paths = _pages(b, requester)
        page.goto(requester.origin + "/account")  # type: ignore[attr-defined]
        form = page.locator("form", has=page.locator("#email"))  # type: ignore[attr-defined]
        form.evaluate("f => { f.noValidate = true; }")
        page.fill("#email", "not-an-address")  # type: ignore[attr-defined]
        form.locator("button[type=submit]").click()
        page.wait_for_selector("#form-error")  # type: ignore[attr-defined]
        assert page.evaluate("() => document.activeElement.id") == "form-error"  # type: ignore[attr-defined]
        field = page.locator("#email")  # type: ignore[attr-defined]
        assert field.get_attribute("aria-invalid") == "true"
        assert "form-error" in (field.get_attribute("aria-describedby") or "").split()
        link = page.locator("#form-error a.alert__fix")  # type: ignore[attr-defined]
        assert link.get_attribute("href") == "#email"
        page.keyboard.press("Tab")  # type: ignore[attr-defined]
        page.keyboard.press("Enter")  # type: ignore[attr-defined]
        assert page.evaluate("() => document.activeElement.id") == "email"  # type: ignore[attr-defined]
        context.close()  # type: ignore[attr-defined]
