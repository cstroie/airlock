"""M11a: WCAG 2.1 A/AA checks with axe-core on every page a crawler reaches.

The real apps run under uvicorn; Chromium (Playwright) signs in as nobody, a requester, a
staff member holding every role and a provider user, follows same-origin links from each
home page, and runs axe (vendored, ``tests/a11y/axe.min.js``) on each page in light and
dark colour schemes. ``AIRLOCK_A11Y_LOCALES`` (default ``ro``; CI: ``ro,en,hu,uk``) repeats
the pages per language. Skipped when Playwright or its browser is missing.

axe finds what a machine can (contrast, names, labels, landmarks, ARIA); keyboard use and
reading order need the manual review of ROADMAP M9.
"""

from __future__ import annotations

from pathlib import Path

from tests.a11y.support import LOCALES, MAX_PAGES, Site, browser, crawl

AXE = (Path(__file__).parent / "axe.min.js").read_text()
TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]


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


def test_pages_pass_axe(sites: list[Site], tmp_path: Path) -> None:
    report: list[str] = []
    checked = 0
    for b in browser():
        for site in sites:
            for scheme in ("light", "dark"):
                for locale in LOCALES:
                    context = b.new_context(color_scheme=scheme, locale=locale, bypass_csp=True)  # type: ignore[attr-defined]
                    if site.cookie:
                        name, value = site.cookie
                        context.add_cookies([{"name": name, "value": value, "url": site.origin}])
                    page = context.new_page()
                    page.goto(f"{site.origin}{site.start[0]}?lang={locale}")
                    pages = crawl(page, site)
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
    for b in browser():
        found: dict[str, list[str]] = {}
        for site in sites:
            context = b.new_context()  # type: ignore[attr-defined]
            if site.cookie:
                context.add_cookies([{"name": site.cookie[0], "value": site.cookie[1], "url": site.origin}])
            found[site.name] = crawl(context.new_page(), site)
            context.close()
        assert "/visits" in found["requester"] and "/account" in found["requester"]
        assert "/provider" in found["provider"]
        assert len(found["staff"]) >= 10, found["staff"]
        assert "/staging/outbox" in found["staff"], found["staff"]
        assert all(len(v) < MAX_PAGES for v in found.values()), "crawl cut short: raise MAX_PAGES"
