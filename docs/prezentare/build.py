"""Builds prezentare.pdf and infografic.pdf from the HTML next to this file (Playwright, Chromium).

    python docs/prezentare/build.py
"""

from __future__ import annotations

from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        for name in ("prezentare", "infografic"):
            src = HERE / f"{name}.html"
            if not src.exists():
                continue
            page.goto(src.as_uri())
            page.evaluate("document.fonts.ready")
            page.pdf(path=str(HERE / f"{name}.pdf"), prefer_css_page_size=True, print_background=True)
            print(f"{name}.pdf")
        browser.close()


if __name__ == "__main__":
    main()
