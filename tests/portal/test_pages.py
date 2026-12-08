from __future__ import annotations

import re
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from airlock.config import Env, Vhost
from airlock.portal.web.design import PAGES


def html_lang(body: str) -> str:
    match = re.search(r'<html lang="(\w+)"', body)
    assert match
    return match.group(1)


def test_healthz(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_unsupported_language_falls_back_to_romanian(client: TestClient) -> None:
    response = client.get("/", headers={"Accept-Language": "de-DE,de;q=0.9"})
    assert response.status_code == 200
    assert html_lang(response.text) == "ro"
    assert "Imaginile dumneavoastră" in response.text


def test_accept_language_english(client: TestClient) -> None:
    response = client.get("/", headers={"Accept-Language": "en-GB,en;q=0.8"})
    assert html_lang(response.text) == "en"
    assert "together with the report" in response.text


def test_query_language_is_remembered(client: TestClient) -> None:
    response = client.get("/?lang=hu", headers={"Accept-Language": "en"})
    assert html_lang(response.text) == "hu"
    assert "lelettel" in response.text
    assert "lang=hu" in response.headers["set-cookie"]
    # Next request without ?lang uses the cookie, not Accept-Language.
    assert html_lang(client.get("/", headers={"Accept-Language": "en"}).text) == "hu"


def test_invalid_query_language_ignored(client: TestClient) -> None:
    response = client.get("/?lang=xx", headers={"Accept-Language": "en"})
    assert html_lang(response.text) == "en"
    assert "lang=" not in response.headers.get("set-cookie", "")  # only the session cookie


def test_unknown_path_is_terse_404(client: TestClient) -> None:
    response = client.get("/admin")
    assert response.status_code == 404
    assert response.text == "404"


def test_no_api_schema_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_security_headers(client: TestClient) -> None:
    for path in ("/", "/nope", "/healthz"):
        headers = client.get(path).headers
        csp = headers["content-security-policy"]
        assert "script-src 'self'" in csp and "unsafe-inline" not in csp
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "same-origin"
    assert client.get("/").headers["cache-control"] == "no-store"


@pytest.mark.parametrize("path", ["/", "/_design", *(f"/_design/{p}" for p in PAGES)])
def test_pages_have_no_inline_script_or_style(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", response.text), "inline <script>"
    assert "style=" not in response.text
    assert "<style" not in response.text


def test_assets_exist_and_are_versioned(client: TestClient) -> None:
    body = client.get("/").text
    urls = re.findall(r'(?:href|src)="(/static/[^"]+)"', body)
    assert urls
    for url in urls:
        assert "?v=" in url
        assert client.get(url).status_code == 200, url


def test_design_pages_absent_in_production(make_client: Callable[..., TestClient]) -> None:
    prod = make_client(env=Env.PROD)
    assert prod.get("/_design").status_code == 404
    assert prod.get("/_design/catalog").status_code == 404


def test_staff_and_bridge_vhosts_do_not_serve_public_pages(make_client: Callable[..., TestClient]) -> None:
    for vhost in (Vhost.STAFF, Vhost.BRIDGEAPI):
        c = make_client(vhost=vhost)
        assert c.get("/_design").status_code == 404
        assert c.get("/request").status_code == 404
        assert c.get("/healthz").status_code == 200
    assert make_client(vhost=Vhost.BRIDGEAPI).get("/").status_code == 404
    home = make_client(vhost=Vhost.STAFF).get("/", follow_redirects=False)
    assert home.status_code == 303 and home.headers["location"].endswith("/login")
