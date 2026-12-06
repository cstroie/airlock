"""Chooses the request locale; remembers an explicit ``?lang=`` choice in a cookie."""

from __future__ import annotations

from http.cookies import SimpleCookie
from urllib.parse import parse_qs

from fastapi import FastAPI
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from airlock.portal import languages
from airlock.portal.i18n import LOCALE_COOKIE, negotiate

ONE_YEAR = 365 * 24 * 3600


class LocaleMiddleware:
    def __init__(self, app: ASGIApp, *, secure_cookie: bool, fastapi: FastAPI | None = None) -> None:
        self.app = app
        self.fastapi = fastapi
        self.secure_cookie = secure_cookie

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        query = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        query_lang = (query.get("lang") or [None])[0]
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        cookies = SimpleCookie()
        try:
            cookies.load(headers.get("cookie", ""))
        except Exception:  # malformed client cookies are ignored, not fatal
            cookies = SimpleCookie()
        cookie_lang = cookies[LOCALE_COOKIE].value if LOCALE_COOKIE in cookies else None

        settings = getattr(self.fastapi.state, "settings", None) if self.fastapi is not None else None
        active = languages.active_of(getattr(settings, "languages_active", languages.default_active()))
        default = getattr(settings, "language_default", languages.SOURCE)
        locale = negotiate(query_lang, cookie_lang, headers.get("accept-language"), active, default)
        languages.active_languages.set(active)
        languages.default_language.set(default if default in active else languages.SOURCE)
        scope.setdefault("state", {})["locale"] = locale
        remember = query_lang in active and query_lang != cookie_lang

        async def send_with_cookie(message: Message) -> None:
            if remember and message["type"] == "http.response.start":
                attrs = f"{LOCALE_COOKIE}={locale}; Path=/; Max-Age={ONE_YEAR}; SameSite=Lax; HttpOnly"
                if self.secure_cookie:
                    attrs += "; Secure"
                message.setdefault("headers", []).append((b"set-cookie", attrs.encode()))
            await send(message)

        await self.app(scope, receive, send_with_cookie)
