"""Server-Sent Events for pages that wait for the bridge (SPEC D96, ARCHITECTURE § 12).

A stream is a read-only view of a state the page could also show: the route decides access
exactly as the page does, then ``stream`` re-reads the state every ``sse_interval`` seconds in
a short database session and sends it when it changed. State lives in MariaDB only (the
processes share no memory), so any process and any worker can serve any stream.

Events carry codes and counts, never patient data. A stream ends when the state is final,
after ``sse_lifetime`` seconds (the browser reconnects and the route authorises it again),
or when the client goes; ``sse_max_streams`` per process bounds the load.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

from fastapi import HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse

from airlock.config import PortalSettings

State = dict[str, Any]


class _Gate:
    """Open streams in this process (a route runs in a thread, the stream on the event loop)."""

    def __init__(self) -> None:
        self._lock, self.open = threading.Lock(), 0

    def enter(self, limit: int) -> bool:
        with self._lock:
            if self.open >= limit:
                return False
            self.open += 1
            return True

    def leave(self) -> None:
        with self._lock:
            self.open = max(0, self.open - 1)


GATE = _Gate()


def stream(request: Request, read_state: Callable[[], State | None]) -> StreamingResponse:
    """``read_state`` opens its own database session and returns the state, or None when the
    subject is gone. The state carries ``live: false`` once nothing more will change."""
    settings: PortalSettings = request.app.state.settings
    if not GATE.enter(settings.sse_max_streams):
        raise HTTPException(status_code=503, headers={"retry-after": "5"})

    async def events() -> AsyncIterator[str]:
        try:
            yield "retry: 3000\n\n"
            started = sent_at = time.monotonic()
            last, n = "", 0
            while True:
                state = await run_in_threadpool(read_state)
                if state is None:
                    return
                data = json.dumps(state, separators=(",", ":"), sort_keys=True)
                now = time.monotonic()
                if data != last:
                    last, n = data, n + 1
                    yield f"id: {n}\nevent: state\ndata: {data}\n\n"
                    sent_at = now
                elif now - sent_at >= settings.sse_keepalive:
                    yield ": keepalive\n\n"  # keeps proxies from closing an idle stream
                    sent_at = now
                if not state.get("live") or now - started >= settings.sse_lifetime:
                    return
                if await request.is_disconnected():
                    return
                await asyncio.sleep(settings.sse_interval)
        finally:
            GATE.leave()

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"cache-control": "no-store", "x-accel-buffering": "no"},
    )
