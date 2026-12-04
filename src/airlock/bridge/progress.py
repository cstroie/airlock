"""Progress reports from inside a job handler (SPEC D96).

The worker installs a ``Reporter`` for the job it runs; handlers call ``report`` without
knowing the job or the portal. Reports are best effort: a failed or refused report never
fails the job, and they are rate limited so a fast loop (one call per DICOM instance) costs
at most one request a second, except when the stage changes.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from airlock.shared.bridge_protocol import Stage

log = logging.getLogger("airlock.bridge.progress")

MIN_INTERVAL = 1.0

Send = Callable[[Stage, int | None, int | None, int | None, int | None], bool]


class Reporter:
    def __init__(
        self, send: Send, *, interval: float = MIN_INTERVAL, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._send, self._interval, self._clock = send, interval, clock
        self._stage: Stage | None = None
        self._at = float("-inf")
        self.lost = False

    def report(
        self,
        stage: Stage,
        done: int | None = None,
        total: int | None = None,
        part: int | None = None,
        parts: int | None = None,
    ) -> None:
        now = self._clock()
        finished = total is not None and done is not None and done >= total
        if stage == self._stage and not finished and now - self._at < self._interval:
            return
        self._stage, self._at = stage, now
        try:
            if not self._send(stage, done, total, part, parts):
                self.lost = True
        except Exception:  # a progress report must never fail the job
            log.debug("progress report failed", exc_info=True)


_current: ContextVar[Reporter | None] = ContextVar("airlock_progress", default=None)


@contextmanager
def reporting(reporter: Reporter) -> Iterator[None]:
    token = _current.set(reporter)
    try:
        yield
    finally:
        _current.reset(token)


def report(
    stage: Stage,
    done: int | None = None,
    total: int | None = None,
    part: int | None = None,
    parts: int | None = None,
) -> None:
    """Tell the people waiting what the running job does now. A no-op outside a job."""
    reporter = _current.get()
    if reporter is not None:
        reporter.report(stage, done, total, part, parts)
