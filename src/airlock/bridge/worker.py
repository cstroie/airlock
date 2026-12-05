"""The bridge job loop: claim, run with a heartbeat, report (ARCHITECTURE § 4).

One job at a time per worker process. While a handler runs, a heartbeat thread extends
the lease; if the portal says the job is no longer ours, the result is discarded. A
crashed or killed bridge simply stops renewing, and the job becomes claimable again.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from airlock.bridge import progress
from airlock.bridge.api import BridgeApi, BridgeApiError
from airlock.bridge.handlers import catalog, eid, retrieval, search, uploads
from airlock.bridge.handlers.context import BridgeContext, PermanentError
from airlock.shared.bridge_protocol import JobOut, JobType

log = logging.getLogger("airlock.bridge.worker")

Handler = Callable[[BridgeContext, dict[str, Any]], dict[str, Any]]

HANDLERS: Mapping[JobType, Handler] = {
    JobType.CATALOG_REFRESH: catalog.refresh,
    JobType.CATALOG_RECONCILE: catalog.refresh,
    JobType.REPORT_FETCH: retrieval.report_fetch,
    JobType.PREVIEW_RENDER: retrieval.preview_render,
    JobType.PACK_BUILD: retrieval.pack_build,
    JobType.UPLOAD_IMPORT: uploads.upload_import,
    JobType.EID_MATCH: eid.eid_match,
    JobType.PATIENT_SEARCH: search.patient_search,
}


# Request builds process what the PACS returned, locally. A data error there (an element pydicom
# cannot take, a missing key) fails the same way on every attempt: fail at once, so the request
# reaches "failed" and staff and parent hear of it, instead of retrying for a quarter of an hour.
# Network and upstream errors (PacsError, HippoBridge, OSError) are not in this class: they retry.
LOCAL_BUILDS = frozenset({JobType.PREVIEW_RENDER, JobType.PACK_BUILD})
DATA_ERRORS = (ValueError, KeyError, TypeError, AttributeError)


def retryable(job_type: JobType, exc: Exception) -> bool:
    return not (job_type in LOCAL_BUILDS and isinstance(exc, DATA_ERRORS))


class Worker:
    def __init__(
        self,
        ctx: BridgeContext,
        handlers: Mapping[JobType, Handler] = HANDLERS,
        *,
        lease_seconds: int = 300,
        heartbeat_seconds: float = 60,
    ) -> None:
        self.ctx, self.handlers = ctx, handlers
        self.lease, self.beat = lease_seconds, heartbeat_seconds
        self.counts: dict[str, int] = {"done": 0, "failed": 0, "lost": 0}
        self.last_cycle: float = 0

    @property
    def api(self) -> BridgeApi:
        return self.ctx.api

    def run_once(self) -> int:
        """One poll: claim at most one job and process it. Returns the number processed."""
        jobs = self.api.claim(list(self.handlers), max_jobs=1, lease_seconds=self.lease)
        for job in jobs:
            self._process(job)
        self.last_cycle = time.time()
        self._write_metrics()
        return len(jobs)

    def run_forever(self, interval: float, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                busy = self.run_once()
            except Exception:  # the loop survives portal outages; systemd restarts on crash
                log.exception("poll failed")
                busy = 0
            if not busy:
                stop.wait(interval)

    def _process(self, job: JobOut) -> None:
        lost = threading.Event()
        done = threading.Event()

        def heartbeat() -> None:
            while not done.wait(self.beat):
                try:
                    if not self.api.heartbeat(job.id, lease_seconds=self.lease):
                        lost.set()
                        return
                except Exception:
                    log.warning("heartbeat failed for job %s", job.id, exc_info=True)

        beat = threading.Thread(target=heartbeat, name=f"heartbeat-{job.id}", daemon=True)
        beat.start()
        reporter = progress.Reporter(
            lambda stage, done, total, part, parts: self.api.progress(job.id, stage, done, total, part, parts)
        )
        try:
            with progress.reporting(reporter):
                result = self.handlers[job.type](self.ctx, dict(job.payload))
        except PermanentError as exc:
            message = f"permanent: {exc}"
            self._finish(job, lost, lambda: self.api.fail(job.id, message, retryable=False), "failed")
        except Exception as exc:
            log.warning("job %s (%s) failed: %s", job.id, job.type, exc)
            again = retryable(job.type, exc)
            message = f"{type(exc).__name__}: {exc}" if again else f"permanent: {type(exc).__name__}: {exc}"
            self._finish(job, lost, lambda: self.api.fail(job.id, message, retryable=again), "failed")
        else:
            self._finish(job, lost, lambda: self.api.complete(job.id, result), "done")
        finally:
            done.set()
            beat.join(timeout=5)

    def _finish(self, job: JobOut, lost: threading.Event, report: Callable[[], bool], outcome: str) -> None:
        if lost.is_set() or not report():
            log.warning("job %s lease lost; result discarded", job.id)
            self.counts["lost"] += 1
            return
        self.counts[outcome] += 1

    def _write_metrics(self) -> None:
        path: Path | None = self.ctx.settings.metrics_textfile
        if path is None:
            return
        try:
            portal = self.api.metrics()
        except BridgeApiError:
            portal = ""
        lines = [
            portal.rstrip("\n"),
            "# HELP airlock_bridge_jobs_total Jobs processed by this bridge since start.",
            "# TYPE airlock_bridge_jobs_total counter",
        ]
        lines += [f'airlock_bridge_jobs_total{{outcome="{k}"}} {v}' for k, v in sorted(self.counts.items())]
        lines += [
            "# HELP airlock_bridge_last_cycle_timestamp_seconds Last successful poll.",
            "# TYPE airlock_bridge_last_cycle_timestamp_seconds gauge",
            f"airlock_bridge_last_cycle_timestamp_seconds {self.last_cycle:.0f}",
        ]
        tmp = path.with_suffix(".tmp")
        tmp.write_text("\n".join(line for line in lines if line) + "\n")
        os.replace(tmp, path)  # atomic for the node_exporter textfile collector
