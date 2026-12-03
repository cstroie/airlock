#!/usr/bin/env python3
"""Load test for the staging portal (M10, docs/STAGING.md § 5). Never against production.

Sends GET requests from ``--workers`` concurrent clients for ``--seconds`` and reports
throughput, latency percentiles and status codes per path. Paths are weighted by repeating
them. Anonymous pages by default; for signed-in pages pass a session cookie copied from a
browser on staging (``--cookie name=value``). 429 answers are counted, not retried: they
show the rate limits working (SECURITY § 3).

    deploy/scripts/load-test.py https://staging.example --workers 20 --seconds 60
    deploy/scripts/load-test.py https://staging.example --path /visits --cookie airlock_s=…
    deploy/scripts/load-test.py https://staging.example --max-p95 0.5 --max-errors 0  # gate

Exit status 1 when a ``--max-*`` threshold is exceeded. Needs only httpx.
"""

from __future__ import annotations

import argparse
import statistics
import sys
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

DEFAULT_PATHS = ("/", "/", "/login", "/healthz", "/static/css/airlock.css")


@dataclass
class Results:
    latencies: dict[str, list[float]] = field(default_factory=lambda: defaultdict(list))
    statuses: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, path: str, status: str, seconds: float) -> None:
        with self.lock:
            self.latencies[path].append(seconds)
            self.statuses[path][status] += 1


def _worker(
    base: str,
    paths: Sequence[str],
    deadline: float,
    results: Results,
    cookies: dict[str, str],
    verify: bool,
    n: int,
) -> None:
    with httpx.Client(
        base_url=base, cookies=cookies, verify=verify, timeout=30, follow_redirects=False, http2=False
    ) as client:
        i = n
        while time.monotonic() < deadline:
            path = paths[i % len(paths)]
            i += 1
            start = time.perf_counter()
            try:
                r = client.get(path)
                r.read()
                status = str(r.status_code)
            except httpx.HTTPError as exc:
                status = type(exc).__name__
            results.add(path, status, time.perf_counter() - start)


def _pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))] if ordered else 0.0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("base", help="https://host of the staging public or staff site")
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--seconds", type=float, default=30)
    parser.add_argument("--path", action="append", help="repeatable; default: public pages")
    parser.add_argument("--cookie", action="append", default=[], help="name=value; repeatable")
    parser.add_argument("--insecure", action="store_true", help="do not verify TLS (self-signed staging)")
    parser.add_argument("--max-p95", type=float, help="seconds; fail above")
    parser.add_argument("--max-errors", type=int, help="5xx and transport errors; fail above")
    args = parser.parse_args(argv)

    host = urlsplit(args.base).hostname or ""
    if not args.base.startswith(("https://", "http://")) or not host:
        parser.error("base must be an http(s) URL")
    paths = args.path or list(DEFAULT_PATHS)
    cookies = dict(c.split("=", 1) for c in args.cookie)
    results = Results()
    deadline = time.monotonic() + args.seconds
    threads = [
        threading.Thread(
            target=_worker,
            args=(args.base, paths, deadline, results, cookies, not args.insecure, n),
            daemon=True,
        )
        for n in range(args.workers)
    ]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - started

    every = [x for v in results.latencies.values() for x in v]
    errors = sum(
        n for c in results.statuses.values() for s, n in c.items() if not s.isdigit() or s.startswith("5")
    )
    print(f"{len(every)} requests in {elapsed:.1f} s, {len(every) / elapsed:.1f}/s, {args.workers} workers")
    print(f"{'path':<32} {'n':>7} {'p50 ms':>8} {'p95 ms':>8} {'p99 ms':>8}  statuses")
    for path in sorted(results.latencies):
        lat = results.latencies[path]
        codes = " ".join(f"{s}:{n}" for s, n in sorted(results.statuses[path].items()))
        print(
            f"{path[:32]:<32} {len(lat):>7} {1000 * statistics.median(lat):>8.0f} "
            f"{1000 * _pct(lat, 0.95):>8.0f} {1000 * _pct(lat, 0.99):>8.0f}  {codes}"
        )
    p95 = _pct(every, 0.95)
    print(f"overall p95 {1000 * p95:.0f} ms, errors {errors}")
    failed = False
    if args.max_p95 is not None and p95 > args.max_p95:
        print(f"FAIL p95 {p95:.3f} s > {args.max_p95} s")
        failed = True
    if args.max_errors is not None and errors > args.max_errors:
        print(f"FAIL {errors} errors > {args.max_errors}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
