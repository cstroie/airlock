"""Bridge entry point (internal network).

    python -m airlock.bridge run [--once]     job loop over the bridge API
    python -m airlock.bridge echo             C-ECHO the PACS
    python -m airlock.bridge find --patient-id P0048213
    python -m airlock.bridge get 1.2.840… --dest /tmp/study
    python -m airlock.bridge hippo --patient 421000000000001

``echo``, ``find`` and ``get`` are diagnostics for the PACS registration (ROADMAP O3).
They print identifiers to the terminal: use them on test patients. ``hippo`` checks the
HippoBridge link and the study-to-request matching (SPEC D90-D92) for one patient; it prints
no name or CNP, only dates, modalities, request ids and statuses.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from pathlib import Path

from airlock.bridge import hippo
from airlock.bridge.dicom.pacs import PacsClient, PacsError
from airlock.bridge.handlers.context import BridgeContext
from airlock.config import BridgeSettings, bridge_settings

log = logging.getLogger("airlock.bridge")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="airlock-bridge")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="process jobs from the portal")
    run.add_argument("--once", action="store_true", help="one poll cycle, then exit")

    sub.add_parser("echo", help="C-ECHO the configured PACS")

    find = sub.add_parser("find", help="C-FIND studies (study root)")
    find.add_argument("--patient-id")
    find.add_argument("--accession")
    find.add_argument("--study-uid")
    find.add_argument("--date", help="YYYYMMDD or YYYYMMDD-YYYYMMDD")

    get = sub.add_parser("get", help="C-GET one study into a directory")
    get.add_argument("study_uid")
    get.add_argument("--dest", type=Path, required=True)

    hippo_cmd = sub.add_parser("hippo", help="HippoBridge requests and PACS matching for one patient")
    hippo_cmd.add_argument("--patient", required=True, help="Hipocrate patient id (hospital key)")

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    settings = bridge_settings()
    pacs = PacsClient(settings.pacs)

    try:
        match args.command:
            case "echo":
                pacs.echo()
                print(f"C-ECHO ok: {settings.pacs.called_aet}@{settings.pacs.host}:{settings.pacs.port}")
            case "find":
                hits = pacs.find_studies(
                    patient_id=args.patient_id,
                    accession=args.accession,
                    study_uid=args.study_uid,
                    study_date=args.date,
                )
                for h in hits:
                    print(
                        f"{h.study_date} {'/'.join(h.modalities):8} {h.accession:16} "
                        f"{h.series or '?':>3} ser {h.instances or '?':>5} img  "
                        f"{h.description}  {h.study_uid}"
                    )
                print(f"{len(hits)} studies")
            case "get":
                result = pacs.get_study(args.study_uid, args.dest)
                print(
                    f"received {len(result.files)}; completed {result.completed}, failed {result.failed}, "
                    f"warning {result.warning}, refused {result.refused}; complete={result.complete}"
                )
                return 0 if result.complete else 2
            case "hippo":
                return _hippo(settings, pacs, args.patient)
            case "run":
                return _run(settings, pacs, once=args.once)
    except (PacsError, hippo.HippoError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def _hippo(settings: BridgeSettings, pacs: PacsClient, key: str) -> int:
    from datetime import date

    client = hippo.HippoClient(hippo.http_client(settings.hippo), settings.hippo)
    info = client.patient(key)
    if info is None:
        print("patient not found in HippoBridge")
        return 1
    print(
        f"patient found; CNP {'known' if info.cnp else 'unknown'}; PACS files it under the "
        f"{'CNP' if info.cnp else 'hospital key'}"
    )
    exams = client.exams(info)
    for e in exams:
        when = e.performed.isoformat(" ", "minutes") if e.performed else "-"
        reading = "unreadable" if e.toggles is None else "ok"
        print(
            f"  request {e.request_id} {e.kind:6} ordered {e.ordered} performed {when:16} "
            f"report {e.report_status:11} completed {'yes' if e.done else 'no':3} cerere {reading}"
        )
    dated = []
    for h in pacs.find_studies(patient_id=info.pacs_id):
        day = h.study_date
        try:
            dated.append((h, date(int(day[:4]), int(day[4:6]), int(day[6:8]))))
        except ValueError:
            print(f"  study {day or '?'}: no valid date")
    matched = hippo.match_studies(exams, [(h.study_uid, d, h.modalities) for h, d in dated])
    for h, study_date in dated:
        m = matched.get(h.study_uid)
        target = f"request {m.request_id}, report {m.report_status}" if m else "no request"
        print(f"  study {study_date} {'/'.join(h.modalities):8} -> {target}")
    return 0


def build_context(settings: BridgeSettings, pacs: PacsClient) -> BridgeContext:
    from airlock.bridge import api
    from airlock.bridge.state import BridgeState

    return BridgeContext(
        settings=settings,
        api=api.BridgeApi(api.http_client(settings), settings.worker_name),
        pacs=pacs,
        hippo=hippo.HippoClient(hippo.http_client(settings.hippo), settings.hippo),
        state=BridgeState.open(settings.state_db),
    )


def _run(settings: BridgeSettings, pacs: PacsClient, *, once: bool) -> int:
    from airlock.bridge.worker import Worker

    worker = Worker(build_context(settings, pacs))
    if once:
        n = worker.run_once()
        log.info("processed %d job(s)", n)
        return 0
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    log.info("bridge %s polling %s", settings.worker_name, settings.portal_url)
    worker.run_forever(settings.poll_interval, stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
