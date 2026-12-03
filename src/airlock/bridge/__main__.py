"""Bridge entry point (internal network).

    python -m airlock.bridge run [--once]     job loop (bridge API client: M2)
    python -m airlock.bridge echo             C-ECHO the PACS
    python -m airlock.bridge find --patient-id P0048213
    python -m airlock.bridge get 1.2.840… --dest /tmp/study

``echo``, ``find`` and ``get`` are diagnostics for the PACS registration (ROADMAP O3).
They print identifiers to the terminal: use them on test patients.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

from airlock.bridge.dicom.pacs import PacsClient, PacsError
from airlock.config import bridge_settings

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
            case "run":
                return _run(once=args.once, interval=settings.poll_interval)
    except (PacsError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def _run(*, once: bool, interval: float) -> int:
    # M2: claim jobs over the bridge API (mTLS + HMAC) and dispatch to handlers:
    # catalog.refresh, catalog.reconcile, preview.render, pack.build, report.fetch,
    # upload.import, ticket.resolve.
    log.info("bridge started; bridge API client not implemented yet (ROADMAP M2)")
    while not once:
        time.sleep(interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())
