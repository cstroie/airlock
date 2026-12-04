"""``python -m airlock.staging {roster,hippo,pacs}`` (docs/STAGING.md)."""

from __future__ import annotations

import argparse
import contextlib
import csv
import logging
import os
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from airlock.staging.synthetic import roster


def _roster_args(p: argparse.ArgumentParser) -> None:
    # Every process that uses the roster must agree: the services read these from
    # /etc/airlock/staging.env. The anchor date fixes ages and study dates; without one
    # the roster would shift every day.
    env = os.environ.get
    p.add_argument("--count", type=int, default=int(env("AIRLOCK_STAGING_COUNT", "24")))
    p.add_argument("--seed", type=int, default=int(env("AIRLOCK_STAGING_SEED", "1")))
    anchor = env("AIRLOCK_STAGING_ANCHOR")
    p.add_argument(
        "--today",
        type=date.fromisoformat,
        default=date.fromisoformat(anchor) if anchor else None,
        help="anchor date YYYY-MM-DD (AIRLOCK_STAGING_ANCHOR); default: today",
    )


def cmd_roster(args: argparse.Namespace) -> int:
    """The testers' sheet: who exists, who may ask for what, which studies are there."""
    today = args.today or date.today()
    out = csv.writer(sys.stdout)
    out.writerow(
        [
            "hospital_key",
            "patient",
            "birth",
            "age",
            "sex",
            "cnp",
            "parent",
            "relation",
            "parent_phone",
            "accession",
            "request_id",
            "study_date",
            "modality",
            "description",
            "report",
            "order_done",
        ]
    )
    for p in roster(args.count, seed=args.seed, today=today):
        parent = p.parent
        for s in p.studies:
            out.writerow(
                [
                    p.key,
                    p.display,
                    p.birth.isoformat(),
                    p.age(today),
                    p.sex,
                    p.cnp,
                    f"{parent.given} {parent.family}" if parent else "",
                    parent.relation if parent else "",
                    parent.phone if parent else "",
                    s.accession,
                    s.request_id,
                    s.when.isoformat(),
                    s.modality,
                    s.description,
                    s.report,
                    "yes" if s.order_done else "no",
                ]
            )
    return 0


def cmd_hippo(args: argparse.Namespace) -> int:
    from airlock.staging.fhir import FhirStore, make_server

    password = os.environ.get("AIRLOCK_STAGING_HIPPO_PASSWORD", "")
    store = FhirStore(roster(args.count, seed=args.seed, today=args.today))
    server = make_server(store, host=args.host, port=args.port, password=password)
    logging.getLogger("airlock").info(
        "HippoBridge stand-in on http://%s:%d/fhir, %d patients, password %s",
        args.host,
        args.port,
        len(store.patients),
        "required" if password else "not required",
    )
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return 0


def cmd_pacs(args: argparse.Namespace) -> int:
    from airlock.staging.pacs import PacsStandIn

    pacs = PacsStandIn(
        roster(args.count, seed=args.seed, today=args.today), ae_title=args.aet, store_dir=args.store_dir
    )
    logging.getLogger("airlock").info(
        "PACS stand-in %s on %s:%d, %d instances", args.aet, args.host, args.port, len(pacs.instances)
    )
    pacs.start(args.host, args.port, block=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m airlock.staging", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("roster", help="print the synthetic patients and studies as CSV")
    _roster_args(p)
    p.set_defaults(func=cmd_roster)
    p = sub.add_parser("hippo", help="serve the HippoBridge stand-in (FHIR R4 over HTTP)")
    _roster_args(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8090)
    p.set_defaults(func=cmd_hippo)
    p = sub.add_parser("pacs", help="serve the PACS stand-in (needs the bridge extra)")
    _roster_args(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=11112)
    p.add_argument("--aet", default="STAGINGPACS")
    p.add_argument("--store-dir", type=Path, help="also write imported instances here")
    p.set_defaults(func=cmd_pacs)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
