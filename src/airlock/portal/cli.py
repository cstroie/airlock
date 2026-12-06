"""Administration commands for the portal host (``airlock-admin``).

Run as the ``airlock-admin`` Unix user with the migration database account: staff
accounts are managed here, not through the web (SECURITY § 4: no self-service admin).
Every change is written to the audit log with the operating-system user as actor.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from collections.abc import Sequence
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from airlock.config import PortalSettings, portal_settings
from airlock.portal import audit
from airlock.portal.crypto import generate_data_key, generate_document_keypair
from airlock.portal.models import Role, Staff
from airlock.portal.services import staff_accounts
from airlock.portal.services.errors import RuleViolation
from airlock.portal.sessions import purge_expired
from airlock.shared.db import make_engine, make_sessionmaker


def _actor() -> str:
    return "cli:" + getpass.getuser()


def _roles(values: Sequence[str]) -> list[Role]:
    try:
        return [Role(v) for v in values]
    except ValueError as exc:
        raise SystemExit(f"unknown role; choose from: {', '.join(r.value for r in Role)}") from exc


def _staff(db: Session, username: str) -> Staff:
    staff = staff_accounts.by_username(db, username)
    if staff is None:
        raise SystemExit(f"no staff account {username!r}")
    return staff


def _end_sessions(db: Session, staff: Staff) -> None:
    from airlock.portal.models import WebSession

    for ws in db.scalars(
        select(WebSession).where(WebSession.kind == "staff", WebSession.subject_id == staff.id)
    ):
        db.delete(ws)


def cmd_staff_create(db: Session, args: argparse.Namespace) -> int:
    try:
        staff, temporary = staff_accounts.create(
            db, username=args.username, display_name=args.name, roles=_roles(args.role), actor=_actor()
        )
    except RuleViolation as exc:
        print(exc.code, file=sys.stderr)
        return 1
    print(f"created {staff.username}; one-time password (hand over in person): {temporary}")
    return 0


def cmd_staff_roles(db: Session, args: argparse.Namespace) -> int:
    staff = _staff(db, args.username)
    staff_accounts.set_roles(db, staff, _roles(args.role), actor=_actor())
    _end_sessions(db, staff)  # new permissions apply from the next login
    print(f"{staff.username}: {', '.join(sorted(staff.role_set)) or '(none)'}")
    return 0


def cmd_staff_reset_totp(db: Session, args: argparse.Namespace) -> int:
    staff = _staff(db, args.username)
    from airlock.portal.services import passkeys

    staff_accounts.reset_totp(db, staff, actor=_actor())
    removed = passkeys.remove_all(db, "staff", staff.id)
    _end_sessions(db, staff)
    print(
        f"{staff.username}: second factor cleared ({removed} security keys removed); enrolment at next login"
    )
    return 0


def cmd_staff_reset_password(db: Session, args: argparse.Namespace) -> int:
    staff = _staff(db, args.username)
    temporary = staff_accounts.reset_password(db, staff, actor=_actor())
    _end_sessions(db, staff)
    print(f"{staff.username}: one-time password (hand over in person): {temporary}")
    return 0


def cmd_staff_disable(db: Session, args: argparse.Namespace) -> int:
    staff = _staff(db, args.username)
    staff_accounts.set_active(db, staff, False, actor=_actor())
    _end_sessions(db, staff)
    print(f"{staff.username}: disabled")
    return 0


def cmd_staff_enable(db: Session, args: argparse.Namespace) -> int:
    staff = _staff(db, args.username)
    staff_accounts.set_active(db, staff, True, actor=_actor())
    print(f"{staff.username}: enabled")
    return 0


def cmd_staff_list(db: Session, _args: argparse.Namespace) -> int:
    for s in db.scalars(select(Staff).order_by(Staff.username)):
        state = "active" if s.active else "disabled"
        factor = "totp" if s.totp_secret_enc else "no-2fa"
        print(f"{s.username:<24} {state:<9} {factor:<7} {','.join(sorted(s.role_set))}")
    return 0


def cmd_audit_verify(db: Session, _args: argparse.Namespace) -> int:
    result = audit.verify(db)
    if result.ok:
        print(f"audit chain intact: {result.checked} entries")
        return 0
    print(f"audit chain BROKEN at id {result.bad_id}: {result.problem}", file=sys.stderr)
    return 2


def cmd_purge_sessions(db: Session, _args: argparse.Namespace) -> int:
    from datetime import timedelta

    from sqlalchemy import delete

    from airlock.portal.models import BridgeNonce, Notification, NotificationStatus
    from airlock.portal.services import eid, otp, passkeys, patient_search
    from airlock.shared.db import utcnow

    now = utcnow()
    flows = eid.purge(db)
    searches = patient_search.purge(db)
    challenges = passkeys.purge(db)
    nonces = db.execute(delete(BridgeNonce).where(BridgeNonce.seen_at < now - timedelta(minutes=10)))
    codes = otp.purge(db, now - timedelta(days=1))
    # Delivered or abandoned messages: kept 30 days for support questions, then removed.
    # Their parameters (codes, links) were already wiped at delivery.
    old = db.execute(
        delete(Notification).where(
            Notification.status != NotificationStatus.QUEUED,
            Notification.created_at < now - timedelta(days=30),
        )
    )
    print(
        f"purged {purge_expired(db)} expired sessions, {int(nonces.rowcount)} bridge nonces, "  # type: ignore[attr-defined]
        f"{codes} SMS codes, {int(old.rowcount)} old notifications, {flows} eID flows, "  # type: ignore[attr-defined]
        f"{challenges} key challenges, {searches} patient searches"
    )
    return 0


def cmd_indicators(db: Session, args: argparse.Namespace) -> int:
    """Monthly indicators as CSV (KPI.md): the previous month unless --month is given."""
    from airlock.config import portal_settings
    from airlock.portal.services import indicators
    from airlock.shared.db import utcnow

    tz = portal_settings().timezone
    try:
        month = (
            indicators.Month.parse(args.month)
            if args.month
            else indicators.Month.containing(utcnow(), tz).previous()
        )
    except ValueError:
        print("--month must be YYYY-MM", file=sys.stderr)
        return 2
    print("\n".join(indicators.csv_lines(month, indicators.compute(db, month, tz))))
    return 0


def cmd_schedule_reconcile(db: Session, _args: argparse.Namespace) -> int:
    """Nightly: one catalog.reconcile job per patient with an active grant (SPEC § 11)."""
    from airlock.portal.services.catalog import patient_keys_with_open_grants
    from airlock.portal.services.jobs_portal import enqueue_once
    from airlock.shared.bridge_protocol import JobType

    created = 0
    for key in patient_keys_with_open_grants(db):
        _job, new = enqueue_once(db, JobType.CATALOG_RECONCILE, {"hospital_key": key})
        created += new
    print(f"scheduled {created} reconcile jobs")
    return 0


def _settings(db: Session) -> PortalSettings:
    """Environment settings with the parameters changed in the portal (SPEC D98)."""
    from airlock.portal.services import app_settings

    return app_settings.effective(portal_settings(), app_settings.overrides(db))


def cmd_purge_files(db: Session, _args: argparse.Namespace) -> int:
    """Expired or used-up packs and previews, closed requests' files, stale uploads (SPEC § 13)."""
    from airlock.portal.services.housekeeping import purge_files
    from airlock.portal.services.uploads import purge as purge_uploads

    settings = _settings(db)
    out = purge_files(db, settings)
    up = purge_uploads(db, settings)
    print(
        f"purged {out.packs} packs, {out.previews} previews, {out.staging} partial uploads; "
        f"{out.expired_requests} requests expired; uploads: {up['abandoned']} abandoned, "
        f"{up['files']} staged sets deleted"
    )
    return 0


def cmd_scan_uploads(db: Session, _args: argparse.Namespace) -> int:
    """Submitted uploads through ClamAV and the archive limits; clean ones go to the bridge."""
    from airlock.portal.services import uploads

    settings = _settings(db)
    counts = uploads.scan_pending(db, settings, uploads.box_for(settings), uploads.scanner_for(settings))
    print(" ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "nothing to scan")
    return 0


def cmd_lang_template(_db: Session | None, args: argparse.Namespace) -> int:
    from airlock.portal import langtools

    text = langtools.template(args.lang)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


def cmd_lang_check(_db: Session | None, args: argparse.Namespace) -> int:
    from airlock.portal import langtools

    reports = [langtools.check(c) for c in args.code] if args.code else langtools.check_all()
    failed = 0
    for r in reports:
        print(
            f"{r.code}: {r.translated}/{r.total} ({r.percent}%)"
            + ("" if r.ok else f", {len(r.errors)} problem(s)")
        )
        for e in r.errors[:50]:
            print(f"  - {e}")
        failed += not r.ok
    return 2 if failed else 0


def cmd_deadline_digest(db: Session, _args: argparse.Namespace) -> int:
    """Daily counts of open, due-soon and overdue requests to radiology; overdue to the head."""
    from airlock.portal.services.housekeeping import queue_digest

    d = queue_digest(db, _settings(db))
    print(
        f"open {d.open}, pending {d.pending}, failed {d.failed}, due soon {d.due_soon}, overdue {d.overdue}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="airlock-admin", description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("staff-create", help="new staff account with a one-time password")
    p.add_argument("username")
    p.add_argument("--name", required=True, help="display name")
    p.add_argument("--role", action="append", required=True, help="repeat for several roles")
    p.set_defaults(func=cmd_staff_create)

    p = sub.add_parser("staff-roles", help="replace the roles of an account")
    p.add_argument("username")
    p.add_argument("--role", action="append", default=[])
    p.set_defaults(func=cmd_staff_roles)

    for name, func, text in (
        ("staff-reset-totp", cmd_staff_reset_totp, "clear the second factor (after an identity check)"),
        ("staff-reset-password", cmd_staff_reset_password, "issue a new one-time password"),
        ("staff-disable", cmd_staff_disable, "disable an account and end its sessions"),
        ("staff-enable", cmd_staff_enable, "re-enable an account"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("username")
        p.set_defaults(func=func)

    sub.add_parser("staff-list", help="list accounts").set_defaults(func=cmd_staff_list)
    sub.add_parser("audit-verify", help="verify the audit hash chain; exit 2 if broken").set_defaults(
        func=cmd_audit_verify
    )
    sub.add_parser("purge-sessions", help="delete expired sessions (timer)").set_defaults(
        func=cmd_purge_sessions
    )
    sub.add_parser("purge-files", help="delete expired packs and previews (timer)").set_defaults(
        func=cmd_purge_files
    )
    sub.add_parser("scan-uploads", help="scan submitted uploads (timer)").set_defaults(func=cmd_scan_uploads)
    sub.add_parser("deadline-digest", help="queue the daily request-deadline digest (timer)").set_defaults(
        func=cmd_deadline_digest
    )
    p = sub.add_parser("lang-template", help="write the translation template (all keys, English reference)")
    p.add_argument("--lang", help="keep this pack's existing translations (two-letter code)")
    p.add_argument("--out", help="file to write (default: standard output)")
    p.set_defaults(func=cmd_lang_template, nodb=True)
    p = sub.add_parser("lang-check", help="validate language packs; exit 2 on a problem (CI)")
    p.add_argument("code", nargs="*", help="pack codes (default: every pack)")
    p.set_defaults(func=cmd_lang_check, nodb=True)

    p = sub.add_parser("indicators", help="monthly management indicators as CSV (KPI.md)")
    p.add_argument("--month", help="YYYY-MM; default: the previous month")
    p.set_defaults(func=cmd_indicators)
    sub.add_parser("schedule-reconcile", help="queue the nightly catalogue reconcile (timer)").set_defaults(
        func=cmd_schedule_reconcile
    )
    p = sub.add_parser("preflight", help="check this process's configuration before enabling it")
    p.add_argument("--role", required=True, choices=("public", "staff", "bridgeapi", "admin", "notify"))
    p.set_defaults(func=None, key="preflight")
    sub.add_parser("generate-bridge-key", help="print a new bridge HMAC key (base64)").set_defaults(
        func=None, key="bridge"
    )
    sub.add_parser("generate-data-key", help="print a new AIRLOCK_DATA_KEY").set_defaults(func=None)
    sub.add_parser("generate-ticket-key", help="print a new AIRLOCK_TICKET_KEY").set_defaults(func=None)
    sub.add_parser(
        "generate-document-keys", help="print a new identity-document key pair (method R)"
    ).set_defaults(func=None, key="document")
    return parser


def main(argv: Sequence[str] | None = None, *, database_url: str | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.func is None:  # key generation and preflight: no transaction
        if getattr(args, "key", None) == "preflight":
            from airlock.portal import preflight

            return preflight.main(args.role)
        if getattr(args, "key", None) == "document":
            private, public = generate_document_keypair()
            print(f"AIRLOCK_DOCUMENT_PRIVATE_KEY={private}  # staff vhost only")
            print(f"AIRLOCK_DOCUMENT_PUBLIC_KEY={public}  # public vhost")
            return 0
        print(generate_data_key())  # 32 random bytes, base64: same format for both keys
        return 0
    if getattr(args, "nodb", False):  # translator tools need no database
        rc: int = args.func(None, args)
        return rc
    url = database_url or portal_settings().database_url.get_secret_value()
    engine = make_engine(url)
    try:
        with make_sessionmaker(engine).begin() as db:
            code: int = args.func(db, args)
            if code != 0:
                db.rollback()
            return code
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
