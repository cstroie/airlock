# Airlock Imaging Exchange — Operations

Status: draft v0.1, 2026-12-03 (M1). Completed into a full runbook in M9.
Applies to the portal host; the bridge host keeps only transient files and
local bookkeeping (ADR 0017).

---

## 1. Accounts on the portal host

| Unix user | Runs | MariaDB account | Rights (deploy/mariadb/accounts.sql) |
|---|---|---|---|
| `airlock-public` | `airlock-portal@public` | `airlock-public` | requester account; clinical tables read-only |
| `airlock-staff` | `airlock-portal@staff` | `airlock-staff` | grants, restrictions, holds; no role changes |
| `airlock-bridgeapi` | `airlock-portal@bridgeapi` | `airlock-bridgeapi` | catalogue and job queue |
| `airlock-admin` | `airlock-admin` CLI, housekeeping timer | `airlock-admin` | staff accounts and roles |
| `airlock-migrate` | `alembic upgrade` during deployment | `airlock-migrate` | schema owner |
| `airlock-backup` | backup timer | `airlock-backup` | read-only dump |

Authentication is `unix_socket`: no database passwords exist. Every web
account may only append to `audit_log`.

Connection URL, per environment file `/etc/airlock/portal-<vhost>.env`:

```
AIRLOCK_DATABASE_URL=mariadb+pymysql://airlock-public@localhost/airlock?unix_socket=/run/mysqld/mysqld.sock
```

`AIRLOCK_DATA_KEY` (staff vhost only) encrypts TOTP secrets. Generate once with
`airlock-admin generate-data-key`, keep a copy with the offline keys (SECURITY § 7).
Losing it means every staff member enrols the second factor again.

## 2. Deployment of a schema change

1. Backup now: `systemctl start airlock-backup`.
2. `sudo -u airlock-migrate env AIRLOCK_DATABASE_URL=… /opt/airlock/venv/bin/alembic -c /opt/airlock/alembic.ini upgrade head`
3. If the migration adds tables: `mariadb < deploy/mariadb/accounts.sql` (idempotent).
4. Restart the three portal instances.

## 3. Staff accounts

All changes are audited with the operating-system user as actor.

| Task | Command (as `airlock-admin`) |
|---|---|
| New account | `airlock-admin staff-create USER --name "Name" --role front_desk [--role …]` → one-time password, handed over in person |
| Change roles | `airlock-admin staff-roles USER --role …` (ends the user's sessions) |
| Lost phone | identity check in person → `airlock-admin staff-reset-totp USER` |
| Forgotten password | `airlock-admin staff-reset-password USER` |
| Leaver | `airlock-admin staff-disable USER` on the last working day |
| Review | `airlock-admin staff-list`; roles reviewed every 6 months (SECURITY § 4) |

Roles: `front_desk`, `verifier`, `radiology`, `release_officer`, `head`,
`provider_admin`, `auditor`, `admin` (SPEC § 3.2). `admin` sees no patient data.

## 4. Backups

Nightly at 02:17 (`airlock-backup.timer`) `deploy/scripts/backup-db.sh`:

- `mariadb-dump --single-transaction` (consistent, no locks), zstd, then
  encrypted with **age** to the backup public key
  `/etc/airlock/backup-recipient.txt`. The private key is offline with two
  custodians; the portal host cannot decrypt its own backups.
- Output: `/var/lib/airlock-backup/outgoing/airlock-<UTC>.sql.zst.age` plus
  `.sha256`; 7 days kept locally.
- The internal backup server **pulls** the directory (rsync over SSH with a
  forced read-only command; firewall: backup server → portal 22 only). The
  portal never connects inward (ADR 0002). Kept 30 days there.
- A failed dump leaves no file and fails the unit; monitoring alerts on a
  failed unit or on no new file for 26 h.

Point-in-time recovery (optional, RPO ≤ 15 min): enable the binary log
(`log_bin`, `binlog_format=ROW`, `expire_logs_days=8`) and ship binlogs with
the same pull. Not needed for go-live (RPO 24 h is accepted in ARCHITECTURE § 10).

Not backed up: packs, previews, upload staging (transient, reproducible).

## 5. Restore test (quarterly, and on staging before go-live)

On the staging host or the backup server, never on the production portal:

```
deploy/scripts/restore-test.sh /backups/airlock-<UTC>.sql.zst.age /secure/backup-key.txt
```

The script checks the checksum, decrypts, loads into `airlock_restore_test`,
prints the schema revision, **verifies the audit hash chain**, prints row
counts and drops the scratch database. Record date, file, duration and result
in the restore log; a failed run is an incident.

CI runs the same cycle on every push (`backup-restore` job).

## 6. Full recovery (portal host lost)

1. New VM per HARDWARE § 3; install per INSTALL (M9); restore `/etc/airlock`
   from the configuration backup; the data key from the offline copy.
2. `restore-test.sh` with `AIRLOCK_RESTORE_DB=airlock AIRLOCK_RESTORE_KEEP=1`.
3. `mariadb < deploy/mariadb/accounts.sql`; start the services.
4. `airlock-admin audit-verify`; the bridge re-syncs the catalogue; packs
   and previews are rebuilt on demand.

Target: one working day (ARCHITECTURE § 10).

## 7. Housekeeping

`airlock-housekeeping.timer` (hourly): purge expired sessions, verify the
audit chain. A broken chain fails the unit → alert → treat as a security
incident: preserve the database, do not "repair" rows.
