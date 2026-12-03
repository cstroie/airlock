# ADR 0017 — MariaDB for the portal, SQLite for bridge-local state

- Status: accepted
- Date: 2026-12-03

## Context

v0.2 named PostgreSQL by default; nothing in the design depends on it. The
hospital prefers MariaDB, and SQLite where the data is small. The portal
data is small (metadata only; images live on disk): well under 1 GB for
years. But the portal database is used by several processes running as
different Unix users (three virtual hosts, the portal worker, timers).

## Decision

- **Portal: MariaDB** (Debian 13 package, 11.8 LTS), InnoDB, `utf8mb4`,
  `READ COMMITTED` isolation.
  - One database account per process. The public account has no rights on
    staff-only tables. The audit table is INSERT-only for every application
    account; only the `auditor` export account reads it.
  - Job queue claims use `SELECT … FOR UPDATE SKIP LOCKED` (MariaDB ≥ 10.6).
  - Backups: `mariadb-dump --single-transaction`, plus the binary log for
    point-in-time recovery (ARCHITECTURE § 10).
  - Encryption at rest: LUKS volume (ADR 0010); InnoDB tablespace encryption
    optional.
- **Bridge: SQLite** for its own bookkeeping (import journal, sync cursors).
  One process, one user, internal host.
- Driver: PyMySQL (pure Python; no build dependencies). Models stay portable
  (SQLAlchemy, no vendor types); timestamps stored as UTC. CI runs the
  database tests against MariaDB, locally they also run on SQLite.

## Alternatives

- **SQLite for the portal**: small enough, but all processes would share one
  writable file. That means no per-account rights, a single writer, and the
  file and its directory writable by the public process.
- **PostgreSQL**: equally suitable; not preferred by the hospital.

## Consequences

- No transactional DDL in MariaDB: each Alembic migration is small and
  reversible, run with a backup taken just before.
- No partial indexes or array types: arrays in the data model
  (ARCHITECTURE § 5) become join tables or JSON columns.
