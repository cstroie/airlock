# Airlock Imaging Exchange

Hospital service for **releasing imaging studies** to patients and the
parents of minor patients, and for **receiving DICOM studies** performed
elsewhere, from patients and external providers.

Status: **feature-complete for go-live review (M1–M8)**; M9 hardening in progress.

## Documents

| Document | Content |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | Specification: actors, identity and grants, flows, retention, decision log, open questions |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Milestones, pilots, hospital prerequisites |
| [docs/SECURITY.md](docs/SECURITY.md) | Threats, abuse and flood protection, authentication, keys, incident response |
| [docs/INSTALL.md](docs/INSTALL.md) | Installation of the portal and bridge hosts, acceptance checks |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Runbook: accounts, backups, restore, keys and rotation, queues, incidents |
| [docs/HARDWARE.md](docs/HARDWARE.md) | Hosting options (two VMs / one server), server and front-desk hardware |
| [docs/KPI.md](docs/KPI.md) | Indicators for management |
| [docs/DESIGN.md](docs/DESIGN.md) | Visual design system and page prototypes (`/_design` in dev) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Zones, components, bridge API, jobs, data model, security controls, deployment |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [docs/compliance/DPIA.md](docs/compliance/DPIA.md) | Data protection impact assessment — draft for the DPO |
| [docs/compliance/ROPA.md](docs/compliance/ROPA.md) | Record of processing (GDPR Art. 30) — draft entries |
| [docs/compliance/REGULATORY.md](docs/compliance/REGULATORY.md) | NIS2 route and medical device assessment |
| [docs/legal/](docs/legal/) | Information notice and terms of use (Romanian drafts) |

## In short

```
Internet ──▶ Portal (DMZ, FastAPI) ◀── mTLS ── Bridge (internal, Python) ──▶ PACS (C-FIND, C-GET, C-STORE)
                                                      └──────────────────▶ HippoBridge (FHIR, HIS/RIS)
```

The portal never connects into the hospital network. The internal bridge
claims jobs from it, does the DICOM and HIS work, and pushes back results.

## Stack

Python 3.13; portal: FastAPI, Jinja2, SQLAlchemy, MariaDB; bridge:
pynetdicom, pydicom, numpy, Pillow; nginx or lighttpd, ClamAV, Debian 13, systemd.
Decisions: ADR 0015 (Python/FastAPI), 0016 (native DICOM, C-GET), 0017 (MariaDB).

## Development

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync --all-extras                      # .venv with portal, bridge and dev tools
uv run pytest                             # tests (fake PACS runs in-process)
uv run ruff check src tests && uv run mypy

# Portal with page prototypes on http://127.0.0.1:8000
AIRLOCK_ENV=dev AIRLOCK_SERVE_STATIC=true AIRLOCK_COOKIE_SECURE=false \
  uv run uvicorn --factory airlock.portal.app:public_app --reload

# Staff back-office on http://127.0.0.1:8001 (local SQLite)
export AIRLOCK_ENV=dev AIRLOCK_SERVE_STATIC=true AIRLOCK_COOKIE_SECURE=false \
       AIRLOCK_STAFF_ORIGIN=http://127.0.0.1:8001 AIRLOCK_DATABASE_URL=sqlite:///./var/portal.sqlite
export AIRLOCK_DATA_KEY=$(uv run airlock-admin generate-data-key)   # keep it for the next run
mkdir -p var && uv run alembic upgrade head
uv run airlock-admin staff-create ana --name "Ana Pop" --role front_desk --role head
uv run uvicorn --factory airlock.portal.app:staff_app --port 8001 --reload

# Public site on http://127.0.0.1:8000 against the same database (tickets, accounts)
export AIRLOCK_PUBLIC_ORIGIN=http://127.0.0.1:8000
export AIRLOCK_TICKET_KEY=$(uv run airlock-admin generate-ticket-key)  # staff and public share it
uv run uvicorn --factory airlock.portal.app:public_app --port 8000 --reload
AIRLOCK_NOTIFY_ENV=dev AIRLOCK_NOTIFY_DATABASE_URL=sqlite:///./var/portal.sqlite \
  uv run python -m airlock.portal.notify   # dev: SMS codes and emails go to the log

# Bridge diagnostics against a PACS (test patients only)
AIRLOCK_PACS_HOST=10.0.0.5 AIRLOCK_PACS_PORT=104 AIRLOCK_PACS_CALLED_AET=PACS \
AIRLOCK_PACS_CALLING_AET=AIRLOCK uv run python -m airlock.bridge echo
uv run python -m airlock.bridge find --patient-id P0048213
uv run python -m airlock.bridge get 1.2.840.… --dest /tmp/study

# Bridge worker against a portal (bridge channel keys: docs/OPERATIONS.md § 8)
uv run python -m airlock.bridge run --once
```

Configuration comes from `AIRLOCK_*` environment variables (`src/airlock/config.py`);
in production from systemd environment files per process.
Database tests use SQLite unless `AIRLOCK_TEST_DATABASE_URL` points to MariaDB
(`mariadb+pymysql://user:pass@host/db`), as in CI.

## Layout

| Path | What it is |
|---|---|
| `src/airlock/portal/` | FastAPI app factory (one app per vhost), templates, static files, `.po` catalogs |
| `src/airlock/bridge/` | Bridge entry point and worker; `api.py`: signed mTLS client; `hippo.py`: HippoBridge client (HTTP Basic, `/fhir`, D90); `handlers/`: job handlers; `dicom/`: PACS client, storage contexts, preview, media, matching, provenance |
| `src/airlock/shared/` | Database layer, job queue, identifiers, bridge protocol (schemas, signing) |
| `src/airlock/config.py` | Settings for both roles |
| `tests/` | pytest; `tests/bridge/fake_pacs.py` is an in-process PACS, `fake_hippo.py` a fake HippoBridge |
| `src/airlock/portal/access/` | Permissions per role, policy rules (ages, grants, release), route guards |
| `src/airlock/portal/migrations/` | Alembic schema migrations |
| `deploy/` | nginx and lighttpd configurations, systemd units and timers, MariaDB accounts, environment samples, backup, restore and bridge PKI scripts |
| `docs/` | Specification, architecture, ADRs, compliance drafts |

## License

Proprietary — all rights reserved, pending a decision.
