# Airlock Imaging Exchange — Staging

Status: v1.0, 2026-12-03 (M10). How to bring up the staging host before the hospital's test
PACS and HippoBridge are reachable (ROADMAP O2, O3), test with synthetic data, and switch to
the real test systems later.

---

## 1. Principles

- Staging is installed **exactly** as production (INSTALL.md), from a release built in CI
  (`release` job artefact), with its own keys. Nothing is copied from staging to production:
  production starts from an empty database and new keys.
- Only synthetic data. Hospital keys start with `SYN`, phone numbers with `+40 700 000`,
  every DICOM instance carries `InstitutionName = SYNTHETIC`, and report PDFs say so.
- The stand-ins run on the **bridge** host, bound to loopback; the portal host never sees them.
- One host with both roles is acceptable on staging for the first days; the network checks
  of INSTALL § 4 (firewall, mTLS from another address) wait for the two-VM layout (HARDWARE § 4).

## 2. Stand-ins for HippoBridge and the PACS

`python -m airlock.staging` (in the release wheel):

| Command | What it does |
|---|---|
| `roster` | prints the synthetic patients, parents and studies as CSV (the testers' sheet) |
| `hippo` | HippoBridge's own routes and shapes (SPEC D90): `Patient/{id}`, `Patient?q={cnp}`, `ServiceRequest?patient=` (paged), `ServiceRequest/{id}`, `DiagnosticReport/{id}` (status registered / preliminary / final); HTTP Basic (password `AIRLOCK_STAGING_HIPPO_PASSWORD`) |
| `pacs` | DICOM SCP: C-ECHO, C-FIND, C-GET of the roster's studies (pixels from pydicom's samples), C-STORE of imports (kept, and written to `--store-dir`) |

All three build the same roster from `AIRLOCK_STAGING_ANCHOR`, `_SEED` and `_COUNT`: the
anchor date fixes ages and study dates, so the roster does not shift from one day to the next.
About 60 % of patients are children under 16, 15 % are 16–17, 25 % adults; children have a
parent with a phone number; every fourth patient has one study older than the five-year
window; reports are final (70 %), preliminary or missing; a few RIS orders are not completed.

On the bridge host:

```sh
install -m 0640 -o root -g root deploy/staging/staging.env.sample /etc/airlock/staging.env  # edit
cp deploy/staging/airlock-staging-*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now airlock-staging-hippo airlock-staging-pacs
```

Apply `deploy/staging/bridge-staging.env` to `/etc/airlock/bridge.env` (PACS and HippoBridge
lines only), then `python -m airlock.bridge echo` and restart `airlock-bridge`.

The testers' sheet: `env $(cat /etc/airlock/staging.env | xargs) /opt/airlock/venv/bin/python
-m airlock.staging roster > roster.csv`. It contains fictional CNPs and phone numbers only.

## 3. Notifications

Until the SMS gateway is contracted (O5) and the mail relay is set up (O9):

- Sender (`/etc/airlock/notify.env`): `AIRLOCK_NOTIFY_SMS_BACKEND=staging`. Messages to the
  synthetic range `+40 700 000 …` are kept in the database for 24 hours; every other
  number is refused (the message is marked failed), so staging never texts a real phone.
  E-mail stays on `console` (`journalctl -u airlock-notify`) with `AIRLOCK_NOTIFY_ENV=dev`.
- Staff site (`/etc/airlock/staff.env`): `AIRLOCK_STAGING=true` mounts **Staging messages**
  (`/staging/outbox`, any signed-in staff member): time, number and text of each kept
  message, filterable by number. Testers read their SMS codes there.

`preflight --role notify` reports the staging SMS backend and the console e-mail as
failures and `preflight --role staff` warns about `AIRLOCK_STAGING`; expected on staging
only. In production neither setting is present and the table stays empty.

## 4. First run

1. Install the portal and bridge from INSTALL.md; `preflight` every role (§ 2.8).
2. Create one staff account per role (`front_desk`, `verifier`, `radiology`,
   `release_officer`, `head`, `provider_admin`, `auditor`, `admin`); enrol TOTP and a
   security key for at least one.
3. At the desk, look up a `SYN` patient from the sheet: the bridge's `catalog.refresh`
   brings the patient and studies (staff patient page). Issue a ticket to the parent.
4. As the parent, redeem the ticket (SMS code from **Staging messages**), see the visit, request
   the studies, download the pack and the report.
5. Upload: as the patient, send a study from the roster (any `.dcm` written by C-GET) and
   the EICAR test file; check the review queue, the import into the stand-in PACS and the
   AV rejection.
6. `airlock-admin indicators --month <this month>`, `audit-verify`, a backup and a restore
   test (OPERATIONS § 5).

## 5. Acceptance runs on staging

| ROADMAP item | On staging with stand-ins | Needs the real system |
|---|---|---|
| M1 restore on the staging host | yes | — |
| M2 sync, withdrawal within one cycle | yes (`catalog.refresh`, `reconcile`) | O2, O3 for the final run |
| M3 ticket to visit | yes (staging outbox) | O5 for SMS delivery |
| M4 retrieval, packs, reports | yes | O3 (transfer syntaxes, sizes) |
| M6 uploads, scanning, import | yes (stand-in PACS stores) | O3 (C-STORE acceptance) |
| Load test | yes (`deploy/scripts/load-test.py`) | — |

## 6. Load test

`deploy/scripts/load-test.py` (needs only httpx) from a machine outside the DMZ, through
the web server (nginx or lighttpd), so TLS and the proxy are part of the measurement:

```sh
deploy/scripts/load-test.py https://<staging-public> --workers 20 --seconds 120 --max-p95 0.5 --max-errors 0
deploy/scripts/load-test.py https://<staging-public> --path /visits --cookie <name>=<value> --workers 10
```

Targets for the pilot (ARCHITECTURE § 9 expects ≈ 40 requests a day; these leave a wide margin): 20 concurrent clients on the
public pages with p95 under 500 ms and no 5xx; signed-in pages under 1 s. Watch the host
(`top`, MariaDB slow log) during the run, and record the results with the hardware used.
429 answers on signed-in paths mean the per-session limits work; lower `--workers`.

## 7. Switching to the hospital's test systems

1. `systemctl disable --now airlock-staging-hippo airlock-staging-pacs`; remove the units.
2. Restore the PACS and HippoBridge lines of `bridge.env` (INSTALL § 3), `echo` both.
3. Synthetic patients stay in the staging database; they are recognisable by `SYN` keys and
   are never exported. Reinstall staging from scratch if a clean run is needed.
