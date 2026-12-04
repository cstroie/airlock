# Airlock Imaging Exchange — Operations

Status: v1.0, 2026-12-03 (M9). Installation: INSTALL.md.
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

All changes are audited with the operating-system user as actor. Since M15 the same tasks are on the staff site
(*Staff*, administrators): create, roles, one-time password, second-factor reset, disable, role review. Parameters
(retention, limits, session lifetimes, recipients, institution names) are on *Institution and parameters*; each person
changes their own name, language, password and authenticator app on *My account*.

| Task | Command (as `airlock-admin`) |
|---|---|
| New account | `airlock-admin staff-create USER --name "Name" --role front_desk [--role …]` → one-time password, handed over in person |
| Change roles | `airlock-admin staff-roles USER --role …` (ends the user's sessions) |
| Lost phone or security key | identity check in person → `airlock-admin staff-reset-totp USER` (clears the TOTP app and every security key) |
| Forgotten password | `airlock-admin staff-reset-password USER` |
| Leaver | `airlock-admin staff-disable USER` on the last working day |
| Review | `airlock-admin staff-list`; roles reviewed every 6 months (SECURITY § 4) |

Security keys (FIDO2, SPEC D87): each staff member registers their own at *My security keys*;
the TOTP app stays enrolled as fallback. A lost key is removed by its owner, or by the reset above.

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

1. New VM per HARDWARE § 3; install per INSTALL.md; restore `/etc/airlock`
   from the configuration backup; the data key from the offline copy.
2. `restore-test.sh` with `AIRLOCK_RESTORE_DB=airlock AIRLOCK_RESTORE_KEEP=1`.
3. `mariadb < deploy/mariadb/accounts.sql`; start the services.
4. `airlock-admin audit-verify`; the bridge re-syncs the catalogue; packs
   and previews are rebuilt on demand.

Target: one working day (ARCHITECTURE § 10).

## 7. Housekeeping

`airlock-housekeeping.timer` (hourly): purge expired sessions, purge release
files (`purge-files`, § 11), verify the audit chain. A broken chain fails the unit → alert → treat as a security
incident: preserve the database, do not "repair" rows.

## 8. Bridge channel keys and certificates

A private CA serves only the bridge channel (SECURITY § 7). Keep `ca.key`
offline (encrypted USB, two copies, two custodians).

```sh
deploy/scripts/bridge-pki.sh ca     ./pki                        # once, 10 years
deploy/scripts/bridge-pki.sh server ./pki bridge.airlock.dmz.example
deploy/scripts/bridge-pki.sh client ./pki bridge-1               # prints the SHA-1 fingerprint
deploy/scripts/bridge-pki.sh hmac                                # or: airlock-admin generate-bridge-key
```

| File | Goes to |
|---|---|
| `ca.crt`, `server.crt`, `server.key` | Portal host, web server bridge vhost (nginx `ssl_client_certificate`, lighttpd `ssl.verifyclient.ca-file`: `ca.crt`) |
| `ca.crt`, `bridge-1.crt`, `bridge-1.key` | Bridge host, `/etc/airlock/bridge/`, mode 0640 root:airlock-bridge |
| HMAC key | Both: `AIRLOCK_BRIDGE_HMAC_KEYS` (portal), `AIRLOCK_BRIDGE_HMAC_KEY` (bridge) |
| Client fingerprint | Portal: `AIRLOCK_BRIDGE_CLIENT_FINGERPRINTS` |

Samples: `deploy/env/bridge.env.sample`, `deploy/env/bridgeapi.env.sample`.

**Rotation (yearly, or at once on suspicion).**

1. Issue the new client certificate and HMAC key with a new key id (`k2`).
2. Portal: add the new fingerprint and `"k2"` beside the old ones; restart
   `airlock-portal@bridgeapi`.
3. Bridge: switch to the new certificate, key and `k2`; restart `airlock-bridge`.
4. Check `airlock_jobs` and the bridge textfile metrics move; then remove the
   old fingerprint and `k1` from the portal and restart it.

On suspected compromise skip the overlap: remove the old key and fingerprint
first, accept the outage, and record the incident (SECURITY § 12).

**Certificate expiry.** `openssl x509 -enddate -noout -in …` for each file;
monitoring alerts 30 days ahead (ARCHITECTURE § 11).

## 9. Catalogue sync and metrics

- `airlock-reconcile.timer` (nightly, 02:30): `airlock-admin schedule-reconcile`
  queues one `catalog.reconcile` per patient with an open grant. The bridge
  reports the full study list for each; studies missing from the PACS are
  withdrawn (`missing`), studies found under another patient are re-pointed
  and withdrawn (`moved`). Withdrawals are never reinstated automatically: a
  study that comes back needs a staff decision.
- Staff lookup of an unknown hospital key queues a `catalog.refresh`.
- Metrics: the portal serves Prometheus text at `/bridge/metrics` (bridge
  channel only). The bridge fetches it with its own counters and writes
  `AIRLOCK_BRIDGE_METRICS_TEXTFILE` for node_exporter on the internal host.
  Nothing scrapes the DMZ from inside.
- First alerts: `airlock_job_queue_oldest_seconds` > 900,
  `airlock_jobs_lease_expired` > 0 for 15 min, failed jobs rising, textfile
  older than 10 min (bridge down), housekeeping or reconcile unit failed.

## 10. Tickets, SMS and email

- **Keys.** `AIRLOCK_TICKET_KEY` (`airlock-admin generate-ticket-key`) goes to
  the public and staff processes. Replacing it invalidates every ticket not
  yet redeemed (the desk re-issues); do it on suspicion only.
- **Sender.** `airlock-notify.service` delivers the outbox
  (`deploy/env/notify.env.sample`). It runs as `airlock-notify` with its own
  database account and is the only process with the SMS gateway token and
  the SMTP password. Without it, codes are queued but never sent: monitor
  `airlock_notifications{status="queued"}`.
- **SMS gateway (ROADMAP O5).** The `http` backend posts
  `{"to", "text", "sender"}` with a bearer token. Adapt
  `HttpSmsBackend` once the contract fixes the API; enable the provider's
  fraud protection and a spending cap of its own.
- **Budget.** `AIRLOCK_SMS_DAILY_BUDGET` (default 500) caps SMS per local day;
  beyond it, ticket redemption and login answer "SMS temporarily
  unavailable" and the desk remains the fallback. Alert at 80 %
  (`airlock_sms_today / airlock_sms_budget`).
- **Email.** Sent only to addresses confirmed by link. SPF, DKIM and DMARC
  for the sending domain (ROADMAP O9).
- **Housekeeping.** `purge-sessions` (hourly) also removes SMS codes a day
  after expiry and delivered or failed messages after 30 days.
- **Desk procedure.** Load the patient (lookup → load from the hospital
  systems) before issuing; check ID and relationship; read any restriction
  shown; confirm the phone aloud; print (80 mm or A5). The code is shown
  once; a lost or locked ticket is revoked and re-issued.
- **Full access (method D).** Same form, "Full access": check the birth
  certificate (parent), the guardianship or placement decision (enter its
  number and end date), or a 16–17-year-old patient's own ID with their own
  phone. No studies are chosen; the grant covers the whole window and ends
  with the decision or at 18.
- **Ending a grant.** Patient page → Access → Revoke, with a reason. For a
  person who must be barred, place a restriction instead (it also blocks new
  grants).
- **Recovery (lost phone or password).** Accounts → phone number (or the
  holder's name on the patient page) → check the holder's ID against the
  account name → phone to use from now on → print the recovery code (48 h).
  The holder enters it on the home page, confirms the SMS code and sets a new
  password; other devices are signed out. A new code revokes the previous
  one. Never restore an account by email or over the phone.
- **Closure.** Holders close their account from "My account" (password
  required). Grants end, open requests are cancelled, contact data and the
  password are deleted.

## 11. Release files, desk media and deadlines

- **Files.** `/var/lib/airlock/files` (`AIRLOCK_FILES_DIR`), owned
  `root:airlock-files`, mode `2770` (setgid: new files keep the group).
  `airlock-public`, `airlock-staff`, `airlock-bridgeapi`, `airlock-admin` and
  `www-data` are members (`SupplementaryGroups=` in the units; the portal runs
  with `UMask=0007`). Sub-folders: `packs/`, `previews/`, `reports/`,
  `staging/` (partial uploads). The web server sends them only after the
  application has decided access: nginx through `X-Accel-Redirect` to the internal
  `/_protected/` location, lighttpd through `X-Sendfile` (a path under `x-sendfile-docroot`).
  ```sh
  groupadd --system airlock-files
  for u in airlock-public airlock-staff airlock-bridgeapi airlock-admin www-data; do usermod -aG airlock-files "$u"; done
  install -d -o root -g airlock-files -m 2770 /var/lib/airlock/files
  ```
- **Expiry.** `airlock-admin purge-files` (hourly, housekeeping) deletes packs
  after 7 days or 3 downloads, previews after 7 days, files of closed
  requests, and partial uploads older than 2 days; a ready request with
  nothing left becomes `expired`. Reports are kept while the study is
  released (they are small and rebuilt from HippoBridge otherwise).
- **Capacity.** New pack builds are refused at `AIRLOCK_DISK_REFUSE_PERCENT`
  (90 %) or `AIRLOCK_MAX_QUEUED_PACKS` (50) queued builds; requesters see
  "try later". Alert on `airlock_files_used_percent` > 80.
- **Desk media (SPEC § 7.3).** Front desk: patient → studies → "Media at the
  desk": tick releasable studies, recipient's name as on the ID, CD (ISO) or
  USB (zip). The request is approved at once; when ready, download the ISO
  or zip from the request page, burn it or unpack it at the root of the
  stick, check `DICOMDIR`, hand it over and press "Mark as handed over".
  Downloads and the hand-over are audited. Use finalised discs only.
- **Deadlines (SPEC § 8).** The staff "Requests" page lists open requests by
  due date. `airlock-digest.timer` (Mon–Fri 07:40) mails counts only (no
  patient data) to `AIRLOCK_DIGEST_RECIPIENTS`, and to
  `AIRLOCK_ESCALATION_RECIPIENTS` as well when a request is past its legal
  deadline. Metric: `airlock_requests_overdue` > 0 → alert.
- **Access history.** Each account holder sees, per patient, who opened,
  requested or downloaded the data: other accounts by short name, hospital
  staff without names (SPEC § 6).

## 12. Identity documents sent from home (method R)

- **Keys.** `airlock-admin generate-document-keys` prints a pair. The public
  key goes to `portal-public.env` (`AIRLOCK_DOCUMENT_PUBLIC_KEY`), the private
  key to `portal-staff.env` only (`AIRLOCK_DOCUMENT_PRIVATE_KEY`); keep an
  offline copy with the other keys. Losing the private key makes pending
  documents unreadable: reject them and ask for a new submission. Without
  the public key the site refuses submissions ("go to the desk").
- **Database rights.** The public account may insert documents and read
  their metadata, never the sealed content (column grants).
- **Verifier queue** (`verifier` role, "Document checks"): oldest first,
  target `AIRLOCK_REMOTE_REVIEW_DAYS` (5). For each: open every document (new
  tab, audited; do not save or print), compare the ID with the account name,
  the certificate or decision with the patient, and the patient's name and
  date of birth with the hospital record (load the patient if missing);
  check restrictions. Approve, or reject with a reason the sender will read.
  The decision deletes the documents; database backups keep them, sealed,
  until the backup expires.
- **Lost phone.** The same queue shows "Lost phone" requests with the old and
  new numbers. Approval sends a recovery code by SMS to the new number,
  which the sender confirmed before sending.
- **Limits.** 4 files of 10 MB (JPEG, PNG, PDF, checked by content); the web server
  accepts 48 MB on `/access` and `/recover/documents` only.

## 13. Third-party releases

- **Who.** `release_officer` creates releases from the patient's studies
  page ("Third-party release"); `head` approves those for courts, police,
  prosecutors and lawyers (`AIRLOCK_THIRD_PARTY_DUAL_KINDS`). The approver
  must be a different person and confirms with an authenticator code.
- **Creating.** Pick the studies (only releasable ones are offered), the
  recipient, the legal basis, a motivation (at least 20 characters) and the
  supporting document (the written request, order or consent; PDF, JPEG or
  PNG up to 10 MB, stored encrypted). Mark it confidential when the patient
  must not see it in their history (e.g. a criminal investigation).
- **Link delivery.** When the pack is built the recipient gets an email
  with the link (no patient data) and, if a mobile number was given, the PIN
  by SMS. Without a number, or after 5 wrong PINs, open the release and use
  "New PIN"; read it over the phone after checking who is calling. The PIN
  is shown once. The link lasts 7 days and 3 downloads, like any pack.
- **Desk media.** For CD or USB, download the ISO or ZIP from the release
  page, burn or copy it, and mark it handed over.
- **Tracking.** Releases also appear on the request dashboard with their
  deadline. Every step (creation, approval, document view, link, PIN reset,
  lock, download) is in the audit log.
- **Database rights.** The supporting document column is readable by the
  staff account only; the public account may update only the PIN counters.

## 14. Uploads and scanning

- **Keys.** `AIRLOCK_UPLOAD_KEY` (generate with `airlock-admin generate-data-key`, a value
  different from the data key) goes to the public, staff, bridgeapi and admin environment
  files. Changing it makes staged uploads unreadable: let them finish first.
- **ClamAV.** Install `clamav-daemon` and `clamav-freshclam` (signatures through the
  allowed mirror). In `/etc/clamav/clamd.conf` raise `StreamMaxLength` to at least the
  largest single file accepted (e.g. `4096M`) and keep `LocalSocket` at
  `/run/clamav/clamd.ctl`. `airlock-scan.timer` runs `airlock-admin scan-uploads` every
  minute; if clamd is down the unit fails and the uploads wait. `AIRLOCK_SCAN_REQUIRED`
  stays on in production.
- **Outcomes.** Clean: queued for the bridge (`upload.import`). Malware, archive limits
  or nothing usable: rejected, files deleted at once; the result is on the patient's
  studies page.
- **Provider links.** Front desk or radiology: on the patient's page, "Create upload
  link". The link and PIN are shown once: send the link by email, give the PIN by phone.
  A link serves one upload, expires after the chosen days (at most 14) and locks after 5
  wrong PINs; revoke it from the same page.
- **Desk CD ingest.** Front desk: open the patient, "Ingest a CD", choose the CD folder,
  compare the name and date of birth in the summary with the patient, send.
- **Expiry.** Unfinished uploads are discarded after `AIRLOCK_UPLOAD_OPEN_HOURS` (24);
  staged files are deleted `AIRLOCK_UPLOAD_KEEP_DAYS` (7) after the decision
  (`purge-files`, hourly).

- **Import (bridge).** `upload.import` downloads the scanned files over the bridge channel
  (hash checked), expands ZIPs within `AIRLOCK_BRIDGE_IMPORT_MAX_FILES` / `AIRLOCK_BRIDGE_IMPORT_MAX_EXPANDED`,
  matches against HippoBridge and either imports (C-STORE, then C-FIND verification) or sets
  the upload to *review*. A study already in the PACS is never sent again. The bridge journal
  (`state.sqlite`, table `import_journal`) lets a retried job continue after a partial import.
  Imported studies are filed under the patient's CNP (the hospital key when there is none),
  as the PACS files its own (SPEC D90). Set `AIRLOCK_BRIDGE_ISSUER_OF_PATIENT_ID` to the
  issuer the PACS uses.
- **Review.** Radiology works the queue at *External images to review* (staff home). Approval
  re-queues `upload.import` with the chosen studies; discarding needs a reason and deletes
  the staged files. Uploads waiting in review keep their files until decided or purged.
- **Failed import.** After the last attempt the upload shows *failed*; the error is in the
  job and in the upload's match result. Files stay until `purge-files`.

## 15. Provider accounts

- **Register.** A `provider_admin` registers the institution (name, fiscal code, contact
  email) and its users (work email, name) at *External providers*. The one-time password
  is shown once: give it by phone, never by email.
- **First sign-in** at `/provider/login` on the public site: new password, then the TOTP app.
  Provider TOTP secrets are sealed with `AIRLOCK_UPLOAD_KEY`; rotating that key means
  resetting every provider user.
- **Lost phone or password:** *Reset password and code*. **Leaving staff / ended contract:**
  disable the user, or the institution (all its users at once).
- **Uploads from provider accounts** go to the radiology queue when the declared patient is
  not found exactly (*unknown patient*, *declared mismatch*). These cannot be imported until
  SPEC Q4 is decided: contact the provider, then discard with a reason.

## 16. ROeID sign-in

- **Configure** the `AIRLOCK_EID_*` variables once the relying party is registered (O6):
  issuer, authorize, token and JWKS URLs, client id and secret, and the redirect URI
  `https://<public site>/eid/callback`. `AIRLOCK_EID_KEY` (32 random bytes, base64) seals
  the CNP while the bridge matches it; it is separate from the other keys and can be
  rotated at any time (flows in progress then fail and are retried by the person).
- The button appears on the sign-in and account pages only when everything is set and
  `AIRLOCK_EID_ENABLED=true`.
- **Refused sign-ins** are audited as `eid.refused` with the reason (signature, issuer,
  nonce…). A burst of them after a provider key rotation clears itself (JWKS refreshed on
  an unknown key); otherwise check the clock and the configured issuer.
- Unfinished flows are removed by `airlock-portal purge-sessions`.

## 17. Monthly indicators

On the first working day: `airlock-admin indicators > airlock-indicators-<YYYY-MM>.csv`
(the previous month) for the management report (KPI.md). The same figures are on the staff
site at *Indicators*.

## 18. Key rotation

Generate the new key as in INSTALL § 2.4, keep the old one with the offline keys until the
rotation is finished, restart the services that read it. What each rotation costs:

| Key | Rotate | Effect, and what to do first |
|---|---|---|
| Bridge HMAC | yearly, on suspicion | None: add the new key id beside the old on the portal, switch the bridge, then remove the old id (§ 8) |
| Bridge client certificate | yearly | None if the new fingerprint is added before the switch (§ 8) |
| `AIRLOCK_TICKET_KEY` | on suspicion | Unredeemed tickets stop working; the desk reissues on request |
| `AIRLOCK_DATA_KEY` | on suspicion, staff change in IT | Every staff member enrols TOTP again (`airlock-admin staff-reset-totp <user>` per account, § 3) |
| `AIRLOCK_UPLOAD_KEY` | yearly, on suspicion | Wait until no upload is in progress (`Uploads` queue empty, nothing staged); every provider user re-enrols TOTP (*Reset password and code*, § 15); requesters' authenticator apps stop working (they sign in with the SMS code and set the app up again) |
| `AIRLOCK_DOCUMENT_*` | yearly | Wait until the verifier queue is empty (§ 12): pending documents cannot be opened with the new key |
| `AIRLOCK_EID_KEY` | any time | Sign-ins being matched at that moment fail; the person signs in again (§ 16) |
| ROeID client secret | per provider policy | Update `AIRLOCK_EID_CLIENT_SECRET`, restart the public site |
| TLS certificates | automatic / yearly | `nginx -t && systemctl reload nginx` (lighttpd: `lighttpd -tt -f /etc/lighttpd/lighttpd.conf && systemctl restart lighttpd`) |

Record each rotation (date, key, who) in the security log.

## 19. Incidents

Follow SECURITY § 12. First moves, in order of how much they stop:

| Situation | Contain |
|---|---|
| Suspected abuse of one requester account | Staff site: revoke its grants or close the account (SPEC § 4.2); audit `requester` actions |
| Suspected staff account compromise | `airlock-admin staff-roles <user>` to remove all roles; reset TOTP; review the account's audit trail |
| Bridge host or channel compromised | Stop `airlock-portal@bridgeapi` (the portal then gets no new data and sends nothing in); remove the client fingerprint and HMAC key id; reissue (§ 8) |
| Public site under attack or leaking | Stop `airlock-portal@public`; the web server answers 502 or 503 to everyone; staff site keeps working |
| Malware found in an upload | It never left staging (scanned before the bridge can fetch it); check the AV hit in the audit log, nothing else to do |
| Key leaked | Rotate it (§ 18), then judge which data it exposed (SECURITY § 7) |

Then: keep logs and the audit chain (`airlock-admin audit-verify`, copy of the latest
export), assess with the DPO whether ANSPDCP must be notified within 72 h and whether
DNSC reporting applies (NIS2), recover from a known-good state (§ 6), and write the review.

