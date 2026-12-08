# Airlock Imaging Exchange — Architecture

Status: **draft v0.3** (2026-12-03): Python/FastAPI, native DICOM with C-GET, MariaDB (ADR 0015–0017). Decisions are recorded in [`adr/`](adr/).
Security detail: [SECURITY.md](SECURITY.md).

## 1. Zones and components

```
              Internet                          │   DMZ                                  │   Hospital internal network
                                                │                                        │
 ┌──────────────┐  HTTPS  ┌─────────────────────┴──────────┐                             │
 │ Patients     │────────▶│ nginx|lighttpd ─ uvicorn (Portal)│                             │
 │ Parents      │         │   public vhost:  /              │◀── HTTPS (mTLS) ────────────┤── Bridge (Python, systemd)
 │ Providers    │         │   bridge vhost:  /bridge/*      │    jobs, catalog, packs,    │     │                │
 └──────────────┘         │   staff vhost:   /backoffice/*  │◀── uploads, results         │     │ HTTPS (FHIR)   │ DIMSE: C-ECHO, C-FIND,
                          ├─────────────────────────────────┤    (bridge → portal only)   │     ▼                ▼ C-GET, C-STORE
 ┌──────────────┐         │ MariaDB (portal DB)             │                             │  HippoBridge         PACS
 │ ROeID (OIDC) │◀───────▶│ ClamAV                          │                             │  gateway             (bridge always
 │ SMS gateway  │◀────────│ Storage: packs, uploads (LUKS)  │                             │                       initiates)
 │ Mail relay   │◀────────│                                 │                             │
 └──────────────┘         └─────────────────────┬───────────┘                             │
                                                │       ▲                                 │
                                                │       └── staff browsers (internal only)│
```

**Firewall rules (the essence of the design):**

| From → To | Allowed |
|---|---|
| Internet → Portal | 443 (public vhost only) |
| Portal → Internet | SMS gateway, mail relay, ROeID, ClamAV signature mirror — by host |
| Portal → internal network | **nothing** |
| Bridge → Portal | 443 bridge vhost, mutual TLS |
| Staff LAN → Portal | 443 staff vhost |
| Bridge → HippoBridge (FHIR) | internal only |
| Bridge → PACS | DICOM association initiated by the bridge (C-ECHO, C-FIND, C-GET, C-STORE); **no inbound DICOM port** on the bridge |

A compromise of the portal exposes what is in the portal (accounts, catalog
stubs for patients with active grants, packs not yet expired, staged uploads),
but gives **no path** to PACS, the HIS or the hospital network.

Each virtual host has its **own uvicorn process, system user and MariaDB
account** (`airlock-public`, `airlock-staff`, `airlock-bridgeapi`; plus
`airlock-notify` for the notification sender). Secrets are
readable only by the process that needs them (e.g. the document-decryption key
only by the staff process). Database rights follow the same split (ADR 0017).

Hosting options when the hospital can offer less than two separate VMs:
HARDWARE § 2.

## 2. Code organisation

One Python package (`src/airlock`), two deployment roles (ADR 0015). Each host
installs only its extra: `airlock[portal]` in the DMZ, `airlock[bridge]`
internally; **the DMZ host has no DICOM libraries** (checked in CI).

| Role | Runs | Entry points |
|---|---|---|
| `portal` | DMZ | `airlock.portal.app:{public,staff,bridgeapi}_app` (uvicorn, 3 vhosts); worker and timers for notifications, cleanup, expiry |
| `bridge` | Internal | `python -m airlock.bridge run` (long-running, systemd); `echo`, `find`, `get` diagnostics; no web entry point |

Bounded contexts (modules under `airlock.portal`, `airlock.bridge`, `airlock.shared`):

| Namespace | Responsibility | Role |
|---|---|---|
| `Identity` | Requester accounts, 2FA, ROeID OIDC, tickets, document verification | portal |
| `Access` | Grants, restrictions, age rules; one policy service (the only access-control path) | portal |
| `Catalog` | Patient stubs and study listings published by the bridge | portal |
| `Release` | Report gate, holds, exceptions, withdrawal of corrected studies | portal |
| `Retrieval` | Requests, packs, previews, downloads, expiry, desk media | portal |
| `ThirdParty` | Staff-initiated releases to outside parties | portal |
| `Tracking` | GDPR deadlines, escalation, indicators | portal |
| `Upload` | tus endpoint, staging, scanning, one-time links, provider uploads, desk CD ingest | portal |
| `Provider` | External institutions and their users | portal |
| `BackOffice` | Staff UI, queues, ticket printing | portal |
| `Notification` | Email and SMS, templates in RO/EN/HU | portal |
| `Audit` | Append-only, hash-chained audit log | portal |
| `BridgeApi` | Portal side of the bridge channel (mTLS controllers) | portal |
| `Bridge` | Job polling, HippoBridge client (FHIR and raw JSON, HTTP Basic), PACS client (pynetdicom), pack builder (pydicom), preview renderer, upload importer, reconciler | bridge |
| `Shared` | Value objects, clock, crypto helpers, job contracts | both |

## 3. Bridge channel

The bridge is the only client of `/bridge/*`. Authentication is mutual TLS
(client certificate pinned in the web server: nginx or lighttpd, SPEC D97) plus a signed request header (HMAC
with a shared key), so that a stolen certificate alone is not enough.

| Call | Purpose |
|---|---|
| `POST /bridge/jobs/claim` | Claim up to N jobs (lease with a time limit) |
| `POST /bridge/jobs/{id}/heartbeat` | Extend the lease, report progress |
| `POST /bridge/jobs/{id}/progress` | What the running job does now: stage, done, total, part (SPEC D96); the lease rules of a heartbeat |
| `POST /bridge/jobs/{id}/complete` / `fail` | Final state with result or error code |
| `PUT  /bridge/packs/{id}` | Upload a pack in chunks (Content-Range), SHA-256 checked |
| `PUT  /bridge/reports/{id}` | Upload a report PDF |
| `PUT  /bridge/previews/{id}` | Upload a rendered preview (image stack + index) |
| `POST /bridge/withdrawals` | Report studies that moved, were deleted or merged → immediate withdrawal |
| `POST /bridge/catalog` | Upsert patient stubs and study listings |
| `GET  /bridge/searches/{id}` | Sealed staff patient query for a `patient.search` job (SPEC D94) |
| `GET  /bridge/uploads/{id}/content` | Download a scanned upload for import |
| `POST /bridge/tickets` | Publish visit tickets (code hash, accessions, phone) |

The portal validates every payload against a schema; the bridge is trusted
for content, not for authority (it cannot create grants).

Implemented in M2: jobs (claim, heartbeat, complete, fail), `catalog`,
`withdrawals`, `GET /bridge/metrics`. A lost lease answers 409 and the bridge
discards its result. Signature: HMAC-SHA256 over
`airlock-bridge-v1\nMETHOD\npath?query\ntimestamp\nnonce\nsha256(body)` in
the `x-airlock-key/-timestamp/-nonce/-signature` headers (SECURITY § 7).

**Catalogue semantics.** A `catalog` call carries one patient and, by
default, a snapshot of all their studies: studies absent from the snapshot
are withdrawn (`withdraw_reason = missing`); a study that appears under
another patient is moved there and withdrawn (`moved`) until staff review.
Withdrawals are never reversed automatically. Completeness (SPEC § 5.4) is
decided on the bridge: the Hipocrate request is completed (execution time, or a final
report) and the instance count has not changed for 30 minutes (bridge-local SQLite); a study
with no Hipocrate request needs the quiet period alone (SPEC § 5.4, D93). A catalogue call
identifies the patient by `cnp_hash` first, then by Hipocrate id (D95); a snapshot withdraws
only the studies of its own id (`study.source_key`).

## 4. Jobs

Stored in the portal database; claimed with `SELECT … FOR UPDATE SKIP
LOCKED`, with leases so that a crashed bridge releases its jobs.

```
queued ──claim──▶ running ──complete──▶ done
   ▲                 │  ╲
   └──lease expiry───┘   fail ──▶ (retry with backoff, max K) ──▶ failed → staff queue
```

| Job type | Created by | Bridge work |
|---|---|---|
| `catalog.refresh` | login, ticket redemption, refresh | Studies from **PACS C-FIND** by CNP (authoritative, covers orthopedics); demographics, requests and report status from **HippoBridge**; each study tied to its Hipocrate request by modality and day (SPEC D90–D92) → `POST /bridge/catalog`; detects moved / deleted studies → `POST /bridge/withdrawals` |
| `patient.search` | staff *Find a patient* | Reads the sealed query (`GET /bridge/searches/{id}`), asks HippoBridge by Hipocrate id, CNP or name, then the PACS for patients Hipocrate lacks (surrogate key) → candidates without CNP in the job result (SPEC D94, D102, ADR 0018) |
| `catalog.reconcile` | nightly, for every patient with an open grant | Same comparison as above, without a user trigger |
| `preview.render` | approved request with preview | C-GET into the job directory → frames per series, down-sampled, default window (pydicom + Pillow) → WebP stack → upload; job directory deleted |
| `pack.build` | approved request | C-GET from PACS (instances of other studies refused) → optional JPEG 2000 lossless → DICOMDIR file set (pydicom `FileSet`) → reports, README, manifest → upload; job directory deleted |
| `report.fetch` | report status became final | Validated report text from HippoBridge → PDF rendered on the bridge (fpdf2) → upload (SPEC D92) |
| `upload.import` | upload scanned, or desk CD ingest | download → validate → convert → match → (automatic only for provider channels) → reconcile → provenance mark → C-STORE → verify |
| `ticket.resolve` | — (not needed since M3) | The desk loads the patient with `catalog.refresh` before issuing, so tickets name studies already in the catalogue |

The queue is the `job` table in MariaDB; claims use `SELECT … FOR UPDATE SKIP
LOCKED` (`airlock.shared.jobs`). Portal-side work (expiry and cleanup, ClamAV
scans) runs in a portal worker process from the same table. Notifications
have their own outbox table (`notification`), delivered by the
`airlock-notify` process, which alone holds the SMS gateway and SMTP
credentials; web processes only insert rows. Codes and links in a message
are wiped once it is sent or abandoned.

## 5. Data model (portal, abridged)

```
requester(id, display_name, email, phone_e164 unique, password_hash, locale, active, phone_verified_at,
          email_verified_at, email_verify_hash, email_verify_expires, created_at, closed_at, last_login_at)
patient(id, hospital_key, cnp_hash unique, display_name, birth_date, sex, contact_phones[], updated_at)   -- stub from the bridge
patient_key(patient_id, hospital_key unique)                -- every Hipocrate id of a person (D95)
patient_search(id, staff_id, status, query (sealed), candidates, truncated, created_at)   -- erased at the answer, purged after 1 h (D94)
access_grant(id, requester_id, patient_id, relation, basis, scope, valid_from, valid_until, status, suspended_by, revoked_at, revoke_reason)
grant_accession(grant_id, accession)                        -- the visit scope; join table, no arrays in MariaDB
restriction(id, patient_id, requester_id?, person_name, person_relation, reason, document_ref, created_by, created_at,
            lift_requested_by, lift_requested_at, lift_reason, lifted_by, lifted_at)
ticket(id, code_hash = HMAC(ticket key, code), patient_id, desk, receiver_name, relation, id_document, id_last4,
       phone_e164, locale, issued_by, issued_at, expires_at, status, failed_codes, redeemed_at, requester_id, grant_id,
       revoked_by, revoked_at)
ticket_accession(ticket_id, accession)
otp_challenge(id, purpose, phone_e164, code_hash, attempts, created_at, expires_at, consumed_at)
notification(id, channel, recipient, template, locale, params, status, attempts, created_at, send_after, expires_at,
             sent_at, last_error)                          -- outbox; params wiped after delivery
study_hold(id, study_id, reason, placed_by, placed_at, lifted_by, lifted_at)
release_exception(id, study_id, reason_category, motivation, document_ref, decided_by, decided_at)
ortho_report(id, study_id, file_ref, attached_by, attached_at)
study(id, patient_id, source_key, study_uid, accession = Hipocrate request id, study_date, modality, description, complete, report_status, report_source, released, withdrawn_at)
request(id, channel = online | desk | third_party, requester_id, patient_id, variant, wants_preview, wants_pack, status, approved_by, received_at, due_at, extended_until, extension_reason, closed_at)
preview(id, request_id, path, expires_at)
third_party_release(id, request_id, recipient_name, recipient_org, recipient_contact, basis_category, motivation, document_ref, created_by, approved_by, link_token_hash, pin_hash)
request_study(request_id, study_id)
pack(id, request_id, path, size, sha256, ready_at, expires_at, downloads)
upload(id, channel = patient | link | provider | desk, uploader_ref, patient_id, status, staging_path, size, scan_result, match_result, provenance, reviewed_by, created_at)
upload_link(id, token_hash, patient_id, created_by, expires_at, quota_bytes, pin_hash)
provider(id, name, registration_no, status) ; provider_user(id, provider_id, email, …)
staff(id, username, display_name, password_hash, must_change_password, totp_secret_enc, totp_last_step, active, roles_reviewed_at)
staff_role(staff_id, role, granted_by, granted_at)
web_session(id = sha256(token), kind, subject_id, auth_level, csrf_token, created_at, last_seen_at, expires_at, reauth_at,
            ip, pending_ticket_id, otp_challenge_id, pow_seq)
rate_counter(key, window_start, count, strikes, locked_until)
identity_check(id, requester_id, patient_id, method, decision, doc_type, doc_last4, decided_by, decided_at)
job(id, type, payload, status, attempts, lease_until, last_error, progress, created_at)
audit_log(id, ts, actor_type, actor_id, action, subject_type, subject_id, ip, ua_hash, details, prev_hash, hash)
audit_head(id = 1, last_id, last_hash)                      -- chain tip, row-locked while appending
```

- Codes, tokens and PINs are stored as hashes (Argon2id for low-entropy
  ones, SHA-256 for random 128-bit tokens).
- **The CNP is not stored on the portal.** For ROeID login, the bridge
  matches the CNP and returns only the hospital patient key.
- Every identifier in URLs is a random UUIDv7 or a 128-bit token.
- `grant` is a reserved word in MariaDB, hence `access_grant`. Schema changes go
  through Alembic (`src/airlock/portal/migrations`); a test checks that the
  migrated schema equals the models.

## 6. Security controls

| Area | Control |
|---|---|
| Authentication | Argon2id passwords (argon2-cffi); mandatory 2FA (SMS OTP, TOTP via pyotp, WebAuthn via py_webauthn); re-authentication before download and before sensitive changes; account lockout and per-IP throttling (rate limiter in MariaDB) |
| Session | Secure, HttpOnly, SameSite=Strict cookies; 15 min idle, 8 h absolute; session id rotated on login |
| Authorisation | Only through the `Access` policy service (a FastAPI dependency on every route); deny by default; tests for every route × role |
| Input | Pydantic models for forms and the bridge API; strict schemas, unknown fields rejected |
| Output | Jinja2 auto-escaping; strict CSP (no inline script or style, tested), HSTS, `nosniff`, `frame-ancestors 'none'` |
| CSRF | Synchronizer token (server-side session) on every state-changing form; SameSite cookies |
| Files | Stored outside the web root under random names; served via `X-Accel-Redirect` after the access check; `Content-Disposition: attachment` |
| Uploads | Size and count limits, ClamAV, archive-bomb limits, no execution, DICOM parsing only on the bridge in a sandboxed process (systemd `ProtectSystem`, `NoNewPrivileges`, `PrivateNetwork`) |
| Secrets | systemd environment files / credentials readable only by the service user |
| At rest | LUKS on the portal data volume; libsodium encryption for identity document scans and staged uploads |
| Audit | Every access to patient data, every grant change, every download, every staff action; hash-chained; exported daily to the internal network by the bridge |
| Dependencies | `uv.lock` with hashes; `pip-audit` in CI; Debian security updates |

## 7. Deployment (Debian 13)

| Host | Packages | Services |
|---|---|---|
| `airlock-portal` (DMZ) | nginx or lighttpd (SPEC D97), python3 (3.13), mariadb-server (11.8), clamav-daemon, fail2ban; application in `/opt/airlock/venv` with `airlock[portal]` | `airlock-portal@{public,staff,bridgeapi}.service`, portal worker, timers: cleanup, expiry, deadlines, audit seal, backups |
| `airlock-bridge` (internal) | python3 (3.13); application in `/opt/airlock/venv` with `airlock[bridge]`; Weasis portable (vendored, for the separate download) | `airlock-bridge.service` (concurrency per job type in configuration) |

The bridge keeps **no study cache**: each job retrieves into its own work
directory, which is deleted when the job ends. Local bookkeeping (import
journal, sync cursors) is a SQLite file (ADR 0017).

## 8. Sequences

### 8.1 Ticket redemption → download

```
Parent        Portal                        Bridge                 FHIR/PACS
  │ code ───────▶│ check hash, throttle         │                         │
  │◀─ SMS OTP ───│ send to phone on the ticket  │                         │
  │ OTP ────────▶│ grant(visit) + catalog.refresh job                     │
  │              │◀──── claim ──────────────────│── ImagingStudy ────────▶│
  │              │◀──── POST /bridge/catalog ───│                         │
  │ select ─────▶│ request (auto-approved) → pack.build job               │
  │              │◀──── claim ──────────────────│── C-GET ──────────────▶│
  │              │                              │── DICOMDIR, reports     │
  │              │◀──── PUT /bridge/packs/{id} ─│                         │
  │◀─ email+SMS ─│ ready                        │                         │
  │ download ───▶│ re-auth, X-Accel-Redirect, count, audit                │
```

### 8.2 Upload → import

```
Uploader      Portal                         Bridge                    PACS
  │ tus chunks ─▶│ staging (encrypted)          │                         │
  │              │ ClamAV, archive checks → upload.import job             │
  │              │◀──── claim, GET content ─────│ validate, convert       │
  │              │                              │ FHIR match → exact?     │
  │              │                              │  yes: reconcile ─ C-STORE ─▶│
  │              │                              │  no:  → review queue    │
  │              │◀──── complete(result) ───────│                         │
  │◀─ email+SMS ─│                              │                         │
```

## 9. Capacity

Sizing inputs to confirm in Pilot 1; formulas stay valid.

| Quantity | Formula | Initial assumption | Result |
|---|---|---|---|
| Pack storage (DMZ) | requests/day × avg pack × 7 days × 1.3 | 40 × 0.6 GB | ≈ 220 GB → provision **500 GB** |
| Preview storage (DMZ) | requests/day × avg preview × 7 days | 40 × 40 MB | ≈ 11 GB |
| Upload staging (DMZ) | uploads/day × avg size × 7 days × 1.5 | 10 × 0.8 GB | ≈ 85 GB → **200 GB** |
| Job directories (bridge) | concurrent jobs × largest study × 2 | 6 × 3 GB | ≈ 36 GB → **150–300 GB** (HARDWARE § 3) |
| Uplink | packs/day × avg pack × avg downloads ÷ busy hours | 40 × 0.6 GB × 1.5 ÷ 8 h | ≈ 4.5 GB/h ≈ **10 Mbit/s** average; peaks higher |
| Bridge → DMZ link | as packs + previews | | internal, not a constraint |

Controls:
- Bridge concurrency: `pack.build` 2, `preview.render` 2, `upload.import` 2
  (configurable).
- PACS protection: max 2 concurrent C-GET; studies older than the online tier
  retrieved only in an **archive window** (e.g. 19:00–07:00).
- Download bandwidth shaping per connection in the web server (nginx `limit_rate` after the
  first 50 MB; lighttpd `connection.kbytes-per-second`) so one download cannot fill the uplink.
- Disk watermarks: 80 % → queue new builds; 90 % → refuse new uploads; alerts.

## 10. Backups and recovery (from M1)

| Data | Method | Frequency | Keep |
|---|---|---|---|
| Portal database | `mariadb-dump --single-transaction` encrypted → internal backup server, pulled by the bridge host; binary log for point-in-time recovery | nightly + binlog | 30 days |
| Audit export | Daily append to the internal audit store | daily | per retention |
| Configuration, vault keys | Offline, two custodians | on change | — |
| Packs, previews, staging | **Not backed up** (transient, reproducible) | — | — |

Restore test every quarter; RPO 24 h (≤ 15 min with binlog shipping), RTO 1 working day.
Procedures and scripts: docs/OPERATIONS.md, `deploy/scripts/`. CI runs the
backup → restore → audit-verify cycle on every push.

## 11. Metrics and monitoring (from M2)

- Counters and timings without health data: requests by channel and state,
  time to ready, downloads, previews, exceptions, holds, withdrawals,
  uploads by channel and outcome, automatic-import share, review queue age,
  deadline status, job failures, rate-limit hits, SMS volume and cost.
- Exposed as Prometheus text at `/bridge/metrics`, reachable only through
  the bridge channel. The bridge pulls it and writes a node_exporter textfile
  on the internal host together with its own counters, so monitoring stays
  inside and never scrapes the DMZ (SPEC D48). Summarised in a back-office
  dashboard for managers (KPI.md).
- M2 series: `airlock_jobs{type,status}`, `airlock_job_queue_oldest_seconds`,
  `airlock_jobs_lease_expired`, `airlock_patients`, `airlock_studies{state}`,
  `airlock_sessions`, `airlock_ratelimit_locked`, `airlock_audit_entries`;
  bridge: `airlock_bridge_jobs_total{outcome}`, `airlock_bridge_last_cycle_timestamp_seconds`.
- Alerts: job failure rate, queue age, disk watermarks, certificate expiry,
  audit chain mismatch, SMS budget, overdue requests.

## 12. Live status (M13)

A page that waits for the bridge is told what happens, in real time (SPEC D96).

```
Bridge handler ── progress.report(stage, done, total) ──▶ Reporter (1 report/s) ──▶ POST /bridge/jobs/{id}/progress
                                                                                         │ job.progress (JSON)
Browser ◀── text/event-stream ── public|staff process ◀── reads job + request state every 1.5 s ◀┘
```

- **State lives in MariaDB.** The three vhost processes share no memory, so a stream polls the
  database in a short session and sends only changes (`id`, `event: state`, `data: {...}`), with a
  comment every 15 s so proxies keep the connection. Any process and any worker can serve any stream.
- **Streams:** `GET /requests/{id}/events` (public: the request is the requester's) and
  `GET /patients/search/{id}/events` (staff: the search is one's own). They answer 404 like the page
  does. The state is `{status, live, bridge, stage, done, total, part, parts}`; `live` is false once
  nothing more will change, and the stream ends.
- **Bounds:** 120 s per stream (`AIRLOCK_SSE_LIFETIME`; the browser reconnects and is authorised again),
  200 open streams per process (`AIRLOCK_SSE_MAX_STREAMS`, 503 beyond), none while the page is hidden.
- **Bridge side:** `airlock.bridge.progress` gives handlers `report(Stage, done, total, part, parts)`
  without knowing the job or the portal; reports are best effort and never fail a job. `pack.build`
  reports retrieving (instances, from the PACS' own counts), compressing, building, uploading;
  `preview.render` rendering (series); `upload.import` matching and importing; `patient.search` and
  `catalog.refresh` searching.
- **Client:** `static/js/live-status.js` fills the text (announced once per stage change), the count and
  a `<progress>` bar, and reloads when the page's state is over. Without JavaScript the page is unchanged.
- **Web servers:** the application sends `X-Accel-Buffering: no`; nginx needs a longer read timeout
  for the two locations and lighttpd `server.stream-response-body = 2` (both in `deploy/`).

## 13. Settings and accounts (M15)

`setting(key, value JSON, updated_by, updated_at)` holds the overrides. `services/app_settings.py` owns the closed list
(`SPECS`: key, group, kind, bounds), validation and the merge; `settings_live.py` is an ASGI middleware that, at most every
5 s per process, reads the table and swaps `app.state.settings` for the environment settings with the overrides applied
(removed rows fall back to the environment value). Sessions pick up the new idle and absolute lifetimes; the institution
names reach the templates through a context variable that `gettext` checks first. `airlock-admin` jobs merge the same rows.

Routes on the staff site: `/admin/settings` (`settings.admin`), `/admin/staff` and `/admin/staff/{id}` (`staff.admin`),
`/me`, `/me/totp`, `/reauth` (every staff member). Sensitive POSTs call `need_fresh`: when the session's `reauth_at` is older
than `reauth_minutes` they redirect to `/reauth?next=…` and nothing happens.
