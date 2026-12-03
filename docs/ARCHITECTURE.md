# Airlock Imaging Exchange — Architecture

Status: **draft v0.1**. Decisions are recorded in [`adr/`](adr/).

## 1. Zones and components

```
              Internet                          │   DMZ                                  │   Hospital internal network
                                                │                                        │
 ┌──────────────┐  HTTPS  ┌─────────────────────┴──────────┐                             │
 │ Patients     │────────▶│ nginx ─ php-fpm  (Portal)       │                             │
 │ Parents      │         │   public vhost:  /              │◀── HTTPS (mTLS) ────────────┤── Bridge workers (php-cli, systemd)
 │ Providers    │         │   bridge vhost:  /bridge/*      │    jobs, catalog, packs,    │     │        │           │
 └──────────────┘         │   staff vhost:   /backoffice/*  │◀── uploads, results         │     │ REST   │ HTTPS     │ C-STORE
                          ├─────────────────────────────────┤    (bridge → portal only)   │     ▼        ▼           ▼
 ┌──────────────┐         │ PostgreSQL (portal DB)          │                             │  Orthanc   FHIR       PACS
 │ ROeID (OIDC) │◀───────▶│ ClamAV (clamd)                  │                             │  gateway   gateway    (DIMSE)
 │ SMS gateway  │◀────────│ Storage: packs, uploads (LUKS)  │                             │     ▲  C-MOVE / C-FIND │
 │ Mail relay   │◀────────│                                 │                             │     └────────────────────┘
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
| Bridge → Orthanc, FHIR gateway | internal only |
| Orthanc ↔ PACS | DICOM (C-FIND, C-MOVE, C-STORE) |

A compromise of the portal exposes what is in the portal (accounts, catalog
stubs for patients with active grants, packs not yet expired, staged uploads),
but gives **no path** to PACS, the HIS or the hospital network.

## 2. Code organisation

One Symfony code base, two deployment roles selected by environment:

| Role | Runs | Entry points |
|---|---|---|
| `portal` | DMZ | `public/index.php` (3 vhosts), `bin/console` for scheduler, cleanup, notifications |
| `bridge` | Internal | `bin/console airlock:bridge:run` (long-running, systemd), no web entry point |

Bounded contexts (`src/`):

| Namespace | Responsibility | Role |
|---|---|---|
| `Identity` | Requester accounts, 2FA, ROeID OIDC, tickets, document verification | portal |
| `Access` | Grants, restrictions, age rules, voters (the only access-control path) | portal |
| `Catalog` | Patient stubs and study listings published by the bridge | portal |
| `Retrieval` | Requests, packs, downloads, expiry | portal |
| `Upload` | tus endpoint, staging, scanning, one-time links, provider uploads | portal |
| `Provider` | External institutions and their users | portal |
| `BackOffice` | Staff UI, queues, ticket printing | portal |
| `Notification` | Email and SMS, templates in RO/EN/HU | portal |
| `Audit` | Append-only, hash-chained audit log | portal |
| `BridgeApi` | Portal side of the bridge channel (mTLS controllers) | portal |
| `Bridge` | Job polling, FHIR client, Orthanc client, pack builder, upload importer, dcmtk wrappers | bridge |
| `Shared` | Value objects, clock, crypto helpers, job contracts | both |

## 3. Bridge channel

The bridge is the only client of `/bridge/*`. Authentication is mutual TLS
(client certificate pinned in nginx) plus a signed request header (HMAC
with a shared key), so that a stolen certificate alone is not enough.

| Call | Purpose |
|---|---|
| `POST /bridge/jobs/claim` | Claim up to N jobs (lease with a time limit) |
| `POST /bridge/jobs/{id}/heartbeat` | Extend the lease, report progress |
| `POST /bridge/jobs/{id}/complete` / `fail` | Final state with result or error code |
| `PUT  /bridge/packs/{id}` | Upload a pack in chunks (Content-Range), SHA-256 checked |
| `PUT  /bridge/reports/{id}` | Upload a report PDF |
| `POST /bridge/catalog` | Upsert patient stubs and study listings |
| `GET  /bridge/uploads/{id}/content` | Download a scanned upload for import |
| `POST /bridge/tickets` | Publish visit tickets (code hash, accessions, phone) |

The portal validates every payload against a schema; the bridge is trusted
for content, not for authority (it cannot create grants).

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
| `catalog.refresh` | login, ticket redemption, refresh | FHIR: Patient, RelatedPerson, ImagingStudy, DiagnosticReport → `POST /bridge/catalog` |
| `pack.build` | approved request | Orthanc: C-MOVE from PACS → `/studies/{id}/media` (optionally transcoded) → add viewer, reports, README, manifest → upload → delete from Orthanc |
| `report.fetch` | report status became final | FHIR DiagnosticReport → PDF → upload |
| `upload.import` | upload scanned | download → validate → convert → match → reconcile → C-STORE → verify |
| `ticket.sync` | schedule | Pull visit tickets created in the back-office or the HIS **[OPEN]** |

Portal-side jobs (Symfony Messenger, Doctrine transport, `portal` role
only): notifications, expiry and cleanup, ClamAV scans.

## 5. Data model (portal, abridged)

```
requester(id, email, phone_e164, password_hash, locale, mfa_*, assurance_max, status, created_at, last_login_at)
patient(id, hospital_key, display_name, birth_date, sex, contact_phones[], updated_at)   -- stub from the bridge
grant(id, requester_id, patient_id, relation, basis, scope, accessions[], valid_from, valid_until, status)
restriction(id, patient_id, person_ref, reason, document_ref, created_by, created_at, lifted_at)
ticket(id, code_hash, patient_id, accessions[], phone_e164, expires_at, redeemed_at)
study(id, patient_id, study_uid, accession, study_date, modality, description, complete, report_status, confidential)
request(id, requester_id, patient_id, variant, status, approved_by, created_at)
request_study(request_id, study_id)
pack(id, request_id, path, size, sha256, ready_at, expires_at, downloads)
upload(id, channel, uploader_ref, patient_id, status, staging_path, size, scan_result, match_result, created_at)
upload_link(id, token_hash, patient_id, created_by, expires_at, quota_bytes, pin_hash)
provider(id, name, registration_no, status) ; provider_user(id, provider_id, email, …)
staff(id, username, password_hash, roles[], mfa_*)
identity_check(id, requester_id, patient_id, method, decision, doc_type, doc_last4, decided_by, decided_at)
job(id, type, payload, status, attempts, lease_until, last_error, created_at)
audit(id, ts, actor_type, actor_id, action, subject_type, subject_id, ip, ua_hash, details, prev_hash, hash)
```

- Codes, tokens and PINs are stored as hashes (Argon2id for low-entropy
  ones, SHA-256 for random 128-bit tokens).
- **The CNP is not stored on the portal.** For ROeID login, the bridge
  matches the CNP and returns only the hospital patient key.
- Every identifier in URLs is a random UUIDv7 or a 128-bit token.

## 6. Security controls

| Area | Control |
|---|---|
| Authentication | Argon2id passwords; mandatory 2FA (SMS OTP, TOTP, WebAuthn); re-authentication before download and before sensitive changes; account lockout and per-IP throttling (Symfony RateLimiter) |
| Session | Secure, HttpOnly, SameSite=Strict cookies; 15 min idle, 8 h absolute; session id rotated on login |
| Authorisation | Only through `Access` voters; deny by default; tests for every route × role |
| Input | Symfony Forms + Validator; strict JSON schemas on the bridge API |
| Output | Twig auto-escaping; strict CSP (no inline script), HSTS, `nosniff`, `frame-ancestors 'none'` |
| CSRF | Symfony CSRF tokens on every state-changing form |
| Files | Stored outside the web root under random names; served via `X-Accel-Redirect` after the access check; `Content-Disposition: attachment` |
| Uploads | Size and count limits, ClamAV, archive-bomb limits, no execution, DICOM parsing only on the bridge in a sandboxed process (systemd `ProtectSystem`, `NoNewPrivileges`, `PrivateNetwork`) |
| Secrets | Symfony secrets vault / environment files readable only by the service user |
| At rest | LUKS on the portal data volume; libsodium encryption for identity document scans and staged uploads |
| Audit | Every access to patient data, every grant change, every download, every staff action; hash-chained; exported daily to the internal network by the bridge |
| Dependencies | `composer audit` in CI; Debian security updates; pinned versions |

## 7. Deployment (Debian 13)

| Host | Packages | Services |
|---|---|---|
| `airlock-portal` (DMZ) | nginx, php8.4-fpm (+ pgsql, intl, sodium, mbstring), postgresql-17, clamav-daemon | `php-fpm`, `airlock-messenger@.service`, timers: cleanup, expiry, audit seal |
| `airlock-bridge` (internal) | php8.4-cli, dcmtk, orthanc, orthanc-gdcm (JPEG 2000), Weasis portable (vendored) | `airlock-bridge.service` (N workers), `orthanc.service` |

Orthanc on the bridge host is a **cache**: studies are moved in, packed and
deleted. It is not an archive. Its REST API listens on localhost only.

## 8. Sequences

### 8.1 Ticket redemption → download

```
Parent        Portal                        Bridge                 FHIR/Orthanc/PACS
  │ code ───────▶│ check hash, throttle         │                         │
  │◀─ SMS OTP ───│ send to phone on the ticket  │                         │
  │ OTP ────────▶│ grant(visit) + catalog.refresh job                     │
  │              │◀──── claim ──────────────────│── ImagingStudy ────────▶│
  │              │◀──── POST /bridge/catalog ───│                         │
  │ select ─────▶│ request (auto-approved) → pack.build job               │
  │              │◀──── claim ──────────────────│── C-MOVE ─────────────▶│
  │              │                              │── /media, add viewer    │
  │              │◀──── PUT /bridge/packs/{id} ─│                         │
  │◀─ email+SMS ─│ ready                        │                         │
  │ download ───▶│ re-auth, X-Accel-Redirect, count, audit                │
```

### 8.2 Upload → import

```
Uploader      Portal                         Bridge                    PACS
  │ tus chunks ─▶│ staging (encrypted)          │                         │
  │              │ ClamAV, archive checks → upload.import job             │
  │              │◀──── claim, GET content ─────│ dciodvfy, convert       │
  │              │                              │ FHIR match → exact?     │
  │              │                              │  yes: reconcile ─ C-STORE ─▶│
  │              │                              │  no:  → review queue    │
  │              │◀──── complete(result) ───────│                         │
  │◀─ email+SMS ─│                              │                         │
```
