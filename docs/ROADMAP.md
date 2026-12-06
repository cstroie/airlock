# Airlock Imaging Exchange — Roadmap

Status: draft v0.5, 2026-12-04 (Python stack, ADR 0015–0017; M12: HippoBridge as it is, SPEC D90–D95). Each milestone ends
with a demonstrable result. Size is relative effort (S < M < L), not a date.

**Team:** the radiologist leading the project (product owner, development)
and the head of the radiology department (sponsor, approvals). Operation
after go-live: radiology department + hospital IT. First-line support:
radiology department.

## Overview

```
M0 Foundations ─▶ M1 Core, access, audit, backups ─▶ M2 Bridge, keys, metrics, reconciliation
   ─▶ M3 Tickets ─▶ M4 Release & retrieval (report gate, preview, desk CD, deadlines)
   ══▶ PILOT 1 (entry: DPIA approved + security review)
   ─▶ M5 Representation, recovery, third-party release
   ─▶ M6 Uploads + CD ingest ══▶ PILOT 2
   ─▶ M7 Provider accounts ─▶ M8 ROeID (when approved) ─▶ M9 Hardening & go-live
   ─▶ M10 Staging readiness ─▶ M11 Accessibility ─▶ M12 Real HippoBridge and PACS
   ─▶ M13 Live status (SSE) ─▶ M14 lighttpd as a second web server
   ─▶ M15 Settings and accounts ─▶ M16 Share with the doctor ─▶ M17 Upload deduplication
   ─▶ M18 Language packs (+ Ukrainian)
   ─▶ Phase 2: communication campaign, inpatient and ER ticket desks
Track O (hospital, starts now, parallel)
```

## Track O — hospital prerequisites

| # | Item | Owner | Needed by |
|---|---|---|---|
| O1 | DPO: review and **approve** the DPIA and ROPA | DPO | Pilot 1 |
| O2 | HippoBridge: a dedicated Hipocrate service account for the bridge (a radiology account is used meanwhile, D90); RelatedPerson (parents) for all patients; orthopedics plan (SPEC Q1, Q2). The bridge has been run against the real HippoBridge on the hospital LAN (M12) | HippoBridge | M2 |
| O3 | PACS: register the Airlock AE title for C-FIND, C-GET and C-STORE; test PACS or test patients; test with `airlock.bridge echo/find/get` | Radiology IT | M2 |
| O4 | Choose the hosting option (HARDWARE § 2: two VMs / one server, two VMs / one OS); VMs and firewall per HARDWARE and ARCHITECTURE § 1 | Hospital IT, IT security | M4 |
| O5 | SMS gateway contract (EU, Art. 28 agreement, fraud protection, sender name) | Management | M3 |
| O6 | ROeID relying-party application | IT | M8 |
| O7 | Desk procedures (ID and relationship check, restrictions, CD export/ingest); staff training | Radiology, orthopedics desks | Pilot 1 |
| O8 | Approve the information notice and terms (docs/legal) | Legal, DPO | Pilot 1 |
| O9 | Email deliverability: SPF, DKIM, DMARC for the sending domain | Hospital IT | M3 |
| O10 | Budget: SMS, certificates, penetration test, optional hardware | Management | M3 |
| O11 | NIS2: entity type, DNSC registration, link to the incident procedure (compliance/REGULATORY § 1) | IT security officer | Pilot 1 |
| O12 | Confirm "not a medical device" (compliance/REGULATORY § 2) | Legal | Pilot 1 |
| O13 | Support: radiology contact, hours, script | Radiology | Pilot 1 |
| O14 | Legal points: children in care, third-party release visibility, retention (SPEC Q5–Q7) | Legal, DPO | M5 |
| O15 | Front-desk equipment (HARDWARE § 6) | Hospital IT | M3 |

## M0 — Foundations (S)

- [x] Specification, architecture, ADRs, compliance drafts, roadmap
- [x] ~~Symfony skeleton~~ → Python skeleton: FastAPI portal (3 vhosts), bridge CLI, CI, sample deploy units (ADR 0015)
- [x] DICOM layer: PACS client (C-ECHO, C-FIND, C-GET, C-STORE), preview rendering, DICOMDIR, JPEG 2000 lossless, matching, provenance mark; fake PACS for tests (ADR 0016)
- [x] Job queue on MariaDB/SQLite (ADR 0017)
- [x] Front-end design system and page prototypes (docs/DESIGN.md)
- [x] Local development setup (README); MariaDB in CI
- [ ] Debian 13 VM matching production
- [x] ruff, mypy (strict), pytest, pip-audit in CI
- [x] **Synthetic data**: public DICOM sample studies re-identified to fake patients; fake HippoBridge patients, parents, reports (M10, `airlock.staging`)
- [x] Fake HippoBridge (FHIR) for tests (`tests/bridge/fake_hippo.py`), and a runnable one for staging (M10)
- [ ] Staging host plan (HARDWARE § 4)

Exit: a fresh clone runs tests and both roles against a local database with synthetic data.

## M1 — Core domain, access, audit, staff, backups (M)

- [x] Entities and Alembic migrations (ARCHITECTURE § 5); access policy service, deny by default
- [x] Sessions, CSRF, rate limiter (own modules, ADR 0015); MariaDB accounts per process (unix_socket)
- [x] Age and representation rules (parent, guardian, institution; 16 and 18)
- [x] Restrictions with dual-control lifting (SPEC D46)
- [x] Hash-chained audit log + verification command (`airlock-admin audit-verify`, hourly timer)
- [x] Staff accounts, roles, TOTP; staff vhost; separate processes and users. WebAuthn moved to M9 (D47)
- [x] Database backups and a restore test (docs/OPERATIONS.md; CI runs backup → restore → verify)
- [x] Route × role test matrix
- [ ] Restore on the hospital staging host (needs O4)

Exit: staff log in with 2FA; every route tested for allowed and denied roles; backup restored on staging.
Status: met in CI on MariaDB 11.8; the staging restore waits for the host (O4).

## M2 — Bridge channel, keys, metrics, reconciliation (M)

- [x] Bridge API: mTLS + HMAC; schemas; job claim / lease / retry
- [x] Key and certificate procedures (SECURITY § 7, OPERATIONS § 8, `bridge-pki.sh`)
- [x] `catalog.refresh` (PACS C-FIND + HippoBridge), `catalog.reconcile`, withdrawals
- [ ] PACS acceptance tests against the hospital test PACS; review the storage SOP class list (ADR 0016) — waits on O3 (C-FIND by CNP tried on the real PACS in M12a)
- [x] Metrics endpoint and first alerts (ARCHITECTURE § 11, OPERATIONS § 9)
- [x] HippoBridge against the real endpoint (M12a: HTTP Basic, request matching, report state; D90–D92). Remaining: the dedicated service account (O2)

Exit: synthetic patients sync end to end; a study moved in the test PACS disappears from the portal within one cycle; a killed bridge releases its jobs.
Status: met against the fake PACS and fake HippoBridge (tests/bridge/test_sync_e2e.py) and a live nginx mTLS check; repeat on staging once O2–O4 are in place.

## M3 — Tickets and requester accounts (M)

- [x] Desk ticket issue: ID and relationship check form, restriction warning, receiver record, phone confirmation, print (A5 or 80 mm)
- [x] Redemption + SMS code; account creation; 2FA (SMS code; requester TOTP/WebAuthn in M9, SPEC D49); no open registration
- [x] Notifications (email, SMS) in RO/EN/HU: outbox and sender process; email confirmed by link
- [x] Abuse protection: rate limits, SMS budgets, proof-of-work, honeypot (SECURITY § 3)
- [ ] SMS gateway adapter for the contracted provider — waits on O5; SPF/DKIM/DMARC — O9

Exit: at the radiology desk, a verified parent receives a ticket and sees that visit on the portal.
Status: met in tests (`tests/portal/test_tickets.py`) and in a browser run against a local
build; on staging once the SMS gateway (O5) is contracted.

## M4 — Release and retrieval (L)

- [x] Report gate; orthopedic report attachment (interim); exceptions with motivation; holds
- [x] Requests: preview and/or pack; variant; limits; duplicate merging
- [x] `preview.render` + mobile preview viewer ("not for diagnosis")
- [x] `pack.build`: C-GET, DICOMDIR, JPEG 2000 option, reports, README, manifest; viewer as separate download
- [x] Downloads: re-authentication, `X-Accel-Redirect`, Range, 7 days / 3 downloads
- [x] **Desk requests and CD/USB export** (ISO option)
- [x] **Deadline tracking** dashboard and escalation
- [x] Per-patient access history page
- [x] Capacity controls (ARCHITECTURE § 9)

Exit: on staging, a released CT is previewed on a phone in < 5 min and its pack opens in Weasis and imports into a PACS; a desk CD is produced from the same pipeline.

### ▶ Pilot 1 — radiology and orthopedics outpatient desks

Entry criteria: **DPIA approved (O1)**, **security review done**, O4, O7, O8, O11, O12, O13 complete.
Scope: ticket method; families who agree; a few weeks.
Handling of problems: procedures and settings are tuned, the pilot continues; incidents follow the legal procedures.
Measure: KPI K1–K11, K16, K20–K26.

## M5 — Representation, recovery, third-party release (M)

- [x] Front-desk verification (D) incl. guardians and institutional representatives
- [x] Remote documents (R) for adults, verifier queue, deletion after decision
- [x] Teen accounts via D
- [x] Account recovery through D / R; account closure (E with M8)
- [x] **Third-party release**: recipient, legal basis, motivation, document, dual approval, PIN delivery, tracking
- [x] History requests beyond the window with approval (M4: studies outside the window wait for radiology)

Exit: every representation type can be created, used and ended; a third-party release is delivered and fully traceable.

## M6 — Uploads and CD ingest (L)

- [x] tus resumable upload; browser DICOM summary; encrypted staging; ClamAV; archive limits (M6a)
- [x] One-time provider links; patient/parent uploads (always reviewed) (M6a)
- [x] **Desk CD ingest** with in-place match confirmation (M6a, M6c)
- [x] Bridge import: validation, conversion, match, automatic import for providers, reconciliation, provenance mark, C-STORE, verification (M6b)
- [x] Review queue with thumbnails and match differences (M6c)

Exit: provider upload with matching identity imports automatically with `EXT-PRV`; a patient upload waits for review; a desk CD imports with `EXT-CD`.

### ▶ Pilot 2 — uploads and ingest

Partner providers via one-time links, patient uploads, desk ingest. Measure K12–K15.

## M7 — Provider accounts (S)

- [x] Institution registry, provider users with 2FA; provider sign-in on the public site (M7a)
- [x] Uploads from provider accounts with a declared patient identity, resolved on the bridge (M7b; unknown patients: SPEC Q4)

## M8 — ROeID / eIDAS (S–M)

OIDC login; CNP match on the bridge; own-records grant; teens if allowed. Depends on O6.

- [x] M8a: OIDC relying party (PKCE, state, nonce, JWKS signature check), sign-in and
  account creation, linking from the account page, sealed CNP, own-records grant (SPEC D81–D84)
- [x] M8b: `eid.match` on the bridge (HippoBridge lookup by CNP, exact names and birth date;
  the patient is published in the catalog, only the hospital key returns) (SPEC D85)
- [ ] Teens (16–17) on their own account: pending SPEC Q3 (`AIRLOCK_EID_MIN_AGE`)

## M9 — Hardening and go-live (M)

- External penetration test and fixes
- [x] Fuzzing of upload handling (`tests/fuzz`: names, archives, DICOM headers, tus headers;
  `AIRLOCK_FUZZ_ITERATIONS` for long runs). Found and fixed: unicode digits in tus headers
  (500), decoder errors escaping archive expansion, a leading `/` in truncated file names
- [x] WebAuthn for staff (SPEC D47, D86–D87), in-house relying party
- [x] TOTP and WebAuthn (passkeys) as options for requesters (SPEC D49, D88–D89)
- DPIA final sign-off; ROPA final; NIS2 measure mapping complete
- [x] `docs/INSTALL.md`, operations runbook (backups, restore, rotation, incidents)
- Load test; WCAG 2.1 AA review; native-speaker review of EN and HU
- [x] Management dashboard and monthly KPI report (staff *Indicators*, CSV, `airlock-admin indicators`)

Exit: go-live approved by management, IT security and the DPO (docs/GO-LIVE.md § 7).

## M10 — Staging readiness (S)

The staging host arrives before the hospital's test systems (O2–O4): deploy, check and
exercise the portal there with synthetic data, then repeat the waiting acceptance items.

- [x] `airlock-admin preflight --role <role>`: keys per process, production flags, files
  directory, clamd, notification backends, schema revision (INSTALL § 2.8)
- [x] CI release build: wheel, hashed requirements per role, checksums; installed-wheel smoke test
  (`build-release.sh`, `smoke-release.sh`). Found: the bridge extra lacked SQLAlchemy
- [x] Synthetic data on staging: `python -m airlock.staging roster|hippo|pacs`, staging-only units
  (docs/STAGING.md). Found: the bridge followed FHIR `next` links to any host, with its token
- [x] Load-test script for staging (`deploy/scripts/load-test.py`, STAGING § 6); a short run in the
  release smoke test

Exit: a clean Debian 13 host installed from INSTALL.md passes preflight and the acceptance
checks with synthetic data.

## M11 — Accessibility and pilot polish (S)

- [x] Automated WCAG 2.1 A/AA checks: axe-core on every page a crawler reaches as anonymous,
  requester, staff and provider, light and dark, RO/EN/HU (`tests/a11y`, CI job
  `accessibility`). Found and fixed: contrast of faint text, the signal colour and the
  waiting status on light paper; the staff masthead subtitle in both schemes
- [x] Keyboard and focus on every crawled page (`tests/a11y/test_keyboard.py`): the first Tab
  is the skip link and it moves focus into `main`; Tab follows document order, reaches every
  visible link and button and leaves the page (no traps: code cells, uploader, WebAuthn,
  TOTP), Shift+Tab retraces it; every stop shows a focus ring. A form error takes focus,
  marks its field `aria-invalid`, describes it and links to it (`form_errors.ERROR_FIELDS`,
  `js/form-error.js`)
- [x] Staging SMS outbox: `AIRLOCK_NOTIFY_SMS_BACKEND=staging` keeps messages to the
  synthetic `+40 700 000` range for 24 hours and refuses every other number;
  `AIRLOCK_STAGING=true` shows them on the staff site (`/staging/outbox`); preflight flags
  both (STAGING § 3)
- [x] Go-live checklist (`docs/GO-LIVE.md`): hospital prerequisites, CI evidence, staging
  acceptance per milestone (M1–M10 exit criteria), security, accessibility and languages,
  production host, sign-off

Exit: no automated WCAG violations; the manual review (M9) starts from a clean baseline.

## M12 — HippoBridge and PACS as they are (M)

The bridge was first built against a guessed FHIR profile. M12 rebuilds it on the real
HippoBridge and PACS, tried on the hospital LAN with a radiology account. Decisions: SPEC D90–D95.

- [x] M12a: HippoBridge access by HTTP Basic; hospital key = Hipocrate patient id; CNP found with
  `Patient?q=`; PACS C-FIND and imports under the CNP (the portal never sees it); studies matched
  to Hipocrate requests by CNP, modality and day, no shared accession (D90, D91); report text
  rendered as PDF on the bridge (fpdf2); fake HippoBridge and staging stand-in serve the real
  shapes; `airlock.bridge hippo` diagnostic; test suite 30+ min → 1.5 min (SQLite without fsync)
- [x] M12b: studies without a Hipocrate request (orthopedics room, emergencies) are complete after
  the quiet period and can be released without report (D93)
- [x] M12c: staff *Find a patient* by Hipocrate id, CNP or name through a `patient.search` job;
  sealed query, candidates without CNP, purged after an hour (D94); final report = validation
  date on the study page (D92)
- [x] M12d: HippoBridge through `/fhir` only; request state from `DiagnosticReport.status` (D90, D92)
- [x] M12e: patient identity by `cnp_hash` (HMAC-SHA256, key `AIRLOCK_BRIDGE_CNP_HASH_KEY` on the
  bridge host); all Hipocrate ids of a patient (`patient_key`); automatic merge of duplicates;
  migration 0016 (D95; upgrade steps in INSTALL § 2.2)
- [ ] Dedicated Hipocrate service account for the bridge instead of a radiology account (O2, SPEC Q2)
- [ ] Orthopedic studies and reports through HippoBridge (SPEC Q1; Phase 2)
- [ ] Repeat the matching rule (D91) on a sample of real studies; record the share left without a
  request (two studies claiming one request go to neither)

Exit: on staging against the hospital's test PACS and HippoBridge, a test patient's studies
are listed with the right requests and report state, a report PDF is produced, staff find the
patient by name and by CNP, and two records of one person merge.

## M13 — Live status over SSE (S–M)

While a parent waits for a pack or a preview, and while staff wait for a patient search, the
page stays open and the server pushes what is happening, how far it is and the state
(Server-Sent Events, SPEC D96). The notification (email, SMS) stays the reliable signal; the
page falls back to the manual refresh when the stream is not available.

- [x] Job progress: `job.progress` (stage, done, total, part), `POST /bridge/jobs/{id}/progress`,
  bridge handlers report (`pack.build`: retrieving n of m instances, JPEG 2000, DICOMDIR,
  uploading; `preview.render`; `upload.import`; `patient.search`; `catalog.refresh`); migration 0017
- [x] Stream endpoints: request page (public) and patient search (staff); same access rules as the
  page, no patient data in events, bounded lifetime, per-process cap
- [x] Client: `js/live-status.js` (EventSource, reload on a final state, polite live region),
  no-JS fallback unchanged
- [x] Web server: streaming settings for nginx (two `events` locations) and lighttpd; the per-IP connection limit counts open streams (SECURITY § 3.1)
- [x] Tests: events, ownership, cap, progress reporting, route matrix; a real browser follows a building request and reloads when it is ready (`tests/a11y/test_live.py`); axe and keyboard checks cover the new box

Exit: on staging, a requested pack shows its stages and instance counts on the open page and the
page switches to the download when ready; a staff search shows its candidates without a click.

## M14 — Second web server: lighttpd (S–M)

nginx stays the reference. lighttpd 1.4.74+ (Debian 13: 1.4.76) is supported for hospitals that
standardise on it. The application stays neutral: the file-sending header and the client
certificate headers are configuration (SPEC D97).

- [x] `AIRLOCK_WEB_SERVER` = `nginx` (`X-Accel-Redirect`) | `lighttpd` (`X-Sendfile`); `AIRLOCK_ACCEL_REDIRECT=false` still means the application sends files
- [x] `deploy/lighttpd/`: the three vhosts (public, staff, bridge mTLS), static files, protected files, streaming
- [x] Bridge mTLS without nginx variables: verified-client header and pinning by certificate name, `AIRLOCK_BRIDGE_CLIENT_CNS` (INSTALL, SECURITY § 7)
- [x] Differences documented: no `limit_req`/`limit_conn` (nftables rules and application limits), bandwidth shaping per connection from the first byte
- [x] Tested on a running lighttpd (CI: `tests/deploy/test_lighttpd.py`): files with Range, SSE as it happens, mTLS accept and refuse, Unix-socket upstreams, forged headers, hosts and networks
- [x] INSTALL, OPERATIONS, SECURITY and HARDWARE name both servers
- [ ] The INSTALL smoke checks on a staging host with lighttpd (needs the staging host, O4)

Exit: the INSTALL smoke checks pass on a host with lighttpd instead of nginx.

## M15 — Settings and accounts (M)

Administrators manage the institution's parameters and the staff accounts on the staff site; everyone has a page for
their own details (SPEC D98, SECURITY § 14).

- [x] `setting` table (migration 0018), closed typed list with bounds, applied within seconds in every process without a restart; `airlock-admin` jobs use it too
- [x] *Institution and parameters*: institution names per language, retention, limits, sessions and codes, notification recipients
- [x] Staff administration: create, roles, one-time password, second-factor reset, disable and enable, sign out, role review; no self-edit, one active administrator always
- [x] *My account*: name, language (also remembered at sign-in), password (other sessions end), new authenticator app, sessions, recent activity
- [x] Fresh password check (`/reauth`) before every sensitive change; all changes audited
- [x] Staff database account may write `staff`, `staff_role`, `setting` (accounts.sql); trade-off documented
- [x] Tests: parameters (change, defaults, bounds, other process, names), accounts, reauth, My account
- [ ] Staging check of the GO-LIVE rows (needs the staging host, O4)

## M16 — Share with the doctor (M)

A parent forwards a request's result to the child's doctor, who needs no account. The access is granted by the parent
from their account, limited and revocable. Decisions (2026-12-05): PIN, everything of a study, never longer than the parent's access.

- [x] Parent picks a ready request (or study) and enters the doctor's email; the portal emails the link, no patient data in the message
- [x] Proof of access: a PIN shown to the parent, who passes it on (the doctor's phone is not required); PIN attempts limited and locked like the release PIN of third parties
- [x] Scope: everything related to the study: images, preview, report and the viewer download
- [x] Validity: chosen by the parent but never beyond the parent's own access to that study; the share ends when that access ends (restriction, hold, withdrawal, account closure, the 18th birthday rules of access.policy) and is re-decided at every file request
- [x] Parent sees who opened what and when, and can revoke at any time; the doctor sees only the shared studies
- [x] Rate limits, audit, tests, GO-LIVE rows
- [ ] Staging check of the GO-LIVE rows (needs the staging host, O4)

## M17 — Upload deduplication against the PACS (S–M)

After the safety checks pass, the bridge asks the PACS what it already holds. Decisions (2026-12-05): conflicts are flagged and refused with
an explanation; a partly present study imports only whole series that are missing.

- [x] Only real DICOM is considered (anything else in a zip or folder is ignored, as today)
- [x] Per study, series and instance: StudyInstanceUID, SeriesInstanceUID, SOPInstanceUID looked up by C-FIND, study level first
- [x] Study absent: imported as before. Study present: only series whose SeriesInstanceUID is absent are imported, as whole series
- [x] A series already present is skipped whole, even when the upload has instances the PACS lacks: instances are never added to an existing series
- [x] Conflict (same UID, different content: patient, study date, modality, or the same instance count with differing SOP instances in a present series; a different count alone is a skip, see D100): the upload of that study is refused, flagged for staff, never overwritten
- [x] The refusal and every skip carry an explanation shown to the uploader (parent or provider) and on the staff review page: new, already in the PACS, refused with the reason
- [x] Tests with a fake PACS: all present, partly present (whole new series imported, present series skipped), none, conflicting content
- [ ] Staging check against the hospital's test PACS: series- and image-level C-FIND are supported (needs the staging host, O4)

## M18 — Language packs (M)

English is built in and always on. Every other language is a pack that administrators activate or deactivate. Decisions (2026-12-05): English
becomes the fallback; packs and translations come in through the repository; the first draft of Ukrainian is produced here and reviewed by a native speaker.

- [x] Pack format: `locale/<code>/messages.po` plus metadata (code, English and native name, direction); the `.po` keys stay the message ids (`pack.json`: code, names, `dir`, `status`, `default_active`, `staff`)
- [x] English is the fallback and the source of keys (today Romanian is): a missing key in a pack shows the English text, never the bare key
- [x] Romanian and Hungarian are shipped packs, active by default; Ukrainian ships inactive until the review is done
- [x] *Languages* page for administrators (permission `settings.admin`, fresh password, audited): activate or deactivate, completeness per pack, default language for new visitors; at least English stays on
- [x] Translators work in the repository: `airlock-admin lang-template` writes the full template (all keys, English reference text, context comments, `%(name)s` placeholders) and `airlock-admin lang-check` validates a pack (every placeholder present, no unknown keys, completeness); CI runs the check on every pack
- [x] Language switcher, `Accept-Language` negotiation, the staff language setting (M15) and the SMS and email templates use only active packs; deactivating a language moves those who chose it to English
- [ ] Ukrainian: draft of the whole interface and of the messages sent to parents; native-speaker review before activation — done for the public interface and the messages to parents; the staff interface stays English by decision (2026-12-06); **native-speaker review before activation is open**
- [x] Right-to-left readiness (a `dir` attribute per pack) without shipping an RTL language yet
- [x] Tests: fallback to English, placeholder validation, activate and deactivate, negotiation with inactive packs, completeness count; a11y crawl in Ukrainian
- Scope decision (2026-12-06): only the public portal is translated into every pack; the staff interface exists in Romanian and English, other packs fall back to English there (`staff` flag in `pack.json` decides which languages staff may choose).

## Phase 2 (after go-live)

- Communication: posters, leaflets, hospital web page, desk scripts
- Ticket issuing at inpatient wards and the emergency department
- Orthopedic reports from HippoBridge (when available)
- Deferred items: diagnostic web viewer, STOW-RS, delegation, heirs' access
