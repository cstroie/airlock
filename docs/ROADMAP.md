# Airlock Imaging Exchange — Roadmap

Status: draft v0.1, 2026-12-03. Each milestone ends with a demonstrable result
and its exit criteria. Size is relative effort (S < M < L), not a date.

## Overview

```
M0 Foundations ─▶ M1 Core & access ─▶ M2 Bridge channel ─▶ M3 Tickets + SMS ─▶ M4 Retrieval ══▶ PILOT 1
                                                                                     │
                       M5 Identity D/R, restrictions, age rules ◀────────────────────┤
                       M6 Upload pipeline ═════════════════════════════════════════▶ PILOT 2
                       M7 Provider accounts
                       M8 ROeID (when the external approval arrives)
                                                                   ─▶ M9 Hardening & go-live
Track O (organisational, starts now, runs in parallel)
```

## Track O — organisational prerequisites (start now: long lead times)

| # | Item | Needed by |
|---|---|---|
| O1 | Appoint / involve the DPO; review the DPIA and ROPA drafts | M4 (pilot), M9 |
| O2 | FHIR gateway: list of resources, profiles, a test endpoint with test patients | M2 |
| O3 | PACS: register the Orthanc AE title (C-MOVE, C-STORE); a test PACS or test patients | M4 |
| O4 | Network: DMZ VM, internal VM, firewall rules (ARCHITECTURE § 1), certificates | M4 |
| O5 | SMS gateway contract (EU provider, Art. 28 agreement) | M3 |
| O6 | ROeID relying-party application | M8 |
| O7 | Front-desk and radiology procedures; staff training | Pilot 1 |
| O8 | Privacy notice and terms in RO / EN / HU | Pilot 1 |
| O9 | Decide the open questions (SPEC § 15) | as listed per milestone |

## M0 — Foundations (S) — *mostly done*

- [x] Specification, architecture, ADRs, compliance drafts
- [x] Symfony skeleton, two roles, CI, sample deploy units
- [ ] Development environment: Debian 13 VM (Vagrant) or documented local setup with PostgreSQL
- [ ] PostgreSQL service in CI; coding standard (php-cs-fixer); static analysis (phpstan) in CI
- [ ] Fakes: in-memory FHIR client and Orthanc client for tests and demos

Exit: a fresh clone runs `composer test` and starts both roles against a local database.

## M1 — Core domain, access control, audit, staff (M)

- Entities and migrations: requester, patient stub, grant, restriction, study, staff, audit
- `Access` voters: the single authorisation path; deny by default
- Age rules: parent grants end at 18; patient's own grant from 16
- Audit log: append-only, hash-chained, with a verification command
- Staff accounts: local, Argon2id, TOTP 2FA, roles; back-office shell on the staff host only
- Route × role test matrix

Exit: staff log in with 2FA; every route has tests for allowed and denied roles; the audit chain verifies.

## M2 — Bridge channel and jobs (M)

- Bridge API: mutual TLS + HMAC signatures, schema-validated payloads
- Job table with claim / lease / heartbeat / retry / fail-to-staff-queue
- Bridge loop (`airlock:bridge:run`), systemd unit, graceful stop
- FHIR client (real + fake); `catalog.refresh` job

Exit: with the fake FHIR, a catalog refresh fills the portal's patient and study stubs end to end; a killed bridge releases its jobs.

Depends on: O2 for the real FHIR client.

## M3 — Visit tickets and requester accounts (M)

- Back-office: print a visit ticket (PDF with QR) from an accession number
- Ticket redemption + SMS one-time code to the phone on file
- Requester accounts: registration, password, 2FA (SMS, TOTP; WebAuthn later), recovery
- Notifications: email and SMS behind interfaces, RO / EN / HU templates
- Rate limits and lockouts on login, ticket and OTP endpoints

Exit: a parent redeems a ticket, creates an account and sees that visit's studies.

Depends on: O5; open question 5 (who prints tickets).

## M4 — Retrieval (L)

- Requests: select studies, choose variant (original / JPEG 2000 lossless), auto-approval rules
- Bridge `pack.build`: C-MOVE via Orthanc, `/media`, transcoding, Weasis, README, manifest, ZIP64
- Chunked pack upload to the portal with checksum
- Download: re-authentication, `X-Accel-Redirect`, HTTP Range, 7 days / 3 downloads
- `report.fetch` and the "report ready" notification
- Study completeness check; cleanup timers (packs, Orthanc cache)
- Per-patient access history page

Exit: on the test PACS, a 1 GB CT pack is built in under 15 min and opens in Weasis and in another hospital's PACS import.

### ▶ Pilot 1 — internal

Staff families and volunteers, ticket method only, a few weeks. Requires O1, O3, O4, O7, O8.
Measure: success rate, support calls, pack sizes, times.

## M5 — Identity methods D and R, restrictions (M)

- Front-desk verification and parent–child linking (method D)
- Remote document upload, encrypted, verifier queue, deletion after decision (method R)
- Custody restrictions with immediate suspension; dual control on lifting
- Confidential study flag; history requests beyond the window with radiology approval

Exit: all four DPIA risks R1, R9, R10 measures demonstrably in place.

## M6 — Upload pipeline (L)

- tus resumable upload; browser-side DICOM summary; encrypted staging
- ClamAV, archive limits
- One-time upload links (staff-created) and patient/parent uploads
- Bridge `upload.import`: validation, PDF/JPEG/PNG conversion, FHIR match, exact-match rule, reconciliation, C-STORE, verification
- Radiology review queue with thumbnails and match differences

Exit: an external CD with the CNP imports automatically and correctly; a mismatched one lands in the queue; nothing reaches PACS without passing the rule or review.

### ▶ Pilot 2 — uploads

A few partner providers through one-time links, plus patient uploads.
Measure: share of automatic imports, review workload.

## M7 — Provider accounts (S)

- Institution registry, provider users with 2FA, upload for referred patients

Depends on: open question 2 (unknown patients).

## M8 — ROeID / eIDAS login (S–M)

- OIDC integration; CNP matched on the bridge; own-records grant

Depends on: O6. Can be scheduled whenever the approval arrives.

## M9 — Hardening and go-live (M)

- External penetration test and fixes
- DPIA sign-off by the DPO; final ROPA
- `docs/INSTALL.md` and operations runbook (backups, restore test, certificate rotation, key rotation, incident response)
- Monitoring and alerting (job failures, cleanup failures, disk, certificate expiry)
- Load test (concurrent pack builds, large uploads)
- WCAG 2.1 AA review; translation review by native speakers

Exit: go-live approval by management, IT security and the DPO.

## Deferred (after go-live)

Online viewer, STOW-RS for machines, ISO images, delegation to third parties, heirs' access.
