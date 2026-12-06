# Airlock Imaging Exchange — Go-live checklist

Status: v1.0, 2026-12-03 (M11). One sheet for the go-live decision (ROADMAP M9 exit:
approved by management, IT security and the DPO). Each line is evidence, not intent: a date,
a name and where the result is kept. Copy this file per go-live (Pilot 1, Pilot 2) and fill
it in; a line that does not apply is struck out with the reason.

Legend: **CI** checked on every commit · **STG** run on the staging host · **PRD** run on the
production host · **ORG** a hospital decision or document.

---

## 1. Hospital prerequisites (ROADMAP track O)

| # | Item | Owner | Evidence | Done |
|---|---|---|---|---|
| O1 | DPIA and ROPA approved | DPO | signed DPIA, ROPA entry | ☐ |
| O2 | HippoBridge test endpoint used for the M2 acceptance run | HippoBridge | § 3, M2 lines | ☐ |
| O3 | Airlock AE title registered on the PACS (C-FIND, C-GET, C-STORE) | Radiology IT | `airlock.bridge echo` output | ☐ |
| O4 | Hosting option chosen; VMs and firewall as HARDWARE and ARCHITECTURE § 1 | Hospital IT | firewall rule export | ☐ |
| O5 | SMS gateway contract and Art. 28 agreement; sender name | Management | contract number | ☐ |
| O6 | ROeID relying party (only if eID sign-in is enabled) | IT | client id issued | ☐ |
| O7 | Desk procedures and staff training | Radiology, orthopedics | attendance list | ☐ |
| O8 | Information notice and terms approved | Legal, DPO | docs/legal versions | ☐ |
| O9 | SPF, DKIM, DMARC for the sending domain | Hospital IT | DMARC report, test mail headers | ☐ |
| O10 | Budget (SMS, certificates, penetration test) | Management | approval | ☐ |
| O11 | NIS2 entity type, DNSC registration, incident procedure link | IT security | registration number | ☐ |
| O12 | "Not a medical device" confirmed | Legal | memo | ☐ |
| O13 | Support contact, hours, script | Radiology | published on the colophon | ☐ |
| O14 | Legal points SPEC Q5–Q7 answered | Legal, DPO | SPEC updated | ☐ |
| O15 | Front-desk equipment (HARDWARE § 6) | Hospital IT | inventory | ☐ |

Pilot 1 needs O1, O4, O7, O8, O11, O12, O13 (ROADMAP). O2, O3, O5, O9 are needed for the
acceptance runs below.

## 2. Build and code (CI)

| Check | Where | Expected | Done |
|---|---|---|---|
| Release commit tagged; CI green on it (test, portal-without-dicom, backup-restore, accessibility, release) | GitHub Actions | all jobs pass | ☐ |
| Release artefact from that run (`build-release.sh`), `SHA256SUMS` verified on both hosts | `release` job | checksums match | ☐ |
| `pip-audit` clean, or each finding assessed | `test` job | no unassessed finding | ☐ |
| Route × role matrix | `tests/portal` | every route allowed and denied as intended | ☐ |
| Upload fuzzing, long run (`AIRLOCK_FUZZ_ITERATIONS=100000`) | `tests/fuzz` | no failure | ☐ |
| WCAG 2.1 A/AA (axe) and keyboard checks, RO/EN/HU, light and dark | `accessibility` job | 0 violations | ☐ |

## 3. Staging acceptance (STG)

Run on the staging host installed from INSTALL.md with the release above (STAGING.md).
With stand-ins first; the lines marked † again with the hospital's test systems.

| Milestone | Check | Expected | Done |
|---|---|---|---|
| M10 | `airlock-admin preflight --role` public, staff, bridgeapi, admin, notify | only the staging findings of STAGING § 3 | ☐ |
| M1 | Backup, then restore test (OPERATIONS § 5) | `restore: OK`, audit chain intact | ☐ |
| M1 | Staff sign-in with password and TOTP; with a security key | home page; refused without the second factor | ☐ |
| M2 † | `catalog.refresh` of a test patient; study moved in the PACS | studies listed; the moved one gone within one cycle | ☐ |
| M2 | Bridge stopped mid-job | the job is released and retried after the lease | ☐ |
| M3 † | Desk ticket to a parent; redeem with the SMS code | the visit is visible on the portal | ☐ |
| M4 † | Released CT: preview on a phone; pack in Weasis; import into a PACS; desk CD | preview < 5 min; pack opens and imports; CD reads | ☐ |
| M5 | Each representation type created, used, ended; third-party release with PIN | traceable in the audit log | ☐ |
| M6 † | Provider upload with matching identity; patient upload; desk CD ingest | `EXT-PRV` auto import; review queue; `EXT-CD` | ☐ |
| M6 | EICAR test file uploaded | rejected, AV hit audited | ☐ |
| M7 | Provider user signs in with 2FA and uploads with a declared identity | resolved on the bridge | ☐ |
| M8 † | ROeID sign-in on the test IdP (if enabled) | account linked; own-records grant for a CNP match | ☐ |
| M9 | `airlock-admin indicators --month <month>` | KPI CSV produced | ☐ |
| M12 † | `python -m airlock.bridge hippo --patient <Hipocrate id>` and `catalog.refresh` of test patients | each study shows its request and report state; studies with ambiguous requests are listed without a report | ☐ |
| M12 † | Staff *Find a patient* by name and by CNP; same person under two Hipocrate ids | candidates without CNP; one patient after the next refresh (audit `patient.merge`) | ☐ |
| M12 | `AIRLOCK_BRIDGE_CNP_HASH_KEY` set on the bridge host only, offline copy kept (INSTALL § 2.4) | preflight OK; key never changed | ☐ |
| M13 | Request a pack for a test CT; keep the page open on a phone | stage and instance count move; the page switches to the downloads when ready; the SMS still arrives | ☐ |
| M13 | Staff *Find a patient* by name | the page fills in by itself; no Check click | ☐ |
| M13 | Close the browser mid-build; reopen the request | the current stage is shown at once | ☐ |
| M14 † | On a lighttpd host: INSTALL § 2.7 checks, a pack download with a resumed Range, the bridge from its host | all pass; `airlock-admin preflight --role bridgeapi` shows the name pin (`AIRLOCK_BRIDGE_CLIENT_CNS`) | ☐ |
| M15 | As administrator: change *Pack available for* to 10 days; open a request page as a parent | the new value applies within 10 s on all three sites; the audit log shows the change | ☐ |
| M15 | Create an account, sign in with the one-time password, set a new one, enrol the app | first sign-in forces the change; roles apply; *My account* shows the sessions | ☐ |
| M15 | Reset that person's second factor; disable the account | their sessions end at once; sign-in is refused | ☐ |
| M16 | As a parent open a ready request, *Share with the doctor*: choose the studies, a test mailbox, 3 days | the email has a link and no patient data; the PIN is shown once on screen | ☐ |
| M16 | As the doctor open the link, enter the PIN, open a preview, a report and download the pack | only the shared studies appear; the parent's page lists each opening | ☐ |
| M16 | Place a hold on a shared study; then lift it; then revoke the share | the doctor is refused at once while held; the revoked link answers "not available" | ☐ |
| M17 | Upload by a provider link a study the PACS already holds, then the same study plus one new series | the first is skipped as already there, the second imports only the new series; the uploader's page says so | ☐ |
| M17 | Upload a study with the PACS's UID but another date | refused and flagged for staff; nothing stored; the review page names the reason | ☐ |
| M10 | Load test (STAGING § 6): 20 clients, 120 s, public pages | p95 < 500 ms, no 5xx; signed-in pages < 1 s | ☐ |

## 4. Security (ORG, STG)

| Check | Owner | Expected | Done |
|---|---|---|---|
| External penetration test on staging; findings fixed or accepted in writing | IT security | report and retest | ☐ |
| Keys generated on the production hosts, not copied from staging (SECURITY § 7) | Admin | key ceremony record | ☐ |
| Bridge client certificates pinned (`AIRLOCK_BRIDGE_CLIENT_FINGERPRINTS`) | Admin | preflight OK | ☐ |
| Staff site not reachable from the Internet; bridge port refuses connections without a certificate | IT security | INSTALL § 4 | ☐ |
| Monitoring and alerts wired (ARCHITECTURE § 11, OPERATIONS § 9) | Hospital IT | test alert received | ☐ |
| Incident procedure rehearsed (OPERATIONS § 19, NIS2 reporting) | IT security, DPO | tabletop notes | ☐ |

## 5. Accessibility and languages (ORG)

| Check | Owner | Expected | Done |
|---|---|---|---|
| Manual WCAG 2.1 AA review: screen reader (NVDA, VoiceOver), zoom 200 %, reflow at 320 px | reviewer | findings fixed or listed | ☐ |
| Native-speaker review of EN and HU | translators | catalogs updated | ☐ |

## 6. Production host (PRD)

| Check | How | Expected | Done |
|---|---|---|---|
| Installed from INSTALL.md with the release of § 2 | INSTALL § 2, § 3 | — | ☐ |
| Preflight, every role | INSTALL § 2.8 | 0 failed; warnings explained here | ☐ |
| No staging setting: `AIRLOCK_STAGING` unset, SMS backend `http`, e-mail `smtp`, `AIRLOCK_NOTIFY_ENV=prod` | preflight | OK lines | ☐ |
| Acceptance checks | INSTALL § 4 | all as expected | ☐ |
| First backup taken and restored on staging | OPERATIONS § 4, § 5 | `restore: OK` | ☐ |
| Staff accounts created per role, second factor enrolled; no shared accounts | OPERATIONS § 3 | list signed by radiology head | ☐ |
| Test ticket to a staff volunteer, then revoked; the test account closed | desk | audit shows issue, redeem, close | ☐ |

## 7. Decision

| Role | Name | Date | Signature |
|---|---|---|---|
| Management | | | |
| IT security | | | |
| DPO | | | |

Open items accepted for go-live (with owner and date):

-
