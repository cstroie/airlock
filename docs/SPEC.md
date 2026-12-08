# Airlock Imaging Exchange — Specification

Status: **draft v0.2** (2026-12-03) — after the gap review. Items marked
**[OPEN]** need a decision; items marked **[VERIFY]** are assumptions about
laws, vendors or hospital systems that must be checked.

Related: [ARCHITECTURE](ARCHITECTURE.md) · [SECURITY](SECURITY.md) ·
[ROADMAP](ROADMAP.md) · [KPI](KPI.md) · [ADRs](adr/) ·
[compliance](compliance/) · [legal drafts](legal/)

---

## 1. Purpose

Airlock Imaging Exchange (code name `airlock`) is a hospital-operated service
that:

1. **Releases imaging** — patients, and the legal representatives of minor
   patients, request and receive their imaging studies with the report:
   online preview, download, or CD/USB at the front desk.
2. **Receives imaging** — patients, parents and external providers send
   studies performed elsewhere (online, or as a CD brought to the front desk);
   they are reconciled to the hospital patient and imported into PACS.
3. **Releases to third parties** — hospital staff release studies to outside
   parties (other hospitals, doctors, courts, police), tracked, motivated and
   documented.

Context: a **pediatric hospital in Romania**. Most requesters are parents.
GDPR and Romanian national law apply.

Ownership: the **radiology department** and the **hospital IT staff**.
Product owners: the radiologist leading the project and the head of the
radiology department. First-line support: the radiology department.

## 2. Glossary

| Term | Meaning |
|---|---|
| Portal | The public web application in the DMZ (patients, providers, staff back-office). |
| Bridge | The internal worker. Only the bridge talks to PACS and HippoBridge. |
| HippoBridge | The hospital's internal FHIR front of the Hipocrate HIS/RIS (D90). Functional for radiology; not yet for orthopedics. |
| Requester | A person with a portal account who asks for access to a patient's studies. |
| Legal representative | Parent with parental authority, guardian, or the institution holding legal representation of a child in care. |
| Grant | A record that a requester may access a patient's studies, with scope, legal basis and validity. |
| Ticket | A one-time access code issued at a front desk, for one visit, to a verified legal representative (or adult patient). |
| Release | Making a study visible and downloadable for a grant. |
| Report gate | The rule that a study is released only with its final report (§ 5). |
| Pack | The downloadable ZIP for one request. |
| Preview | A mobile-friendly online view of rendered images. **Not for diagnosis.** |
| Hospital patient ID | The Hipocrate patient id: the portal's *hospital key*. The PACS files patients under the CNP, or under this id when there is no CNP (D90). The only reliable key for newborns and foreign patients. |
| Accession | On the portal: the **Hipocrate request** a study was made for (D91). PACS accession numbers are not used: they do not match the HIS. |
| CNP | Romanian personal numeric code. |
| Provenance mark | The tags that identify an imported external study and its source (§ 10.5). |

## 3. Actors and roles

### 3.1 External

| Actor | Can |
|---|---|
| **Adult patient** (≥ 18) | Access own studies; upload own external studies. Delegation to others **[OPEN]**. |
| **Teen patient** (16–17) | Hold an own grant to own studies (§ 4.4). Parents keep access in parallel. |
| **Parent** (with parental authority) | Access a linked child's studies until 18; upload studies for the child. |
| **Guardian** | As a parent, on the basis of the guardianship decision, for its duration. |
| **Institutional representative** | Named staff of the institution holding legal representation of a child in care (e.g. DGASPC). Access for the child, on the basis of the placement decision, for its duration **[VERIFY legal: who signs, foster carers]**. |
| **Provider user** | User of a registered external institution; uploads studies. |
| **One-time-link uploader** | Holder of an upload link created by staff for one patient. |
| **Third-party recipient** | Outside party receiving a staff-initiated release (§ 9). No account. |

### 3.2 Hospital staff (back-office)

| Role | Can |
|---|---|
| `front_desk` | Issue tickets after ID and restriction checks; verify identity in person; link representatives; produce CDs/USB; ingest CDs. |
| `verifier` | Review remote identity documents; approve or reject representative links. |
| `radiology` | Review uploads; approve releases without report (exceptions); place and lift holds; approve history requests; attach orthopedic reports **[interim]**. |
| `release_officer` | Create and send third-party releases (§ 9). |
| `head` | Second approval where dual control applies (restriction lift, selected third-party releases); reads indicators. |
| `provider_admin` | Register institutions and their users. |
| `auditor` | Read-only audit log and indicators (DPO). |
| `admin` | Configuration and staff accounts; no patient data unless also given another role. |

Ticket issuing starts at the **radiology** and **orthopedics outpatient**
front desks; inpatient wards and the emergency department follow later.

Staff accounts are local, with mandatory 2FA (TOTP or WebAuthn). The
back-office is reachable only from the hospital internal network.

## 4. Identity, representation and grants

### 4.1 Assurance methods

| Code | Method | Grant scope | Approval |
|---|---|---|---|
| **T** | **Ticket** issued at the front desk to an adult patient or a **verified legal representative** (ID checked; restrictions checked; receiver recorded), redeemed online with an SMS code to the phone confirmed at issue | That visit | Automatic |
| **E** | ROeID / eIDAS (OIDC) **[VERIFY: relying party for hospitals; minors]** | Own studies, full window | Automatic |
| **D** | Front-desk check: ID card + birth certificate / guardianship / placement decision | Full window for the linked patient | Staff action itself |
| **R** | Remote upload of the same documents, checked by a verifier | Full window | `verifier` |

Ticket issue (method T) — the front desk:

1. checks the receiver's ID card and their relationship to the patient
   (parent shown on the birth certificate or recorded in the HIS, guardian or
   institution with a decision);
2. sees and respects any **restriction** on that patient — a restricted person
   gets no ticket;
3. confirms or enters the receiver's mobile number;
4. prints the ticket; Airlock records receiver name, relationship, document
   type and last 4 characters of its number, and the issuing staff member.

### 4.2 Accounts

- Password (Argon2id) + mandatory second factor (TOTP, WebAuthn, or SMS).
- No anonymous self-registration: an account is created only while redeeming
  a ticket, after an eID login, at the front desk, or as part of a remote
  document submission (protected against automated abuse, see SECURITY).
- **Recovery** of a lost second factor or phone: only through D, R or E. An
  email link alone never restores access to an account with an active grant.
- **Closure** by the requester: grants revoked, pending requests cancelled,
  contact data and credentials deleted; identity-check decisions and audit
  entries kept for their retention period (§ 13).

### 4.3 Grants and restrictions

```
Grant(requester, patient, scope = visit:{accessions} | window,
      basis = T | E | D | R | staff, relation = self | parent | guardian | institution,
      valid_from, valid_until, status = active | suspended | revoked)
```

- Parent grants end on the child's 18th birthday; guardian and institution
  grants end with the decision (or at 18, whichever comes first).
- Either parent may obtain a grant, **unless a restriction** is registered for
  that person and patient. Restrictions are entered by `front_desk` with the
  document reference, suspend grants immediately, and are lifted only with
  dual control (`front_desk` + `head`). A restriction names the person and,
  when the person has a portal account, links that account; only a linked
  restriction suspends existing grants, so the desk links whenever it can.
  Lifting: `front_desk` requests with a reason; a **different** person with
  `head` approves with a fresh second-factor code. Approval reactivates only
  the grants that this restriction suspended; grants revoked meanwhile stay
  revoked (D46).
- At 18 the patient's own access continues; studies from childhood pass to
  the patient.
- All checks go through one access policy service, deny by default.

### 4.4 Teen access (16–17)

- Routes: **D** at the front desk with the teen's own ID card (issued from
  age 14) and own phone number, or **E** if ROeID accepts minors.
- **R** is not offered to minors (remote documents for minors are too easy to
  misuse).
- Parents are not notified of the teen's own access and keep their own.
- A teen cannot hide studies from parents in v1; `radiology` can place a
  clinical **hold** (§ 5.3).

### 4.5 Patients without a CNP

Newborns and foreign patients are identified by the **hospital patient ID**
from PACS/HIS. Tickets work unchanged (they reference Hipocrate requests, D91). eID
matching does not apply. Upload matching requires the hospital patient ID;
otherwise the upload goes to review. The UI calls it "hospital patient
number" and explains where it is printed.

## 5. Release rules

### 5.1 Report gate (default)

A study is released **only together with its final report**:

- the **radiology report**: the report text validated in Hipocrate, released as a PDF the
  bridge renders from it (D92), or
- for X-rays performed directly for orthopedics, the **orthopedic report**.

Orthopedic reports are not available in HippoBridge. **Interim:** orthopedics
staff attach the report (PDF or scan) in the back-office; until then the study
stays held. **[OPEN: long-term orthopedic report source; how to recognise
orthopedic-direct X-rays — requesting department, procedure code, or AE
title]**

### 5.2 Exception: release without report

`radiology` may release selected studies **before the report** when justified:

- chosen per study, never in bulk;
- a reason category (e.g. *urgent consultation elsewhere*, *transfer of care*,
  *parent request with clinical agreement*) and a mandatory free-text
  motivation; optional supporting document;
- recorded in the audit log and counted in the indicators;
- the requester sees "report not yet available"; the report is delivered
  separately when final, with a notification.

### 5.3 Holds

`radiology` may place a **hold** on any study (e.g. suspected abuse, sensitive
finding awaiting a clinical discussion). A held study is hidden from all
external grants until the hold is lifted; holds need a reason and are audited.

### 5.4 Completeness

A study is released only when complete (RIS status completed and no new
instances for a configurable time, default 30 min; an exam whose DICOM start is more than
2 h old counts as quiet at first sight, so old studies are not held back by the bridge's own
first look). The RIS status is completed
when the Hipocrate request has an execution time, or its report is final: after
Hipocrate upgrades older requests carry no execution time (D92). A study with
no Hipocrate request (orthopedics room, emergencies, older studies) is complete
after the quiet period alone; it has no report, so it is released only through
§ 5.2 or with an attached orthopedic report (D93).

### 5.5 Window

Default window: the last N years (configurable, proposed 5). Older studies
can be requested; each goes to `radiology` approval.

## 6. Retrieval

1. Login, or ticket redemption with the SMS code.
2. Catalog: patients with grants, studies with release state (released /
   awaiting report / on hold — no reason shown).
3. The requester selects studies and chooses:
   - **Preview** (online, phone-friendly, not for diagnosis), and/or
   - **Download**: pack variant *original* (default) or *JPEG 2000 lossless*;
     optional viewer included.
4. Automatic approval within the window; staff approval otherwise.
5. The bridge builds preview and/or pack; the requester is notified.
6. Download requires re-authentication; HTTP Range supported.
7. Pack: 7 days or 3 completed downloads. Preview: 7 days, renewable.

Limits (configurable): studies per request, open requests per requester and
per patient, packs per patient per day; duplicate requests are merged.

## 7. Delivery formats

### 7.1 Pack (IHE PDI)

```
AIRLOCK_<request>.zip
├── DICOMDIR
├── DICOM/…                (8.3 uppercase names)
├── REPORTS/<study>.pdf
├── README.html            (RO / EN / HU)
├── MANIFEST.txt           (studies, series, SHA-256 per file)
└── VIEWER/                (only if requested)
```

- No ZIP encryption; not signed (decided). Never lossy.
- The portable viewer (Weasis) is offered as a **separate download**, once per
  device, and optionally inside the pack.

### 7.2 Online preview

- Rendered by the bridge: per series, a down-sampled image stack (JPEG/WebP)
  at the default window, plus the report PDF.
- Shown by a small built-in viewer: scroll through the stack, zoom, pan;
  works on phones.
- Every screen states **"Preview — not for diagnosis"** (RO/EN/HU).
- No DICOM is parsed or served in the DMZ for the preview.

### 7.3 Front-desk media (CD / USB)

For walk-in requests (identity verified in person), the front desk creates a
desk request; the same pack builder produces the pack, optionally an **ISO**
image; the staff workstation burns or copies it. Desk requests count in
deadline tracking and indicators.

## 8. Request tracking (GDPR deadlines)

- Every request (online, desk, third-party) has `received_at` and
  `due_at = received_at + 1 month` (Art. 12(3)).
- Extension by up to 2 months: staff action with reason; the requester is
  informed within the first month.
- Back-office dashboard: open, due soon, overdue; daily digest to `radiology`;
  overdue items escalate to `head`.

## 9. Third-party release

Staff-initiated release to an outside party (other hospital, doctor, court,
police, prosecutor, insurer, lawyer):

1. `release_officer` creates the release: patient, studies, **recipient**
   (institution, person, contact), **legal basis** (category: patient's
   written consent, legal obligation / court order, continuity of care, …),
   **motivation** (free text), **supporting document** (uploaded, encrypted).
2. Dual approval by `head` for configurable categories (e.g. police, court,
   lawyer).
3. Delivery: one-time link to the recipient's email + PIN by a separate
   channel (SMS or phone); 7 days, 3 downloads; or desk media.
4. Tracked like any request (§ 8), fully audited.
5. Shown in the patient's access history, unless a legal restriction applies
   (e.g. confidentiality of a criminal investigation) **[VERIFY legal]**: the
   officer marks such a release confidential (D65).

Implemented in M5c (D62–D65).

### 9.1 Share with the doctor (M16, D99)

A parent (or any account holder with a grant) forwards the result of a **ready request** to the child's doctor, who needs
no account. This is not delegation: the parent stays the only decision-maker and the share cannot outlive their access.

- The parent chooses the studies of the request (only those they may release now), the doctor's email and the validity
  (at most `share_max_days`, 30 by default, and never beyond their own access to those studies). A fresh password is needed.
- The doctor receives a link by email (`/d/{token}`; no patient data in the message). The **PIN** is shown once to the
  parent, who passes it on; the doctor's phone is not needed. Five wrong PINs lock the link; the parent issues a new PIN.
- The doctor sees only the shared studies: preview, report, the image pack (when every study of the request is shared)
  and the viewer download. The pack counts against the request's three downloads.
- Every file request decides again: the share is live, the request still ready, the parent's account active and, for
  each study, the parent's own access (grant, restriction, hold, withdrawal, 18th birthday, report gate).
- The parent sees who opened what and when and can revoke at any time; the patient's access history lists the share.

## 10. Upload and ingest

### 10.1 Channels

| Channel | Target patient fixed by | Import |
|---|---|---|
| Patient / parent account | The uploader's own grants | **Always reviewed** |
| One-time provider link | Staff, when creating the link | Automatic on exact match |
| Provider account | Provider enters CNP or hospital patient ID, name, birth date | Automatic on exact match (D78–D80); unknown patient **[OPEN]**: reviewed, discard only |
| **Front-desk CD ingest** | Staff, at ingest | Staff confirm the match on the ingest screen (review done in place) |

### 10.2 Client side

Loose DICOM, CD folder (DICOMDIR), ZIP, PDF, JPEG, PNG. The browser reads
DICOM headers and shows a summary to confirm; executables and autorun files
are dropped; resumable upload (tus), max 4 GB (configurable). An upload with
more than one patient is not accepted automatically (goes to review).

### 10.3 Portal pipeline (DMZ)

Encrypted staging → reassembly → ClamAV → archive limits → `scanned`.

### 10.4 Bridge pipeline (internal)

1. DICOM validation in a sandbox.
2. PDF → Encapsulated PDF; JPEG/PNG → Secondary Capture.
3. Match against the one target patient (HippoBridge; hospital patient ID or
   CNP).
4. **Automatic import** only for provider channels and only if: DICOM only;
   CNP or hospital patient ID present and equal; birth date equal; normalised
   name equal; no conflict with what the PACS holds (step 4a). Otherwise → review.
4a. **Deduplication against the PACS** (D100): the bridge asks the PACS by C-FIND, study level first,
   then series, then (equal counts only) instances. A study the PACS lacks is imported. For a study it
   holds, only series whose SeriesInstanceUID is absent are imported, as whole series; a present series
   is skipped whole and never extended. Same UID with other content is a **conflict**: that upload is
   refused, flagged for staff and never overwritten. Every study carries a result (new, partly new,
   already there, refused with the reason), shown to the uploader and on the review page.
5. Reconcile (IHE IRWF): hospital PatientID/Issuer, name, birth date; the
   originals into OtherPatientIDsSequence; InstitutionName kept.
6. **Provenance mark** (§ 10.5).
7. C-STORE to PACS → verify by C-FIND → `imported`.

### 10.5 Provenance mark

Every imported external study carries:

- a StudyDescription prefix by source: `EXT-PRV` (provider), `EXT-PAT`
  (patient / parent), `EXT-CD` (front-desk ingest) — configurable;
- a private tag block `AIRLOCK` with source type, upload ID and import date.

Radiologists can therefore always tell hospital-acquired from external, and
patient-supplied from provider-supplied images.

## 11. Data correction and withdrawal

- On every catalog refresh and nightly for open grants, the bridge compares
  the portal's study list with PACS/HippoBridge.
- A study that **moved to another patient**, was deleted, or whose patient was
  merged or split is **withdrawn at once**: hidden, packs and previews deleted,
  open requests cancelled, staff alerted.
- If the study was already downloaded or previewed by the wrong party, the
  **breach procedure** starts (DPIA M25).
- Patient merges: grants move to the surviving patient only after staff
  review.

## 12. Notifications

Email and SMS; no patient name, diagnosis, modality or body part; language
per account. SMS only to numbers confirmed at ticket issue or verified in the
account; Romanian numbers only by default.

## 13. Retention

| Data | Retention (proposed) |
|---|---|
| Packs | 7 days or 3 downloads |
| Previews | 7 days, renewable |
| Upload staging — imported | Deleted 7 days after import |
| Upload staging — rejected | 30 days |
| Identity and representation documents (remote) | Deleted right after the decision |
| Third-party release documents | With the release record **[OPEN — DPO]** |
| Catalog stubs | 30 days after the last active grant ends |
| Requester accounts | Deactivated after 24 months without login; deleted 12 months later; or on closure |
| Ticket records | 1 year **[OPEN — DPO]** |
| Audit log | **[OPEN — DPO]** proposed 10 years |
| Application logs | 90 days, no health data |
| Metrics | Aggregated only; indefinite |

## 14. Non-functional requirements

- **Security**: see [SECURITY.md](SECURITY.md). OWASP ASVS 4.0 L2, L3 for
  authentication and access control.
- **Privacy**: no health data in URLs, logs, notifications, metrics; no
  third-party scripts, fonts or analytics.
- **Accessibility**: WCAG 2.1 AA. **Phone first.**
- **Languages**: RO (default), EN, HU.
- **Performance**: 1 GB CT pack in < 15 min from the online PACS tier;
  preview of a typical study in < 5 min; 2 GB upload resumable.
- **Capacity**: see ARCHITECTURE § 9.
- **Observability**: metrics and alerts without health data from the first
  pilot (KPI.md).
- **Regulatory**: not a medical device (compliance/REGULATORY.md); preview
  labelled "not for diagnosis".

## 15. Out of scope for v1

Diagnostic online viewer; machine-to-machine upload (STOW-RS); delegation to
arbitrary third persons by patients; heirs of deceased patients; signed packs.

## 16. Open questions

| # | Question | Owner | Blocks |
|---|---|---|---|
| Q1 | Orthopedic reports: long-term source (HippoBridge extension?) and how to recognise orthopedic-direct X-rays | Radiology + HippoBridge | M4 |
| Q2 | HippoBridge coverage: RelatedPerson (parents, legal representatives) for all patients? A dedicated Hipocrate service account for the bridge (D90; a radiology account meanwhile)? Orthopedics/outpatient system (registers many X-ray patients absent from Hipocrate; specification not yet available): its interface (FHIR, HL7, database view); whether it exposes the CNP and its own patient id; whether it has exam or request records with date and modality (to match PACS studies, as D91 does for Hipocrate). Meanwhile such patients are found through the PACS under a surrogate key (D102, ADR 0018); eID sign-in and provider uploads cannot reach them until this system or Hipocrate covers them | HippoBridge; orthopedics system supplier | M2 |
| Q3 | ROeID: relying party for the hospital; minors 16–17 | IT | M8 |
| Q4 | Provider uploads for patients unknown to the hospital | Radiology | M7 |
| Q5 | Retention: audit log, ticket records, third-party release documents | DPO | M1 |
| Q6 | Legal representation of children in care: who signs; foster carers | Legal | M5 |
| Q7 | Third-party releases hidden from the patient: when | Legal / DPO | M5 |
| Q8 | Delegation by adult patients | Radiology | after v1 |
| Q9 | Fees for further copies (first copy free) | Management | Pilot 1 |

## 17. Decision log

| # | Decision | Date |
|---|---|---|
| D1 | Romania, pediatric hospital | 2026-12-03 |
| D2 | On-premises; portal in DMZ; internal bridge pulls jobs | 2026-12-03 |
| ~~D3~~ | ~~DIMSE-only PACS → Orthanc gateway~~ — superseded by D43 | 2026-12-03 |
| ~~D4~~ | ~~Symfony~~ — superseded by D42 | 2026-12-03 |
| D5 | Identity methods: ticket + SMS, ROeID, front desk, remote documents | 2026-12-03 |
| D6 | Either parent, unless restricted | 2026-12-03 |
| D7 | Teen own access from 16; parent access until 18 | 2026-12-03 |
| D8 | Staff approve exceptions only | 2026-12-03 |
| D9 | Rolling window; older studies on request with approval | 2026-12-03 |
| ~~D10~~ | ~~Images before the report~~ — superseded by D24 | 2026-12-03 |
| D11 | Pack variant chosen by the requester | 2026-12-03 |
| D12 | IHE PDI ZIP; ~~no online viewer~~ — amended by D26 | 2026-12-03 |
| D13 | Uploaders: patients/parents, one-time links, provider accounts | 2026-12-03 |
| D14 | Uploads to main PACS after reconciliation | 2026-12-03 |
| D15 | PDF, JPEG, PNG accepted (converted) | 2026-12-03 |
| D16 | Automatic import on exact match — restricted by D27 | 2026-12-03 |
| D17 | Email and SMS | 2026-12-03 |
| D18 | Packs 7 days / 3 downloads | 2026-12-03 |
| D19 | RO, EN, HU | 2026-12-03 |
| D20 | DPIA and Art. 30 drafts for later DPO review | 2026-12-03 |
| D21 | HIS/RIS through the internal FHIR gateway (HippoBridge) | 2026-12-03 |
| D22 | Staff: local accounts + 2FA | 2026-12-03 |
| D23 | Debian VMs, system packages, systemd | 2026-12-03 |
| D24 | Report gate: images only with the final report (radiology or orthopedic); staff exception with motivation | 2026-12-03 |
| D25 | Tickets only to an adult patient or verified legal representative; restriction check at issue | 2026-12-03 |
| D26 | Online mobile preview, not for diagnosis; viewer as separate download | 2026-12-03 |
| D27 | Patient/parent uploads always reviewed; automatic import only from providers | 2026-12-03 |
| D28 | Provenance mark on every imported external study | 2026-12-03 |
| D29 | Withdrawal on patient/study corrections; breach procedure if already seen | 2026-12-03 |
| D30 | Recovery only through D, R or E | 2026-12-03 |
| D31 | Guardians and institutional representatives supported | 2026-12-03 |
| D32 | Patients without CNP matched by hospital patient ID | 2026-12-03 |
| D33 | Teens: D (own ID card) or E; no R for minors | 2026-12-03 |
| D34 | GDPR deadline tracking for all requests | 2026-12-03 |
| D35 | Third-party release: tracked, motivated, documented, dual approval by category | 2026-12-03 |
| D36 | Account closure by the requester | 2026-12-03 |
| D37 | Front-desk CD export (with ISO) and CD ingest | 2026-12-03 |
| D38 | Packs not signed | 2026-12-03 |
| D39 | Ticket issuing starts at radiology and orthopedics outpatient desks | 2026-12-03 |
| D40 | Ownership: radiology + hospital IT; support: radiology | 2026-12-03 |
| D41 | Pilot problems tune the procedure; no stop criteria (legal incident duties still apply) | 2026-12-03 |
| D42 | All Python: FastAPI portal, Python bridge (ADR 0015) | 2026-12-03 |
| D43 | No Orthanc: pynetdicom/pydicom on the bridge; retrieval by C-GET (ADR 0016) | 2026-12-03 |
| D44 | MariaDB for the portal; SQLite for bridge-local state (ADR 0017) | 2026-12-03 |
| D45 | Hosting options A/B/C prepared for the hospital's choice (HARDWARE § 2) | 2026-12-03 |
| D46 | Restriction lift: requester ≠ approver ≠ creator; approval needs a fresh TOTP code; restores only the grants it suspended | 2026-12-03 |
| D47 | Staff second factor in M1 is TOTP; WebAuthn added in M9 (hardening) | 2026-12-03 |
| D48 | Portal metrics leave the DMZ through the bridge (pulled, written as a node_exporter textfile); catalogue withdrawals are never reversed automatically | 2026-12-03 |
| D49 | Requester second factor in M3 is an SMS code to the phone confirmed at the desk; requester TOTP and WebAuthn in M9 | 2026-12-03 |
| D50 | Tickets: 60-bit code, keyed hash only, 30 days, single use; 5 wrong SMS codes lock it; the QR carries the code in the URL fragment | 2026-12-03 |
| D51 | One account per phone number; a second ticket for the same phone joins that account after its password | 2026-12-03 |
| D52 | Access is re-decided at every file request (pack, preview frame, report); a hold, withdrawal, restriction or 18th birthday blocks files already built. Preview frames reuse the decision for at most 15 s | 2026-12-03 |
| D53 | Download re-authentication: a password entered within 10 minutes; the login itself counts. A download counts toward the 3 when it starts at byte 0; resumed ranges do not | 2026-12-03 |
| D54 | Identical requests (same studies and options) that are open or ready are merged into the existing one. Studies outside the window make the whole request wait for radiology | 2026-12-03 |
| D55 | Orthopedic reports attached by staff mark the study final (source orthopedic) and are kept across catalogue syncs; the bridge never overwrites them | 2026-12-03 |
| D56 | Method D is delivered as a "full access" ticket: same print, SMS and account steps as method T, no studies named, window scope; guardians and institutions need the decision reference, and the grant ends on the decision's end date | 2026-12-03 |
| D57 | Desk recovery: one-time code (48 h) printed after an ID check, bound to the phone confirmed in person; redeemed with an SMS code to that phone and a new password; every session of the account ends; grants unchanged | 2026-12-03 |
| D58 | Closure: grants revoked, open requests cancelled, phone, email and password deleted at once; the name stays on decisions and audit entries; the phone is free for a new account | 2026-12-03 |
| D59 | Method R: documents are sealed in the public process to the verifiers' X25519 public key (AES-256-GCM, purpose-bound); only the staff process holds the private key; each view is audited; documents are deleted with the decision or withdrawal | 2026-12-03 |
| D60 | An account may be created without a ticket (phone + proof of work + SMS) only to send documents; it sees nothing until a verifier approves. Approval needs the patient in the catalogue and the declared date of birth to match | 2026-12-03 |
| D61 | Recovery by documents (lost phone): the new phone is confirmed by SMS before sending; approval sends a recovery code (48 h) by SMS to that phone; the answer to the sender never tells whether the old number has an account | 2026-12-03 |
| D62 | A third-party release rides on a retrieval request (channel `third_party`): building, deadlines, expiry and the release rules (report gate, holds, completeness, withdrawal) are the same; the window does not apply | 2026-12-03 |
| D63 | Dual control for courts, police, prosecutors and lawyers (`AIRLOCK_THIRD_PARTY_DUAL_KINDS`): a `head` other than the creator approves with a fresh authenticator code; the generic request approval refuses third-party requests | 2026-12-03 |
| D64 | Link delivery: the email carries only the request number and link; the PIN (6 digits) goes by SMS or is read by phone; 5 wrong PINs lock the link until the officer issues a new PIN; holds and withdrawals are checked again at every download | 2026-12-03 |
| D65 | The supporting document is kept encrypted with the data key and opens only in the back-office (audited). A release marked confidential is left out of the patient's access history (pending Q7) | 2026-12-03 |
| D66 | An upload is a batch of files sent with tus (core + creation); each file is staged as AES-GCM frames under its own key (`AIRLOCK_UPLOAD_KEY`, not the data key), the frame number bound to the file; nothing is stored in clear on the portal | 2026-12-03 |
| D67 | The portal does not parse DICOM: it recognises types by their first bytes, refuses programs and autorun files, scans every file with clamd and checks ZIP archives (entries, expanded size, ratio, paths, encryption); a rejected upload is deleted at once | 2026-12-03 |
| D68 | One-time provider links are fixed to one patient by staff, opened with a 6-digit PIN given separately, lock after 5 wrong PINs and serve one upload; patient uploads need an effective grant and are always reviewed | 2026-12-03 |
| D69 | Desk CD ingest runs on the staff site with the patient chosen first; the browser shows the DICOM summary to compare before sending | 2026-12-03 |
| D70 | Automatic import only for provider links: DICOM only, no unreadable files, every study carrying the hospital ID or the CNP (PatientID or OtherPatientIDs), name and birth date equal after normalisation, and not already in the PACS; anything else waits for review | 2026-12-03 |
| D71 | Imported instances keep their UIDs; PatientID, issuer, name, birth date and sex are set to the hospital's, the original ID goes to OtherPatientIDsSequence; StudyDescription gets the `EXT-*` prefix and a private provenance block; each study is verified by C-FIND before the result is reported | 2026-12-03 |
| D72 | PDF, JPEG and PNG are imported only after review, as one new study (Encapsulated PDF, Secondary Capture) | 2026-12-03 |
| D73 | The bridge reports demographics of the files for review with a CNP masked to its last four digits; the CNP from HippoBridge never leaves the bridge | 2026-12-03 |
| D74 | Review shows, per study, the files' name, birth date and ID beside the hospital's with differences marked, a 160 px thumbnail (not for diagnosis) and the reason; a reviewer (`upload.review`) imports chosen studies and the documents, or discards with a reason (files deleted) | 2026-12-03 |
| D75 | The front desk confirms its own CD in place (`upload.ingest`), but only studies with no demographic difference; differences go to the radiology queue | 2026-12-03 |
| D76 | Provider accounts: institutions registered by staff (`provider.admin`); users identified by work email, one-time password handed over by phone, forced change and TOTP at first sign-in; disabling an institution blocks all its users at the next request | 2026-12-03 |
| D77 | Providers sign in on the public site with their own session kind and cookie; their TOTP secrets are sealed with the upload key (the public site never holds the data key) | 2026-12-03 |
| D78 | Provider-account uploads carry a declared identity (CNP or hospital ID, names, birth date), sealed with the upload key and erased when the upload closes; it reaches the bridge only through the bridge channel, never the job queue, and the CNP never comes back to the portal | 2026-12-03 |
| D79 | The bridge resolves the declaration in HippoBridge and accepts it only if ID, names and birth date all match; then the usual automatic-import rules apply. Not found → review (*unknown patient*, discard only: SPEC Q4 stays open); ID of someone else → review (*declared mismatch*) | 2026-12-03 |
| D80 | A verified provider upload for a patient not yet on the portal is imported, then linked to the patient when the catalog publishes it | 2026-12-03 |
| D81 | ROeID sign-in is OpenID Connect, authorization code with PKCE (S256), state bound to the browser's session and nonce; the ID token is checked on the portal (RS256/PS256/ES256 against the provider's JWKS, issuer, audience, expiry, nonce) | 2026-12-03 |
| D82 | An eID identity is stored only as a hash of issuer and subject; it signs in (creating the account at first use, at MFA level) or is linked from the account page; one identity per account and one account per identity | 2026-12-03 |
| D83 | The CNP from the token is sealed with its own key (`AIRLOCK_EID_KEY`) for the bridge to match (`eid.match`) and erased at the answer; the portal keeps only the hospital key. Without a CNP (foreign eIDAS) the person gets an account but no records | 2026-12-03 |
| D84 | After an exact match (birth date too) the person gets their own-records grant (relation self, basis E) from `eid_min_age` (18; SPEC Q3); younger people are sent to the desk | 2026-12-03 |
| D85 | `eid.match` reads the sealed identity through `GET /bridge/eid/{flow}` while the flow waits, finds exactly one HippoBridge patient with that CNP and the same normalised names and birth date, publishes that patient in the catalog and answers with the hospital key only; anything else is *no match* (desk) | 2026-12-03 |
| D86 | WebAuthn is implemented in the portal (strict CBOR, COSE ES256/RS256/EdDSA, WebAuthn L2 § 7.1–7.2 checks), not taken from a library; attestation is requested as `none` and not evaluated, so any FIDO2 key or passkey is accepted; a signature counter that does not increase is refused | 2026-12-03 |
| D87 | Staff may register security keys (up to 10) from *My security keys*; with a key registered, sign-in asks for it after the password, with the TOTP app as fallback under the same attempt limit; resetting the second factor removes the keys too | 2026-12-03 |
| D88 | Requesters may add passkeys and an authenticator app from *Account → Sign-in security*; sign-in then asks for the passkey (else the app) after the password instead of sending an SMS, and the SMS code is always offered instead; all second factors share one attempt limit. The app secret is sealed with the upload key (the public site has no data key) | 2026-12-03 |
| D89 | Account recovery at the desk or from home, and account closure, remove every passkey and the app: the lost phone may hold them | 2026-12-03 |
| D90 | HippoBridge as it is: HTTP Basic with a Hipocrate account; the hospital key is the Hipocrate patient id (`Patient/{id}`), the CNP is found with `Patient?q=`; requests from `ServiceRequest?patient=`, a request from `ServiceRequest/{id}`, its reports from `DiagnosticReport/{id}`, its state from `DiagnosticReport.status` (`registered` not performed, `preliminary`/`partial` performed, `final`, `cancelled`, `entered-in-error`). The `Schedule` worklist is not used: it reflects only the present, nothing about past requests. Only `/fhir` endpoints: the raw `/api` routes are not for external clients. The PACS files patients under the CNP: C-FIND and imports use it, the portal never sees it | 2026-12-04 |
| D91 | Hipocrate and the PACS share no accession number. A PACS study belongs to the imaging request of the same patient (CNP), modality family and day (from ordering to execution, or to the report's validation when there is no execution time); a request with an execution time is preferred; none or several: no request, no report, not complete. All of a patient's studies are matched together: a request that two studies would claim goes to neither (two CTs on one day never share a report). The request id is the study's accession on the portal: tickets and visit grants name requests | 2026-12-04 |
| D92 | A report is final when HippoBridge's `DiagnosticReport.status` is `final` (every written study has a validation date); `registered` is not performed, `preliminary` and `partial` (some validated) stay preliminary, `cancelled` and `entered-in-error` never match a study. Hipocrate keeps no PDF: the bridge renders the validated text (fpdf2, Unicode TTF) with patient, exam, request, validator and a note that it is a copy of the HIS report. A final report also counts as a completed request | 2026-12-04 |
| D93 | Studies without a Hipocrate request are complete once no new instances arrive for the quiet period, so they can be released without report (§ 5.2: emergencies) or with the orthopedic report attached at the desk until the orthopedic HIS integration exists (Q1). The Hipocrate request id is the portal's accession number, in tickets and visit grants alike | 2026-12-04 |
| D94 | Staff find a patient by Hipocrate id, CNP or name. The portal cannot reach HippoBridge: the query is sealed (upload key), a `patient.search` job asks the bridge, which answers with candidates (Hipocrate id, name, birth date, sex; never the CNP); the query is erased at the answer and searches are purged after an hour. The query goes only in a POST body, never in a URL or the audit log; each staff member sees only their own searches. The portal keeps patients under the Hipocrate id only | 2026-12-04 |
| D95 | The patient is the person, identified across hospitals, rooms and systems by the CNP; the Hipocrate patient id is the HIS's internal id (a patient may have none yet at presentation, or be registered twice). The portal never holds the CNP: the bridge sends `cnp_hash`, an HMAC-SHA256 of it under `AIRLOCK_BRIDGE_CNP_HASH_KEY` (kept on the bridge host, never changed: a new key splits every patient). The portal finds a patient by hash, then by Hipocrate id; `patient_key` lists every Hipocrate id of a person. A new id of a known person is added; a patient first seen without a CNP gets the hash when it appears; two portal patients that turn out to be one are merged automatically (all their rows move, audit `patient.merge`). `study.source_key` is the Hipocrate id whose request a study was matched to: `report.fetch` uses it, and a catalogue snapshot withdraws only the studies of its own id | 2026-12-04 |
| D96 | Pages that wait for the bridge stay open and are told what happens (Server-Sent Events, M13). Scope: the request page while the request is being built, and the staff patient search; the notification (email, SMS) stays the reliable signal, and without JavaScript or a stream the page is what it was. The bridge reports progress of the job it runs (`job.progress`: stage code, done, total, part of parts) through `POST /bridge/jobs/{id}/progress`; stages are a closed list (`retrieving`, `compressing`, `rendering`, `building`, `uploading`, `searching`, `matching`, `importing`), reports are rate limited to one a second and never fail the job. A stream applies the page's own access rule (a request is the requester's, a search the staff member's own: 404 otherwise), carries codes and counts only (no name, no identifier, no study data, never the query), re-reads the state from the database every 1.5 s, ends when the state is final or after 120 s (the browser reconnects and is authorised again, so an ended session is noticed), and is capped per process (503 beyond). A page rendered in one state reloads when the stream says the state changed, so the server renders the result; a page hidden for any time closes its stream | 2026-12-04 |
| D97 | nginx is the reference web server; lighttpd (1.4.74 or later) is supported as a second one, chosen with `AIRLOCK_WEB_SERVER`. The application stays neutral: files are handed over with `X-Accel-Redirect` (nginx) or `X-Sendfile` with the file's absolute path (lighttpd, under its `x-sendfile-docroot`); the verified bridge certificate is `X-Client-Verify` plus an SHA-1 fingerprint (nginx) or the certificate's common name in `Forwarded: remote_user` (lighttpd, which reports no fingerprint), pinned with `AIRLOCK_BRIDGE_CLIENT_FINGERPRINTS` or `AIRLOCK_BRIDGE_CLIENT_CNS`. Either server removes every forwarding and client-certificate header a client sends and sets its own. lighttpd has no `limit_req` or `limit_conn`: the application's limits, fail2ban and nftables rules (`ct count`, `limit rate`) take their place (INSTALL § 2.7); download bandwidth is limited per connection from the first byte | 2026-12-04 |
| D98 | Operational parameters live in the database (`setting`), changed by administrators on the staff site and applied within seconds without a restart; the environment keeps defaults and everything secret, address, path or network-widening. The list is closed, typed and bounded (retention, limits, session and code lifetimes, recipients, institution names per language). Administrators also manage staff accounts from the web: create, roles, one-time password, second-factor reset, disable, role review. Every such action needs the permission, a password entered within `reauth_minutes`, and is audited; nobody changes their own rights or status, and one active administrator always remains. Everyone has *My account*: name, language, password, authenticator app, sessions, recent activity. The staff database account may therefore write `staff` and `staff_role` (it could not before): the guard is the permission, the fresh password and the audit, not the database | 2026-12-05 |
| D99 | A parent shares a ready request with a doctor, who needs no account (M16, § 9.1). The portal emails a link (`/d/{token}`, 256-bit token stored as a hash) with no patient data; a six-digit PIN is shown once to the parent, who passes it on, stored only as a SHA-256 hash bound to the share (as for the third-party PIN) and locked after five wrong tries (the parent issues a new PIN). The share lists the studies chosen, belongs to one ready request, lasts at most `share_max_days` and never beyond the parent's own access: it is capped at creation by the longest effective grant and the patient's 18th birthday, and **decided again at every file request** through the same `access.policy` path as the parent's own downloads, so a hold, withdrawal, restriction, revoked grant, closed account or the 18th birthday ends it at once. At most five live shares per request, ten created per day per account. The doctor sees the shared studies only: preview, report, the viewer download and the pack when every study of the request is shared (it counts against the request's downloads). The parent sees each opening (kind, study, time) and can revoke; every action is audited and in the patient's history. Browser state is `web_session.share_id`; tables `doctor_share`, `doctor_share_study`, `doctor_share_event`; only the public site writes them | 2026-12-06 |
| D100 | Upload deduplication against the PACS (M17, § 10.4 step 4a). Only real DICOM is considered. Per study the bridge looks the StudyInstanceUID up by C-FIND; absent: imported as before. Present: series are compared by SeriesInstanceUID; only absent series are imported, whole; a present series is skipped whole even if the upload has instances the PACS lacks (instances are never added to an existing series). **Conflict** (study refused whole, including its new series, flagged for staff, never importable even by a reviewer): the PACS study belongs to another patient (PatientID not the hospital's or the CNP, or another birth date), has another study date, a present series has another modality, or a present series has the same instance count but different SOP instances. A different instance count alone is not a conflict: more in the upload is skipped whole, fewer is a subset. Studies already imported by the same upload are not compared with themselves (a retry). Series and instance queries are C-FIND only (instance level only for equal counts, up to 50 000 results). A study entirely present makes the upload `imported` with nothing stored. `ImportedStudy` carries `status` (new, partial, present, conflict), `series_new`, `series_skipped`, `instances_new` and `conflicts`; the portal shows them to the uploader (parent or provider) and on the review page | 2026-12-06 |
| D101 | Language packs (M18). A pack is `locale/<code>/messages.po` plus `pack.json` (two-letter code equal to the folder name, English and native name, `dir` ltr or rtl, `status` draft or reviewed, `default_active`, `staff`). Message ids are the keys; English is the source and the fallback, so a key missing from a pack shows the English text. Active packs are the setting `languages_active` (English always on) and the default language `language_default` (must be active), both edited on the *Languages* page (`settings.admin`, fresh password, audited) and applied within seconds. Negotiation (query, cookie, `Accept-Language`), the switcher, notifications and the staff language choice use only active packs; someone whose pack is deactivated is served in English without any stored change, and is back on their language when it is reactivated. Only the public portal is translated into every pack; the staff interface exists in Romanian and English (`staff: true`), other packs fall back to English there and staff cannot choose them. Ukrainian ships inactive (`draft`) until a native speaker has reviewed it. Translators run `python -m airlock.portal.cli lang-template [code]` and `lang-check [code]` (unknown keys, placeholder equality, syntax, stray `%`, completeness); CI runs `lang-check` for every pack. No migration | 2026-12-06 |
| D102 | Patients known only to the PACS (orthopedics, outpatients, registered by another system). The PACS, Hipocrate and that system all identify patients by the CNP. `patient.search` asks Hipocrate first (authority on identity), then the PACS: by exact PatientID for a CNP query, by a bounded PatientName query (family name ≥ 3 letters, ASCII, wildcards) for a name; only PatientIDs that are valid CNPs count. A PACS patient Hipocrate knows by CNP is offered under the Hipocrate id; one it does not know under a surrogate key `X` + 16 hex digits (HMAC of the CNP with the CNP hash key), shown as "PACS only", with the name from DICOM and birth date and sex from the CNP. The bridge keeps surrogate → CNP in its local state; the portal never sees the CNP and refuses a CNP as a hospital key. The surrogate key stays the patient's key for good: once Hipocrate registers the person, a refresh publishes under the Hipocrate id with the CNP hash and the portal links that id to the same patient (D95). Rationale: ADR 0018 | 2026-12-08 |
