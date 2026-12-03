# Airlock Imaging Exchange — Specification

Status: **draft v0.1** — derived from the design discussion. Items marked
**[OPEN]** need a decision; items marked **[VERIFY]** are assumptions about
laws, vendors or hospital systems that must be checked.

---

## 1. Purpose

Airlock Imaging Exchange (code name `airlock`) is a hospital-operated web
service that:

1. **Releases imaging** — lets patients, and the parents or legal
   representatives of minor patients, request and download their own imaging
   studies (DICOM) and reports from the hospital archive.
2. **Receives imaging** — lets patients, parents and external healthcare
   providers send DICOM studies performed elsewhere, which are reconciled to
   the hospital's patient identity and imported into the hospital PACS.

Context: a **pediatric hospital in Romania**. Most requesters are parents.
GDPR applies, together with Romanian national law.

## 2. Glossary

| Term | Meaning |
|---|---|
| Portal | The public web application in the DMZ (patients, providers, staff back-office). |
| Bridge | The internal worker inside the hospital network. Only the bridge talks to PACS, Orthanc and the FHIR gateway. |
| Requester | A person with a portal account who asks for access to a patient's studies. |
| Patient | The person the images belong to. Usually a minor. |
| Grant | A record that a requester may access a patient's studies, with a scope, a legal basis and a validity period. |
| Ticket | A one-time access code printed for one visit (accession) and handed to the accompanying adult. |
| Pack | The downloadable ZIP built for one request. |
| Assurance level | How strongly a requester's identity and relationship to the patient were proven. |
| Reconciliation | Rewriting the patient identity in an external study so that it matches the hospital's patient record. |
| CNP | Romanian personal numeric code (Cod Numeric Personal). |

## 3. Actors and roles

### 3.1 External

| Actor | Can |
|---|---|
| **Adult patient** (≥ 18) | Access own studies; upload own external studies; grant access to others **[OPEN: delegation in v1?]**. |
| **Teen patient** (16–17) | Hold an own account with access to own studies. Parents keep access in parallel. |
| **Parent / legal representative** | Access a linked child's studies until the child turns 18; upload studies for a linked child. |
| **Provider user** | A user of a registered external institution. Uploads studies, through an account or a one-time upload link. |
| **One-time-link uploader** | Anyone holding a valid upload link created by hospital staff for one patient. No account. |

### 3.2 Hospital staff (back-office)

| Role | Can |
|---|---|
| `front_desk` | Print visit tickets; verify identity in person; create and link accounts; register parental restrictions. |
| `verifier` | Review remotely uploaded identity documents; approve or reject relationship links. |
| `radiology` | Review the upload queue; approve or reject imports; mark studies confidential; review history requests. |
| `provider_admin` | Register external institutions and manage their users. |
| `auditor` | Read-only access to the audit log and statistics (the DPO). |
| `admin` | Configuration and staff accounts. No access to patient data unless also given another role. |

Staff accounts are local to Airlock, with mandatory two-factor login (TOTP or
WebAuthn). The back-office is reachable **only from the hospital internal
network** (separate virtual host, IP allow-list).

## 4. Identity assurance and access grants

### 4.1 Assurance methods

| Code | Method | What it proves | Grant scope | Approval |
|---|---|---|---|---|
| **T** | Visit ticket + SMS code to the phone on file | Holds the paper given at the visit and the phone registered in the hospital system for that patient | That visit (accession numbers on the ticket) | Automatic |
| **E** | ROeID / eIDAS login (OIDC) **[VERIFY: availability for hospitals as relying party]** | The requester's own identity, including CNP | Own studies, full window | Automatic for own studies; a child link still needs D or R |
| **D** | Front-desk check (ID card + birth certificate or court decision) | Identity and relationship | Full window for the linked patient | Staff action itself |
| **R** | Remote upload of ID document + relationship document | Identity and relationship, checked by hand | Full window for the linked patient | `verifier` approval |

Rules:

- An account is always protected by password + second factor (SMS, TOTP or
  WebAuthn). The second factor is not the same thing as the assurance level.
- Method T can be used without an account for one session, but the requester
  is invited to create an account, so the grant persists.
- Phone numbers used for T come from the hospital record (patient or parent
  contact in the FHIR gateway), never from user input.
- Remotely uploaded identity documents are **deleted right after the
  decision**. Airlock keeps only: decision, verifier, timestamp, document type,
  the last 4 characters of the document number, and the reason for a
  rejection.

### 4.2 Grants

```
Grant(requester, patient, scope = visit:{accessions} | window,
      basis = T | E | D | R, relation = self | parent | guardian,
      valid_from, valid_until, status = active | suspended | revoked)
```

- **Parent grants** end automatically on the child's 18th birthday.
- **Either parent** may obtain a grant independently (joint parental
  authority), **unless a restriction is registered** for that person on that
  patient. Restrictions are entered by `front_desk` with a reference to the
  supporting document (court decision), and they suspend existing grants
  immediately.
- **Teen access from 16**: a patient aged 16–17 may obtain an own grant
  (methods D or E **[VERIFY: ROeID for minors]**). Parent grants continue
  until 18.
- **At 18**: parent grants end; the patient keeps or obtains their own.
  Access to studies from childhood passes to the patient.
- **Confidential studies**: `radiology` can flag a study as confidential when
  clinically justified. Such studies are hidden from parent grants. No
  self-service hiding by teens in v1.
- Every grant check is enforced in a single access-control service
  (Symfony voters); controllers never query patient data directly.

### 4.3 Study window

- Default visible window: **the last N years** (configurable, proposed N = 5).
- Older studies (up to the full archive) can be requested, but each one goes
  to `radiology` approval, because retrieval from long-term storage is slow.
- Studies are listed only when **complete**: the RIS status (through FHIR) is
  completed, and Orthanc has seen no new instances for a configurable time
  (default 30 min).

## 5. Retrieval flow

1. The requester logs in, or redeems a ticket and passes the SMS code.
2. The portal shows the catalog: the patients the requester holds grants for,
   and their studies (date, modality, description, report status). The bridge
   refreshes the catalog on demand (§ 8).
3. The requester selects one or more studies and the pack variant:
   - **original** (default): byte-for-byte the transfer syntax stored in PACS;
   - **compact**: JPEG 2000 lossless.
4. The request is approved automatically, or queued for staff (studies older
   than the window, flagged requests).
5. The bridge builds the pack (§ 6) and uploads it to the portal.
6. The requester is notified (email + SMS, no medical content).
7. Download: login required, re-authentication with the second factor before
   the first download, HTTP Range supported.
8. The pack expires **7 days** after it is ready or after **3 completed
   downloads**, whichever comes first. Resumed partial downloads of the same
   file do not count as new downloads.

Limits (configurable): max studies per request, max concurrent requests per
account, max pack size.

## 6. Pack

Follows **IHE PDI** (Portable Data for Imaging) so that any hospital can
import it like a patient CD.

```
AIRLOCK_<request-id>.zip
├── DICOMDIR
├── DICOM/…                 (instances, file names as PDI requires: 8.3, uppercase)
├── VIEWER/                 (Weasis portable — Windows, macOS, Linux)
├── REPORTS/<study>.pdf     (when signed at build time)
├── README.html             (RO / EN / HU: how to open, what is inside)
└── MANIFEST.txt            (studies, series count, SHA-256 of each file)
```

- No ZIP encryption (AES ZIPs cannot be opened by the Windows built-in tool).
  Protection relies on authenticated, single-user, expiring delivery.
  **[OPEN: an optional encrypted variant for providers?]**
- Lossy compression is never applied.
- The images are **not anonymised**: this is the patient's own record.

## 7. Reports

- Images are released when the study is complete, **before the report is
  signed** if necessary.
- The portal shows the report status per study: pending / final / amended.
- When a report becomes final (or is amended), the requester is notified and
  can download the PDF **separately**. The pack is not rebuilt.
- Report source: FHIR `DiagnosticReport` (`presentedForm` PDF, or generated
  from text) **[VERIFY: what the FHIR gateway exposes]**.

## 8. Catalog synchronisation

The portal never queries hospital systems. The bridge publishes only what is
needed, only for patients with an active grant or a pending request:

- patient stub: internal patient key, display name, date of birth, contact
  phone numbers for SMS (from the patient or a related person);
- per study: StudyInstanceUID (stored, **never shown in URLs**), accession,
  date, modality, description, completeness, report status, confidential flag.

Triggers: ticket redemption, login (debounced, e.g. at most once per hour per
patient), explicit refresh, and report-status polling for open studies.

## 9. Upload flow

### 9.1 Who and how

| Channel | Target patient chosen by | Notes |
|---|---|---|
| Patient / parent account | The uploader picks one of their **already granted** patients | No free patient search, ever. |
| One-time upload link | Staff, when creating the link | Link: random token, expiry (default 14 days), size quota, optional PIN sent separately. |
| Provider account | The provider enters the patient's CNP + name + date of birth | The patient must exist in the hospital system; otherwise the upload goes to the queue. **[OPEN]** |

### 9.2 Client side

- Accepts: loose DICOM files, a CD folder (with DICOMDIR), a ZIP, PDF, JPEG, PNG.
- Parses DICOM headers in the browser (dicomParser) and shows a summary before
  sending: patient name, date of birth, study date, modality, series and image
  counts. The uploader confirms.
- Drops obvious junk before sending (viewer executables, autorun files).
- Upload: resumable chunks (tus protocol), max size configurable
  (proposed 4 GB).

### 9.3 Server pipeline

1. **Portal (DMZ)**: store the chunks in encrypted staging → reassemble →
   ClamAV scan → archive limits (file count, expansion ratio, path traversal)
   → status `scanned`.
2. **Bridge (internal)** pulls the upload:
   1. DICOM validation (dcmtk), in a sandboxed process.
   2. PDF → Encapsulated PDF (`pdf2dcm`); JPEG/PNG → Secondary Capture
      (`img2dcm`), attached to the same study.
   3. **Match** against the one target patient through the FHIR gateway.
   4. **Automatic import** only if all of these hold:
      - DICOM only (no photos or scans);
      - CNP present in the study and equal to the patient's;
      - date of birth equal;
      - name equal after normalisation (diacritics removed, case, word order);
      - no StudyInstanceUID already in PACS.
      Otherwise → `radiology` review queue.
   5. **Reconcile**: PatientID ← hospital ID; IssuerOfPatientID ← hospital;
      name and date of birth ← hospital values; the original values go into
      OtherPatientIDsSequence; StudyDescription prefixed per configuration;
      the original InstitutionName is kept.
   6. Store to Orthanc → C-STORE to PACS → verify (C-FIND) → status `imported`.
3. The uploader is notified: accepted / rejected (with a non-medical reason).

## 10. Notifications

- Channels: email (hospital mail relay) and SMS (commercial gateway, EU-based
  **[VERIFY: contract with an EU provider]**).
- Content: event type + portal link. **Never** a patient name, diagnosis,
  modality or body part.
- Languages: Romanian (default), English, Hungarian — per the account's
  preference.

## 11. Back-office

- Ticket printing for a visit (PDF with a QR code), from the accession number.
- Identity and relationship: verify, link, unlink, restrictions.
- Queues: identity documents, history requests, uploads, failed jobs.
- Upload review: header summary, thumbnails (rendered by the bridge), match
  diff, accept / reject / reassign.
- Provider registry and one-time upload links.
- Audit search, per-patient access history, statistics.

## 12. Retention

| Data | Retention (proposed) |
|---|---|
| Packs | 7 days or 3 downloads |
| Report PDFs on the portal | Same as the pack; on demand afterwards |
| Upload staging — imported | Deleted 7 days after import |
| Upload staging — rejected | 30 days, then deleted |
| Identity document scans | Deleted right after the decision |
| Catalog stubs on the portal | Deleted 30 days after the last active grant ends |
| Requester accounts | Deactivated after 24 months without login; deleted 12 months later |
| Audit log | **[OPEN]** — to be set by the DPO (proposed 10 years) |
| Application logs | 90 days, no health data |

## 13. Non-functional requirements

- **Security**: OWASP ASVS 4.0 level 2, level 3 for authentication and access
  control. External penetration test before go-live.
- **Privacy**: no health data in URLs, logs, emails, SMS or analytics. No
  third-party scripts, fonts or analytics.
- **Accessibility**: WCAG 2.1 AA.
- **Languages**: RO, EN, HU from day one (Symfony Translation; no literal text
  in templates).
- **Browsers**: current evergreen browsers; phone first.
- **Performance**: pack of a 1 GB CT ready in < 15 min from a PACS online
  tier; a 2 GB upload resumable across network loss.
- **Availability**: business-hours support; jobs survive restarts; no data loss
  on a portal crash (job states are persisted).

## 14. Out of scope for v1

- Online viewer (OHIF / Stone).
- Machine-to-machine upload (DICOMweb STOW-RS).
- ISO / CD burning.
- Access by heirs of deceased patients.
- Self-service delegation to third parties (e.g. a doctor elsewhere).

## 15. Open questions

1. Delegation: may an adult patient grant access to another person in v1?
2. Provider uploads for patients unknown to the hospital: reject, or queue for
   registration?
3. Audit log retention period.
4. An optional encrypted pack variant for providers.
5. Ticket issuance: printed by Airlock at the front desk, or by the HIS through
   an API?
6. ROeID: can the hospital become a relying party, and does it cover minors
   aged 16–17?
7. Which FHIR resources and profiles does the internal gateway expose
   (Patient, RelatedPerson, ImagingStudy, ServiceRequest, DiagnosticReport)?
8. Fee policy: the first copy is free (GDPR Art. 15(3)); additional copies?

## 16. Decision log

| # | Decision | Date |
|---|---|---|
| D1 | Romania, pediatric hospital | 2026-12-03 |
| D2 | On-premises; portal in DMZ; internal bridge pulls jobs (pull model) | 2026-12-03 |
| D3 | PACS is DIMSE-only → Orthanc gateway on the internal side | 2026-12-03 |
| D4 | Symfony (PHP) | 2026-12-03 |
| D5 | Identity methods: ticket + SMS, ROeID, front desk, remote documents | 2026-12-03 |
| D6 | Either parent, unless restricted | 2026-12-03 |
| D7 | Teen own access from 16; parent access until 18 | 2026-12-03 |
| D8 | Staff approve exceptions only | 2026-12-03 |
| D9 | Rolling window by default; older studies on request with approval | 2026-12-03 |
| D10 | Images released before the report; report delivered separately when signed | 2026-12-03 |
| D11 | Pack variant chosen by the patient: original or JPEG 2000 lossless | 2026-12-03 |
| D12 | Delivery: IHE PDI ZIP with a portable viewer; no online viewer in v1 | 2026-12-03 |
| D13 | Uploaders: patients/parents, one-time provider links, provider accounts | 2026-12-03 |
| D14 | Uploads go to the main PACS after reconciliation | 2026-12-03 |
| D15 | Non-DICOM accepted: PDF, JPEG, PNG (converted) | 2026-12-03 |
| D16 | Automatic import on an exact match; otherwise staff review | 2026-12-03 |
| D17 | Notifications by email and SMS | 2026-12-03 |
| D18 | Packs: 7 days / 3 downloads | 2026-12-03 |
| D19 | Languages: RO, EN, HU | 2026-12-03 |
| D20 | DPO not yet involved → DPIA and Art. 30 drafts prepared for later review | 2026-12-03 |
| D21 | HIS/RIS data through an internal FHIR gateway | 2026-12-03 |
| D22 | Staff: local accounts + 2FA | 2026-12-03 |
| D23 | Deployment: Debian VMs, system packages, systemd | 2026-12-03 |
