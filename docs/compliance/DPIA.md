# Data Protection Impact Assessment (DPIA) — draft

System: **Airlock Imaging Exchange**
Controller: **[hospital name, address]**
DPO: **[to be appointed / consulted]**
Version: draft 0.2, 2026-12-03 — prepared by the development team for review
by the DPO. Not yet approved. **Approval is an entry criterion for Pilot 1:
no real patient data is processed before it.**

Method: GDPR Art. 35(7); structure follows the CNIL PIA method and the
EDPB/WP29 guidelines (WP248 rev.01).

---

## 1. Why a DPIA is required

- Large-scale processing of special-category data (health, Art. 9) —
  Art. 35(3)(b).
- Data of **vulnerable subjects (children)**.
- New technology for the controller (remote identity verification, online
  delivery).
- Use of the national identification number (CNP) — Law 190/2018, Art. 4.
- The Romanian supervisory authority (ANSPDCP) list of operations requiring
  a DPIA **[VERIFY: ANSPDCP Decision 174/2018]**.

## 2. Description of the processing

### 2.1 Purposes

| # | Purpose |
|---|---|
| P1 | Fulfil the right of access (Art. 15) to imaging studies and reports, for patients and their legal representatives. |
| P2 | Receive external imaging studies for the care of the patient (continuity of care). |
| P3 | Verify the identity of requesters and their relationship to the patient. |
| P6 | Release studies to third parties on a documented legal basis (staff-initiated). |
| P7 | Track requests against the statutory deadlines. |
| P4 | Notify requesters about the status of their requests. |
| P5 | Keep an audit trail of every access, for accountability and security. |

### 2.2 Data subjects

Patients (mostly minors), parents and legal representatives, adult former
patients, provider users, hospital staff.

### 2.3 Data categories

| Category | Examples | Where |
|---|---|---|
| Identification | Name, date of birth, CNP | CNP only internal (bridge, HIS); not stored on the portal |
| Contact | Email, phone | Portal |
| Health | DICOM images, reports, study descriptions | Portal (transient packs, staging); PACS |
| Identity documents | ID card, birth certificate, court decisions (scans) | Portal, encrypted, deleted after the decision |
| Relationship | Parent / guardian links, custody restrictions | Portal |
| Authentication | Password hashes, 2FA secrets, WebAuthn keys | Portal |
| Technical | IP addresses, timestamps, audit entries | Portal; audit copy internal |

### 2.4 Data flows

See `docs/ARCHITECTURE.md` § 1 and § 8. Key property: the Internet-facing
portal cannot reach internal systems; the internal bridge pushes only the data
needed for active grants and requests.

### 2.5 Recipients and processors

| Recipient | Role | Data | Location |
|---|---|---|---|
| SMS gateway provider | Processor (Art. 28 contract) | Phone number, message text without health data | **[VERIFY: EU/EEA]** |
| Mail relay (hospital) | Controller's own system | Email address, message without health data | Hospital |
| ROeID / eIDAS identity provider | Independent controller **[VERIFY]** | Authentication result, identity attributes | Romania |
| External providers (uploads) | Independent controllers | Studies they send | Their premises |
| Third-party recipients (courts, police, other hospitals, lawyers) | Independent controllers | Released studies and reports | Romania / EU |
| The requester's chosen doctors | Not a recipient of Airlock; the requester shares the pack | — | — |

No transfer outside the EEA is planned.

### 2.6 Retention

See `docs/SPEC.md` § 12.

## 3. Necessity and proportionality

| Principle | How Airlock meets it |
|---|---|
| Lawfulness | P1: Art. 6(1)(c) + Art. 15 GDPR, Art. 9(2)(h); national patient-rights law (Law 46/2003) **[VERIFY with legal]**. P2: Art. 6(1)(e) or (c) + Art. 9(2)(h). P3, P5: Art. 6(1)(c) (Art. 32 security, Art. 15 identity verification — Recital 64). P4: Art. 6(1)(c)/(e), ancillary to P1. |
| Purpose limitation | Data in the portal used only for P1–P5; no analytics, no marketing. |
| Minimisation | CNP never stored on the portal; catalog only for active grants; notifications without health data; identity documents deleted after the decision. |
| Accuracy | Phone numbers and demographics read from the HIS; uploads reconciled to the HIS record; mismatches reviewed by staff. |
| Storage limitation | Packs 7 days / 3 downloads; staging deleted after import; accounts deactivated after inactivity. |
| Integrity and confidentiality | See § 5. |
| Deadlines | Every request tracked against the one-month limit (Art. 12(3)); extensions documented. |
| Rights of data subjects | Access (the service itself), rectification (via the hospital), restriction and objection handled by the DPO; information notice in RO/EN/HU on the portal. |
| Children | Access exercised by legal representatives; patient's own access from 16; parent access ends at 18; custody restrictions respected. |
| Free of charge | First copy free (Art. 15(3)). |
| Alternative channel | Access through the front desk remains available; the portal is not mandatory. |

## 4. Risks

Scale: likelihood and severity 1 (negligible) – 4 (maximum), assessed after
the planned measures.

| # | Risk (event → impact) | Source | L | S | Measures (§ 5) |
|---|---|---|---|---|---|
| R1 | A person who is not a legal representative obtains a child's images (e.g. a parent under a court restriction) | Gaps in restrictions, social engineering at the front desk | 2 | 4 | M3, M4, M5, M12 |
| R2 | Account takeover → images downloaded by an attacker | Phishing, password reuse, SIM swap | 2 | 3 | M1, M2, M6, M32 |
| R3 | Access-control flaw (IDOR) exposes other patients' studies | Software defect | 2 | 4 | M7, M8, M13 |
| R4 | Portal compromise → mass exfiltration | Vulnerability, misconfiguration | 2 | 4 | M9, M10, M11, M14 |
| R5 | Pivot from the portal into PACS / HIS | Compromised DMZ host | 1 | 4 | M9 (pull model) |
| R6 | Wrong patient matching on import → images in the wrong record | Bad external data, name collisions | 2 | 4 | M15, M16 |
| R7 | Malware in uploaded files reaches internal systems | Malicious upload | 2 | 3 | M17, M18 |
| R8 | Leaked download link or email | Forwarded email, shared device | 2 | 3 | M2, M6, M19 |
| R9 | Teen's sensitive study seen by parents against clinical judgement | Default parent access | 2 | 3 | M20, M26 (holds) |
| R10 | Identity document scans leaked | Storage compromise | 1 | 3 | M11, M21 |
| R11 | Data kept longer than needed | Failing cleanup jobs | 2 | 2 | M22 |
| R12 | Unavailability prevents timely access | Outage | 2 | 1 | M23 (front-desk fallback) |
| R13 | Parents see serious findings before a doctor explains them | Images released before the report | 1 | 3 | M26 |
| R14 | Study shown to the wrong family after a patient merge or a study move | Corrections in PACS/HIS | 1 | 4 | M27 |
| R15 | Unjustified release to a third party (police, lawyer, ex-partner's lawyer) | Staff error, pressure | 2 | 3 | M28 |
| R16 | Forged or altered images enter the clinical record | Malicious or careless uploader | 1 | 4 | M29, M15, M16 |
| R17 | Ticket handed to a person who is not a legal representative | Front-desk error | 2 | 3 | M30, M4 |
| R18 | Service abuse: SMS pumping, floods, spam | Fraud, disruption | 2 | 2 | M31 |

## 5. Measures

| # | Measure |
|---|---|
| M1 | Mandatory 2FA for all accounts; WebAuthn/TOTP encouraged over SMS. |
| M2 | Re-authentication before downloads; short sessions. |
| M3 | Grants bound to a legal basis and assurance method; parent grants end at 18. |
| M4 | Custody restrictions registered by staff, effective immediately. |
| M5 | Front-desk procedure with document checklist; dual control for restriction removal. |
| M6 | Throttling and lockout on login, ticket and OTP endpoints. |
| M7 | Single access-control path (one policy service), deny by default. |
| M8 | Opaque random identifiers; no identifiers in URLs. |
| M9 | DMZ portal with no route inward; bridge pulls jobs over mutual TLS. |
| M10 | Hardened hosts, minimal packages, security updates, CSP and headers. |
| M11 | LUKS at rest; libsodium encryption for document scans and staging. |
| M12 | Per-patient access history visible to the patient/representatives and staff. |
| M13 | Automated tests of every route × role; external penetration test before go-live. |
| M14 | Hash-chained audit log, copied daily to the internal network; monitoring and alerting. |
| M15 | No free patient search for uploaders; target patient fixed in advance. |
| M16 | Automatic import only on exact CNP + date of birth + name match; otherwise staff review. |
| M17 | ClamAV, archive-bomb limits, type checks on the portal. |
| M18 | DICOM parsing and conversion only on the bridge, in a sandboxed process. |
| M19 | Notifications without health data; link alone gives no access. |
| M20 | Holds on studies by radiology, hidden from external grants. |
| M21 | Identity document scans deleted after the decision; only metadata kept. |
| M22 | Scheduled cleanup with monitoring of its own success. |
| M23 | Front-desk channel kept as the alternative. |
| M24 | Staff training; role-based staff accounts with 2FA; back-office only from the internal network. |
| M25 | Breach response procedure (Art. 33/34, 72 h), contact with ANSPDCP; NIS2 reporting to DNSC where applicable. |
| M26 | Report gate: images released only with the final report; exceptions by radiology with documented motivation; holds. |
| M27 | Nightly and on-demand reconciliation with PACS/HIS; immediate withdrawal of moved or deleted studies; breach procedure if already seen. |
| M28 | Third-party releases: legal basis, motivation and supporting document mandatory; dual approval for sensitive categories; PIN by separate channel; audit. |
| M29 | Patient uploads always reviewed; provenance mark on every external study. |
| M30 | Ticket issued only after ID and relationship check; restriction shown at issue; receiver recorded. |
| M31 | Layered rate limits, SMS budgets, proof-of-work on public forms, no open registration (SECURITY § 3). |
| M32 | Account recovery only through front desk, remote documents or eID. |
| M33 | Statutory deadline tracking with escalation. |

## 6. Residual risk and conclusion

**[For the DPO]** With the measures above, the development team assesses the
residual risks as acceptable; no risk remains at likelihood ≥ 3 with severity
4. Prior consultation with ANSPDCP (Art. 36) is not expected to be needed,
subject to the DPO's opinion.

## 7. Sign-off

| Role | Name | Opinion | Date |
|---|---|---|---|
| DPO | | | |
| CISO / IT security | | | |
| Head of radiology | | | |
| Management | | | |
