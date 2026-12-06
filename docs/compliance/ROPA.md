# Record of Processing Activities (GDPR Art. 30) — draft entries

Controller: **[hospital name, address, contact]**
DPO: **[name, contact]**
Version: draft 0.2, 2026-12-03 — for review by the DPO.

Common to all entries:
- **Security measures (Art. 32)**: see `DPIA.md` § 5.
- **Transfers outside the EEA**: none.
- **Romanian law to consider**: Law 190/2018 (CNP, health data), Law 46/2003
  (patient rights), Law 95/2006 (healthcare reform) **[VERIFY with legal]**;
  NIS2 national transposition if the hospital is an essential entity
  **[VERIFY]**.

---

## A1. Release of imaging studies to patients and legal representatives

| Field | Content |
|---|---|
| Purpose | Fulfil the right of access to imaging studies and reports |
| Legal basis | Art. 6(1)(c) with Art. 15; Art. 9(2)(h) **[VERIFY]** |
| Data subjects | Patients (incl. minors); parents / legal representatives |
| Data | Identification, contact, health data (images, reports, study metadata) |
| Recipients | The requester; SMS processor (contact data only) |
| Retention | Packs 7 days or 3 downloads; catalog stubs 30 days after the last grant ends |

## A2. Identity and relationship verification

| Field | Content |
|---|---|
| Purpose | Verify the identity of requesters and their right to act for a minor |
| Legal basis | Art. 6(1)(c) (Art. 12(6), 15, 32 GDPR; Recital 64) |
| Data subjects | Requesters; minor patients |
| Data | Identity documents (scans), birth certificates, court decisions, CNP (internal only), eID attributes |
| Recipients | ROeID / eIDAS provider (authentication) |
| Retention | Scans deleted after the decision; decision metadata for the life of the grant + audit period |

## A3. Reception of external imaging studies

| Field | Content |
|---|---|
| Purpose | Continuity of care: add external studies to the hospital record |
| Legal basis | Art. 6(1)(c)/(e); Art. 9(2)(h) |
| Data subjects | Patients; uploaders (patients, parents, provider users) |
| Data | DICOM studies, PDF reports, images; uploader contact data |
| Recipients | Hospital PACS (internal) |
| Retention | Staging deleted 7 days after import, 30 days after rejection; imported studies follow the medical-record retention |

## A4. Notifications

| Field | Content |
|---|---|
| Purpose | Inform requesters of status changes |
| Legal basis | Art. 6(1)(c)/(e), ancillary to A1 and A3 |
| Data | Email address, phone number, event type (no health data) |
| Recipients | SMS processor; hospital mail relay |
| Retention | Delivery logs 90 days |

## A5. Audit and security logging

| Field | Content |
|---|---|
| Purpose | Accountability, security, investigation of incidents |
| Legal basis | Art. 6(1)(c) (Art. 5(2), 32) |
| Data subjects | All users and staff |
| Data | Actor, action, subject identifiers, IP address, timestamps |
| Retention | **[OPEN — DPO]** proposed 10 years for the audit log; 90 days for application logs |

## A6. Staff and provider accounts

| Field | Content |
|---|---|
| Purpose | Access management for the back-office and provider uploads |
| Legal basis | Art. 6(1)(b)/(c)/(f) **[VERIFY]** |
| Data | Name, email, roles, authentication data, activity |
| Retention | Account lifetime + audit period |

## A7. Third-party release

| Field | Content |
|---|---|
| Purpose | Release of imaging studies to outside parties on a documented legal basis |
| Legal basis | Per release: Art. 6(1)(a)/(c)/(e) with Art. 9(2)(a)/(f)/(h) — the category is recorded with each release **[VERIFY]** |
| Data subjects | Patients; recipients' contact persons |
| Data | Studies, reports, recipient identity and contact, motivation, supporting document |
| Recipients | Courts, police, prosecutors, other healthcare providers, lawyers, insurers |
| Retention | **[OPEN — DPO]** with the release record |

## A8. Front-desk media and CD ingest

| Field | Content |
|---|---|
| Purpose | Produce CD/USB copies for walk-in requests; ingest CDs brought by patients |
| Legal basis | As A1 and A3 |
| Data | As A1 and A3; identity check record |
| Retention | As A1 and A3 |

## A9. Request tracking and indicators

| Field | Content |
|---|---|
| Purpose | Meet statutory deadlines; report service indicators to management |
| Legal basis | Art. 6(1)(c) (Art. 12(3), 5(2)) |
| Data | Request metadata; indicators are aggregated and contain no personal data |
| Retention | Request metadata as the audit log; aggregates indefinitely |

## A10. Share with the doctor

| Field | Content |
|---|---|
| Purpose | A parent forwards a request's result to the child's doctor |
| Legal basis | Art. 6(1)(a) and 9(2)(a): the parent's choice for each share; the share stays inside the parent's own access |
| Data subjects | Patients (children); parents; the doctor (email address) |
| Data | Chosen studies, previews and reports; the doctor's email; opening events (kind, study, time) |
| Recipients | The doctor chosen by the parent |
| Retention | Share record and events as the request; the doctor's address is kept with the share |
