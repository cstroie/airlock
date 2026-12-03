# Regulatory position — NIS2 and medical device regulation

Status: draft v0.1, 2026-12-03. For review by the hospital's legal advisor,
DPO and IT security officer. Not legal advice.

---

## 1. NIS2 (Romania)

### 1.1 Legal basis

- EU Directive 2022/2555 (NIS2).
- Romanian transposition: **Emergency Ordinance (OUG) 155/2024**, approved by
  **Law 124/2025**. Competent authority: **DNSC** (Directoratul Național de
  Securitate Cibernetică).
- DNSC orders implementing the registration and reporting requirements
  (e.g. Order 1/2025 on registration); registration through the NIS
  instrument on dnsc.ro since August 2025.

Secondary sources disagree on dates and penalty amounts; the official text on
legislatie.just.ro and dnsc.ro must be checked **[VERIFY]**.

### 1.2 Route — is the hospital in scope?

| Step | Question | Who | Result |
|---|---|---|---|
| 1 | Is the hospital a healthcare provider (health sector, Annex 1)? | Legal | Yes, by definition |
| 2 | Size: ≥ 250 staff or > €50 M turnover / > €43 M balance → **essential**; ≥ 50 staff or > €10 M → **important** | HR / finance | Probably essential for a county or regional pediatric hospital |
| 3 | Is the hospital already registered with DNSC? Who is the designated security officer / contact? | IT management | Obtain registration reference |
| 4 | Is there a national designation that overrides size? | Legal | Check DNSC lists |

### 1.3 Method — how Airlock fits

Airlock is not an entity of its own; it becomes **part of the hospital's
network and information systems** and therefore of its NIS2 obligations:

1. **Asset register**: add Airlock (portal, bridge, Orthanc, certificates) to
   the hospital's inventory and risk assessment.
2. **Risk-management measures (NIS2 Art. 21)**: map SECURITY.md controls to
   the hospital's measures — access control, MFA, encryption, incident
   handling, business continuity (backups), supply chain (SMS provider,
   dependencies), vulnerability handling, training. Keep the mapping table in
   this file (§ 1.5).
3. **Incident reporting (Art. 23)**: Airlock's incident runbook triggers the
   hospital's NIS2 process for *significant* incidents:
   - early warning to DNSC within **24 h**;
   - incident notification within **72 h**;
   - final report within **1 month**.
   GDPR breach notification to ANSPDCP (72 h) runs in parallel; one incident
   may need both.
4. **Supplier security**: SMS gateway and any hosting provider assessed and
   contractually bound.
5. **Management accountability**: management approves the measures and
   receives training (NIS2 Art. 20).
6. **Audits**: Airlock's documentation (this repo) serves as evidence.

### 1.4 Actions

| # | Action | Owner |
|---|---|---|
| N1 | Confirm entity type and DNSC registration | Hospital IT management |
| N2 | Add Airlock to the asset register and risk assessment | IT security officer |
| N3 | Link the Airlock incident runbook to the hospital's NIS2 procedure | IT security officer |
| N4 | Fill the measure-mapping table (§ 1.5) before Pilot 1 | Project + IT |

### 1.5 Measure mapping (to fill)

| NIS2 Art. 21(2) | Airlock controls |
|---|---|
| (a) risk analysis, security policies | DPIA, SECURITY.md |
| (b) incident handling | SECURITY § 12 |
| (c) business continuity, backups | ARCHITECTURE § 10 |
| (d) supply chain | SECURITY § 10; SMS contract |
| (e) secure acquisition, development, vulnerability handling | SECURITY § 10–11 |
| (f) effectiveness assessment | Penetration test, audits |
| (g) cyber hygiene, training | Staff training (roadmap track O) |
| (h) cryptography | ADR 0010, SECURITY § 7 |
| (i) HR security, access control, asset management | SECURITY § 4–5 |
| (j) MFA, secured communications | SECURITY § 4 |

## 2. Medical device regulation (EU MDR 2017/745)

### 2.1 Test

Guidance **MDCG 2019-11** (Rev. 1, June 2025): software that performs no
action on data beyond **storage, archival, communication, simple search** or
lossless compression is not medical device software. Qualification depends on
the **intended purpose** stated by the manufacturer (here: the hospital).

### 2.2 Assessment

| Function | Action on data | Qualifies? |
|---|---|---|
| Release / download of studies and reports | Communication, archival | No |
| Pack (DICOMDIR, lossless JPEG 2000) | Lossless compression, communication | No |
| Upload, validation, reconciliation, import | Communication; identity matching is administrative | No |
| Online preview (down-sampled, fixed window) | Display for information; **intended purpose explicitly not diagnostic** | No, provided the labelling and purpose stay non-diagnostic |
| Portable viewer (Weasis) | Third-party product, distributed as is | Not Airlock's function; hospital is not its manufacturer |

**Conclusion (draft):** Airlock is **not** a medical device, provided that:

1. its stated intended purpose is limited to access, transfer and archival;
2. the preview is labelled "Preview — not for diagnosis" on every screen and
   in the terms of use;
3. no measurement, image processing for diagnosis, CAD or triage feature is
   added. **Any such feature requires a new qualification.**

### 2.3 Actions

| # | Action | Owner |
|---|---|---|
| R1 | Write the intended-purpose statement into the terms of use | Project |
| R2 | Confirm the assessment with the hospital's legal / regulatory advisor | Legal |
| R3 | Re-assess on every new feature touching image display | Project |

## Sources

- MDCG 2019-11 and the EC decision steps: health.ec.europa.eu; summary at
  openregulatory.com/mdcg/mdcg-2019-11
- OUG 155/2024 text (copy): upt.ro/img/files/legislatie/2024/OUG_155_2024.pdf
- CMS legal updates on Romanian NIS2 implementation: cms.law
- DNSC registration requirements (Agerpres, 21 Aug 2025)
