# ADR 0018 — Patients known only to the PACS: HIS first, PACS second, surrogate key

- Status: accepted
- Date: 2026-12-08
- Related: SPEC D94 (staff patient search), D95 (one person, several Hipocrate ids),
  D102 (this decision in the decision log), Q2 (orthopedics coverage)

## Context

Staff find a patient by Hipocrate id, CNP or name (D94). Until now the bridge
asked only Hipocrate (through HippoBridge). Opening a candidate then read the
patient from Hipocrate and their studies from the PACS, by the CNP.

Some patients are missing from Hipocrate, or barely recorded there.
Orthopedics, outpatients and the ambulatory service register patients in
another HIS-like system, and they do many X-rays. The PACS has these
patients' images, but name search could not find them.

Facts that shape the decision:

- The PACS, Hipocrate and the orthopedics system all identify a patient by
  the **CNP**. In the PACS the CNP is the `PatientID`.
- The portal must never hold a CNP (ARCHITECTURE § 5). It identifies a
  person by an HMAC of the CNP (`cnp_hash`), computed on the bridge.
- The portal already links several keys to one person through `cnp_hash`
  (D95, `PatientKey`).
- `catalog.refresh` already handled a patient whom Hipocrate does not know
  but the PACS does. For such a patient it would have used the given key, a
  CNP, as the portal's hospital key. That would have put the CNP on the
  portal in clear. Search never produced such a key, so this had not happened.

## Question considered

The images are exported from the PACS. Should search then start in the PACS
and fill in the details from the HIS?

## Decision

1. **The HIS stays the first source and the authority on identity; the PACS
   is asked second.** `patient.search` asks Hipocrate, then the PACS:
   - **CNP query:** exact C-FIND on `PatientID`, only when Hipocrate does not
     know that CNP.
   - **Name query:** a bounded `PatientName` C-FIND. The family name comes
     first, as in Hipocrate. Diacritics are dropped (PACS names are plain
     ASCII), and words are joined with `*` (`MARINESCU*MATEI*`). The family
     name must have at least 3 letters, and the result is capped at the PACS
     `max_find_results`. Past the cap the list is marked truncated rather
     than failing.
   - **Hipocrate id query:** Hipocrate's answer is the whole answer.
   - Only PACS `PatientID`s that are valid CNPs count (check digit verified).
     Anything else could be a local or legacy ID that cannot be tied to a
     person.
   - Each PACS hit is checked against Hipocrate by CNP. If Hipocrate knows
     the person, they are offered under their Hipocrate id: the name may
     differ there, but the identity does not.
   - If the PACS part fails, Hipocrate's candidates are still returned and
     the failure is logged.

2. **A person Hipocrate does not know gets a surrogate key:** `X` followed
   by 16 hex digits, an HMAC of the CNP. It uses the existing CNP hash secret,
   with a distinct prefix so it never equals the hash.
   - The key is deterministic: the same person always gets the same key, even
     if the bridge state is lost.
   - The bridge keeps surrogate → CNP in its local SQLite state
     (`pacs_only_patient`), so a refresh can query the PACS. The CNP never
     leaves the bridge host. A key collision is refused, never mapped to two
     people.
   - The candidate is marked **PACS only**. Its name comes from DICOM; its
     birth date and sex come from the CNP, with DICOM as a fallback for
     codes without a century (7, 8, 9). The staff page tells the desk to
     check the identity document before issuing a ticket.
   - Without the CNP hash secret configured, no surrogate can be made and no
     PACS-only candidate is offered.

3. **The surrogate key is kept for good, and the Hipocrate id is linked to
   it.** Once Hipocrate registers the person, refreshing the surrogate key
   sends the update under the Hipocrate id, with the CNP hash. The portal's
   existing D95 logic finds the patient by that hash and adds the Hipocrate id
   as a further key. The patient keeps the surrogate as their first key.
   Tickets, grants, restrictions and history stay where they are; nothing is
   re-keyed.

4. **A CNP is never a hospital key.** The bridge refuses `catalog.refresh`
   for a key that is a valid CNP. The portal refuses `/patients/fetch` for
   one, and offers no "load" button for it on the lookup page.

## Why not search the PACS first

- **Demographics quality.** PACS patient data is typed at the modality or
  in the other system. It has typos, missing birth dates, different name
  formats (`^`, spaces, missing diacritics) and no reliable sex. Access rules
  depend on the birth date (under 16, 16–17, 18+), and eID and provider
  matching depend on the CNP. The most reliable source should therefore
  decide who the patient is.
- **Name search in the PACS is weak.** A `PatientName` wildcard C-FIND is
  slow on a large archive. Matching depends on case and on the vendor. It
  returns one row per study, not per patient, so the results need grouping.
  It has to be bounded, which Hipocrate's search does not need.
- **Hipocrate carries more than identity.** Its requests give accession
  numbers, report status and the "done" signal used to gate release
  (D91, D93). The PACS has none of these.
- **The PACS adds what Hipocrate lacks, without becoming the authority.**
  Hipocrate answers first. The PACS covers the gap. A person both know is
  always shown under the Hipocrate id.

## Why a surrogate key rather than re-keying to the Hipocrate id

The alternative was to move the patient to their Hipocrate id once
Hipocrate registers them. That would mean migrating tickets, grants,
restrictions, requests and audit references from one key to another. A
half-finished move could leave access attached to the wrong key. Linking
needs no migration: the portal already supports several keys per person
(D95). Its cost is that a few patients keep a key that looks unlike a
Hipocrate id.

## Why the CNP is not used as the key

The portal must not hold the CNP (ARCHITECTURE § 5). The hash cannot be
used as the key either: it is 64 hex characters, and a value meant for
matching should not also be shown on screen. The surrogate is short, stable
and opaque, and only the bridge can map it back to the CNP.

## Consequences

- Orthopedics and outpatient patients can be found by CNP or name and loaded
  with their PACS studies. They get no Hipocrate request data: no accession
  number, and no report from HippoBridge. The report gate still holds their
  studies until radiology releases them without a report or a report is
  attached (D93).
- The bridge state now holds CNPs for PACS-only patients. It is on the
  internal bridge host, one process and one Unix user, like the bridge's
  other state (ADR 0017).
- A name search may cost the PACS one bounded C-FIND per staff search, plus
  one HippoBridge lookup per distinct PACS person (at most 20).
- The same person may be found again under another name spelling. They
  still get the same surrogate key, because it comes from the CNP.
- **Not covered yet:** eID sign-in and provider uploads still match only
  through Hipocrate (`patient_by_cnp`). A PACS-only patient cannot yet get
  their own access by ROeID. Connecting the orthopedics system as a second
  identity source would close this gap and would make it the authority for
  its patients. Its specification is not yet available: the open points are
  listed in SPEC Q2.
- Patients the PACS files under something other than a CNP (foreigners
  without a CNP, unidentified emergencies) stay reachable only through
  Hipocrate.
