# ADR 0009 — Upload reconciliation and automatic import

- Status: accepted; trust by channel amended by ADR 0013
- Date: 2026-12-03

## Context

External studies carry the external site's patient ID and naming
conventions. Importing them into the main PACS without care creates
mismatched or duplicate patients — a clinical safety risk.

## Decision

- The uploader never searches patients: the target patient is fixed by the
  grant, by the one-time link, or by the provider's entered identifiers.
- Automatic import only when **all** hold: DICOM only; CNP present and equal;
  date of birth equal; normalised name equal; StudyInstanceUID not already in
  PACS. Otherwise the upload goes to the `radiology` queue.
- Reconciliation follows IHE Import Reconciliation Workflow: hospital
  PatientID and IssuerOfPatientID, hospital name and date of birth; the
  original identifiers are kept in OtherPatientIDsSequence; the original
  InstitutionName is kept; StudyDescription is prefixed per configuration.
- PDF → Encapsulated PDF; JPEG/PNG → Secondary Capture; both always reviewed.
- StudyInstanceUIDs are kept (no remapping) so that re-uploads are detected.

## Consequences

- Most well-formed studies from Romanian providers that carry the CNP import
  without staff work **[VERIFY: share of external studies with the CNP in
  PatientID or OtherPatientIDs]**.
- Staff workload depends on that share; to be measured in the pilot.
