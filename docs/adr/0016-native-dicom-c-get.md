# ADR 0016 — Native DICOM with pynetdicom and pydicom; retrieval by C-GET

- Status: accepted (supersedes ADR 0003 and ADR 0014)
- Date: 2026-12-03

## Context

The PACS speaks DIMSE only. v0.2 used Orthanc as a gateway (C-MOVE into its
cache, REST for media and rendering). Experience with Orthanc in other
projects was poor, and with Python (ADR 0015) the libraries are available
natively. Retrieval can be C-MOVE (PACS opens a second association to a
storage SCP) or C-GET (instances return on the same association).

## Decision

- The bridge uses **pynetdicom** for C-ECHO, C-FIND (Study Root), **C-GET**
  and C-STORE, and **pydicom** for parsing, DICOMDIR (`FileSet`),
  JPEG 2000 lossless (pylibjpeg-openjpeg), and preview rendering (with
  numpy and Pillow).
- **The bridge always initiates**; no DICOM port is opened on the bridge.
  PACS registration: one AE title allowed C-FIND, C-GET and C-STORE.
- C-GET proposes a curated list of storage SOP classes with SCP role
  selection (`airlock.bridge.dicom.contexts`): at most 127 next to the C-GET
  model. Extra classes, e.g. private ones, are added by configuration.
- Safety checks in the client:
  - C-FIND refuses unbounded queries and wildcard characters in keys;
  - C-GET refuses any instance whose StudyInstanceUID differs from the one
    requested (a PACS fault cannot put another patient's images in a pack);
  - SOP Instance UIDs are validated before becoming file names;
  - files are written atomically (temporary name, then rename);
  - a retrieve is complete only with success status and no failed or
    refused sub-operations.
- No study cache: each job retrieves into its own directory, deleted at the end.
- Diagnostics: `python -m airlock.bridge echo | find | get` for the PACS
  registration (ROADMAP O3).

## Alternatives

- **C-MOVE**: the PACS proposes the storage contexts, so rare or private SOP
  classes are accepted without configuration. But it needs an inbound port on
  the bridge, a destination AE registered in the PACS, and pairing of two
  associations. Kept as a fallback: pynetdicom supports it, and the client
  interface (`get_study`) would not change.
- **Orthanc (ADR 0003)**: rejected, see Context.

## Consequences

- One less service to operate, patch and secure; less disk on the bridge
  (HARDWARE § 3).
- We own retrieval robustness: timeouts, partial retrieves, PACS-specific
  behaviour. Mitigation: tests against an in-process fake PACS (CI) and
  acceptance tests against the hospital test PACS (M2).
- Instances of SOP classes not in the list fail as sub-operations and make
  the retrieve incomplete; the list is reviewed against the real PACS
  content in M2.
