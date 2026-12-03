# ADR 0013 — Upload trust by channel, provenance mark

- Status: accepted (amends ADR 0009)
- Date: 2026-12-03

## Context

A DICOM file is easy to alter. A matching CNP proves only that the file names
the right patient, not that the images are authentic. Radiologists must be
able to tell external images apart, and to know who supplied them.

## Decision

- **Patient / parent uploads are always reviewed** by `radiology`.
- Automatic import on exact match only for **provider** channels (one-time
  links created by staff, provider accounts).
- **Front-desk CD ingest**: staff confirm the match on the ingest screen; the
  ingest is the review.
- Every imported external study carries a **provenance mark**: a
  StudyDescription prefix by source (`EXT-PRV`, `EXT-PAT`, `EXT-CD`,
  configurable) and a private tag block `AIRLOCK` (source type, upload ID,
  import date).
- Uploads with more than one patient go to review.

## Consequences

- Review workload includes all patient uploads; measured in the pilot.
- Provenance stays visible in every PACS viewer through the description
  prefix, even where private tags are not shown.
