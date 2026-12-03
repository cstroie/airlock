# ADR 0008 — Pack format: IHE PDI ZIP with a portable viewer

- Status: accepted; viewer-in-pack amended by ADR 0012
- Date: 2026-12-03

## Context

Patients carry their images to other doctors and hospitals, which expect the
layout of a patient CD.

## Decision

- ZIP following **IHE PDI**: `DICOMDIR`, `DICOM/` with 8.3 uppercase names,
  `VIEWER/` with **Weasis portable** (Java bundled), `REPORTS/`, a trilingual
  `README.html` and a `MANIFEST.txt` with SHA-256 checksums.
- Two variants chosen by the requester: **original** transfer syntax
  (default) or **JPEG 2000 lossless**. Never lossy.
- No ZIP encryption; delivery is protected by login, re-authentication,
  expiry (7 days) and a download limit (3).
- ZIP64 for packs over 4 GB.

## Consequences

- Opens with the operating system's built-in unzip; importable by any PACS.
- The viewer adds about 150–250 MB per pack **[VERIFY]**; an option to omit it
  may be added.

## Alternatives

- ISO image: deferred (SPEC § 14).
- AES-encrypted ZIP: unsupported by Windows Explorer; support burden.
