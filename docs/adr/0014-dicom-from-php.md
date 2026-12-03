# ADR 0014 — How PHP handles DICOM

- Status: **superseded by ADR 0016** (2026-12-03)
- Date: 2026-12-03

## Context

PHP has no maintained DICOM network stack (DIMSE) and no robust parser.
Writing one would be a large, security-critical effort.

## Decision

**PHP never speaks the DICOM protocol and never parses DICOM bytes itself.**

| Need | Mechanism | Called from |
|---|---|---|
| Query PACS (C-FIND) | Orthanc REST `POST /modalities/pacs/query` | Bridge, Symfony HttpClient |
| Retrieve (C-MOVE to Orthanc) | Orthanc REST `POST /modalities/pacs/move` (or `/queries/{id}/retrieve`) | Bridge |
| Store to PACS (C-STORE) | Orthanc REST `POST /modalities/pacs/store` | Bridge |
| Verify (C-ECHO / C-FIND) | Orthanc REST `/modalities/pacs/echo`, query | Bridge |
| Pack with DICOMDIR | Orthanc REST `GET /studies/{id}/media` (`?transcode=…` for JPEG 2000 lossless) | Bridge, streamed to disk |
| Preview frames | Orthanc REST `/instances/{id}/frames/{n}/rendered?width=…` | Bridge |
| Read headers | `dcm2json` (dcmtk) → JSON → PHP arrays | Bridge, Symfony Process |
| Validate | `dciodvfy` (dicom3tools) and/or `dcmdump` exit status | Bridge, sandboxed Process |
| Modify tags (reconcile, provenance) | `dcmodify` with explicit tag arguments; or Orthanc `/instances/{id}/modify` | Bridge |
| PDF / image → DICOM | `pdf2dcm`, `img2dcm` | Bridge |
| Upload summary in the browser | `dicom-parser` (JS), headers only | Browser |
| Portal (DMZ) | **No DICOM handling at all** | — |

Rules:

- External tools run through `Symfony\Component\Process\Process` with an
  argument array (never a shell string), a timeout, a dedicated working
  directory, and systemd sandboxing of the bridge service.
- One PHP interface per capability (`PacsGateway`, `DicomInspector`,
  `DicomRewriter`, `MediaBuilder`, `PreviewRenderer`) with an Orthanc/dcmtk
  implementation and an in-memory fake for tests.
- Large files are streamed (HttpClient `stream()`, file handles), never
  loaded into memory.

## Consequences

- Mature C/C++ DICOM code does the hard work; PHP orchestrates.
- Orthanc and dcmtk versions become part of the supported platform.
