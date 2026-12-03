# ADR 0003 — Orthanc as the DICOM gateway

- Status: **superseded by ADR 0016** (2026-12-03)
- Date: 2026-12-03

## Context

The hospital PACS supports only classic DICOM networking (DIMSE: C-FIND,
C-MOVE, C-STORE); it has no DICOMweb. PHP has no mature DICOM library or
DIMSE implementation.

## Decision

- An **Orthanc** instance on the bridge host acts as a DICOM node registered
  in PACS. The bridge drives it through its REST API (localhost only).
- Retrieval: Orthanc C-MOVE from PACS, then `/studies/{id}/media` to produce a
  DICOMDIR archive, with an optional transcoding to JPEG 2000 lossless
  (`1.2.840.10008.1.2.4.90`) through the GDCM plugin.
- Import: reconciled instances are stored into Orthanc, then sent to PACS with
  C-STORE, then verified with C-FIND.
- **dcmtk** command-line tools are used for validation (`dciodvfy` comes from
  dicom3tools; `dcmdump` from dcmtk), tag changes (`dcmodify`) and conversion
  (`pdf2dcm`, `img2dcm`).
- Orthanc is a **transient cache**: studies are deleted after packing or
  import.

## Consequences

- Well-tested open-source DICOM handling; no custom DICOM parsing in PHP.
- PACS must register Orthanc's AE title for C-MOVE and C-STORE.
- Orthanc disk must hold the largest concurrent working set (proposed 200 GB).

## Alternatives

- dcmtk `movescu`/`storescu` alone: possible, but no media export or
  transcoding service; more glue code.
- A commercial DICOM router: cost, and less control.
