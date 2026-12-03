# ADR 0012 — Mobile preview (not for diagnosis); viewer as separate download

- Status: accepted (amends ADR 0008 on the viewer inside the pack)
- Date: 2026-12-03

## Context

Most parents use phones; a DICOM ZIP is unusable there. A full diagnostic web
viewer (OHIF, Stone) would need DICOM served from the DMZ and raises both the
attack surface and the regulatory question (medical device).

## Decision

- The bridge renders a **preview**: per series, a down-sampled image stack
  (WebP, JPEG fallback) at the default window, plus an index file; uploaded to
  the portal like a pack.
- A small built-in viewer shows it: stack scrolling, zoom, pan; phone first.
  No window/level, no measurements, no annotations.
- Every view carries **"Preview — not for diagnosis"**; the intended purpose
  stays non-diagnostic (compliance/REGULATORY.md).
- The DMZ never parses or serves DICOM for the preview.
- The portable viewer (Weasis) is a **separate download**; including it in a
  pack is optional (saves ~200 MB per pack).

## Consequences

- Useful on any phone; small attack surface; no medical-device scope.
- Not suitable for doctors' review — they use the pack.
- Bridge CPU for rendering (ARCHITECTURE § 9).
