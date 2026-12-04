# ADR 0006 — FHIR gateway as the source of patient, study and report data

- Status: accepted; gateway named HippoBridge (2026-12-03); amended 2026-12-04: the real gateway differs from the assumed profile, see SPEC D90–D95 (HTTP Basic, `/fhir` only, requests matched to studies by CNP, modality and day, report text rendered as PDF on the bridge)
- Date: 2026-12-03

## Context

The hospital exposes HIS/RIS data through an internal FHIR gateway, **HippoBridge**. It is functional for radiology, not yet for orthopedics; the study list therefore comes from PACS C-FIND, and HippoBridge supplies demographics, contacts and reports. Airlock
needs demographics, parent contacts, study lists, completion status and
reports.

## Decision

The bridge reads, through FHIR (R4 assumed **[VERIFY]**):

| Need | Resource |
|---|---|
| Demographics, CNP, phone | `Patient` (identifier, telecom) |
| Parents / legal representatives and their phones | `RelatedPerson` |
| Study list, accession, status | `ImagingStudy`, `ServiceRequest` |
| Report status and content | `DiagnosticReport` (`status`, `presentedForm`) |

A `FhirClient` interface isolates the gateway; a fake implementation backs
tests and development.

## Consequences

- No direct database access to the HIS/RIS.
- Capability depends on the gateway's profiles; gaps go to SPEC § 15.
- `RelatedPerson` data is a hint for linking, never proof of parenthood on
  its own.
