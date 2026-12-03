# ADR 0011 — Report-gated release with documented exceptions

- Status: accepted (supersedes decision D10 in SPEC)
- Date: 2026-12-03

## Context

Releasing images before the report lets parents see findings (tumours,
injuries, incidental findings) without a doctor's explanation. Some families
do need images early (urgent consultation elsewhere, transfer of care).
X-rays performed directly for orthopedics are reported by orthopedists, and
those reports are not in HippoBridge.

## Decision

- Default: a study is released **only with its final report** — radiology
  (HippoBridge DiagnosticReport) or orthopedic (attached in the back-office
  until a system source exists).
- Exception: `radiology` releases a selected study without report, with a
  reason category and mandatory motivation; audited and counted.
- Holds: `radiology` can hide any study from external grants, with a reason.
- All three rules are evaluated in the `Release` context and the access
  policy service; there is no other path to a study.

## Consequences

- Fewer premature disclosures; families wait for the report by default.
- Orthopedic studies depend on staff attaching reports — workload and delay
  until HippoBridge covers orthopedics (SPEC Q1).
- Exceptions become measurable (KPI).
