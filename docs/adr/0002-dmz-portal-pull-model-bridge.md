# ADR 0002 — Portal in the DMZ, internal bridge with a pull model

- Status: accepted
- Date: 2026-12-03

## Context

The public portal is reachable from the Internet and is the most exposed
component. PACS, the HIS/RIS and the FHIR gateway are inside the hospital
network and hold the complete records of every patient.

## Decision

- The portal runs in the DMZ and **never opens a connection into the
  internal network**.
- An internal **bridge** process polls the portal for jobs over HTTPS with
  mutual TLS, does all the work against Orthanc, PACS and the FHIR gateway,
  and pushes back only the results (catalog entries, packs, reports, import
  outcomes).
- The bridge publishes data only for patients with an active grant or a
  pending request.

## Consequences

- A compromised portal cannot query PACS or the HIS; the exposed data is
  limited to what is currently staged in the DMZ.
- Latency: work starts at the next poll (seconds). Acceptable for asynchronous
  packs.
- The catalog on the portal can be stale; it is refreshed on login and on
  demand.
- Two deployment roles to operate.

## Alternatives

- **Portal queries Orthanc/FHIR directly**: simpler, but one portal
  vulnerability opens the whole archive. Rejected.
- **Bridge reads the portal database directly**: avoids an API, but puts
  database credentials and a wide protocol across the zone boundary. Rejected
  in favour of a narrow, schema-validated API.
