# ADR 0005 — Tiered identity assurance and access grants

- Status: accepted
- Date: 2026-12-03

## Context

Requesters are mostly parents of minor patients. Some can come to the
hospital, some have a national eID, most have only the paper they received at
the visit. Relationship (parent → child) must be proven, and custody
restrictions must be respected.

## Decision

- Four assurance methods (see SPEC § 4): **T** visit ticket + SMS to the phone
  on file, **E** ROeID/eIDAS (OIDC), **D** front-desk check, **R** remote
  documents reviewed by staff.
- Access is modelled as **grants** (requester × patient × scope × basis ×
  validity). Method T yields a visit-scoped grant; D and R yield a
  window-scoped grant; E yields a window-scoped grant for the person's own
  records only.
- Either parent may obtain a grant unless a **restriction** is registered;
  parent grants end at the child's 18th birthday; patients aged 16–17 may hold
  their own grant in parallel.
- All checks pass through a single access service (Symfony voters).

## Consequences

- Low friction for the common case (the parent who came to the visit).
- Staff work only on exceptions (remote documents, older studies, flags).
- Correctness of the phone number in the HIS becomes a security property;
  front-desk staff must confirm it when printing a ticket.

## Alternatives

- Knowledge-based checks only (CNP + date of birth + exam date): too weak, as
  the CNP is not secret.
- Paid remote ID + selfie verification: cost and biometric processing; may be
  added later as method R automation.
