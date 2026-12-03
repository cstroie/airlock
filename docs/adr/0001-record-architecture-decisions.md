# ADR 0001 — Record architecture decisions

- Status: accepted
- Date: 2026-12-03

## Context

Airlock handles children's health data, so its design must be easy to review
by IT security staff, the DPO and auditors. Decisions need a durable record of
their reasons.

## Decision

Architecture decisions are recorded as short Markdown files in `docs/adr/`,
numbered, with the sections Context, Decision, Consequences and, where
relevant, Alternatives. An accepted ADR is not edited; a new ADR supersedes it.

## Consequences

- Reviewers can trace every security-relevant choice.
- Small overhead per decision.
