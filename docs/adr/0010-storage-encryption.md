# ADR 0010 — Encryption at rest on the portal

- Status: accepted
- Date: 2026-12-03

## Context

Packs (up to several GB) must be served efficiently; identity document scans
and staged uploads are the most sensitive files and should be useless if the
disk or a backup leaks.

## Decision

- The portal data volume is encrypted with **LUKS**.
- **Identity document scans and staged uploads** are additionally encrypted
  with libsodium `secretstream` (XChaCha20-Poly1305), one random key per
  file, wrapped with a master key held outside the database.
- **Packs** rely on LUKS only, so that nginx can serve them with
  `X-Accel-Redirect` and HTTP Range.
- Backups of the portal exclude packs and staging (they are transient).

## Consequences

- Fast pack delivery; strongest protection where the data is most sensitive.
- Loss of the master key makes staged uploads unrecoverable (acceptable:
  they are transient).
