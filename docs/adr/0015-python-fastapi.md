# ADR 0015 — Python with FastAPI for portal and bridge

- Status: accepted (supersedes ADR 0004)
- Date: 2026-12-03

## Context

The application grew: identity and grants, release rules, third-party
release, deadlines, uploads with reconciliation, desk media, previews. Its
hardest part is DICOM (C-FIND, C-GET, C-STORE, DICOMDIR, transcoding, preview
rendering). PHP has no maintained DICOM network stack, which forced a
gateway (Orthanc, ADR 0003) and command-line wrappers (ADR 0014). The team
(two people) already runs Python DICOM connectivity (pynetdicom, pydicom) in
production elsewhere. Hospital IT can operate a Python stack.

## Decision

- **One language**: Python 3.13 (the Debian 13 version) for both roles.
- **Portal**: FastAPI, server-rendered Jinja2 templates (no SPA), uvicorn
  behind nginx; one process and Unix user per virtual host.
- Libraries: SQLAlchemy 2 + Alembic (MariaDB, ADR 0017), Pydantic and
  pydantic-settings, argon2-cffi, pyotp, py_webauthn, Babel (`.po`
  catalogs RO/EN/HU), httpx. Own small modules where frameworks would add
  surface: CSRF tokens, server-side sessions, rate limiter.
- **Bridge**: plain Python process (`python -m airlock.bridge`) with
  pynetdicom and pydicom (ADR 0016).
- Packaging: one wheel, extras `portal` and `bridge`; dependencies locked
  with uv. The portal never imports DICOM code (checked in CI).
- Quality gates in CI: ruff, mypy (strict), pytest, pip-audit.

## Alternatives

- **Symfony (ADR 0004)**: strong security components, but DICOM stays in a
  second language and a gateway; two stacks for a team of two.
- **Django**: batteries included (admin, auth, forms). Rejected for weight
  and its admin/ORM conventions; FastAPI keeps the surface small and explicit,
  which suits a security-sensitive DMZ service. The cost is writing CSRF,
  sessions and the rate limiter ourselves; each is small and tested.

## Consequences

- Native DICOM; Orthanc and dcmtk leave the architecture.
- We own security plumbing that Symfony provided (CSRF, sessions, rate
  limiting): covered by tests and the external penetration test (M9).
- Same language for tests of both roles; a fake PACS runs in-process.
