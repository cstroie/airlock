# ADR 0004 — Symfony framework

- Status: **superseded by ADR 0015** (2026-12-03)
- Date: 2026-12-03

## Context

The application needs authentication with several second factors, OIDC,
CSRF protection, rate limiting, access control, translation into three
languages, database migrations and background jobs. Writing these from
scratch would add a large, unaudited attack surface.

## Decision

Use **Symfony 7.4 LTS** on **PHP 8.4** (Debian 13 packages), with:

- `symfony/security-bundle` (voters for every patient-data access),
- `scheb/2fa-bundle` (TOTP, email/SMS codes) and WebAuthn support
  (`web-auth/webauthn-symfony-bundle`),
- `symfony/rate-limiter`, `symfony/translation`, `symfony/messenger`
  (Doctrine transport, portal-side jobs),
- Doctrine ORM + migrations on PostgreSQL,
- Twig without JavaScript frameworks; small vanilla scripts for the tus
  client and the browser-side DICOM summary.

## Consequences

- Mature, documented security components; long-term support until 2029.
- Larger dependency tree, kept in check with `composer audit` in CI.
- Same code base for portal and bridge, with role-specific configuration.

## Alternatives

- Laravel: equivalent features, more implicit behaviour, harder to audit.
- No framework: smallest footprint, but all security components would be
  self-written.
