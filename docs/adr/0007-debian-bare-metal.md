# ADR 0007 — Deployment on Debian VMs with system packages

- Status: accepted
- Date: 2026-12-03

## Context

Hospital IT operates virtual machines and does not run containers in
production.

## Decision

- Target **Debian 13** on two VMs: `airlock-portal` (DMZ) and
  `airlock-bridge` (internal).
- Use Debian packages (nginx, php8.4-fpm/cli, postgresql-17, clamav,
  dcmtk, orthanc) and **systemd** units and timers; no containers in
  production.
- Releases are deployed as versioned directories with a `current` symlink
  (atomic switch, easy rollback); `composer install --no-dev` is done in CI
  and shipped as a tarball.
- Installation is documented step by step in `docs/INSTALL.md` (to be
  written); configuration management (Ansible) is optional.

## Consequences

- Familiar to hospital IT; security updates through `unattended-upgrades`.
- Development environment must match: a Vagrant/VM or a documented local
  setup.
