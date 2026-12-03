# ADR 0007 — Deployment on Debian VMs with system packages

- Status: accepted; amended 2026-12-03 for Python and MariaDB (ADR 0015, 0017)
- Date: 2026-12-03

## Context

Hospital IT operates virtual machines and does not run containers in
production.

## Decision

- Target **Debian 13** on two VMs: `airlock-portal` (DMZ) and
  `airlock-bridge` (internal).
- Use Debian packages (nginx, python3, mariadb-server, clamav) and
  **systemd** units and timers; no containers in production.
- The application is a Python wheel built in CI from `uv.lock`, installed
  into a virtual environment per release (`/opt/airlock/releases/<version>`,
  `venv` symlink switched atomically; rollback = switch back). Each host
  installs only its role: `airlock[portal]` or `airlock[bridge]`.
- Hosts may be two VMs, or one server under the conditions of HARDWARE § 2.
- Installation is documented step by step in `docs/INSTALL.md` (to be
  written); configuration management (Ansible) is optional.

## Consequences

- Familiar to hospital IT; security updates through `unattended-upgrades`.
- Development environment must match: a Vagrant/VM or a documented local
  setup.
