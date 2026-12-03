# Airlock Imaging Exchange

Hospital service for **releasing imaging studies** to patients and the
parents of minor patients, and for **receiving DICOM studies** performed
elsewhere, from patients and external providers.

Status: **design + skeleton**. No functional features yet.

## Documents

| Document | Content |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | Specification: actors, identity and grants, flows, retention, decision log, open questions |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Milestones, pilots, hospital prerequisites |
| [docs/SECURITY.md](docs/SECURITY.md) | Threats, abuse and flood protection, authentication, keys, incident response |
| [docs/HARDWARE.md](docs/HARDWARE.md) | Server and front-desk hardware specification |
| [docs/KPI.md](docs/KPI.md) | Indicators for management |
| [docs/DESIGN.md](docs/DESIGN.md) | Visual design system and page prototypes (`/_design` in dev) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Zones, components, bridge API, jobs, data model, security controls, deployment |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [docs/compliance/DPIA.md](docs/compliance/DPIA.md) | Data protection impact assessment — draft for the DPO |
| [docs/compliance/ROPA.md](docs/compliance/ROPA.md) | Record of processing (GDPR Art. 30) — draft entries |
| [docs/compliance/REGULATORY.md](docs/compliance/REGULATORY.md) | NIS2 route and medical device assessment |
| [docs/legal/](docs/legal/) | Information notice and terms of use (Romanian drafts) |

## In short

```
Internet ──▶ Portal (DMZ, Symfony) ◀── mTLS ── Bridge (internal) ──▶ Orthanc ⇄ PACS
                                                       └──────────▶ HippoBridge (FHIR, HIS/RIS)
```

The portal never connects into the hospital network. The internal bridge
claims jobs from it, does the DICOM and HIS work, and pushes back results.

## Stack

PHP 8.4 (8.3 supported), Symfony 7.4 LTS, PostgreSQL 17, nginx, Orthanc,
dcmtk, ClamAV, Debian 13, systemd.

## Development

```sh
composer install
php bin/console about                      # portal role (default)
APP_ROLE=bridge php bin/console list airlock
composer lint
composer test
```

Configuration: `.env` holds committed defaults only. Put local values in
`.env.local`; production secrets go in the Symfony secrets vault.

## Layout

| Path | What it is |
|---|---|
| `src/Kernel.php` | Kernel with two roles, `portal` and `bridge` (`APP_ROLE`) |
| `src/<Context>/` | Bounded contexts — see ARCHITECTURE § 2 |
| `config/roles/<role>/` | Role-specific services and routes |
| `translations/` | RO (default), EN, HU |
| `deploy/` | Sample nginx and systemd units |
| `docs/` | Specification, architecture, ADRs, compliance drafts |

## License

Proprietary — all rights reserved, pending a decision.
