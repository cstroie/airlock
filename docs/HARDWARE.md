# Airlock Imaging Exchange — Hardware Specification

Status: draft v0.1, 2026-12-03. Sizing follows ARCHITECTURE § 9 (≈ 40
requests and ≈ 10 uploads per working day at go-live); every figure carries
headroom for 3× growth. Review after Pilot 1 with measured values.

---

## 1. Summary

| Host | Zone | vCPU | RAM | Storage | Network |
|---|---|---|---|---|---|
| `airlock-portal` | DMZ | 4 | 8 GB | 60 GB system + **1 TB data** (SSD) | 1 Gbit/s; public IP; uplink share ≥ 100 Mbit/s |
| `airlock-bridge` | Internal | 8 | 16 GB | 60 GB system + **500 GB work** (SSD/NVMe) | 1 Gbit/s to PACS (10 Gbit/s if available) |
| `airlock-staging` | Internal test segment | 4 | 8 GB | 60 GB + 300 GB | internal; reaches a test PACS/Orthanc only |
| Backup target | Internal | — | — | 1 TB (existing backup system) | internal |

Virtual machines are preferred (hospital IT operates VMs). Physical
alternatives are in § 5.

## 2. `airlock-portal` (DMZ)

| Component | Specification | Reason |
|---|---|---|
| CPU | 4 vCPU, x86-64 with AES-NI | PHP-FPM (3 pools), nginx TLS, PostgreSQL, ClamAV scans |
| RAM | 8 GB | ClamAV daemon alone uses ≈ 1.5 GB; PostgreSQL 2 GB; PHP pools 2 GB |
| System disk | 60 GB SSD | Debian, packages, logs (90 days) |
| Data disk | **1 TB SSD**, LUKS-encrypted, separate volume | Packs ≈ 500 GB + previews ≈ 20 GB + staging ≈ 200 GB + database ≈ 20 GB + headroom |
| Database | On the data volume, separate filesystem or LV | Easy snapshot and backup |
| Network | 1 vNIC public (DMZ), 1 vNIC to the internal-facing DMZ leg for the staff and bridge vhosts | Firewall rules in ARCHITECTURE § 1 |
| Internet uplink | Dedicated or shaped share ≥ 100 Mbit/s symmetric | Average ≈ 10 Mbit/s, peaks when several parents download CTs at once |
| Public name and TLS | A hospital subdomain; certificate (ACME or commercial) | |

Not allowed on this host: any route into the internal network, PACS
credentials, HippoBridge credentials.

## 3. `airlock-bridge` (internal)

| Component | Specification | Reason |
|---|---|---|
| CPU | 8 vCPU | JPEG 2000 transcoding and preview rendering are CPU-bound (≈ 1 core-minute per 100 CT slices for JPEG 2000 lossless **[measure in pilot]**); 2 concurrent packs + 2 previews + 2 imports |
| RAM | 16 GB | Orthanc (≈ 2–4 GB with transcoding), PHP workers, dcmtk tools, page cache for large studies |
| System disk | 60 GB SSD | |
| Work disk | **500 GB SSD/NVMe** | Orthanc cache ≈ 200 GB (transient), pack assembly ≈ 150 GB, upload import ≈ 100 GB |
| Network | 1 Gbit/s to PACS (10 Gbit/s preferred) | A 2 GB study moves in ≈ 20 s at 1 Gbit/s; PACS is usually the bottleneck |
| DICOM | AE title registered in PACS for C-FIND, C-MOVE (destination) and C-STORE | ADR 0003 |

## 4. `airlock-staging` (internal test segment)

Same software as both production hosts together (portal and bridge roles on
one VM), with a test Orthanc acting as "PACS" and synthetic data only. Used
for acceptance tests, training and pilot rehearsals. Never connected to the
production PACS or HippoBridge production endpoint.

## 5. Physical alternative

If dedicated hardware is bought instead of VMs, one server per zone (the DMZ
host must not share a hypervisor with internal workloads unless the hospital's
virtualisation is already approved for DMZ separation):

| Item | Portal server | Bridge server |
|---|---|---|
| Form | 1U rack | 1U rack |
| CPU | 1× 8-core current-generation server CPU | 1× 16-core current-generation server CPU |
| RAM | 32 GB ECC | 64 GB ECC |
| Disks | 2× 480 GB SSD (RAID 1, system) + 2× 1.92 TB SSD (RAID 1, data) | 2× 480 GB SSD (RAID 1, system) + 2× 1.92 TB NVMe (RAID 1, work) |
| Network | 2× 1 GbE (public, DMZ-internal) | 2× 10 GbE (PACS, management) |
| Power | Redundant PSU, on UPS | Redundant PSU, on UPS |
| Management | Out-of-band (iDRAC/iLO/IPMI) on the management network only | same |
| Warranty | 5 years, next business day | same |

Physical servers are oversized for the load; the gain is isolation and
longevity.

## 6. Front-desk equipment (per desk)

| Item | Purpose | Note |
|---|---|---|
| Workstation with current browser | Back-office | Existing PCs are enough |
| Printer for tickets | Ticket with QR code | A5 on an existing laser printer, **or** 80 mm thermal receipt printer (cheaper per ticket, faster) |
| USB DVD writer | CD export and CD ingest | One per desk that produces or ingests media |
| Disc publisher (optional) | Unattended CD/DVD burning and label printing | Only if desk CD volume stays high; one per department |
| 2D barcode scanner (optional) | Scan a ticket QR to reprint or revoke | Low cost; speeds up desk work |
| USB sticks (optional) | Media for large studies | If the hospital allows USB handover |

## 7. Network and security prerequisites

- Firewall rules exactly as ARCHITECTURE § 1; logged.
- Internal backup target reachable from the bridge host (pulls portal dumps).
- NTP for all hosts (audit timestamps, TOTP).
- Monitoring endpoint reachable from the hospital's monitoring system.
- Internal DNS names for the staff and bridge vhosts; internal CA or
  certificates for them.

## 8. Software (no licence cost)

Debian 13, nginx, PHP 8.4, PostgreSQL 17, ClamAV, fail2ban, Orthanc + GDCM
plugin, dcmtk, dicom3tools, Weasis (portable distribution). Paid items:
SMS gateway (per message), public TLS certificate if not ACME, penetration
test, optional hardware above.
