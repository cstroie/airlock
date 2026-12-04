# Airlock Imaging Exchange — Hardware Specification

Status: draft v0.2, 2026-12-03. v0.2: Python stack without Orthanc (ADR 0015,
0016), MariaDB (ADR 0017), hosting options for a modest budget (§ 2).

Sizing follows ARCHITECTURE § 9: ≈ 40 requests and ≈ 10 uploads per working
day at go-live. "Recommended" figures carry headroom for 3× growth;
"minimum" figures carry go-live volume with ≈ 50 % headroom and the
low-resource settings of § 6. Review after Pilot 1 with measured values.

---

## 1. What has to be separated

The design rests on one property: **the internet-facing portal has no route
into the hospital network** (ADR 0002). The portal holds no PACS or
HippoBridge credentials; the internal bridge pulls work from it. Every option
below is judged by how well it keeps that property, then by availability.

## 2. Hosting options

| | Option A — two VMs on existing virtualisation | Option B — one physical server, two VMs | Option C — one server, one operating system |
|---|---|---|---|
| Separation DMZ / internal | Full (hypervisor + firewall, as for other hospital DMZ systems) | Full, if the conditions in § 4 are met | **Partial**: process and firewall rules on one host |
| Availability | Inherits the hospital cluster (HA, backups) | Single point of failure | Single point of failure |
| Purchase | None | One entry-level server | One entry-level server or one VM |
| IT effort | Lowest | Hypervisor to operate | Lowest, but extra hardening |
| DPIA / NIS2 | As drafted | As drafted + hypervisor risk noted | **Re-assessment and written risk acceptance** |
| Verdict | **Preferred** | **Acceptable** | Last resort, time-limited |

Not acceptable in any option: a desktop PC without ECC memory or RAID, no
UPS, backups only on the same machine, management interfaces reachable from
the DMZ or the internet.

## 3. Option A — two VMs

| Host | Zone | | vCPU | RAM | Disks | Network |
|---|---|---|---|---|---|---|
| `airlock-portal` | DMZ | recommended | 4 | 8 GB | 40 GB system + **1 TB data** SSD | public vNIC + DMZ-internal vNIC |
| | | minimum | 2 | 6 GB | 30 GB + **400 GB** SSD | same |
| `airlock-bridge` | internal | recommended | 4 | 8 GB | 40 GB + **300 GB work** SSD | 1 Gbit/s to PACS |
| | | minimum | 2 | 4 GB | 30 GB + **150 GB** SSD | same |
| `airlock-staging` | internal test | optional | 2 | 4 GB | 30 GB + 100 GB | test PACS only |
| Backup target | internal | — | — | — | ≈ 1 TB on the existing backup system | — |

Where the figures come from:

| Item | Portal | Bridge |
|---|---|---|
| CPU | nginx or lighttpd TLS, 3 uvicorn processes, MariaDB, ClamAV scans | Preview rendering, optional JPEG 2000 transcoding (CPU-bound, ≈ 1 core-minute per 100 CT slices **[measure]**) |
| RAM | ClamAV daemon ≈ 1.5 GB; MariaDB 1 GB; app processes ≈ 0.5 GB; page cache | Python workers stream one instance at a time; page cache for studies being packed |
| Data | Packs (7 days) + previews + upload staging + database (< 5 GB for years) | C-GET working copies and pack assembly; transient |

Without Orthanc the bridge is lighter than in v0.1 (8 vCPU / 16 GB / 500 GB).
It holds no study cache: C-GET writes into a per-job directory, deleted when
the job ends.

## 4. Option B — one physical server, two VMs

Hypervisor: Debian 13 with KVM/libvirt, or Proxmox VE (both free). The two VMs
are those of § 3.

### Server

| Item | Minimum | Recommended |
|---|---|---|
| Class | Entry-level single-socket server (tower or 1U) | 1U rack server |
| CPU | 6–8 cores | 12–16 cores |
| RAM | 32 GB ECC | 64 GB ECC |
| Disks | 2× 1.92 TB SSD, RAID 1 (hypervisor and VMs) | 2× 480 GB SSD RAID 1 (hypervisor) + 2× 1.92 TB SSD RAID 1 (VMs) |
| Network | 2× 1 GbE (DMZ, internal) + out-of-band management port | 4× 1 GbE or 2× 10 GbE; separate management |
| Power | 1 PSU on UPS | 2 PSUs on UPS |
| Warranty | 3 years next business day | 5 years next business day |

### Conditions (all required)

1. **Physical network separation.** One NIC to a DMZ switch port, one to the
   internal network; one Linux bridge per NIC. The hypervisor has **no IP
   address on the DMZ bridge**.
2. **VM-to-VM traffic goes through the hospital firewall**, never over a
   host-only or shared virtual network. Only then do the rules of
   ARCHITECTURE § 1 (bridge → portal 443 only; portal → nothing inward) apply
   and get logged.
3. **Management on the management network only**: hypervisor web/SSH and
   out-of-band controller (iLO/iDRAC/IPMI). Named administrators with 2FA. The
   hypervisor administrator can reach both zones; recorded in the DPIA.
4. **Fixed resources per VM**: vCPU, RAM and disk I/O limits, so pack builds
   or virus scans on one side never starve the other.
5. **Separate virtual disks per VM**, each LUKS-encrypted inside its VM (ADR
   0010). No shared folders between VMs.
6. **Backups leave the machine**: database dumps and configuration to the
   hospital backup system; restore tested quarterly.
7. **Recovery plan**: with one server, a hardware fault stops the service.
   For an asynchronous service with a one-month legal deadline this is
   acceptable when VM backups can be restored onto other hospital
   virtualisation within one working day. Write it down.
8. **Maintenance windows** for hypervisor updates (both VMs stop).

## 5. Option C — one server, one operating system

Only if neither A nor B is possible, and as a temporary arrangement.

| Item | Minimum |
|---|---|
| Machine | Entry-level server or one VM: 4 cores, 16 GB ECC, 2× 1 TB SSD RAID 1 |
| Placement | **Internal network**, published through the hospital's DMZ reverse proxy or WAF on 443 only. Never in the DMZ with openings to the PACS. |

Compensating controls:

- Separate Unix users per process (public, staff, bridge API, bridge);
  systemd sandboxing (`ProtectSystem=strict`, `PrivateTmp`, `NoNewPrivileges`,
  read-only code).
- nftables rules by user (`meta skuid`): only the bridge user may connect to
  the PACS and HippoBridge; web processes may not open outbound connections
  except to the SMS and e-mail gateways.
- PACS credentials and HippoBridge keys readable only by the bridge user.
- Separate MariaDB accounts per process (ADR 0017).
- PACS side: the Airlock AE allowed C-FIND, C-GET and C-STORE only.

Residual risk: a code-execution flaw in the web application, combined with a
local privilege escalation, reaches the internal network. The DPIA must be
re-assessed and the risk accepted in writing by management and IT security
(ROADMAP O4).

## 6. Low-resource settings

For the minimum figures. All are configuration, not code changes.

| Setting | Default | Low-resource |
|---|---|---|
| Bridge concurrency (`pack.build` / `preview.render` / `upload.import`) | 2 / 2 / 2 | 1 / 1 / 1 |
| JPEG 2000 pack option | offered | offered, built in the night window only — or not offered |
| Preview frames per series | 300 | 200 |
| PACS retrievals of archived studies | archive window | archive window |
| Virus scanning | `clamd` daemon (≈ 1.5 GB RAM) | `clamscan` per upload (no resident memory; ≈ 20 s per scan, fine for ≈ 10 uploads/day) |
| Disk watermarks | 80 % queue builds, 90 % refuse uploads | same; alerts mandatory |
| Staging host | separate VM | developer machine with synthetic data |

Effect: requests are prepared one after another; a busy morning means some
parents wait longer for "ready". Measured by KPI K6 (time to ready) in the pilot.

## 7. Front-desk equipment (per desk)

| Item | Purpose | Note |
|---|---|---|
| Workstation with current browser | Back-office | Existing PCs are enough |
| Printer for tickets | Ticket with QR code | A5 on an existing laser printer, **or** 80 mm thermal receipt printer |
| USB DVD writer | CD export and CD ingest | One per desk that produces or ingests media |
| Disc publisher (optional) | Unattended burning and labels | Only if CD volume stays high |
| 2D barcode scanner (optional) | Scan a ticket QR to reprint or revoke | |
| USB sticks (optional) | Media for large studies | If the hospital allows USB handover |

## 8. Network and security prerequisites

- Firewall rules exactly as ARCHITECTURE § 1; logged.
- **No inbound DICOM port on the bridge**: with C-GET the bridge only opens
  outbound associations to the PACS (ADR 0016).
- Internal backup target reachable from the bridge host.
- NTP for all hosts (audit timestamps, TOTP).
- Monitoring endpoint reachable from the hospital monitoring system.
- Internal DNS names and certificates for the staff and bridge vhosts.
- Internet uplink: ≥ 50 Mbit/s symmetric minimum, ≥ 100 Mbit/s recommended
  (average ≈ 10 Mbit/s; peaks when several families download CTs).

## 9. Software (no licence cost)

Debian 13, nginx or lighttpd, Python 3.13 (Debian package) with the application in a
virtual environment, MariaDB 11.8 (Debian package), ClamAV, fail2ban, KVM or
Proxmox VE for option B, Weasis (portable distribution, offered as a separate
download). Paid items: SMS gateway (per message), public TLS certificate if
not ACME, penetration test, hardware for option B or C.
