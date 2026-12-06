# Airlock Imaging Exchange — IT Security

Status: draft v0.1, 2026-12-03. Complements ARCHITECTURE § 6 and the DPIA.
Target: OWASP ASVS 4.0 level 2; level 3 for authentication, session
management and access control.

---

## 1. Assets and threat actors

| Asset | Why it matters |
|---|---|
| Children's images and reports | Special-category data of vulnerable subjects |
| Grants and restrictions | Decide who sees which child; a wrong grant is a breach |
| Identity documents (staging) | Enable identity theft |
| Bridge channel credentials | The only path from the DMZ toward the inside |
| PACS integrity | Clinical safety: wrong or forged images in the record |
| Availability | Statutory deadlines; front-desk work depends on it |

| Actor | Motive | Typical attack |
|---|---|---|
| Opportunistic Internet attacker | Ransom, resale | Scanning, known CVEs, credential stuffing |
| Estranged parent / relative | Access to a specific child | Social engineering at the desk, account recovery abuse, ticket theft |
| Fraudster | Money | SMS pumping (toll fraud), spam via notification channels |
| Abuser of resources | Disruption | Flood of requests, uploads, pack builds |
| Malicious uploader | Foothold, falsification | Malware, parser exploits, forged DICOM |
| Insider | Curiosity, coercion | Excess staff access, unlogged lookups |

## 2. Architecture controls (summary)

- DMZ portal with **no route inward**; internal bridge pulls (ADR 0002).
- Separate web server virtual hosts (nginx or lighttpd) **and separate uvicorn processes with separate
  system users and MariaDB accounts**: `airlock-public`, `airlock-staff`,
  `airlock-bridgeapi`. The public process cannot read staff-only secrets (e.g.
  the document-decryption key is available only to the staff process), and
  its database account has no rights on staff-only tables. The audit table
  is INSERT-only for every application account (ADR 0017).
- The DMZ host has no DICOM libraries installed (`airlock[portal]` only).
- Bridge API: mutual TLS + HMAC-signed requests + IP allow-list.
- No DICOM parsing in the DMZ; parsing only on the bridge, sandboxed.
- Files outside the web root, random names, handed to the web server with `X-Accel-Redirect` (nginx) or `X-Sendfile` (lighttpd).

## 3. Abuse, flood and denial-of-service protection

Defence in layers, outermost first.

### 3.1 Network edge

| Control | Setting (initial) |
|---|---|
| Upstream / ISP DDoS mitigation | Hospital ISP service **[hospital to check]** |
| Firewall: only 443 public | ICMP rate-limited; no other ports |
| nginx `limit_conn` per IP | 20 concurrent (each open live-status stream counts; with lighttpd: nftables `ct count`, INSTALL § 2.7) |
| nginx `limit_req` per IP (lighttpd: none; nftables `limit rate` on new connections, and the application limits of § 3.2) | general 10 r/s burst 40; auth endpoints 1 r/s burst 5; upload chunk endpoint 5 r/s |
| Body size | 64 MB per tus chunk; 1 MB for forms |
| Timeouts | `client_header_timeout`/`client_body_timeout` 15 s (slowloris) |
| fail2ban on nginx logs | Ban IPs with repeated 401/403/429 for 1 h; escalating |
| Geo policy | Optional: stricter limits for non-EU traffic, never a hard block (patients travel) |

### 3.2 Application rate limits (own limiter, counters in MariaDB)

| Action | Key | Limit |
|---|---|---|
| Login | account + IP | 5 / 15 min, then lockout 15 min doubling, max 24 h |
| Ticket redemption | IP; ticket | 10 / h per IP; 5 wrong attempts per ticket → ticket locked, desk re-issue |
| SMS OTP send | ticket / account; phone; IP | 3 / 10 min; 10 / day per phone |
| OTP verify | session | 5 attempts per code |
| Password reset | account; IP | 3 / h |
| Remote document submission | IP; email; phone | 3 / day |
| Requests (pack/preview) | requester; patient | 5 open per requester; 10 per patient per day; duplicates merged |
| Upload | uploader; IP | 5 concurrent; 20 GB / day per uploader; global staging quota |
| One-time link use | link | quota bytes and expiry set by staff |
| Bridge API | client cert | generous; anomalies alerted |

### 3.3 Automated abuse

- **No open registration** (SPEC § 4.2): accounts arise only from tickets,
  eID, the front desk, or a remote document submission.
- Remote document submission and public forms are protected by a
  **self-hosted proof-of-work challenge** (no third-party CAPTCHA, no
  tracking) and a honeypot field. Implemented on ticket entry (M3): the
  browser finds a nonce so that SHA-256 of the challenge and nonce starts
  with `AIRLOCK_POW_BITS` zero bits (16 by default, about a second); the
  challenge is HMAC-signed, bound to the session and its counter, valid
  15 minutes and accepted once, solved or not.
- **Ticket codes**: 12 characters from 32 symbols (60 bits), only an HMAC
  of the code stored (`AIRLOCK_TICKET_KEY`); nginx 1 r/s burst 5 on
  `/ticket` and `/login`, then 10 code attempts per hour per IP; 5 wrong SMS
  codes lock the ticket (desk re-issues); tickets expire after 30 days and
  are single use. The code never appears in a URL the server sees: the QR
  carries it in the fragment (`/#CODE`).
- **SMS pumping**: SMS are sent only to numbers confirmed at the desk or
  verified in the account; Romanian numbers only by default; per-number and
  global daily SMS budgets with an alert at 80 % (`airlock_sms_today` against
  `airlock_sms_budget`); 3 codes per ticket or account per 10 minutes, one
  resend per minute; provider-side fraud
  protection enabled **[hospital: SMS contract]**.
- **Email bombing**: per-address limits; notifications are never sent to
  unverified addresses.
- **Enumeration**: identical responses and timing for existing / non-existing
  accounts, tickets and links; no patient search for any external user.

### 3.4 Resource exhaustion

- Job queue caps: max queued jobs per type; max concurrent `pack.build` and
  `preview.render` on the bridge; PACS C-GET concurrency and an archive
  retrieval window (ARCHITECTURE § 9).
- Disk watermarks: at 80 % new pack builds queue; at 90 % new uploads are
  refused with a friendly message; alerts at both.
- Upload archives: max file count, max expansion ratio, max path depth, no
  symlinks, no absolute or `..` paths.
- Graceful degradation: if the bridge is down, requests queue and the portal
  says so; the desk channel remains.

## 4. Authentication and session

- Argon2id; minimum 12 characters; check against a local breached-password
  list (no external call).
- Mandatory 2FA; WebAuthn preferred, TOTP, SMS as last resort. Staff: TOTP
  from M1 (secret AES-GCM-encrypted at rest with `AIRLOCK_DATA_KEY`, each code
  usable once, ±30 s drift); WebAuthn in M9 (SPEC D47). Requesters (M3):
  phone number + password, then a 6-digit SMS code to the phone confirmed at
  the desk (hashed, 10 minutes, 5 attempts, single use); TOTP and WebAuthn
  for requesters in M9 (SPEC D49). The phone of an account changes only at
  the desk.
- Re-authentication before download, account changes, and staff approvals.
- Sessions: `Secure`, `HttpOnly`, `SameSite=Strict`; 15 min idle, 8 h
  absolute; rotation on login and privilege change; staff sessions 30 min
  idle. Server-side sessions (`web_session`; the cookie holds a random
  token, the database its SHA-256). Cookies `__Host-airlock` (public) and
  `__Host-airlock-staff` (staff). Login is a state machine
  none → password → mfa; the token is replaced at each step.
- Lockout: 5 failures per 15 min per account and IP lock for 15 min,
  doubling to 24 h; 20 attempts per 15 min per account across IPs; same for
  TOTP codes. Unknown and known user names get the same answer.
- Recovery only through D, R or E (SPEC § 4.2).
- Staff: local accounts, 2FA mandatory, internal network only, role review
  every 6 months.

## 5. Authorisation

- One access policy service, applied as a FastAPI dependency on every route;
  deny by default; no query returns patient data without a policy decision.
  Every route declares exactly one policy (`require(permission)` or
  `public()`); the app refuses to start otherwise, also for routes of included
  routers, router-level dependencies and plain Starlette routes. CSRF is
  checked in the same dependency, so no state-changing route can omit it.
- Route × role matrix test in CI: derived from the declared policies and the
  role table, run against the real app for every role and anonymous; a new
  route is covered automatically.
- Roles are changed only by `airlock-admin` on the portal console, never from
  the web; `admin` holds no patient-data permission.
- Database: one MariaDB account per process with unix_socket authentication
  (no database passwords on disk); table-level grants; no web account may
  UPDATE or DELETE `audit_log` (deploy/mariadb/accounts.sql).
- Opaque random identifiers; no StudyInstanceUID, accession, CNP or name in
  URLs.
- Holds, restrictions and the report gate are evaluated in the same service.

## 6. Data protection in code

- Jinja2 auto-escaping; strict CSP (`script-src 'self'`, no inline script or style, tested);
  `frame-ancestors 'none'`; HSTS; `nosniff`; `Referrer-Policy: same-origin` (never sent to other sites; `no-referrer` would make browsers send `Origin: null` and break the Origin check on our own forms);
  `Permissions-Policy` minimal.
- CSRF tokens on every state-changing request.
- Logs and metrics: a logging filter strips known sensitive fields;
  reviewed in code review.
- Encryption: LUKS volumes; libsodium for documents and staging (ADR 0010).

## 7. Keys and certificates (from M2)

| Secret | Where | Rotation |
|---|---|---|
| Bridge mTLS CA and client certificate | Bridge host, private CA kept offline; fingerprint pinned on the portal | 1 year |
| Bridge HMAC key | Both hosts, root-owned environment files (0640); two key ids during rotation | 1 year / on suspicion |
| Document/staging master key | Portal, staff process only | 1 year (re-wrap file keys) |
| Application secret key, DB passwords | systemd credentials / environment files per process | On staff change |
| TLS certificates (public) | Portal | Automatic (ACME) or yearly |
| TOTP secrets | Database, encrypted with a key in the vault | — |
| Patient-identity key (`AIRLOCK_BRIDGE_CNP_HASH_KEY`) | Bridge host only, `bridge.env`; offline copy with the other keys | **Never** (a new key splits every patient, SPEC D95) |
| Ticket key (`AIRLOCK_TICKET_KEY`) | Public and staff processes | On suspicion; invalidates unredeemed tickets |
| SMS gateway token, SMTP password | Notification sender only (`airlock-notify`) | Per contract / on suspicion |

Generation, storage, backup and rotation: OPERATIONS § 8 and
`deploy/scripts/bridge-pki.sh`. Vault decryption keys are backed up offline
(two people).

Bridge channel checks, in order (any failure is a bare 401 or a TLS error,
never a reason):

1. Web server: TLS 1.3 only, client certificate signed by the bridge CA, depth 1
   (nginx `ssl_verify_client on`; lighttpd `ssl.verifyclient.enforce`). It overwrites
   `X-Client-Verify` and removes `X-Client-Fingerprint` and `Forwarded`; a client cannot supply them.
2. Portal: `X-Client-Verify: SUCCESS` and, if configured, the certificate is pinned: its SHA-1
   fingerprint is in the list (nginx), or its common name (`Forwarded: remote_user`, set by lighttpd,
   which reports no fingerprint) is in `AIRLOCK_BRIDGE_CLIENT_CNS`. A name pins less than a
   fingerprint: it admits any certificate the bridge CA issues under that name, so the CA issues
   nothing else and its key stays offline.
3. HMAC-SHA256 over method, path and query, timestamp (±60 s), nonce and the
   body hash, with a key id from the configured set.
4. The nonce is stored (single use) in its own transaction; a replay fails.
5. Payloads are strict schemas (`extra="forbid"`, bounded sizes); the bridge
   is trusted for content, never for authority (it cannot create grants).

The bridge ignores proxy environment variables: a TLS-inspecting proxy
would strip its client certificate.

## 8. Integrity of the clinical record

- Patient uploads always reviewed; provenance mark on every external study
  (SPEC § 10.5).
- Withdrawal on patient/study corrections (SPEC § 11).
- Imports verified by C-FIND after C-STORE.

## 9. Logging, monitoring, audit

- Hash-chained audit log of every patient-data access and staff action; daily
  export to the internal network; chain verification job alerts on mismatch.
- Security events (lockouts, rate-limit hits, 4xx/5xx spikes, failed bridge
  auth, AV hits, disk watermarks, SMS budget) → alerts to IT.
- Staff access review: monthly report of staff accesses per patient for the
  `auditor`.

## 10. Supply chain and hardening

- `uv.lock` with hashes committed; `pip-audit` in CI; Debian security
  updates; release wheels built in CI with checksums.
- Hosts: minimal Debian, `unattended-upgrades`, SSH keys only from the admin
  network, AppArmor profiles for the portal and bridge services, auditd.
- systemd sandboxing for every service (see `deploy/systemd`).
- PACS input: C-FIND keys checked for wildcards (no unbounded or wildcard
  queries); C-GET refuses instances of any other study and UIDs that are not
  valid file names (ADR 0016).
- Third-party front-end code vendored and reviewed (tus client, DICOM
  header parser); no CDNs.

## 11. Testing

- Unit and functional tests (access matrix, rate limits, report gate).
- Static analysis in CI.
- Fuzzing of the upload archive handler and the DICOM summary parser.
- Security review before Pilot 1; external penetration test before go-live;
  re-test after major changes.

## 12. Incident response

- Runbook: detect → contain (disable bridge channel, revoke tokens, put the
  portal in maintenance) → assess → notify → recover → review.
- **GDPR**: notify ANSPDCP within 72 h when required; inform the affected
  families when the risk is high (Art. 33/34).
- **NIS2**: if the hospital is an essential or important entity, report
  significant incidents to DNSC (early warning 24 h, notification 72 h, final
  report 1 month) — see compliance/REGULATORY.md.
- `security.txt` on the public host with a contact for vulnerability reports.

## 13. Live status streams (M13)

Server-Sent Events (SPEC D96) open a long-lived, read-only response, so:

- the route decides access exactly as the page does and answers 404 otherwise; the stream re-reads
  state, it never trusts one it was handed;
- events carry stage codes and counts only: no name, identifier, study description or search query;
- a stream lasts 120 s and the browser reconnects, so a session that ended or a grant that was
  withdrawn stops being served within that time; downloads still re-authenticate (§ 4);
- open streams are capped per process (503), count against the per-IP connection limit, and the
  progress endpoint is a bridge route like any other (§ 7 checks, strict schema, closed list of stages).

## 14. Settings and staff administration (M15)

- Editable parameters are a closed list with types and bounds; secrets, keys, origins, paths, the bridge and web-server
  settings stay in the environment, out of reach of the staff site. Bounds keep security-relevant values sane (staff idle
  5–60 min, session 1–12 h, SMS code 3–30 min).
- Administrators change parameters and accounts only with a password entered within `reauth_minutes`; every change is an
  audit entry (key, new value, whether it is the default; for accounts the target and the roles).
- Nobody changes their own roles, status, password issue or second factor; the last active administrator cannot be
  demoted or disabled, from the web or the CLI. Role changes, resets and disabling end the person's sessions.
- Trade-off: before M15 the staff database account could not write roles (only the console `airlock-admin`). It now can, so a
  compromised staff process could grant itself roles. It cannot hide it (the audit log is append-only and hash-chained),
  but the database no longer prevents it. Accept for the hospital's size or keep roles on the CLI by revoking
  `INSERT, DELETE` on `staff_role` and `INSERT` on `staff` from `airlock-staff` (the pages then answer with an error).
- A new one-time password is shown once, with `Cache-Control: no-store`, and stored only as a hash.

## 15. Share with the doctor (M16)

- The link carries a 256-bit token stored as a hash; it alone gives nothing. The six-digit PIN is shown once to the parent, stored as a
  SHA-256 hash bound to the share, never emailed or texted by the portal; five wrong tries lock the link (audited), 20 PIN
  attempts per client address and hour, and a new PIN needs the parent's fresh password. As with the third-party PIN, a leaked database
  would allow guessing a six-digit PIN offline; the token (also hashed) is still needed.
- A browser is bound to a share only by `web_session.share_id` after the PIN. Every file request reloads the share and decides again
  with the parent's own access (`access.policy`): revocation, expiry, hold, withdrawal, restriction, closed account and the
  18th birthday take effect at once. The frame cache keeps only the policy part for 15 s, never revocation or expiry.
- Limits: five live shares per request, ten new shares a day per account, validity at most `share_max_days` and never beyond the
  parent's access. Opening a share is audited (`share.open`, `share.preview`, `share.report`, `share.pack`) without the browser's
  data; the parent's list holds the kind, the study and the time only.
- Database: only the public account writes the three share tables (accounts.sql); staff and the bridge cannot read them.
