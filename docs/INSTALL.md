# Airlock Imaging Exchange — Installation

Status: v1.0, 2026-12-03 (M9). Two hosts (HARDWARE § 3): the **portal** in the DMZ and the
**bridge** on the internal network. Debian 13, as root unless stated. Paths match the files
in `deploy/`; host names are examples.

---

## 1. Before you start

| Need | From | Used by |
|---|---|---|
| Public DNS name and TLS certificate (ACME or the hospital's CA) | IT | web server, public site |
| Internal DNS name and certificate for the staff site | IT | web server, staff site |
| Firewall: Internet → portal 443; staff network → portal 443; bridge → portal 8443; backup server → portal 22 | IT | — |
| Bridge → PACS (DICOM port), bridge → HippoBridge (HTTPS) | IT, PACS vendor | bridge |
| PACS: an AE title for Airlock with C-FIND, C-GET (and C-STORE for imports) | PACS vendor | bridge |
| HippoBridge URL and a Hipocrate account for the bridge, with radiologist read rights (SPEC D90) | HIS team | bridge |
| SMS gateway account, SMTP relay | IT, contracts | notification sender |
| age key pair for backups (private part offline, two custodians) | IT security | backup |
| ROeID relying-party registration (optional, M8) | IT, O6 | public site |

## 2. Portal host (DMZ)

### 2.1 Packages and users

```sh
apt install nginx mariadb-server clamav-daemon age zstd python3.13 python3.13-venv
# lighttpd instead of nginx (§ 2.7): apt install lighttpd lighttpd-mod-openssl nftables
for u in public staff bridgeapi admin migrate backup notify; do
    useradd --system --home /nonexistent --shell /usr/sbin/nologin airlock-$u
done
groupadd --system airlock-files
usermod -aG airlock-files www-data
for u in public staff bridgeapi admin; do usermod -aG airlock-files airlock-$u; done
usermod -aG clamav airlock-admin            # scan-uploads talks to clamd's socket
install -d -o root -g airlock-files -m 2770 /var/lib/airlock /var/lib/airlock/files
install -d -o airlock-backup -m 0700 /var/lib/airlock-backup /var/lib/airlock-backup/outgoing
install -d -m 0750 /etc/airlock
```

### 2.2 Application

A release is built by `deploy/scripts/build-release.sh` (the CI job `release` keeps it as
an artifact for 90 days, SECURITY § 10): the wheel, `requirements-portal.txt` and
`requirements-bridge.txt` pinned with hashes from `uv.lock`, `alembic.ini`, `COMMIT` and
`SHA256SUMS`. CI installs exactly these in clean environments and starts them
(`deploy/scripts/smoke-release.sh`). Copy the directory to the host, then:

```sh
cd airlock-release && sha256sum --check SHA256SUMS
```

```sh
python3.13 -m venv /opt/airlock/venv
/opt/airlock/venv/bin/pip install --require-hashes -r requirements-portal.txt
/opt/airlock/venv/bin/pip install --no-deps airlock-<version>-py3-none-any.whl
cp alembic.ini /opt/airlock/alembic.ini
# upgrades: the same three steps, then alembic upgrade head (§ 2.3) and preflight (§ 2.8)
```

**Upgrading to patient identity by CNP (migration `0016`, SPEC D95).** In this order:

1. Bridge host: add `AIRLOCK_BRIDGE_CNP_HASH_KEY` to `bridge.env` (§ 3); keep an offline copy.
2. Portal host: `alembic upgrade head` (§ 2.3). It adds `patient.cnp_hash`, `study.source_key`
   and `patient_key`, and fills `patient_key` from the existing patients. Back the database up first.
3. Restart the portal services, then the bridge. Existing patients get their hash at the next
   `catalog.refresh` (the nightly reconcile does it for every patient with an active grant);
   two records of the same person are then merged automatically (audit `patient.merge`).

**Upgrading to live status (migration `0017`, SPEC D96).** Portal host first: `alembic upgrade head`
(§ 2.3; it adds `job.progress`), restart the three portal services, then restart the bridge. A bridge
that is ahead of the portal only gets refusals from the new route, which it ignores. With nginx, load the
new `deploy/nginx/airlock-portal.conf` (two `events` locations) and `nginx -t && systemctl reload nginx`.

**Upgrading to share with the doctor (migration `0019`, SPEC D99).** Portal host: `alembic upgrade head` (adds `doctor_share*`
and `web_session.share_id`), re-apply `deploy/mariadb/accounts.sql` as `airlock-migrate` (grants for `airlock-public`), restart the
three portal services. The email to the doctor uses the sending domain of O9; the new parameter *Longest share with a doctor* is on the retention page.

**Upgrading to settings in the database (migration `0018`, SPEC D98).** Portal host: `alembic upgrade head`
(adds `setting` and `staff.locale`), then re-apply `deploy/mariadb/accounts.sql` as `airlock-migrate` (grants on `setting`
and the staff account's write access to `staff` and `staff_role`; SECURITY § 14 explains the trade-off), then restart the
three portal services. The first administrator is still created with `airlock-admin staff-create`.

### 2.3 Database

```sh
mariadb -e "CREATE DATABASE airlock CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
mariadb -e "CREATE USER 'airlock-migrate'@'localhost' IDENTIFIED VIA unix_socket;
            GRANT ALL ON airlock.* TO 'airlock-migrate'@'localhost'"
sudo -u airlock-migrate env \
    AIRLOCK_DATABASE_URL='mariadb+pymysql://airlock-migrate@localhost/airlock?unix_socket=/run/mysqld/mysqld.sock' \
    /opt/airlock/venv/bin/alembic -c /opt/airlock/alembic.ini upgrade head
mariadb < deploy/mariadb/accounts.sql       # every other account, least privilege (OPERATIONS § 1)
```

### 2.4 Keys

Generate each on the host, write it only into the environment file that needs it, and keep
a copy with the offline keys (SECURITY § 7). Every key is 32 random bytes in base64.

| Key | Command | Goes to |
|---|---|---|
| `AIRLOCK_DATA_KEY` | `airlock-admin generate-data-key` | `portal-staff.env`, `portal-admin.env` |
| `AIRLOCK_TICKET_KEY` | `airlock-admin generate-ticket-key` | `portal-public.env`, `portal-staff.env` |
| `AIRLOCK_UPLOAD_KEY` | `openssl rand -base64 32` | public, staff, bridgeapi, admin |
| `AIRLOCK_DOCUMENT_PUBLIC_KEY` / `_PRIVATE_KEY` | OPERATIONS § 12 | public (public key); staff (both) |
| `AIRLOCK_EID_KEY` | `openssl rand -base64 32` | public, bridgeapi |
| Bridge HMAC key | `airlock-admin generate-bridge-key` | `portal-bridgeapi.env` and `bridge.env` |
| `AIRLOCK_BRIDGE_CNP_HASH_KEY` | `openssl rand -base64 32` | `bridge.env` only (SPEC D95) |

`AIRLOCK_BRIDGE_CNP_HASH_KEY` makes the patient identity the portal sees: an HMAC of the CNP,
so the portal never holds the CNP. It stays on the bridge host, with the offline copy of the
keys. **Never change it**: a new key gives every patient a new hash and the portal would
split each one in two. Without it the bridge sends no hash and patients are known by their
Hipocrate id alone.

### 2.5 Environment files

From `deploy/env/`: `portal.env.sample` → `/etc/airlock/portal-public.env`,
`portal-staff.env` and `portal-admin.env` (each with its own `AIRLOCK_DATABASE_URL` user);
`bridgeapi.env.sample` → `portal-bridgeapi.env`; `notify.env.sample` → `notify.env`.
Owner `root`, group the service user, mode `0640`. Leave out of each file the keys that
process does not need (table above): the public site never holds the data key.

### 2.6 Bridge channel certificates

On an offline machine (OPERATIONS § 8):

```sh
deploy/scripts/bridge-pki.sh ca     /secure/bridge-ca
deploy/scripts/bridge-pki.sh server /secure/bridge-ca airlock-portal.internal
deploy/scripts/bridge-pki.sh client /secure/bridge-ca bridge-1
```

Copy `ca.crt`, `server.crt`, `server.key` to `/etc/ssl/airlock/` as `bridge-ca.crt`,
`bridge-server.crt`, `bridge-server.key`; put the printed fingerprint in
`AIRLOCK_BRIDGE_CLIENT_FINGERPRINTS`. The CA key stays offline.

### 2.7 Web server (nginx or lighttpd), ClamAV, services

Either server (SPEC D97); install one. nginx is the reference.

**nginx**

```sh
cp deploy/nginx/airlock-portal.conf /etc/nginx/sites-available/airlock
ln -s ../sites-available/airlock /etc/nginx/sites-enabled/   # edit server_name and certificates
nginx -t && systemctl reload nginx
```

**lighttpd** (1.4.74 or later; Debian 13 has 1.4.76). `AIRLOCK_WEB_SERVER=lighttpd` in every
portal environment file, and on the bridge API `AIRLOCK_BRIDGE_CLIENT_CNS` instead of the
fingerprints (lighttpd reports the certificate's common name, not a fingerprint):

```sh
install -d /etc/lighttpd
cp deploy/lighttpd/airlock-portal.conf /etc/lighttpd/lighttpd.conf    # edit the var.* lines only
cp deploy/lighttpd/airlock-static.conf /etc/lighttpd/
usermod -aG airlock-files www-data                                    # it reads the files directory
lighttpd -tt -f /etc/lighttpd/lighttpd.conf && systemctl restart lighttpd
```

lighttpd has no request or connection limiter. Add these to `/etc/nftables.conf` (the public
interface is `eth0`; adjust) so the edge limits of SECURITY § 3.1 hold (20 new connections a second and 40 open ones per
address; nginx's `limit_req` has no counterpart for requests, the application's own limits and fail2ban,
on `/var/log/lighttpd/airlock-access.log`, stay as they are):

```
table inet airlock {
    set flood { type ipv4_addr; flags dynamic; timeout 10m; size 65535; }
    set conns { type ipv4_addr; flags dynamic; size 65535; }
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "eth0" tcp dport 443 ct state new add @flood { ip saddr limit rate over 20/second } drop
        iifname "eth0" tcp dport 443 ct state new add @conns { ip saddr ct count over 40 } reject with tcp reset
    }
}
```

The second rule counts open connections per address, live-status streams included. Check the file
with `nft -c -f /etc/nftables.conf`; add the same two rules with `ip6 saddr` and `ipv6_addr` sets if the
site is reachable over IPv6.

**Both**

```sh
systemctl enable --now clamav-daemon clamav-freshclam
cp deploy/systemd/* /etc/systemd/system/ && systemctl daemon-reload
systemctl enable --now airlock-portal@public airlock-portal@staff airlock-portal@bridgeapi \
    airlock-notify airlock-backup.timer airlock-housekeeping.timer airlock-digest.timer \
    airlock-reconcile.timer airlock-scan.timer
```

Put `/etc/airlock/backup-recipient.txt` (the age **public** key) in place before the first
backup, and arrange the pull from the backup server (OPERATIONS § 4).

### 2.8 Preflight

Before enabling a service, check its configuration as the user it runs as, with its own
environment file. Nothing is changed; any `FAIL` exits with status 1.

```sh
for role in public staff bridgeapi admin; do
    sudo -u airlock-$role env $(cat /etc/airlock/portal-$role.env | xargs) \
        /opt/airlock/venv/bin/airlock-admin preflight --role $role
done
sudo -u airlock-notify env $(cat /etc/airlock/notify.env | xargs) \
    /opt/airlock/venv/bin/airlock-admin preflight --role notify
```

It checks: which keys the process holds (missing, misplaced, malformed, reused; the document
key pair), production flags (https origins on different hosts, secure cookies, file
sending by the web server, proof of work, MariaDB), the time zone, the files directory (permissions, setgid,
disk use), clamd (admin), the SMS and email backends (notify), and that the database
answers at the schema revision the code expects. Repeat after every upgrade and key rotation.

### 2.9 First staff account

```sh
sudo -u airlock-admin env $(cat /etc/airlock/portal-admin.env | xargs) \
    /opt/airlock/venv/bin/airlock-admin staff-create ana.pop --name "Ana Pop" --role admin
```

The one-time password and the TOTP enrolment happen at the first sign-in on the staff site
(OPERATIONS § 3).

## 3. Bridge host (internal)

```sh
apt install python3.13 python3.13-venv fonts-dejavu-core   # the font renders report PDFs
useradd --system --home /nonexistent --shell /usr/sbin/nologin airlock-bridge
python3.13 -m venv /opt/airlock/venv
/opt/airlock/venv/bin/pip install --require-hashes -r requirements-bridge.txt
/opt/airlock/venv/bin/pip install --no-deps airlock-<version>-py3-none-any.whl
install -d -o root -g airlock-bridge -m 0750 /etc/airlock /etc/airlock/bridge
```

Copy `bridge-1.crt`, `bridge-1.key` and the CA that signed the portal's bridge certificate to
`/etc/airlock/bridge/`; `deploy/env/bridge.env.sample` → `/etc/airlock/bridge.env` (0640).
Then check each link before enabling the service:

```sh
sudo -u airlock-bridge env $(cat /etc/airlock/bridge.env | xargs) /opt/airlock/venv/bin/python -m airlock.bridge echo
cp deploy/systemd/airlock-bridge.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now airlock-bridge
```

Before the first start (and on upgrade to the release with migration `0016`), put the
patient-identity key in `/etc/airlock/bridge.env`; it is a new, required step:

```sh
echo "AIRLOCK_BRIDGE_CNP_HASH_KEY=$(openssl rand -base64 32)" >> /etc/airlock/bridge.env
```

Do it once and keep the offline copy; on a second host or a reinstall, copy the same value.

The bridge has no inbound ports. If the hospital uses a TLS-inspecting proxy, exempt the
portal's bridge address: the bridge ignores proxy variables (SECURITY § 7).

## 4. Acceptance checks

| Check | How | Expected |
|---|---|---|
| Preflight | § 2.8, every role | 0 failed |
| Public site | `curl -sI https://<public>/` | 200, HSTS, CSP, no `Server` version |
| Staff site from the Internet | from outside the hospital | refused (firewall) |
| Bridge channel without certificate | `curl -k https://<portal>:8443/bridge/jobs` | TLS handshake refused |
| Bridge running | `journalctl -u airlock-bridge`; metrics textfile | jobs claimed, `airlock_bridge_last_cycle_timestamp_seconds` recent |
| HippoBridge | `python -m airlock.bridge hippo --patient <Hipocrate id>` | patient found; each PACS study shows its request and report status (dates and request ids only: no name or CNP) |
| Catalogue | `airlock-admin schedule-reconcile` on a test patient | studies on the staff patient page |
| Backup | `systemctl start airlock-backup`, then restore test (OPERATIONS § 5) | audit chain intact |
| Audit | `airlock-admin audit-verify` | chain intact |
| Upload scan | upload the EICAR test file on staging | rejected, AV hit audited |

Record the results in the go-live checklist (docs/GO-LIVE.md § 6).

## Language packs (M18)

Packs live in `src/airlock/portal/locale/<code>/` (`messages.po`, `pack.json`); no migration. Activate or deactivate
them on the staff site under *Administration → Languages* (the default language must be active; English is always on).
Translators: `python -m airlock.portal.cli lang-template <code>` writes the template (English reference text and context
per key); `lang-check [code]` validates placeholders, keys and completeness (CI runs it for every pack). Only the public
portal needs a full translation; the staff interface exists in Romanian and English. Ukrainian ships inactive until a
native speaker has reviewed it.
