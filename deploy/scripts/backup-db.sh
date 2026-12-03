#!/bin/bash
# Nightly portal database backup (ARCHITECTURE § 10, OPERATIONS § 2).
#
# Consistent dump (InnoDB, --single-transaction, no table locks), compressed, then encrypted
# to the backup PUBLIC key with age: the portal host cannot read its own backups, so a
# compromised DMZ host does not expose older data. The private key is held offline by two
# custodians (SECURITY § 7). The internal backup server pulls the outgoing directory.
#
# Environment (defaults suit production; CI overrides them):
#   AIRLOCK_BACKUP_DIR        output directory          /var/lib/airlock-backup/outgoing
#   AIRLOCK_BACKUP_RECIPIENT  age public key file       /etc/airlock/backup-recipient.txt
#   AIRLOCK_BACKUP_KEEP_DAYS  local copies kept         7
#   AIRLOCK_DB_NAME           database                  airlock
#   AIRLOCK_DB_ARGS           extra client arguments    (none: unix_socket as airlock-backup)
set -euo pipefail
umask 077

dir=${AIRLOCK_BACKUP_DIR:-/var/lib/airlock-backup/outgoing}
recipient=${AIRLOCK_BACKUP_RECIPIENT:-/etc/airlock/backup-recipient.txt}
keep=${AIRLOCK_BACKUP_KEEP_DAYS:-7}
db=${AIRLOCK_DB_NAME:-airlock}
read -r -a args <<< "${AIRLOCK_DB_ARGS:-}"

[[ -r $recipient ]] || { echo "backup: no recipient key at $recipient" >&2; exit 1; }
mkdir -p "$dir"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="$dir/airlock-$stamp.sql.zst.age"
tmp="$out.part"
trap 'rm -f "$tmp"' EXIT

dump=$(command -v mariadb-dump || command -v mysqldump)
"$dump" "${args[@]}" --single-transaction --quick --routines --triggers --events --hex-blob \
    --default-character-set=utf8mb4 --databases "$db" \
  | zstd -q -T0 -10 \
  | age -R "$recipient" > "$tmp"
# pipefail makes any failing stage fail the script; an empty file is also a failure.
[[ -s $tmp ]] || { echo "backup: empty output" >&2; exit 1; }
mv "$tmp" "$out"
sha256sum "$out" | sed "s#  $dir/#  #" > "$out.sha256"
trap - EXIT

find "$dir" -maxdepth 1 -name 'airlock-*.sql.zst.age*' -mtime +"$keep" -delete
echo "backup: $out ($(stat -c %s "$out") bytes)"
