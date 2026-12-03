#!/bin/bash
# Restore a backup into a scratch database and prove it is usable (OPERATIONS § 3).
# Run on STAGING or the backup server, never on the production portal host.
#
#   restore-test.sh BACKUP_FILE AGE_IDENTITY_FILE
#
# Steps: verify checksum → decrypt → load into airlock_restore_test → check the schema
# revision → verify the audit hash chain → print row counts → drop the scratch database
# (unless AIRLOCK_RESTORE_KEEP=1). Exit status is non-zero on any failure.
#
# Environment: AIRLOCK_DB_ARGS (client arguments, e.g. --host/--user), AIRLOCK_RESTORE_DB,
# AIRLOCK_RESTORE_URL (SQLAlchemy URL of the scratch database for the checks),
# AIRLOCK_ADMIN (path to airlock-admin), AIRLOCK_ALEMBIC (path to alembic), AIRLOCK_ALEMBIC_INI.
set -euo pipefail
umask 077

backup=${1:?backup file}
identity=${2:?age identity file}
scratch=${AIRLOCK_RESTORE_DB:-airlock_restore_test}
read -r -a args <<< "${AIRLOCK_DB_ARGS:-}"
read -r -a admin <<< "${AIRLOCK_ADMIN:-/opt/airlock/venv/bin/airlock-admin}"
read -r -a alembic <<< "${AIRLOCK_ALEMBIC:-/opt/airlock/venv/bin/alembic}"
ini=${AIRLOCK_ALEMBIC_INI:-/opt/airlock/alembic.ini}
url=${AIRLOCK_RESTORE_URL:-mariadb+pymysql://airlock-migrate@localhost/$scratch?unix_socket=/run/mysqld/mysqld.sock}
client=$(command -v mariadb || command -v mysql)

if [[ -f $backup.sha256 ]]; then
    (cd "$(dirname "$backup")" && sha256sum --quiet -c "$(basename "$backup").sha256")
    echo "restore: checksum ok"
fi

"$client" "${args[@]}" -e "DROP DATABASE IF EXISTS \`$scratch\`; CREATE DATABASE \`$scratch\` CHARACTER SET utf8mb4"
# The dump names its source database; rewrite USE/CREATE so it loads into the scratch one.
age -d -i "$identity" "$backup" \
  | zstd -dq \
  | sed -E "s/^(CREATE DATABASE[^\`]*|USE )\`[^\`]+\`/\1\`$scratch\`/" \
  | "$client" "${args[@]}" "$scratch"
echo "restore: loaded into $scratch"

"${alembic[@]}" -c "$ini" -x url="$url" current 2>&1 | tail -1
AIRLOCK_DATABASE_URL=$url "${admin[@]}" audit-verify
"$client" "${args[@]}" -N -e "SELECT table_name, table_rows FROM information_schema.tables
    WHERE table_schema = '$scratch' ORDER BY table_name"

if [[ ${AIRLOCK_RESTORE_KEEP:-0} != 1 ]]; then
    "$client" "${args[@]}" -e "DROP DATABASE \`$scratch\`"
fi
echo "restore: OK"
