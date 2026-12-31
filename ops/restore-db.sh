#!/bin/bash
# Put a backup made by ops/backup-db.sh back.
#
#   ops/restore-db.sh BACKUP_DIR          # checks the backup, changes nothing
#   ops/restore-db.sh BACKUP_DIR --yes    # restores it
#
#   ALLOW_UNSEALED=1   accept a backup sealed with another JWT_SECRET (taken
#                      before the secret was changed, or on another install).
#                      Only for a backup you know nobody else could write to.
#
# Stop the SeyalRun services first (seyalrunctl restore does all of it).
#
# Postgres: every dump is loaded into a new database first. Only when all five
# have loaded are they swapped in by renaming, and the databases they replace
# are kept as <name>_before_<time> until you drop them. A damaged backup or a
# full disk therefore leaves the running data as it was.
# MySQL cannot rename a database, so a fresh backup is taken first and each
# database is then dropped, created and loaded.
#
# The .env in use must hold the same vault key as when the backup was made.
set -euo pipefail
# shellcheck source=ops/_db-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/_db-lib.sh"

SRC="${1:-}"; CONFIRM="${2:-}"
[[ -n "$SRC" && -d "$SRC" ]] || die "usage: $0 BACKUP_DIR [--yes]"
SRC="$(cd "$SRC" && pwd -P)"
[[ -f "$SRC/SHA256SUMS" && -f "$SRC/SEAL" && -f "$SRC/backup.info" ]] || die "$SRC is not a complete SeyalRun backup"
[[ -z "$CONFIRM" || "$CONFIRM" == --yes ]] || die "unknown option '$CONFIRM'"

# Check and load a private copy: files in a directory someone else can write to
# could otherwise be swapped after they were checked.
info "checking $SRC"
umask 077
mkdir -p "$ROOT/backups"
PRIV="$(mktemp -d "$ROOT/backups/.restore.XXXXXX")"
trap 'rm -rf -- "${PRIV:?}"' EXIT
cp -- "$SRC/SHA256SUMS" "$SRC/SEAL" "$SRC/backup.info" "$PRIV/"
for db in "${DBS[@]}"; do
  [[ -f "$SRC/$db.dump" ]] || die "the backup has no $db"
  cp -- "$SRC/$db.dump" "$PRIV/"
done
SRC="$PRIV"

want="$(seal < "$SRC/SHA256SUMS")" || die "cannot compute the seal"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "cannot compute the seal"
if [[ "$(cat "$SRC/SEAL")" != "$want" && "${ALLOW_UNSEALED:-}" != 1 ]]; then
  die "the seal does not match: the backup was changed, or made with another JWT_SECRET (see ALLOW_UNSEALED in $0)"
fi
(cd "$SRC" && sha256 -c SHA256SUMS >/dev/null) || die "a file in the backup does not match its checksum"
engine="$(grep '^engine=' "$SRC/backup.info" | cut -d= -f2)"
[[ "$engine" == "$DB_ENGINE" ]] || die "the backup is from $engine, this install uses $DB_ENGINE"
for db in "${DBS[@]}"; do
  grep -qE " [*]?[.]/${db}[.]dump\$" "$SRC/SHA256SUMS" || die "$db.dump is not covered by the checksums"
done
info "backup is complete: $(tr '\n' ' ' < "$SRC/backup.info")"
if [[ "$CONFIRM" != --yes ]]; then
  echo "Nothing was changed. Run again with --yes to replace the current data with this backup."
  exit 0
fi

TS="$(date +%Y%m%d%H%M%S)"
if [[ "$DB_ENGINE" == postgres ]]; then
  sql() { db_tool psql -X -q -v ON_ERROR_STOP=1 -d postgres -c "$1" </dev/null; }
  loaded=()
  drop_loaded() { local d; for d in ${loaded[@]+"${loaded[@]}"}; do sql "DROP DATABASE IF EXISTS \"$d\"" || true; done; }
  trap 'drop_loaded; echo "[X] restore stopped; the current databases were not changed" >&2' ERR
  for db in "${DBS[@]}"; do
    info "loading $db"
    loaded+=("${db}_new_$TS")
    sql "CREATE DATABASE \"${db}_new_$TS\""
    # pg_restore, not psql: a custom-format dump cannot carry psql commands
    db_tool pg_restore --exit-on-error --single-transaction --no-owner --no-privileges -d "${db}_new_$TS" < "$SRC/$db.dump"
  done
  # One transaction, so the five change together or not at all.
  swap="BEGIN;"
  for db in "${DBS[@]}"; do
    swap+=" ALTER DATABASE \"$db\" RENAME TO \"${db}_before_$TS\"; ALTER DATABASE \"${db}_new_$TS\" RENAME TO \"$db\";"
  done
  names="$(printf "'%s'," "${DBS[@]}")"
  info "switching to the restored databases"
  sql "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname IN (${names%,}) AND pid <> pg_backend_pid()" >/dev/null
  printf '%s COMMIT;\n' "$swap" | db_tool psql -X -q -v ON_ERROR_STOP=1 -d postgres
  trap - ERR
  info "restored. The data it replaced is kept as <name>_before_$TS; when you no longer need it:"
  for db in "${DBS[@]}"; do echo "      DROP DATABASE \"${db}_before_$TS\";"; done
else
  info "backing up the current data first"
  "$(dirname "${BASH_SOURCE[0]}")/backup-db.sh" "$ROOT/backups/before-restore"
  for db in "${DBS[@]}"; do
    info "restoring $db"
    db_tool mysql -e "DROP DATABASE IF EXISTS \`$db\`; CREATE DATABASE \`$db\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci" </dev/null
    # --binary-mode: the client runs no commands (\!, source, ...) found in its input
    gzip -dc "$SRC/$db.dump" | db_tool mysql --binary-mode "$db"
  done
  info "restored. The data it replaced is in $ROOT/backups/before-restore"
fi
echo "[!] If the backup is from an older version, run the installer again (same version) to migrate it."
