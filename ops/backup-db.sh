#!/bin/bash
# Back up every SeyalRun database (identity, inventory, terminal + recordings,
# automation, posture) into one timestamped directory.
#
#   ops/backup-db.sh [OUTPUT_DIR]        # default: ./backups
#
# Works for the Dockerized database and for an external Postgres or MySQL. The
# result is OUTPUT_DIR/seyalrun-<time>/ with one file per database and a sealed
# list of checksums; ops/restore-db.sh takes that directory. A backup that fails part
# way leaves only a .partial directory, never something that looks complete.
#
# NOT included, on purpose: .env. It holds the key that opens the stored
# passwords, so keeping it next to the dumps would undo their encryption. Keep
# a copy of it somewhere else — without it the vault in this backup cannot be
# opened. Recordings already moved to S3 stay in S3.
set -euo pipefail
# shellcheck source=ops/_db-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/_db-lib.sh"

umask 077   # dumps hold password hashes, session recordings and audit data
OUT_DIR="${1:-$ROOT/backups}"
TS="$(date +%Y%m%d-%H%M%S)"
DEST="$OUT_DIR/seyalrun-$TS"
TMP="$DEST.partial"
[[ ! -e "$DEST" && ! -e "$TMP" ]] || die "$DEST already exists"
mkdir -p "$TMP"

# </dev/null: the containerised tools attach stdin, and would otherwise swallow
# the rest of a script this is called from.
for db in "${DBS[@]}"; do
  info "backing up $db"
  if [[ "$DB_ENGINE" == postgres ]]; then
    db_tool pg_dump --format=custom --no-owner --no-privileges -d "$db" </dev/null > "$TMP/$db.dump"
    # read it back to the end: a cut-off dump fails here, not on the day it is needed
    pg_read "$TMP/$db.dump" || die "the dump of $db is incomplete ($TMP)"
  else
    db_tool mysqldump --single-transaction --routines --triggers --no-tablespaces "$db" </dev/null | gzip > "$TMP/$db.dump"
    [[ "$(gzip -dc "$TMP/$db.dump" | tail -n 5)" == *"Dump completed"* ]] || die "the dump of $db is incomplete ($TMP)"
  fi
done

{
  echo "created=$TS"
  echo "engine=$DB_ENGINE"
  echo "seyalrun_version=$(env_get SEYALRUN_VERSION unknown)"
} > "$TMP/backup.info"
(cd "$TMP" && sha256 ./*.dump backup.info > SHA256SUMS)
seal < "$TMP/SHA256SUMS" > "$TMP/SEAL"
mv "$TMP" "$DEST"

info "backup written to $DEST ($(du -sh "$DEST" | cut -f1))"
echo "[!] $ENV_FILE is not in it: keep a copy of that file somewhere else."
echo "    Without it the stored passwords in this backup cannot be opened."
