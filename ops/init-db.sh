#!/bin/bash
# Creates the SeyalRun databases (identity, inventory, terminal, automation,
# posture) on a bare-metal Postgres or MySQL instance configured in .env.
# identity/inventory additionally get schema/<engine>/schema.sql imported
# (idempotent — CREATE TABLE IF NOT EXISTS, safe to re-run); terminal/
# automation have no static schema — their tables are created entirely by
# each service's own Alembic migrations (run `alembic upgrade head` per
# service after this script — printed at the end).
#
# Usage:
#   ops/init-db.sh
#
# Requires .env (DB_ENGINE, DB_HOST, DB_PORT, DB_USER, DB_PASSWORD,
# IDENTITY_DB_NAME, INVENTORY_DB_NAME, TERMINAL_DB_NAME, AUTOMATION_DB_NAME)
# — see .env.example. DB_USER must be able to create databases on DB_HOST.

set -euo pipefail

# Settings, the database list and the client (TLS, password handling, or the
# client in the SeyalRun image when this host has none) are shared with backup.
# shellcheck source=ops/_db-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/_db-lib.sh"
cd "$ROOT"

if [[ "$DB_ENGINE" == postgres ]]; then
  for db in "${DBS[@]}"; do
    info "ensuring database '$db' exists on ${DB_HOST}:${DB_PORT}"
    exists="$(db_tool psql -X -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$db'" </dev/null)"
    [[ "$exists" == 1 ]] || db_tool psql -X -q -d postgres -c "CREATE DATABASE \"$db\"" </dev/null
  done
  for db in "${DBS[0]}" "${DBS[1]}"; do
    info "importing core/schema/postgres/schema.sql into '$db'"
    db_tool psql -X -q -v ON_ERROR_STOP=1 -d "$db" < core/schema/postgres/schema.sql
  done
else
  for db in "${DBS[@]}"; do
    info "ensuring database '$db' exists on ${DB_HOST}:${DB_PORT}"
    db_tool mysql -e "CREATE DATABASE IF NOT EXISTS \`$db\`" </dev/null
  done
  for db in "${DBS[0]}" "${DBS[1]}"; do
    info "importing core/schema/mysql/schema.sql into '$db'"
    db_tool mysql "$db" < core/schema/mysql/schema.sql
  done
fi

echo "[✓] Databases ready: ${DBS[*]} (${DB_ENGINE})."
echo "[i] Now run Alembic migrations for every service to create/update tables:"
echo "    for svc in identity-service inventory-service terminal-service automation-service \\"
echo "               recording-service zabbix-integration-service metrics-service posture-service; do"
echo "      docker compose run --rm --no-deps -T migrate \"\$svc\""
echo "    done"
