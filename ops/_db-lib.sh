# shellcheck shell=bash
# Shared by backup-db.sh and restore-db.sh: read the settings, and run the
# database's own client tools either inside the Dockerized database container
# (DB_HOST=postgres|mysql, which only resolves on the compose network) or on
# this host against an external database.
#
#   ENV_FILE=/etc/seyalrun/seyalrun.env   # default: .env next to ops/

die()  { echo "[X] $*" >&2; exit 1; }
info() { echo "[*] $*"; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
ENV_FILE="${ENV_FILE:-$ROOT/.env}"
[[ -r "$ENV_FILE" ]] || die "cannot read $ENV_FILE (set ENV_FILE to the SeyalRun settings file)"

# One value from the settings file, without running the file as shell code.
# Drops a trailing "   # comment" and one pair of surrounding quotes.
env_get() {
  local v
  v="$(grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- | sed -E 's/[[:space:]]+#.*$//; s/[[:space:]]+$//')" || true
  v="${v#\"}"; v="${v%\"}"; v="${v#\'}"; v="${v%\'}"
  printf '%s' "${v:-${2:-}}"
}

DB_ENGINE="$(env_get DB_ENGINE postgres)"
DB_HOST="$(env_get DB_HOST)"
DB_USER="$(env_get DB_USER)"
DB_PASSWORD="$(env_get DB_PASSWORD)"
DB_SSLMODE="$(env_get DB_SSLMODE)"
[[ "$DB_ENGINE" == postgres || "$DB_ENGINE" == mysql ]] || die "unsupported DB_ENGINE '$DB_ENGINE' (postgres|mysql)"
DB_PORT="$(env_get DB_PORT "$([[ "$DB_ENGINE" == mysql ]] && echo 3306 || echo 5432)")"
[[ -n "$DB_HOST" && -n "$DB_USER" && -n "$DB_PASSWORD" ]] || die "DB_HOST, DB_USER and DB_PASSWORD must be set in $ENV_FILE"

# Every SeyalRun database. A backup of some of them is not a backup: a session
# or a job run in one names a host or a user in another.
DBS=(
  "$(env_get IDENTITY_DB_NAME seyalrun_identity)"
  "$(env_get INVENTORY_DB_NAME seyalrun_inventory)"
  "$(env_get TERMINAL_DB_NAME seyalrun_terminal)"
  "$(env_get AUTOMATION_DB_NAME seyalrun_automation)"
  "$(env_get POSTURE_DB_NAME seyalrun_posture)"
)
for _d in "${DBS[@]}"; do
  [[ "$_d" =~ ^[A-Za-z0-9_]+$ ]] || die "unexpected database name '$_d'"
done

# DB_HOST is the compose service name exactly when the database is ours.
DB_CONTAINER=""
if [[ "$DB_HOST" == postgres || "$DB_HOST" == mysql ]]; then
  command -v docker >/dev/null || die "DB_HOST=$DB_HOST is the Dockerized database, but docker is not available"
  DB_CONTAINER="$(docker ps -q --filter "label=com.docker.compose.service=$DB_HOST" \
                               --filter "label=com.docker.compose.project.working_dir=$ROOT")"
  [[ -n "$DB_CONTAINER" ]] || die "the $DB_HOST container of $ROOT is not running — start SeyalRun first"
  [[ "$DB_CONTAINER" != *$'\n'* ]] || die "more than one $DB_HOST container runs from $ROOT"
fi

# db_tool TOOL ARGS... : stdin/stdout pass through. The password goes in the
# environment, never in an argument (arguments show in ps).
db_tool() {
  local tool="$1"; shift
  if [[ -n "$DB_CONTAINER" ]]; then
    if [[ "$DB_ENGINE" == postgres ]]; then
      docker exec -i "$DB_CONTAINER" "$tool" -U "$DB_USER" "$@"
    else
      MYSQL_PWD="$DB_PASSWORD" docker exec -i -e MYSQL_PWD "$DB_CONTAINER" "$tool" -uroot "$@"
    fi
  else
    command -v "$tool" >/dev/null || die "$tool not found — install the $DB_ENGINE client tools"
    if [[ "$DB_ENGINE" == postgres ]]; then
      PGPASSWORD="$DB_PASSWORD" PGSSLMODE="${DB_SSLMODE:-prefer}" "$tool" -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" "$@"
    else
      MYSQL_PWD="$DB_PASSWORD" "$tool" -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USER" "$@"
    fi
  fi
}

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
