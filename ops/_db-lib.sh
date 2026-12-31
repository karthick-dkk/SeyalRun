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

# TLS to an external database, from DB_SSLMODE. Unset means encrypted: these
# connections carry the password and every row. An unknown value stops here.
MYSQL_TLS=()
case "${DB_SSLMODE:-require}" in
  disable|disabled)              PG_TLS=disable;     MYSQL_TLS=(--ssl-mode=DISABLED) ;;
  require|required)              PG_TLS=require;     MYSQL_TLS=(--ssl-mode=REQUIRED) ;;
  verify-ca)                     PG_TLS=verify-ca;   MYSQL_TLS=(--ssl-mode=VERIFY_CA) ;;
  verify-full|verify-identity)   PG_TLS=verify-full; MYSQL_TLS=(--ssl-mode=VERIFY_IDENTITY) ;;
  *) die "unknown DB_SSLMODE '$DB_SSLMODE' in $ENV_FILE" ;;
esac

# DB_HOST is the compose service name exactly when the database is ours.
DB_CONTAINER=""
if [[ "$DB_HOST" == postgres || "$DB_HOST" == mysql ]]; then
  command -v docker >/dev/null || die "DB_HOST=$DB_HOST is the Dockerized database, but docker is not available"
  DB_CONTAINER="$(docker ps -q --filter "label=com.docker.compose.service=$DB_HOST" \
                               --filter "label=com.docker.compose.project.working_dir=$ROOT")"
  [[ -n "$DB_CONTAINER" ]] || die "the $DB_HOST container of $ROOT is not running — start SeyalRun first"
  [[ "$DB_CONTAINER" != *$'\n'* ]] || die "more than one $DB_HOST container runs from $ROOT"
fi

# A Postgres client tool for an external database: this host's own, or, on a
# Docker install without one, the copy in the SeyalRun postgres image (also when
# the host's is older than the server would accept; set PG_CLIENT=image).
pg_client() {
  local tool="$1"; shift
  if [[ "${PG_CLIENT:-}" != image ]] && command -v "$tool" >/dev/null; then "$tool" "$@"; return; fi
  command -v docker >/dev/null || die "$tool not found — install the PostgreSQL client tools"
  docker run --rm -i --network host -e PGPASSWORD -e PGSSLMODE --entrypoint "$tool" \
    "$(env_get DOCKERHUB_NAMESPACE karthickdk02)/seyalrun-postgres:$(env_get SEYALRUN_VERSION latest)" "$@"
}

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
    if [[ "$DB_ENGINE" == postgres ]]; then
      PGPASSWORD="$DB_PASSWORD" PGSSLMODE="$PG_TLS" pg_client "$tool" -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" "$@"
    else
      command -v "$tool" >/dev/null || die "$tool not found — install the MySQL client tools"
      MYSQL_PWD="$DB_PASSWORD" "$tool" -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USER" "${MYSQL_TLS[@]}" "$@"
    fi
  fi
}

# Read a Postgres dump from start to end without a server.
pg_read() {
  if [[ -n "$DB_CONTAINER" ]]; then docker exec -i "$DB_CONTAINER" pg_restore -f /dev/null < "$1"
  else pg_client pg_restore -f /dev/null < "$1"; fi
}

# Keyed checksum of stdin, with a key from the settings file, so that a backup
# changed by someone who does not have that file is refused. Nested hashing (no
# length extension); the key goes through a pipe, never an argument.
seal() {
  local key inner
  key="$(env_get JWT_SECRET)"
  [[ -n "$key" ]] || die "JWT_SECRET is not set in $ENV_FILE"
  inner="$({ printf 'seyalrun-backup:%s:' "$key"; cat; } | sha256 | cut -d' ' -f1)"
  printf 'seyalrun-backup:%s:%s' "$key" "$inner" | sha256 | cut -d' ' -f1
}

# shellcheck disable=SC2120  # called with files by the scripts that source this, without here
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
