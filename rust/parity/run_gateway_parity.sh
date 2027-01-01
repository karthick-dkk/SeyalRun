#!/bin/bash
# Python vs Rust api-gateway side by side, Docker only. Needs a running local stack
# (stack-api-gateway-1, stack-identity-service-1, stack-postgres-1 on stack_seyalrun_net) and a built debug
# binary in the sr-cache volume (cargo build -p api-gateway in seyalrun-rust-dev).
# Everything it starts is named sr-gw-* and is removed on exit. It never touches stack-* containers.
#   sr-gw-redis    own Redis (so a stopped/broken stack Redis is irrelevant, and the outage phase is safe)
#   sr-gw-identity identity-service from the working tree on sr-gw-redis and a clone of the stack's identity database
#                  (sr_gw_parity, migrated to head, dropped on exit)
#   sr-gw-py/rs    Python / Rust gateway in front of the REAL stack services
#   sr-gw-pye/rse  Python / Rust gateway in front of a recording echo upstream (header/encoding/WS checks)
# RESET_ADMIN=1 (with GW_ADMIN_PASSWORD) sets the seeded Admin's password in the clone only; otherwise
# GW_ADMIN_PASSWORD must already be Admin's password.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
: "${GW_ADMIN_PASSWORD:?set GW_ADMIN_PASSWORD (the local Admin password)}"
T=$(mktemp -d); chmod 700 "$T"
rm_all() { docker rm -f sr-gw-py sr-gw-rs sr-gw-pye sr-gw-rse sr-gw-echo sr-gw-identity sr-gw-redis >/dev/null 2>&1 || true; }
trap '[ -n "${KEEP:-}" ] || rm_all; docker exec stack-postgres-1 psql -q -U seyalrun -d postgres -c "DROP DATABASE IF EXISTS sr_gw_parity WITH (FORCE)" >/dev/null 2>&1; rm -rf "$T"' EXIT   # KEEP=1 leaves the sr-gw-* containers up for debugging
rm_all
NET=stack_seyalrun_net
envof() { docker inspect "$1" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -vE '^(PATH|LANG|GPG_KEY|PYTHON_[A-Z0-9_]*|REDIS_PASSWORD|HOME)=' ; }
envof stack-api-gateway-1 > "$T/gw.env"
envof stack-identity-service-1 > "$T/id.env"
RURL=$(grep '^REDIS_URL=' "$T/gw.env" | cut -d= -f2-)
RPASS=$(printf '%s' "$RURL" | sed -E 's#^redis://[^:]*:([^@]*)@.*#\1#')
NEWURL=$(printf '%s' "$RURL" | sed -E 's#@[^:/]+#@sr-gw-redis#')
for f in gw id; do sed -i.bak "s#^REDIS_URL=.*#REDIS_URL=$NEWURL#" "$T/$f.env"; rm -f "$T/$f.env.bak"; done
sed -i.bak '/^IDENTITY_DB_NAME=/d;/^DB_NAME=/d' "$T/id.env"; echo IDENTITY_DB_NAME=sr_gw_parity >> "$T/id.env"
docker exec stack-postgres-1 psql -q -U seyalrun -d postgres -c "DROP DATABASE IF EXISTS sr_gw_parity" -c "CREATE DATABASE sr_gw_parity" >/dev/null
docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun seyalrun_identity | psql -q -U seyalrun -d sr_gw_parity" >/dev/null 2>&1
IDSRC=(-v "$PWD/core/services/identity-service/app":/app/app:ro -v "$PWD/core/services/identity-service/migrations":/app/migrations:ro -v "$PWD/core/libs":/app/libs:ro)
docker run --rm --network $NET --env-file "$T/id.env" -e LOG_PATH=/dev/null "${IDSRC[@]}" stack-identity-service python -m alembic upgrade head >/dev/null 2>&1
# Zabbix settings that exist only in the clone: a gateway shows them only if identity accepted its signed call.
docker exec -i stack-postgres-1 psql -q -v ON_ERROR_STOP=1 -U seyalrun -d sr_gw_parity >/dev/null <<'SQL'
INSERT INTO za_settings (key, value) VALUES ('integration',
  '{"zabbix_console_url": "http://zbx-from-db.example", "zabbix_api_url": "http://127.0.0.1:9", "zabbix_api_token": "parity-only"}')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
SQL
docker run -d --name sr-gw-redis --network $NET redis:7-alpine redis-server --requirepass "$RPASS" >/dev/null
docker run -d --name sr-gw-identity --network $NET --read-only --tmpfs /tmp --cap-drop ALL --env-file "$T/id.env" \
  -e LOG_PATH=/tmp/id.jsonl "${IDSRC[@]}" stack-identity-service >/dev/null
docker run -d --name sr-gw-echo --network $NET --read-only --cap-drop ALL stack-api-gateway \
  python -u -c "$(cat rust/parity/gateway_echo.py)" >/dev/null
wait_ok() { for _ in $(seq 40); do docker exec sr-gw-echo python -c "import httpx,sys;httpx.get('$1',timeout=10).raise_for_status()" 2>/dev/null && return 0; sleep 2; done; echo "timeout waiting for $1" >&2; return 1; }
wait_ok http://sr-gw-identity:8101/health
if [ "${RESET_ADMIN:-}" = 1 ]; then
  HASH=$(docker exec -i -e PW="$GW_ADMIN_PASSWORD" sr-gw-identity python -c "import os;from app.security import hash_password;print(hash_password(os.environ['PW']))")
  DBN=$(grep -E '^(IDENTITY_)?DB_NAME=' "$T/id.env" | head -1 | cut -d= -f2- || true); DBU=$(grep '^DB_USER=' "$T/id.env" | cut -d= -f2- || true)
  docker exec -i stack-postgres-1 psql -q -U "${DBU:-seyalrun}" -d "${DBN:-seyalrun_identity}" -v h="$HASH" <<'SQL'
UPDATE za_users SET password_hash=:'h', must_change_password=false WHERE username='Admin';
DELETE FROM za_login_attempts WHERE key LIKE 'admin|%';
SQL
fi
ID=(-e IDENTITY_SERVICE_URL=http://sr-gw-identity:8101 -e LOG_PATH=/tmp/gw.jsonl)
ECHO=(-e INVENTORY_SERVICE_URL=http://sr-gw-echo:9000 -e TERMINAL_SERVICE_URL=http://sr-gw-echo:9000 -e RECORDING_SERVICE_URL=http://sr-gw-echo:9000
  -e AUTOMATION_SERVICE_URL=http://sr-gw-echo:9000 -e ZABBIX_INTEGRATION_SERVICE_URL=http://sr-gw-echo:9999 -e METRICS_SERVICE_URL=http://sr-gw-echo:9000
  -e POSTURE_SERVICE_URL=http://sr-gw-echo:9000 -e TERMINAL_SERVICE_WS_URL=ws://sr-gw-echo:9001 -e AUTOMATION_SERVICE_WS_URL=ws://sr-gw-echo:9001)
# The Python side is the WORKING TREE (app/ and core/libs mounted over the image's copy), the Rust side the binary in
# ${BIN_VOLUME:-sr-cache}: a change made on both sides is compared as changed.
PYF=(--network $NET --read-only --tmpfs /tmp --cap-drop ALL --env-file "$T/gw.env"
  -v "$PWD/core/services/api-gateway/app":/app/app:ro -v "$PWD/core/libs":/app/libs:ro)
RSF=(--network $NET -v ${BIN_VOLUME:-sr-cache}:/cache -e BIND=0.0.0.0:8200 --env-file "$T/gw.env")
docker run -d --name sr-gw-py "${PYF[@]}" "${ID[@]}" stack-api-gateway >/dev/null
docker run -d --name sr-gw-pye "${PYF[@]}" "${ID[@]}" "${ECHO[@]}" stack-api-gateway >/dev/null
docker run -d --name sr-gw-rs "${RSF[@]}" "${ID[@]}" seyalrun-rust-dev /cache/target/debug/api-gateway >/dev/null
docker run -d --name sr-gw-rse "${RSF[@]}" "${ID[@]}" "${ECHO[@]}" seyalrun-rust-dev /cache/target/debug/api-gateway >/dev/null
wait_ok http://sr-gw-py:8000/health; wait_ok http://sr-gw-pye:8000/health
wait_ok http://sr-gw-rs:8200/health; wait_ok http://sr-gw-rse:8200/health
# Both sides must be the code under test (session revocation: generation counter, revoked-before marker, key-must-exist sliding write);
# two stale sides would agree with each other and prove nothing.
STALE=""
docker exec sr-gw-py grep -q 'REVOKED_GEN_PREFIX' /app/app/security.py || STALE="$STALE python-source"
docker exec sr-gw-rs grep -q 'revoked_gen:' /cache/target/debug/api-gateway || STALE="$STALE rust-binary"
if [ -n "$STALE" ]; then echo "STALE:$STALE (not the code under test)"; exit 1; fi
run() { docker exec -i -e PY_URL=http://sr-gw-py:8000 -e RS_URL=http://sr-gw-rs:8200 -e PYE_URL=http://sr-gw-pye:8000 -e RSE_URL=http://sr-gw-rse:8200 \
  -e ADMIN_PASSWORD="$GW_ADMIN_PASSWORD" "$@" sr-gw-py python - < rust/parity/gateway_diff.py; }
OUT="$T/main.out"
run -e EMIT_TOKENS=1 -e ONLY="${ONLY:-}" | tee "$OUT"
MAIN_LAST=$(tail -1 "$OUT")
TOK=$(docker exec sr-gw-py cat /tmp/gwp_tokens)
# phase 2: Redis outage (sessions fail closed with 503, PAT calls and the limiter fail open)
docker stop sr-gw-redis >/dev/null
OUT2="$T/down.out"
run -e MODE=redis_down -e T_SESSION="$(echo "$TOK" | sed -n 1p)" -e T_PAT="$(echo "$TOK" | sed -n 2p)" | tee "$OUT2"
docker start sr-gw-redis >/dev/null
echo "main: $MAIN_LAST   redis-down: $(tail -1 "$OUT2")"
[ "$MAIN_LAST" = "FAILS: 0" ] && [ "$(tail -1 "$OUT2")" = "FAILS: 0" ]
