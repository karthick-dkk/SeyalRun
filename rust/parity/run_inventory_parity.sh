#!/bin/bash
# Python vs Rust inventory-service, differential, Docker only.
#
# Needs the running local stack (stack-postgres-1, the image stack-inventory-service, network
# stack_seyalrun_net) and the image seyalrun-rust-dev. BUILD=1 builds the debug binary first, in a private
# copy of rust/ that holds only inventory-service and the sr-* crates, with its own cargo cache
# (volumes sr-inv-work, sr-inv-cargo, sr-inv-cargo-git; target in $CACHE_VOL, default sr-inv-cache).
#
# Shares one Postgres/Redis with other harnesses: takes /tmp/sr-parity.lock first (mkdir lock).
#
# What it starts (all named sr-inv-*, removed at the end; nothing else is touched):
#   databases sr_inv_{py,rs}[_s|_t] in stack-postgres-1: the stack inventory DB's schema + alembic_version,
#     one per instance, so the same requests must leave the same rows on each side
#   sr-inv-stub-py / sr-inv-stub-rs   stand-ins for identity, automation, Zabbix, Elasticsearch, S3, Vault Transit
#   sr-inv-py   / sr-inv-rs           KMS_PROVIDER=env (main run)
#   sr-inv-py-s / sr-inv-rs-s         KMS_PROVIDER=sealed (sealed vault, loopback console routes)
#   sr-inv-py-t / sr-inv-rs-t         KMS_PROVIDER=vault_transit against the stub (AppRole + namespace)
#   sr-inv-py-n / sr-inv-rs-n         no gateway key, no caller keys, no field secret (fail-closed answers)
#   sr-inv-tcp                        a TCP listener for the reachability tests
#   a loopback relay (inventory_local.py) inside each service container for /internal/vault/*
# Prints FAILS: N on the last line; exit status 1 when N > 0.
set -euo pipefail
export DOCKER_CONTEXT=${DOCKER_CONTEXT:-colima}
cd "$(dirname "$0")/../.."
REPO=$PWD
NET=stack_seyalrun_net
PYIMG=${PYIMG:-stack-inventory-service}   # must hold the current Python source; override to use an overlay
DEVIMG=seyalrun-rust-dev
CACHE=${CACHE_VOL:-sr-inv-cache}
BIN=/cache/target/debug/inventory-service
T=$(mktemp -d)
NAMES="sr-inv-py sr-inv-rs sr-inv-py-s sr-inv-rs-s sr-inv-py-t sr-inv-rs-t sr-inv-py-n sr-inv-rs-n sr-inv-stub-py sr-inv-stub-rs sr-inv-tcp"
VOLS="sr-inv-logs-py sr-inv-logs-rs sr-inv-logs-py-s sr-inv-logs-rs-s sr-inv-logs-py-t sr-inv-logs-rs-t sr-inv-logs-py-n sr-inv-logs-rs-n"
DBS="sr_inv_py sr_inv_rs sr_inv_py_s sr_inv_rs_s sr_inv_py_t sr_inv_rs_t"
IDDBS="sr_inv_id_py sr_inv_id_rs"   # identity schema, for vault-rewrap (it reads both databases)
KDBS="sr_inv_py_k sr_inv_rs_k"      # inventory schema, for rotate-vault-key (created when that part runs)
LOCK=/tmp/sr-parity.lock

if [ "${BUILD:-0}" = 1 ]; then
  docker run --rm --name sr-inv-build -v "$REPO/rust":/rustsrc:ro -v sr-inv-work:/w -v "$CACHE":/cache \
    -v sr-inv-cargo:/opt/cargo/registry -v sr-inv-cargo-git:/opt/cargo/git -e CARGO_TARGET_DIR=/cache/target $DEVIMG bash -c '
    set -e; mkdir -p /w/rust/crates && cd /rustsrc && cp Cargo.toml /w/rust/ && cp Cargo.lock /w/rust/
    [ -f /w/rust/Cargo.lock.keep ] && cp /w/rust/Cargo.lock.keep /w/rust/Cargo.lock
    for d in crates/inventory-service crates/sr-*; do rm -rf /w/rust/$d; mkdir -p /w/rust/$d; tar cf - -C $d --exclude=target . | tar xf - -C /w/rust/$d; done
    cd /w/rust && for d in crates/*; do case $d in crates/inventory-service|crates/sr-*) ;; *) rm -rf $d;; esac; done
    cargo build -p inventory-service 2>&1 | grep -E "^(error|warning: unused)|Finished" | tail -5; cp Cargo.lock Cargo.lock.keep'
fi

# LOCK_HELD=1: the caller already holds the lock (an interactive session); it is then left in place.
[ "${LOCK_HELD:-0}" = 1 ] || until mkdir "$LOCK" 2>/dev/null; do sleep 5; done
cleanup() {
  if [ "${KEEP:-0}" != 1 ]; then
    docker rm -f $NAMES >/dev/null 2>&1 || true
    docker volume rm $VOLS >/dev/null 2>&1 || true
    for d in $DBS $IDDBS $KDBS; do docker exec stack-postgres-1 psql -U seyalrun -d postgres -qc "DROP DATABASE IF EXISTS $d WITH (FORCE)" >/dev/null 2>&1 || true; done
  fi
  rm -rf "$T"
  [ "${LOCK_HELD:-0}" = 1 ] || rmdir "$LOCK" 2>/dev/null || true
}
trap cleanup EXIT
docker rm -f $NAMES >/dev/null 2>&1 || true
docker volume rm $VOLS >/dev/null 2>&1 || true

# ---- scratch databases: the stack's schema and its alembic_version, no other data
docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun -s seyalrun_inventory > /tmp/sr-inv-schema.sql && pg_dump -U seyalrun -a -t alembic_version seyalrun_inventory >> /tmp/sr-inv-schema.sql"
for d in $DBS; do
  docker exec stack-postgres-1 psql -U seyalrun -d postgres -qc "DROP DATABASE IF EXISTS $d WITH (FORCE)" -c "CREATE DATABASE $d" >/dev/null
  docker exec stack-postgres-1 sh -c "psql -U seyalrun -d $d -q -v ON_ERROR_STOP=1 < /tmp/sr-inv-schema.sql >/dev/null"
done
docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun -s seyalrun_identity > /tmp/sr-inv-id-schema.sql"
for d in $IDDBS; do
  docker exec stack-postgres-1 psql -U seyalrun -d postgres -qc "DROP DATABASE IF EXISTS $d WITH (FORCE)" -c "CREATE DATABASE $d" >/dev/null
  docker exec stack-postgres-1 sh -c "psql -U seyalrun -d $d -q -v ON_ERROR_STOP=1 < /tmp/sr-inv-id-schema.sql >/dev/null"
done
docker exec stack-postgres-1 rm -f /tmp/sr-inv-schema.sql /tmp/sr-inv-id-schema.sql

SRC=stack-inventory-service-1
docker inspect "$SRC" --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_HOST|DB_PORT|DB_USER|DB_PASSWORD|SERVICE_JWT_SECRET|JWT_SECRET|JWT_ALGORITHM|ZA_VAULT_|WEAK_CREDENTIAL_THRESHOLD|ROTATION_DEFAULT_DAYS)" > "$T/base.env"
FIELD_SECRET=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
chmod 600 "$T/base.env"

# ---- throw-away keys: gateway and every service that signs
docker run --rm -i $PYIMG python - > "$T/keys.json" <<'PY'
import base64, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
out = {}
for n in ("GATEWAY", "AUTOMATION", "TERMINAL", "POSTURE", "ZABBIX", "IDENTITY", "INVENTORY"):
    k = Ed25519PrivateKey.generate()
    out[n] = {"priv": base64.b64encode(k.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())).decode(),
              "pub": base64.b64encode(k.public_key().public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)).decode()}
print(json.dumps(out))
PY
chmod 600 "$T/keys.json"
key() { docker run --rm -i $PYIMG python -c "import json,sys; d=json.load(sys.stdin); print(d['$1']['$2'])" < "$T/keys.json"; }
cp "$T/base.env" "$T/nokeys.env"
{
  echo "GATEWAY_SIGNING_PUB=$(key GATEWAY pub)"
  for n in AUTOMATION TERMINAL POSTURE ZABBIX IDENTITY; do echo "${n}_SIGNING_PUB=$(key $n pub)"; done
  echo "INVENTORY_SIGNING_KEY=$(key INVENTORY priv)"
  echo "VAULT_FIELD_SECRET=$FIELD_SECRET"
} >> "$T/base.env"

# ---- stubs (one per side) and a TCP listener for the reachability tests
for s in py rs; do
  docker run -d --name sr-inv-stub-$s --network $NET -v "$REPO/rust/parity":/parity:ro $PYIMG python -u /parity/inventory_stub.py >/dev/null
done
docker run -d --name sr-inv-tcp --network $NET $PYIMG python -u -c "
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self): pass
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(('0.0.0.0', 2222), H).serve_forever()" >/dev/null

# ---- instances
common() { # stub
  echo "-e DB_SSLMODE=disable -e IDENTITY_SERVICE_URL=http://sr-inv-stub-$1:8000 -e AUTOMATION_SERVICE_URL=http://sr-inv-stub-$1:8000 -e ZABBIX_API_URL= -e ZABBIX_API_TOKEN="
}
start_py() { # name vol stub db envfile kms extra...
  local name=$1 vol=$2 stub=$3 db=$4 envf=$5 kms=$6; shift 6
  docker volume create $vol >/dev/null
  docker run -d --name $name --network $NET --env-file "$envf" --tmpfs /tmp:mode=1777 -v $vol:/var/log/seyalrun -v "$REPO/rust/parity":/parity:ro \
    -e KMS_PROVIDER=$kms -e INVENTORY_DB_NAME=$db $(common $stub) "$@" $PYIMG >/dev/null
}
start_rs() {
  local name=$1 vol=$2 stub=$3 db=$4 envf=$5 kms=$6; shift 6
  docker volume create $vol >/dev/null
  docker run -d --name $name --network $NET --env-file "$envf" -v $vol:/var/log/seyalrun -v "$CACHE":/cache:ro -v "$REPO/rust/parity":/parity:ro \
    -e KMS_PROVIDER=$kms -e INVENTORY_DB_NAME=$db $(common $stub) -e BIND=0.0.0.0:8102 \
    -e LOG_PATH=/var/log/seyalrun/inventory-service.jsonl "$@" $DEVIMG $BIN >/dev/null
}
TRANSIT=(-e VAULT_TOKEN=stub-token -e VAULT_ROLE_ID=role-1 -e VAULT_SECRET_ID=secret-1 -e VAULT_NAMESPACE=ns1 -e VAULT_TRANSIT_CACHE_SECONDS=0)
start_py sr-inv-py   sr-inv-logs-py   py sr_inv_py   "$T/base.env" env
start_rs sr-inv-rs   sr-inv-logs-rs   rs sr_inv_rs   "$T/base.env" env
start_py sr-inv-py-s sr-inv-logs-py-s py sr_inv_py_s "$T/base.env" sealed
start_rs sr-inv-rs-s sr-inv-logs-rs-s rs sr_inv_rs_s "$T/base.env" sealed
start_py sr-inv-py-t sr-inv-logs-py-t py sr_inv_py_t "$T/base.env" vault_transit -e VAULT_ADDR=http://sr-inv-stub-py:8000 "${TRANSIT[@]}"
start_rs sr-inv-rs-t sr-inv-logs-rs-t rs sr_inv_rs_t "$T/base.env" vault_transit -e VAULT_ADDR=http://sr-inv-stub-rs:8000 "${TRANSIT[@]}"
start_py sr-inv-py-n sr-inv-logs-py-n py sr_inv_py   "$T/nokeys.env" env
start_rs sr-inv-rs-n sr-inv-logs-rs-n rs sr_inv_rs   "$T/nokeys.env" env

up=0
for i in $(seq 60); do
  if docker exec sr-inv-py python -c "import httpx
for h in ('sr-inv-py','sr-inv-rs','sr-inv-py-s','sr-inv-rs-s','sr-inv-py-t','sr-inv-rs-t','sr-inv-py-n','sr-inv-rs-n'): httpx.get('http://%s:8102/health'%h).raise_for_status()
for s in ('py','rs'): httpx.get('http://sr-inv-stub-%s:8000/health'%s).raise_for_status()" 2>/dev/null; then up=1; break; fi
  sleep 2
done
if [ $up != 1 ]; then
  for n in $NAMES; do echo "== $n"; docker logs --tail 15 $n 2>&1; done
  echo "FAILS: 1 (instances did not come up)"; exit 1
fi
docker exec sr-inv-rs $BIN --healthcheck && echo "rust --healthcheck: exit 0" >&2

# ---- loopback relays for /internal/vault/*
for c in sr-inv-py sr-inv-py-s sr-inv-py-t sr-inv-py-n; do docker exec -d $c python /parity/inventory_local.py; done
for c in sr-inv-rs sr-inv-rs-s sr-inv-rs-t sr-inv-rs-n; do docker exec -d $c /opt/py/bin/python3 /parity/inventory_local.py; done
[ "${UP_ONLY:-0}" = 1 ] && { echo "up; KEEP=1 to leave it running"; exit 0; }

docker exec -i sr-inv-py sh -c 'umask 077; cat > /home/appuser/keys.json' < "$T/keys.json"
set +e
ROUTES_OUT=$(docker run --rm -v "$REPO":/repo:ro $PYIMG python /repo/rust/parity/inventory_routes_diff.py 2>&1); RD=$?
echo "route diff: $ROUTES_OUT"
docker exec -e KEYS_FILE=/home/appuser/keys.json -e PARITY_FIELD_SECRET="$FIELD_SECRET" -e TCP_OPEN=sr-inv-tcp:2222 \
  -e VERBOSE="${VERBOSE:-}" -e ONLY="${ONLY:-}" -e PYTHONPATH=/app -w /app sr-inv-py python /parity/inventory_diff.py > "$T/out.txt" 2>&1
cat "$T/out.txt" | grep -v '^FAILS: '

# ---- console tools: python -m app.vaultctl / app.vault_rewrap vs inventory-service vaultctl / vault-rewrap.
# Same command, same stdin, on each side of a pair; stdout+stderr (normalised) and exit status compared.
CLI_FAILS=0 CLI_CHECKS=0
norm() { perl -pi -e 's/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/<uuid>/g; s/srk1-(\d+)-(\d+)-[a-z2-7]+-[a-z0-9]+/srk1-$1-$2-<share>/g; s/sr-inv-(py|rs)/sr-inv-XX/g; s/(python -m app\.vaultctl|inventory-service vaultctl)/<vaultctl>/g' "$1"; }
cli() { # label pair-suffix stdin-file tool args...
  local label=$1 sfx=$2 in=$3 tool=$4; shift 4
  local mod=vaultctl; [ "$tool" = vault-rewrap ] && mod=vault_rewrap
  docker exec -i -w /app -e IDENTITY_DB_NAME=sr_inv_id_py sr-inv-py$sfx python -m app.$mod "$@" < "$in" > "$T/cli-py" 2> "$T/cli-py.err"; local ea=$?
  docker exec -i -e IDENTITY_DB_NAME=sr_inv_id_rs sr-inv-rs$sfx $BIN $tool "$@" < "$in" > "$T/cli-rs" 2> "$T/cli-rs.err"; local eb=$?
  # stdout and stderr compared one by one: piped Python buffers stdout, so their interleaving is not the program's
  { cat "$T/cli-py"; echo "--- stderr"; cat "$T/cli-py.err"; } > "$T/cli-py.all"; mv "$T/cli-py.all" "$T/cli-py"
  { cat "$T/cli-rs"; echo "--- stderr"; cat "$T/cli-rs.err"; } > "$T/cli-rs.all"; mv "$T/cli-rs.all" "$T/cli-rs"
  norm "$T/cli-py"; norm "$T/cli-rs"
  CLI_CHECKS=$((CLI_CHECKS+1))
  if [ $ea = $eb ] && cmp -s "$T/cli-py" "$T/cli-rs"; then
    [ -n "${VERBOSE:-}" ] && echo "ok   cli $label (exit $ea)"
  else
    CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL cli $label: python exit $ea, rust exit $eb"; diff "$T/cli-py" "$T/cli-rs" | head -30
  fi
}
psql_both() { # sql (prints both sides' answers, compared)
  local a b
  a=$(docker exec stack-postgres-1 psql -U seyalrun -d sr_inv_py_s -tAc "$1"); b=$(docker exec stack-postgres-1 psql -U seyalrun -d sr_inv_rs_s -tAc "$1")
  CLI_CHECKS=$((CLI_CHECKS+1))
  if [ "$a" != "$b" ]; then CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL cli rows: $1"; echo " py: $a"; echo " rs: $b"; fi
}
if [ -z "${ONLY:-}" ]; then
  E="$T/empty"; : > "$E"
  docker exec sr-inv-py cat /home/appuser/inv-shares.txt > "$T/shares" 2>/dev/null || : > "$T/shares"
  sed -n 1p "$T/shares" > "$T/share1"; sed -n 2p "$T/shares" > "$T/share2"; printf 'garbage\n' > "$T/garbage"
  { sed -n 1p "$T/shares"; echo; } > "$T/share1-stop"
  cli "status (env, no sealed vault)" "" "$E" vaultctl status
  cli "unseal (env, no sealed vault)" "" "$E" vaultctl unseal
  cli "usage" "" "$E" vaultctl bogus
  cli "init bad option" "" "$E" vaultctl init --nope
  cli "init (env), no shares entered" "" "$E" vaultctl init --shares=3 --threshold=2
  cli "init again" "" "$E" vaultctl init
  cli "status (env, sealed vault exists)" "" "$E" vaultctl status
  cli "rewrap without confirmation" "" "$E" vault-rewrap
  cli "rewrap unknown flag" "" "$E" vault-rewrap --bogus
  cli "rewrap dry-run (env, unreadable rows)" "" "$E" vault-rewrap --dry-run
  cli "rewrap verify-only (env)" "" "$E" vault-rewrap --verify-only
  cli "forget sealed key (env, nothing under it)" "" "$E" vault-rewrap --forget-sealed-key
  cli "status (sealed, open)" -s "$E" vaultctl status
  cli "seal" -s "$E" vaultctl seal
  cli "status (sealed)" -s "$E" vaultctl status
  cli "rewrap while sealed" -s "$E" vault-rewrap --dry-run
  cli "unseal garbage" -s "$T/garbage" vaultctl unseal
  cli "unseal one share then stop" -s "$T/share1-stop" vaultctl unseal
  cli "unseal second share" -s "$T/share2" vaultctl unseal
  cli "forget sealed key (sealed active)" -s "$E" vault-rewrap --forget-sealed-key
  # an env-wrapped row in each sealed database (same row both sides), then move everything to sealed
  for d in sr_inv_py_s sr_inv_rs_s; do
    src=sr_inv_py; [ $d = sr_inv_rs_s ] && src=sr_inv_rs
    docker exec stack-postgres-1 sh -c "psql -U seyalrun -d $src -tAc \"COPY (SELECT '00000000-0000-4000-8000-0000000000e1', name, username, secret_type, secret_ciphertext, wrapped_dek, credential_scope, is_default, is_sudo, is_push_account, created_at, updated_at FROM za_credentials WHERE wrapped_dek LIKE 'kp1:env:%' ORDER BY username LIMIT 1) TO STDOUT\" | psql -U seyalrun -d $d -qc \"COPY za_credentials (id, name, username, secret_type, secret_ciphertext, wrapped_dek, credential_scope, is_default, is_sudo, is_push_account, created_at, updated_at) FROM STDIN\""
  done
  cli "rewrap dry-run (sealed)" -s "$E" vault-rewrap --dry-run
  cli "rewrap (sealed)" -s "$E" vault-rewrap --confirm-backup
  cli "rewrap verify-only (sealed)" -s "$E" vault-rewrap --verify-only
  psql_both "SELECT count(*), string_agg(DISTINCT split_part(wrapped_dek, ':', 2), ',') FROM za_credentials"
  psql_both "SELECT username, split_part(wrapped_dek, ':', 2), length(wrapped_dek) FROM za_credentials WHERE id = '00000000-0000-4000-8000-0000000000e1'"
  # ---- operator scripts: ops/seed_demo.py and ops/rotate_vault_key.py (fed to `python -` in the Python image, as
  # ops/seed-demo.sh and ops/rotate-vault-key.sh did) vs `inventory-service seed-demo | rotate-vault-key`.
  # stdout and exit status compared in full; of stderr the last line (a Python traceback is not the program's text).
  ops() { # label script.py rust-subcommand [docker exec options; @S@ becomes py / rs]
    local label=$1 script=$2 tool=$3; shift 3
    local pa=(-e PARITY_SIDE=py) ra=(-e PARITY_SIDE=rs) a   # never empty: bash 3.2 calls an empty array unbound
    for a in "$@"; do pa+=("${a//@S@/py}"); ra+=("${a//@S@/rs}"); done
    docker exec -i -w /app -e PYTHONPATH=/app -e DB_ENGINE=postgres -e IDENTITY_DB_NAME=sr_inv_id_py "${pa[@]}" sr-inv-py python - < "$REPO/ops/$script" > "$T/cli-py" 2> "$T/cli-py.err"; local ea=$?
    docker exec -i -e DB_ENGINE=postgres -e IDENTITY_DB_NAME=sr_inv_id_rs "${ra[@]}" sr-inv-rs $BIN $tool < /dev/null > "$T/cli-rs" 2> "$T/cli-rs.err"; local eb=$?
    for f in cli-py cli-rs; do
      { cat "$T/$f"; echo "--- stderr (last line)"; [ "${OPS_STDERR:-}" = skip ] || grep -v '^{' "$T/$f.err" | grep -v '^[[:space:]]*$' | tail -1 | sed 's/^__main__\.//'; } > "$T/$f.all"; mv "$T/$f.all" "$T/$f"; norm "$T/$f"
    done
    CLI_CHECKS=$((CLI_CHECKS+1))
    if [ $ea = $eb ] && cmp -s "$T/cli-py" "$T/cli-rs"; then
      [ -n "${VERBOSE:-}" ] && { echo "ok   ops $label (exit $ea)"; sed 's/^/       /' "$T/cli-rs"; }
    else
      CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL ops $label: python exit $ea, rust exit $eb"; diff "$T/cli-py" "$T/cli-rs" | head -30
    fi
    return 0
  }
  rows_both() { # label db-py db-rs sql
    local a b
    a=$(docker exec stack-postgres-1 psql -U seyalrun -d $2 -tAc "$4"); b=$(docker exec stack-postgres-1 psql -U seyalrun -d $3 -tAc "$4")
    CLI_CHECKS=$((CLI_CHECKS+1))
    if [ "$a" != "$b" ] || [ -z "$a" ]; then CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL ops rows $1"; echo " py: $a"; echo " rs: $b"
    elif [ -n "${VERBOSE:-}" ]; then echo "ok   ops rows $1"; echo "       $a" | head -12; fi
  }
  # seed-demo. The main pair's databases hold the rows the HTTP run left: the guard must refuse them, then FORCE.
  DEMO_ROWS="SELECT (SELECT string_agg(concat_ws('|', name, ip, port, os_type, host_type, gateway_order, enabled, is_production, coalesce(zone_id, 'NULL'), coalesce(zabbix_hostid, 'NULL')), ';' ORDER BY name) FROM za_hosts WHERE name LIKE 'demo-%'), (SELECT string_agg(concat_ws('|', name, username, secret_type, credential_scope, is_default, is_sudo, is_push_account, coalesce(template_id, 'NULL'), coalesce(strength_score::text, 'NULL'), length(secret_ciphertext), length(wrapped_dek), left(wrapped_dek, 4) = 'kp1:'), ';') FROM za_credentials WHERE name LIKE 'demo-%'), (SELECT count(*) FROM za_hosts), (SELECT count(*) FROM za_credentials)"
  stub() { local d=${3:-}; [ -n "$d" ] || d='{}'; docker exec sr-inv-stub-$1 python -c "import sys, urllib.request; print(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000' + sys.argv[1], data=sys.argv[2].encode())).read().decode())" "$2" "$d"; }
  ops "seed-demo refuses real data" seed_demo.py seed-demo
  for side in py rs; do stub $side /__reset >/dev/null; done
  ops "seed-demo forced" seed_demo.py seed-demo -e SEYALRUN_DEMO_FORCE=1
  rows_both "demo rows" sr_inv_py sr_inv_rs "$DEMO_ROWS"
  # the ten audit entries each side posted to identity (the stub recorded them): same bodies, same service token claims
  for side in py rs; do
    stub $side /__log | docker exec -i sr-inv-py python -c "
import json, re, sys
for e in json.load(sys.stdin):
    if e['path'] == '/api/v1/internal/audit':
        b = json.loads(e['body']); b['details']['occurred_at'] = re.sub(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}\+00:00$', '<ts>', b['details']['occurred_at'])
        print(e['method'], json.dumps(b, sort_keys=True), e['svc_claims'], e['ctype'])" > "$T/audit-$side" 2>&1
  done
  CLI_CHECKS=$((CLI_CHECKS+1))
  if [ "$(wc -l < "$T/audit-rs" | tr -d ' ')" = 10 ] && cmp -s "$T/audit-py" "$T/audit-rs"; then [ -n "${VERBOSE:-}" ] && { echo "ok   ops demo audit entries (10 posted, same on both sides)"; head -2 "$T/audit-rs" | sed 's/^/       /'; }
  else CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL ops demo audit entries"; diff "$T/audit-py" "$T/audit-rs" | head -10; fi
  ops "seed-demo forced again (replaces its rows)" seed_demo.py seed-demo -e SEYALRUN_DEMO_FORCE=1
  rows_both "demo rows after the second run" sr_inv_py sr_inv_rs "$DEMO_ROWS"
  # the credential each side wrote opens to the same plaintext under the Python vault
  for d in sr_inv_py sr_inv_rs; do
    CLI_CHECKS=$((CLI_CHECKS+1))
    P=$(docker exec stack-postgres-1 psql -U seyalrun -d $d -tAc "SELECT secret_ciphertext || ' ' || wrapped_dek FROM za_credentials WHERE name = 'demo-root-credential'" \
      | docker exec -i -w /app sr-inv-py python -c "import sys; from app.vault import decrypt_envelope; c, w = sys.stdin.read().split(); print(decrypt_envelope(c, w))" 2>/dev/null | tail -1)
    [ "$P" = '{"password": "SEYALRUN DEMO DATA - NOT REAL - not a real password"}' ] || { CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL ops demo credential in $d opens to: $P"; }
  done
  # identity refuses the audit write: both stop with exit 1 after seeding the rows (urllib raises; its traceback is not compared)
  for side in py rs; do stub $side /__ctl '{"audit_status": 500}' >/dev/null; done
  OPS_STDERR=skip ops "seed-demo, identity answers 500" seed_demo.py seed-demo -e SEYALRUN_DEMO_FORCE=1
  for side in py rs; do stub $side /__reset >/dev/null; done
  # rotate-vault-key: two fresh databases with the same rows in every shape, under an old key; identity rows too
  docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun -s seyalrun_inventory > /tmp/sr-inv-k-schema.sql"
  for d in $KDBS; do
    docker exec stack-postgres-1 psql -U seyalrun -d postgres -qc "DROP DATABASE IF EXISTS $d WITH (FORCE)" -c "CREATE DATABASE $d" >/dev/null
    docker exec stack-postgres-1 sh -c "psql -U seyalrun -d $d -q -v ON_ERROR_STOP=1 < /tmp/sr-inv-k-schema.sql >/dev/null"
  done
  docker exec stack-postgres-1 rm -f /tmp/sr-inv-k-schema.sql
  OLDPW=parity-old-vault-password OLDSALT=00112233445566778899aabbccddeeff NEWPW=parity-new-vault-password NEWSALT=ffeeddccbbaa99887766554433221100
  docker exec -i -w /app -e OLDPW=$OLDPW -e OLDSALT=$OLDSALT -e NEWPW=$NEWPW -e NEWSALT=$NEWSALT sr-inv-py python - > "$T/kfix.sql" <<'PY'
import base64, os
from libs.dbcore import derive_key, encrypt_secret
old = derive_key(os.environ["OLDPW"], os.environ["OLDSALT"]); new = derive_key(os.environ["NEWPW"], os.environ["NEWSALT"])
other = derive_key("some-third-password", "0123456789abcdef0123456789abcdef")
dek = os.urandom(32)
def cred(i, name, secret, wrapped):
    w = "NULL" if wrapped is None else f"'{wrapped}'"
    print(f"INSERT INTO za_credentials (id, name, username, secret_type, secret_ciphertext, wrapped_dek, credential_scope, is_default, is_sudo, is_push_account) "
          f"VALUES ('00000000-0000-4000-8000-0000000000{i}', '{name}', 'u', 'password', '{secret}', {w}, 'host', false, false, false);")
print("-- inventory")
cred("a1", "envelope-old", encrypt_secret("s3cret-a", dek), encrypt_secret(base64.b64encode(dek).decode(), old))
cred("a2", "single-old", encrypt_secret("s3cret-b", old), None)
cred("a3", "single-new", encrypt_secret("s3cret-c", new), None)
cred("a4", "envelope-new", encrypt_secret("s3cret-d", dek), encrypt_secret(base64.b64encode(dek).decode(), new))
cred("a5", "sealed", encrypt_secret("s3cret-e", dek), "kp1:sealed:AAAA")
cred("a6", "empty", "", None)
print(f"INSERT INTO za_log_backend_config (id, es_api_key) VALUES ('default', '{encrypt_secret('es-key', old)}');")
print("-- identity")
print(f"INSERT INTO za_mail_settings (provider, smtp_password, graph_client_secret) VALUES ('smtp', '{encrypt_secret('smtp-pw', old)}', '{encrypt_secret('graph-secret', new)}');")
print("-- neither")
cred("b1", "third-key", encrypt_secret("s3cret-x", other), None)
PY
  sed -n '/^-- inventory/,/^-- identity/p' "$T/kfix.sql" > "$T/kfix-inv.sql"; sed -n '/^-- identity/,/^-- neither/p' "$T/kfix.sql" > "$T/kfix-id.sql"; sed -n '/^-- neither/,$p' "$T/kfix.sql" > "$T/kfix-bad.sql"
  for side in py rs; do
    docker exec -i stack-postgres-1 psql -q -U seyalrun -d sr_inv_${side}_k -v ON_ERROR_STOP=1 < "$T/kfix-inv.sql" >/dev/null
    docker exec stack-postgres-1 psql -q -U seyalrun -d sr_inv_id_$side -c "DELETE FROM za_mail_settings" >/dev/null
    docker exec -i stack-postgres-1 psql -q -U seyalrun -d sr_inv_id_$side -v ON_ERROR_STOP=1 < "$T/kfix-id.sql" >/dev/null
  done
  KEYS=(-e INVENTORY_DB_NAME=sr_inv_@S@_k -e ZA_VAULT_PASSWORD=$NEWPW -e ZA_VAULT_SALT=$NEWSALT)
  OLD=(-e OLD_ZA_VAULT_PASSWORD=$OLDPW -e OLD_ZA_VAULT_SALT=$OLDSALT)
  KROWS="SELECT string_agg(concat_ws('|', name, length(secret_ciphertext), coalesce(length(wrapped_dek)::text, 'NULL')), ';' ORDER BY name) FROM za_credentials"
  docker exec stack-postgres-1 psql -U seyalrun -d sr_inv_py_k -tAc "SELECT id, secret_ciphertext, coalesce(wrapped_dek, '') FROM za_credentials ORDER BY id" > "$T/k-before"
  ops "rotate-vault-key without the old key" rotate_vault_key.py rotate-vault-key "${KEYS[@]}"
  ops "rotate-vault-key dry run" rotate_vault_key.py rotate-vault-key "${KEYS[@]}" "${OLD[@]}" -e DRY_RUN=true
  for side in py rs; do
    CLI_CHECKS=$((CLI_CHECKS+1))
    docker exec stack-postgres-1 psql -U seyalrun -d sr_inv_${side}_k -tAc "SELECT id, secret_ciphertext, coalesce(wrapped_dek, '') FROM za_credentials ORDER BY id" | cmp -s - "$T/k-before" || { CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL ops rotate dry run changed rows ($side)"; }
  done
  ops "rotate-vault-key" rotate_vault_key.py rotate-vault-key "${KEYS[@]}" "${OLD[@]}"
  rows_both "rotated credentials (shapes)" sr_inv_py_k sr_inv_rs_k "$KROWS"
  # which rows changed: the two under the old key (the envelope's ciphertext stays, its wrapped DEK moves), nothing else
  for side in py rs; do
    CLI_CHECKS=$((CLI_CHECKS+1))
    CH=$(docker exec stack-postgres-1 psql -U seyalrun -d sr_inv_${side}_k -tAc "SELECT id, secret_ciphertext, coalesce(wrapped_dek, '') FROM za_credentials ORDER BY id" | diff - "$T/k-before" | grep -c '^<' || true)
    SAMECT=$(docker exec stack-postgres-1 psql -U seyalrun -d sr_inv_${side}_k -tAc "SELECT secret_ciphertext FROM za_credentials WHERE name = 'envelope-old'")
    [ "$CH" = 2 ] && grep -qF "|$SAMECT|" "$T/k-before" || { CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL ops rotate ($side): $CH credential rows changed (want 2), or the envelope ciphertext moved"; }
  done
  ops "rotate-vault-key again (nothing left)" rotate_vault_key.py rotate-vault-key "${KEYS[@]}" "${OLD[@]}"
  # each side's tool reads what the other side wrote: everything must already be under the new key
  docker exec -i -w /app -e PYTHONPATH=/app -e DB_ENGINE=postgres -e IDENTITY_DB_NAME=sr_inv_id_rs -e INVENTORY_DB_NAME=sr_inv_rs_k -e ZA_VAULT_PASSWORD=$NEWPW -e ZA_VAULT_SALT=$NEWSALT "${OLD[@]}" sr-inv-py python - < "$REPO/ops/rotate_vault_key.py" > "$T/x-py" 2>/dev/null; XA=$?
  docker exec -i -e DB_ENGINE=postgres -e IDENTITY_DB_NAME=sr_inv_id_py -e INVENTORY_DB_NAME=sr_inv_py_k -e ZA_VAULT_PASSWORD=$NEWPW -e ZA_VAULT_SALT=$NEWSALT "${OLD[@]}" sr-inv-rs $BIN rotate-vault-key > "$T/x-rs" 2>/dev/null; XB=$?
  CLI_CHECKS=$((CLI_CHECKS+1))
  if [ $XA = 0 ] && [ $XB = 0 ] && cmp -s "$T/x-py" "$T/x-rs" && grep -q ': 0 value(s) moved' "$T/x-rs" && ! grep -qE ' (single|env)(,|$)' "$T/x-rs"; then
    [ -n "${VERBOSE:-}" ] && echo "ok   ops rotate cross-read (python on rust's rows, rust on python's rows)"
  else CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL ops rotate cross-read: python exit $XA, rust exit $XB"; diff "$T/x-py" "$T/x-rs" | head; fi
  for side in py rs; do docker exec -i stack-postgres-1 psql -q -U seyalrun -d sr_inv_${side}_k -v ON_ERROR_STOP=1 < "$T/kfix-bad.sql" >/dev/null; done
  ops "rotate-vault-key, a row under neither key" rotate_vault_key.py rotate-vault-key "${KEYS[@]}" "${OLD[@]}"
  echo "console tools: $CLI_CHECKS checks, $CLI_FAILS fails"
fi
for c in sr-inv-rs sr-inv-rs-s sr-inv-rs-t sr-inv-rs-n; do
  if docker logs $c 2>&1 | grep -q "panicked"; then echo "PANIC in $c:"; docker logs $c 2>&1 | grep -A3 panicked | head -20; CLI_FAILS=$((CLI_FAILS+1)); fi
done
N=$(tail -1 "$T/out.txt" | sed -n 's/^FAILS: //p'); N=${N:-1}
echo "SUMMARY: route diff exit $RD; HTTP FAILS: $N; console FAILS: $CLI_FAILS"
echo "FAILS: $((N + CLI_FAILS + (RD != 0)))"
[ $RD = 0 ] && [ "$N" = 0 ] && [ $CLI_FAILS = 0 ]
