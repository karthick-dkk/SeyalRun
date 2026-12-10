#!/bin/bash
# Python vs Rust inventory-service on one scratch Postgres database, Docker only.
#
# Needs the running local stack (stack-postgres-1 and the image stack-inventory-service on network
# stack_seyalrun_net) and a debug binary built into a volume (the volume and CARGO_TARGET_DIR are yours to choose):
#   docker run --rm -v "$PWD/rust":/rustsrc:ro -v sr-inv-cache:/cache -w /rustsrc -e CARGO_TARGET_DIR=/cache/target \
#       seyalrun-rust-dev cargo build -p inventory-service        (or: BUILD=1 to let this script do it in a private copy)
#
# What it starts (all named sr-inv-*, removed at the end; nothing else is touched):
#   database sr_inv_parity in stack-postgres-1 (schema copied from the stack's inventory DB, no data)
#   sr-inv-stub-py / sr-inv-stub-rs   stand-ins for identity, automation, Zabbix, Elasticsearch, S3, Vault Transit (one per side)
#   sr-inv-py / sr-inv-rs             KMS_PROVIDER=env pair (the main run)
#   sr-inv-py-s / sr-inv-rs-s         KMS_PROVIDER=sealed pair (sealed vault, loopback console routes)
#   sr-inv-py-t / sr-inv-rs-t         KMS_PROVIDER=vault_transit pair (against the stub)
# Both sides trust a throw-away gateway key and throw-away per-service signing keys, so the harness can sign
# user identities and caller tokens. Prints FAILS: N on the last line; exit status 1 when N > 0.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
REPO=$PWD
NET=stack_seyalrun_net
DB=sr_inv_parity
PYIMG=stack-inventory-service
DEVIMG=seyalrun-rust-dev
CACHE=${CACHE_VOL:-sr-inv-cache}
BIN=/cache/target/debug/inventory-service
T=$(mktemp -d)
NAMES="sr-inv-py sr-inv-rs sr-inv-py-s sr-inv-rs-s sr-inv-py-t sr-inv-rs-t sr-inv-stub-py sr-inv-stub-rs sr-inv-tcp"
VOLS="sr-inv-logs-py sr-inv-logs-rs sr-inv-logs-py-s sr-inv-logs-rs-s sr-inv-logs-py-t sr-inv-logs-rs-t"
cleanup() {
  [ "${KEEP:-0}" = 1 ] && return 0
  docker rm -f $NAMES >/dev/null 2>&1 || true
  docker volume rm $VOLS >/dev/null 2>&1 || true
  docker exec stack-postgres-1 psql -U seyalrun -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$T"
}
trap cleanup EXIT
docker rm -f $NAMES >/dev/null 2>&1 || true
docker volume rm $VOLS >/dev/null 2>&1 || true

if [ "${BUILD:-0}" = 1 ]; then
  docker run --rm -v "$REPO/rust":/rustsrc:ro -v sr-inv-work:/w -v "$CACHE":/cache -v sr-inv-cargo:/opt/cargo/registry \
    -v sr-inv-cargo-git:/opt/cargo/git -e CARGO_TARGET_DIR=/cache/target $DEVIMG bash -c \
    'mkdir -p /w/rust && cd /rustsrc && tar cf - --exclude=target --exclude=parity . | tar xf - -C /w/rust && cd /w/rust &&
     for d in crates/*; do [ -f $d/Cargo.toml ] || rm -rf $d; done &&
     rm -rf crates/api-gateway crates/mcp-server crates/metrics-service crates/recording-service crates/zabbix-integration-service &&
     cargo build -p inventory-service 2>&1 | tail -3'
fi

# ---- scratch database: the stack's schema, no data
docker exec stack-postgres-1 psql -U seyalrun -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" -c "CREATE DATABASE $DB" >/dev/null
docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun -s seyalrun_inventory | psql -U seyalrun -d $DB -q -v ON_ERROR_STOP=1 >/dev/null"
docker exec stack-postgres-1 psql -U seyalrun -d $DB -qc "INSERT INTO alembic_version SELECT * FROM dblink('dbname=seyalrun_inventory','select version_num from alembic_version') AS t(v text)" >/dev/null 2>&1 || true

SRC=stack-inventory-service-1
docker inspect "$SRC" --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET|JWT_SECRET|JWT_ALGORITHM|ZA_VAULT_|VAULT_FIELD_SECRET|WEAK_CREDENTIAL_THRESHOLD|ROTATION_DEFAULT_DAYS)" > "$T/base.env"
echo "INVENTORY_DB_NAME=$DB" >> "$T/base.env"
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
python_get() { docker run --rm -i $PYIMG python -c "import json,sys; d=json.load(sys.stdin); print(d['$1']['$2'])" < "$T/keys.json"; }
{
  echo "GATEWAY_SIGNING_PUB=$(python_get GATEWAY pub)"
  for n in AUTOMATION TERMINAL POSTURE ZABBIX IDENTITY; do echo "${n}_SIGNING_PUB=$(python_get $n pub)"; done
  echo "INVENTORY_SIGNING_KEY=$(python_get INVENTORY priv)"
} >> "$T/base.env"

# ---- stubs (one per side) and a TCP listener for the reachability tests
for s in py rs; do
  docker run -d --name sr-inv-stub-$s --network $NET -v "$REPO/rust/parity":/parity:ro $PYIMG python -u /parity/inventory_stub.py >/dev/null
done
docker run -d --name sr-inv-tcp --network $NET -v "$REPO/rust/parity":/parity:ro $PYIMG python -u -c "
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self): pass
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(('0.0.0.0', 2222), H).serve_forever()" >/dev/null

# ---- instances: <suffix> <kms provider> <side>
start_py() { # name vol stub kms extra...
  local name=$1 vol=$2 stub=$3 kms=$4; shift 4
  docker volume create $vol >/dev/null
  docker run -d --name $name --network $NET --env-file "$T/base.env" --tmpfs /tmp:mode=1777 -v $vol:/var/log/seyalrun \
    -e KMS_PROVIDER=$kms -e DB_SSLMODE=disable -e IDENTITY_SERVICE_URL=http://sr-inv-stub-$stub:8000 \
    -e AUTOMATION_SERVICE_URL=http://sr-inv-stub-$stub:8000 -e ZABBIX_API_URL= -e ZABBIX_API_TOKEN= "$@" $PYIMG >/dev/null
}
start_rs() {
  local name=$1 vol=$2 stub=$3 kms=$4; shift 4
  docker volume create $vol >/dev/null
  docker run -d --name $name --network $NET --env-file "$T/base.env" -v $vol:/var/log/seyalrun -v "$CACHE":/cache \
    -e KMS_PROVIDER=$kms -e DB_SSLMODE=disable -e IDENTITY_SERVICE_URL=http://sr-inv-stub-$stub:8000 \
    -e AUTOMATION_SERVICE_URL=http://sr-inv-stub-$stub:8000 -e ZABBIX_API_URL= -e ZABBIX_API_TOKEN= -e BIND=0.0.0.0:8102 \
    -e LOG_PATH=/var/log/seyalrun/inventory-service.jsonl "$@" $DEVIMG $BIN >/dev/null
}
TRANSIT="-e VAULT_ADDR=http://sr-inv-stub-%s:8000 -e VAULT_TOKEN=stub-token"
start_py sr-inv-py   sr-inv-logs-py   py env
start_rs sr-inv-rs   sr-inv-logs-rs   rs env
start_py sr-inv-py-s sr-inv-logs-py-s py sealed
start_rs sr-inv-rs-s sr-inv-logs-rs-s rs sealed
start_py sr-inv-py-t sr-inv-logs-py-t py vault_transit -e VAULT_ADDR=http://sr-inv-stub-py:8000 -e VAULT_TOKEN=stub-token -e VAULT_TRANSIT_MOUNT=v1/transit_unused
start_rs sr-inv-rs-t sr-inv-logs-rs-t rs vault_transit -e VAULT_ADDR=http://sr-inv-stub-rs:8000 -e VAULT_TOKEN=stub-token -e VAULT_TRANSIT_MOUNT=v1/transit_unused

for i in $(seq 40); do
  if docker exec sr-inv-py python -c "import httpx
for h in ('sr-inv-py','sr-inv-rs','sr-inv-py-s','sr-inv-rs-s','sr-inv-py-t','sr-inv-rs-t'): httpx.get('http://%s:8102/health'%h).raise_for_status()
for s in ('py','rs'): httpx.get('http://sr-inv-stub-%s:8000/health'%s).raise_for_status()" 2>/dev/null; then break; fi
  sleep 2
done
docker exec sr-inv-rs $BIN --healthcheck && echo "rust --healthcheck: exit 0" >&2
docker cp "$T/keys.json" sr-inv-py:/home/appuser/keys.json
[ "${UP_ONLY:-0}" = 1 ] && { echo "up; KEEP=1 to leave it running"; exit 0; }

docker cp "$REPO/rust/parity/inventory_diff.py" sr-inv-py:/home/appuser/inventory_diff.py
docker cp "$REPO/rust/parity/inventory_local.py" sr-inv-py:/home/appuser/inventory_local.py
docker cp "$REPO/rust/parity/inventory_local.py" sr-inv-rs:/home/appuser/inventory_local.py
docker cp "$T/keys.json" sr-inv-py:/home/appuser/keys.json
docker exec -e PY_URL=http://sr-inv-py:8102 -e RS_URL=http://sr-inv-rs:8102 \
  -e PYS_URL=http://sr-inv-py-s:8102 -e RSS_URL=http://sr-inv-rs-s:8102 \
  -e PYT_URL=http://sr-inv-py-t:8102 -e RST_URL=http://sr-inv-rs-t:8102 \
  -e STUB_PY=http://sr-inv-stub-py:8000 -e STUB_RS=http://sr-inv-stub-rs:8000 \
  -e TCP_OPEN=sr-inv-tcp:2222 -e KEYS_FILE=/home/appuser/keys.json -e SEYALRUN_REPO_MARK=1 \
  sr-inv-py python /home/appuser/inventory_diff.py | tee /dev/stderr | tail -1 | grep -q "FAILS: 0"
