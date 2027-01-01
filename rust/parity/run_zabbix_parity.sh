#!/bin/bash
# Python vs Rust zabbix-integration-service on one Postgres and one Redis, Docker only. Needs the running local stack
# (stack-zabbix-integration-service-1, stack-postgres-1 on network stack_seyalrun_net) and a built debug
# binary in the sr-cache volume:
#   docker run --rm -v "$PWD":/repo -v sr-cache:/cache -w /repo/rust seyalrun-rust-dev cargo build -p zabbix-integration-service
# Starts (all named sr-zbx-*, removed at the end): a stub for identity/inventory/automation/Zabbix per side, the Python
# instance (same image as the stack's) and the Rust one, plus a second pair with an IP allowlist and a rate limit of 3.
# Redis is a private sr-zbx-redis container. Both sides trust a throw-away gateway key, so the script can sign user identities. Redis db 5/6 (pair A) and 7/8
# (pair B) keep the sides apart; the bindings table is shared, so the phases run one after the other.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
IMG=${IMG:-stack-zabbix-integration-service}   # must hold the current Python source; override to use an overlay
CACHE=${CACHE_VOL:-sr-cache}
T=$(mktemp -d)
TMPDIR_REPO=rust/parity/.zbx-tmp
cleanup() {
  docker rm -f sr-zbx-py sr-zbx-rs sr-zbx-py-b sr-zbx-rs-b sr-zbx-stub-py sr-zbx-stub-rs sr-zbx-redis >/dev/null 2>&1 || true
  rm -rf "$T" "$TMPDIR_REPO"
}
trap cleanup EXIT
docker rm -f sr-zbx-py sr-zbx-rs sr-zbx-py-b sr-zbx-rs-b sr-zbx-stub-py sr-zbx-stub-rs sr-zbx-redis >/dev/null 2>&1 || true
mkdir -p "$TMPDIR_REPO"
SRC=stack-zabbix-integration-service-1
docker inspect "$SRC" --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET|AUTOMATION_DB_NAME|ZABBIX_SIGNING_KEY|ZABBIX_WEBHOOK_HMAC_SECRET|JOB_EXEC_TIMEOUT_SECONDS|LOG_LEVEL)" > "$T/base.env"
chmod 600 "$T/base.env"
docker exec -i "$SRC" python - > "$T/gw.keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k=Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/gw.keys"); PUB=$(sed -n 2p "$T/gw.keys")
# Redis: a throw-away one of our own (the stack's is not touched, and its AOF may be in any state).
# It requires a password (throw-away, never printed), as the stack's does, so the Rust client's AUTH path is exercised.
RPW=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
docker run -d --name sr-zbx-redis --network stack_seyalrun_net redis:7-alpine redis-server --save "" --appendonly no --requirepass "$RPW" >/dev/null
# one env file per instance: its own redis db, ZABBIX_API_URL/TOKEN unset (the stub's integration settings decide)
mkenv() { { cat "$T/base.env"; echo "REDIS_URL=redis://:$RPW@sr-zbx-redis:6379/$1"; } > "$T/$2.env"; }
mkenv 5 py; mkenv 6 rs; mkenv 7 pyb; mkenv 8 rsb
for s in py rs; do
  cat > "$TMPDIR_REPO/services-$s.json" <<JSON
{"services":[
 {"name":"stub-json","health_url":"http://sr-zbx-stub-$s:8000/health","metrics_url":"http://sr-zbx-stub-$s:8000/metrics","log_path":null},
 {"name":"stub-text","health_url":"http://sr-zbx-stub-$s:8000/plain","metrics_url":null,"log_path":null},
 {"name":"stub-500","health_url":"http://sr-zbx-stub-$s:8000/err500","metrics_url":"http://sr-zbx-stub-$s:8000/nope","log_path":null},
 {"name":"gone","health_url":"http://sr-zbx-nonexistent:1/health","metrics_url":"http://sr-zbx-nonexistent:1/metrics","log_path":null}
]}
JSON
done
for s in py rs; do
  docker run -d --name sr-zbx-stub-$s --network stack_seyalrun_net -e STUB_SELF_URL=http://sr-zbx-stub-$s:8000 \
    -v "$PWD/rust/parity":/parity:ro "$IMG" python -u /parity/zabbix_stub.py >/dev/null
done
UP="-e GATEWAY_SIGNING_PUB=$PUB -e LOG_PATH=/dev/null"
upstream() { echo "-e AUTOMATION_SERVICE_URL=http://sr-zbx-stub-$1:8000 -e INVENTORY_SERVICE_URL=http://sr-zbx-stub-$1:8000 -e IDENTITY_SERVICE_URL=http://sr-zbx-stub-$1:8000"; }
B="-e ZABBIX_WEBHOOK_IP_ALLOWLIST=10.0.0.1,10.0.0.2 -e WEBHOOK_RATE_LIMIT_PER_MINUTE=3"
# Python pair: services.json of the stub, mounted over the image's
docker run -d --name sr-zbx-py --network stack_seyalrun_net --env-file "$T/py.env" $UP $(upstream py) \
  -v "$PWD/$TMPDIR_REPO/services-py.json":/app/monitoring/services.json:ro "$IMG" >/dev/null
docker run -d --name sr-zbx-py-b --network stack_seyalrun_net --env-file "$T/pyb.env" $UP $B $(upstream py) \
  -v "$PWD/$TMPDIR_REPO/services-py.json":/app/monitoring/services.json:ro "$IMG" >/dev/null
docker run -d --name sr-zbx-rs --network stack_seyalrun_net --env-file "$T/rs.env" $UP $(upstream rs) -e BIND=0.0.0.0:8106 \
  -e MONITORING_SERVICES_JSON=/mon/services.json -v "$PWD/$TMPDIR_REPO/services-rs.json":/mon/services.json:ro \
  -v "$CACHE":/cache seyalrun-rust-dev /cache/target/debug/zabbix-integration-service >/dev/null
docker run -d --name sr-zbx-rs-b --network stack_seyalrun_net --env-file "$T/rsb.env" $UP $B $(upstream rs) -e BIND=0.0.0.0:8106 \
  -e MONITORING_SERVICES_JSON=/mon/services.json -v "$PWD/$TMPDIR_REPO/services-rs.json":/mon/services.json:ro \
  -v "$CACHE":/cache seyalrun-rust-dev /cache/target/debug/zabbix-integration-service >/dev/null
for i in $(seq 40); do
  docker exec sr-zbx-py python -c "import httpx
for h in ('sr-zbx-py','sr-zbx-py-b','sr-zbx-rs','sr-zbx-rs-b'): httpx.get('http://%s:8106/health'%h).raise_for_status()
for s in ('py','rs'): httpx.get('http://sr-zbx-stub-%s:8000/health'%s).raise_for_status()" 2>/dev/null && break
  sleep 2
done
docker exec sr-zbx-rs /cache/target/debug/zabbix-integration-service --healthcheck && echo "rust --healthcheck: exit 0" >&2
docker exec -i -e PY_URL=http://sr-zbx-py:8106 -e RS_URL=http://sr-zbx-rs:8106 -e PYB_URL=http://sr-zbx-py-b:8106 -e RSB_URL=http://sr-zbx-rs-b:8106 \
  -e STUB_PY=http://sr-zbx-stub-py:8000 -e STUB_RS=http://sr-zbx-stub-rs:8000 -e GATEWAY_TEST_PRIV="$PRIV" \
  sr-zbx-py python - < rust/parity/zabbix_diff.py | tee /dev/stderr | tail -1 | grep -q "FAILS: 0"
