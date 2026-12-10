#!/bin/bash
# Python vs Rust identity-service on one (cloned) Postgres database, Docker only.
# Needs the local stack (stack-identity-service-1, stack-postgres-1 on stack_seyalrun_net) and a built
# debug binary in volume sr-identity-cache (rust/parity/../ build: cargo build -p identity-service in
# seyalrun-rust-dev with CARGO_TARGET_DIR=/cache/target). Sets up: a cloned database sr_identity_parity${SUF//-/_},
# its own Redis (sr-identity-redis$SUF), a recording stub for every outbound call + SMTP sink
# (sr-identity-stub$SUF), the Python service (sr-identity-py$SUF) and the Rust one (sr-identity-rs$SUF) trusting a
# throw-away gateway key, then runs rust/parity/identity_diff.py inside the Python container.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
SUF=${PARITY_SUFFIX:-}
NET=stack_seyalrun_net
T=$(mktemp -d)
cleanup() { docker rm -f sr-identity-py$SUF sr-identity-rs$SUF sr-identity-stub$SUF sr-identity-redis$SUF >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT
cleanup; mkdir -p "$T"; trap cleanup EXIT
docker inspect stack-identity-service-1 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E '^[A-Z_]+=' | grep -vE '^(PATH|LANG|GPG_KEY|PYTHON_VERSION|PYTHON_SHA256|REDIS_URL|GATEWAY_SIGNING_PUB|IDENTITY_DB_NAME|INVENTORY_SERVICE_URL|AUTOMATION_SERVICE_URL|TERMINAL_SERVICE_URL|ZABBIX_API_URL|ZABBIX_API_TOKEN|JUMPSERVER_API_URL|KMS_PROVIDER|LOG_PATH|FRONTEND_ORIGIN)=' > "$T/base.env"
docker exec -i stack-identity-service-1 python - > "$T/gw.keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k=Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/gw.keys"); PUB=$(sed -n 2p "$T/gw.keys")
# cloned database (the live stack's identity DB is never written)
docker exec stack-postgres-1 psql -q -U seyalrun -d postgres -c "DROP DATABASE IF EXISTS sr_identity_parity${SUF//-/_}" -c "CREATE DATABASE sr_identity_parity${SUF//-/_}" >/dev/null
docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun seyalrun_identity | psql -q -U seyalrun -d sr_identity_parity${SUF//-/_}" >/dev/null 2>&1
docker run -d --name sr-identity-redis$SUF --network $NET redis:7-alpine redis-server --requirepass parity >/dev/null
docker run -d --name sr-identity-stub$SUF --network $NET -v "$PWD/rust/parity":/parity:ro stack-identity-service python /parity/identity_stub.py >/dev/null
COMMON=(--env-file "$T/base.env" -e IDENTITY_DB_NAME=sr_identity_parity${SUF//-/_} -e REDIS_URL=redis://:parity@sr-identity-redis$SUF:6379/0
  -e GATEWAY_SIGNING_PUB="$PUB" -e KMS_PROVIDER=env -e LOG_PATH=/tmp/identity.jsonl -e FRONTEND_ORIGIN=https://parity.example
  -e INVENTORY_SERVICE_URL=http://sr-identity-stub$SUF:9000 -e AUTOMATION_SERVICE_URL=http://sr-identity-stub$SUF:9000
  -e TERMINAL_SERVICE_URL=http://sr-identity-stub$SUF:9000 -e JUMPSERVER_API_URL=http://sr-identity-stub$SUF:9000
  -e ZABBIX_API_URL=http://sr-identity-stub$SUF:9000 -e ZABBIX_API_TOKEN=stub-token -e ZABBIX_MODULE_SECRET=parity-module-secret)
docker run -d --name sr-identity-py$SUF --network $NET "${COMMON[@]}" -v "$PWD/rust/parity":/parity:ro stack-identity-service >/dev/null
docker run -d --name sr-identity-rs$SUF --network $NET "${COMMON[@]}" -e BIND=0.0.0.0:8201 -v ${BIN_VOLUME:-sr-identity-cache}:/cache seyalrun-rust-dev /cache/target/debug/identity-service >/dev/null
for i in $(seq 40); do
  docker exec sr-identity-py$SUF python -c "import httpx;httpx.get('http://sr-identity-py$SUF:8101/health').raise_for_status();httpx.get('http://sr-identity-rs$SUF:8201/health').raise_for_status()" 2>/dev/null && break; sleep 2
done
docker exec -i -e PY_URL=http://sr-identity-py$SUF:8101 -e RS_URL=http://sr-identity-rs$SUF:8201 -e GATEWAY_TEST_PRIV="$PRIV" \
  -e STUB_URL=http://sr-identity-stub$SUF:9000 -e PYTHONPATH=/parity:/app \
  -e SECTIONS="${SECTIONS:-routes,auth,users,internal,authz,settings,misc}" -e VERBOSE="${VERBOSE:-}" -e PARITY_PRIV="$PRIV" sr-identity-py$SUF python /parity/identity_diff.py 2>&1 | tee "$T/out.txt" | grep -vE '^(PASS|\{"ts")' || true
tail -3 "$T/out.txt"
grep -q "^FAILS: 0$" "$T/out.txt"
