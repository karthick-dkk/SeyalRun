#!/bin/bash
# Route diff: every route of the Python automation-service (its own route table, WebSockets included)
# must be served by the Rust port, and Rust must serve nothing more. Docker only; does not touch the
# stack (private network, no database: the Rust pool is lazy and no probe gets past authentication; the
# start-up seeding gives up on the missing database after ~90 s, then the port opens).
# Needs a debug binary in a volume:  ROUTES_VOL (default sr-automation-cache),
#   ROUTES_BIN (default /cache/target/debug/automation-service).
set -euo pipefail
export DOCKER_CONTEXT=${DOCKER_CONTEXT:-colima}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
VOL=${ROUTES_VOL:-sr-automation-cache}
BIN=${ROUTES_BIN:-/cache/target/debug/automation-service}
P=sr-automation-routes
cleanup() { docker rm -f $P-rs >/dev/null 2>&1 || true; docker network rm $P-net >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create $P-net >/dev/null
KEYS=$(docker run --rm -i stack-automation-service python - <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k = Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())).decode(),
      base64.b64encode(k.public_key().public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
)
PRIV=${KEYS% *}; PUB=${KEYS#* }
docker run -d --name $P-rs --network $P-net -v "$VOL":/cache:ro -e BIND=0.0.0.0:8105 -e LOG_PATH=/dev/null \
  -e DB_PASSWORD=routes-diff-not-used-0123456789 -e SERVICE_JWT_SECRET=routes-diff-not-used-0123456789abcdef \
  -e DB_HOST=127.0.0.1 -e DB_SSLMODE=disable -e REDIS_URL=redis://127.0.0.1:1/0 -e GATEWAY_SIGNING_PUB="$PUB" seyalrun-rust-dev "$BIN" >/dev/null
docker run --rm --name $P-probe --network $P-net -v "$HERE":/parity:ro -w /app \
  -v "$REPO/core/services/automation-service/app":/app/app:ro -v "$REPO/core/libs":/app/libs:ro \
  -v "$REPO/rust/crates/automation-service/src":/rs-src:ro -e RS_URL=http://$P-rs:8105 -e LOG_PATH=/dev/null -e PYTHONPATH=/app -e GATEWAY_PRIV="$PRIV" \
  -e DB_PASSWORD=routes-diff-not-used-0123456789 -e SERVICE_JWT_SECRET=routes-diff-not-used-0123456789abcdef \
  stack-automation-service sh -c 'for i in $(seq 240); do python -c "import httpx; httpx.get(\"http://'$P'-rs:8105/metrics\")" 2>/dev/null && break; sleep 1; done
    python /parity/automation_routes_diff.py' | tee "${ROUTES_OUT:-/dev/stderr}" | tail -1 | grep -q "FAILS: 0"
