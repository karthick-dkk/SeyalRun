#!/bin/bash
# Python vs Rust recording-service on one Postgres, Docker only. Needs a running local stack
# (stack-recording-service-1, stack-postgres-1 on network stack_seyalrun_net; see docs/local stack testing)
# and a built debug binary in the sr-cache volume (cargo build -p recording-service in seyalrun-rust-dev).
# A second pair of services trusts a throw-away gateway key so the script can sign user identities.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
T=$(mktemp -d); trap 'docker rm -f sr-py2 sr-rs2 >/dev/null 2>&1; rm -rf "$T"' EXIT
docker inspect stack-recording-service-1 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET|TERMINAL_DB_NAME|IDENTITY_SERVICE_URL|TERMINAL_SERVICE_URL|INVENTORY_SERVICE_URL)" > "$T/base.env"
docker exec -i stack-recording-service-1 python - > "$T/gw.keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k=Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/gw.keys"); PUB=$(sed -n 2p "$T/gw.keys")
docker rm -f sr-py2 sr-rs2 >/dev/null 2>&1 || true
docker run -d --name sr-py2 --network stack_seyalrun_net --env-file "$T/base.env" -e GATEWAY_SIGNING_PUB="$PUB" -e TERMINAL_SIGNING_PUB="$PUB" -e AUTOMATION_SIGNING_PUB="$PUB" stack-recording-service >/dev/null
docker run -d --name sr-rs2 --network stack_seyalrun_net --env-file "$T/base.env" -e GATEWAY_SIGNING_PUB="$PUB" -e TERMINAL_SIGNING_PUB="$PUB" -e AUTOMATION_SIGNING_PUB="$PUB" -e BIND=0.0.0.0:8204 \
  -v sr-cache:/cache seyalrun-rust-dev /cache/target/debug/recording-service >/dev/null
for i in $(seq 30); do docker exec stack-recording-service-1 python -c "import httpx;httpx.get('http://sr-py2:8104/health').raise_for_status();httpx.get('http://sr-rs2:8204/health').raise_for_status()" 2>/dev/null && break; sleep 2; done
docker exec -i -e PY_URL=http://sr-py2:8104 -e RS_URL=http://sr-rs2:8204 -e GATEWAY_TEST_PRIV="$PRIV" -e CALLER_TEST_PRIV="$PRIV" stack-recording-service-1 python - < rust/parity/recording_diff.py | tee /dev/stderr | tail -1 | grep -q "FAILS: 0"
