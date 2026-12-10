#!/bin/bash
# Python vs Rust posture-service, Docker only. Needs the local stack's image (stack-posture-service, for the Python side,
# alembic and the diff script) on network stack_seyalrun_net, and a built debug binary in a volume:
#   docker run --rm -v "$PWD/rust":/w/rust -v sr-pos-target:/target -e CARGO_TARGET_DIR=/target -w /w/rust seyalrun-rust-dev cargo build -p posture-service
# (TARGET_VOL below, default sr-pos-target; use sr-cache if you build there). Everything is disposable and named sr-pos-*:
# a Postgres with one migrated database per side (the sides never share rows), a canned-upstream stub per side
# (rust/parity/posture_stub.py: identity / inventory / automation / zabbix) that records what each service SENT, and the
# Python and Rust instances, which trust a throw-away gateway key so the diff can sign user identities.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
TARGET_VOL=${TARGET_VOL:-sr-pos-target}
IMG=stack-posture-service
T=$(mktemp -d)
cleanup() { docker rm -f $(docker ps -aq --filter "name=sr-pos-") >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT
docker rm -f $(docker ps -aq --filter "name=sr-pos-") >/dev/null 2>&1 || true
PW=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
docker run --rm "$IMG" python - > "$T/keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
for _ in range(2):
    k=Ed25519PrivateKey.generate()
    print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
    print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/keys"); PUB=$(sed -n 2p "$T/keys"); PSIGN=$(sed -n 3p "$T/keys")

docker run -d --name sr-pos-pg --network stack_seyalrun_net -e POSTGRES_PASSWORD="$PW" postgres:16-alpine >/dev/null
for i in $(seq 40); do docker exec sr-pos-pg pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
for s in py rs; do
  docker run -d --name sr-pos-stub-$s --network stack_seyalrun_net -v "$PWD/rust/parity":/parity:ro "$IMG" python -u /parity/posture_stub.py >/dev/null
done
BASE=(-e DB_ENGINE=postgres -e DB_HOST=sr-pos-pg -e DB_PORT=5432 -e DB_USER=postgres -e DB_PASSWORD="$PW" -e DB_SSLMODE=disable
      -e SERVICE_JWT_SECRET="$SECRET" -e POSTURE_SIGNING_KEY="$PSIGN" -e LOG_PATH=/dev/null -e POSTURE_POLL_INTERVAL_SECONDS=1)
up() { echo "-e AUTOMATION_SERVICE_URL=http://sr-pos-stub-$1:8000 -e INVENTORY_SERVICE_URL=http://sr-pos-stub-$1:8000 -e IDENTITY_SERVICE_URL=http://sr-pos-stub-$1:8000 -e ZABBIX_INTEGRATION_SERVICE_URL=http://sr-pos-stub-$1:8000"; }
# one database per side and per pair, migrated by the Python image's Alembic (it creates the database)
migrate() { docker run --rm --network stack_seyalrun_net "${BASE[@]}" -e POSTURE_DB_NAME="$1" "$IMG" python -m alembic upgrade head >/dev/null 2>&1 || { echo "alembic failed for $1" >&2; exit 1; }; }
start_pair() { # suffix, extra -e args...
  local x=$1; shift
  migrate "posture_py$x"; migrate "posture_rs$x"
  docker run -d --name "sr-pos-py$x" --network stack_seyalrun_net "${BASE[@]}" -e POSTURE_DB_NAME="posture_py$x" $(up py) "$@" "$IMG" \
    python -m uvicorn app.main:app --host 0.0.0.0 --port 8108 --workers 1 >/dev/null
  docker run -d --name "sr-pos-rs$x" --network stack_seyalrun_net "${BASE[@]}" -e POSTURE_DB_NAME="posture_rs$x" $(up rs) "$@" \
    -v "$TARGET_VOL":/target seyalrun-rust-dev /target/debug/posture-service >/dev/null
}
wait_pair() {
  for i in $(seq 60); do
    docker exec sr-pos-stub-py python -c "import urllib.request as u;[u.urlopen(f'http://sr-pos-{n}$1:8108/health').read() for n in ('py','rs')]" 2>/dev/null && return 0
    sleep 2
  done
  echo "pair $1 did not come up" >&2; docker logs "sr-pos-py$1" 2>&1 | tail -5 >&2; docker logs "sr-pos-rs$1" 2>&1 | tail -5 >&2; return 1
}
run_diff() { # suffix mode [extra -e ...]
  local x=$1 mode=$2; shift 2
  echo "== $mode ($x)" >&2
  docker exec -i -e PY_URL="http://sr-pos-py$x:8108" -e RS_URL="http://sr-pos-rs$x:8108" -e MODE="$mode" \
    -e STUB_PY=http://sr-pos-stub-py:8000 -e STUB_RS=http://sr-pos-stub-rs:8000 -e DB_PASSWORD="$PW" -e DB_HOST=sr-pos-pg \
    -e DB_PY="posture_py$x" -e DB_RS="posture_rs$x" -e GATEWAY_TEST_PRIV="$PRIV" -e SERVICE_JWT_SECRET="$SECRET" -e POSTURE_SIGNING_KEY="$PSIGN" \
    -e RS_ROUTES_CMD="docker-not-available-here" "$@" sr-pos-py python - < rust/parity/posture_diff.py | tee "$T/out.$mode$x" >&2
  tail -1 "$T/out.$mode$x" | grep -q "FAILS: 0"
}
RC=0
GW=(-e GATEWAY_SIGNING_PUB="$PUB")
start_pair "" "${GW[@]}"
start_pair "-nk"
wait_pair ""; wait_pair "-nk"
# the Rust binary's own route table against the Python app's (dumped from the running Python service)
docker exec -w /app sr-pos-py python -c "
from app.main import app
for r in app.routes:
    m=sorted(getattr(r,'methods',None) or [])
    if r.path.startswith(('/api','/health','/metrics')):
        for x in m: print(x, r.path)" | sort > "$T/routes.py"
docker run --rm -v "$TARGET_VOL":/target seyalrun-rust-dev /target/debug/posture-service --routes | sort > "$T/routes.rs"
if diff -q "$T/routes.py" "$T/routes.rs" >/dev/null; then echo "PASS route table identical ($(wc -l < "$T/routes.py") routes)" >&2; else echo "FAIL route table differs" >&2; diff "$T/routes.py" "$T/routes.rs" >&2 || true; RC=1; fi
docker exec sr-pos-rs /target/debug/posture-service --healthcheck && echo "rust --healthcheck: exit 0" >&2 || { echo "FAIL rust --healthcheck" >&2; RC=1; }
run_diff "" main || RC=1
run_diff -nk nokey || RC=1
echo "TOTAL CHECKS: $(cat "$T"/out.* | grep -c '^\(PASS\|FAIL\)')  FAIL LINES: $(cat "$T"/out.* | grep -c '^FAIL')  UNPORTED: $(cat "$T"/out.* | grep -c '^UNPORTED')"
echo "FAILS: $RC"
exit $RC
