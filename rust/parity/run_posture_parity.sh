#!/bin/bash
# Python vs Rust posture-service, Docker only. Needs the local stack's image (stack-posture-service, for the Python side,
# alembic and the diff script) on network stack_seyalrun_net, and a built debug binary in a volume, e.g.
#   docker run --rm -v "$PWD/rust":/rustsrc:ro -v sr-posture-cache:/cache -e CARGO_TARGET_DIR=/cache/target ... cargo build -p posture-service
# TARGET_VOL (default sr-posture-cache) is mounted at /cache; RS_BIN (default /cache/target/debug/posture-service) is the binary.
# PHASES="basic hosts ..." runs only those phases of posture_diff.py (+ rust/parity/posture_phase_<name>.py); the
# default runs all of them plus the route-coverage check (every Python route needs a compared case).
# Everything is disposable and named sr-pos-p-*: a Postgres with one migrated database per side (the sides never share
# rows), a canned-upstream stub per side (rust/parity/posture_stub.py: identity / inventory / automation / zabbix) that
# records what each service SENT, and the Python and Rust instances, which trust a throw-away gateway key so the diff
# can sign user identities. The run holds /tmp/sr-parity.lock (shared with the other services' parity runs).
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
TARGET_VOL=${TARGET_VOL:-sr-posture-cache}
RS_BIN=${RS_BIN:-/cache/target/debug/posture-service}
PHASES=${PHASES:-}
IMG=${IMG:-stack-posture-service}   # must hold the current Python source; override to use an overlay
T=$(mktemp -d)
until mkdir /tmp/sr-parity.lock 2>/dev/null; do sleep 5; done
cleanup() { docker rm -f $(docker ps -aq --filter "name=sr-pos-p-") >/dev/null 2>&1 || true; rm -rf "$T"; rmdir /tmp/sr-parity.lock 2>/dev/null || true; }
trap cleanup EXIT
docker rm -f $(docker ps -aq --filter "name=sr-pos-p-") >/dev/null 2>&1 || true
PW=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
docker run --rm -i --name sr-pos-p-keys "$IMG" python - > "$T/keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
for _ in range(2):
    k=Ed25519PrivateKey.generate()
    print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
    print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
[ "$(wc -l < "$T/keys")" -eq 4 ] || { echo "key generation failed" >&2; exit 1; }
PRIV=$(sed -n 1p "$T/keys"); PUB=$(sed -n 2p "$T/keys"); PSIGN=$(sed -n 3p "$T/keys"); PSIGNPUB=$(sed -n 4p "$T/keys")

docker run -d --name sr-pos-p-pg --network stack_seyalrun_net --tmpfs /var/lib/postgresql/data:size=1200m -e POSTGRES_PASSWORD="$PW" postgres:16-alpine >/dev/null
for i in $(seq 40); do docker exec sr-pos-p-pg pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
for s in py rs; do
  docker run -d --name sr-pos-p-stub-$s --network stack_seyalrun_net -v "$PWD/rust/parity":/parity:ro -v "$PWD/core/tests/fixtures/compliance":/fixtures:ro "$IMG" python -u /parity/posture_stub.py >/dev/null
done
BASE=(-e DB_ENGINE=postgres -e DB_HOST=sr-pos-p-pg -e DB_PORT=5432 -e DB_USER=postgres -e DB_PASSWORD="$PW" -e DB_SSLMODE=disable
      -e SERVICE_JWT_SECRET="$SECRET" -e POSTURE_SIGNING_KEY="$PSIGN" -e LOG_PATH=/dev/null -e POSTURE_POLL_INTERVAL_SECONDS=1
      -e POSTURE_ROLLOUT_TICK_SECONDS=1 -e POSTURE_DATA_DIR=/tmp/posture-data -e TZ=UTC
      # throw-away feed-bundle trust key for the scan phase's test bundles (harness only, never in compose/prod)
      -e POSTURE_FEED_TRUSTED_KEYS="parity:A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
      # nightly policy sweep at a fixed time so the first engine tick behaves the same on every run
      -e POSTURE_POLICY_CHECK_TIME=00:00)
up() { echo "-e AUTOMATION_SERVICE_URL=http://sr-pos-p-stub-$1:8000 -e INVENTORY_SERVICE_URL=http://sr-pos-p-stub-$1:8000 -e IDENTITY_SERVICE_URL=http://sr-pos-p-stub-$1:8000 -e ZABBIX_INTEGRATION_SERVICE_URL=http://sr-pos-p-stub-$1:8000"; }
# one database per side and per pair, migrated by the Python image's Alembic (it creates the database)
migrate() { docker run --rm --name "sr-pos-p-mig-$1" --network stack_seyalrun_net "${BASE[@]}" -e POSTURE_DB_NAME="$1" "$IMG" python -m alembic upgrade head >/dev/null 2>&1 || { echo "alembic failed for $1" >&2; exit 1; }; }
start_pair() { # suffix, extra -e args...
  local x=$1; shift
  migrate "posture_py$x"; migrate "posture_rs$x"
  docker run -d --name "sr-pos-p-py$x" --network stack_seyalrun_net "${BASE[@]}" -e POSTURE_DB_NAME="posture_py$x" $(up py) "$@" \
    -v "$PWD/rust/parity":/parity:ro -v "$PWD/core/tests/fixtures/compliance":/fixtures:ro "$IMG" python -m uvicorn app.main:app --host 0.0.0.0 --port 8108 --workers 1 >/dev/null
  docker run -d --name "sr-pos-p-rs$x" --network stack_seyalrun_net "${BASE[@]}" -e POSTURE_DB_NAME="posture_rs$x" $(up rs) "$@" \
    -v "$TARGET_VOL":/cache:ro seyalrun-rust-dev "$RS_BIN" >/dev/null
}
wait_pair() {
  for i in $(seq 60); do
    docker exec sr-pos-p-stub-py python -c "import urllib.request as u;[u.urlopen(f'http://sr-pos-p-{n}$1:8108/health').read() for n in ('py','rs')]" 2>/dev/null && return 0
    sleep 2
  done
  echo "pair $1 did not come up" >&2; docker logs "sr-pos-p-py$1" 2>&1 | tail -5 >&2; docker logs "sr-pos-p-rs$1" 2>&1 | tail -5 >&2; return 1
}
run_diff() { # suffix mode [extra -e ...]
  local x=$1 mode=$2; shift 2
  echo "== $mode ($x)" >&2
  docker exec -i -e PY_URL="http://sr-pos-p-py$x:8108" -e RS_URL="http://sr-pos-p-rs$x:8108" -e MODE="$mode" \
    -e STUB_PY=http://sr-pos-p-stub-py:8000 -e STUB_RS=http://sr-pos-p-stub-rs:8000 -e DB_PASSWORD="$PW" -e DB_HOST=sr-pos-p-pg \
    -e DB_PY="posture_py$x" -e DB_RS="posture_rs$x" -e GATEWAY_TEST_PRIV="$PRIV" -e SERVICE_JWT_SECRET="$SECRET" -e POSTURE_SIGNING_KEY="$PSIGN" \
    -e POSTURE_SIGNING_PUB="$PSIGNPUB" -e PHASES="$PHASES" -e ROUTES="$(cat "$T/routes.py")" -e PYTHONPATH=/app -w /app \
    "$@" "sr-pos-p-py$x" python /parity/posture_diff.py | tee "$T/out.$mode$x" >&2
  tail -1 "$T/out.$mode$x" | grep -q "FAILS: 0"
}
RC=0
GW=(-e GATEWAY_SIGNING_PUB="$PUB")
start_pair "" "${GW[@]}"
start_pair "-nk"
wait_pair ""; wait_pair "-nk"
# the Rust binary's own route table against the Python app's (dumped from the running Python service), same order
docker exec -w /app sr-pos-p-py python -c "
from app.main import app
for r in app.routes:
    m=sorted(getattr(r,'methods',None) or [])
    if r.path.startswith(('/api','/health','/metrics')) or r.path in ('/openapi.json','/docs','/docs/oauth2-redirect','/redoc'):
        for x in m: print(x, r.path)" > "$T/routes.py"
docker run --rm --name sr-pos-p-routes -v "$TARGET_VOL":/cache:ro seyalrun-rust-dev "$RS_BIN" --routes > "$T/routes.rs"
if diff -q <(sort "$T/routes.py") <(sort "$T/routes.rs") >/dev/null; then echo "PASS route table identical ($(wc -l < "$T/routes.py") routes)" >&2; else echo "FAIL route table differs" >&2; diff <(sort "$T/routes.py") <(sort "$T/routes.rs") >&2 || true; RC=1; fi
docker exec sr-pos-p-rs /bin/sh -c "$RS_BIN --healthcheck" && echo "rust --healthcheck: exit 0" >&2 || { echo "FAIL rust --healthcheck" >&2; RC=1; }
run_diff "" main || RC=1
[ -n "$PHASES" ] || run_diff -nk nokey || RC=1
echo "TOTAL CHECKS: $(cat "$T"/out.* | grep -c '^\(PASS\|FAIL\) ')  FAIL LINES: $(cat "$T"/out.* | grep -c '^FAIL ')  UNPORTED: $(cat "$T"/out.* | grep -c '^UNPORTED')  KNOWN-DIFF: $(cat "$T"/out.* | grep -c '^KNOWN-DIFF')"
echo "FAILS: $RC"
exit $RC
