#!/bin/bash
# Python vs Rust metrics-service, Docker only. Needs the local stack (stack-metrics-service-1 on network
# stack_seyalrun_net; see docs/local stack testing) and a built debug binary in the sr-cache volume:
#   docker run --rm -v "$PWD":/repo -v sr-cache:/cache -w /repo/rust seyalrun-rust-dev cargo build -p metrics-service
# Everything else is disposable and named sr-met-*: a Postgres seeded with the four databases and the
# v_metrics_* views (rust/parity/metrics_seed.py), and Python/Rust instance pairs that trust a throw-away
# gateway key, so the script can sign user identities. The stack's own containers and data are not touched.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
STACK=stack-metrics-service-1
T=$(mktemp -d)
cleanup() { docker rm -f $(docker ps -aq --filter "name=sr-met-") >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT
cleanup_names() { docker ps -a --format '{{.Names}}' | grep '^sr-met-' || true; }
for n in $(cleanup_names); do docker rm -f "$n" >/dev/null; done

# only the one non-secret value the stack's instance shares with the pairs: nothing is copied but the
# HS256 secret, which stays in a file in $T (never printed)
docker inspect "$STACK" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E "^SERVICE_JWT_SECRET=" > "$T/svc.env"
# the stack's own settings for the read-only "real" pair (kept in a file, never printed)
docker inspect "$STACK" --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET=|[A-Z]+_DB_NAME=|WEAK_CREDENTIAL_THRESHOLD=)" > "$T/real.env"
set -a; . "$T/svc.env"; set +a
PW=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)

docker exec -i "$STACK" python - > "$T/gw.keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k=Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/gw.keys"); PUB=$(sed -n 2p "$T/gw.keys")

docker run -d --name sr-met-pg --network stack_seyalrun_net -e POSTGRES_PASSWORD="$PW" postgres:16-alpine >/dev/null
for i in $(seq 40); do docker exec sr-met-pg pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
docker exec -i -e SEED_HOST=sr-met-pg -e SEED_PASSWORD="$PW" "$STACK" python - < rust/parity/metrics_seed.py

# base env of a pair; extra -e flags choose the variant
start_pair() { # name suffix, extra docker -e args...
  local s=$1; shift
  docker run -d --name "sr-met-py$s" --network stack_seyalrun_net -e DB_ENGINE=postgres -e DB_HOST=sr-met-pg -e DB_PORT=5432 \
    -e DB_USER=postgres -e DB_PASSWORD="$PW" -e DB_SSLMODE=disable -e SERVICE_JWT_SECRET="$SERVICE_JWT_SECRET" "$@" stack-metrics-service >/dev/null
  docker run -d --name "sr-met-rs$s" --network stack_seyalrun_net -e DB_ENGINE=postgres -e DB_HOST=sr-met-pg -e DB_PORT=5432 \
    -e DB_USER=postgres -e DB_PASSWORD="$PW" -e DB_SSLMODE=disable -e SERVICE_JWT_SECRET="$SERVICE_JWT_SECRET" "$@" \
    -v sr-cache:/cache seyalrun-rust-dev /cache/target/debug/metrics-service >/dev/null
}
wait_pair() {
  local s=$1
  for i in $(seq 60); do
    docker exec "$STACK" python -c "import httpx;[httpx.get(f'http://sr-met-{n}$s:8107/health').raise_for_status() for n in ('py','rs')]" 2>/dev/null && return 0
    sleep 2
  done
  echo "pair $s did not come up" >&2; docker logs "sr-met-py$s" 2>&1 | tail -5 >&2; docker logs "sr-met-rs$s" 2>&1 | tail -5 >&2; return 1
}
run_diff() { # name suffix mode [extra -e ...]
  local suffix=$1 mode=$2; shift 2
  echo "== $mode ($suffix)" >&2
  docker exec -i -e PY_URL="http://sr-met-py$suffix:8107" -e RS_URL="http://sr-met-rs$suffix:8107" -e MODE="$mode" \
    -e GATEWAY_TEST_PRIV="$PRIV" -e SERVICE_JWT_SECRET="$SERVICE_JWT_SECRET" -e SEED_HOST=sr-met-pg -e SEED_PASSWORD="$PW" "$@" \
    "$STACK" python - < rust/parity/metrics_diff.py | tee "$T/out.$mode$suffix" >&2
  tail -1 "$T/out.$mode$suffix" | grep -q "FAILS: 0"
}
RC=0
GW=(-e GATEWAY_SIGNING_PUB="$PUB" -e LOG_LEVEL=INFO)

# 1. healthy databases, cache off (every request recomputes)
start_pair "" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=0
# 2. same, gateway key not configured
start_pair "-nk" -e DASHBOARD_CACHE_TTL_SECONDS=0
# 3. cache on (3 s)
start_pair "-c" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=3
# 4. outages: whole database host gone, or one database missing
start_pair "-d0" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=0 -e DB_HOST=sr-met-nowhere
start_pair "-d1" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=0 -e INVENTORY_DB_NAME=missing_inv
start_pair "-d2" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=0 -e TERMINAL_DB_NAME=missing_term
start_pair "-d3" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=0 -e AUTOMATION_DB_NAME=missing_auto
# 5. thresholds: every credential counts as weak / none does
start_pair "-w" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=0 -e WEAK_CREDENTIAL_THRESHOLD=100
# a database that refuses connections (host up, port closed) is slower to degrade than a missing one
start_pair "-d4" "${GW[@]}" -e DASHBOARD_CACHE_TTL_SECONDS=0 -e DB_PORT=5999
# the stack's real databases and credentials (SELECT only): same dashboard from both
docker run -d --name sr-met-py-real --network stack_seyalrun_net --env-file "$T/real.env" -e GATEWAY_SIGNING_PUB="$PUB" -e DASHBOARD_CACHE_TTL_SECONDS=0 stack-metrics-service >/dev/null
docker run -d --name sr-met-rs-real --network stack_seyalrun_net --env-file "$T/real.env" -e GATEWAY_SIGNING_PUB="$PUB" -e DASHBOARD_CACHE_TTL_SECONDS=0 \
  -v sr-cache:/cache seyalrun-rust-dev /cache/target/debug/metrics-service >/dev/null
for s in "" -nk -c -d0 -d1 -d2 -d3 -d4 -w -real; do wait_pair "$s"; done

run_diff "" main || RC=1
run_diff -nk nokey || RC=1
run_diff -c cache -e TTL=3 || RC=1
run_diff -d0 degraded -e EXPECT_DEGRADED=inventory,sessions,jobs || RC=1
run_diff -d1 degraded -e EXPECT_DEGRADED=inventory || RC=1
run_diff -d2 degraded -e EXPECT_DEGRADED=sessions || RC=1
run_diff -d3 degraded -e EXPECT_DEGRADED=jobs || RC=1
run_diff -d4 degraded -e EXPECT_DEGRADED=inventory,sessions,jobs || RC=1
run_diff -real real || RC=1
run_diff -w degraded -e EXPECT_DEGRADED= || RC=1
echo "TOTAL CHECKS: $(cat "$T"/out.* | grep -c '^\(PASS\|FAIL\)')  FAIL LINES: $(cat "$T"/out.* | grep -c '^FAIL')"
if [ $RC -ne 0 ]; then docker logs sr-met-rs 2>&1 | tail -5; fi
echo "FAILS: $RC"
exit $RC
