#!/bin/bash
# Python vs Rust automation-service, part c2 (notifications + housekeeping routes, the two WebSockets,
# the scheduler and housekeeping loops). Docker only. Needs the running local stack (stack-automation-service-1,
# stack-postgres-1 on stack_seyalrun_net) and, in the docker volume $VOL (default sr-automation-c2-cache), a debug
# build of the service binary and of the crate's unit-test binary under $TARGET (default /cache/target-c2):
#   cargo build -p automation-service && cargo test -p automation-service --no-run
# TESTBIN overrides the unit-test binary's path (newer cargo puts it under debug/build/.../out).
# Starts (all named sr-automation-c2-*, removed at the end): a private Redis, one scriptable upstream stub per side
# (automation_c2_stub.py), the Python service and the Rust one, each on its own throw-away database
# (sr_automation_c2_py / _rs, created here and migrated with the repo's alembic). The loops run on two more
# databases (sr_automation_c2_lpy / _lrs) with no service attached: the Python tick is app.scheduler._tick /
# app.housekeeping._tick in a one-shot container, the Rust tick the ignored unit test scheduler::tests::c2_tick_once.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
# The Python side is the image's interpreter and dependencies running the WORKING TREE's service code
# (app/ and libs/ mounted read-only over the image's copy), so an uncommitted change is what gets compared.
PYSRC="-v $PWD/core/services/automation-service/app:/app/app:ro -v $PWD/core/libs:/app/libs:ro"
VOL=${VOL:-sr-automation-c2-cache}
TARGET=${TARGET:-/cache/target-c2}
NET=stack_seyalrun_net
IMG=stack-automation-service
T=$(mktemp -d)
C=sr-automation-c2
DBS="sr_automation_c2_py sr_automation_c2_rs sr_automation_c2_lpy sr_automation_c2_lrs"
cleanup() {
  docker rm -f $C-py $C-rs $C-stub-py $C-stub-rs $C-redis >/dev/null 2>&1 || true
  if [ -z "${KEEP_DBS:-}" ]; then
    for d in $DBS; do docker exec -e PGPASSWORD="$DB_PASSWORD" stack-postgres-1 psql -U "$DB_USER" -d postgres -qc "DROP DATABASE IF EXISTS $d" >/dev/null 2>&1 || true; done
  fi
  rm -rf "$T"
}
trap cleanup EXIT
docker rm -f $C-py $C-rs $C-stub-py $C-stub-rs $C-redis >/dev/null 2>&1 || true
docker inspect stack-automation-service-1 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET=|LOG_LEVEL=)" > "$T/base.env"
chmod 600 "$T/base.env"
set -a; . "$T/base.env"; set +a
docker run --rm -i $IMG python - > "$T/gw.keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k=Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/gw.keys"); PUB=$(sed -n 2p "$T/gw.keys")
[ -n "$PRIV" ] && [ -n "$PUB" ] || { echo "key generation failed" >&2; exit 1; }

echo "== databases" >&2
for d in $DBS; do
  docker exec -e PGPASSWORD="$DB_PASSWORD" stack-postgres-1 psql -U "$DB_USER" -d postgres -qc "DROP DATABASE IF EXISTS $d" -c "CREATE DATABASE $d" >/dev/null
  docker run --rm --network $NET --env-file "$T/base.env" -e AUTOMATION_DB_NAME=$d --entrypoint sh $IMG -c 'cd /app && alembic upgrade head >/dev/null 2>&1'
done

echo "== redis, stubs, services" >&2
docker run -d --name $C-redis --network $NET redis:7-alpine redis-server --save "" --appendonly no >/dev/null
for s in py rs; do
  docker run -d --name $C-stub-$s --network $NET -v "$PWD/rust/parity":/parity:ro $IMG python -u /parity/automation_c2_stub.py >/dev/null
done
up() { echo "-e IDENTITY_SERVICE_URL=http://$C-stub-$1:8000 -e INVENTORY_SERVICE_URL=http://$C-stub-$1:8000 -e RECORDING_SERVICE_URL=http://$C-stub-$1:8000"; }
COMMON="--network $NET --env-file $T/base.env -e GATEWAY_SIGNING_PUB=$PUB -e LOG_PATH=/dev/null"
docker run -d --name $C-py $COMMON -e AUTOMATION_DB_NAME=sr_automation_c2_py -e REDIS_URL=redis://$C-redis:6379/1 $(up py) \
  -v "$PWD/rust/parity":/parity:ro $PYSRC $IMG >/dev/null
docker run -d --name $C-rs $COMMON -e AUTOMATION_DB_NAME=sr_automation_c2_rs -e REDIS_URL=redis://$C-redis:6379/1 $(up rs) \
  -e BIND=0.0.0.0:8105 -v "$VOL":/cache seyalrun-rust-dev $TARGET/debug/automation-service >/dev/null
for i in $(seq 90); do
  docker exec $C-py python -c "import httpx
for h in ('$C-py:8105','$C-rs:8105','$C-stub-py:8000','$C-stub-rs:8000'): httpx.get('http://%s/health' % h if h.endswith('8105') else 'http://%s/_health' % h).raise_for_status()" 2>/dev/null && break
  sleep 3
done

DIFF_ENV="-e GATEWAY_TEST_PRIV=$PRIV -e PY_URL=http://$C-py:8105 -e RS_URL=http://$C-rs:8105 -e PY_DB=sr_automation_c2_py \
 -e RS_DB=sr_automation_c2_rs -e LPY_DB=sr_automation_c2_lpy -e LRS_DB=sr_automation_c2_lrs -e STUB_PY=http://$C-stub-py:8000 \
 -e STUB_RS=http://$C-stub-rs:8000 -e REDIS_URL=redis://$C-redis:6379/1"
OUT="$T/out.txt"
docker exec $DIFF_ENV $C-py python /parity/automation_c2_diff.py http | tee -a "$OUT" >&2
docker exec $DIFF_ENV $C-py python /parity/automation_c2_diff.py ws | tee -a "$OUT" >&2

echo "== loops" >&2
TESTBIN=${TESTBIN:-$(docker run --rm -v "$VOL":/cache seyalrun-rust-dev sh -c "ls -t $TARGET/debug/deps/automation_service-* | grep -v '\.d$' | head -1")}
for sc in hk-good hk-bad hk-odd hk-days hk-down sch sch-prodcheck-fails sch-badcron; do
  case $sc in hk-*) KIND=housekeeping; WAIT=0 ;; *) KIND=scheduler; WAIT=4 ;; esac
  ES="-e ES_URL=http://STUB:8000/"; [ $sc = hk-down ] && ES=""
  docker exec $DIFF_ENV $C-py python /parity/automation_c2_diff.py loop-seed $sc
  urls() { if [ $sc = hk-down ]; then echo "-e IDENTITY_SERVICE_URL=http://$C-stub-$1:1 -e INVENTORY_SERVICE_URL=http://$C-stub-$1:1 -e RECORDING_SERVICE_URL=http://$C-stub-$1:1"; else up $1; fi; }
  LOOP="--network $NET --env-file $T/base.env -e AUTOMATION_SIGNING_KEY=$PRIV -e C2_WAIT=$WAIT -e LOG_PATH=/dev/null"
  T0_PY=$(date +%s)
  docker run --rm $LOOP -e AUTOMATION_DB_NAME=sr_automation_c2_lpy -e REDIS_URL=redis://$C-redis:6379/3 $(urls py) ${ES//STUB/$C-stub-py} \
    -v "$PWD/rust/parity":/parity:ro $PYSRC $IMG python /parity/automation_c2_diff.py py-tick $KIND 2>/dev/null | grep C2-TICK | sed "s/^/  py $sc: /" >&2
  T0_RS=$(date +%s)
  docker run --rm $LOOP -e C2_DB_URL="postgres://$DB_USER:$DB_PASSWORD@$DB_HOST:${DB_PORT:-5432}/sr_automation_c2_lrs" \
    -e C2_TICK=$KIND -e REDIS_URL=redis://$C-redis:6379/4 $(urls rs) ${ES//STUB/$C-stub-rs} -v "$VOL":/cache seyalrun-rust-dev \
    $TESTBIN scheduler::tests::c2_tick_once --exact --ignored --nocapture 2>/dev/null | grep C2-TICK | sed "s/^/  rs $sc: /" >&2
  docker exec $DIFF_ENV -e T0_PY=$T0_PY -e T0_RS=$T0_RS $C-py python /parity/automation_c2_diff.py loop-compare $sc | tee -a "$OUT" >&2
done
P=$(grep -c "^ok " "$OUT" || true); F=$(grep -c "^FAIL " "$OUT" || true); K=$(grep -c "^KNOWN-DIFF" "$OUT" || true)
echo "passes: $P  known-diffs: $K  FAILS: $F"
[ "$F" = 0 ]
