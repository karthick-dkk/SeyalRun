#!/bin/bash
# Python vs Rust automation-service, part a1: the user-facing routes (projects, job-templates incl.
# import-playbook and /run, schedules, job-runs incl. cancel / rerun / approve / reject, /health, /metrics,
# /internal/plugins) and the runner behind /run with the real bash_script (run_local) and chain executors.
# Docker only. Needs the running local stack (sr-tmp-apg and stack-automation-service-1 on
# stack_seyalrun_net; only its env and image are read) and a debug automation-service binary in a volume:
#   A1_VOL (default sr-automation-cache), A1_BIN (path inside it, default /cache/target/debug/automation-service)
# Starts (all named sr-automation-a1-*, removed at the end): a stub inventory+identity per side
# (automation_c1_stub.py), a private Redis, the Python service and the Rust one, each on its own throw-away
# database sr_automation_a1_{py,rs} (created with the image's Alembic migrations, dropped at the end).
# JOB_EXEC_TIMEOUT_SECONDS=4 and MAX_OUTPUT_LINES=8 on both, so the timeout ceiling and the output cap are hit.
# env: A1_ONLY (substring: compare only matching cases), A1_OUT (file for the full transcript).
set -euo pipefail
# A case saves an @hourly schedule: a run across the full hour would fire it on one side only.
m=$((10#$(date +%M))); [ "$m" -lt 46 ] || { echo "waiting for the full hour to pass"; sleep $(( (61 - m) * 60 )); }
export DOCKER_CONTEXT=${DOCKER_CONTEXT:-colima}
cd "$(dirname "$0")/../.."
# The Python side is the image's interpreter and dependencies running the WORKING TREE's service code
# (app/ and libs/ mounted read-only over the image's copy), so an uncommitted change is what gets compared.
PYSRC="-v $PWD/core/services/automation-service/app:/app/app:ro -v $PWD/core/libs:/app/libs:ro"
VOL=${A1_VOL:-sr-automation-cache}
BIN=${A1_BIN:-/cache/target/debug/automation-service}
P=sr-automation-a1
NET=stack_seyalrun_net
PG=sr-tmp-apg
IMG=stack-automation-service
DBS="sr_automation_a1_py sr_automation_a1_rs"
T=$(mktemp -d)
CONTAINERS="$P-py $P-rs $P-stub-py $P-stub-rs $P-redis"
psql() { docker exec -i "$PG" psql -v ON_ERROR_STOP=1 -q -U "$DBU" -d postgres "$@"; }
cleanup() {
  [ -n "${A1_LOGS:-}" ] && docker logs $P-rs > "$A1_LOGS" 2>&1 || true
  docker rm -f $CONTAINERS >/dev/null 2>&1 || true
  for d in $DBS; do psql -c "DROP DATABASE IF EXISTS $d WITH (FORCE)" >/dev/null 2>&1 || true; done
  rm -rf "$T"
}
trap cleanup EXIT
docker inspect stack-automation-service-1 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET=)" > "$T/base.env"
chmod 600 "$T/base.env"; sed -i.bak "s/^DB_HOST=.*/DB_HOST=sr-tmp-apg/" "$T/base.env"
DBU=$(grep '^DB_USER=' "$T/base.env" | cut -d= -f2)
docker rm -f $CONTAINERS >/dev/null 2>&1 || true
for d in $DBS; do psql -c "DROP DATABASE IF EXISTS $d WITH (FORCE)" >/dev/null; psql -c "CREATE DATABASE $d" >/dev/null; done
for d in $DBS; do
  docker run --rm --network $NET --env-file "$T/base.env" -e AUTOMATION_DB_NAME=$d -w /app $IMG \
    python -m alembic upgrade head >/dev/null 2>"$T/alembic.err" || { cat "$T/alembic.err" >&2; exit 1; }
done
docker run --rm -i $IMG python - > "$T/keys.env" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
for n in ("GATEWAY", "INVENTORY", "ZABBIX", "AUTOMATION", "ROGUE"):
    k = Ed25519PrivateKey.generate()
    print(f"{n}_PRIV=" + base64.b64encode(k.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())).decode())
    print(f"{n}_PUB=" + base64.b64encode(k.public_key().public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
chmod 600 "$T/keys.env"
k() { grep "^$1=" "$T/keys.env" | cut -d= -f2-; }
docker run -d --name $P-redis --network $NET redis:7-alpine redis-server --save "" --appendonly no >/dev/null
for s in py rs; do
  docker run -d --name $P-stub-$s --network $NET --env-file "$T/base.env" -v "$PWD/rust/parity":/parity:ro -v "$PWD/core/libs":/app/libs:ro -w /app \
    $IMG python -u /parity/automation_c1_stub.py >/dev/null
done
common() { # $1 side (py|rs)  $2 redis db
  echo "--network $NET --env-file $T/base.env -e AUTOMATION_DB_NAME=sr_automation_a1_$1 -e GATEWAY_SIGNING_PUB=$(k GATEWAY_PUB)
   -e AUTOMATION_SIGNING_KEY=$(k AUTOMATION_PRIV) -e INVENTORY_SIGNING_PUB=$(k INVENTORY_PUB) -e ZABBIX_SIGNING_PUB=$(k ZABBIX_PUB)
   -e INVENTORY_SERVICE_URL=http://$P-stub-$1:8000 -e IDENTITY_SERVICE_URL=http://$P-stub-$1:8000
   -e REDIS_URL=redis://$P-redis:6379/$2 -e LOG_PATH=/tmp/automation.jsonl -e JOB_EXEC_TIMEOUT_SECONDS=4 -e MAX_OUTPUT_LINES=8"
}
docker run -d --name $P-py $(common py 1) $PYSRC $IMG >/dev/null
docker run -d --name $P-rs $(common rs 1) -e BIND=0.0.0.0:8105 -v $VOL:/cache:ro seyalrun-rust-dev $BIN >/dev/null
for i in $(seq 60); do
  docker exec $P-stub-py python -c "import httpx
for h in ('$P-py','$P-rs'): httpx.get('http://%s:8105/health'%h).raise_for_status()
for s in ('py','rs'): httpx.get('http://$P-stub-%s:8000/health'%s).raise_for_status()" 2>/dev/null && break
  [ "$i" = 60 ] && { docker logs --tail 30 $P-rs >&2; docker logs --tail 30 $P-py >&2; exit 1; }
  sleep 2
done
docker exec -i --env-file "$T/keys.env" -e PY_URL=http://$P-py:8105 -e RS_URL=http://$P-rs:8105 \
  -e STUB_PY=http://$P-stub-py:8000 -e STUB_RS=http://$P-stub-rs:8000 -e REDIS_URL=redis://$P-redis:6379/1 \
  -e DB_PY=sr_automation_a1_py -e DB_RS=sr_automation_a1_rs ${A1_ONLY:+-e A1_ONLY=$A1_ONLY} \
  $P-stub-py python -u - < rust/parity/automation_a1_diff.py | tee "${A1_OUT:-/dev/stderr}" | tail -1 | grep -q "FAILS: 0"
