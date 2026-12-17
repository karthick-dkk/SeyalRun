#!/bin/bash
# Python vs Rust automation-service: /internal/* and /test-connection (part c1). Docker only.
# Needs the running local stack (stack-postgres-1 and stack-automation-service-1 on stack_seyalrun_net; only
# its env and image are read) and a debug automation-service binary in a volume:
#   C1_VOL (default sr-automation-c1-cache), C1_BIN (path inside it, default /cache/target-dev/debug/automation-service)
# Starts (all named sr-automation-c1-*, removed at the end): a stub inventory+identity per side, a private Redis,
# pair A (all four caller keys configured) and pair B (only POSTURE_SIGNING_PUB) of each implementation, each on
# its own throw-away database sr_automation_c1_{py,rs,pyb,rsb} (created with the image's Alembic migrations,
# dropped at the end). Fresh Ed25519 keys for the gateway, the four callers and automation itself.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
# The Python side is the image's interpreter and dependencies running the WORKING TREE's service code
# (app/ and libs/ mounted read-only over the image's copy), so an uncommitted change is what gets compared.
PYSRC="-v $PWD/core/services/automation-service/app:/app/app:ro -v $PWD/core/libs:/app/libs:ro"
VOL=${C1_VOL:-sr-automation-c1-cache}
BIN=${C1_BIN:-/cache/target-dev/debug/automation-service}
P=sr-automation-c1
NET=stack_seyalrun_net
PG=stack-postgres-1
IMG=stack-automation-service
DBS="sr_automation_c1_py sr_automation_c1_rs sr_automation_c1_pyb sr_automation_c1_rsb"
T=$(mktemp -d)
CONTAINERS="$P-py $P-rs $P-pyb $P-rsb $P-stub-py $P-stub-rs $P-redis"
psql() { docker exec -i "$PG" psql -v ON_ERROR_STOP=1 -q -U "$DBU" -d postgres "$@"; }
cleanup() {
  [ -n "${C1_LOGS:-}" ] && docker logs $P-rs > "$C1_LOGS" 2>&1 || true
  docker rm -f $CONTAINERS >/dev/null 2>&1 || true
  for d in $DBS; do psql -c "DROP DATABASE IF EXISTS $d WITH (FORCE)" >/dev/null 2>&1 || true; done
  rm -rf "$T"
}
trap cleanup EXIT
docker inspect stack-automation-service-1 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET=|JOB_EXEC_TIMEOUT_SECONDS|MAX_OUTPUT_LINES)" > "$T/base.env"
chmod 600 "$T/base.env"
DBU=$(grep '^DB_USER=' "$T/base.env" | cut -d= -f2)
docker rm -f $CONTAINERS >/dev/null 2>&1 || true
for d in $DBS; do psql -c "DROP DATABASE IF EXISTS $d WITH (FORCE)" >/dev/null; psql -c "CREATE DATABASE $d" >/dev/null; done
for d in $DBS; do
  docker run --rm --network $NET --env-file "$T/base.env" -e AUTOMATION_DB_NAME=$d -w /app $IMG \
    python -m alembic upgrade head >/dev/null 2>"$T/alembic.err" || { cat "$T/alembic.err" >&2; exit 1; }
done
# keys: gateway, identity, inventory, zabbix, posture (callers), automation (its own signing key)
docker run --rm -i $IMG python - > "$T/keys.env" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
for n in ("GATEWAY", "IDENTITY", "INVENTORY", "ZABBIX", "POSTURE", "AUTOMATION", "ROGUE"):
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
ALLPUBS="-e IDENTITY_SIGNING_PUB=$(k IDENTITY_PUB) -e INVENTORY_SIGNING_PUB=$(k INVENTORY_PUB) -e ZABBIX_SIGNING_PUB=$(k ZABBIX_PUB) -e POSTURE_SIGNING_PUB=$(k POSTURE_PUB)"
ONEPUB="-e POSTURE_SIGNING_PUB=$(k POSTURE_PUB)"
common() { # $1 side (py|rs) $2 db suffix $3 redis db
  echo "--network $NET --env-file $T/base.env -e AUTOMATION_DB_NAME=sr_automation_c1_$2 -e GATEWAY_SIGNING_PUB=$(k GATEWAY_PUB)
   -e AUTOMATION_SIGNING_KEY=$(k AUTOMATION_PRIV) -e INVENTORY_SERVICE_URL=http://$P-stub-$1:8000
   -e IDENTITY_SERVICE_URL=http://$P-stub-$1:8000 -e REDIS_URL=redis://$P-redis:6379/$3 -e LOG_PATH=/tmp/automation.jsonl"
}
docker run -d --name $P-py $(common py py 1) $ALLPUBS $PYSRC $IMG >/dev/null
docker run -d --name $P-pyb $(common py pyb 2) $ONEPUB $PYSRC $IMG >/dev/null
docker run -d --name $P-rs $(common rs rs 3) $ALLPUBS -e BIND=0.0.0.0:8105 -v $VOL:/cache seyalrun-rust-dev $BIN >/dev/null
docker run -d --name $P-rsb $(common rs rsb 4) $ONEPUB -e BIND=0.0.0.0:8105 -v $VOL:/cache seyalrun-rust-dev $BIN >/dev/null
for i in $(seq 60); do
  docker exec $P-stub-py python -c "import httpx
for h in ('$P-py','$P-pyb','$P-rs','$P-rsb'): httpx.get('http://%s:8105/health'%h).raise_for_status()
for s in ('py','rs'): httpx.get('http://$P-stub-%s:8000/health'%s).raise_for_status()" 2>/dev/null && break
  [ "$i" = 60 ] && { docker logs --tail 30 $P-rs >&2; docker logs --tail 30 $P-py >&2; exit 1; }
  sleep 2
done
docker exec -i --env-file "$T/keys.env" -e PY_URL=http://$P-py:8105 -e RS_URL=http://$P-rs:8105 \
  -e PYB_URL=http://$P-pyb:8105 -e RSB_URL=http://$P-rsb:8105 \
  -e STUB_PY=http://$P-stub-py:8000 -e STUB_RS=http://$P-stub-rs:8000 \
  -e DB_PY=sr_automation_c1_py -e DB_RS=sr_automation_c1_rs ${C1_ONLY:+-e C1_ONLY=$C1_ONLY} \
  $P-stub-py python - < rust/parity/automation_c1_diff.py | tee "${C1_OUT:-/dev/stderr}" | tail -1 | grep -q "FAILS: 0"
