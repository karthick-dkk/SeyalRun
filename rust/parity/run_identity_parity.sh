#!/bin/bash
# Python vs Rust identity-service on one (cloned) Postgres database, Docker only.
# Needs the local stack (stack-identity-service-1, stack-postgres-1 on stack_seyalrun_net) and a built
# debug binary in volume sr-identity-cache (rust/parity/../ build: cargo build -p identity-service in
# seyalrun-rust-dev with CARGO_TARGET_DIR=/cache/target). Sets up: a cloned database sr_identity_parity${SUF//-/_},
# its own Redis (sr-identity-redis$SUF), a recording stub for every outbound call + SMTP sink
# (sr-identity-stub$SUF), the Python service (sr-identity-py$SUF) and the Rust one (sr-identity-rs$SUF) trusting a
# throw-away gateway key, then runs rust/parity/identity_diff.py inside the Python container.
# The Python side is the WORKING TREE (app/, migrations/ and core/libs mounted over the image's copy) and the
# clone is migrated to its head first, so a change made on both sides is compared as changed. Both services
# trust a throw-away CA (SSL_CERT_FILE) that signs the SMTP sink's STARTTLS certificates.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
SUF=${PARITY_SUFFIX:-}
NET=stack_seyalrun_net
T=$(mktemp -d)
cleanup() { docker exec stack-postgres-1 psql -q -U seyalrun -d postgres -c "DROP DATABASE IF EXISTS sr_identity_parity${SUF//-/_} WITH (FORCE)" >/dev/null 2>&1 || true; docker rm -f sr-identity-py$SUF sr-identity-rs$SUF sr-identity-stub$SUF sr-identity-redis$SUF >/dev/null 2>&1 || true; rm -rf "$T"; }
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
# throw-away CA for the STARTTLS cases: certificate (both services trust it) and key (the harness signs with it)
docker exec -i stack-identity-service-1 python - > "$T/ca.b64" <<'PY'
import base64, datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as s
from cryptography.hazmat.primitives.asymmetric import ec
k = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "SeyalRun parity CA")])
now = datetime.datetime.now(datetime.timezone.utc)
c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(x509.random_serial_number())
     .not_valid_before(now - datetime.timedelta(days=3)).not_valid_after(now + datetime.timedelta(days=3))
     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
     .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False,
                                  data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
     .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False).sign(k, hashes.SHA256()))
print(base64.b64encode(c.public_bytes(s.Encoding.PEM)).decode())
print(base64.b64encode(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())).decode())
PY
CA_PEM=$(sed -n 1p "$T/ca.b64"); CA_KEY=$(sed -n 2p "$T/ca.b64")
# cloned database (the live stack's identity DB is never written)
docker exec stack-postgres-1 psql -q -U seyalrun -d postgres -c "DROP DATABASE IF EXISTS sr_identity_parity${SUF//-/_}" -c "CREATE DATABASE sr_identity_parity${SUF//-/_}" >/dev/null
docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun seyalrun_identity | psql -q -U seyalrun -d sr_identity_parity${SUF//-/_}" >/dev/null 2>&1
docker run -d --name sr-identity-redis$SUF --network $NET redis:7-alpine redis-server --requirepass parity >/dev/null
docker run -d --name sr-identity-stub$SUF --network $NET -v "$PWD/rust/parity":/parity:ro stack-identity-service python /parity/identity_stub.py >/dev/null
COMMON=(--env-file "$T/base.env" -e IDENTITY_DB_NAME=sr_identity_parity${SUF//-/_} -e REDIS_URL=redis://:parity@sr-identity-redis$SUF:6379/0
  -e GATEWAY_SIGNING_PUB="$PUB" -e KMS_PROVIDER=env -e LOG_PATH=/tmp/identity.jsonl -e FRONTEND_ORIGIN=https://parity.example
  -e INVENTORY_SERVICE_URL=http://sr-identity-stub$SUF:9000 -e AUTOMATION_SERVICE_URL=http://sr-identity-stub$SUF:9000
  -e TERMINAL_SERVICE_URL=http://sr-identity-stub$SUF:9000 -e JUMPSERVER_API_URL=http://sr-identity-stub$SUF:9000
  -e ZABBIX_API_URL=http://sr-identity-stub$SUF:9000 -e ZABBIX_API_TOKEN=stub-token -e ZABBIX_MODULE_SECRET=parity-module-secret
  -e PARITY_CA_PEM_B64="$CA_PEM" -e SSL_CERT_FILE=/tmp/parity-ca.pem)
SRC="$PWD/core/services/identity-service"
PYSRC=(-v "$SRC/app":/app/app:ro -v "$SRC/migrations":/app/migrations:ro -v "$PWD/core/libs":/app/libs:ro)
WRITE_CA='echo "$PARITY_CA_PEM_B64" | base64 -d > /tmp/parity-ca.pem'
# the clone only: bring it to the working tree's migration head (the live database is never migrated from here)
docker run --rm --network $NET "${COMMON[@]}" "${PYSRC[@]}" stack-identity-service python -m alembic upgrade head 2>&1 | grep -vE '^(INFO|\{"ts")' || true
docker run -d --name sr-identity-py$SUF --network $NET "${COMMON[@]}" "${PYSRC[@]}" -v "$PWD/rust/parity":/parity:ro stack-identity-service \
  sh -c "$WRITE_CA"'; exec python -m uvicorn app.main:app --host 0.0.0.0 --port 8101' >/dev/null
docker run -d --name sr-identity-rs$SUF --network $NET "${COMMON[@]}" -e BIND=0.0.0.0:8201 -v ${BIN_VOLUME:-sr-identity-cache}:/cache seyalrun-rust-dev \
  sh -c "$WRITE_CA"'; exec /cache/target/debug/identity-service' >/dev/null
for i in $(seq 40); do
  docker exec sr-identity-py$SUF python -c "import httpx;httpx.get('http://sr-identity-py$SUF:8101/health').raise_for_status();httpx.get('http://sr-identity-rs$SUF:8201/health').raise_for_status()" 2>/dev/null && break; sleep 2
done
# Both sides must be the code under test: the 4.2 hardening is in the mounted Python source, in the Rust binary,
# and the clone has the migrated column. Otherwise two stale sides would agree with each other and prove nothing.
STALE=""
docker exec sr-identity-py$SUF grep -q 'login_denied_disabled' /app/app/api/auth.py || STALE="$STALE python-source"
docker exec sr-identity-rs$SUF grep -q 'login_denied_disabled' /cache/target/debug/identity-service || STALE="$STALE rust-binary"
[ "$(docker exec stack-postgres-1 psql -U seyalrun -d sr_identity_parity${SUF//-/_} -Atc "select count(*) from information_schema.columns where table_name='za_mail_settings' and column_name='smtp_tls_verify'")" = 1 ] || STALE="$STALE database-migration"
if [ -n "$STALE" ]; then echo "STALE:$STALE (not the code under test)"; exit 1; fi
# 1) route tables: every Python route must be registered in Rust, in the same order
ROUTES_OK=1
docker run --rm -v ${BIN_VOLUME:-sr-identity-cache}:/cache seyalrun-rust-dev /cache/target/debug/identity-service --routes > "$T/rs.routes"
docker exec -i -e PYTHONPATH=/parity:/app sr-identity-py$SUF python /parity/identity_routes_diff.py < "$T/rs.routes" 2>&1 | grep -vE '^\{"ts"' || ROUTES_OK=0
# 2) behaviour. /auth/sso-init answers 127.0.0.1 only, so it is called from inside each service's own container;
#    the answers ("<body>\n<status>") go to the auth section, which spends the codes.
TOK=$(docker exec sr-identity-py$SUF python -c "import jwt,os,time;n=int(time.time());print(jwt.encode({'iss':'api-gateway','aud':'identity-service','iat':n,'exp':n+60},os.environ['SERVICE_JWT_SECRET'],algorithm='HS256'))")
SSO_PY=$(docker exec -e TOK="$TOK" sr-identity-py$SUF python -c "import httpx,os;r=httpx.post('http://127.0.0.1:8101/api/v1/auth/sso-init',json={'username':'pt-loop-py','zabbix_user_type':3},headers={'X-Service-Token':os.environ['TOK']});print(r.text);print(r.status_code)" 2>/dev/null || true)
SSO_RS=$(docker exec sr-identity-rs$SUF curl -s -w '\n%{http_code}' -X POST http://127.0.0.1:8201/api/v1/auth/sso-init -H 'content-type: application/json' -H "X-Service-Token: $TOK" -d '{"username":"pt-loop-rs","zabbix_user_type":3}' 2>/dev/null || true)
docker exec -i -e PY_URL=http://sr-identity-py$SUF:8101 -e RS_URL=http://sr-identity-rs$SUF:8201 -e GATEWAY_TEST_PRIV="$PRIV" \
  -e STUB_URL=http://sr-identity-stub$SUF:9000 -e PYTHONPATH=/parity:/app \
  -e SECTIONS="${SECTIONS:-routes,auth,users,internal,authz,tokens,settings,misc}" -e VERBOSE="${VERBOSE:-}" -e PARITY_PRIV="$PRIV" -e SSO_INIT_PY="$SSO_PY" -e SSO_INIT_RS="$SSO_RS" -e PARITY_CA_KEY_B64="$CA_KEY" sr-identity-py$SUF python /parity/identity_diff.py 2>&1 | tee "$T/out.txt" | grep -vE '^(PASS|\{"ts")' || true
if [ -n "${KEEP_LOGS:-}" ]; then docker logs sr-identity-rs$SUF > "$KEEP_LOGS/rs.log" 2>&1 || true; docker logs sr-identity-py$SUF > "$KEEP_LOGS/py.log" 2>&1 || true; cp "$T/out.txt" "$KEEP_LOGS/out.txt"; fi
tail -4 "$T/out.txt"
[ "$ROUTES_OK" = 1 ] && grep -q "^FAILS: 0$" "$T/out.txt"
