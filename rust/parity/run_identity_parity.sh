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
cleanup() { for d in "" _cli_py _cli_rs; do docker exec stack-postgres-1 psql -q -U seyalrun -d postgres -c "DROP DATABASE IF EXISTS sr_identity_parity${SUF//-/_}$d WITH (FORCE)" >/dev/null 2>&1 || true; done; docker rm -f sr-identity-py$SUF sr-identity-rs$SUF sr-identity-stub$SUF sr-identity-redis$SUF >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT
cleanup; mkdir -p "$T"; trap cleanup EXIT
docker inspect stack-identity-service-1 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E '^[A-Z_]+=' | grep -vE '^(PATH|LANG|GPG_KEY|PYTHON_VERSION|PYTHON_SHA256|REDIS_URL|GATEWAY_SIGNING_PUB|ZABBIX_SIGNING_PUB|IDENTITY_DB_NAME|INVENTORY_SERVICE_URL|AUTOMATION_SERVICE_URL|TERMINAL_SERVICE_URL|ZABBIX_API_URL|ZABBIX_API_TOKEN|JUMPSERVER_API_URL|KMS_PROVIDER|LOG_PATH|FRONTEND_ORIGIN)=' > "$T/base.env"
docker exec -i stack-identity-service-1 python - > "$T/gw.keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
for _ in range(2):  # api-gateway's, then zabbix-integration-service's
    k=Ed25519PrivateKey.generate()
    print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
    print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/gw.keys"); PUB=$(sed -n 2p "$T/gw.keys"); ZPRIV=$(sed -n 3p "$T/gw.keys"); ZPUB=$(sed -n 4p "$T/gw.keys")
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
  -e GATEWAY_SIGNING_PUB="$PUB" -e ZABBIX_SIGNING_PUB="$ZPUB" -e KMS_PROVIDER=env -e LOG_PATH=/tmp/identity.jsonl -e FRONTEND_ORIGIN=https://parity.example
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
# ... and the 4.2 security review fixes (H-1 real-role hierarchy) on both sides
docker exec sr-identity-py$SUF grep -q 'you may not assign a role at or above your own' /app/app/api/users.py || STALE="$STALE python-source(H-1)"
docker exec sr-identity-rs$SUF grep -q 'you may not assign a role at or above your own' /cache/target/debug/identity-service || STALE="$STALE rust-binary(H-1)"
[ "$(docker exec stack-postgres-1 psql -U seyalrun -d sr_identity_parity${SUF//-/_} -Atc "select count(*) from information_schema.columns where table_name='za_mail_settings' and column_name='smtp_tls_verify'")" = 1 ] || STALE="$STALE database-migration"
if [ -n "$STALE" ]; then echo "STALE:$STALE (not the code under test)"; exit 1; fi
# 1) route tables: every Python route must be registered in Rust, in the same order
ROUTES_OK=1
docker run --rm -v ${BIN_VOLUME:-sr-identity-cache}:/cache seyalrun-rust-dev /cache/target/debug/identity-service --routes > "$T/rs.routes"
docker exec -i -e PYTHONPATH=/parity:/app sr-identity-py$SUF python /parity/identity_routes_diff.py < "$T/rs.routes" 2>&1 | grep -vE '^\{"ts"' || ROUTES_OK=0
# 2) behaviour. /auth/sso-init used to answer 127.0.0.1 only (removed, security review C-1): it is still called
#    from inside each service's own container; the answers ("<body>\n<status>") go to the auth section, which
#    requires both to be a refusal.
TOK=$(docker exec sr-identity-py$SUF python -c "import jwt,os,time;n=int(time.time());print(jwt.encode({'iss':'api-gateway','aud':'identity-service','iat':n,'exp':n+60},os.environ['SERVICE_JWT_SECRET'],algorithm='HS256'))")
SSO_PY=$(docker exec -e TOK="$TOK" sr-identity-py$SUF python -c "import httpx,os;r=httpx.post('http://127.0.0.1:8101/api/v1/auth/sso-init',json={'username':'pt-loop-py','zabbix_user_type':3},headers={'X-Service-Token':os.environ['TOK']});print(r.text);print(r.status_code)" 2>/dev/null || true)
SSO_RS=$(docker exec sr-identity-rs$SUF curl -s -w '\n%{http_code}' -X POST http://127.0.0.1:8201/api/v1/auth/sso-init -H 'content-type: application/json' -H "X-Service-Token: $TOK" -d '{"username":"pt-loop-rs","zabbix_user_type":3}' 2>/dev/null || true)
docker exec -i -e PY_URL=http://sr-identity-py$SUF:8101 -e RS_URL=http://sr-identity-rs$SUF:8201 -e GATEWAY_TEST_PRIV="$PRIV" \
  -e STUB_URL=http://sr-identity-stub$SUF:9000 -e PYTHONPATH=/parity:/app \
  -e SECTIONS="${SECTIONS:-$([ "${CLI_ONLY:-0}" = 1 ] && echo routes || echo routes,auth,users,internal,authz,tokens,settings,misc)}" -e VERBOSE="${VERBOSE:-}" -e PARITY_PRIV="$PRIV" -e PARITY_ZABBIX_PRIV="$ZPRIV" -e SSO_INIT_PY="$SSO_PY" -e SSO_INIT_RS="$SSO_RS" -e PARITY_CA_KEY_B64="$CA_KEY" sr-identity-py$SUF python /parity/identity_diff.py 2>&1 | tee "$T/out.txt" | grep -vE '^(PASS|\{"ts")' || true
# 3) console tools: python -m app.seed / app.modulesctl, the hasher of ops/reset-admin-password.sh and the chain
#    check of ops/rebaseline-identity-db.sh, against `identity-service --seed | modulesctl | hash-password |
#    audit-verify` (what install.sh, seyalrunctl and ops/*.sh run in the distroless image). One copy of the
#    parity database per side, so the same commands must leave the same rows; stdout, stderr and exit compared.
CLI_FAILS=0 CLI_CHECKS=0
if [ "${SKIP_CLI:-0}" != 1 ]; then   # SKIP_CLI=1 leaves them out; CLI_ONLY=1 runs them after the route section only
  DBB=sr_identity_parity${SUF//-/_}
  for side in py rs; do
    docker exec stack-postgres-1 psql -q -U seyalrun -d postgres -c "DROP DATABASE IF EXISTS ${DBB}_cli_$side WITH (FORCE)" -c "CREATE DATABASE ${DBB}_cli_$side" >/dev/null
    docker exec stack-postgres-1 sh -c "pg_dump -U seyalrun $DBB | psql -q -U seyalrun -d ${DBB}_cli_$side" >/dev/null 2>&1
  done
  RSBIN=/cache/target/debug/identity-service
  py_cli() { docker run --rm -i --network $NET "${COMMON[@]}" "${PYSRC[@]}" -v "$PWD/rust/parity":/parity:ro -e IDENTITY_DB_NAME=${DBB}_cli_${CLI_PY_DB:-py} stack-identity-service "$@"; }
  rs_cli() { docker run --rm -i --network $NET "${COMMON[@]}" -e IDENTITY_DB_NAME=${DBB}_cli_${CLI_RS_DB:-rs} -v ${BIN_VOLUME:-sr-identity-cache}:/cache seyalrun-rust-dev $RSBIN "$@"; }
  cnorm() { grep -vE '^\{"ts"' "$1" | perl -pe 's/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00/<ts>/g; s/(python -m app\.modulesctl|identity-service modulesctl)/<modulesctl>/g' > "$1.n" || true; mv "$1.n" "$1"; }
  cli() { # label stdin-file rust-args... -- python-args...
    local label=$1 in=$2; shift 2
    local rs=(); while [ "$1" != "--" ]; do rs+=("$1"); shift; done; shift
    py_cli "$@" < "$in" > "$T/cli-py" 2> "$T/cli-py.err"; local ea=$?
    rs_cli "${rs[@]}" < "$in" > "$T/cli-rs" 2> "$T/cli-rs.err"; local eb=$?
    for f in cli-py cli-rs; do { cat "$T/$f"; echo "--- stderr"; cat "$T/$f.err"; } > "$T/$f.all"; mv "$T/$f.all" "$T/$f"; cnorm "$T/$f"; done
    CLI_CHECKS=$((CLI_CHECKS+1))
    if [ $ea = $eb ] && cmp -s "$T/cli-py" "$T/cli-rs"; then
      [ -n "${VERBOSE:-}" ] && { echo "ok   cli $label (exit $ea)"; sed 's/^/       /' "$T/cli-rs"; }
    else
      CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL cli $label: python exit $ea, rust exit $eb"; diff "$T/cli-py" "$T/cli-rs" | head -30
    fi
    return 0
  }
  psql_both() { # label sql: the same answer from each side's database
    local a b
    a=$(docker exec stack-postgres-1 psql -U seyalrun -d ${DBB}_cli_py -tAc "$2" | perl -pe 's/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00/<ts>/g')
    b=$(docker exec stack-postgres-1 psql -U seyalrun -d ${DBB}_cli_rs -tAc "$2" | perl -pe 's/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00/<ts>/g')
    CLI_CHECKS=$((CLI_CHECKS+1))
    if [ "$a" != "$b" ] || [ -z "$a" ]; then CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL cli rows $1"; echo " py: $a"; echo " rs: $b"
    elif [ -n "${VERBOSE:-}" ]; then echo "ok   cli rows $1"; echo "       $a"; fi
  }
  sql_each() { for side in py rs; do docker exec stack-postgres-1 psql -q -U seyalrun -d ${DBB}_cli_$side -c "$1" >/dev/null; done; }
  set +e
  E="$T/empty"; : > "$E"
  SEED_PY=(python -m app.seed); MOD_PY=(python -m app.modulesctl)
  ADMIN_ROW="SELECT u.username, u.display_name, u.email, r.name, u.must_change_password, u.is_active, u.totp_enabled, u.setup_completed, u.allowed_ips::text, u.ip_restriction_enabled, u.single_session_enabled, u.is_service_account, u.account_type, left(u.password_hash, 31), length(u.password_hash), (SELECT string_agg(r2.name, ',') FROM za_user_roles ur JOIN za_roles r2 ON r2.id = ur.role_id WHERE ur.user_id = u.id) FROM za_users u JOIN za_roles r ON r.id = u.role_id WHERE u.username = 'Admin'"
  # seed: fresh (the administrator removed first), then a second run that must leave it alone
  sql_each "DELETE FROM za_user_roles WHERE user_id IN (SELECT id FROM za_users WHERE username = 'Admin'); DELETE FROM za_users WHERE username = 'Admin'"
  cli "seed (no administrator)" "$E" --seed -- "${SEED_PY[@]}"
  psql_both "seeded administrator" "$ADMIN_ROW"
  # the seeded hash opens with the public default password under the Python verifier, on both sides
  for side in py rs; do
    H=$(docker exec stack-postgres-1 psql -U seyalrun -d ${DBB}_cli_$side -tAc "SELECT password_hash FROM za_users WHERE username = 'Admin'")
    CLI_CHECKS=$((CLI_CHECKS+1))
    [ "$(printf '%s' "$H" | py_cli python -c "import sys; from app.security import verify_password; print(verify_password('seyalrun', sys.stdin.read()))" 2>/dev/null | tail -1)" = True ] \
      || { CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL cli seed hash ($side) does not verify as 'seyalrun'"; }
  done
  cli "seed (administrator exists)" "$E" --seed -- "${SEED_PY[@]}"
  psql_both "administrator after the second seed" "$ADMIN_ROW"
  # hash-password: password on stdin, untrimmed; salts differ, so shape here and cross-verification below
  printf ' Corr3ct horse\nbattery \n' > "$T/pw"
  HP=$(py_cli python -c "import sys; from app.security import hash_password; print(hash_password(sys.stdin.read()))" < "$T/pw" 2>/dev/null | tail -1)
  HR=$(rs_cli hash-password < "$T/pw" 2>/dev/null | tail -1); HR_RC=$?
  for h in "$HP" "$HR"; do
    CLI_CHECKS=$((CLI_CHECKS+1))
    V=$(printf '%s' "$h" | docker run --rm -i -e PW_B64="$(base64 < "$T/pw" | tr -d '\n')" "${PYSRC[@]}" --env-file "$T/base.env" stack-identity-service python -c "import base64, os, sys; from app.security import verify_password; h=sys.stdin.read(); pw=base64.b64decode(os.environ['PW_B64']).decode(); print(verify_password(pw, h), verify_password(pw.strip(), h), h.startswith('\$argon2id\$v=19\$m=65536,t=3,p=4\$'), len(h))" 2>/dev/null | tail -1)
    if [ "$V" = "True False True 97" ] && [ $HR_RC = 0 ]; then [ -n "${VERBOSE:-}" ] && echo "ok   cli hash-password ${h:0:31}...: verifies with the untrimmed stdin only (Python verifier: $V)"
    else CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL cli hash-password: '$V' for ${h:0:40} (rust exit $HR_RC)"; fi
  done
  # modulesctl. The audit log starts empty on both sides, so the chain checked below is the one these commands write.
  sql_each "TRUNCATE za_audit_logs"
  cli "modules list" "$E" modulesctl list -- "${MOD_PY[@]}" list
  cli "modules (no arguments)" "$E" modulesctl -- "${MOD_PY[@]}"
  cli "modules usage" "$E" modulesctl bogus -- "${MOD_PY[@]}" bogus
  cli "modules on, no module" "$E" modulesctl on -- "${MOD_PY[@]}" on
  cli "modules unknown module" "$E" modulesctl off "no'pe" --reason "abc" -- "${MOD_PY[@]}" off "no'pe" --reason "abc"
  cli "modules no reason" "$E" modulesctl off mcp -- "${MOD_PY[@]}" off mcp
  cli "modules short reason" "$E" modulesctl off mcp --reason " ab " -- "${MOD_PY[@]}" off mcp --reason " ab "
  cli "modules dangling --reason" "$E" modulesctl off mcp --reason -- "${MOD_PY[@]}" off mcp --reason
  cli "modules off mcp" "$E" modulesctl off mcp --reason "  parity run  " -- "${MOD_PY[@]}" off mcp --reason "  parity run  "
  cli "modules off patching (--reason=)" "$E" modulesctl off patching --reason=maintenance=window -- "${MOD_PY[@]}" off patching --reason=maintenance=window
  cli "modules list (two off)" "$E" modulesctl list -- "${MOD_PY[@]}" list
  cli "modules off mcp again" "$E" modulesctl off mcp --reason first --reason=second -- "${MOD_PY[@]}" off mcp --reason first --reason=second
  cli "modules on mcp" "$E" modulesctl on mcp --reason "agents approved" -- "${MOD_PY[@]}" on mcp --reason "agents approved"
  cli "modules on zabbix (already on)" "$E" modulesctl on zabbix --reason "no change" -- "${MOD_PY[@]}" on zabbix --reason "no change"
  cli "modules list (after)" "$E" modulesctl list -- "${MOD_PY[@]}" list
  psql_both "module state" "SELECT value::text FROM za_settings WHERE key = 'modules'"
  psql_both "module audit entries" "SELECT string_agg(concat_ws('|', coalesce(user_id, 'NULL'), username, action, resource_type, resource_id, details::text, ip_address, coalesce(session_id, 'NULL'), result, seq::text), ' ; ' ORDER BY seq) FROM (SELECT * FROM za_audit_logs WHERE resource_type = 'module' AND username = 'host-console' ORDER BY seq DESC LIMIT 5) t"
  # audit chain: each side's checker on its own database, then on the database the other side wrote
  cli "audit-verify (own writes)" "$E" audit-verify -- python /parity/identity_chain_check.py
  CLI_PY_DB=rs CLI_RS_DB=py cli "audit-verify (the other side's writes)" "$E" audit-verify -- python /parity/identity_chain_check.py
  CLI_CHECKS=$((CLI_CHECKS+1))
  grep -q "verify_chain={'ok': True, " "$T/cli-rs" || { CLI_FAILS=$((CLI_FAILS+1)); echo "FAIL cli audit-verify: the chain written by modulesctl does not verify: $(head -1 "$T/cli-rs")"; }
  sql_each "SET session_replication_role = replica; UPDATE za_audit_logs SET username = 'someone-else' WHERE seq = (SELECT max(seq) - 2 FROM za_audit_logs)"
  cli "audit-verify (a row altered)" "$E" audit-verify -- python /parity/identity_chain_check.py
  sql_each "SET session_replication_role = replica; DELETE FROM za_audit_logs WHERE seq = (SELECT max(seq) - 4 FROM za_audit_logs)"
  cli "audit-verify (a row deleted)" "$E" audit-verify -- python /parity/identity_chain_check.py
  set -e
fi
if [ -n "${KEEP_LOGS:-}" ]; then docker logs sr-identity-rs$SUF > "$KEEP_LOGS/rs.log" 2>&1 || true; docker logs sr-identity-py$SUF > "$KEEP_LOGS/py.log" 2>&1 || true; cp "$T/out.txt" "$KEEP_LOGS/out.txt"; fi
tail -4 "$T/out.txt"
echo "console tools: $CLI_CHECKS checks, $CLI_FAILS fails"
[ "$ROUTES_OK" = 1 ] && grep -q "^FAILS: 0$" "$T/out.txt" && [ "$CLI_FAILS" = 0 ]
