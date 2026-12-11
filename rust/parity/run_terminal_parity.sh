#!/bin/bash
# Python vs Rust terminal-service, Docker only, over real WebSocket sessions.
#
#   rust/parity/run_terminal_parity.sh            build the Rust binary, start everything, run terminal_diff.py, clean up
#   KEEP=1 ...                                    leave the sr-terminal-* containers running afterwards
#   SKIP_BUILD=1 ...                              reuse the debug binary already in volume sr-terminal-target
#   SKIP_RS=1 ...                                 only start/probe the Python side (record mode)
#   ONLY='sftp,host key' ...                      only the checks whose name starts with one of these
#   NO_LOCK=1 ...                                 do not take /tmp/sr-parity.lock (the caller holds it)
#   VOL_PREFIX=sr-mine ...                        build volumes <prefix>-work/-target/-cargo/-git (default sr-terminal)
#
# The Python side is the WORKING TREE (app/ and core/libs mounted over the image's copy), the Rust side the binary
# just built from it: a change made on both sides is compared as changed.
#
# Steps: route diff (terminal_routes_diff.py: Python route table vs the Rust one, static + live), the
# differential run (terminal_diff.py), then a scan of both sides' logs for the fixture secrets.
# The run takes /tmp/sr-parity.lock (parity runs share the local stack) once the build is done.
#
# What it starts (all on network stack_seyalrun_net, every name sr-terminal-*):
#   sshd1..sshd4      throw-away OpenSSH servers (alpine): password user alice, key users bob/carol (ed25519, rsa,
#                     passphrase), SFTP, TCP forwarding (sshd2/sshd4 are ProxyJump hops), a symlink /tmp/escape -> /etc
#   stub-py, stub-rs  recording stand-ins for identity/inventory/recording (terminal_stub.py), one per side
#   py-a / rs-a       "open" instances: no SSH_KNOWN_HOSTS_PATH, short idle timeout and policy refresh
#   py-b / rs-b       "strict" instances: SSH_KNOWN_HOSTS_PATH set (host-key verification on)
#   Postgres          the stack's, but two throw-away databases (sr_terminal_py / sr_terminal_rs) made from the
#                     schema of seyalrun_terminal, so neither side's pending-session reaper can touch the other
#                     or the stack's own terminal-service
# A throw-away gateway key signs every user identity, the service secret and the caller key come from the stack.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
REPO=$PWD
NET=stack_seyalrun_net
PFX=sr-terminal
T=$(mktemp -d)
NAMES="$PFX-sshd1 $PFX-sshd2 $PFX-sshd3 $PFX-sshd4 $PFX-stub-py $PFX-stub-rs $PFX-py-a $PFX-rs-a $PFX-py-b $PFX-rs-b"
LOCK=/tmp/sr-parity.lock
HAVE_LOCK=
cleanup() {
  [ -n "${KEEP:-}" ] || { docker rm -f $NAMES >/dev/null 2>&1; docker volume rm -f $PFX-fx $PFX-kh >/dev/null 2>&1; } || true
  rm -rf "$T"
  [ -z "$HAVE_LOCK" ] || rmdir "$LOCK" 2>/dev/null || true
}
trap cleanup EXIT

PYIMG=stack-terminal-service
VOLP=${VOL_PREFIX:-sr-terminal}
DEV=seyalrun-rust-dev

# ---------------------------------------------------------------- Rust binary (private workspace copy)
if [ -z "${SKIP_RS:-}" ] && [ -z "${SKIP_BUILD:-}" ]; then
  echo ">> building terminal-service (debug) in a private workspace copy"
  docker run --rm -v "$REPO/rust":/rustsrc:ro -v $VOLP-work:/w -v $VOLP-target:/cache/target \
    -v $VOLP-cargo:/opt/cargo/registry -v $VOLP-git:/opt/cargo/git $DEV bash -c '
    set -e; mkdir -p /w/rust/crates; cd /rustsrc
    [ -f /w/rust/Cargo.lock ] || cp Cargo.lock /w/rust/Cargo.lock
    cp Cargo.toml /w/rust/Cargo.toml
    for c in sr-servicetoken sr-pyjson sr-elevation terminal-service; do rm -rf /w/rust/crates/$c; cp -r crates/$c /w/rust/crates/$c; done
    sed -i "s#members = .*#members = [\"crates/*\"]#" /w/rust/Cargo.toml
    # debug sections are dropped at link time: the Docker VM is small and shared, and linking the
    # full debug binary (200 MB) gets ld killed when other builds run next to this one
    cd /w/rust && set -o pipefail && cargo rustc -p terminal-service --bin terminal-service -- \
      -C link-arg=-Wl,--strip-debug -C link-arg=-Wl,--no-keep-memory 2>&1 | tail -5'
fi

# ---------------------------------------------------------------- the stack is shared: one parity run at a time
if [ -z "${NO_LOCK:-}" ]; then
  until mkdir "$LOCK" 2>/dev/null; do sleep 5; done
  HAVE_LOCK=1
fi
docker rm -f $NAMES >/dev/null 2>&1 || true

# ---------------------------------------------------------------- throw-away sshd image + two servers
docker build -q -t $PFX-sshd - >/dev/null <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache openssh openssh-sftp-server openssh-keygen \
 && for u in alice bob carol; do adduser -D -s /bin/sh $u && echo "$u:${u}pw" | chpasswd; done \
 && printf 'Port 22\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nAllowTcpForwarding yes\nUsePAM no\nPermitRootLogin no\nLogLevel ERROR\nSubsystem sftp internal-sftp\nPidFile none\n' > /etc/ssh/sshd_config \
 && mkdir -p /home/bob/.ssh /home/carol/.ssh && chown bob /home/bob/.ssh && chown carol /home/carol/.ssh
CMD ["sh","-c","ssh-keygen -A >/dev/null && exec /usr/sbin/sshd -D -e"]
EOF
for n in sshd1 sshd2 sshd3 sshd4; do
  docker run -d --name $PFX-$n --network $NET $PFX-sshd >/dev/null
done

for n in sshd1 sshd2 sshd3 sshd4; do
  for i in $(seq 30); do docker exec $PFX-$n test -f /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null && break; sleep 1; done
done
# ---------------------------------------------------------------- login fixtures on the servers
# (volumes + docker cp, never bind mounts of the temp dir: the Docker VM cannot see the host's /var/folders)
FXV=$PFX-fx; KHV=$PFX-kh
docker volume rm -f $FXV $KHV >/dev/null 2>&1 || true
docker volume create $FXV >/dev/null; docker volume create $KHV >/dev/null
docker run --rm -v $FXV:/fx $PFX-sshd sh -c '
  ssh-keygen -q -t ed25519 -N "" -f /fx/bob_ed25519 && ssh-keygen -q -t rsa -b 2048 -N "" -f /fx/bob_rsa \
  && ssh-keygen -q -t rsa -b 2048 -m PEM -N "" -f /fx/bob_rsa_pem && ssh-keygen -q -t ed25519 -N hunter2 -f /fx/carol_ed25519 \
  && ssh-keygen -q -t ed25519 -N "" -f /fx/mallory_ed25519 \
  && ssh-keygen -q -t rsa -b 2048 -m PEM -N hunter2 -f /fx/carol_rsa_pem && chmod a+r /fx/*'
fxcat() { docker run --rm -v $FXV:/fx $PFX-sshd sh -c "cat $*"; }
BOBKEYS=$(fxcat /fx/bob_ed25519.pub /fx/bob_rsa.pub /fx/bob_rsa_pem.pub); CAROLKEY=$(fxcat /fx/carol_ed25519.pub /fx/carol_rsa_pem.pub)
for n in sshd1 sshd2 sshd3 sshd4; do
  docker exec -e K="$BOBKEYS" $PFX-$n sh -c 'echo "$K" > /home/bob/.ssh/authorized_keys && chown bob /home/bob/.ssh/authorized_keys && chmod 600 /home/bob/.ssh/authorized_keys'
  docker exec -e K="$CAROLKEY" $PFX-$n sh -c 'echo "$K" > /home/carol/.ssh/authorized_keys && chown carol /home/carol/.ssh/authorized_keys && chmod 600 /home/carol/.ssh/authorized_keys'
  docker exec $PFX-$n sh -c 'echo hello-from-target > /tmp/hello.txt; chmod 644 /tmp/hello.txt; mkdir -p /tmp/dir1 && chmod 777 /tmp/dir1; echo inner > /tmp/dir1/inner.txt; chmod 644 /tmp/dir1/inner.txt; ln -sfn /etc /tmp/escape; ln -sfn /tmp/dir1 /tmp/inlink; truncate -s 1100M /tmp/huge.bin; chmod 644 /tmp/huge.bin; chmod 1777 /tmp'
done
for n in sshd1 sshd2 sshd3 sshd4; do docker inspect $PFX-$n --format '{{(index .NetworkSettings.Networks "'$NET'").IPAddress}}'; done > "$T/ips.txt"
docker run --rm -v $FXV:/fx -e IPS="$(cat "$T/ips.txt")" $PFX-sshd sh -c 'echo "$IPS" > /fx/ips.txt'

# ---------------------------------------------------------------- keys, secrets, databases
docker inspect stack-terminal-service-1 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -E "^(DB_|SERVICE_JWT_SECRET|TERMINAL_SIGNING_KEY|TERMINAL_SIGNING_PUB)" > "$T/base.env"
docker run --rm -i $PYIMG python - > "$T/gw.keys" <<'PY'
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k=Ed25519PrivateKey.generate()
print(base64.b64encode(k.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption())).decode())
print(base64.b64encode(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo)).decode())
PY
PRIV=$(sed -n 1p "$T/gw.keys"); PUB=$(sed -n 2p "$T/gw.keys")
docker run --rm -v $FXV:/fx -e P="$PRIV" $PFX-sshd sh -c 'echo "$P" > /fx/gw_priv'   # throw-away key, kept for KEEP=1 probing
SECRET=$(grep '^SERVICE_JWT_SECRET=' "$T/base.env" | cut -d= -f2-)
TPUB=$(grep '^TERMINAL_SIGNING_PUB=' "$T/base.env" | cut -d= -f2- || true)
[ -n "$TPUB" ] || TPUB=$(docker exec stack-terminal-service-1 printenv TERMINAL_SIGNING_PUB)
DBPW=$(grep '^DB_PASSWORD=' "$T/base.env" | cut -d= -f2-)
docker exec stack-postgres-1 pg_dump -U seyalrun -s seyalrun_terminal > "$T/schema.sql"
for s in py rs; do
  docker exec stack-postgres-1 psql -U seyalrun -d postgres -qc "DROP DATABASE IF EXISTS sr_terminal_$s WITH (FORCE)" -c "CREATE DATABASE sr_terminal_$s"
  docker exec -i stack-postgres-1 psql -U seyalrun -d sr_terminal_$s -q < "$T/schema.sql" >/dev/null
done

# ---------------------------------------------------------------- stubs
for s in py rs; do
  docker run -d --name $PFX-stub-$s --network $NET -v "$REPO/rust/parity":/h:ro -e SERVICE_JWT_SECRET="$SECRET" -e TERMINAL_SIGNING_PUB="$TPUB" \
    $PYIMG python -I /h/terminal_stub.py 9000 >/dev/null
done

# ---------------------------------------------------------------- known_hosts for the strict instances
HK1=$(docker exec $PFX-sshd1 cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)
HK2=$(docker exec $PFX-sshd2 cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)
HK4RSA=$(docker exec $PFX-sshd4 cut -d' ' -f1,2 /etc/ssh/ssh_host_rsa_key.pub)
# sshd1 plain, sshd2 hashed, sshd3 listed with sshd1's key (so it presents a CHANGED key), [sshd1]:2222 only on another port,
# sshd4 listed with its RSA key only (the client has to ask for the key type it can verify); nothing is listed by IP
docker run --rm -v $KHV:/kh -e P1="$PFX-sshd1 $HK1" -e P2="$PFX-sshd2 $HK2" -e P3="$PFX-sshd3 $HK1" -e P4="[$PFX-sshd1]:2222 $HK1" \
  -e P5="$PFX-sshd4 $HK4RSA" $PFX-sshd sh -c '
  echo "$P2" > /tmp/h && ssh-keygen -H -f /tmp/h >/dev/null 2>&1
  { echo "# parity fixture"; echo "$P1"; echo "$P3"; echo "$P4"; echo "$P5"; cat /tmp/h; } > /kh/known_hosts; chmod 644 /kh/known_hosts'

# ---------------------------------------------------------------- the four services under test
common=(--network $NET --env-file "$T/base.env" -e GATEWAY_SIGNING_PUB="$PUB" -e DB_SSLMODE=disable -e LOG_LEVEL=INFO
  -e INVENTORY_SERVICE_URL=http://STUB:9000 -e IDENTITY_SERVICE_URL=http://STUB:9000 -e RECORDING_SERVICE_URL=http://STUB:9000)
start() { # side kind extra...
  local side=$1 kind=$2; shift 2
  local env=("${common[@]}"); env=("${env[@]//STUB/$PFX-stub-$side}")
  if [ $side = py ]; then
    docker run -d --name $PFX-$side-$kind "${env[@]}" -e TERMINAL_DB_NAME=sr_terminal_$side -e LOG_PATH=/tmp/t.jsonl "$@" \
      -v "$REPO/core/services/terminal-service/app":/app/app:ro -v "$REPO/core/libs":/app/libs:ro $PYIMG >/dev/null
  else
    docker run -d --name $PFX-$side-$kind "${env[@]}" -e TERMINAL_DB_NAME=sr_terminal_$side -e LOG_PATH=/tmp/t.jsonl -e BIND=0.0.0.0:8103 "$@" \
      -v $VOLP-target:/cache/target $DEV /cache/target/debug/terminal-service >/dev/null
  fi
}
for side in py rs; do
  [ $side = rs ] && [ -n "${SKIP_RS:-}" ] && continue
  start $side a -e IDLE_TIMEOUT_SECONDS=5 -e TERMINAL_POLICY_REFRESH_SECONDS=2 -e SSH_SHELL_TIMEOUT=10 -e TERMINAL_RECORDING_MAX_FRAMES=50
  start $side b -e SSH_KNOWN_HOSTS_PATH=/kh/known_hosts -v $KHV:/kh:ro
done
for i in $(seq 40); do
  ok=1
  for n in py-a py-b ${SKIP_RS:+} $([ -z "${SKIP_RS:-}" ] && echo rs-a rs-b); do
    docker exec $PFX-stub-py python -c "import urllib.request;urllib.request.urlopen('http://$PFX-$n:8103/health')" 2>/dev/null || ok=0
  done
  [ $ok = 1 ] && break; sleep 1
done

# ---------------------------------------------------------------- route diff (Python route table vs the port)
RC=0
if [ -z "${SKIP_RS:-}" ] && [ -z "${ONLY:-}" ]; then
  docker run --rm --network $NET -v "$REPO/rust/parity":/h:ro -v "$REPO/rust/crates/terminal-service/src":/rs-src:ro \
    -e RS_URL=http://$PFX-rs-a:8103 -e RS_SRC=/rs-src -e GATEWAY_TEST_PRIV="$PRIV" -e SERVICE_JWT_SECRET="$SECRET" -e DB_PASSWORD="$DBPW" \
    $PYIMG python /h/terminal_routes_diff.py | tee "$T/routes.txt" | tail -4 || true
  tail -1 "$T/routes.txt" | grep -q "FAILS: 0" || RC=1
fi

# ---------------------------------------------------------------- the differential run
docker run --rm --network $NET -v "$REPO/rust/parity":/h:ro -e PFX=$PFX -e SKIP_RS="${SKIP_RS:-}" -e ONLY="${ONLY:-}" \
  -v $FXV:/fx:ro -e GATEWAY_TEST_PRIV="$PRIV" -e SERVICE_JWT_SECRET="$SECRET" -e DB_PASSWORD="$DBPW" -e KEEP_RUN="${KEEP:-}" \
  $PYIMG python -I /h/terminal_diff.py | tee "$T/out.txt" | { [ -n "${QUIET:-}" ] && grep -vE "^ok " || cat; } || true

# ---------------------------------------------------------------- no credential may reach a log
# Fixture secrets: the two passwords, the key passphrase, any private key block, the service secret, the gateway key.
LEAKS=0
for n in py-a py-b rs-a rs-b; do
  docker inspect $PFX-$n >/dev/null 2>&1 || continue
  { docker logs $PFX-$n 2>&1; docker exec $PFX-$n cat /tmp/t.jsonl 2>/dev/null; } > "$T/log-$n.txt" || true
  hits=$(grep -cE "alicepw|not-the-password|hunter2|PRIVATE KEY" "$T/log-$n.txt" || true)
  hits2=$(grep -cF -e "$SECRET" -e "$PRIV" "$T/log-$n.txt" || true)
  echo "secret scan $PFX-$n: $((hits + hits2)) line(s) with a fixture secret ($(wc -l < "$T/log-$n.txt" | tr -d ' ') log lines)"
  case $n in rs-*) LEAKS=$((LEAKS + hits + hits2));; esac
done
[ "$LEAKS" = 0 ] || { echo "FAIL: the Rust service logged a fixture secret"; RC=1; }
[ -z "${KEEP_LOGS:-}" ] || { mkdir -p "$KEEP_LOGS" && cp "$T"/log-*.txt "$T"/*.txt "$KEEP_LOGS"/ 2>/dev/null || true; }
tail -1 "$T/out.txt"
tail -1 "$T/out.txt" | grep -q "FAILS: 0" || RC=1
exit $RC
