#!/bin/bash
# b1 parity run: ssh.rs / bash.rs / account.rs / hostops.rs against the real Python.
#
#  1. a throwaway sshd (linuxserver/openssh-server, user tester, sudo with password),
#     a Redis and the stub inventory (automation_exec_b1_invsrv.py), on sr-automation-b1-net;
#  2. live SSH replay: the Rust test exec::ssh_live::b1_live_ssh against tests/b1_ssh_live.jsonl
#     (recorded from asyncssh by automation_exec_b1_{sshrun,ssherr,hostkey}.py);
#  3. executor diff: automation_exec_b1_scenarios.json through the Python executors
#     (automation_exec_b1_pyrun.py) and the Rust ones (exec::ssh_harness::b1_executors),
#     compared by automation_exec_b1_compare.py.
#
# usage: run_automation_exec_b1.sh [<test-binary path inside the volume>]
#   env: B1_VOL (cargo volume, default sr-automation-b1-cache), B1_ONLY (one scenario),
#        B1_KEEP=1 (leave the containers running)
set -euo pipefail
export DOCKER_CONTEXT=${DOCKER_CONTEXT:-colima}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
VOL=${B1_VOL:-sr-automation-b1-cache}
NET=sr-automation-b1-net
SSHD=sr-automation-b1-sshd
PASS=Pw-123456
BIN=${1:-}
if [ -z "$BIN" ]; then
  BIN=$(docker run --rm -v "$VOL":/cache seyalrun-rust-dev sh -c \
    'ls -t /cache/target-b1/debug/deps/automation_service-* 2>/dev/null | grep -v "\.d$" | head -1')
fi
[ -n "$BIN" ] || { echo "no test binary: cargo test --no-run -p automation-service first"; exit 2; }

docker network create "$NET" >/dev/null 2>&1 || true
if ! docker ps --format '{{.Names}}' | grep -qx "$SSHD"; then
  docker rm -f "$SSHD" >/dev/null 2>&1 || true
  docker run -d --name "$SSHD" --network "$NET" -e PUID=1000 -e PGID=1000 -e PASSWORD_ACCESS=true \
    -e USER_NAME=tester -e USER_PASSWORD="$PASS" -e SUDO_ACCESS=true lscr.io/linuxserver/openssh-server >/dev/null
  for _ in $(seq 60); do docker exec "$SSHD" sh -c 'nc -z 127.0.0.1 2222' 2>/dev/null && break; sleep 1; done
  docker exec "$SSHD" sh -c 'apk add --no-cache bash shadow >/dev/null 2>&1 || true'
  # sudo prints its lecture once per user: without this only the side that runs first sees it.
  docker exec "$SSHD" sh -c 'echo "Defaults lecture=never" > /etc/sudoers.d/00-nolecture; chmod 440 /etc/sudoers.d/00-nolecture'
  # OpenSSH >= 9.8 penalises a source after failed logins / aborted handshakes and then drops its
  # connections; the replay makes many of both from one address.
  docker exec "$SSHD" sh -c 'printf "PerSourcePenalties no\nMaxStartups 200:30:400\n" >> /config/sshd/sshd_config; kill $(pgrep -o sshd.pam)'
  sleep 2
  for _ in $(seq 60); do docker exec "$SSHD" sh -c 'nc -z 127.0.0.1 2222' 2>/dev/null && break; sleep 1; done
fi
HOSTKEY=$(docker exec "$SSHD" sh -c 'cut -d" " -f1-2 /config/ssh_host_keys/ssh_host_ed25519_key.pub')
docker rm -f sr-automation-b1-redis sr-automation-b1-inv >/dev/null 2>&1 || true
docker run -d --name sr-automation-b1-redis --network "$NET" redis:7-alpine >/dev/null
docker run -d --name sr-automation-b1-inv --network "$NET" -v "$HERE":/p:ro stack-automation-service \
  python /p/automation_exec_b1_invsrv.py 8099 >/dev/null
cleanup() {
  [ "${B1_KEEP:-}" = 1 ] && return
  docker rm -f sr-automation-b1-redis sr-automation-b1-inv "$SSHD" "$SSHD-nopw" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Shared inputs: an ed25519 key for the ssh_key scenarios, the signing key for X-Caller-Token.
docker run --rm -v "$VOL":/cache seyalrun-rust-dev sh -c 'mkdir -p /cache/b1-out && chmod 777 /cache/b1-out'  # the service image is not root
docker run --rm -v "$VOL":/cache stack-automation-service python -c '
import asyncssh, base64, os
os.makedirs("/cache/b1-out", exist_ok=True)
open("/cache/b1-out/key.pem", "w").write(asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode())
der = bytes.fromhex("302e020100300506032b657004220420") + bytes(range(1, 33))
open("/cache/b1-out/signing", "w").write(base64.b64encode(der).decode())'
SIGN=$(docker run --rm -v "$VOL":/cache alpine cat /cache/b1-out/signing 2>/dev/null)
COMMON=(-e SERVICE_JWT_SECRET=b1-jwt-secret-0123456789abcdef -e AUTOMATION_SIGNING_KEY="$SIGN"
        -e INVENTORY_SERVICE_URL=http://sr-automation-b1-inv:8099 -e REDIS_URL=redis://sr-automation-b1-redis:6379/0
        -e B1_SCENARIOS=/p/automation_exec_b1_scenarios.json -e B1_SSHD="$SSHD" -e B1_PASS="$PASS"
        -e B1_KEYFILE=/cache/b1-out/key.pem -e B1_ONLY="${B1_ONLY:-}")
sleep 1

echo "== live SSH replay (Rust vs recorded asyncssh)"
docker run --rm --name sr-automation-b1-live --network "$NET" -v "$VOL":/cache \
  -e B1_SSHD_HOST="$SSHD" -e B1_SSH_USER=tester -e B1_SSH_PASS="$PASS" -e B1_HOSTKEY="$HOSTKEY" \
  -e B1_BLACKHOLE="${B1_BLACKHOLE:-}" seyalrun-rust-dev \
  "$BIN" --ignored --exact exec::ssh_live::b1_live_ssh --nocapture 2>&1 | grep -v "^$" | tail -${B1_TAIL:-40}

echo "== executor diff"
# Accounts whose ~/.ssh (or authorized_keys) is a symlink the account planted: a key push or
# rotation must refuse it, and root must not have written through it.
docker exec "$SSHD" sh -c '
  for u in b1linkdir b1linkfile; do id $u >/dev/null 2>&1 || adduser -D $u; rm -rf /home/$u/.ssh; done
  rm -rf /etc/b1-planted /etc/b1-planted-file; mkdir /etc/b1-planted; : > /etc/b1-planted-file
  ln -s /etc/b1-planted /home/b1linkdir/.ssh
  mkdir /home/b1linkfile/.ssh; chown b1linkfile /home/b1linkfile/.ssh; ln -s /etc/b1-planted-file /home/b1linkfile/.ssh/authorized_keys'
# A second sshd whose login has a NOPASSWD sudo rule and a password that is itself a command: sudo
# never reads the password line there, and nothing may run it (scenarios *-nopasswd;
# "b1-password-was-run" must not appear). The image's sshd runs as its one user, so this cannot
# be a second account on the first server.
docker rm -f "$SSHD-nopw" >/dev/null 2>&1 || true
docker run -d --name "$SSHD-nopw" --network "$NET" -e PUID=1000 -e PGID=1000 -e PASSWORD_ACCESS=true \
  -e USER_NAME=tester -e USER_PASSWORD="echo b1-password-was-run" -e SUDO_ACCESS=true lscr.io/linuxserver/openssh-server >/dev/null
for _ in $(seq 60); do docker exec "$SSHD-nopw" sh -c 'nc -z 127.0.0.1 2222' 2>/dev/null && break; sleep 1; done
docker exec "$SSHD-nopw" sh -c 'apk add --no-cache bash shadow >/dev/null 2>&1 || true
  echo "Defaults lecture=never" > /etc/sudoers.d/00-nolecture; chmod 440 /etc/sudoers.d/00-nolecture
  echo "tester ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
  printf "PerSourcePenalties no\n" >> /config/sshd/sshd_config; kill $(pgrep -o sshd.pam)'
sleep 2
for _ in $(seq 60); do docker exec "$SSHD-nopw" sh -c 'nc -z 127.0.0.1 2222' 2>/dev/null && break; sleep 1; done
docker exec "$SSHD-nopw" sh -c 'su tester -s /bin/sh -c "sudo -n true"' || { echo "the NOPASSWD rule is not in effect"; exit 2; }
docker run --rm --name sr-automation-b1-py --network "$NET" --tmpfs /tmp \
  -v "$REPO/core/services/automation-service":/svc:ro -v "$REPO/core/libs":/libs:ro -v "$HERE":/p:ro -v "$VOL":/cache \
  -e PYTHONPATH=/svc:/ -e DB_PASSWORD=x "${COMMON[@]}" stack-automation-service \
  sh -c 'python /p/automation_exec_b1_pyrun.py > /cache/b1-out/py.jsonl 2>/cache/b1-out/py.err; tail -3 /cache/b1-out/py.err'
docker run --rm --name sr-automation-b1-rs --network "$NET" --tmpfs /tmp -v "$HERE":/p:ro -v "$VOL":/cache \
  "${COMMON[@]}" -e B1_OUT=/cache/b1-out/rs.jsonl seyalrun-rust-dev \
  "$BIN" --ignored --exact exec::ssh_harness::b1_executors 2>&1 | grep -E "test result|panicked" || true
docker run --rm -v "$HERE":/p:ro -v "$VOL":/cache stack-automation-service \
  python /p/automation_exec_b1_compare.py /cache/b1-out/py.jsonl /cache/b1-out/rs.jsonl /p/automation_exec_b1_scenarios.json
# Nothing may have been written through the planted symlinks (by either side).
docker exec "$SSHD" sh -c 'n=$(ls -A /etc/b1-planted | wc -l); s=$(wc -c < /etc/b1-planted-file); o=$(stat -c "%U" /etc/b1-planted /etc/b1-planted-file | sort -u | tr "\n" " ")
  echo "symlink targets: $n file(s) in the planted directory, $s byte(s) in the planted file, owner(s): $o"; [ "$n" = 0 ] && [ "$s" = 0 ] && [ "$o" = "root " ]'
