#!/bin/bash
# Python-vs-Rust differential run of the subprocess executors (ansible_playbook,
# run_ansible_playbook = test-connection's dispatch, salt_ssh_command, salt_ssh_state).
#
# Both sides run inside the stack-automation-service image against the same stub
# inventory-service (automation_exec_b2_invsrv.py) and the same stub binaries
# (automation_exec_b2_stub.py as ssh-agent/ssh-add/ansible-vault/ansible-playbook/salt-ssh),
# which record argv, env order, cwd, fd tables, sessions, stdin and the files written for them.
# The Rust side is the ignored test exec::ansible_harness::b2_harness; its lines come from a
# Redis subscription so they are masked exactly as the runner masks them.
#
# usage: run_automation_exec_b2.sh [<test-binary path inside the volume>]
#   env: B2_VOL (cargo volume, default sr-automation-b2-cache), B2_ONLY (one scenario)
set -euo pipefail
export DOCKER_CONTEXT=${DOCKER_CONTEXT:-colima}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
VOL=${B2_VOL:-sr-automation-b2-cache}
NET=sr-automation-b2-net
BIN=${1:-}
if [ -z "$BIN" ]; then
  BIN=$(docker run --rm -v "$VOL":/cache seyalrun-rust-dev sh -c \
    'ls -t /cache/target-b2/debug/deps/automation_service-* 2>/dev/null | grep -v "\.d$" | head -1')
fi
[ -n "$BIN" ] || { echo "no test binary: cargo test --no-run -p automation-service first"; exit 2; }
docker run --rm -v "$VOL":/cache seyalrun-rust-dev sh -c 'mkdir -p /cache/b2-out && chmod 777 /cache/b2-out'
docker network create "$NET" >/dev/null 2>&1 || true
docker rm -f sr-automation-b2-redis >/dev/null 2>&1 || true
docker run -d --name sr-automation-b2-redis --network "$NET" redis:7-alpine >/dev/null
trap 'docker rm -f sr-automation-b2-redis >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1 || true' EXIT
docker run --rm --name sr-automation-b2-run --network "$NET" \
  -v "$REPO/core/services/automation-service":/svc:ro -v "$REPO/core/libs":/libs:ro \
  -v "$HERE":/p:ro -v "$VOL":/cache -e PYTHONPATH=/svc:/ -e B2_BIN="$BIN" -e B2_ONLY="${B2_ONLY:-}" \
  stack-automation-service bash /p/automation_exec_b2_inner.sh
