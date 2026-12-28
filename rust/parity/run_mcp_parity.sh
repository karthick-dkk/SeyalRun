#!/bin/bash
# Python vs Rust mcp-server, Docker only. Needs the local stack (stack-mcp-server-1 on network
# stack_seyalrun_net; see docs/local stack testing) and a built debug binary in the sr-cache volume:
#   docker run --rm -v "$PWD":/repo -v sr-cache:/cache -w /repo/rust seyalrun-rust-dev cargo build -p mcp-server
# Disposable containers named sr-mcp-*: an api-gateway stand-in that records what each service sends
# (rust/parity/mcp_mock_gateway.py), and three Python/Rust pairs (MCP_PUBLIC_ORIGIN pinned, not pinned,
# gateway unreachable). The stack's own containers are not touched. mcp-server holds no secret, so
# nothing is copied from the stack but the image.
set -euo pipefail
export DOCKER_CONTEXT=colima
cd "$(dirname "$0")/../.."
STACK=stack-mcp-server-1
cleanup() { for n in $(docker ps -a --format '{{.Names}}' | grep '^sr-mcp-' || true); do docker rm -f "$n" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT
cleanup

docker run -d --name sr-mcp-gw --network stack_seyalrun_net -e MOCK_SRC="$(cat rust/parity/mcp_mock_gateway.py)" \
  stack-mcp-server python -u -c 'import os;exec(os.environ["MOCK_SRC"])' >/dev/null
start_pair() { # suffix, extra -e args
  local s=$1; shift
  docker run -d --name "sr-mcp-py$s" --network stack_seyalrun_net -e GATEWAY_URL=http://sr-mcp-gw:8000 "$@" stack-mcp-server >/dev/null
  docker run -d --name "sr-mcp-rs$s" --network stack_seyalrun_net -e GATEWAY_URL=http://sr-mcp-gw:8000 "$@" \
    -v sr-cache:/cache seyalrun-rust-dev /cache/target/debug/mcp-server >/dev/null
}
start_pair "" -e MCP_PUBLIC_ORIGIN=https://mcp.parity.example
start_pair "u" -e MCP_PUBLIC_ORIGIN=
docker run -d --name sr-mcp-pyd --network stack_seyalrun_net -e GATEWAY_URL=http://sr-mcp-nowhere:8000 -e MCP_PUBLIC_ORIGIN= stack-mcp-server >/dev/null
docker run -d --name sr-mcp-rsd --network stack_seyalrun_net -e GATEWAY_URL=http://sr-mcp-nowhere:8000 -e MCP_PUBLIC_ORIGIN= \
  -v sr-cache:/cache seyalrun-rust-dev /cache/target/debug/mcp-server >/dev/null

for i in $(seq 60); do
  docker exec "$STACK" python -c "
import httpx
for h in ('sr-mcp-py','sr-mcp-rs','sr-mcp-pyu','sr-mcp-rsu','sr-mcp-pyd','sr-mcp-rsd'): httpx.get(f'http://{h}:8110/health').raise_for_status()
httpx.get('http://sr-mcp-gw:8000/__log').raise_for_status()" 2>/dev/null && break
  sleep 1
done
docker exec -i \
  -e PY_URL=http://sr-mcp-py:8110 -e RS_URL=http://sr-mcp-rs:8110 -e PYU_URL=http://sr-mcp-pyu:8110 -e RSU_URL=http://sr-mcp-rsu:8110 \
  -e PYD_URL=http://sr-mcp-pyd:8110 -e RSD_URL=http://sr-mcp-rsd:8110 -e GW=http://sr-mcp-gw:8000 \
  "$STACK" python - < rust/parity/mcp_diff.py | tee /dev/stderr | tail -1 | grep -q "FAILS: 0"
