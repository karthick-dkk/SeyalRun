#!/bin/bash
# Re-freeze FastAPI's generated docs for a Rust port: GET /openapi.json, /docs, /docs/oauth2-redirect and /redoc
# answered by the Python service (the oracle), written byte for byte to rust/crates/<svc>-service/src/docs/
# (openapi.json, docs.html, oauth2-redirect.html, redoc.html), which the port serves with include_str!.
# Run it after any change to the Python models or routes, then rebuild; the parity runs compare the bytes.
#
#   rust/parity/refresh_docs.sh identity|terminal|posture|inventory [...]
#   SRC=1 rust/parity/refresh_docs.sh identity     mount core/services/<svc>-service/app and core/libs over the
#                                                  image's copy (the working tree, as run_identity_parity.sh does)
#
# Docker only: the stack image stack-<svc>-service runs the app in-process (Starlette TestClient, lifespan not
# entered, so no database is touched) with the env of the running stack container (settings validation).
set -euo pipefail
export DOCKER_CONTEXT=${DOCKER_CONTEXT:-colima}
cd "$(dirname "$0")/../.."
[ $# -gt 0 ] || { sed -n 2,11p "$0"; exit 2; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
for svc in "$@"; do
  out="rust/crates/$svc-service/src/docs"
  [ -d "rust/crates/$svc-service" ] || { echo "no crate rust/crates/$svc-service" >&2; exit 2; }
  docker inspect "stack-$svc-service-1" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E '^[A-Z_]+=' > "$T/env"
  mnt=(-e PYTHONDONTWRITEBYTECODE=1)
  [ -z "${SRC:-}" ] || mnt+=(-v "$PWD/core/services/$svc-service/app:/app/app:ro" -v "$PWD/core/libs:/app/libs:ro")
  mkdir -p "$out"
  docker run --rm -i --env-file "$T/env" "${mnt[@]}" -v "$PWD/$out:/out" -w /app "stack-$svc-service" python - <<'PY'
import sys
sys.path.insert(0, "/app")
from starlette.testclient import TestClient
from app.main import app
c = TestClient(app)  # not entered: no lifespan
for path, name in (("/openapi.json", "openapi.json"), ("/docs", "docs.html"),
                   ("/docs/oauth2-redirect", "oauth2-redirect.html"), ("/redoc", "redoc.html")):
    r = c.get(path)
    assert r.status_code == 200, (path, r.status_code)
    open(f"/out/{name}", "wb").write(r.content)
    print(f"{path}: {r.headers['content-type']}, {len(r.content)} bytes")
PY
  echo "refreshed $out"
done
