#!/usr/bin/env python3
"""Route diff: Python posture-service (the oracle) against the Rust port. Docker only; nothing builds.

  rust/parity/posture_routes_diff.py [TARGET_VOL]      (default volume sr-posture-cache, binary target/debug)

1. The Python app's route table, dumped from the stack-posture-service image (same filter as the parity run).
2. The Rust binary's table (`posture-service --routes`).
3. Every Python route probed on a running Rust instance (no DB, no upstreams, no credentials): a route still
   wired to the UNPORTED fallback answers 501 "UNPORTED ..." before any auth check; a ported route answers
   with its own auth / validation / data errors. Path parameters get a sample value.

Prints MISSING (in Python, not in Rust), EXTRA (in Rust only), UNPORTED (in both tables, not implemented)
and a last line "MISSING ROUTES: n" where n = missing + unported. Exit status 0 only when n == 0 and the
two tables are identical (same order is not required, Starlette's first-match order is checked by the parity run).
"""
import json
import os
import subprocess
import sys

VOL = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TARGET_VOL", "sr-posture-cache")
BIN = os.environ.get("RS_BIN", "/cache/target/debug/posture-service")
ENV = {"DOCKER_CONTEXT": os.environ.get("DOCKER_CONTEXT", "colima"), **os.environ}

PY_DUMP = r"""
from app.main import app
for r in app.routes:
    m = sorted(getattr(r, 'methods', None) or [])
    if r.path.startswith(('/api', '/health', '/metrics')) or r.path in ('/openapi.json', '/docs', '/docs/oauth2-redirect', '/redoc'):
        for x in m:
            print(x, r.path)
"""

PROBE = r"""
import json, os, re, subprocess, sys, time, urllib.request, urllib.error
routes = json.loads(sys.argv[1])
env = dict(os.environ, DB_PASSWORD="x", SERVICE_JWT_SECRET="x" * 40, DB_HOST="127.0.0.1", DB_PORT="9", DB_SSLMODE="disable",
           LOG_PATH="/dev/null", BIND="127.0.0.1:18108", POSTURE_DATA_DIR="/tmp/pd",
           IDENTITY_SERVICE_URL="http://127.0.0.1:9", INVENTORY_SERVICE_URL="http://127.0.0.1:9",
           AUTOMATION_SERVICE_URL="http://127.0.0.1:9", ZABBIX_INTEGRATION_SERVICE_URL="http://127.0.0.1:9",
           POSTURE_ROLLOUT_TICK_SECONDS="3600", POSTURE_POLL_INTERVAL_SECONDS="3600")
p = subprocess.Popen([sys.argv[2]], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            urllib.request.urlopen("http://127.0.0.1:18108/metrics", timeout=1).read(); break
        except Exception:
            time.sleep(0.1)
    out = []
    for m, path in routes:
        url = "http://127.0.0.1:18108" + re.sub(r"\{[^}]+\}", "x-probe", path)
        req = urllib.request.Request(url, method=m, data=(b"{}" if m in ("POST", "PUT") else None),
                                     headers={"content-type": "application/json"})
        try:
            r = urllib.request.urlopen(req, timeout=5); code, body = r.status, r.read()
        except urllib.error.HTTPError as e:
            code, body = e.code, e.read()
        except TimeoutError:
            code, body = -1, b"timeout (waits on the absent database; not the UNPORTED fallback)"
        except Exception as e:
            code, body = (-1, str(e).encode()) if "timed out" in str(e) else (0, str(e).encode())
        out.append([m, path, code, body[:200].decode("utf-8", "replace")])
    print(json.dumps(out))
finally:
    p.kill()
"""


def run(cmd, **kw):
    return subprocess.run(cmd, env=ENV, capture_output=True, text=True, **kw)


def main():
    py = run(["docker", "run", "--rm", "--name", f"sr-pos-rd-py-{os.getpid()}", "-e", "DB_PASSWORD=x", "-e", "SERVICE_JWT_SECRET=" + "x" * 40, "-w", "/app", "stack-posture-service", "python", "-c", PY_DUMP])
    if py.returncode:
        sys.exit("python route dump failed: " + py.stderr[-500:])
    rs = run(["docker", "run", "--rm", "--name", f"sr-pos-rd-rs-{os.getpid()}", "-v", f"{VOL}:/cache:ro", "seyalrun-rust-dev", BIN, "--routes"])
    if rs.returncode:
        sys.exit("rust --routes failed: " + rs.stderr[-500:])
    pyr = [tuple(l.split(" ", 1)) for l in py.stdout.splitlines() if l.strip()]
    rsr = [tuple(l.split(" ", 1)) for l in rs.stdout.splitlines() if l.strip()]
    missing = [r for r in pyr if r not in rsr]
    extra = [r for r in rsr if r not in pyr]
    both = [r for r in pyr if r in rsr]
    pr = run(["docker", "run", "--rm", "--name", f"sr-pos-rd-probe-{os.getpid()}", "-v", f"{VOL}:/cache:ro", "seyalrun-rust-dev", "python3", "-c", PROBE,
              json.dumps(both), BIN])
    if pr.returncode:
        sys.exit("probe failed: " + pr.stderr[-1500:])
    probed = json.loads(pr.stdout.strip().splitlines()[-1])
    unported = [(m, p, c, b) for m, p, c, b in probed if c == 501 and "UNPORTED" in b]
    dead = [(m, p, c, b) for m, p, c, b in probed if c == 0]
    for m, p in missing:
        print(f"MISSING {m} {p}")
    for m, p in extra:
        print(f"EXTRA {m} {p}")
    for m, p, c, b in unported:
        print(f"UNPORTED {m} {p}")
    for m, p, c, b in dead:
        print(f"NO-ANSWER {m} {p}: {b}")
    for m, p, c, b in probed:
        if c == -1:
            print(f"SLOW {m} {p}: {b}")
    ported = len(both) - len(unported)
    print(f"python routes: {len(pyr)}  rust routes: {len(rsr)}  ported (answer without the UNPORTED fallback): {ported}")
    n = len(missing) + len(unported) + len(dead)
    print(f"MISSING ROUTES: {n}")
    sys.exit(0 if n == 0 and not extra else 1)


if __name__ == "__main__":
    main()
