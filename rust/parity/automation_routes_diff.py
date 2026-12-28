"""Route diff: Python automation-service route table vs the Rust port.

Runs inside the stack-automation-service image (started by run_automation_routes.sh):
  * Python side: `app.routes` of app.main (HTTP routes with their methods, and WebSocket routes);
  * Rust side, live: every Python route is requested on the running Rust binary (RS_URL) with no
    credentials. A route is MISSING when the Rust router's own fallback answers
    (404 {"detail":"Not Found"} / 405 {"detail":"Method Not Allowed"}); a ported route answers
    with its handler's 401/403/422/503 (or 200 for /metrics). WebSocket routes get an upgrade
    handshake carrying a valid service token and a gateway-signed user: ported = 101, missing =
    the 403 every unknown /ws path gets (Starlette's answer too).
  * Rust side, static: the ROUTES table and the WS paths of src/main.rs + src/ws.rs (RS_SRC) are
    compared with the Python table both ways, so a route only Rust serves is reported as EXTRA.
A control request to a path neither side has must be answered by the fallback (else the probe
proves nothing). Last line: "routes: N  missing: M  extra: X  FAILS: M+X(+control)".
"""
import json
import os
import re
import socket
import sys
from urllib.parse import urlparse

import logging
import time

import httpx
import jwt

os.environ.setdefault("DB_PASSWORD", "routes-diff-not-used-0123456789")
os.environ.setdefault("SERVICE_JWT_SECRET", "routes-diff-not-used-0123456789abcdef")
from app.main import app  # noqa: E402
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)

logging.disable(logging.CRITICAL)

RS = os.environ["RS_URL"]
SRC = os.environ.get("RS_SRC", "/rs-src")
DOCS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def norm(path):
    return re.sub(r"\{[^}]+\}", "{}", path)


py_http, py_ws = set(), set()
for r in app.routes:
    path = getattr(r, "path", "")
    if path in DOCS:
        continue
    methods = getattr(r, "methods", None)
    if methods:
        for m in methods - {"HEAD"}:
            py_http.add((m, path))
    elif type(r).__name__ in ("APIWebSocketRoute", "WebSocketRoute"):
        py_ws.add(path)

main_rs = open(f"{SRC}/main.rs").read()
table = main_rs[main_rs.index("const ROUTES"):]
table = table[:table.index("];")]
rs_http = set(re.findall(r'\(\s*"([A-Z]+)",\s*"([^"]+)",', table))
ws_rs = open(f"{SRC}/ws.rs").read()
rs_ws = set()
if "/ws/notifications" in ws_rs:
    rs_ws.add("/ws/notifications")
if re.search(r'"/ws/jobs/"', ws_rs) and re.search(r'"/log"', ws_rs):
    rs_ws.add("/ws/jobs/{run_id}/log")


def fallback(resp):
    try:
        d = resp.json().get("detail")
    except Exception:
        d = None
    return resp.status_code in (404, 405) and d in ("Not Found", "Method Not Allowed")


_now = int(time.time())
TOKEN = jwt.encode({"iss": "api-gateway", "aud": "automation-service", "iat": _now, "exp": _now + 600},
                   os.environ["SERVICE_JWT_SECRET"], algorithm="HS256")


def ident(path: str) -> str:
    """The identity header lines for a GET of `path` (a token is made per request)."""
    from urllib.parse import unquote
    return "".join(f"{k}: {v}\r\n" for k, v in gateway_identity_header(
        "automation-service", {"X-User-Id": "routes-diff"}, os.environ["GATEWAY_PRIV"], "GET",
        unquote(path.split("?", 1)[0])).items())


def ws_status(path):
    u = urlparse(RS)
    s = socket.create_connection((u.hostname, u.port), timeout=10)
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"X-Service-Token: {TOKEN}\r\n{ident(path)}Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    s.settimeout(10)
    head = b""
    try:
        while b"\r\n" not in head:
            b = s.recv(4096)
            if not b:
                break
            head += b
    except socket.timeout:
        pass
    s.close()
    return int(head.split(b" ", 2)[1]) if head.startswith(b"HTTP/") else 0


missing, extra, fails = [], [], 0
c = httpx.Client(timeout=90)  # /health waits for the (absent) database
ctl = c.get(RS + "/api/v1/no-such-route-xyz")
if not fallback(ctl):
    print(f"CONTROL FAILED: unknown path answered {ctl.status_code} {ctl.text[:80]}")
    fails += 1
ctl = ws_status("/ws/no-such")
if ctl != 403:
    print(f"CONTROL FAILED: unknown ws path answered {ctl}")
    fails += 1

for m, path in sorted(py_http, key=lambda t: (t[1], t[0])):
    p = re.sub(r"\{[^}]+\}", "x", path)
    r = c.request(m, RS + p, json={} if m in ("POST", "PUT", "PATCH") else None)
    live = not fallback(r)
    static = (m, norm(path)) in {(a, norm(b)) for a, b in rs_http}
    ok = live and static
    print(f"{'ok     ' if ok else 'MISSING'} {m:6} {path}  (rust: {r.status_code}{'' if static else ', not in ROUTES table'})")
    if not ok:
        missing.append((m, path))
for path in sorted(py_ws):
    st = ws_status(re.sub(r"\{[^}]+\}", "x", path))
    static = norm(path) in {norm(b) for b in rs_ws}
    ok = st == 101 and static
    print(f"{'ok     ' if ok else 'MISSING'} WS     {path}  (rust: {st}{'' if static else ', not in ws.rs'})")
    if not ok:
        missing.append(("WS", path))
pyn = {(m, norm(p)) for m, p in py_http}
for m, path in sorted(rs_http):
    if (m, norm(path)) not in pyn:
        print(f"EXTRA   {m:6} {path}  (served by Rust only)")
        extra.append((m, path))
for path in sorted(rs_ws):
    if norm(path) not in {norm(p) for p in py_ws}:
        print(f"EXTRA   WS     {path}")
        extra.append(("WS", path))
print("not ported by design: /openapi.json /docs /docs/oauth2-redirect /redoc (FastAPI's generated API docs)")
fails += len(missing) + len(extra)
print(f"routes: {len(py_http) + len(py_ws)}  missing: {len(missing)}  extra: {len(extra)}  FAILS: {fails}")
sys.exit(1 if fails else 0)
