"""Route diff: Python terminal-service route table vs the Rust port.

Runs inside the stack-terminal-service image (started by run_terminal_parity.sh, or on its own with
RS_URL / RS_SRC set):
  * Python side: `app.routes` of app.main (HTTP routes with their methods, and WebSocket routes);
  * Rust side, static: the ROUTES table and the `ws_target` patterns of src/main.rs (RS_SRC), compared
    with the Python table BOTH ways, so a route only Rust serves is reported as EXTRA;
  * Rust side, live (when RS_URL is set): every Python HTTP route is requested on the running Rust
    binary with no credentials. A route is MISSING when the router's own fallback answers
    (404 {"detail":"Not Found"} / 405 {"detail":"Method Not Allowed"}); a ported route answers with its
    handler's 401/422 (or 200 for /health, /metrics). A control request to a path neither side has
    must be answered by the fallback, else the probe proves nothing.
    WebSocket routes cannot be told apart without credentials (Starlette and the port both reject an
    unknown path and an unauthenticated known one with 403), so with SERVICE_JWT_SECRET +
    GATEWAY_TEST_PRIV set the terminal socket is opened for an unknown session id: a ported route
    accepts (101) and then closes 4404; an unknown path stays 403. The spectate socket closes BEFORE
    accept for an unknown session (403 either way): it is checked statically here and exercised
    end to end by terminal_diff.py.
Last line: "routes: N  missing: M  extra: X  FAILS: n".
"""
import os
import re
import socket
import sys
from urllib.parse import urlparse

os.environ.setdefault("DB_PASSWORD", "routes-diff-not-used-0123456789")
os.environ.setdefault("SERVICE_JWT_SECRET", "routes-diff-not-used-0123456789abcdef")
sys.path.insert(0, "/app")
from app.main import app  # noqa: E402

RS = os.environ.get("RS_URL", "")
SRC = os.environ.get("RS_SRC", "/rs-src")
PRIV = os.environ.get("GATEWAY_TEST_PRIV", "")


def norm(path):
    return re.sub(r"\{[^}]+\}", "{}", path)


py_http, py_ws = set(), set()
for r in app.routes:
    path = getattr(r, "path", "")
    methods = getattr(r, "methods", None)
    if methods:
        for m in methods - {"HEAD"}:
            py_http.add((m, path))
    elif type(r).__name__ in ("APIWebSocketRoute", "WebSocketRoute"):
        py_ws.add(path)
    else:
        print(f"UNCLASSIFIED python route {type(r).__name__} {path}")
        py_http.add(("?", path))

main_rs = open(f"{SRC}/main.rs").read()
table = main_rs[main_rs.index("const ROUTES"):]
table = table[:table.index("];")]
# HEAD rows (FastAPI's docs routes are plain Starlette routes, which serve HEAD) are left out on both sides
rs_http = {(m, p) for m, p in re.findall(r'\(\s*"([A-Z]+)",\s*"([^"]+)",', table) if m != "HEAD"}
wsfn = main_rs[main_rs.index("fn ws_target"):]
wsfn = wsfn[:wsfn.index("\n}\n")]
rs_ws = set(re.findall(r'match_path\("([^"]+)"', wsfn))


def fallback(resp):
    try:
        d = resp.json().get("detail")
    except Exception:
        d = None
    return resp.status_code in (404, 405) and d in ("Not Found", "Method Not Allowed")


def ws_status(path, hdrs=None):
    u = urlparse(RS)
    s = socket.create_connection((u.hostname, u.port), timeout=10)
    import gwbind
    extra = "".join(f"{k}: {v}\r\n" for k, v in gwbind.bound(hdrs or {}, "GET", path).items())
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n").encode())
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
live = bool(RS)
c = None
ws_hdrs = None
if live:
    import httpx
    c = httpx.Client(timeout=20)
    ctl = c.get(RS + "/api/v1/no-such-route-xyz")
    if not fallback(ctl):
        print(f"CONTROL FAILED: unknown path answered {ctl.status_code} {ctl.text[:80]}")
        fails += 1
    if PRIV:
        from libs.servicetoken import mint
        import os as _os, sys as _sys  # noqa: E401,E402
        _sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
        from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
        ws_hdrs = {"X-Service-Token": mint("api-gateway", "terminal-service", os.environ["SERVICE_JWT_SECRET"])}
        ws_hdrs.update(gateway_identity_header("terminal-service", {"X-User-Id": "routes-diff", "X-User-Role": "user"}, PRIV))
        ctl = ws_status("/ws/no-such/x", ws_hdrs)
        if ctl != 403:
            print(f"CONTROL FAILED: unknown ws path answered {ctl} (expected the 403 refusal)")
            fails += 1

rsn = {(a, norm(b)) for a, b in rs_http}
for m, path in sorted(py_http, key=lambda t: (t[1], t[0])):
    static = (m, norm(path)) in rsn
    note = ""
    ok = static
    if live:
        p = re.sub(r"\{[^}]+\}", "x", path)
        r = c.request(m, RS + p, json={} if m in ("POST", "PUT", "PATCH") else None)
        ok = ok and not fallback(r)
        note = f"rust: {r.status_code}"
    if not static:
        note += ", not in ROUTES table"
    print(f"{'ok     ' if ok else 'MISSING'} {m:6} {path}  ({note or 'static'})")
    if not ok:
        missing.append((m, path))
rswn = {norm(b) for b in rs_ws}
for path in sorted(py_ws):
    static = norm(path) in rswn
    ok = static
    note = "static"
    if live and ws_hdrs and not path.endswith("/spectate"):
        st = ws_status(re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000000", path), ws_hdrs)
        ok = ok and st == 101
        note = f"rust handshake: {st}"
    if not static:
        note += ", not in ws_target"
    print(f"{'ok     ' if ok else 'MISSING'} WS     {path}  ({note})")
    if not ok:
        missing.append(("WS", path))
pyn = {(m, norm(p)) for m, p in py_http}
for m, path in sorted(rs_http):
    if (m, norm(path)) not in pyn:
        print(f"EXTRA   {m:6} {path}  (served by Rust only)")
        extra.append((m, path))
pywn = {norm(p) for p in py_ws}
for path in sorted(rs_ws):
    if norm(path) not in pywn:
        print(f"EXTRA   WS     {path}")
        extra.append(("WS", path))
fails += len(missing) + len(extra)
print(f"routes: {len(py_http) + len(py_ws)}  missing: {len(missing)}  extra: {len(extra)}  FAILS: {fails}")
sys.exit(1 if fails else 0)
