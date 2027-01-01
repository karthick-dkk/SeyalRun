"""Stand-in for identity-, inventory-, automation-service and zabbix-integration-service, for the
posture-service parity run. One stdlib HTTP server on port 8000 that answers every upstream call
posture-service makes from canned fixtures and records each one, so the harness compares what the
Python and the Rust service SENT as well as what they answered. One stub per side.

  POST /__ctl    {"routes": {"GET /api/v1/hosts": {"status": 200, "body": ...}}, "audit_fail": bool}
                 routes keys are "METHOD path" with fnmatch wildcards; later keys win; null body = empty
  POST /__reset  clears the log and the overrides
  GET  /__log    [{"method","path","query","svc":{claims},"caller":{claims},"body"}...]
Extensions: rust/parity/posture_stub_<name>.py may define default_<name>(method, path, q, body) returning
(status, body) or None; they are consulted, in file order, before the built-in defaults below.

Tokens are decoded WITHOUT verification; iat/exp/jti are dropped so two runs compare equal.
"""
import base64
import fnmatch
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LOCK = threading.Lock()
LOG = []
CTL = {"routes": {}, "audit_fail": False}

HOSTS = [
    {"id": "h-0001", "name": "web-01", "ip": "10.0.0.1", "os_type": "linux", "enabled": True, "is_production": True,
     "group_ids": ["g-web", "g-all"], "effective_tags": {"env": "prod"}, "tags": {"env": "prod"}},
    {"id": "h-0002", "name": "db-01", "ip": "10.0.0.2", "ips": ["10.0.0.2", "10.0.1.2"], "os_type": "linux", "enabled": True,
     "is_production": False, "group_ids": ["g-db"], "effective_tags": {}, "tags": {}},
    {"id": "h-0003", "name": "win-01", "ip_address": "10.0.0.3", "os_type": "windows", "enabled": True, "group_ids": [], "tags": {"a": "b"}},
    {"id": "h-0004", "name": "off-01", "ip": "10.0.0.4", "os_type": "linux", "enabled": False, "group_ids": ["g-web"]},
]
GROUPS = [
    {"id": "g-all", "name": "All", "parent_id": None},
    {"id": "g-web", "name": "Web", "parent_id": "g-all"},
    {"id": "g-db", "name": "DB", "parent_id": "g-all"},
    {"id": "g-none", "name": "Empty", "parent_id": "g-all"},
]


def claims(tok):
    try:
        p = tok.split(".")[1]
        d = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        for k in ("iat", "exp", "jti"):
            d.pop(k, None)
        return d
    except Exception:
        return "unparsable" if tok else None


EXT = []  # default_<name>(method, path, q, body) from posture_stub_<name>.py: (status, body) or None


def _load_ext():
    import glob
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    for f in sorted(glob.glob(os.path.join(here, "posture_stub_*.py"))):
        g = {"HOSTS": HOSTS, "GROUPS": GROUPS, "CTL": CTL, "LOG": LOG, "LOCK": LOCK}
        exec(compile(open(f).read(), f, "exec"), g)
        EXT.extend(v for k, v in g.items() if k.startswith("default_") and callable(v))


def default(method, path, q, body):
    for fn in EXT:
        r = fn(method, path, q, body)
        if r is not None:
            return r
    if method == "GET" and path == "/api/v1/hosts":
        return 200, HOSTS
    if method == "GET" and path.startswith("/api/v1/internal/hosts/"):
        h = next((h for h in HOSTS if h["id"] == path.rsplit("/", 1)[1]), None)
        return (200, {k: h[k] for k in ("id", "name", "os_type", "enabled") if k in h}) if h else (404, {"detail": "not found"})
    if method == "GET" and path.startswith("/api/v1/hosts/"):
        h = next((h for h in HOSTS if h["id"] == path.rsplit("/", 1)[1]), None)
        return (200, h) if h else (404, {"detail": "not found"})
    if method == "GET" and path == "/api/v1/host-groups":
        return 200, GROUPS
    if method == "GET" and path == "/api/v1/internal/host-group-members":
        want = set((q.get("group_ids") or [""])[0].split(","))
        kids = {g["id"] for g in GROUPS if g["id"] in want or g.get("parent_id") in want}
        return 200, {"host_ids": [h["id"] for h in HOSTS if set(h.get("group_ids") or []) & kids]}
    if method == "GET" and path == "/api/v1/internal/host-tag-members":
        return 200, {"host_ids": ["h-0001"], "invalid": []}
    if method == "GET" and path == "/api/v1/internal/authz/host-ids":
        uid = (q.get("user_id") or [""])[0]
        return 200, {"is_admin": uid == "u-admin2", "host_ids": ["h-0001", "h-0002"] if uid == "u-limited" else []}
    if method == "GET" and path == "/api/v1/internal/integration-state":
        return 200, {"disabled": {"scanners": []}, "modules_disabled": []}
    if method == "POST" and path == "/api/v1/internal/audit":
        return (500, {"detail": "audit down"}) if CTL["audit_fail"] else (200, {"ok": True})
    if method == "POST" and path == "/api/v1/internal/posture/facts-runs":
        ids = (body or {}).get("host_ids") or []
        return 200, {"runs": [{"host_id": h, "run_id": "run-" + h, "status": "pending", "reused": False} for h in ids]}
    if method == "GET" and path.startswith("/api/v1/internal/job-runs/"):
        return 404, {"detail": "no such run"}
    if method == "GET" and path.startswith("/api/v1/internal/credentials/"):
        cid = path.split("/")[-2] if path.endswith("/reveal-authorized") else path.rsplit("/", 1)[1]
        if path.endswith("/reveal-authorized"):
            return (404, {"detail": "gone"}) if cid == "c-gone" else (200, {"authorized": cid != "c-deny"})
        if cid == "c-gone" or cid == "c-none":
            return 404, {"detail": "no such credential"}
        return 200, {"id": cid, "name": "cred " + cid, "secret_type": "ssh_key" if cid == "c-key" else "password", "username": "" if cid == "c-nouser" else "svc"}
    return 404, {"detail": "stub: no route " + method + " " + path}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        raw = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _go(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw) if raw else None
        except Exception:
            body = raw.decode("latin-1")
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/__ctl":
            with LOCK:
                CTL["routes"].update(body.get("routes") or {})
                if "audit_fail" in body:
                    CTL["audit_fail"] = body["audit_fail"]
            return self._send(200, {"ok": True})
        if u.path == "/__reset":
            with LOCK:
                LOG.clear()
                CTL["routes"].clear()
                CTL["audit_fail"] = False
            return self._send(200, {"ok": True})
        if u.path == "/__log":
            with LOCK:
                return self._send(200, list(LOG))
        if u.path == "/health":
            return self._send(200, {"ok": True})
        with LOCK:
            LOG.append({"method": method, "path": u.path, "query": q, "body": body,
                        "svc": claims(self.headers.get("X-Service-Token", "")),
                        "caller": claims(self.headers.get("X-Caller-Token", ""))})
            hit = None
            for k, v in CTL["routes"].items():
                if fnmatch.fnmatch(method + " " + u.path, k):
                    hit = v
        if hit is not None:
            return self._send(hit.get("status", 200), hit.get("body"))
        code, obj = default(method, u.path, q, body)
        self._send(code, obj)

    def do_GET(self):
        self._go("GET")

    def do_POST(self):
        self._go("POST")

    def do_PUT(self):
        self._go("PUT")

    def do_DELETE(self):
        self._go("DELETE")


if __name__ == "__main__":
    _load_ext()
    ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
