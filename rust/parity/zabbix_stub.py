"""Stand-in for identity-, inventory-, automation-service and the Zabbix JSON-RPC API.

One tiny stdlib HTTP server on port 8000 answering every upstream call the
zabbix-integration-service makes, and recording each one (GET /__log) so the
parity harness can compare what the Python and the Rust service SENT, not only
what they answered. Run one stub per service under test.

  POST /__ctl    {"disabled": [...], "settings": {...}|null, "run_status": "success"|"failed"|...}
  POST /__reset  clears the log
  GET  /__log    [{"method","path","query","headers":{...},"body":...}, ...]

Service/caller tokens are decoded WITHOUT verification (the stub holds no secret);
iat/exp/jti are dropped so two runs compare equal.
"""
import base64
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LOCK = threading.Lock()
LOG: list = []
CTL = {"disabled": [], "settings": "default", "run_status": "success", "zbx_http": 200}
SELF = os.environ.get("STUB_SELF_URL", "http://localhost:8000")


def claims(tok: str):
    try:
        p = tok.split(".")[1]
        d = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        for k in ("iat", "exp", "jti"):
            d.pop(k, None)
        return d
    except Exception:
        return "unparsable"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw) if raw else None
        except Exception:
            return raw.decode("latin-1")

    def _handle(self):
        u = urlsplit(self.path)
        body = self._body()
        path, q = u.path, {k: v[0] for k, v in parse_qs(u.query).items()}
        if path == "/__log":
            with LOCK:
                return self._send(200, LOG)
        if path == "/__reset":
            with LOCK:
                LOG.clear()
            return self._send(200, {})
        if path == "/__ctl":
            CTL.update(body or {})
            return self._send(200, CTL)
        h = {"x-service-token": claims(self.headers.get("X-Service-Token", "")) if self.headers.get("X-Service-Token") else None,
             "x-caller-token": claims(self.headers.get("X-Caller-Token", "")) if self.headers.get("X-Caller-Token") else None,
             "authorization": self.headers.get("Authorization"),
             "content-type": self.headers.get("Content-Type")}
        h = {k: v for k, v in h.items() if v is not None}
        with LOCK:
            LOG.append({"method": self.command, "path": path, "query": q, "headers": h, "body": body})
        m = self.command
        if path == "/api/v1/internal/modules":
            return self._send(200, {"disabled": CTL["disabled"]})
        if path == "/api/v1/internal/settings/integration":
            s = CTL["settings"]
            if s == "default":
                s = {"zabbix_api_url": SELF, "zabbix_api_token": "stub-token"}
            if s is None:
                return self._send(500, {"detail": "x"})
            return self._send(200, s)
        if path == "/api/v1/hosts":
            n = q.get("name", "")
            return self._send(200, [] if n == "unknown" else [{"id": "host-" + n, "name": n, "hostname": n}, {"id": "other", "name": "x", "hostname": "y"}])
        if path.startswith("/api/v1/internal/hosts/"):
            hid = path.rsplit("/", 1)[1]
            if hid == "broken":
                return self._send(500, {"detail": "boom"})
            return self._send(200, {} if hid == "nolink" else {"zabbix_hostid": 10084})
        if path.startswith("/api/v1/job-templates/"):
            return self._send(200, {"name": "Tmpl " + path.rsplit("/", 1)[1]})
        if path == "/api/v1/internal/job-runs" and m == "POST":
            if isinstance(body, dict) and body.get("job_template_id") == "tmpl-fail":
                return self._send(500, {"detail": "no"})
            return self._send(202, {"run_id": "run-1"})
        if path.startswith("/api/v1/internal/job-runs/"):
            return self._send(200, {"status": CTL["run_status"], "exit_code": 0, "output_lines": ["line one", "x" * 2500, "line three"]})
        if path == "/api_jsonrpc.php":
            meth = (body or {}).get("method")
            p = (body or {}).get("params")
            if CTL["zbx_http"] != 200:
                return self._send(CTL["zbx_http"], {"detail": "zbx http"})
            if meth == "trigger.get":
                if isinstance(p, dict) and p.get("triggerids") == ["9999"]:
                    return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": []})
                if isinstance(p, dict) and p.get("triggerids") == ["8888"]:
                    return self._send(200, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32500, "message": "App error", "data": "bad trigger"}})
                return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": [
                    {"triggerid": "1", "description": "Disk full", "priority": "4", "hosts": [{"hostid": "10", "name": "web-1"}]},
                    {"triggerid": "2", "description": "No hosts", "priority": "0", "hosts": []}]})
            if meth == "problem.get":
                if isinstance(p, dict) and p.get("hostids") == ["10084"]:
                    return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": [{"eventid": "5", "objectid": "1", "name": "Disk full", "severity": "4", "clock": "1"}]})
                return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": [
                    {"eventid": "5", "objectid": "1", "name": "Disk full", "severity": "4", "clock": "1"},
                    {"eventid": "6", "objectid": "2", "name": "Orphan", "severity": "2", "clock": "2"}]})
            if meth == "maintenance.get":
                if isinstance(p, dict) and "filter" in p:
                    nm = p["filter"]["name"][0]
                    return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": [{"maintenanceid": "77"}] if nm.endswith("exists") else []})
                ids = p.get("maintenanceids", [])
                res = {"1": "SeyalRun patch abc", "2": "someone else"}
                return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": [{"maintenanceid": i, "name": res[i]} for i in ids if i in res]})
            if meth == "maintenance.create":
                return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": {"maintenanceids": ["88"]}})
            if meth in ("maintenance.update", "maintenance.delete", "event.acknowledge"):
                if meth == "maintenance.update" and isinstance(p, dict) and p.get("maintenanceid") == "666":
                    return self._send(200, {"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "m" * 300, "data": "d" * 300}})
                return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": {}})
        # /health and /metrics of the monitor fan-out
        if path == "/plain":
            raw = b"ok\n"
            self.send_response(200); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
            return
        if path == "/err500":
            return self._send(500, {"status": "ok"})
        if path == "/health":
            return self._send(200, {"status": "ok", "db": True})
        if path == "/metrics":
            return self._send(200, {"requests_total": 3, "errors_total": 1, "uptime_seconds": 9.5})
        return self._send(404, {"detail": "stub: no route"})

    do_GET = do_POST = do_PUT = do_DELETE = _handle


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
