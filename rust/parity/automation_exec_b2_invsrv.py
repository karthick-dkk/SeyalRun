"""Stub inventory-service (and identity-service roles) for the b2 executor diff.

POST /__scenario {inventory...} selects the data and clears the request log; GET /__log returns
the log of every other request (method, path, query, token audiences) and clears it.

  python automation_exec_b2_invsrv.py <port>
"""

import base64
import json
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE = {"inv": {}, "log": []}
LOCK = threading.Lock()


def claims(tok):
    try:
        p = tok.split(".")[1]
        p += "=" * (-len(p) % 4)
        c = json.loads(base64.urlsafe_b64decode(p))
        return {"iss": c.get("iss"), "aud": c.get("aud"), "sub": c.get("sub")}
    except Exception:  # noqa: BLE001
        return "<undecodable>"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, status, body):
        if isinstance(body, (dict, list)) or body is None:
            body = json.dumps(body)
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def answer(self, spec, missing_status=404):
        if spec is None:
            return self.send(missing_status, {"detail": "not found"})
        if isinstance(spec, dict) and spec.get("__close"):
            self.close_connection = True
            self.connection.shutdown(2)
            return None
        if isinstance(spec, dict) and "__status" in spec:
            body = spec.get("__raw")
            if body is None:
                body = json.dumps(spec.get("__body", {"detail": "x"}))
            return self.send(spec["__status"], body)
        return self.send(200, spec)

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n)
        if self.path == "/__scenario":
            with LOCK:
                STATE["inv"] = json.loads(body)
                STATE["log"] = []
            return self.send(200, {})
        u = urllib.parse.urlsplit(self.path)
        with LOCK:
            STATE["log"].append({"method": "POST", "path": u.path, "query": u.query,
                                 "svc": claims(self.headers.get("X-Service-Token", "")),
                                 "body": body.decode("utf-8", "replace")})
            inv = STATE["inv"]
        if u.path == "/api/v1/internal/hosts/check-production":
            ids = json.loads(body)
            prod = [i for i in ids if i in inv.get("production", [])]
            return self.send(200, {"production_host_ids": prod})
        return self.send(404, {"detail": "no route"})

    def do_GET(self):
        if self.path == "/__log":
            with LOCK:
                log, STATE["log"] = STATE["log"], []
            return self.send(200, log)
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        rec = {"method": "GET", "path": u.path, "query": u.query,
               "svc": claims(self.headers.get("X-Service-Token", "")) if self.headers.get("X-Service-Token") else None,
               "caller": claims(self.headers.get("X-Caller-Token", "")) if self.headers.get("X-Caller-Token") else None}
        with LOCK:
            STATE["log"].append(rec)
            inv = STATE["inv"]
        parts = [urllib.parse.unquote(p) for p in u.path.split("/")]
        p = u.path
        if p.startswith("/api/v1/internal/hosts/"):
            return self.answer(inv.get("hosts", {}).get(parts[5]))
        if p == "/api/v1/credentials":
            hid = q.get("host_id", [""])[0]
            return self.answer(inv.get("cred_lists", {}).get(hid, []))
        if p.startswith("/api/v1/internal/credentials/") and p.endswith("/secret"):
            return self.answer(inv.get("creds", {}).get(parts[5]))
        if p.startswith("/api/v1/internal/zones/") and p.endswith("/gateway-chain"):
            return self.answer(inv.get("chains", {}).get(parts[5]))
        if p.startswith("/api/v1/internal/users/") and p.endswith("/roles"):
            return self.answer(inv.get("roles", {}).get(parts[5]))
        if p == "/api/v1/internal/integration-state":
            return self.send(200, {"disabled": {}, "config": {}})
        return self.send(404, {"detail": "no route"})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
