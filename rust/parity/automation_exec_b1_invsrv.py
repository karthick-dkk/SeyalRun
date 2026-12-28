"""Stub inventory-service for the b1 executor diff (rust/parity/run_automation_exec_b1.sh).

POST /__scenario  {"hosts": {id: body}, "creds": {id: body}, "lists": {host_id: body},
                   "status": {path: code}}       -> replaces the data and clears the log
GET  /__log                                      -> the requests seen since, then clears
Every other request is answered from the data (404 when unknown) and logged as
{"m", "path", "query", "svc": claims of X-Service-Token, "caller": claims of X-Caller-Token,
 "body"} — claims are decoded (not verified) and reduced to iss/aud/sub, so both sides'
tokens compare although each mints its own.
"""
import base64, json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

DATA = {"hosts": {}, "creds": {}, "lists": {}, "status": {}}
LOG = []
LOCK = threading.Lock()


def claims(tok):
    if tok is None:
        return None
    try:
        p = tok.split(".")[1]
        c = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        return {k: c.get(k) for k in ("iss", "aud", "sub")}
    except Exception:  # noqa: BLE001
        return "undecodable"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, body):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_any(self, m):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        u = urlsplit(self.path)
        if u.path == "/__scenario":
            global DATA
            with LOCK:
                DATA = {"hosts": {}, "creds": {}, "lists": {}, "status": {}, **json.loads(body)}
                LOG.clear()
            return self.reply(200, {})
        if u.path == "/__log":
            with LOCK:
                out = list(LOG)
                LOG.clear()
            return self.reply(200, out)
        rec = {"m": m, "path": self.path.split("?")[0], "query": parse_qsl(u.query, keep_blank_values=True),
               "svc": claims(self.headers.get("X-Service-Token")),
               "caller": claims(self.headers.get("X-Caller-Token"))}
        if body:
            try:
                rec["body"] = json.loads(body)
            except ValueError:
                rec["body"] = body.decode("utf-8", "replace")
        with LOCK:
            LOG.append(rec)
            data = DATA
        p = rec["path"]
        if p in data["status"]:
            return self.reply(data["status"][p], {"detail": "stub status"})
        parts = p.split("/")
        if m == "GET" and p.startswith("/api/v1/internal/hosts/"):
            k = p[len("/api/v1/internal/hosts/"):]
            if k in data["hosts"]:
                return self.reply(200, data["hosts"][k])
        elif m == "GET" and p.startswith("/api/v1/internal/credentials/") and p.endswith("/secret"):
            k = p[len("/api/v1/internal/credentials/"):-len("/secret")]
            if k in data["creds"]:
                return self.reply(200, data["creds"][k])
        elif m == "PUT" and p.startswith("/api/v1/internal/credentials/"):
            return self.reply(200, {})
        elif m == "GET" and p == "/api/v1/credentials":
            hid = dict(rec["query"]).get("host_id", "")
            if hid in data["lists"]:
                return self.reply(200, data["lists"][hid])
        del parts
        return self.reply(404, {"detail": "not found"})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PUT(self):
        self.handle_any("PUT")


ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 8099), H).serve_forever()
