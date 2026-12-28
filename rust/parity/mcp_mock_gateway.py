"""api-gateway stand-in for the mcp-server parity run (executed via MOCK_SRC in a Python container).
Answers what mcp-server asks of the gateway and records every request:
  POST /__ctl  {"policy": [status, body-text], "routes": {path: [status, body-text, content-type]}}  configure
  GET  /__log  the requests seen since the last call (cleared); each is
               {"method","target","authorization","x-mcp-tool","content-type","body"}
Everything else answers 200 {"ok": true, "path": ...} unless a route says otherwise."""
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE = {"policy": [200, json.dumps({"enabled": True, "allow_write_tools": True, "calls_per_minute": 60})], "routes": {}, "log": []}
LOCK = threading.Lock()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        path = self.path.split("?", 1)[0]
        if path == "/__ctl":
            with LOCK:
                STATE.update({k: v for k, v in json.loads(body).items()})
            return self._send(200, "{}")
        if path == "/__log":
            with LOCK:
                out, STATE["log"] = STATE["log"], []
            return self._send(200, json.dumps(out))
        entry = {"method": self.command, "target": self.path, "authorization": self.headers.get("Authorization"),
                 "x-mcp-tool": self.headers.get("X-MCP-Tool"), "content-type": self.headers.get("Content-Type"),
                 "body": body.decode("utf-8", "replace")}
        with LOCK:
            STATE["log"].append(entry)
            policy, routes = STATE["policy"], STATE["routes"]
        if path == "/api/v1/mcp/policy":
            return self._send(policy[0], policy[1])
        if path in routes:
            r = routes[path]
            payload = r[1].encode("latin-1") if len(r) > 3 and r[3] == "bytes" else r[1]
            return self._send(r[0], payload, r[2] if len(r) > 2 else "application/json")
        return self._send(200, json.dumps({"ok": True, "path": path}))

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _handle


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
