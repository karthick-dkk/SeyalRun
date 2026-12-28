"""Loopback relay for the vault console routes (/internal/vault/*), started INSIDE each service
container (`docker exec -d <c> python inventory_local.py`). Those routes answer only a loopback peer
holding the local token file's contents, so the parity driver, which runs elsewhere on the network,
reaches them through this relay:

  any request to :9102<path>  ->  http://127.0.0.1:8102<path>  with X-Vault-Local-Token added

Relay controls (request headers, stripped before forwarding):
  X-Relay-Token: omit     send no local token
  X-Relay-Token: <value>  send this value instead of the real one
Every other header and the body are passed through unchanged (so X-Forwarded-For from loopback can be
tested too). Standard library only: the Rust dev image has a bare Python.
"""
import http.client
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN_FILE = os.environ.get("VAULT_LOCAL_TOKEN_FILE", "/tmp/seyalrun-vault-local.token")
HOP = {"connection", "keep-alive", "transfer-encoding", "host", "content-length"}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _relay(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP and k.lower() != "x-relay-token"}
        ctl = self.headers.get("X-Relay-Token")
        if ctl is None:
            with open(TOKEN_FILE) as f:
                hdrs["X-Vault-Local-Token"] = f.read().strip()
        elif ctl != "omit":
            hdrs["X-Vault-Local-Token"] = ctl
        if body is not None:
            hdrs["Content-Length"] = str(len(body))
        c = http.client.HTTPConnection("127.0.0.1", 8102, timeout=60)
        c.request(self.command, self.path, body=body, headers=hdrs)
        r = c.getresponse()
        data = r.read()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        c.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _relay


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9102), H).serve_forever()
