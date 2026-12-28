"""Stand-in for the services inventory-service calls (identity, automation, Zabbix, Elasticsearch, S3,
Vault Transit) for the Python-vs-Rust parity run. One instance per side, so what each side sent can be
compared. Records every request; behaviour is set through POST /__ctl.

  GET  /__log          recorded requests (JSON list)         POST /__reset   clear the log and the settings
  POST /__ctl          merge JSON settings (see CFG below)
"""
import base64
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DEFAULTS = {
    "audit_status": 200,           # POST /api/v1/internal/audit
    "authz": {},                   # host_id -> {"credential_ids": [...], "actions": [...]}   (authz/resolve)
    "authz_status": 200,
    "integration": {"zabbix_api_url": "", "zabbix_api_token": ""},
    "integration_status": 200,
    "modules_disabled": [],
    "modules_status": 200,
    "job_templates": [],
    "job_templates_status": 200,
    "job_run_status": 202,
    "job_run_body": {"run_id": "run-1"},
    "notif_status": 200,
    "zabbix_result": [],
    "zabbix_error": None,
    "es_status": 200,
    "es_bulk_body": {"errors": False},
    "s3_status": 200,
    "transit_status": 200,          # Vault Transit stand-in (see /v1/transit/*)
    "transit_fail_first": 0,        # answer 503 this many times first
    "transit_403_first": 0,         # answer 403 this many times first (an expired token)
    "approle_status": 200,
}
CFG = json.loads(json.dumps(DEFAULTS))
LOG = []
LOCK = threading.Lock()
TRANSIT_FAILS = [0]
TRANSIT_403 = [0]


def claims_of(tok):
    try:
        p = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception:  # noqa: BLE001
        return {"unparsed": True}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        path = u.path
        if path == "/__log":
            with LOCK:
                return self._send(200, LOG)
        if path == "/__reset":
            with LOCK:
                LOG.clear()
                CFG.clear()
                CFG.update(json.loads(json.dumps(DEFAULTS)))
                TRANSIT_FAILS[0] = 0
                TRANSIT_403[0] = 0
            return self._send(200, {"ok": True})
        if path == "/__ctl":
            with LOCK:
                CFG.update(json.loads(raw or b"{}"))
            return self._send(200, {"ok": True})
        if path == "/health":
            return self._send(200, {"status": "ok"})
        hdr = {k.lower(): v for k, v in self.headers.items()}
        tok = hdr.get("x-service-token")
        entry = {
            "method": self.command, "path": path, "query": parse_qs(u.query),
            "body": raw.decode("utf-8", "replace"),
            "svc_claims": {k: v for k, v in claims_of(tok).items() if k in ("iss", "aud", "sub")} if tok else None,
            "caller_claims": ({k: v for k, v in claims_of(hdr["x-caller-token"]).items() if k in ("iss", "aud", "sub")}
                              if "x-caller-token" in hdr else None),
            "has_authorization": "authorization" in hdr,
            "auth": hdr.get("authorization", ""),
            "ctype": hdr.get("content-type", ""),
            "vault_token": hdr.get("x-vault-token", ""),
            "ns": hdr.get("x-vault-namespace", ""),
            # what an AWS SigV4 check needs (verified by the driver, not compared)
            "raw_path": path, "raw_query": u.query, "body_sha256": hashlib.sha256(raw).hexdigest(),
            "sig_headers": {k: v for k, v in hdr.items()
                            if k in ("host", "content-md5", "content-type") or k.startswith("x-amz-")},
            "body_md5": base64.b64encode(hashlib.md5(raw).digest()).decode(),
        }
        with LOCK:
            LOG.append(entry)
            cfg = json.loads(json.dumps(CFG))

        # ---- identity-service
        if path == "/api/v1/internal/audit":
            return self._send(cfg["audit_status"], {"ok": True})
        if path == "/api/v1/internal/authz/resolve":
            if cfg["authz_status"] != 200:
                return self._send(cfg["authz_status"], {"detail": "x"})
            hid = (parse_qs(u.query).get("host_id") or [""])[0]
            return self._send(200, cfg["authz"].get(hid, {"credential_ids": [], "actions": []}))
        if path == "/api/v1/internal/settings/integration":
            return self._send(cfg["integration_status"], cfg["integration"])
        if path == "/api/v1/internal/modules":
            return self._send(cfg["modules_status"], {"disabled": cfg["modules_disabled"]})
        # ---- automation-service
        if path == "/api/v1/job-templates":
            return self._send(cfg["job_templates_status"], cfg["job_templates"])
        if path == "/api/v1/internal/job-runs":
            return self._send(cfg["job_run_status"], cfg["job_run_body"])
        if path == "/api/v1/internal/notifications":
            return self._send(cfg["notif_status"], {"ok": True})
        # ---- Zabbix API
        if path == "/api_jsonrpc.php":
            if cfg["zabbix_error"]:
                return self._send(200, {"jsonrpc": "2.0", "error": cfg["zabbix_error"], "id": 1})
            return self._send(200, {"jsonrpc": "2.0", "result": cfg["zabbix_result"], "id": 1})
        # ---- Elasticsearch
        if path == "/_bulk":
            return self._send(cfg["es_status"], cfg["es_bulk_body"])
        if path in ("/", "/es"):
            return self._send(cfg["es_status"], {"tagline": "You Know, for Search"})
        # ---- S3 (path style: /<bucket>/<key>)
        if path.startswith("/bkt/"):
            return self._send(cfg["s3_status"], b"", "application/xml")
        # ---- Vault Transit: "ciphertext" is vault:v1:<base64(plaintext)> (not encryption, a stand-in)
        if path.startswith("/v1/auth/approle/login"):
            if cfg["approle_status"] != 200:
                return self._send(cfg["approle_status"], {"errors": ["invalid role"]})
            return self._send(200, {"auth": {"client_token": "tok-from-approle"}})
        if path.startswith("/v1/transit/"):
            if TRANSIT_FAILS[0] < cfg["transit_fail_first"]:
                TRANSIT_FAILS[0] += 1
                return self._send(503, {"errors": ["sealed"]})
            if TRANSIT_403[0] < cfg["transit_403_first"]:
                TRANSIT_403[0] += 1
                return self._send(403, {"errors": ["permission denied"]})
            if cfg["transit_status"] != 200:
                return self._send(cfg["transit_status"], {"errors": ["denied"]})
            body = json.loads(raw or b"{}")
            if "/encrypt/" in path:
                return self._send(200, {"data": {"ciphertext": "vault:v1:" + body["plaintext"]}})
            if "/decrypt/" in path:
                ct = body.get("ciphertext", "")
                if not ct.startswith("vault:v1:"):
                    return self._send(400, {"errors": ["invalid ciphertext"]})
                return self._send(200, {"data": {"plaintext": ct[len("vault:v1:"):]}})
        return self._send(404, {"detail": "stub: no such route"})

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _handle


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), H).serve_forever()
