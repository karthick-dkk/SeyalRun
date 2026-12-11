"""Programmable, request-recording stand-in for identity-, inventory- and recording-service.

Both terminal-service implementations under test (Python and Rust) are pointed at their OWN copy of
this stub, so every outbound call (path, query, body, service token claims, X-Caller-Token claims)
can be diffed between them, and failures (audit down, grant revoked mid-session, ...) can be forced.

Control plane (not recorded):  POST /__cfg  {merge: {...}}   GET /__log   POST /__reset
Runs on the python image of the stack (PyJWT only):  python terminal_stub.py 9000
Environment: SERVICE_JWT_SECRET (to validate X-Service-Token), TERMINAL_SIGNING_PUB (to validate X-Caller-Token).
"""

from __future__ import annotations

import base64
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import jwt

SECRET = os.environ.get("SERVICE_JWT_SECRET", "")
PUB = os.environ.get("TERMINAL_SIGNING_PUB", "")

LOCK = threading.Lock()
LOG: list[dict] = []
CFG: dict = {}


def default_cfg() -> dict:
    return {
        # user -> [host ids]
        "host_ids": {},
        # "user|host" -> resolve answer ("*" = any)
        "resolve": {},
        "acl": {"allowed": True, "matched_rule": None},
        # "user|host" -> {"filters": [...], "default_deny": bool}; "*" = any
        "filters": {},
        "hosts": {},          # id -> host dict, or {"__status": 404}
        "cred_meta": {},      # id -> dict, or {"__status": ..}
        "cred_secret": {},    # id -> dict, or {"__status": ..}
        "zones": {},          # zone id -> {"chain": [...]} or {"__status": ..}
        "audit_status": 200,  # or {"action": status}
        "audit_delay": 0.0,
        "recording_status": 200,
        "force": {},          # path prefix -> status (applies before anything else)
        "delay": {},          # path prefix -> seconds slept before answering (a slow upstream)
        # user id -> identity's /internal/users/{id}/roles answer, or {"__status": ..}; a user not listed is active
        "users": {},
    }


def reset() -> None:
    with LOCK:
        LOG.clear()
        CFG.clear()
        CFG.update(default_cfg())


reset()


def b64j(seg: str):
    try:
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return None


def claims_of(tok: str | None) -> dict | None:
    if not tok:
        return None
    parts = tok.split(".")
    return b64j(parts[1]) if len(parts) == 3 else None


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # quiet
        pass

    def _send(self, status: int, body) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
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
            return {"__raw": raw.decode("latin-1")}

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        u = urlsplit(self.path)
        if u.path.startswith("/__"):
            return self._control(u)
        body = self._body()
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        tok = self.headers.get("X-Service-Token")
        svc = {"valid": False}
        c = claims_of(tok)
        if tok:
            try:
                jwt.decode(tok, SECRET, algorithms=["HS256"], options={"verify_aud": False})
                svc["valid"] = True
            except Exception as exc:
                svc["error"] = type(exc).__name__
        if c:
            svc.update({k: c.get(k) for k in ("iss", "aud", "sub")})
        cc = claims_of(self.headers.get("X-Caller-Token"))
        caller = None
        if cc:
            caller = {k: cc.get(k) for k in ("iss", "aud", "sub")}
            caller["sig_ok"] = False
            if PUB:
                try:
                    from cryptography.hazmat.primitives import serialization
                    key = serialization.load_der_public_key(base64.b64decode(PUB))
                    jwt.decode(self.headers["X-Caller-Token"], key, algorithms=["EdDSA"], options={"verify_aud": False})
                    caller["sig_ok"] = True
                except Exception:
                    pass
        entry = {"t": time.time(), "method": self.command, "path": u.path, "query": q, "body": body, "svc": svc,
                 "caller": caller, "other_headers": sorted(
                     k.lower() for k in self.headers.keys()
                     if k.lower() not in ("host", "accept", "accept-encoding", "connection", "user-agent",
                                           "content-length", "content-type", "x-service-token", "x-caller-token"))}
        with LOCK:
            LOG.append(entry)
            cfg = json.loads(json.dumps(CFG))
        for prefix, seconds in (cfg.get("delay") or {}).items():
            if u.path.startswith(prefix):
                time.sleep(float(seconds))
        for prefix, status in cfg["force"].items():
            if u.path.startswith(prefix):
                return self._send(int(status), {"detail": "forced"})
        status, out = self._route(u.path, q, body, cfg)
        if u.path.endswith("/internal/audit") and cfg.get("audit_delay"):
            time.sleep(float(cfg["audit_delay"]))
        self._send(status, out)

    def _route(self, path: str, q: dict, body, cfg: dict):
        p = path
        if p == "/api/v1/internal/authz/host-ids":
            ids = cfg["host_ids"].get(q.get("user_id", ""), [])
            return 200, {"host_ids": ids, "is_admin": False}
        if p == "/api/v1/internal/authz/resolve":
            key = f"{q.get('user_id', '')}|{q.get('host_id', '')}"
            r = cfg["resolve"].get(key) or cfg["resolve"].get("*")
            if r is None:
                return 200, {"actions": [], "credential_ids": [], "credential_id": None}
            if "__status" in r:
                return int(r["__status"]), {"detail": "resolve failed"}
            return 200, r
        if p.startswith("/api/v1/internal/users/") and p.endswith("/roles"):
            r = (cfg.get("users") or {}).get(p.split("/")[-2])
            if r is None:
                return 200, {"roles": [], "known": True, "is_active": True}
            if "__status" in r:
                return int(r["__status"]), {"detail": "roles failed"}
            return 200, r
        if p == "/api/v1/internal/login-acls/check":
            return 200, cfg["acl"]
        if p == "/api/v1/internal/command-filters":
            key = f"{q.get('user_id', '')}|{q.get('host_id', '')}"
            r = cfg["filters"].get(key) or cfg["filters"].get("*")
            if r is None:
                return 200, {"filters": [], "default_deny": False}
            if isinstance(r, dict) and "__status" in r:
                return int(r["__status"]), {"detail": "x"}
            return 200, r
        if p.startswith("/api/v1/hosts/"):
            h = cfg["hosts"].get(p.rsplit("/", 1)[1])
            if h is None:
                return 404, {"detail": "host not found"}
            if "__status" in h:
                return int(h["__status"]), {"detail": "host failed"}
            return 200, h
        if p.startswith("/api/v1/internal/credentials/") and p.endswith("/secret"):
            cid = p.split("/")[-2]
            s = cfg["cred_secret"].get(cid)
            if s is None:
                return 404, {"detail": "credential not found"}
            if "__status" in s:
                return int(s["__status"]), {"detail": "cred failed"}
            return 200, s
        if p.startswith("/api/v1/internal/credentials/"):
            cid = p.rsplit("/", 1)[1]
            s = cfg["cred_meta"].get(cid)
            if s is None:
                return 404, {"detail": "credential not found"}
            if "__status" in s:
                return int(s["__status"]), {"detail": "cred failed"}
            return 200, s
        if p.startswith("/api/v1/internal/zones/") and p.endswith("/gateway-chain"):
            z = cfg["zones"].get(p.split("/")[-2], {"chain": []})
            if "__status" in z:
                return int(z["__status"]), {"detail": "zone failed"}
            return 200, z
        if p == "/api/v1/internal/audit":
            st = cfg["audit_status"]
            if isinstance(st, dict):
                st = st.get((body or {}).get("action"), st.get("*", 200))
            return int(st), {"ok": True}
        if p == "/api/v1/internal/recordings":
            return int(cfg["recording_status"]), {"ok": True}
        return 404, {"detail": "stub: no such route " + p}

    def _control(self, u):
        if u.path == "/__log":
            with LOCK:
                return self._send(200, list(LOG))
        if u.path == "/__reset":
            self._body()
            reset()
            return self._send(200, {"ok": True})
        if u.path == "/__cfg":
            patch = self._body() or {}
            with LOCK:
                CFG.update(patch)
            return self._send(200, {"ok": True})
        return self._send(404, {})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
