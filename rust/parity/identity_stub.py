"""Recording stand-in for every service identity-service calls out to (inventory, automation,
terminal, JumpServer, Zabbix, vault) plus an SMTP sink. GET /_log returns and clears the log of
calls; GET /_mail the received mails. Run inside any image that has Python 3.
HTTP on :9000, SMTP on :2525."""
import json, socketserver, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG, MAIL = [], []
FAIL: list = []
HOSTS = [{"id": "11111111-1111-1111-1111-111111111111", "zabbix_hostid": 10084, "name": "stub-host"}]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _do(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        path = self.path
        if path == "/_log":
            out = list(LOG); LOG.clear(); return self._send(200, out)
        if path == "/_mail":
            out = list(MAIL); MAIL.clear(); return self._send(200, out)
        # GET /_fail/<text>: every later call whose path contains <text> answers 503 (still logged); GET /_fail clears
        if path.startswith("/_fail"):
            FAIL.clear()
            if path[7:]:
                FAIL.append(path[7:])
            return self._send(200, list(FAIL))
        keep = {k.lower(): v for k, v in self.headers.items() if k.lower() in (
            "x-service-token", "x-caller-token", "x-vault-field-token", "authorization", "content-type")}
        LOG.append({"method": self.command, "path": path, "body": body, "has_service_token": "x-service-token" in keep,
                    "has_caller_token": "x-caller-token" in keep, "authorization": keep.get("authorization", "")})
        if any(f in path for f in FAIL):
            return self._send(503, {"detail": "stub told to fail"})
        # Host-tree / tag expansion (inventory). The members are encoded in the id itself so a test
        # needs no stub state: group "g~<host>~<host>" holds those hosts, selector "k=<host>~<host>"
        # matches them; an id containing "fail" makes the whole call fail (500).
        if path.startswith("/api/v1/internal/host-group-members") or path.startswith("/api/v1/internal/host-tag-members"):
            from urllib.parse import urlsplit, parse_qs
            q = parse_qs(urlsplit(path).query)
            if "fail" in path:
                return self._send(500, {"detail": "stub failure"})
            if "host-group-members" in path:
                hosts = []
                for g in (q.get("group_ids") or [""])[0].split(","):
                    hosts += [x for x in g.split("~")[1:] if x]
                return self._send(200, {"host_ids": sorted(set(hosts))})
            only = (q.get("host_id") or [None])[0]
            out = {}
            for sel in q.get("selectors") or []:
                hs = [x for x in sel.split("=", 1)[-1].split("~") if x]
                out[sel] = [x for x in hs if only is None or x == only]
            return self._send(200, {"selectors": out})
        # inventory: accounts of one host (access requests) / existence of a host group (host-tree viewers).
        # ids starting "nohost"/"nogroup" are unknown (404), "badinv" answers 500, "noname" has no host name.
        if path.startswith("/api/v1/internal/hosts/") and path.endswith("/accounts"):
            hid = path.split("/")[5]
            if hid.startswith("nohost"):
                return self._send(404, {"detail": "host not found"})
            if hid.startswith("badinv"):
                return self._send(500, {"detail": "boom"})
            return self._send(200, {"host": {} if hid.startswith("noname") else {"name": "stub-" + hid},
                                    "accounts": [{"id": "acc-1", "name": "Root", "username": "root"},
                                                 {"id": "acc-2", "username": "deploy"},
                                                 {"id": "acc-3", "name": "", "username": ""}]})
        if path.startswith("/api/v1/host-groups/"):
            gid = path.split("/")[4]
            if gid.startswith("nogroup"):
                return self._send(404, {"detail": "not found"})
            if gid.startswith("badinv"):
                return self._send(500, {"detail": "boom"})
            return self._send(200, {"id": gid, "name": "stub group"})
        if path.startswith("/api/v1/hosts"):
            return self._send(200, HOSTS)
        if path == "/api/v1/users/profile/":
            tok = (self.headers.get("authorization") or "").replace("Bearer ", "")
            prof = {"jms-user": {"username": "pt-jms-user", "name": "JMS User", "roles": [{"name": "User"}]},
                    "jms-admin": {"username": "pt-jms-admin", "name": "JMS Admin", "roles": [{"name": "SystemAdmin"}]},
                    "jms-super": {"username": "pt-jms-super", "is_superuser": True}}.get(tok)
            return self._send(200, prof) if prof else self._send(401, {"detail": "no"})
        if path.startswith("/api/v1/internal/notifications") or "deprovision" in path or "/sessions/" in path:
            return self._send(200, {"ok": True})
        if path.startswith("/api"):
            return self._send(200, {"ok": True})
        if path.startswith("/oauth") or "oauth2" in path:
            return self._send(200, {"access_token": "stub"})
        return self._send(200, {})

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)

    do_GET = do_POST = do_PUT = do_DELETE = _do


class SMTP(socketserver.StreamRequestHandler):
    def handle(self):
        w = lambda s: (self.wfile.write((s + "\r\n").encode()), self.wfile.flush())
        w("220 stub ESMTP")
        mail = {"from": "", "to": [], "data": ""}
        while True:
            line = self.rfile.readline().decode("utf-8", "replace").rstrip("\r\n")
            if not line:
                return
            u = line.upper()
            if u.startswith("EHLO") or u.startswith("HELO"):
                w("250-stub"); w("250 AUTH PLAIN LOGIN")
            elif u.startswith("AUTH"):
                w("235 ok")
            elif u.startswith("MAIL FROM"):
                mail["from"] = line[10:]; w("250 ok")
            elif u.startswith("RCPT TO"):
                mail["to"].append(line[8:]); w("250 ok")
            elif u == "DATA":
                w("354 go")
                buf = []
                while True:
                    l = self.rfile.readline().decode("utf-8", "replace")
                    if l.rstrip("\r\n") == ".":
                        break
                    buf.append(l)
                mail["data"] = "".join(buf); MAIL.append(dict(mail)); mail = {"from": "", "to": [], "data": ""}
                w("250 queued")
            elif u == "QUIT":
                w("221 bye"); return
            else:
                w("250 ok")


class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


threading.Thread(target=TS(("0.0.0.0", 2525), SMTP).serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 9000), H).serve_forever()
