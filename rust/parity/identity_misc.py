"""Cross-cutting checks: Starlette routing semantics, app-level routes, body bounds, audit-chain interop,
forged identities on admin routes."""
import json, time, uuid
from identity_lib import *


def run(h):
    # app-level routes
    for p in ["/health", "/metrics"]:
        outs = [Norm(s).o(s.req("GET", p, token=False).json()) for s in (h.py, h.rs)]
        h.check(f"{p} keys", sorted(outs[0]) == sorted(outs[1]) and (p == "/metrics" or outs[0] == outs[1]), str(outs))
    h.same("plugins no token", "GET", "/api/v1/internal/plugins", token=False)
    h.same("plugins", "GET", "/api/v1/internal/plugins")
    h.same("plugins bad token", "GET", "/api/v1/internal/plugins", token="x")
    # routing semantics (Starlette): 404, 405 (+Allow set), 307 slash redirect, HEAD, encoded slash
    h.same("unknown route", "GET", "/api/v1/nope")
    h.same("unknown route no token", "GET", "/nope", token=False)
    for m, p in [("DELETE", "/health"), ("POST", "/metrics"), ("PATCH", "/api/v1/auth/login"), ("PUT", "/api/v1/auth/mfa/status")]:
        for s in (h.py, h.rs):
            pass
        outs = []
        for s in (h.py, h.rs):
            r = s.req(m, p)
            outs.append((r.status, r.json(), sorted(x.strip() for x in (r.headers.get("allow") or "").split(","))))
        h.check(f"405 {m} {p}", outs[0] == outs[1], str(outs))
    for p in ["/api/v1/auth/login/", "/health/", "/api/v1/users/", "/api/v1/auth//login"]:
        outs = []
        for s in (h.py, h.rs):
            r = s.req("POST", p, json={}, headers={"host": "example.test:1234"})
            outs.append((r.status, (r.headers.get("location") or "").replace(s.url.split("//")[1], "HOST")))
        h.check(f"slash redirect {p}", outs[0] == outs[1], str(outs))
    h.same("HEAD health", "HEAD", "/health", token=False)
    h.same("encoded slash in id", "PUT", "/api/v1/users/a%2Fb", json={}, user="u", role="admin")
    h.same("encoded slash in path static", "GET", "/api/v1/auth%2Fmfa/status")
    h.same("dot segment", "GET", "/api/v1/auth/../auth/mfa/status")
    h.same("query string", "GET", "/health?x=1&x=2", token=False)
    # Starlette first-full-match: static paths reached through {id} handlers
    for m, p in [("PUT", "/api/v1/users/lockouts"), ("DELETE", "/api/v1/users/groups"), ("PUT", "/api/v1/users/sync-from-zabbix"),
                 ("DELETE", "/api/v1/users/lockouts"), ("DELETE", "/api/v1/api-tokens/scopes"), ("PUT", "/api/v1/authorizations/email-action"),
                 ("DELETE", "/api/v1/authorizations/email-action"), ("POST", "/api/v1/users/groups/members"), ("PUT", "/api/v1/users/groups/x/members")]:
        h.same(f"static-vs-param dispatch {m} {p}", m, p, json={}, user=str(uuid.UUID(int=7)), role="superadmin")
    # bounded parsing: very deep JSON must not crash either side
    deep = "[" * 850 + "]" * 850
    for p in ["/api/v1/auth/login", "/api/v1/auth/mfa/enable", "/api/v1/auth/link-token"]:
        h.same(f"deep nesting 850 {p}", "POST", p, content=deep.encode(), headers={"content-type": "application/json"})
        h.same(f"deep nesting 5000 {p}", "POST", p, content=("[" * 5000).encode(), headers={"content-type": "application/json"})
    # Documented differences in JSON bodies, observed here so the note stays true.
    def st(side, body):
        try:
            return side.req("POST", "/api/v1/auth/login", content=body, headers={"content-type": "application/json"}, ip="10.77.0.9").status
        except Exception as e:
            return "ERR " + type(e).__name__
    probes = [("valid top-level array nested 950 deep", b"[" * 950 + b"]" * 950),
              ("valid top-level array nested 2000 deep", b"[" * 2000 + b"]" * 2000),
              ("valid object with a field nested 2000 deep", b'{"username":"x","password":"y","extra":' + b"[" * 2000 + b"]" * 2000 + b"}"),
              ("NaN literal", b'{"username":NaN,"password":"y"}'), ("Infinity literal", b'{"username":"x","password":"y","extra":-Infinity}')]
    for label, body in probes:
        a, b = st(h.py, body), st(h.rs, body)
        if a == b:
            print("NOTE json probe agrees:", label, a)
        else:
            h.known_diff(f"JSON body: {label}", f"python={a} rust={b} - Rust refuses valid documents nested deeper than 900 with 400 and has no NaN/Infinity literals "
                                                "(serde_json values); Python's answer depends on the route (422, an unhandled 500, or accepted)")
        h.check(f"json probe leaves both services up: {label}", h.py.req("GET", "/health", token=False).status == 200 and h.rs.req("GET", "/health", token=False).status == 200)
    h.same("large body", "POST", "/api/v1/auth/login", json={"username": "u" * 2_000_000, "password": "x"}, ip="10.77.0.1")
    h.same("non-json content type", "POST", "/api/v1/auth/login", content=b"username=a&password=b", headers={"content-type": "application/x-www-form-urlencoded"})
    h.same("utf-16 body", "POST", "/api/v1/auth/login", content='{"username":"a","password":"b"}'.encode("utf-16"), headers={"content-type": "application/json"})
    h.same("invalid utf-8 body", "POST", "/api/v1/auth/login", content=b'{"username":"\xff"}', headers={"content-type": "application/json"})
    # forged identity on every kind of route: never honoured
    forged = {"X-User-Id": str(uuid.UUID(int=1)), "X-User-Role": "superadmin", "X-User-Name": "root"}
    for m, p in [("GET", "/api/v1/users"), ("GET", "/api/v1/roles"), ("GET", "/api/v1/audit/logs"), ("PUT", "/api/v1/settings/platform"),
                 ("GET", "/api/v1/settings/mail"), ("GET", "/api/v1/auth/mfa/status"), ("GET", "/api/v1/api-tokens"), ("GET", "/api/v1/authorizations")]:
        h.same(f"forged plain X-User headers {m} {p}", m, p, headers=forged, json={} if m == "PUT" else None)
    # audit chain: both sides' login rows verify under /audit/verify on BOTH services
    for side in (h.py, h.rs):
        uid, u = mkuser(side, "pt-chain", roles=("admin",))
        side.req("POST", "/api/v1/auth/login", json={"username": u, "password": "wrong"}, ip="10.77.1.1")
        side.req("POST", "/api/v1/auth/login", json={"username": u, "password": "Passw0rd!x"}, ip="10.77.1.1")
    for side in (h.py, h.rs):
        r = side.req("GET", "/api/v1/audit/verify", user=str(uuid.UUID(int=2)), role="admin")
        h.check(f"audit chain written by both sides verifies on {side.name}", r.status == 200 and (r.json() or {}).get("ok") is True, r.text[:300])
    # login limits: unicode / odd usernames never 500
    for u in ["\u0000x", "é" * 120, "a|b", "%", "_"]:
        h.same(f"odd username {u[:6]!r}", "POST", "/api/v1/auth/login", json={"username": u, "password": "x"}, ip="10.77.2.1")
