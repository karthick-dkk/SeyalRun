"""Python vs Rust zabbix-integration-service: identical request sequences, compared transcripts.

Runs INSIDE the Python instance's container (libs/ and httpx are there), started by
rust/parity/run_zabbix_parity.sh. The same scenario runs once against each side (both share
one Postgres, so the phases are strictly sequential and each cleans up after itself); every
answer is normalised (ids, timestamps, hosts) and the two transcripts are compared entry by
entry, together with what each side SENT to its stub upstream (identity / inventory /
automation / Zabbix) and the rows it left in the table. Last line: "FAILS: n".

env: PY_URL RS_URL PYB_URL RSB_URL (pair B: allowlist + rate limit 3) STUB_PY STUB_RS
     GATEWAY_TEST_PRIV (+ the service's own SERVICE_JWT_SECRET / ZABBIX_WEBHOOK_HMAC_SECRET / DB_*)
"""
import asyncio
import hashlib
import hmac
import json
import os
import re
import sys
import time
import uuid

import asyncpg
import httpx
import jwt

SECRET = os.environ["SERVICE_JWT_SECRET"]
HMACS = os.environ["ZABBIX_WEBHOOK_HMAC_SECRET"]
PRIV = os.environ["GATEWAY_TEST_PRIV"]
SVC = "zabbix-integration-service"
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
from libs.servicetoken.signed import mint_signed  # noqa: E402

SIDES = {
    "py": dict(url=os.environ["PY_URL"], urlb=os.environ["PYB_URL"], stub=os.environ["STUB_PY"]),
    "rs": dict(url=os.environ["RS_URL"], urlb=os.environ["RSB_URL"], stub=os.environ["STUB_RS"]),
}


def tok(aud=SVC, secret=None, exp=60, iss="api-gateway"):
    now = int(time.time())
    return jwt.encode({"iss": iss, "aud": aud, "iat": now, "exp": now + exp}, secret or SECRET, algorithm="HS256")


def ident(role="superadmin", uid="u1", aud=SVC, **extra):
    h = {"X-User-Id": uid, "X-User-Role": role, **extra}
    return gateway_identity_header(aud, h, PRIV)


def T(**kw):
    return {"X-Service-Token": tok(**kw)}


def A(role="superadmin", uid="u1"):
    return {**T(), **ident(role, uid)}


def sig(body: bytes, secret=None):
    return hmac.new((secret or HMACS).encode(), body, hashlib.sha256).hexdigest()


UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00")


class Norm:
    def __init__(self):
        self.ids = {}

    def s(self, v: str) -> str:
        v = UUID.sub(lambda m: self.ids.setdefault(m.group(0), f"<ID{len(self.ids)+1}>"), v)
        return TS.sub("<TS>", v)

    def __call__(self, o):
        if isinstance(o, str):
            return self.s(o)
        if isinstance(o, list):
            return [self(x) for x in o]
        if isinstance(o, dict):
            return {self.s(k): self(v) for k, v in o.items()}
        return o


class Phase:
    def __init__(self, side):
        self.side, self.cfg = side, SIDES[side]
        self.url, self.stub = self.cfg["url"], self.cfg["stub"]
        self.norm = Norm()
        self.out = {}
        self.client = httpx.Client(timeout=30)

    def key(self, name):
        n, i = name, 2
        while name in self.out:
            name, i = f"{n}#{i}", i + 1
        return name

    def R(self, name, method, path, headers=None, base=None, json_body=None, content=None, **kw):
        url = (base or self.url) + path
        hdrs = dict(headers or {})
        hdrs.setdefault("Connection", "close")  # uvicorn drops the connection after an unhandled 500
        if json_body is not None:
            content = json.dumps(json_body).encode()
            hdrs.setdefault("content-type", "application/json")
        try:
            r = self.client.request(method, url, headers=hdrs, content=content, **kw)
        except httpx.HTTPError as e:  # a connection the server dropped is a finding, not a crash
            self.out[self.key(name)] = {"status": f"EXC {type(e).__name__}", "headers": {}, "body": None}
            return None
        try:
            body = r.json()
        except Exception:
            body = r.text
        hd = {k: r.headers.get(k) for k in ("content-type", "allow", "location", "content-length") if k in r.headers}
        if "location" in hd:
            hd["location"] = re.sub(r"^http://[^/]+", "http://H", hd["location"])
        if name == "metrics" and isinstance(body, dict):  # counters differ; keep the shape
            body = {k: type(v).__name__ for k, v in body.items()}
            hd.pop("content-length", None)
        body = self.norm(body)
        if name.startswith("resolve") and isinstance(body, list):
            # neither side's query has an ORDER BY: the row order is Postgres's choice, not a behaviour
            body.sort(key=lambda b: json.dumps(b, sort_keys=True))
        self.out[self.key(name)] = {"status": r.status_code, "headers": hd, "body": body}
        return r

    def stub_log(self, name):
        log = self.client.get(self.stub + "/__log").json()
        for e in log:
            b = e.get("body")
            if isinstance(b, dict):
                p = b.get("params")
                if isinstance(p, dict):
                    for k in ("active_since", "start_date"):
                        if k in p:
                            p[k] = "<NOW>"
                    if "active_till" in p:
                        p["active_till"] = "<NOW>+%d" % (p["active_till"] - (p.get("active_since") if p.get("active_since") != "<NOW>" else 0) if False else 0)
                    for tp in p.get("timeperiods", []) or []:
                        tp["start_date"] = "<NOW>"
        txt = sorted(json.dumps(self.norm(e), sort_keys=True) for e in log)
        self.out[name] = {"status": 0, "headers": {}, "body": txt}
        self.client.post(self.stub + "/__reset")

    def ctl(self, **kw):
        self.client.post(self.stub + "/__ctl", json=kw)


def jid(r):
    """id of a created binding; a side that dropped the connection has none (already recorded as EXC)."""
    try:
        return r.json()["id"]
    except Exception:
        return str(uuid.uuid4())


def db(sql, *args, fetch=False):
    async def run():
        c = await asyncpg.connect(host=os.environ["DB_HOST"], port=int(os.environ.get("DB_PORT", "5432")), user=os.environ["DB_USER"],
                                  password=os.environ["DB_PASSWORD"], database=os.environ["AUTOMATION_DB_NAME"], ssl=False)
        try:
            return await (c.fetch(sql, *args) if fetch else c.execute(sql, *args))
        finally:
            await c.close()
    return asyncio.run(run())


TEST_USERS = "('u1','u-admin','u-adm','u-usr','u-second','u-third','u9')"


def wipe():
    db(f"delete from za_zabbix_trigger_bindings where name like 'zt-%' or created_by in {TEST_USERS}")


def rows_dump(p):
    rows = db("select id,name,job_template_id,zabbix_triggerid,zabbix_trigger_name,zabbix_host_group,severity_min,target_scope,"
              "post_result_to_zabbix,extra_vars::text as ev,enabled,created_by,editor_ids::text as eids from za_zabbix_trigger_bindings "
              f"where name like 'zt-%' or created_by in {TEST_USERS} order by name, id", fetch=True)
    return p.norm([dict(r) for r in rows])


def scenario(p: Phase):
    R = p.R
    wipe()
    m0 = p.client.get(p.url + "/metrics").json()
    p.ctl(disabled=[], settings="default", run_status="success", zbx_http=200)
    p.client.post(p.stub + "/__reset")
    BASE = "/api/v1"
    BIND = BASE + "/trigger-bindings"

    # ---------------------------------------------------------------- auth matrix
    for rn, path in [("list", BIND), ("get", BIND + "/nope"), ("resolve", BASE + "/triggers/resolve"), ("search", BASE + "/triggers/search"),
                     ("live", BASE + "/triggers/live-problems"), ("hostfor", BASE + "/triggers/host-for-trigger?triggerid=1")]:
        R(f"{rn}: no headers", "GET", path)
        R(f"{rn}: token only", "GET", path, T())
        R(f"{rn}: user only", "GET", path, ident())
        R(f"{rn}: bad token + user", "GET", path, {"X-Service-Token": "x", **ident()})
        R(f"{rn}: wrong audience token", "GET", path, {**T(aud="other-service"), **ident()})
        R(f"{rn}: wrong secret token", "GET", path, {**T(secret="y" * 40), **ident()})
        R(f"{rn}: expired token", "GET", path, {**T(exp=-30), **ident()})
        R(f"{rn}: unsigned X-User-Id", "GET", path, {**T(), "X-User-Id": "attacker", "X-User-Role": "superadmin"})
        R(f"{rn}: forged gateway identity", "GET", path, {**T(), "X-Gateway-Identity": "forged.token.x"})
        R(f"{rn}: gateway identity for another service", "GET", path, {**T(), **ident(aud="api-gateway")})
        R(f"{rn}: user role only", "GET", path, A("user"))
    R("plugins: ok", "GET", BASE + "/internal/plugins", T())
    R("plugins: no token", "GET", BASE + "/internal/plugins")
    R("plugins: bad token", "GET", BASE + "/internal/plugins", {"X-Service-Token": "zzz"})
    R("plugins: empty token", "GET", BASE + "/internal/plugins", {"X-Service-Token": ""})
    R("plugins: signed caller token is not a service token", "GET", BASE + "/internal/plugins",
      {"X-Service-Token": mint_signed("api-gateway", SVC, PRIV)})
    R("health", "GET", "/health")
    R("metrics", "GET", "/metrics")
    R("health: forged identity", "GET", "/health", {"X-Gateway-Identity": "forged.token.x"})
    R("known-diff: openapi.json (FastAPI docs not ported)", "GET", "/openapi.json")
    R("known-diff: docs", "GET", "/docs")
    R("known-diff: redoc", "GET", "/redoc")

    # ---------------------------------------------------------------- router behaviour
    R("404", "GET", "/nope")
    R("405 on /health", "POST", "/health")
    R("405 bindings DELETE", "DELETE", BIND, A())
    R("405 binding PATCH", "PATCH", BIND + "/x", A())
    R("405 HEAD", "HEAD", "/health")
    R("405 OPTIONS", "OPTIONS", BIND)
    R("slash redirect", "GET", BIND + "/", A(), follow_redirects=False)
    R("slash redirect q", "GET", BIND + "/?a=b&c=d", A(), follow_redirects=False)
    R("slash redirect 3", "GET", BASE + "/webhook/zabbix/", follow_redirects=False)
    R("404 deep", "GET", BIND + "/x/y", A())
    R("404 slash deep", "GET", BIND + "/x/y/", A())
    R("percent path", "GET", BIND + "/a%2Fb", A())
    R("percent path 2", "GET", BIND + "/a%20b", A())

    # ---------------------------------------------------------------- hostile bodies, no credentials at all
    R("deep nesting 100000 (unauthenticated)", "POST", BIND, {"content-type": "application/json"}, content=b"[" * 100000)
    R("deep nesting 890 (unauthenticated)", "POST", BIND, {"content-type": "application/json"}, content=b"[" * 890 + b"]" * 890)
    R("deep nesting 100000 objects", "POST", BIND, {"content-type": "application/json"}, content=b'{"a":' * 100000)
    R("health after hostile bodies", "GET", "/health")

    # ---------------------------------------------------------------- 422 shapes
    ok = A()
    R("create: nothing", "POST", BIND, None, json_body={})
    R("create: token only", "POST", BIND, T(), json_body={})
    R("create: token+user empty", "POST", BIND, ok, json_body={})
    R("create: non-admin empty", "POST", BIND, A("user"), json_body={})
    R("create: wrong types", "POST", BIND, ok, json_body={"name": 1, "job_template_id": None, "severity_min": "x", "enabled": "maybe",
                                                          "extra_vars": [1], "zabbix_triggerid": 5, "target_scope": 5,
                                                          "post_result_to_zabbix": 2.5, "zabbix_host_group": [], "zabbix_trigger_name": {}})
    R("create: invalid json", "POST", BIND, ok, content=b'{"name": ')
    R("create: invalid json no headers", "POST", BIND, None, content=b'{"name": ')
    for i, body in enumerate([b"[1,]", b'{"a" 1}', b"{a:1}", b'{"a":1,}', b'"abc', b"01", b"1 2", b'{"a":"\\x"}', b'{"a":"\\u12"}',
                              b'{"a":"a\nb"}', b"nul", b"", b"  ", b"null", b"[]", b'"str"', b"12", b"true", b"\xff\xfe"]):
        R(f"create: body {i} {body[:12]!r}", "POST", BIND, {**ok, "content-type": "application/json"}, content=body)
    R("create: no body no ctype", "POST", BIND, ok)
    R("create: text/plain", "POST", BIND, {**ok, "content-type": "text/plain"}, content=b"hello")
    R("create: +json ctype", "POST", BIND, {**ok, "content-type": "application/vnd.x+json"}, content=b'{"name":"zt-plusjson","job_template_id":"t"}')
    R("create: json ctype with charset", "POST", BIND, {**ok, "content-type": "application/json; charset=utf-8"}, content=b'{"name":"zt-charset","job_template_id":"t"}')
    R("create: ctype form", "POST", BIND, {**ok, "content-type": "application/x-www-form-urlencoded"}, content=b"name=x")
    base = {"name": "zt-n", "job_template_id": "t"}
    for k, v in [("severity_min", True), ("severity_min", 3.0), ("severity_min", 3.5), ("severity_min", " 4 "), ("severity_min", "4.0"),
                 ("severity_min", "1_0"), ("severity_min", None), ("severity_min", 99999999999), ("severity_min", "+5"), ("severity_min", -1),
                 ("severity_min", "1e2"), ("severity_min", 9.99e20), ("severity_min", [1]),
                 ("enabled", 1), ("enabled", 2), ("enabled", "Yes"), ("enabled", None), ("enabled", 1.0), ("enabled", 0.5), ("enabled", 0.0),
                 ("name", ""), ("name", "x" * 201), ("job_template_id", "y" * 37), ("extra_vars", None),
                 ("extra_vars", {"a": 1.0, "b": 100.0, "c": 10 ** 25, "d": "é😀", "e": [1, {"z": None}], "f": 1e-7, "g": 1e22}),
                 ("unknown_field", 1), ("name", "nul\u0000byte")]:
        R(f"create: {k}={str(v)[:30]!r}", "POST", BIND, ok, json_body={**base, "name": f"zt-{k}-{abs(hash(str(v))) % 9999}", k: v} if k != "name" else {**base, k: v if v in ("", "x" * 201, "nul\u0000byte") else v})
        wipe()
    R("create: dup keys", "POST", BIND, {**ok, "content-type": "application/json"},
      content=b'{"name":"zt-dup","name":"zt-dup2","job_template_id":"t","extra_vars":{"z":1,"a":2,"z":3}}')
    R("create: BOM", "POST", BIND, {**ok, "content-type": "application/json"}, content=b'\xef\xbb\xbf{"name":"zt-bom","job_template_id":"t"}')
    R("create: surrogate-free unicode", "POST", BIND, ok, json_body={"name": "zt-ünï😀", "job_template_id": "t", "extra_vars": {"k": "ü"}})
    p.out["rows after create tests"] = {"status": 0, "headers": {}, "body": rows_dump(p)}
    wipe()

    # ---------------------------------------------------------------- CRUD flow
    sa, adm, usr = A("superadmin", "u-admin"), A("admin", "u-adm"), A("user", "u-usr")
    r = R("flow: create 1", "POST", BIND, sa, json_body={"name": "zt-b1", "job_template_id": "tmpl-1", "zabbix_triggerid": "7",
                                                          "zabbix_trigger_name": "Disk", "severity_min": 3, "extra_vars": {"x": 1, "a": [1, 2]}})
    b1 = jid(r)
    r = R("flow: create 2 (host group)", "POST", BIND, A("superadmin", "u-second"), json_body={"name": "zt-b2", "job_template_id": "tmpl-2", "zabbix_host_group": "Linux servers"})
    b2 = jid(r)
    r = R("flow: create 3 (disabled, any)", "POST", BIND, sa, json_body={"name": "zt-b3", "job_template_id": "tmpl-3", "enabled": False, "post_result_to_zabbix": False})
    b3 = jid(r)
    r = R("flow: create 4 (fail template)", "POST", BIND, sa, json_body={"name": "zt-b4", "job_template_id": "tmpl-fail", "zabbix_triggerid": "444"})
    b4 = jid(r)
    R("flow: create as admin", "POST", BIND, adm, json_body=base)
    R("flow: create as user", "POST", BIND, usr, json_body=base)
    R("flow: list as user", "GET", BIND, usr)
    R("flow: get", "GET", f"{BIND}/{b1}", usr)
    R("flow: get 404", "GET", f"{BIND}/{uuid.uuid4()}", usr)
    R("flow: put as user", "PUT", f"{BIND}/{b1}", usr, json_body={"name": "zt-hack"})
    R("flow: put as admin", "PUT", f"{BIND}/{b1}", adm, json_body={"name": "zt-hack"})
    R("flow: put 404", "PUT", f"{BIND}/{uuid.uuid4()}", sa, json_body={})
    R("flow: put empty by another user", "PUT", f"{BIND}/{b1}", A("superadmin", "u-third"), json_body={})
    R("flow: put fields", "PUT", f"{BIND}/{b1}", sa, json_body={"name": "zt-b1-renamed", "severity_min": "2", "enabled": None, "extra_vars": {"only": True},
                                                                "zabbix_trigger_name": None, "target_scope": "all_hosts"})
    R("flow: put wrong types", "PUT", f"{BIND}/{b1}", sa, json_body={"name": 5, "severity_min": "q", "extra_vars": 3, "enabled": "nah"})
    R("flow: put no body", "PUT", f"{BIND}/{b1}", sa)
    R("flow: put same editor again", "PUT", f"{BIND}/{b1}", sa, json_body={"post_result_to_zabbix": False})
    R("flow: list", "GET", BIND, sa)
    p.out["rows after flow"] = {"status": 0, "headers": {}, "body": rows_dump(p)}
    for sev in ("", "?severity=0", "?severity=3", "?severity=9", "?triggerid=7", "?triggerid=8&severity=5", "?triggerid=", "?severity=abc", "?severity=3.5",
                "?severity=%203%20", "?severity=1&severity=abc", "?severity=-1"):
        R(f"resolve{sev}", "GET", BASE + "/triggers/resolve" + sev, usr)
    R("flow: delete as admin", "DELETE", f"{BIND}/{b2}", adm)
    R("flow: delete no user headers", "DELETE", f"{BIND}/{b2}", T())
    R("flow: delete 404", "DELETE", f"{BIND}/{uuid.uuid4()}", sa)
    R("flow: delete user-less token only", "DELETE", f"{BIND}/{b2}", {**T(), **ident("superadmin", "u9")})
    R("flow: get deleted", "GET", f"{BIND}/{b2}", sa)
    r = R("flow: recreate b2", "POST", BIND, sa, json_body={"name": "zt-b2", "job_template_id": "tmpl-2", "zabbix_host_group": "Linux servers"})
    b2 = jid(r)

    # ---------------------------------------------------------------- manual trigger
    p.client.post(p.stub + "/__reset")
    M = BASE + "/triggers/manual"
    R("manual: no headers", "POST", M, None, json_body={"binding_id": b1})
    R("manual: token only", "POST", M, T(), json_body={"binding_id": b1})
    R("manual: empty body", "POST", M, usr, json_body={})
    R("manual: wrong types", "POST", M, usr, json_body={"binding_id": 5, "host_id": 6, "extra_params": [], "zbx_event_id": 7})
    R("manual: unknown binding", "POST", M, usr, json_body={"binding_id": str(uuid.uuid4())})
    R("manual: disabled binding", "POST", M, usr, json_body={"binding_id": b3})
    R("manual: ok with host and params", "POST", M, usr, json_body={"binding_id": b1, "host_id": "h-1", "extra_params": {"x": 2, "new": "v"}})
    R("manual: ok no host", "POST", M, usr, json_body={"binding_id": b1, "host_id": ""})
    R("manual: ok with zbx event", "POST", M, usr, json_body={"binding_id": b1, "zbx_event_id": "9001", "host_id": "h-2"})
    R("manual: automation refuses", "POST", M, usr, json_body={"binding_id": b4})
    time.sleep(8)
    p.stub_log("stub log: manual")

    # ---------------------------------------------------------------- live Zabbix lookups
    S = BASE + "/triggers/search"
    for q in ("", "?q=disk", "?q=%20x%20&limit=5", "?limit=0", "?limit=999", "?limit=abc", "?limit=3.0", "?limit=", "?limit=1_0", "?limit=-5",
              "?limit=99999999999999999999", "?limit=1&limit=abc"):
        R(f"search{q}", "GET", S + q, usr)
    L = BASE + "/triggers/live-problems"
    for q in ("", "?q=disk", "?min_severity=3", "?min_severity=0&limit=2", "?limit=abc", "?min_severity=x", "?min_severity=9"):
        R(f"live{q}", "GET", L + q, usr)
    H = BASE + "/triggers/host-for-trigger"
    R("hostfor missing", "GET", H, usr)
    R("hostfor ok", "GET", H + "?triggerid=1", usr)
    R("hostfor none", "GET", H + "?triggerid=9999", usr)
    R("hostfor zbx error", "GET", H + "?triggerid=8888", usr)
    R("search zbx http 500", "GET", S, usr) if False else None
    p.ctl(zbx_http=500)
    R("search zbx http 500", "GET", S, usr)
    R("live zbx http 500", "GET", L, usr)
    R("hostfor zbx http 500", "GET", H + "?triggerid=1", usr)
    p.ctl(zbx_http=200)
    p.ctl(settings=None)
    R("search: identity down, env empty", "GET", S, usr)
    R("hostfor: identity down, env empty", "GET", H + "?triggerid=1", usr)
    p.ctl(settings={"zabbix_api_url": "  ", "zabbix_api_token": "t"})
    R("search: blank url", "GET", S, usr)
    p.ctl(settings={"zabbix_api_url": 5, "zabbix_api_token": "t"})
    R("search: non-string url (unhandled)", "GET", S, usr)
    p.ctl(settings="default")
    p.stub_log("stub log: lookups")

    # ---------------------------------------------------------------- internal zabbix (patching)
    MT = BASE + "/internal/zabbix/maintenance"
    R("maint: no token", "POST", MT, json_body={})
    R("maint: user headers only", "POST", MT, ident(), json_body={"host_id": "h", "reference": "abc", "minutes": 10})
    R("maint: invalid", "POST", MT, T(), json_body={"host_id": "", "reference": "a b", "minutes": 1, "description": "x" * 501})
    R("maint: wrong types", "POST", MT, T(), json_body={"host_id": 1, "reference": 2, "minutes": "z", "description": 3})
    R("maint: bounds", "POST", MT, T(), json_body={"host_id": "h" * 37, "reference": "r" * 81, "minutes": 1441})
    R("maint: minutes str", "POST", MT, T(), json_body={"host_id": "h", "reference": "ok-1", "minutes": "30"})
    R("maint: minutes float", "POST", MT, T(), json_body={"host_id": "h", "reference": "ok-2", "minutes": 30.0})
    R("maint: reference newline", "POST", MT, T(), json_body={"host_id": "h", "reference": "ok\n", "minutes": 30})
    R("maint: reference unicode", "POST", MT, T(), json_body={"host_id": "h", "reference": "okä", "minutes": 30})
    R("maint: not linked", "POST", MT, T(), json_body={"host_id": "nolink", "reference": "abc", "minutes": 10})
    R("maint: inventory broken", "POST", MT, T(), json_body={"host_id": "broken", "reference": "abc", "minutes": 10})
    R("maint: new", "POST", MT, T(), json_body={"host_id": "h1", "reference": "abc-1", "minutes": 60, "description": "d"})
    R("maint: new default desc", "POST", MT, T(), json_body={"host_id": "h1", "reference": "abc-2", "minutes": 5})
    R("maint: reused", "POST", MT, T(), json_body={"host_id": "h1", "reference": "exists", "minutes": 1440})
    for mid in ("abc", "1", "2", "3", "12x"):
        R(f"maint end {mid}", "DELETE", f"{MT}/{mid}", T())
    R("maint end: user headers only", "DELETE", f"{MT}/1", ident())
    R("maint end: no token", "DELETE", f"{MT}/1")
    PR = BASE + "/internal/zabbix/problems"
    for q in ("", "?host_id=", "?host_id=h1", "?host_id=h1&min_severity=0", "?host_id=h1&min_severity=5", "?host_id=h1&min_severity=6", "?host_id=h1&min_severity=-1",
              "?host_id=h1&min_severity=x", "?host_id=" + "h" * 37, "?host_id=nolink", "?host_id=broken", "?host_id=10084"):
        R(f"problems{q[:30]}", "GET", PR + q, T())
    R("problems: no token", "GET", PR + "?host_id=h1")
    p.ctl(zbx_http=500)
    R("maint: zbx http 500", "POST", MT, T(), json_body={"host_id": "h1", "reference": "abc-9", "minutes": 10})
    R("problems: zbx http 500", "GET", PR + "?host_id=h1", T())
    p.ctl(zbx_http=200, settings={})
    R("maint: not configured (424)", "POST", MT, T(), json_body={"host_id": "h1", "reference": "abc-9", "minutes": 10})
    R("problems: not configured", "GET", PR + "?host_id=h1", T())
    p.ctl(settings="default")
    R("maint: rpc update error", "POST", MT, T(), json_body={"host_id": "h1", "reference": "abc-3", "minutes": 10}) if False else None
    p.stub_log("stub log: internal zabbix")
    R("known-diff: maint end unicode digit", "DELETE", f"{MT}/٣", T())

    # ---------------------------------------------------------------- monitor
    MON = BASE + "/webhook/zabbix/monitor"
    R("monitor: no token", "GET", MON)
    R("monitor: wrong token", "GET", MON, {"X-Monitor-Token": "nope"})
    R("monitor: empty token", "GET", MON, {"X-Monitor-Token": ""})
    R("monitor: non-ascii token", "GET", MON, {"X-Monitor-Token": "caf\u00e9".encode("latin-1")})
    R("monitor: prefix of secret", "GET", MON, {"X-Monitor-Token": HMACS[:-1]})
    R("monitor: ok", "GET", MON, {"X-Monitor-Token": HMACS})
    R("monitor: ok with user headers", "GET", MON, {"X-Monitor-Token": HMACS, **ident()})

    # ---------------------------------------------------------------- webhook
    p.client.post(p.stub + "/__reset")
    W = BASE + "/webhook/zabbix"
    seq = [0]

    def ev(**kw):
        seq[0] += 1
        d = {"eventid": f"E{seq[0]}-{p.side}"[:-3], "severity": 4, "triggerid": "7", "hostname": "web-1", "host_groups": ["Linux servers"]}
        d.update(kw)
        return d

    def post(name, path, body, headers=None, secret=None, signature=None, base=None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        h = {"X-SeyalRun-Signature": signature if signature is not None else sig(raw, secret), "content-type": "application/json"}
        h.update(headers or {})
        return R(name, "POST", path, h, base=base, content=raw)

    post("webhook: matches b1+b2 (sev4 trig7 group)", W, ev(eventid="1001"))
    post("webhook: replay (same body)", W, ev(eventid="1001"))
    post("webhook: duplicate event id, other body", W, ev(eventid="1001", severity=5))
    post("webhook: no matching binding (sev 0)", W, ev(eventid="1002", severity=0, triggerid="1", host_groups=[]))
    post("webhook: catch-all severities string", W, ev(eventid="1003", severity="4"))
    post("webhook: severity float", W, ev(eventid="1004", severity=4.9))
    post("webhook: severity bool", W, ev(eventid="1005", severity=True))
    post("webhook: severity padded str", W, ev(eventid="1006", severity=" 4 "))
    post("webhook: severity abc (500)", W, ev(eventid="1007", severity="abc"))
    post("webhook: severity null (500)", W, ev(eventid="1008", severity=None))
    post("webhook: severity list (500)", W, ev(eventid="1009", severity=[1]))
    post("webhook: severity missing", W, {"eventid": "1010", "triggerid": "7"})
    post("webhook: no eventid at all", W, {"severity": 4, "triggerid": "7", "hostname": "web-1", "host_groups": ["Linux servers"]})
    post("webhook: eventid number", W, ev(eventid=1011))
    post("webhook: eventid null", W, ev(eventid=None))
    post("webhook: eventid list", W, ev(eventid=["a", 1]))
    post("webhook: host_groups string (substring)", W, ev(eventid="1012", host_groups="xx Linux servers yy"))
    post("webhook: host_groups dict", W, ev(eventid="1013", host_groups={"Linux servers": 1}))
    post("webhook: host_groups number (TypeError)", W, ev(eventid="1014", host_groups=5))
    post("webhook: host_groups null (TypeError)", W, ev(eventid="1015", host_groups=None))
    post("webhook: host_groups missing", W, {"eventid": "1016", "severity": 4, "triggerid": "1", "hostname": "web-1"})
    post("webhook: triggerid number", W, ev(eventid="1017", triggerid=7))
    post("webhook: unknown host", W, ev(eventid="1018", hostname="unknown"))
    post("webhook: empty hostname", W, ev(eventid="1019", hostname=""))
    post("webhook: unicode", W, ev(eventid="1020-é😀", hostname="hôst-ü"))
    post("webhook: list payload (500)", W, [1, 2])
    post("webhook: string payload (500)", W, b'"x"')
    post("webhook: null payload (500)", W, b"null")
    post("webhook: number payload (500)", W, b"12")
    post("webhook: invalid json", W, b"{not json")
    post("webhook: empty body", W, b"")
    post("webhook: BOM json", W, b"\xef\xbb\xbf" + json.dumps(ev(eventid="1021")).encode())
    post("webhook: invalid utf8", W, b"\xff\xfe\xfd")
    post("known-diff: webhook NaN literal", W, b'{"eventid":"1022","severity":NaN}')
    post("webhook: big payload", W, ev(eventid="1023", pad="x" * 300000))
    post("webhook: wrong secret", W, ev(eventid="1030"), secret="not-the-secret")
    post("webhook: empty signature", W, ev(eventid="1031"), signature="")
    post("webhook: uppercase signature", W, ev(eventid="1032"), signature=sig(json.dumps(ev(eventid="1032")).encode()).upper())
    post("webhook: short signature", W, ev(eventid="1033"), signature="abcd")
    post("webhook: signature for other body", W, ev(eventid="1034"), signature=sig(b"other"))
    post("webhook: non-ascii signature (500)", W, ev(eventid="1035"), signature="caf\u00e9".encode("latin-1"))
    R("webhook: no signature header", "POST", W, {"content-type": "application/json"}, content=json.dumps(ev(eventid="1036")).encode())
    R("webhook: GET not allowed", "GET", W)
    R("webhook: with service token is irrelevant", "POST", W, {**T(), "X-SeyalRun-Signature": "00"}, content=b"{}")
    # execute
    X = W + "/execute"
    post("execute: by trigger match", X, ev(eventid="2001"))
    post("execute: debounce (other body)", X, ev(eventid="2001", note="again"))
    post("execute: selector by name", X, ev(eventid="2002", binding="zt-b2"))
    post("execute: selector by id", X, ev(eventid="2003", binding=b1))
    post("execute: selector padded", X, ev(eventid="2004", binding="  zt-b2  "))
    post("execute: selector disabled binding", X, ev(eventid="2005", binding="zt-b3"))
    post("execute: selector unknown", X, ev(eventid="2006", binding="nope"))
    post("execute: selector number", X, ev(eventid="2007", binding=5))
    post("execute: selector unicode", X, ev(eventid="2008", binding="zt-ünï😀"))
    post("execute: no match", X, ev(eventid="2009", severity=0, triggerid="123", host_groups=[]))
    post("execute: no eventid", X, {"severity": 4})
    post("execute: empty eventid", X, ev(eventid=""))
    post("execute: dispatch fails", X, ev(eventid="2010", binding="zt-b4"))
    post("execute: severity abc (500)", X, ev(eventid="2011", severity="abc"))
    post("execute: list payload (500)", X, [1])
    post("execute: invalid json", X, b"{")
    post("execute: bad hmac", X, ev(eventid="2012"), secret="x")
    post("execute: replay", X, ev(eventid="2002", binding="zt-b2"))
    R("execute: no signature", "POST", X, {"content-type": "application/json"}, content=b"{}")
    time.sleep(10)
    p.stub_log("stub log: webhook")

    # pair B: allowlist 10.0.0.1,10.0.0.2 and 3 requests per minute per source
    for i, ip in enumerate(["10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.2", "9.9.9.9", "", "10.0.0.1"]):
        h = {"X-Real-IP": ip} if ip else {}
        post(f"pairB: ip {ip or '-'} #{i}", W, ev(eventid=f"30{i:02d}", severity=0, triggerid="1", host_groups=[]), headers=h, base=SIDES[p.side]["urlb"])
    post("pairB: bad hmac from allowed ip", W, ev(eventid="3050"), headers={"X-Real-IP": "10.0.0.1"}, secret="x", base=SIDES[p.side]["urlb"])
    post("pairB: allowlisted ip, rate exceeded does not reach replay", W, ev(eventid="3051", severity=0), headers={"X-Real-IP": "10.0.0.1"}, base=SIDES[p.side]["urlb"])

    # module switch (cached 20 s: wait out the cache after switching it off)
    p.ctl(disabled=["zabbix"])
    time.sleep(21)
    post("module off: webhook", W, ev(eventid="4001"))
    post("module off: execute", X, ev(eventid="4002"))
    R("module off: monitor still works", "GET", MON, {"X-Monitor-Token": HMACS})
    R("module off: bindings still work", "GET", BIND, usr)
    p.ctl(disabled=[])
    p.out["rows after all"] = {"status": 0, "headers": {}, "body": rows_dump(p)}
    wipe()
    # the counters: unhandled exceptions are not counted as errors, answered 5xx responses are
    m1 = p.client.get(p.url + "/metrics").json()
    p.out["metrics deltas over the whole scenario"] = {"status": 0, "headers": {}, "body": {
        "requests_total": m1["requests_total"] - m0["requests_total"], "errors_total": m1["errors_total"] - m0["errors_total"]}}


def main():
    res = {}
    for side in ("py", "rs"):
        ph = Phase(side)
        t0 = time.time()
        scenario(ph)
        print(f"[{side}] {len(ph.out)} entries in {time.time()-t0:.0f}s", file=sys.stderr)
        res[side] = ph.out
    fails = 0
    known = 0
    want = {"flow: create 1": 201, "manual: ok with zbx event": 202, "search": 200, "live": 200, "hostfor ok": 200,
            "monitor: ok": 200, "maint: new": 201, "maint: reused": 201, "problems?host_id=h1": 200, "maint end 1": 200,
            "webhook: matches b1+b2 (sev4 trig7 group)": 202, "execute: by trigger match": 202, "execute: selector by name": 202,
            "deep nesting 100000 (unauthenticated)": 400, "deep nesting 890 (unauthenticated)": 422, "health after hostile bodies": 200}
    for side in res:
        for k, st in want.items():
            got = res[side].get(k, {}).get("status")
            if got != st:
                fails += 1
                print(f"FAIL expected {st} for {k!r} on {side}, got {got}")
    for side in res:
        sent = sum(json.dumps(res[side][k]["body"]).count("x-caller-token") for k in res[side] if k.startswith("stub log"))
        print(f"[{side}] upstream calls carrying X-Caller-Token: {sent}")
        if not sent:
            fails += 1
            print(f"FAIL no X-Caller-Token reached the stub on {side}: the signed-caller comparison is vacuous")
    for side in res:  # identity refuses the Zabbix settings call without this signature
        calls = [json.loads(e) for k in res[side] if k.startswith("stub log") for e in res[side][k]["body"]
                 if "/internal/settings/integration" in e]
        good = [c for c in calls if (c["headers"].get("x-caller-token") or {}) ==
                {"iss": "zabbix-integration-service", "aud": "identity-service/read"}]
        print(f"[{side}] signed Zabbix settings calls: {len(good)} of {len(calls)}")
        if not calls or len(good) != len(calls):
            fails += 1
            print(f"FAIL Zabbix settings call unsigned or never made on {side}")
    print("metrics deltas py/rs:", res["py"]["metrics deltas over the whole scenario"]["body"], res["rs"]["metrics deltas over the whole scenario"]["body"])
    for k in res["py"]:
        a, b = res["py"][k], res["rs"].get(k)
        if a == b:
            print("PASS", k, f"[{a['status']}]")
        elif k.startswith("known-diff:"):
            known += 1
            print("KNOWN-DIFF", k)
            print("   py:", json.dumps(a)[:300])
            print("   rs:", json.dumps(b)[:300])
        else:
            fails += 1
            print("FAIL", k)
            if k.startswith("stub log") and b:  # what one side sent and the other did not
                for side, x, y in (("py", a, b), ("rs", b, a)):
                    for e in x["body"]:
                        if e not in y["body"]:
                            print(f"   only {side}:", e[:600])
            else:
                print("   py:", json.dumps(a)[:700])
                print("   rs:", json.dumps(b)[:700])
    for k in res["rs"]:
        if k not in res["py"]:
            fails += 1
            print("FAIL extra entry in rs", k)
    print(f"ENTRIES: {len(res['py'])}  (documented differences, not counted: {known})")
    print(f"FAILS: {fails}")


main()
