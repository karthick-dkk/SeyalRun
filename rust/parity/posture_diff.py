"""Python vs Rust posture-service: identical request sequences, compared transcripts.

Runs INSIDE the Python instance's container (libs/, httpx, asyncpg and jwt are there), started by
rust/parity/run_posture_parity.sh. Each side has its own database (seeded identically here) and its own
canned-upstream stub (rust/parity/posture_stub.py). Every case is sent to both sides; compared are the status,
the Content-Type, the JSON body (key order included, ids/timestamps normalised), the requests each side
SENT to its stub upstream (audit rows included) and, per phase, the rows it left in its database.
A case Rust answers with 501 UNPORTED is a failure, and so (full run) is a Python route with no case. Last line: "FAILS: n".

env: PY_URL RS_URL STUB_PY STUB_RS DB_PY DB_RS DB_HOST DB_PASSWORD GATEWAY_TEST_PRIV SERVICE_JWT_SECRET MODE [PHASES ROUTES]
"""
import asyncio
import json
import os
import re
import sys
import time

import asyncpg
import httpx
import jwt

SECRET = os.environ["SERVICE_JWT_SECRET"]
PRIV = os.environ["GATEWAY_TEST_PRIV"]
MODE = os.environ.get("MODE", "main")
SVC = "posture-service"
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)

SIDES = {
    "py": dict(url=os.environ["PY_URL"], stub=os.environ["STUB_PY"], db=os.environ["DB_PY"]),
    "rs": dict(url=os.environ["RS_URL"], stub=os.environ["STUB_RS"], db=os.environ["DB_RS"]),
}
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00")


def tok(aud=SVC, secret=None, exp=60, iss="api-gateway"):
    now = int(time.time())
    return jwt.encode({"iss": iss, "aud": aud, "iat": now, "exp": now + exp}, secret or SECRET, algorithm="HS256")


def ident(role="admin", uid="u-admin", name=None, real=None, kiosk=None, aud=SVC, key=None):
    h = [("X-User-Id", uid), ("X-User-Role", role)]
    if name:
        h.append(("X-User-Name", name))
    if real:
        h.append(("X-User-Real-Role", real))
    if kiosk:
        h.append(("X-Kiosk-Host-Id", kiosk))
    return dict([gateway_identity_header(aud, h, key or PRIV)]) if False else _hdr(aud, h, key or PRIV)


def _hdr(aud, h, key):
    if not key:
        raise SystemExit("GATEWAY_TEST_PRIV is empty: no user identity could be signed")
    r = gateway_identity_header(aud, dict(h), key)
    return dict([r]) if isinstance(r, tuple) else dict(r)


def T(**kw):
    return {"X-Service-Token": tok(**kw)}


def A(role="admin", uid="u-admin", **kw):
    return {**T(), **ident(role, uid, name=kw.pop("name", uid), **kw)}


ADMIN = A("admin", "u-admin")
SUPER = A("superadmin", "u-super")
SUPPORT = A("support", "u-support", real="support")
LIMITED = A("user", "u-limited", real="user")          # sees h-0001, h-0002 only (stub authz)
NOBODY = A("user", "u-nobody", real="user")            # sees no host
KIOSK = A("admin", "u-kiosk", kiosk="h-0001")
VOUCHED = A("admin", "u-custom", real="custom")        # a custom role vouched up to admin on a write


def _fresh_jwt(t, key, alg):
    """Re-mint a token we minted (verifies with our key) with the same claims and lifetime, now.
    Headers are built once (ADMIN = ...) but tokens live 60 s; without this every case after the
    first minute would compare two 401s. Tokens minted invalid (wrong key, already expired, forged)
    are left alone."""
    try:
        if alg == "HS256":
            d = jwt.decode(t, key, algorithms=["HS256"], options={"verify_exp": False, "verify_aud": False})
        else:
            from cryptography.hazmat.primitives import serialization as _ser
            pub = _ser.load_der_private_key(__import__("base64").b64decode(key), None).public_key()
            d = jwt.decode(t, pub, algorithms=["EdDSA"], options={"verify_exp": False, "verify_aud": False})
    except Exception:
        return t
    life = int(d.get("exp", 0)) - int(d.get("iat", 0))
    if life <= 0:
        return t
    now = int(time.time())
    d.update(iat=now, exp=now + life)
    if alg == "HS256":
        return jwt.encode(d, key, algorithm="HS256")
    from libs.servicetoken.signed import _private
    return jwt.encode(d, _private(key), algorithm="EdDSA")


def fresh(headers):
    if not headers:
        return headers
    out = {}
    for k, v in headers.items():
        if k.lower() == "x-service-token" and isinstance(v, str):
            v = _fresh_jwt(v, SECRET, "HS256")
        elif k.lower() == "x-gateway-identity" and isinstance(v, str):
            v = _fresh_jwt(v, PRIV, "EdDSA")
        out[k] = v
    return out


class Norm:
    def __init__(self):
        self.ids = {}

    def s(self, v):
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


FAILS = 0
CHECKS = 0
COVERED = set()


def report(ok, name, detail=""):
    global FAILS, CHECKS
    CHECKS += 1
    if ok:
        print(f"PASS {name}")
    else:
        FAILS += 1
        print(f"FAIL {name}\n   {detail}")


def known(name, why):
    print(f"KNOWN-DIFF {name}: {why}")


class Side:
    def __init__(self, side):
        self.side, self.cfg = side, SIDES[side]
        self.url, self.stub = self.cfg["url"], self.cfg["stub"]
        self.c = httpx.Client(timeout=60)
        self.norm = Norm()

    def ctl(self, **kw):
        self.c.post(self.stub + "/__ctl", json=kw)

    def reset(self):
        self.c.post(self.stub + "/__reset")

    def send(self, method, path, headers=None, json_body=None, content=None, params=None, files=None, data=None):
        r = self.c.request(method, self.url + path, headers=fresh(headers) or {}, json=json_body, content=content,
                           params=params, files=files, data=data)
        try:
            body = r.json()
        except Exception:
            body = r.text
        return r, body

    def log(self):
        out = []
        for e in self.c.get(self.stub + "/__log").json():
            e = json.loads(json.dumps(e))
            out.append(e)
        return out

    async def db(self):
        return await asyncpg.connect(host=os.environ["DB_HOST"], user="postgres", password=os.environ["DB_PASSWORD"], database=self.cfg["db"])


NOISE = ("/api/v1/internal/integration-state", "/api/v1/internal/settings/platform")  # + the changes engine zone refresh


NOISE_GET_PREFIX = ("/api/v1/internal/job-runs/",)   # the facts poll loop (every POSTURE_POLL_INTERVAL_SECONDS)


def noise(log):
    """Drop calls the background loops / the 30 s integration-state cache make at times no request controls."""
    return [e for e in log if e["path"] not in NOISE
            and not (e["method"] == "GET" and e["path"].startswith(NOISE_GET_PREFIX))]


def ordered(o):
    return json.dumps(o, ensure_ascii=False, separators=(",", ":"))



def _window(a, b, n=1500):
    """Both sides, starting a little before the first character where they differ."""
    i = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    s = max(0, i - 200)
    pre = f" (from char {s})" if s else ""
    return f"{pre}\n     py={a[s:s + n]}\n     rs={b[s:s + n]}"

def strip_vol(o):
    """Drop what legitimately differs per process (timing)."""
    return o


S = {k: Side(k) for k in SIDES}


def case(name, method, path, headers=None, json_body=None, content=None, params=None, ctl=None, sort_allow=True,
         files=None, data=None, mask=None, expect=None, calls=True):
    """Send the same request to both sides and compare. `mask(body)` may blank volatile fields."""
    COVERED.add((method, re.sub(r"/[^/]+$", "/{x}", path) if False else path))
    res = {}
    for k, s in S.items():
        s.reset()
        if ctl:
            s.ctl(**ctl)
        r, body = s.send(method, path, headers, json_body, content, params, files, data)
        if mask:
            body = mask(body)
        res[k] = dict(status=r.status_code, ct=r.headers.get("content-type"), allow=r.headers.get("allow"), loc=re.sub(r"//sr-pos-(p-)?(py|rs)[a-z-]*:", "//H:", r.headers.get("location") or "") or None,
                      body=s.norm(body), calls=s.norm(noise(s.log())) if calls else None)
        if res[k]["allow"] and sort_allow:
            res[k]["allow"] = ", ".join(sorted(x.strip() for x in res[k]["allow"].split(",")))
    p, q = res["py"], res["rs"]
    if q["status"] == 501 and isinstance(q["body"], dict) and str(q["body"].get("detail", "")).startswith("UNPORTED"):
        print(f"UNPORTED {name}")
        report(False, name, "Rust answered UNPORTED")
        return p
    why = []
    for f in ("status", "ct", "allow", "loc"):
        if p[f] != q[f]:
            why.append(f"{f}: py={p[f]!r} rs={q[f]!r}")
    if ordered(p["body"]) != ordered(q["body"]):
        why.append("body:" + _window(ordered(p['body']), ordered(q['body'])))
    if calls and ordered(p["calls"]) != ordered(q["calls"]):
        why.append("upstream calls:" + _window(ordered(p['calls']), ordered(q['calls'])))
    if expect is not None and p["status"] != expect:
        why.append(f"expected status {expect}, python answered {p['status']}")
    report(not why, name, "; ".join(why))
    return p


async def dump(tables):
    """Rows of the given tables on each side, ids/timestamps normalised, for comparison."""
    out = {}
    for k, s in S.items():
        conn = await s.db()
        try:
            d = {}
            for t, order in tables:
                rows = await conn.fetch(f"SELECT * FROM {t} ORDER BY {order}")
                d[t] = s.norm([{c: (v.isoformat() if hasattr(v, "isoformat") else (str(v) if not isinstance(v, (int, float, str, bool, type(None), list, dict)) else v)) for c, v in dict(r).items()} for r in rows])
        finally:
            await conn.close()
        out[k] = d
    return out


def compare_db(name, tables):
    d = asyncio.run(dump(tables))
    for t, _ in tables:
        a, b = ordered(d["py"][t]), ordered(d["rs"][t])
        report(a == b, f"db {name}: {t}", f"\n     py={a[:1200]}\n     rs={b[:1200]}")


# ── seed ─────────────────────────────────────────────────────────────────────

SEED = """
INSERT INTO posture_hosts (host_id,hostname,os_family,distro,distro_id,distro_family,distro_version,kernel,arch,pkg_manager,packages_installed,pending_updates,security_updates,reboot_required,reboot_method,warnings,collected_at,last_result,last_error,collect_state,last_job_run_id,updated_at) VALUES
 ('h-0001','web-01.example','linux','Ubuntu','ubuntu','debian','22.04','5.15.0-91','x86_64','apt',3,2,1,true,'needrestart','[]', now() - interval '1 hour','ok',NULL,'idle',NULL,now()),
 ('h-0002','db-01','linux','Rocky','rocky','rhel','9.3','5.14.0','x86_64','dnf',2,1,0,false,'kernel-compare','["pending updates unknown (dnf failed)"]', now() - interval '3 days','ok',NULL,'idle','run-old',now()),
 ('h-0004','','linux','','','','','','','',0,0,0,NULL,'','[]',NULL,'failed','ssh refused','idle',NULL,now());
INSERT INTO posture_installed_packages (host_id,name,version,arch,source,source_version) VALUES
 ('h-0001','openssl','3.0.2','amd64','openssl','3.0.2'),('h-0001','bash','5.1','amd64','',''),('h-0001','zlib','1.2','amd64','',''),
 ('h-0002','curl','7.76','x86_64','','');
INSERT INTO posture_pending_updates (host_id,name,arch,current,available,security,source) VALUES
 ('h-0001','openssl','amd64','3.0.2','3.0.3',true,'jammy-security'),('h-0001','bash','amd64','5.1','5.2',false,'jammy-updates'),
 ('h-0002','curl','x86_64','7.76','7.77',false,'baseos');
INSERT INTO posture_findings (id,host_id,cve_id,package,installed_version,fixed_version,severity,cvss,epss,epss_percentile,kev,risk_score,sources,summary,"references",first_seen,last_seen,status,updated_at) VALUES
 ('f-0001','h-0001','CVE-2024-0001','openssl','3.0.2','3.0.3','critical',9.8,0.5,0.9,true,95,'["native"]','bad','["https://example.com/a"]',now(),now(),'open',now()),
 ('f-0002','h-0001','CVE-2024-0002','bash','5.1','5.2','high',7.5,NULL,NULL,false,60,'["native"]',NULL,'[]',now(),now(),'open',now()),
 ('f-0003','h-0002','CVE-2024-0003','curl','7.76','7.77','low',3.1,0.01,0.1,false,10,'["osv"]',NULL,'[]',now(),now(),'open',now()),
 ('f-0004','h-0002','CVE-2023-0004','curl','7.76',NULL,'medium',5.0,NULL,NULL,false,30,'["osv"]',NULL,'[]',now(),now(),'fixed',now());
INSERT INTO posture_feed_snapshots (id,version,generated_at,imported_at,imported_by,imported_by_name,signed_by_key,bundle_sha256,manifest,status,error,stats,active,activated_at) VALUES
 ('s-0001','2024.01',now() - interval '10 days',now() - interval '9 days','u-admin','admin','k (SHA256:abc)','aa','{}','ready',NULL,'{"osv":{"entries":3,"rows":3}}',true,now() - interval '8 days');
INSERT INTO posture_patch_windows (id,name,timezone,days,start,duration_minutes,group_ids,editor_ids,created_at,updated_at) VALUES
 ('w-0001','Sunday night','UTC','[6]','02:00',120,'["g-web"]','[]',now(),now());
INSERT INTO posture_rollouts (id,name,status,status_reason,plan,plan_hash,current_wave,waiting,created_by,created_by_name,accountable_ids,approved_by_name,feed_version,created_at) VALUES
 ('r-0001','May patching','done','','{"hosts":[{"host_id":"h-0001","packages":["a","b"]}]}','x',0,'','u-admin','admin','[]','','2024.01', now() - interval '2 days'),
 ('r-0002','Active run','running','','{}','y',0,'','u-admin','admin','[]','','2024.01', now() - interval '1 day');
INSERT INTO posture_rollout_hosts (id,rollout_id,host_id,active_host_id,hostname,wave,status,step,attempt,error,drained,changed,runs,data,checks,started_at,finished_at) VALUES
 ('rh-0001','r-0001','h-0001',NULL,'web-01',0,'done','done',1,'',false,true,'{}','{"changes":[{"n":1}]}','[]', now() - interval '2 days', now() - interval '2 days'),
 ('rh-0002','r-0002','h-0002','h-0002','db-01',0,'running','upgrading',1,'',false,false,'{}','{}','[]', now() - interval '1 hour', NULL);
"""


async def seed():
    for k, s in S.items():
        conn = await s.db()
        try:
            await conn.execute(SEED)
        finally:
            await conn.close()


def exec_sql(sql, *args):
    """Run the same SQL on both sides' databases (fixtures a phase needs)."""
    async def go():
        for k, s in S.items():
            conn = await s.db()
            try:
                await conn.execute(sql, *args)
            finally:
                await conn.close()
    asyncio.run(go())


def wipe_and_seed():
    async def go():
        for k, s in S.items():
            conn = await s.db()
            try:
                tabs = await conn.fetch("SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename LIKE 'posture\\_%' AND tablename<>'alembic_version'")
                if tabs:
                    await conn.execute("TRUNCATE " + ",".join(t["tablename"] for t in tabs) + " RESTART IDENTITY")
                await conn.execute(SEED)
            finally:
                await conn.close()
    asyncio.run(go())


# ── cases ────────────────────────────────────────────────────────────────────

P = "/api/v1/posture"


def auth_cases(path, method="GET", **kw):
    """Missing / wrong service token, missing user, unsigned user headers, forged / wrong-audience identity."""
    n = f"auth {method} {path}"
    case(f"{n}: no headers", method, path, **kw)
    case(f"{n}: service token only (no user)", method, path, headers=T(), **kw)
    case(f"{n}: wrong secret", method, path, headers={"X-Service-Token": tok(secret="x" * 40), **ident()}, **kw)
    case(f"{n}: wrong audience service token", method, path, headers={"X-Service-Token": tok(aud="other-service"), **ident()}, **kw)
    case(f"{n}: expired service token", method, path, headers={"X-Service-Token": tok(exp=-120), **ident()}, **kw)
    case(f"{n}: unsigned X-User-* are dropped", method, path, headers={**T(), "X-User-Id": "attacker", "X-User-Role": "superadmin", "X-User-Real-Role": "superadmin"}, **kw)
    case(f"{n}: forged identity token", method, path, headers={**T(), "X-Gateway-Identity": "forged.token.x"}, **kw)
    case(f"{n}: identity for another service", method, path, headers={**T(), **ident(aud="api-gateway")}, **kw)


def phase_basic():
    case("GET /health", "GET", "/health", calls=False)
    case("GET /health with a forged identity", "GET", "/health", headers={"X-Gateway-Identity": "forged.token.x"}, calls=False)
    def m(b):
        if isinstance(b, dict):
            b = dict(b)
            b["uptime_seconds"] = 0
            b["requests_total"] = 0
            b["errors_total"] = 0
        return b
    case("GET /metrics", "GET", "/metrics", mask=m, calls=False)
    case("404 unknown path", "GET", "/nope", calls=False)
    case("404 unknown api path", "GET", P + "/nope", headers=ADMIN)
    case("405 wrong method", "DELETE", P + "/hosts", headers=ADMIN)
    case("405 wrong method on a param route", "PUT", P + "/hosts/h-0001", headers=ADMIN)
    case("405 on /health", "POST", "/health", calls=False)
    case("307 trailing slash", "GET", P + "/hosts/", headers=ADMIN)
    case("307 trailing slash with query", "GET", P + "/hosts/h-0001/?limit=1", headers=ADMIN)
    case("404 double slash", "GET", P + "//hosts", headers=ADMIN)
    case("HEAD on a GET route", "HEAD", P + "/hosts", headers=ADMIN)
    # FastAPI's generated docs (frozen copies in the Rust crate's src/docs/), no credentials, HEAD as well (plain
    # Starlette routes): compared as a case, then byte for byte with the content-length. A refreshed Python schema
    # without a refreshed copy fails here.
    for path in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"):
        for m in ("GET", "HEAD"):
            case(f"docs {m} {path}", m, path, calls=False, expect=200)
            got = {k: s.c.request(m, s.url + path) for k, s in S.items()}
            raw = {k: (r.status_code, r.headers.get("content-type"), r.headers.get("content-length"), r.content) for k, r in got.items()}
            report(raw["py"] == raw["rs"] and raw["py"][0] == 200, f"docs {m} {path} bytes",
                   f"py={raw['py'][:3]} {len(raw['py'][3])} bytes / rs={raw['rs'][:3]} {len(raw['rs'][3])} bytes")


def phase_hosts():
    auth_cases(P + "/hosts")
    auth_cases(P + "/summary")
    for nm, h in (("admin", ADMIN), ("superadmin", SUPER), ("support", SUPPORT), ("limited", LIMITED), ("nobody", NOBODY), ("kiosk", KIOSK)):
        case(f"list hosts as {nm}", "GET", P + "/hosts", headers=h)
        case(f"summary as {nm}", "GET", P + "/summary", headers=h)
    case("list hosts: inventory down", "GET", P + "/hosts", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts": {"status": 503, "body": {"detail": "x"}}}})
    case("list hosts: inventory not json", "GET", P + "/hosts", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts": {"status": 200, "body": "no"}}})
    case("list hosts: groups down", "GET", P + "/hosts", headers=ADMIN, ctl={"routes": {"GET /api/v1/host-groups": {"status": 500, "body": {}}}})
    case("list hosts: identity authz down", "GET", P + "/hosts", headers=LIMITED, ctl={"routes": {"GET /api/v1/internal/authz/host-ids": {"status": 500, "body": {}}}})
    case("list hosts: authz says admin", "GET", P + "/hosts", headers=A("user", "u-admin2", real="user"))
    case("list hosts: audit down is not fatal", "GET", P + "/hosts", headers=ADMIN, ctl={"audit_fail": True})
    case("summary: audit sink down", "GET", P + "/summary", headers=SUPPORT, ctl={"audit_fail": True})
    # one host
    for hid in ("h-0001", "h-0002", "h-0004", "h-9999"):
        case(f"get host {hid} admin", "GET", f"{P}/hosts/{hid}", headers=ADMIN)
    case("get host h-0003 (windows, never collected)", "GET", f"{P}/hosts/h-0003", headers=ADMIN)
    case("get host as limited: visible", "GET", f"{P}/hosts/h-0001", headers=LIMITED)
    case("get host as limited: not visible is 404", "GET", f"{P}/hosts/h-0003", headers=LIMITED)
    case("get host as kiosk: own host", "GET", f"{P}/hosts/h-0001", headers=KIOSK)
    case("get host as kiosk: another host", "GET", f"{P}/hosts/h-0002", headers=KIOSK)
    case("get host limit/offset", "GET", f"{P}/hosts/h-0001", headers=ADMIN, params={"limit": "1", "offset": "1"})
    case("get host limit=0", "GET", f"{P}/hosts/h-0001", headers=ADMIN, params={"limit": "0"})
    case("get host limit=5001", "GET", f"{P}/hosts/h-0001", headers=ADMIN, params={"limit": "5001"})
    case("get host limit=abc offset=-1", "GET", f"{P}/hosts/h-0001", headers=ADMIN, params={"limit": "abc", "offset": "-1"})
    case("get host limit=1.5", "GET", f"{P}/hosts/h-0001", headers=ADMIN, params={"limit": "1.5"})
    case("get host: bad query but no auth is 401", "GET", f"{P}/hosts/h-0001", params={"limit": "abc"})
    case("get host: inventory 404", "GET", f"{P}/hosts/h-0001", headers=ADMIN, ctl={"routes": {"GET /api/v1/internal/hosts/*": {"status": 404, "body": {}}}})
    case("get host: inventory 500", "GET", f"{P}/hosts/h-0001", headers=ADMIN, ctl={"routes": {"GET /api/v1/internal/hosts/*": {"status": 500, "body": {}}}})
    case("get host: full record 404", "GET", f"{P}/hosts/h-0001", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts/h-0001": {"status": 404, "body": {}}}})
    case("get host: full record 500", "GET", f"{P}/hosts/h-0001", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts/h-0001": {"status": 500, "body": {}}}})
    case("get host: odd id chars", "GET", f"{P}/hosts/h%20x", headers=ADMIN)
    # patch history
    auth_cases(P + "/hosts/h-0001/patch-history")
    case("patch history h-0001", "GET", f"{P}/hosts/h-0001/patch-history", headers=ADMIN)
    case("patch history h-0002", "GET", f"{P}/hosts/h-0002/patch-history", headers=SUPPORT)
    case("patch history h-0003 empty", "GET", f"{P}/hosts/h-0003/patch-history", headers=ADMIN)
    case("patch history not visible", "GET", f"{P}/hosts/h-0003/patch-history", headers=LIMITED)
    case("patch history unknown host", "GET", f"{P}/hosts/h-9999/patch-history", headers=ADMIN)
    # collect
    auth_cases(P + "/hosts/h-0001/collect", "POST")
    auth_cases(P + "/collect", "POST")
    case("collect as support is 403", "POST", f"{P}/hosts/h-0001/collect", headers=SUPPORT)
    case("collect as vouched custom role is 403", "POST", f"{P}/hosts/h-0001/collect", headers=VOUCHED)
    case("collect as limited user is 403", "POST", f"{P}/hosts/h-0001/collect", headers=LIMITED)
    case("collect h-0001", "POST", f"{P}/hosts/h-0001/collect", headers=ADMIN)
    case("collect h-0002 as superadmin", "POST", f"{P}/hosts/h-0002/collect", headers=SUPER)
    case("collect windows host is 400", "POST", f"{P}/hosts/h-0003/collect", headers=ADMIN)
    case("collect disabled host is 400", "POST", f"{P}/hosts/h-0004/collect", headers=ADMIN)
    case("collect unknown host is 404", "POST", f"{P}/hosts/h-9999/collect", headers=ADMIN)
    case("collect: kiosk admin, own host", "POST", f"{P}/hosts/h-0001/collect", headers=KIOSK)
    case("collect: kiosk admin, other host", "POST", f"{P}/hosts/h-0002/collect", headers=KIOSK)
    case("collect: automation returns no run", "POST", f"{P}/hosts/h-0001/collect", headers=ADMIN, ctl={"routes": {"POST /api/v1/internal/posture/facts-runs": {"status": 200, "body": {"runs": []}}}})
    case("collect: automation refuses", "POST", f"{P}/hosts/h-0001/collect", headers=ADMIN, ctl={"routes": {"POST /api/v1/internal/posture/facts-runs": {"status": 409, "body": {"detail": "busy"}}}})
    case("collect: automation refuses without detail", "POST", f"{P}/hosts/h-0001/collect", headers=ADMIN, ctl={"routes": {"POST /api/v1/internal/posture/facts-runs": {"status": 500, "body": "x"}}})
    case("collect: automation running status", "POST", f"{P}/hosts/h-0002/collect", headers=ADMIN, ctl={"routes": {"POST /api/v1/internal/posture/facts-runs": {"status": 200, "body": {"runs": [{"host_id": "h-0002", "run_id": "run-x", "status": "running"}]}}}})
    case("collect: awaiting approval", "POST", f"{P}/hosts/h-0002/collect", headers=ADMIN, ctl={"routes": {"POST /api/v1/internal/posture/facts-runs": {"status": 200, "body": {"runs": [{"host_id": "h-0002", "run_id": "run-y", "status": "pending_approval"}]}}}})
    case("collect: run without id is an unhandled error", "POST", f"{P}/hosts/h-0001/collect", headers=ADMIN, ctl={"routes": {"POST /api/v1/internal/posture/facts-runs": {"status": 200, "body": {"runs": [{"host_id": "h-0001"}]}}}})
    case("collect all", "POST", P + "/collect", headers=ADMIN)
    case("collect all as support is 403", "POST", P + "/collect", headers=SUPPORT)
    case("collect all as kiosk admin", "POST", P + "/collect", headers=KIOSK)
    case("collect all: inventory down", "POST", P + "/collect", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts": {"status": 500, "body": {}}}})
    time.sleep(3)  # let both facts poll loops settle the hosts the collects queued
    compare_db("hosts", [("posture_hosts", "host_id")])


GOODKEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBF5xyz+/=\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"


def repo_body(**kw):
    b = {"slug": "mirror-1", "family": "deb", "base_url": "https://mirror.example.com/ubuntu", "suite": "jammy", "components": "main universe",
         "gpg_key": GOODKEY, "group_ids": ["g-web"], "enabled": True}
    b.update(kw)
    return {k: v for k, v in b.items() if v is not ...}


def phase_repos():
    base = P + "/patch-repos"
    auth_cases(base)
    auth_cases(base, "POST", json_body=repo_body())
    for nm, h in (("admin", ADMIN), ("support", SUPPORT), ("limited", LIMITED), ("vouched", VOUCHED), ("kiosk admin", KIOSK)):
        case(f"list repos as {nm}", "GET", base, headers=h)
    case("create repo as support is 403", "POST", base, headers=SUPPORT, json_body=repo_body())
    case("create repo as vouched is 403", "POST", base, headers=VOUCHED, json_body=repo_body())
    case("create repo as kiosk admin is 403", "POST", base, headers=KIOSK, json_body=repo_body())
    case("create repo ok (deb)", "POST", base, headers=ADMIN, json_body=repo_body())
    case("create repo duplicate slug", "POST", base, headers=ADMIN, json_body=repo_body())
    case("create repo ok (rpm)", "POST", base, headers=SUPER, json_body=repo_body(slug="rpm-1", family="rpm", suite="", components=""))
    case("create repo with audit sink down is 503", "POST", base, headers=ADMIN, json_body=repo_body(slug="x1"), ctl={"audit_fail": True})
    for nm, kw in {
        "slug with capitals": dict(slug="Bad"), "slug too long": dict(slug="a" * 41), "slug empty": dict(slug=""),
        "family invalid": dict(family="apk"), "family missing": dict(family=...), "base_url ftp": dict(base_url="ftp://x"),
        "base_url with credentials": dict(base_url="https://u:p@host/x"), "base_url too long": dict(base_url="https://h/" + "a" * 500),
        "suite empty on deb": dict(suite=""), "deb no components": dict(components=""), "deb suite slash no components ok": dict(slug="s2", suite="stable/", components=""),
        "deb component bad": dict(components="main bad!comp"), "gpg unsigned": dict(gpg_key="nope"), "gpg_key too long": dict(gpg_key="x" * 32769),
        "gpg_key whitespace trailing": dict(slug="s3", gpg_key=GOODKEY + "   \n\n"), "group_ids too many": dict(group_ids=[str(i) for i in range(201)]),
        "group_ids wrong type": dict(group_ids="g-web"), "group_ids item int": dict(group_ids=[1, "a", None]), "enabled string": dict(slug="s4", enabled="no"),
        "enabled junk": dict(enabled="maybe"), "proxy_id unknown": dict(proxy_id="p-none"), "proxy_id too long": dict(proxy_id="p" * 37),
        "slug wrong type": dict(slug=5), "all missing": None,
    }.items():
        case(f"create repo invalid: {nm}", "POST", base, headers=ADMIN, json_body=({} if kw is None else repo_body(**kw)))
    case("create repo: body not an object", "POST", base, headers=ADMIN, json_body=[1, 2])
    case("create repo: no body", "POST", base, headers=ADMIN)
    case("create repo: invalid json", "POST", base, headers={**ADMIN, "content-type": "application/json"}, content=b'{"slug": ')
    case("create repo: invalid json wins over auth", "POST", base, headers={"content-type": "application/json"}, content=b'{"slug": ')
    case("create repo: form content type", "POST", base, headers={**ADMIN, "content-type": "text/plain"}, content=b"slug=x")
    case("create repo: json null", "POST", base, headers=ADMIN, content=b"null")
    case("create repo: huge nesting", "POST", base, headers={**ADMIN, "content-type": "application/json"}, content=(b"[" * 3000 + b"]" * 3000))
    rows = asyncio.run(_repo_ids())
    rid = rows.get("py", {}).get("mirror-1", "x")
    # update goes through each side's own id
    for k in ("py", "rs"):
        pass
    upd = lambda **kw: repo_body(**kw)
    update_case("update repo ok", "patch-repos", "mirror-1", upd(base_url="https://mirror.example.com/ubuntu2"), ADMIN)
    update_case("update repo no change", "patch-repos", "mirror-1", upd(base_url="https://mirror.example.com/ubuntu2"), ADMIN)
    update_case("update repo as another editor", "patch-repos", "mirror-1", upd(base_url="https://mirror.example.com/ubuntu2", enabled=False), SUPER)
    update_case("update repo duplicate slug", "patch-repos", "mirror-1", upd(slug="rpm-1"), ADMIN)
    update_case("update repo invalid body", "patch-repos", "mirror-1", upd(family="x"), ADMIN)
    update_case("update repo as support is 403", "patch-repos", "mirror-1", upd(), SUPPORT)
    case("update unknown repo is 404", "PUT", base + "/nope", headers=ADMIN, json_body=repo_body())
    case("update unknown repo with invalid body is 422", "PUT", base + "/nope", headers=ADMIN, json_body={})
    case("delete unknown repo", "DELETE", base + "/nope", headers=ADMIN)
    update_case("delete repo as support is 403", "patch-repos", "rpm-1", None, SUPPORT, method="DELETE")
    update_case("delete repo", "patch-repos", "rpm-1", None, ADMIN, method="DELETE")
    update_case("delete repo audit down", "patch-repos", "mirror-1", None, ADMIN, method="DELETE", ctl={"audit_fail": True})
    compare_db("repos", [("posture_patch_repos", "slug")])


async def _ids(table, col):
    out = {}
    for k, s in S.items():
        conn = await s.db()
        try:
            out[k] = {r[col]: r["id"] for r in await conn.fetch(f"SELECT id, {col} FROM {table}")}
        finally:
            await conn.close()
    return out


async def _repo_ids():
    return await _ids("posture_patch_repos", "slug")


def update_case(name, seg, key, body, headers, method="PUT", ctl=None, col="slug", table=None, **kw):
    """A write on one row: the row id is each side's own, so the case is built per side."""
    table = table or ("posture_" + seg.replace("-", "_"))
    ids = asyncio.run(_ids(table, col))
    res = {}
    for k, s in S.items():
        s.reset()
        if ctl:
            s.ctl(**ctl)
        path = f"{P}/{seg}/{ids[k].get(key, 'missing')}"
        COVERED.add((method, path))
        extra = ""
        r, b = s.send(method, path + extra, headers, body if method != "DELETE" else None)
        res[k] = dict(status=r.status_code, ct=r.headers.get("content-type"), body=s.norm(b), calls=s.norm(noise(s.log())))
    p, q = res["py"], res["rs"]
    if q["status"] == 501 and isinstance(q["body"], dict) and str(q["body"].get("detail", "")).startswith("UNPORTED"):
        print(f"UNPORTED {name}")
        report(False, name, "Rust answered UNPORTED")
        return p
    why = [f"{f}: py={p[f]!r} rs={q[f]!r}" for f in ("status", "ct") if p[f] != q[f]]
    for f in ("body", "calls"):
        if ordered(p[f]) != ordered(q[f]):
            why.append(f"{f}:" + _window(ordered(p[f]), ordered(q[f])))
    report(not why, name, "; ".join(why))
    return p


# ── phases in other files ────────────────────────────────────────────────────
# rust/parity/posture_phase_<name>.py is exec'd with a copy of this module's globals (case(), S, P, ...)
# and registers its phases with phase(); PHASES (space separated) picks which run, default all.
PHASE_LIST = [("basic", phase_basic), ("hosts", phase_hosts), ("repos", phase_repos)]


def phase(name, fn):
    PHASE_LIST.append((name, fn))


def load_phases(want):
    import glob
    here = os.path.dirname(os.path.abspath(__file__))
    for f in sorted(glob.glob(os.path.join(here, "posture_phase_*.py"))):
        name = os.path.basename(f)[len("posture_phase_"):-3]
        if want and name not in want:
            continue
        # own namespace per file (a copy of this module's globals): two phases may both define pcase()
        exec(compile(open(f).read(), f, "exec"), dict(globals()))


def template_rx(t):
    return re.compile("^" + re.sub(r"\\{[^}]+\\}", "[^/]+", re.escape(t)) + "$")


def coverage():
    """Every Python route template (ROUTES env: "METHOD path" lines, the app's order) needs a compared case."""
    routes = [l.split(" ", 1) for l in os.environ.get("ROUTES", "").splitlines() if l.strip()]
    rx = [(m, t, template_rx(t)) for m, t in routes]
    hit = set()
    for m, path in COVERED:
        path = path.split("?")[0]
        for rm, t, r in rx:
            if r.match(path):
                if rm == m:
                    hit.add((m, t))
                    break
    for m, t, _ in rx:
        report((m, t) in hit, f"coverage {m} {t}", "no compared case for this route")


def main():
    print(f"== posture parity, mode {MODE}", file=sys.stderr)
    if MODE == "nokey":
        case("nokey: user route without key is 503", "GET", P + "/hosts", headers={**T(), "X-Gateway-Identity": "x.y.z"})
        case("nokey: no identity at all is 401", "GET", P + "/hosts", headers=T())
        case("nokey: health", "GET", "/health", calls=False)
    else:
        want = set(os.environ.get("PHASES", "").split())
        load_phases(want)
        for name, fn in PHASE_LIST:
            if not want or name in want:
                print(f"-- phase {name}", file=sys.stderr)
                wipe_and_seed()   # every phase starts from the SEED (as each was written and checked alone)
                fn()
        if not want:
            coverage()
    print(f"\nTOTAL: {CHECKS} checks")
    print(f"FAILS: {FAILS}")


if __name__ == "__main__":
    main()
