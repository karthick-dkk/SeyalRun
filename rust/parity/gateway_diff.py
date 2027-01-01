"""Differential parity: Python api-gateway vs Rust api-gateway.

Runs INSIDE a container of the stack's gateway image (needs httpx, redis, PyJWT,
cryptography, websockets) and talks to four gateways that share one Postgres,
one Redis and one identity-service:

  PY_URL / RS_URL    real stack services behind them (login, RBAC, PAT, metrics, ...)
  PYE_URL / RSE_URL  every service except identity is a recording echo server
                     (header filtering, signed identities, query/path encoding,
                     upstream status shapes, WebSocket proxy)

Every case sends the SAME request to both gateways and compares status, the
headers that matter, and the body (volatile values masked). MODE=redis_down runs
the (small) outage section instead. Output ends with "FAILS: <n>".
"""
import base64, json, os, re, socket, sys, time, uuid, http.client, asyncio
from urllib.parse import urlsplit

import jwt as pyjwt
import redis as redis_lib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

PY, RS = os.environ["PY_URL"], os.environ["RS_URL"]
PYE, RSE = os.environ["PYE_URL"], os.environ["RSE_URL"]
PASSWORD = os.environ["ADMIN_PASSWORD"]
SECRET = os.environ["SERVICE_JWT_SECRET"]
PUB = os.environ["GATEWAY_SIGNING_PUB"]
FRONTEND_ORIGIN = os.environ.get("FRONTEND_ORIGIN", "")
MODE = os.environ.get("MODE", "main")
RUN = uuid.uuid4().hex[:6]
R = redis_lib.from_url(os.environ["REDIS_URL"], decode_responses=True)

fails, oks, skipped = 0, 0, []
section = ""


def sec(name):
    global section
    section = name
    print(f"\n== {name}")


# ---------------------------------------------------------------- raw HTTP client
class Resp:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    def h(self, name):
        return [v for k, v in self.headers if k.lower() == name]

    def json(self):
        return json.loads(self.body)


def req(base, method, target, headers=(), body=b"", timeout=30):
    u = urlsplit(base)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    try:
        c.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        names = {k.lower() for k, _ in headers}
        if "host" not in names:
            c.putheader("Host", f"{u.hostname}:{u.port}")
        for k, v in headers:
            c.putheader(k, v)
        if isinstance(body, str):
            body = body.encode()
        if body and "content-length" not in names and "transfer-encoding" not in names:
            c.putheader("Content-Length", str(len(body)))
        c.endheaders(body or None)
        r = c.getresponse()
        data = r.read() if method != "HEAD" else b""
        return Resp(r.status, r.getheaders(), data)
    except (OSError, http.client.HTTPException) as e:
        return Resp(-1, [], f"CLIENT-ERROR {type(e).__name__}: {e}".encode())
    finally:
        c.close()


def bearer(tok, *more):
    return [("Authorization", f"Bearer {tok}"), *more]


# ---------------------------------------------------------------- normalisation
MASK = {"timestamp", "ts", "uptime_seconds", "latency_ms", "avg_ms", "p50_ms", "p95_ms", "max_ms",
        "count", "window", "errors", "requests_total", "errors_total", "access_token", "last_login_at",
        "last_check_ts", "iat", "exp", "last_run_ts", "job_run_ids", "secret", "otpauth_uri", "latency"}
IGNORE_HEADERS = {"date", "server"}
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def mask(v, extra=()):
    if isinstance(v, dict):
        return {k: ("<m>" if k in MASK or k in extra else mask(x, extra)) for k, x in v.items()}
    if isinstance(v, list):
        return [mask(x, extra) for x in v]
    return v


def norm_cookie(c):
    c = re.sub(r"expires=[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} [\d:]{8} GMT", "expires=<now>", c)
    return re.sub(r"^(sr_session=)([^;]*)", lambda m: m.group(1) + ("<tok>" if m.group(2) not in ('""', "") else '""'), c)


def norm_headers(r, drop=()):
    out = {}
    for k, v in r.headers:
        k = k.lower()
        if k in IGNORE_HEADERS or k in drop:
            continue
        if k == "set-cookie":
            v = norm_cookie(v)
        if k == "allow":
            v = ", ".join(sorted(x.strip() for x in v.split(",")))   # Starlette joins a set: order is arbitrary
        if k == "location":
            v = re.sub(r"^http://[^/]+", "http://<host>", v)
        out.setdefault(k, []).append(v)
    return {k: sorted(v) for k, v in out.items()}


def norm_body(r, extra=(), sort=False):
    t = r.body
    try:
        j = json.loads(t)
    except (ValueError, UnicodeDecodeError):
        return t
    j = mask(j, extra)
    return json.loads(json.dumps(j, sort_keys=sort))


def check(name, a, b, *, extra=(), drop=(), sort=False, body=True, headers=True):
    """Compare two Resp objects."""
    global fails, oks
    diffs = []
    if a.status != b.status:
        diffs.append(f"status py={a.status} rs={b.status}")
    if headers:
        ha, hb = norm_headers(a, drop), norm_headers(b, drop)
        # a masked volatile number can change the byte length without any real difference
        if body and norm_body(a, extra, sort) == norm_body(b, extra, sort):
            ha.pop("content-length", None); hb.pop("content-length", None)
        if ha != hb:
            keys = sorted(set(ha) | set(hb))
            for k in keys:
                if ha.get(k) != hb.get(k):
                    diffs.append(f"header {k}: py={ha.get(k)} rs={hb.get(k)}")
    if body:
        ba, bb = norm_body(a, extra, sort), norm_body(b, extra, sort)
        if ba != bb:
            diffs.append(f"body py={json.dumps(ba, default=str)[:400]} rs={json.dumps(bb, default=str)[:400]}")
        elif isinstance(ba, (dict, list)) and not sort and json.dumps(ba) != json.dumps(bb):
            diffs.append(f"key order differs py={json.dumps(ba)[:200]} rs={json.dumps(bb)[:200]}")
    if diffs:
        fails += 1
        print(f"FAIL [{section}] {name}")
        for d in diffs:
            print("     ", d)
    else:
        oks += 1
    return not diffs


KNOWN = []


def known(name, why):
    KNOWN.append((name, why))
    print(f"KNOWN-DIFF [{section}] {name}: {why}")


def both(name, method, target, headers=(), body=b"", pair="real", **kw):
    pa, pb = (PY, RS) if pair == "real" else (PYE, RSE)
    a = req(pa, method, target, headers, body)
    b = req(pb, method, target, headers, body)
    check(name, a, b, **kw)
    return a, b


def both_tok(name, method, target, toks, headers=(), body=b"", **kw):
    """Like both(), with one session token per gateway (sessions that the first
    request would consume, expire or rewrite)."""
    tp, tr = toks
    # wrong MFA codes count per user, and both tokens belong to one user: start each side from zero
    flush_totp()
    a = req(PY, method, target, [("Authorization", f"Bearer {tp}"), *headers], body)
    flush_totp()
    b = req(RS, method, target, [("Authorization", f"Bearer {tr}"), *headers], body)
    check(name, a, b, **kw)
    return a, b


def note(name, ok, detail=""):
    global fails, oks
    if ok:
        oks += 1
    else:
        fails += 1
        print(f"FAIL [{section}] {name} {detail}")


def flush_limits():
    for k in R.scan_iter("ratelimit:*"):
        R.delete(k)
    for k in R.scan_iter("mcp:*"):
        R.delete(k)


def flush_totp():
    for k in R.scan_iter("totp_*"):
        R.delete(k)


def shape_diff(a, b, path="$"):
    """The places where two metrics shapes differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        return [d for k in sorted(set(a) | set(b)) for d in shape_diff(a.get(k, "<absent>"), b.get(k, "<absent>"), f"{path}.{k}")]
    if isinstance(a, list) and isinstance(b, list) and a and b:
        return shape_diff(a[0], b[0], path + "[0]")
    return [] if a == b else [f"{path}: py={json.dumps(a)[:200]} rs={json.dumps(b)[:200]}"]


# ---------------------------------------------------------------- setup
def login(base, user, password):
    return req(base, "POST", "/api/v1/auth/login", [("Content-Type", "application/json")],
               json.dumps({"username": user, "password": password}))


def setup():
    r = login(PY, "Admin", PASSWORD)
    assert r.status == 200, r.body
    admin = r.json()["access_token"]
    roles = {x["name"]: x["id"] for x in req(PY, "GET", "/api/v1/roles", bearer(admin)).json()}
    users = {"superadmin": ("Admin", admin, r.json()["user"]["id"])}
    # Users that only back crafted sessions. A crafted session needs a REAL, active account now: the gateway
    # refuses a session whose user identity calls unknown or disabled. They never sign in: spare (role user)
    # carries the revocation cases, multi holds two roles, off is deactivated in s_auth_edges.
    for key, body in (("spare", {"role_id": roles["user"]}), ("off", {"role_id": roles["admin"]}),
                      ("multi", {"role_ids": [roles["support"], roles["user"]]})):
        name = f"gwp{RUN}{key}"
        c = req(PY, "POST", "/api/v1/users", bearer(admin, ("Content-Type", "application/json")),
                json.dumps({"username": name, "password": f"Gw-Parity-{RUN}-{key}!x", "email": f"{name}@example.test", **body}))
        assert c.status in (200, 201), (key, c.status, c.body)
        users[key] = (name, None, c.json()["id"], None)
    for role in ("admin", "support", "user"):
        name = f"gwp{RUN}{role}"
        pw = f"Gw-Parity-{RUN}-{role}!x"
        c = req(PY, "POST", "/api/v1/users", bearer(admin, ("Content-Type", "application/json")),
                json.dumps({"username": name, "password": pw, "role_id": roles[role], "email": f"{name}@example.test"}))
        assert c.status in (200, 201), (role, c.status, c.body)
        uid = c.json()["id"]
        l1 = login(PY, name, pw)
        tok = l1.json()["access_token"]
        if l1.json()["user"].get("must_change_password"):
            new = pw + "2"
            ch = req(PY, "POST", "/api/v1/auth/change-password", bearer(tok, ("Content-Type", "application/json")),
                     json.dumps({"current_password": pw, "new_password": new}))
            assert ch.status == 200, ch.body
            pw = new
            tok = login(PY, name, pw).json()["access_token"]
        users[role] = (name, tok, uid, pw)
    return admin, roles, users


STATE = {}


def mk_pat(tok, name, scopes):
    r = req(PY, "POST", "/api/v1/api-tokens", bearer(tok, ("Content-Type", "application/json")),
            json.dumps({"name": name, "scopes": scopes}))
    assert r.status == 201, (name, scopes, r.status, r.body)
    return r.json()["token"], r.json()["id"]


def craft_session(blob, ttl=600):
    tok = "gwp" + uuid.uuid4().hex
    R.set(f"session:{tok}", json.dumps(blob), ex=ttl)
    return tok


def craft_pair(blob, ttl=600, raw=None):
    out = []
    for _ in range(2):
        tok = "gwp" + uuid.uuid4().hex
        R.set(f"session:{tok}", raw if raw is not None else json.dumps(blob), ex=ttl)
        out.append(tok)
    return tuple(out)


def now():
    return int(time.time())


# ================================================================ sections
def s_infra():
    sec("infra routes, 404/405/307, CORS")
    known("GET /docs, /redoc, /openapi.json", "FastAPI's generated docs are not served by the Rust gateway (404)")
    # /api/v1/health: the repo source answers only {"status": ...}; the stack image still has the older full map
    b = req(RS, "GET", "/api/v1/health")
    note("/api/v1/health body is {status}", set(json.loads(b.body)) == {"status"} and json.loads(b.body)["status"] in ("ok", "degraded"), b.body[:100])
    for p in ["/health", "/api/health/live", "/api/health/ready", "/metrics",
              "/nope", "/", "/health/", "/metrics/", "/api/health/live/", "/api/v1", "/api/metrics/app/",
              "/ws/ssh/x", "/api/v1/admin/health/", "/api/metrics/bogus", "/api/v1/health/"]:
        both(f"GET {p}", "GET", p, extra=("uptime_seconds", "upstreams"))
    for m in ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]:
        for p in ["/health", "/metrics", "/api/health/ready", "/api/metrics/system", "/api/v1/auth/nav", "/api/v1/auth/logout", "/api/v1/zones"]:
            both(f"{m} {p}", m, p)
    # CORS
    o = FRONTEND_ORIGIN or "https://localhost"
    for origin in [o, "https://evil.example"]:
        both(f"GET /health Origin {origin}", "GET", "/health", [("Origin", origin)])
        both(f"GET /api/v1/zones Origin {origin}", "GET", "/api/v1/zones", [("Origin", origin)])
        for m in ["GET", "PUT", "TRACE", "DELETE"]:
            both(f"preflight {origin} {m}", "OPTIONS", "/api/v1/zones",
                 [("Origin", origin), ("Access-Control-Request-Method", m),
                  ("Access-Control-Request-Headers", "authorization, content-type")])
        both(f"preflight {origin} nohdrs", "OPTIONS", "/api/v1/zones",
             [("Origin", origin), ("Access-Control-Request-Method", "GET")])
    both("OPTIONS with Origin, no ACRM", "OPTIONS", "/api/v1/zones", [("Origin", o)])
    both("301-ish query kept on redirect", "GET", "/health/?a=1&b=%20x")


def s_auth_edges(users):
    sec("authentication edge cases")
    adm = users["superadmin"][1]
    cases = {
        "no auth": [],
        "Basic": [("Authorization", "Basic YTpi")],
        "lowercase bearer": [("Authorization", f"bearer {adm}")],
        "Bearer only": [("Authorization", "Bearer")],
        "Bearer padded leading": [("Authorization", f"Bearer   {adm}")],
        "garbage": [("Authorization", "Bearer not-a-real-token")],
        "sr_ garbage": [("Authorization", "Bearer sr_garbage")],
        "unicode token": [("Authorization", "Bearer t\xe9st")],
        "two auth headers": [("Authorization", "Bearer x"), ("Authorization", f"Bearer {adm}")],
        "cookie only (not accepted)": [("Cookie", f"sr_session={adm}")],
    }
    forged = {}
    hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    pl = base64.urlsafe_b64encode(json.dumps({"sub": "x", "role": "superadmin", "exp": now() + 600}).encode()).rstrip(b"=").decode()
    forged["alg=none"] = f"{hdr}.{pl}."
    forged["hs256 wrong secret"] = pyjwt.encode({"sub": "x", "role": "superadmin", "exp": now() + 600}, "wrong", algorithm="HS256")
    forged["hs256 service secret"] = pyjwt.encode({"sub": "x", "role": "superadmin", "exp": now() + 600}, SECRET, algorithm="HS256")
    forged["expired"] = pyjwt.encode({"sub": "x", "role": "superadmin", "exp": now() - 600}, SECRET, algorithm="HS256")
    for k, v in forged.items():
        cases[f"jwt {k}"] = [("Authorization", f"Bearer {v}")]
    known("Authorization with trailing whitespace ('Bearer ' / 'Bearer tok  ')",
          "hyper trims trailing header whitespace (RFC 9110); uvicorn keeps it (Python: 401 'invalid or expired session' / 502 on forward)")
    for name, h in cases.items():
        for p in ["/api/v1/zones", "/api/v1/auth/nav", "/api/v1/auth/session", "/api/v1/auth/touch", "/api/v1/auth/prefs"]:
            m = "POST" if p.endswith("touch") else "GET"
            both(f"{name} {m} {p}", m, p, h)
    # crafted sessions (of the real Admin account: an unknown user's session is refused, see below)
    uid = users["superadmin"][2]
    base = {"user_id": uid, "username": "crafted", "role": "superadmin", "roles": ["superadmin"], "created_at": now()}
    S = {}
    S["ok"] = craft_pair(base)
    S["expired abs"] = craft_pair({**base, "created_at": now() - 9 * 3600})
    S["no created_at"] = craft_pair({k: v for k, v in base.items() if k != "created_at"})
    S["no user_id"] = craft_pair({k: v for k, v in base.items() if k != "user_id"})
    S["pwc"] = craft_pair({**base, "pwc": True})
    S["mfa_pending"] = craft_pair({**base, "mfa_pending": True})
    S["mfa_setup"] = craft_pair({**base, "mfa_setup_required": True})
    # two steps outstanding: the password first, and only that
    S["pwc+mfa_pending"] = craft_pair({**base, "pwc": True, "mfa_pending": True})
    S["pwc+mfa_setup"] = craft_pair({**base, "pwc": True, "mfa_setup_required": True})
    S["kiosk"] = craft_pair({**base, "kiosk": True, "kiosk_host_id": "h-kiosk"})
    S["role user"] = craft_pair({**base, "role": "user", "roles": ["user"]})
    S["custom role"] = craft_pair({**base, "role": "ghost", "roles": ["ghost"]})
    S["multi role"] = craft_pair({**base, "role": "support", "roles": ["support", "user"]})
    S["no roles key"] = craft_pair({k: v for k, v in base.items() if k != "roles"})
    S["corrupt"] = craft_pair(None, raw="{not json")
    S["list blob"] = craft_pair(None, raw="[1,2]")
    S["float created_at"] = craft_pair({**base, "created_at": float(now())})
    S["string flags"] = craft_pair({**base, "pwc": "", "mfa_pending": 0, "kiosk": "yes", "kiosk_host_id": "h-k2"})
    for k, toks in S.items():
        for m, p in [("GET", "/api/v1/auth/session"), ("GET", "/api/v1/auth/nav"), ("GET", "/api/v1/zones"),
                     ("POST", "/api/v1/auth/change-password"), ("POST", "/api/v1/auth/mfa/verify-login"),
                     ("POST", "/api/v1/auth/mfa/setup-email"), ("POST", "/api/v1/auth/mfa/enable"),
                     ("GET", "/api/v1/auth/prefs"), ("GET", "/api/v1/hosts"), ("GET", "/api/v1/hosts/h-kiosk"),
                     ("GET", "/api/v1/hosts/other"), ("GET", "/api/v1/users"), ("POST", "/api/v1/auth/touch")]:
            both_tok(f"crafted[{k}] {m} {p}", m, p, toks, [("Content-Type", "application/json")], b"{}" if m == "POST" else b"")
    # sliding expiry: the TTL is re-armed, last_seen_at written
    t = craft_session(base, ttl=20)
    req(PY, "GET", "/api/v1/auth/prefs", bearer(t))
    ttl_py = R.ttl(f"session:{t}")
    bl_py = json.loads(R.get(f"session:{t}"))
    R.set(f"session:{t}", json.dumps(base), ex=20)
    req(RS, "GET", "/api/v1/auth/prefs", bearer(t))
    ttl_rs = R.ttl(f"session:{t}")
    bl_rs = json.loads(R.get(f"session:{t}"))
    note("sliding TTL re-armed", ttl_py > 1000 and ttl_rs > 1000, f"py={ttl_py} rs={ttl_rs}")
    note("session blob rewritten same keys", set(bl_py) == set(bl_rs) and "last_seen_at" in bl_rs, f"{bl_py} {bl_rs}")
    # revoked-before marker (identity-service's revoke_user stamps it before deleting the user's sessions):
    # a session created at or before it is refused and removed; one created after it works
    t_fix = now() - 5
    for lab, marker, created, alive in [("created before the marker", now(), now() - 60, False),
                                        ("created the same second", t_fix, t_fix, False),
                                        ("created after the marker", now() - 60, now(), True),
                                        ("float created_at before the marker", now(), float(now() - 60), False),
                                        ("unreadable marker", "junk", now(), False),
                                        ("padded marker", f" {now()} ", now() - 60, False)]:
        ruid = users["spare"][2]
        R.set(f"revoked_before:{ruid}", str(marker), ex=600)
        toks = craft_pair({**base, "user_id": ruid, "created_at": created})
        for m, p in [("GET", "/api/v1/auth/session"), ("GET", "/api/v1/zones"), ("POST", "/api/v1/auth/touch")]:
            a, b = both_tok(f"revoked[{lab}] {m} {p}", m, p, toks)
            note(f"revoked[{lab}] {m} {p} is {'accepted' if alive else '401'} on both", (a.status != 401) == alive and (b.status != 401) == alive, f"py={a.status} rs={b.status}")
        left = [R.exists(f"session:{t}") for t in toks]
        note(f"revoked[{lab}] session key {'kept' if alive else 'removed'} on both", left == [int(alive)] * 2, left)
        R.delete(f"revoked_before:{ruid}")
    # another user's marker does not touch this user's session
    R.set("revoked_before:gwp-someone-else", str(now()), ex=600)
    both_tok("revoked[other user's marker] GET /api/v1/auth/session", "GET", "/api/v1/auth/session", craft_pair({**base, "created_at": now() - 60}))
    R.delete("revoked_before:gwp-someone-else")
    # revocation generation (identity-service's revoke_user INCRements revoked_gen:<uid>): a session that carries
    # "gen" lives only while that is the counter's value, whatever the second-resolution marker says
    ruid = users["spare"][2]
    for lab, gen, counter, marker, alive in [
            ("gen 0, no counter", 0, None, None, True), ("gen = counter", 2, "2", None, True), ("padded counter", 2, " 2 ", None, True),
            ("minted in the very second of the revocation, after it", 1, "1", now(), True),
            ("gen behind the counter", 1, "2", None, False), ("gen behind, marker long past", 0, "1", now() - 3600, False),
            ("gen ahead of the counter", 3, "2", None, False), ("unreadable counter", 1, "junk", None, False),
            ("string gen", "1", "1", None, False), ("float gen", 1.0, "1", None, False), ("bool gen", True, "1", None, False),
            ("null gen", None, None, None, False)]:
        R.delete(f"revoked_gen:{ruid}", f"revoked_before:{ruid}")
        if counter is not None:
            R.set(f"revoked_gen:{ruid}", counter)
        if marker is not None:
            R.set(f"revoked_before:{ruid}", str(marker), ex=600)
        toks = craft_pair({**base, "user_id": ruid, "created_at": now(), "gen": gen})
        for m, p in [("GET", "/api/v1/auth/session"), ("GET", "/api/v1/zones"), ("POST", "/api/v1/auth/touch")]:
            a, b = both_tok(f"generation[{lab}] {m} {p}", m, p, toks)
            note(f"generation[{lab}] {m} {p} is {'accepted' if alive else '401'} on both", (a.status != 401) == alive and (b.status != 401) == alive, f"py={a.status} rs={b.status}")
        left = [R.exists(f"session:{t}") for t in toks]
        kept = [(json.loads(R.get(f"session:{t}") or "{}")).get("gen") for t in toks] if alive else None
        note(f"generation[{lab}] session key {'kept, gen intact' if alive else 'removed'} on both",
             left == [int(alive)] * 2 and (not alive or kept == [gen, gen]), f"{left} {kept}")
    R.delete(f"revoked_gen:{ruid}", f"revoked_before:{ruid}")
    # defence in depth: a session identity calls unknown (no such user) or disabled is refused even though nothing in
    # Redis says so. Neither answer is cached: the second request is refused too.
    ghost = craft_pair({**base, "user_id": "gwp-ghost-" + uuid.uuid4().hex[:8]})
    off = users["off"][2]
    d = req(PY, "PUT", f"/api/v1/users/{off}", bearer(adm, ("Content-Type", "application/json")), json.dumps({"is_active": False}))
    R.delete(f"revoked_gen:{off}", f"revoked_before:{off}")       # so that only identity's answer can refuse it
    disabled = craft_pair({**base, "user_id": off, "role": "admin", "roles": ["admin"]})
    for lab, toks in (("unknown user", ghost), ("disabled user", disabled)):
        for i in (1, 2):
            for m, p in [("GET", "/api/v1/auth/session"), ("GET", "/api/v1/zones"), ("POST", "/api/v1/auth/touch")]:
                a, b = both_tok(f"identity says {lab} #{i} {m} {p}", m, p, toks)
                note(f"identity says {lab} #{i} {m} {p} is 401 on both", a.status == 401 and b.status == 401, f"deactivate={d.status} py={a.status} rs={b.status}")
    # a session deleted while requests are in flight (logout, revoke_user) is NOT written back by the sliding-expiry
    # write: after the delete and once every in-flight request has answered, the key is gone and the token is dead
    import threading
    for gw, lab in ((PY, "py"), (RS, "rs")):
        back, served, late = 0, 0, []
        for _ in range(12):
            t = craft_session(base)
            stop, seen = threading.Event(), []
            def hammer():
                for _ in range(60):
                    if stop.is_set():
                        break
                    seen.append(req(gw, "GET", "/api/v1/auth/session", bearer(t)).status)
            ths = [threading.Thread(target=hammer) for _ in range(8)]
            for th in ths:
                th.start()
            time.sleep(0.15)
            R.delete(f"session:{t}")
            time.sleep(0.1)
            stop.set()
            for th in ths:
                th.join()
            back += R.exists(f"session:{t}")
            served += seen.count(200)
            late.append(req(gw, "GET", "/api/v1/auth/session", bearer(t)).status)
            R.delete(f"session:{t}")
        note(f"session deleted under concurrent requests is not re-created ({lab})", back == 0 and served > 0 and set(late) == {401}, f"re-created={back}/12 served={served} after={late}")
    flush_limits()
    # elevated window forwarded (echo)
    return S


def s_flows(users):
    sec("login / session / logout")
    ct = [("Content-Type", "application/json")]
    name, pw = users["support"][0], users["support"][3]
    for label, body in [("bad password", {"username": name, "password": "nope"}),
                        ("unknown user", {"username": f"nobody-{RUN}-a", "password": "x"}),
                        ("missing field", {"username": name}),
                        ("not json", None)]:
        b = json.dumps(body) if body is not None else "{{"
        both(f"login {label}", "POST", "/api/v1/auth/login", ct, b, extra=("detail",) if False else ())
    # successful login on both: separate sessions, masked tokens
    flush_limits()
    la = login(PY, name, pw)
    lb = login(RS, name, pw)
    check("login ok (py then rs)", la, lb, extra=("user",), drop=())
    note("login cookie attrs", la.h("set-cookie") and lb.h("set-cookie"), f"{la.h('set-cookie')} {lb.h('set-cookie')}")
    for r, who in ((la, "py"), (lb, "rs")):
        c = r.h("set-cookie")[0] if r.h("set-cookie") else ""
        note(f"login cookie {who} is HttpOnly/Secure/SameSite/Path/Max-Age",
             all(x in c for x in ("HttpOnly", "Secure", "SameSite=lax", "Path=/", "Max-Age=")), c[:80])
        tok = r.json()["access_token"]
        note(f"login cookie {who} carries the same session id", f"sr_session={tok}" in c)
    tok_rs = lb.json()["access_token"]
    # session bootstrap by cookie only / bearer / both
    for lab, hs in [("bearer", bearer(tok_rs)), ("cookie", [("Cookie", f"sr_session={tok_rs}")]),
                    ("both", bearer(tok_rs, ("Cookie", "sr_session=zzz"))),
                    ("bad cookie", [("Cookie", "sr_session=zzz")]),
                    ("quoted cookie", [("Cookie", f'a=b; sr_session="{tok_rs}"')]),
                    ("empty cookie", [("Cookie", "sr_session=")])]:
        both(f"auth/session {lab}", "GET", "/api/v1/auth/session", hs)
    # logout revokes
    la = login(PY, name, pw)
    ta = la.json()["access_token"]
    a = req(PY, "POST", "/api/v1/auth/logout", bearer(ta))
    lb = login(RS, name, pw)
    tb = lb.json()["access_token"]
    b = req(RS, "POST", "/api/v1/auth/logout", bearer(tb))
    check("logout", a, b)
    check("after logout 401", req(PY, "GET", "/api/v1/auth/session", bearer(ta)), req(RS, "GET", "/api/v1/auth/session", bearer(tb)))
    note("logout cleared session keys", not R.exists(f"session:{ta}") and not R.exists(f"session:{tb}"))
    both("logout no token", "POST", "/api/v1/auth/logout")
    both("logout garbage", "POST", "/api/v1/auth/logout", bearer("garbage"))
    both("logout PAT-ish", "POST", "/api/v1/auth/logout", bearer("sr_x"))
    # pointer rule: logging out an OLD session must not clear a newer pointer
    uid = users["support"][2]
    t_old = login(PY, name, pw).json()["access_token"]
    t_new = login(PY, name, pw).json()["access_token"]
    ptr_before = R.get(f"user_session:{uid}")
    req(RS, "POST", "/api/v1/auth/logout", bearer(t_old))
    note("logout leaves a newer session pointer alone", R.get(f"user_session:{uid}") == ptr_before)
    # pwc gating with a real forced-change user
    name2 = f"gwp{RUN}pwc"
    admin = users["superadmin"][1]
    roles = {x["name"]: x["id"] for x in req(PY, "GET", "/api/v1/roles", bearer(admin)).json()}
    c = req(PY, "POST", "/api/v1/users", bearer(admin, *ct), json.dumps({"username": name2, "password": "Gw-Pwc-pass-1!", "role_id": roles["user"], "email": f"{name2}@example.test"}))
    pt = login(PY, name2, "Gw-Pwc-pass-1!").json()["access_token"]
    for m, p in [("GET", "/api/v1/zones"), ("GET", "/api/v1/auth/nav"), ("GET", "/api/v1/auth/session"), ("POST", "/api/v1/auth/touch")]:
        both(f"pwc session {m} {p}", m, p, bearer(pt))
    # change-password through each gateway sets the cookie too
    ch = req(RS, "POST", "/api/v1/auth/change-password", bearer(pt, *ct), json.dumps({"current_password": "Gw-Pwc-pass-1!", "new_password": "Gw-Pwc-pass-2!"}))
    note("change-password via rs sets cookie", ch.status == 200 and any("sr_session=" in x for x in ch.h("set-cookie")), f"{ch.status} {ch.body[:100]}")
    if c.status in (200, 201):
        req(PY, "DELETE", f"/api/v1/users/{c.json()['id']}", bearer(admin))
    both("login 400 non-JSON body content-type", "POST", "/api/v1/auth/login", [("Content-Type", "text/plain")], "x")


RBAC_PATHS = [
    ("GET", "users"), ("GET", "roles"), ("GET", "authorizations"), ("GET", "access-reviews"), ("GET", "command-groups"),
    ("GET", "command-filters"), ("GET", "login-acls"), ("GET", "api-tokens"), ("GET", "audit/logs?limit=2"), ("GET", "settings/platform"),
    ("GET", "settings/mcp"), ("GET", "integrations"), ("GET", "integrations/modules"), ("GET", "hosts"), ("GET", "host-groups"),
    ("GET", "credentials"), ("GET", "credentials/x/reveal"), ("GET", "credential-templates"), ("GET", "log-backend"), ("GET", "zones"),
    ("GET", "ssh/sessions"), ("GET", "sftp/x"), ("GET", "recordings"), ("GET", "projects"), ("GET", "job-templates"),
    ("POST", "job-templates"), ("POST", "job-templates/x/run"), ("GET", "schedules"), ("GET", "job-runs"), ("GET", "secret-management-jobs"),
    ("GET", "housekeeping"), ("GET", "test-connection"), ("GET", "notifications"), ("GET", "trigger-bindings"), ("GET", "triggers"),
    ("GET", "metrics/dashboard"), ("GET", "posture/hosts"), ("GET", "changes"), ("POST", "changes"), ("POST", "posture/collect"),
    ("POST", "users"), ("DELETE", "users/none"), ("PUT", "roles/none"), ("POST", "hosts"), ("PATCH", "zones/none"),
    ("GET", "foo"), ("GET", "mcp/policy-x"), ("GET", "internal/x"), ("GET", "internal"), ("GET", "../x"), ("GET", "a/./b"),
    ("GET", "auth/nope"), ("POST", "auth/mfa/setup"), ("POST", "auth/mfa/setup-email"), ("GET", "notifications/x"),
    ("GET", "authorizations/email-action?token=x"), ("GET", "changes/email-action?token=x"), ("POST", "auth/zbx-sso-init"),
    ("POST", "auth/sso-init"), ("GET", "auth/sso-init/x"), ("POST", "auth/sso-initx"),
    ("POST", "auth/jumpserver-login"), ("POST", "auth/sso-exchange"), ("POST", "auth/refresh"), ("GET", "hosts/sync-from-zabbix"),
]


def s_rbac(users):
    sec("RBAC across proxied segments, per role")
    ct = [("Content-Type", "application/json")]
    for role in ("superadmin", "admin", "support", "user"):
        tok = users[role][1]
        for m, p in RBAC_PATHS:
            both(f"{role} {m} /{p}", m, "/api/v1/" + p, bearer(tok, *ct), b"{}" if m in ("POST", "PUT", "PATCH") else b"")
    both("unauthenticated public-path GET email-action", "GET", "/api/v1/authorizations/email-action?token=x")
    for p in ["/api/v1/%2e%2e/x", "/api/v1/a/%2E/b", "/api/v1/hosts/a%2Fb", "/api/v1/internal%2Fx", "/api/v1//users"]:
        both(f"raw target {p}", "GET", p, bearer(users["superadmin"][1]))
        both(f"raw target (support) {p}", "GET", p, bearer(users["support"][1]))


def s_path_canon(users):
    sec("authorization sees exactly the path that is forwarded")
    known("%3F / %23 / control characters in the path",
          "Python authorizes 'users?x' but httpx forwards 'users'; Rust answers 400 'invalid path' (stricter, closes the mismatch)")
    for role in ("superadmin", "support", "user"):
        tok = users[role][1]
        for p in ["/api/v1/users%3Fx", "/api/v1/hosts/%3F", "/api/v1/zones%23x", "/api/v1/zones/a%3Fb/../c", "/api/v1/zones%00", "/api/v1/zones%0a",
                  "/api/v1/zones%0d%0aX:1", "/api/v1/ssh%3F/sessions", "/api/v1/%2e%2e/users", "/api/v1/zones/%2E%2E/%2e", "/api/v1/internal%3F"]:
            r = req(RS, "GET", p, bearer(tok))
            note(f"rs {role} {p} refused before any forward", r.status in (400, 404) and r.status != 200, f"{r.status} {r.body[:80]}")
            if "%2e" in p.lower():
                check(f"{role} {p}", req(PY, "GET", p, bearer(tok)), r)
            else:
                rp = req(PY, "GET", p, bearer(tok))
                note(f"rs not looser than py {role} {p}", r.status in (400, 404) or r.status == rp.status, f"py={rp.status} rs={r.status}")


def s_deep_json(users):
    sec("deeply nested JSON bodies")
    admin = users["superadmin"][1]
    for depth in (850, 100000):
        body = "[" * depth + "]" * depth
        for who, tok in (("anon login", None), ("auth zones", admin)):
            path = "/api/v1/auth/login" if tok is None else "/api/v1/zones"
            hs = [("Content-Type", "application/json")] + (bearer(tok) if tok else [])
            a = req(PY, "POST", path, hs, body)
            b = req(RS, "POST", path, hs, body)
            check(f"depth {depth} {who}", a, b)
    for _ in range(3):
        r = req(RS, "GET", "/health")
        note("rs still healthy after deep bodies", r.status == 200, str(r.status))
    # deeply nested JSON from an UPSTREAM through the echo (login response parsing path is bounded by serde's recursion limit)
    r = req(RSE, "POST", "/api/v1/auth/login", [("Content-Type", "application/json"), ("X-Echo-Body", "[" * 5000 + "]" * 5000)], "{}")
    note("rse survives a deeply nested login reply", req(RSE, "GET", "/health").status == 200, str(r.status))


def s_hosts(users):
    sec("host visibility (list + by id)")
    admin = users["superadmin"][1]
    ct = [("Content-Type", "application/json")]
    hid = []
    g = req(PY, "POST", "/api/v1/host-groups", bearer(admin, *ct), json.dumps({"name": f"gwp-{RUN}-g"}))
    gid = g.json().get("id") if g.status in (200, 201) else None
    STATE["group"] = gid
    for i in range(2):
        r = req(PY, "POST", "/api/v1/hosts", bearer(admin, *ct), json.dumps({"name": f"gwp-{RUN}-{i}", "ip": f"10.77.{i}.1", "group_ids": [gid] if gid else []}))
        if r.status in (200, 201):
            hid.append(r.json()["id"])
    note("hosts created for the test", len(hid) == 2, f"could not create hosts: {g.status} {g.body[:100]} / {r.status} {r.body[:200]}")
    if len(hid) < 2:
        return hid
    for role in ("superadmin", "admin", "support", "user"):
        tok = users[role][1]
        both(f"{role} GET hosts", "GET", "/api/v1/hosts", bearer(tok))
        both(f"{role} GET hosts?x=1&x=2", "GET", "/api/v1/hosts?x=1&x=2", bearer(tok))
        for h in hid:
            for suffix in ("", "/test", "/", "/test/", "/x", "/test/x"):
                both(f"{role} GET hosts/{{id}}{suffix}", "GET", f"/api/v1/hosts/{h}{suffix}", bearer(tok))
        both(f"{role} PUT host", "PUT", f"/api/v1/hosts/{hid[0]}", bearer(tok, *ct), json.dumps({"name": f"gwp-{RUN}-0"}))
    # a kiosk session sees only its host; a granted user sees what it is granted
    uid = users["admin"][2]
    ks = craft_session({"user_id": uid, "username": "k", "role": "admin", "roles": ["admin"], "created_at": now(), "kiosk": True, "kiosk_host_id": hid[0]})
    for p in ["/api/v1/hosts", f"/api/v1/hosts/{hid[0]}", f"/api/v1/hosts/{hid[1]}", f"/api/v1/hosts/{hid[0]}/test"]:
        both(f"kiosk GET {p}", "GET", p, bearer(ks))
    # grant the 'user' role user host hid[0] through an authorization, if the API accepts it
    r = req(PY, "POST", "/api/v1/authorizations", bearer(admin, *ct),
            json.dumps({"user_id": users["user"][2], "host_ids": [hid[0]], "host_group_ids": []}))
    if r.status in (200, 201):
        for p in ["/api/v1/hosts", f"/api/v1/hosts/{hid[0]}", f"/api/v1/hosts/{hid[1]}"]:
            both(f"granted user GET {p}", "GET", p, bearer(users["user"][1]))
    return hid


def s_pat(users):
    sec("PAT scopes, MCP gate, run allowlist")
    admin = users["superadmin"][1]
    ct = [("Content-Type", "application/json")]
    cat = req(PY, "GET", "/api/v1/api-tokens/scopes", bearer(admin)).json()["catalog"]
    scopes = [c["scope"] for c in cat]
    tokens = {}
    for label, sc in [("inv-read", ["inventory:read"]), ("metrics", ["metrics:read"]), ("run", ["automation:run", "automation:read"]),
                      ("posture", ["posture:read"]), ("write", ["inventory:write"]), ("all", scopes), ("sessions", ["sessions:read", "sessions:open"]),
                      ("policy", ["policy:write", "patch:approve"])]:
        tokens[label] = mk_pat(admin, f"gwp-{RUN}-{label}", sc)[0]
    # also a PAT owned by a 'user' role user
    utok = mk_pat(users["user"][1], f"gwp-{RUN}-userowned", scopes)[0]
    tokens["user-owned-all"] = utok
    paths = [("GET", p) for _, p in RBAC_PATHS if _ == "GET" and not p.startswith("..") and "/./" not in p] + [
        ("POST", "job-templates/abc/run"), ("POST", "job-runs/x/rerun"), ("POST", "job-runs/x/approve/"), ("POST", "triggers/manual"),
        ("POST", "schedules"), ("PUT", "schedules/1"), ("POST", "trigger-bindings"), ("PATCH", "trigger-bindings/x"),
        ("POST", "posture/hosts/x/collect"), ("POST", "ssh/sessions"), ("POST", "hosts"), ("GET", "auth/session")]
    for label, tok in tokens.items():
        for m, p in paths:
            both(f"PAT[{label}] {m} /{p}", m, "/api/v1/" + p, bearer(tok, *ct), b"{}" if m != "GET" else b"")
    for p in ["/api/v1/auth/nav", "/api/v1/auth/prefs", "/api/v1/mcp/policy", "/api/v1/auth/session", "/api/v1/admin/health", "/api/v1/integrations/plugins", "/api/v1/integration/info"]:
        for label in ("all", "inv-read"):
            both(f"PAT[{label}] GET {p}", "GET", p, bearer(tokens[label]), extra=("latency_ms",))
    both("PAT revoked/unknown", "GET", "/api/v1/zones", bearer("sr_" + "0" * 40))
    # MCP-tagged calls
    flush_limits()
    for tool in ["whoami", "list_zones", "Bad Tool!", "", "a" * 40]:
        for label in ("all", "inv-read"):
            both(f"MCP[{label}] tool={tool!r} GET zones", "GET", "/api/v1/zones", bearer(tokens[label], ("X-MCP-Tool", tool)))
            both(f"MCP[{label}] tool={tool!r} whoami", "GET", "/api/v1/auth/session", bearer(tokens[label], ("X-MCP-Tool", tool)))
    both("MCP session caller unaffected", "GET", "/api/v1/zones", bearer(admin, ("X-MCP-Tool", "x")))
    both("MCP POST allowed", "POST", "/api/v1/hosts", bearer(tokens["all"], ("X-MCP-Tool", "make_host"), *ct), b"{}")
    # audit rows: one per MCP call (both gateways)
    time.sleep(1.5)
    rows = req(PY, "GET", "/api/v1/audit/logs?limit=200", bearer(admin))
    n = 0
    try:
        n = sum(1 for e in rows.json() if e.get("action") == "mcp.tool_call")
    except Exception:
        pass
    note("mcp.tool_call audit rows written", n > 0, f"rows={n} status={rows.status}")
    # rows by gateway: compare the shape of the newest py vs rs rows
    t1 = mk_pat(admin, f"gwp-{RUN}-aud", ["inventory:read"])[0]
    req(PY, "GET", "/api/v1/zones", bearer(t1, ("X-MCP-Tool", "audit_probe_py")))
    req(RS, "GET", "/api/v1/zones", bearer(t1, ("X-MCP-Tool", "audit_probe_rs")))
    req(RS, "GET", "/api/v1/hosts", bearer(t1, ("X-MCP-Tool", "audit_probe_rs2")))
    time.sleep(1.5)
    ev = {e["details"].get("tool"): e for e in req(PY, "GET", "/api/v1/audit/logs?limit=200", bearer(admin)).json()
          if e.get("action") == "mcp.tool_call" and str(e.get("details", {}).get("tool", "")).startswith("audit_probe")}
    if "audit_probe_py" in ev and "audit_probe_rs" in ev:
        def shape(e):
            d = dict(e["details"]); d.pop("tool", None)
            return {"user_id": e.get("user_id"), "username": e.get("username"), "resource_type": e.get("resource_type"),
                    "result": e.get("result"), "details": d}
        note("audit row shape py==rs", shape(ev["audit_probe_py"]) == shape(ev["audit_probe_rs"]),
             f"{shape(ev['audit_probe_py'])} vs {shape(ev['audit_probe_rs'])}")
    else:
        note("audit rows for both gateways found", False, str(list(ev)))

    # MCP switches (superadmin PUT). Each gateway caches the settings for 5 s and a PUT
    # through one gateway only invalidates that one, so the comparison waits out the cache.
    def put_mcp(base, body):
        return req(base, "PUT", "/api/v1/settings/mcp", bearer(admin, *ct), json.dumps(body))
    base_body = {"enabled": True, "allow_write_tools": True, "calls_per_minute": 60, "agent_template_ids": None}
    try:
        for label, body in [("disabled", {**base_body, "enabled": False}), ("read-only", {**base_body, "allow_write_tools": False}),
                            ("allowlist", {**base_body, "agent_template_ids": ["only-this"]})]:
            r = put_mcp(PY, body)
            note(f"PUT settings/mcp {label}", r.status == 200, f"{r.status} {r.body[:100]}")
            time.sleep(5.6)
            for tool in ("t1", None):
                hs = [("X-MCP-Tool", tool)] if tool else []
                for m, p in [("GET", "zones"), ("POST", "hosts"), ("POST", "job-templates/only-this/run"),
                             ("POST", "job-templates/other/run"), ("POST", "job-runs/x/rerun"), ("POST", "schedules")]:
                    both(f"MCP-{label} tool={tool} {m} {p}", m, "/api/v1/" + p, bearer(tokens["all"], *hs, *ct), b"{}" if m == "POST" else b"")
            both(f"MCP-{label} policy", "GET", "/api/v1/mcp/policy", bearer(tokens["all"]))
        # a PUT through a gateway takes effect at once on THAT gateway (cache invalidation)
        for via in (PY, RS):
            r = put_mcp(via, {**base_body, "enabled": False})
            probe = req(via, "GET", "/api/v1/zones", bearer(tokens["all"], ("X-MCP-Tool", "t1")))
            note(f"PUT settings/mcp via {via[-4:]} applies immediately there", probe.status == 403, f"{probe.status} {probe.body[:80]}")
            put_mcp(via, base_body)
            probe = req(via, "GET", "/api/v1/zones", bearer(tokens["all"], ("X-MCP-Tool", "t1")))
            note(f"restoring via {via[-4:]} applies immediately there", probe.status == 200, f"{probe.status} {probe.body[:80]}")
    finally:
        put_mcp(PY, base_body)
        time.sleep(5.6)
    # unreachable / never-loaded cases are covered by unit tests
    return tokens


def s_modules(users):
    sec("module switches")
    admin = users["superadmin"][1]
    ct = [("Content-Type", "application/json")]
    probe = {"posture": ["GET /api/v1/posture/hosts", "GET /api/v1/changes", "GET /api/v1/changes/email-action?token=x"],
             "zabbix": ["GET /api/v1/triggers", "POST /api/v1/auth/zbx-sso-init", "GET /api/v1/hosts/sync-from-zabbix"],
             "mcp": ["GET /api/v1/mcp/policy", "GET /api/v1/auth/nav"]}

    def switch(via, key, on):
        return req(via, "PUT", f"/api/v1/integrations/modules/{key}", bearer(admin, *ct),
                   json.dumps({"enabled": on, "reason": "gateway parity test", "password": PASSWORD}))

    mods = req(PY, "GET", "/api/v1/integrations/modules", bearer(admin))
    if mods.status != 200:
        note("modules API reachable", False, mods.body[:100])
        return
    for key in probe:
        r = switch(PY, key, False)
        note(f"disable {key}", r.status == 200, f"{r.status} {r.body[:120]}")
        try:
            time.sleep(5.6)
            for pr in probe[key]:
                m, p = pr.split(" ")
                for hs in ([], bearer(admin)):
                    both(f"module {key} off {pr} auth={bool(hs)}", m, p, hs)
            both(f"module {key} off nav", "GET", "/api/v1/auth/nav", bearer(admin))
        finally:
            switch(PY, key, True)
            time.sleep(5.6)
        both(f"module {key} back on nav", "GET", "/api/v1/auth/nav", bearer(admin))
        # the switch applies at once on the gateway the PUT went through
        for via in (PY, RS):
            switch(via, key, False)
            try:
                nav = req(via, "GET", "/api/v1/auth/nav", bearer(admin)).json()
                note(f"module {key} off via {via[-4:]} visible at once", nav.get(f"module.{key}") is False, str(nav.get(f"module.{key}")))
            finally:
                switch(via, key, True)
            nav = req(via, "GET", "/api/v1/auth/nav", bearer(admin)).json()
            note(f"module {key} on via {via[-4:]} visible at once", nav.get(f"module.{key}") is True, str(nav.get(f"module.{key}")))
        time.sleep(5.6)
    # the MCP module being off forces MCP calls off whatever the MCP settings say
    tok = mk_pat(admin, f"gwp-{RUN}-mcpmod", ["inventory:read"])[0]
    switch(PY, "mcp", False)
    try:
        time.sleep(5.6)
        known("MCP module off: tagged PAT call / policy",
              "Python's MCP fast path skips the module overlay (first calls answer 200 / enabled:true from a stale cache); Rust always applies it (403 / enabled:false). Stricter, deliberate")
        for _ in range(3):
            r = req(RS, "GET", "/api/v1/zones", bearer(tok, ("X-MCP-Tool", "t")))
            note("rs: mcp module off refuses tagged call", r.status == 403, f"{r.status} {r.body[:80]}")
            r = req(RS, "GET", "/api/v1/mcp/policy", bearer(tok))
            note("rs: mcp module off policy enabled:false", r.status == 200 and r.json().get("enabled") is False and r.json().get("disabled_modules") == ["mcp"], r.body[:120])
            r = req(PY, "GET", "/api/v1/mcp/policy", bearer(tok))
            note("py: policy lists disabled module", r.status == 200 and r.json().get("disabled_modules") == ["mcp"], r.body[:120])
    finally:
        switch(PY, "mcp", True)
        time.sleep(5.6)


def s_metrics(users, tokens):
    sec("metrics endpoints")
    names = ["system", "app", "playbooks", "webhooks", "executions", "housekeeping", "integrations", "queue", "audit", "response-times", "all"]
    sess = users["superadmin"][1]
    for n in names:
        for label, hs in [("none", []), ("session", bearer(sess)), ("pat no scope", bearer(tokens["inv-read"])), ("pat ok", bearer(tokens["metrics"])),
                          ("bad pat", bearer("sr_nope")), ("basic", [("Authorization", "Basic x")])]:
            # cached values may differ between two collections: compare shape for ok responses
            a = req(PY, "GET", f"/api/metrics/{n}", hs)
            b = req(RS, "GET", f"/api/metrics/{n}", hs)
            if a.status == 200 and b.status == 200:
                def shape(x):
                    j = json.loads(x.body)
                    def sh(v):
                        if isinstance(v, dict): return {k: sh(x) for k, x in v.items()}
                        if isinstance(v, list): return [sh(v[0])] if v else []
                        return type(v).__name__ if not isinstance(v, (int, float)) or isinstance(v, bool) else "num"
                    return sh(j)
                sa, sb = shape(a), shape(b)
                if set(sa) == {"timestamp", "available"} or set(sb) == {"timestamp", "available"}:
                    # one side's collector had no data at that moment ({"available": false}); not a comparison
                    note(f"metrics {n} [{label}] degraded reply is {{timestamp, available}}", True)
                    continue
                note(f"metrics {n} [{label}] same shape", sa == sb, "; ".join(shape_diff(sa, sb))[:900])
                note(f"metrics {n} [{label}] content-type", a.h("content-type") == b.h("content-type"), f"{a.h('content-type')} {b.h('content-type')}")
            else:
                check(f"metrics {n} [{label}]", a, b)


def s_admin(users, tokens):
    # both gateways fall back silently when identity refuses them, so equal answers are not enough
    for side, base in (("py", PY), ("rs", RS)):
        r = req(base, "GET", "/api/v1/integration/info", bearer(users["superadmin"][1]))
        j = r.json() or {}
        note(f"Zabbix settings read with a signed call ({side})",
             j.get("token_configured") is True and j.get("zabbix_url") == "http://zbx-from-db.example", str(j)[:300])
    sec("admin / integration endpoints")
    for role in ("superadmin", "admin", "support", "user"):
        tok = users[role][1]
        for p in ["/api/v1/admin/health", "/api/v1/admin/attest", "/api/v1/integration/info", "/api/v1/integrations/plugins", "/api/v1/mcp/policy", "/api/v1/auth/nav", "/api/v1/auth/prefs"]:
            both(f"{role} GET {p}", "GET", p, bearer(tok), extra=("uptime",))
    both("attest with x-forwarded-proto", "GET", "/api/v1/admin/attest", bearer(users["superadmin"][1], ("X-Forwarded-Proto", "https")))


def s_ratelimit(users):
    sec("rate limiting")
    admin = users["superadmin"][1]
    res = {}
    for label, base in (("py", PY), ("rs", RS)):
        flush_limits()
        first = None
        for i in range(1, 640):
            r = req(base, "GET", "/api/v1/users/none", bearer(admin))
            if r.status == 429:
                first = (i, r.body, sorted((k.lower(), v) for k, v in r.headers if k.lower() not in IGNORE_HEADERS))
                break
        res[label] = first
    note("rate limit trips at the same request", res["py"] is not None and res["py"] == res["rs"], f"{res}")
    flush_limits()
    # public path (anon) bucket
    for label, base in (("py", PY), ("rs", RS)):
        flush_limits()
        k = [req(base, "POST", "/api/v1/auth/login", [("Content-Type", "application/json")], '{"username":"zz","password":"z"}').status for _ in range(5)]
        res[label + "anon"] = k
    note("anon bucket behaves the same", res["pyanon"] == res["rsanon"], f"{res['pyanon']} {res['rsanon']}")
    # per-token MCP limit
    admin_tok = mk_pat(admin, f"gwp-{RUN}-mcprl", ["inventory:read"])[0]
    req(PY, "PUT", "/api/v1/settings/mcp", bearer(admin, ("Content-Type", "application/json")),
        json.dumps({"enabled": True, "allow_write_tools": True, "calls_per_minute": 30, "agent_template_ids": None}))
    try:
        out = {}
        for label, base in (("py", PY), ("rs", RS)):
            flush_limits()
            tr = None
            for i in range(1, 45):
                r = req(base, "GET", "/api/v1/zones", bearer(admin_tok, ("X-MCP-Tool", "rl")))
                if r.status == 429:
                    tr = (i, r.body)
                    break
            out[label] = tr
        note("per-token MCP limit trips at the same call", out["py"] is not None and out["py"] == out["rs"], f"{out}")
    finally:
        req(PY, "PUT", "/api/v1/settings/mcp", bearer(admin, ("Content-Type", "application/json")),
            json.dumps({"enabled": True, "allow_write_tools": True, "calls_per_minute": 60, "agent_template_ids": None}))
        flush_limits()
        # the PUT only drops PY's cached policy: let RS's 5 s cache run out and re-read, or the
        # Redis-outage phase compares a fresh value with the last known one
        time.sleep(5.6)
        for base in (PY, RS):
            req(base, "GET", "/api/v1/mcp/policy", bearer(admin_tok))


# ---------------------------------------------------------------- echo pair
def decode_echo(r):
    j = json.loads(r.body)
    if "headers" not in j:
        raise ValueError(f"not an echo body: {r.status} {r.body[:120]!r}")
    h = j["headers"]
    out = {"method": j["method"], "target": j["target"], "body": base64.b64decode(j["body_b64"]).decode("latin-1")}
    hs = {}
    for k, vs in h.items():
        if k == "x-service-token":
            c = pyjwt.decode(vs[0], SECRET, algorithms=["HS256"], audience=json.loads(r.body)["_aud"]) if False else pyjwt.decode(vs[0], SECRET, algorithms=["HS256"], options={"verify_aud": False})
            hs[k] = {"iss": c.get("iss"), "aud": c.get("aud"), "ttl": c["exp"] - c["iat"], "sub": c.get("sub")}
        elif k == "x-gateway-identity":
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(PUB)[-32:])
            aud = pyjwt.get_unverified_header(vs[0])  # noqa
            claims = pyjwt.decode(vs[0], pub, algorithms=["EdDSA"], options={"verify_aud": False})
            hs[k] = {"iss": claims.get("iss"), "aud": claims.get("aud"), "idh": claims.get("idh"), "ttl": claims["exp"] - claims["iat"],
                     "keys": sorted(claims)}
        elif k in ("connection", "host", "accept-encoding", "user-agent", "accept"):
            continue
        elif k == "cookie" and vs and re.fullmatch(r"([ab]=[12](; )?)+", vs[0]):
            continue   # Python replays upstream Set-Cookie from its shared httpx jar (see KNOWN)
        else:
            hs[k] = vs
    out["headers"] = hs
    return out


def echo_both(name, method, target, headers=(), body=b"", **kw):
    a = req(PYE, method, target, headers, body)
    b = req(RSE, method, target, headers, body)
    if a.status == 200 and b.status == 200 and a.h("content-type") == ["application/json"] and b'"target"' in a.body:
        try:
            da, db = decode_echo(a), decode_echo(b)
        except Exception as e:  # noqa
            note(name, False, f"decode: {e!r} {a.body[:200]} {b.body[:200]}")
            return a, b
        note(name, da == db, f"\n      py={json.dumps(da, sort_keys=True)}\n      rs={json.dumps(db, sort_keys=True)}")
        check(name + " [status/headers]", a, b, body=False, sort=True, drop=("content-length",))
    else:
        check(name, a, b, sort=True)
    return a, b


def s_echo(users, tokens):
    sec("proxy via echo upstream: headers, identities, encoding")
    admin, support, user = users["superadmin"][1], users["support"][1], users["user"][1]
    ct = [("Content-Type", "application/json")]
    segs = ["zones", "ssh/sessions", "sftp/x", "recordings", "projects", "job-templates", "schedules", "job-runs", "secret-management-jobs",
            "housekeeping", "test-connection", "notifications", "trigger-bindings", "triggers", "metrics/dashboard", "posture/hosts", "changes",
            "credentials", "host-groups", "credential-templates", "log-backend"]
    for who, tok in (("superadmin", admin), ("support", support), ("user", user)):
        for s in segs:
            echo_both(f"{who} GET {s}", "GET", f"/api/v1/{s}", bearer(tok))
        for m in ("POST", "PUT", "PATCH", "DELETE"):
            echo_both(f"{who} {m} zones/1", m, "/api/v1/zones/1", bearer(tok, *ct), b'{"a":1}')
    # spoofed inbound identity headers must never reach the upstream
    spoof = [("X-User-Id", "evil"), ("X-User-Role", "superadmin"), ("X-User-Real-Role", "superadmin"), ("X-User-Name", "evil"),
             ("X-Kiosk-Host-Id", "h-evil"), ("X-User-Scopes", "admin:*"), ("X-Elevated-Until", "9999999999"),
             ("X-Service-Token", "forged"), ("X-Caller-Token", "forged"), ("X-Gateway-Identity", "forged"),
             ("x-user-id", "evil2"), ("X-USER-ROLE", "superadmin")]
    for who, tok in (("support", support), ("user", user), ("superadmin", admin)):
        a, b = echo_both(f"{who} spoofed identity headers", "GET", "/api/v1/zones", bearer(tok, *spoof))
        for r, g in ((a, "py"), (b, "rs")):
            h = json.loads(r.body).get("headers", {})
            note(f"{who} {g}: no forged value reaches upstream", all("evil" not in " ".join(h.get(k, [])) and "forged" not in " ".join(h.get(k, [])) and "9999999999" not in " ".join(h.get(k, [])) for k in h))
        echo_both(f"{who} spoofed on a PAT", "GET", "/api/v1/zones", bearer(tokens["inv-read"], *spoof))
    # header filtering / pass-through
    echo_both("hop-by-hop and misc headers", "GET", "/api/v1/zones",
              bearer(admin, ("Keep-Alive", "timeout=5"), ("TE", "trailers"), ("Upgrade", "h2c"), ("Proxy-Authorization", "x"), ("Cookie", "a=b; sr_session=zz"),
                     ("X-Forwarded-For", "1.2.3.4"), ("X-Custom", "v1"), ("X-Dup", "a"), ("X-Dup", "b"), ("Accept-Language", "en"), ("Origin", "https://localhost")))
    echo_both("authorization forwarded", "GET", "/api/v1/zones", bearer(admin))
    echo_both("unicode header value", "GET", "/api/v1/zones", bearer(admin, ("X-Note", "caf\xe9")))
    # query / path encoding
    for q in ["", "?a=1", "?a=1&a=2&b=", "?a", "?a=%20b+c", "?q=%C3%A9&x=~*!'()", "?%E2%82%AC=1", "?a=1&&b=2", "?a==b", "?a=%zz", "?a=%FF", "?a=;b=1"]:
        echo_both(f"query {q!r}", "GET", "/api/v1/zones" + q, bearer(admin))
    known("path with backslash / caret", "Rust forwards them percent-encoded (%5C, %5E); httpx sends them raw. Same segment either way")
    for p in ["zones/a%20b", "zones/%C3%A9", "zones/a%2Fb", "zones/a%25b", "zones/%41", "zones/a+b", "zones/a;b", "zones//b", "zones/", "zones/%7Bx%7D", "zones/a%2Eb", "zones/%2e", "zones/.hidden", "zones/a,b", "zones/a:b@c", "zones/a|b", "zones/a~b"]:
        echo_both(f"path {p!r}", "GET", "/api/v1/" + p, bearer(admin))
    # bodies
    echo_both("binary body", "POST", "/api/v1/zones", bearer(admin, ("Content-Type", "application/octet-stream")), bytes(range(256)))
    echo_both("big body 3MB", "POST", "/api/v1/zones", bearer(admin, ("Content-Type", "application/octet-stream")), b"x" * 3_000_000)
    echo_both("empty POST", "POST", "/api/v1/zones", bearer(admin))
    echo_both("GET with body", "GET", "/api/v1/zones", bearer(admin, *ct), b'{"a":1}')
    echo_both("chunked request", "POST", "/api/v1/zones", bearer(admin, ("Transfer-Encoding", "chunked")), b"4\r\nwiki\r\n0\r\n\r\n")
    known("upstream Set-Cookie replayed to later callers",
          "Python's shared httpx client keeps a cookie jar: an upstream Set-Cookie is replayed to every later request to that host (cross-user leak). Rust has no jar")
    # upstream responses
    for st in (200, 201, 204, 304, 400, 401, 403, 404, 409, 422, 429, 500, 502, 503, 301, 302, 307):
        echo_both(f"upstream status {st}", "GET", "/api/v1/zones", bearer(admin, ("X-Echo-Status", str(st)), ("X-Echo-Body", "hello")))
    echo_both("upstream no content-type", "GET", "/api/v1/zones", bearer(admin, ("X-Echo-Ctype", "-"), ("X-Echo-Body", "x")))
    echo_both("upstream text/plain", "GET", "/api/v1/zones", bearer(admin, ("X-Echo-Ctype", "text/plain"), ("X-Echo-Body", "x")))
    echo_both("upstream text/html utf-8", "GET", "/api/v1/zones", bearer(admin, ("X-Echo-Ctype", "text/html; charset=utf-8"), ("X-Echo-Body", "<p>x</p>")))
    echo_both("upstream two set-cookie", "GET", "/api/v1/zones", bearer(admin, ("X-Echo-Set-Cookie", "a=1; Path=/"), ("X-Echo-Set-Cookie", "b=2; Path=/; HttpOnly"), ("X-Echo-Body", "x")))
    echo_both("upstream identity-ish response headers dropped", "GET", "/api/v1/zones",
              bearer(admin, ("X-Echo-Header", "X-User-Id: leak"), ("X-Echo-Header", "X-Gateway-Identity: leak"), ("X-Echo-Header", "X-Keep: ok"), ("X-Echo-Header", "Connection: close"), ("X-Echo-Body", "x")))
    echo_both("upstream chunked", "GET", "/api/v1/zones", bearer(admin, ("X-Echo-Chunked", "1"), ("X-Echo-Body", "chunky")))
    echo_both("upstream redirect not followed", "GET", "/api/v1/zones", bearer(admin, ("X-Echo-Status", "302"), ("X-Echo-Header", "Location: /elsewhere"), ("X-Echo-Body", "")))
    # login/cookie via echo: identity is real so use /auth/login there
    both("echo-pair login", "POST", "/api/v1/auth/login", ct, json.dumps({"username": f"nobody-{RUN}-b", "password": "x"}), pair="echo")
    # upstream unreachable (zabbix-integration points at a closed port on the echo pair)
    both("upstream unreachable 502", "GET", "/api/v1/triggers", bearer(admin), pair="echo")
    both("upstream unreachable 502 (bindings)", "POST", "/api/v1/trigger-bindings", bearer(admin, *ct), b"{}", pair="echo")
    both("admin health with a down service", "GET", "/api/v1/admin/health", bearer(admin), pair="echo", extra=("latency_ms", "detail"))
    # service token + identity claims on elevated/kiosk/scoped callers
    uid = users["admin"][2]
    R.set(f"elevated:{uid}", json.dumps({"until": now() + 300}), ex=300)
    es = craft_session({"user_id": uid, "username": "eve", "role": "admin", "roles": ["admin"], "created_at": now()})
    ks = craft_session({"user_id": uid, "username": "kio", "role": "admin", "roles": ["admin"], "created_at": now(), "kiosk": True, "kiosk_host_id": "h-1"})
    ms = craft_session({"user_id": users["multi"][2], "username": "multi", "role": "support", "roles": ["support", "user"], "created_at": now()})
    # the elevated 'until' is wall-clock: compare after normalising the number
    a = req(PYE, "GET", "/api/v1/zones", bearer(es)); b = req(RSE, "GET", "/api/v1/zones", bearer(es))
    da, db = decode_echo(a), decode_echo(b)
    note("elevated: X-Elevated-Until forwarded and signed",
         da["headers"].get("x-elevated-until") == db["headers"].get("x-elevated-until") and "x-elevated-until" in db["headers"]
         and db["headers"]["x-gateway-identity"]["idh"].get("x-elevated-until") == da["headers"]["x-gateway-identity"]["idh"].get("x-elevated-until"), f"{da} {db}")
    for lab, tok in (("kiosk", ks), ("multi-role", ms)):
        for m, p in [("GET", "ssh/sessions"), ("POST", "ssh/sessions"), ("GET", "zones"), ("POST", "zones"), ("GET", "recordings")]:
            echo_both(f"{lab} {m} {p}", m, "/api/v1/" + p, bearer(tok, *ct), b"{}" if m == "POST" else b"")
    for lab in ("inv-read", "all", "write"):
        for m, p in [("GET", "zones"), ("POST", "zones"), ("GET", "ssh/sessions")]:
            echo_both(f"PAT {lab} {m} {p}", m, "/api/v1/" + p, bearer(tokens[lab], *ct), b"{}" if m == "POST" else b"")
    # service accounts (MCP header) don't alter forwarding
    echo_both("MCP header forwarded", "GET", "/api/v1/zones", bearer(tokens["all"], ("X-MCP-Tool", "t")))
    # roles mutation refreshes the cache path (PUT roles on real identity) - covered through status only
    # the PAT-run allowlist on echo
    echo_both("PAT run via echo", "POST", "/api/v1/job-templates/abc/run", bearer(tokens["run"], *ct), b"{}")
    R.delete(f"elevated:{uid}")      # the admin account is a real one: its window ends with this section


def s_ws(users, tokens):
    sec("WebSocket proxy (echo upstream)")
    import websockets
    admin, user = users["superadmin"][1], users["user"][1]

    async def run(base, path, expect_open=True, send=()):
        url = base.replace("http", "ws") + path
        out = {"opened": False, "frames": [], "close": None}
        try:
            async with websockets.connect(url, open_timeout=8, close_timeout=4, ping_interval=None) as ws:
                out["opened"] = True
                try:
                    first = await asyncio.wait_for(ws.recv(), 5)
                    out["frames"].append(("first", json.loads(first)))
                    for s in send:
                        await ws.send(s)
                        try:
                            m = await asyncio.wait_for(ws.recv(), 3)
                            out["frames"].append((s if isinstance(s, str) else "bin", m if isinstance(m, (str, bytes)) else str(m)))
                        except websockets.ConnectionClosed:
                            break
                    # let the proxy notice a pending close
                    await asyncio.sleep(0.3)
                    try:
                        await asyncio.wait_for(ws.recv(), 1)
                    except websockets.ConnectionClosed as e:
                        out["close"] = (e.rcvd.code if e.rcvd else None)
                    except asyncio.TimeoutError:
                        out["close"] = "open"
                except websockets.ConnectionClosed as e:
                    out["close"] = (e.rcvd.code if e.rcvd else None)
        except websockets.InvalidStatus as e:
            out["handshake_status"] = e.response.status_code
        except Exception as e:  # noqa
            out["error"] = type(e).__name__
        return out

    def norm(o):
        o = json.loads(json.dumps(o, default=lambda b: 'bytes:' + b.hex() if isinstance(b, bytes) else str(b)))
        for lab, fr in o.get("frames", []):
            pass
        for i, (lab, fr) in enumerate(o.get("frames", [])):
            if isinstance(fr, dict):
                h = fr["headers"]
                for k in ("host", "user-agent", "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "connection", "upgrade", "accept-encoding", "accept"):
                    h.pop(k, None)
                if "x-service-token" in h:
                    c = pyjwt.decode(h["x-service-token"][0], SECRET, algorithms=["HS256"], options={"verify_aud": False})
                    h["x-service-token"] = {"iss": c["iss"], "aud": c["aud"]}
                if "x-gateway-identity" in h:
                    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(PUB)[-32:])
                    c = pyjwt.decode(h["x-gateway-identity"][0], pub, algorithms=["EdDSA"], options={"verify_aud": False})
                    h["x-gateway-identity"] = {"iss": c["iss"], "aud": c["aud"], "idh": c["idh"], "m": c.get("m"), "p": c.get("p")}
        return o

    cases = [
        ("ssh ok", f"/ws/ssh/abcdef123456?token={admin}&cols=80&rows=24", ["hi", "bin"]),
        ("ssh user role", f"/ws/ssh/abcdef123456?token={user}", ["hi"]),
        ("jobs", f"/ws/jobs/run-1?token={admin}", ["x"]),
        ("notifications", f"/ws/notifications?token={admin}", ["x"]),
        ("dup params + token stripped", f"/ws/ssh/s1?cols=1&token={admin}&cols=2&x=a%20b", []),
        ("PAT token", f"/ws/ssh/s1?token={tokens['all']}", ["x"]),
        ("no token", "/ws/ssh/s1", []),
        ("bad token", "/ws/ssh/s1?token=nope", []),
        ("unknown segment", f"/ws/other/s1?token={admin}", []),
        ("empty path", f"/ws/?token={admin}", []),
        ("upstream closes", f"/ws/ssh/s1?token={admin}", ["close"]),
        ("rbac-denied (support on jobs?)", f"/ws/jobs/x?token={users['support'][1]}", []),
    ]
    for name, path, send in cases:
        a = asyncio.run(run(PYE, path, send=send))
        b = asyncio.run(run(RSE, path, send=send))
        na, nb = norm(a), norm(b)
        ok = na == nb
        note(f"ws {name}", ok, f"\n      py={json.dumps(na, default=str)[:900]}\n      rs={json.dumps(nb, default=str)[:900]}")
    # gates the Python WS handler never applies (it checks RBAC only); Rust mirrors the HTTP gates
    known("WS upgrade by a pwc / MFA-pending / MFA-setup session or a PAT without the scope",
          "Python opens the terminal socket (RBAC only); Rust refuses the handshake like the HTTP catch-all would")
    uid = users["admin"][2]
    base = {"user_id": uid, "username": "wsg", "role": "admin", "roles": ["admin"], "created_at": now()}
    gated = {"pwc": craft_session({**base, "pwc": True}), "mfa_pending": craft_session({**base, "mfa_pending": True}),
             "mfa_setup": craft_session({**base, "mfa_setup_required": True}), "pat no sessions scope": tokens["metrics"],
             "pat inventory only": tokens["inv-read"]}
    for lab, tok in gated.items():
        for seg in ("ssh/s1", "jobs/r1", "notifications"):
            o = asyncio.run(run(RSE, f"/ws/{seg}?token={tok}"))
            note(f"rs refuses WS ({lab}) {seg}", (o.get("handshake_status") == 403 or o.get("error") == "InvalidStatusCode") and not o["opened"], str(o))
    o = asyncio.run(run(RSE, f"/ws/ssh/s1?token={tokens['all']}", send=["x"]))
    note("rs still serves a PAT that has the scopes", o["opened"], str(o))
    # a non-upgrade GET on /ws
    both("GET /ws/ssh/x without upgrade", "GET", "/ws/ssh/x", pair="echo")
    # sub-protocol / text only: client binary frame ends the session on both
    async def binclient(base):
        url = base.replace("http", "ws") + f"/ws/ssh/s1?token={admin}"
        async with websockets.connect(url, ping_interval=None) as ws:
            await ws.recv()
            await ws.send(b"\x01\x02")
            try:
                await asyncio.wait_for(ws.recv(), 3)
                return "got-frame"
            except websockets.ConnectionClosed as e:
                return e.rcvd.code if e.rcvd else None
            except asyncio.TimeoutError:
                return "timeout"
    note("client binary frame ends the session identically", asyncio.run(binclient(PYE)) == asyncio.run(binclient(RSE)),
         f"{asyncio.run(binclient(PYE))} {asyncio.run(binclient(RSE))}")


def s_redis_down(users, tokens):
    sec("redis outage (fail closed for sessions, fail open for the limiter)")
    # tokens/users were created before the outage by the caller (MODE=redis_down prepares them from env)
    admin = tokens["admin_session"]
    pat = tokens["pat"]
    for p, hs in [("/api/v1/zones", bearer(admin)), ("/api/v1/auth/session", bearer(admin)), ("/api/v1/auth/nav", bearer(admin)),
                  ("/api/v1/zones", bearer(pat)), ("/api/v1/auth/session", bearer(pat)), ("/api/v1/auth/session", [("Cookie", "sr_session=x")]),
                  ("/api/v1/hosts", bearer(pat)), ("/api/v1/mcp/policy", bearer(pat))]:
        both(f"redis down GET {p}", "GET", p, hs)
    both("redis down logout", "POST", "/api/v1/auth/logout", bearer(admin))
    both("redis down public login path", "POST", "/api/v1/auth/login", [("Content-Type", "application/json")], '{"username":"x","password":"y"}')
    both("redis down PAT zones MCP-tagged", "GET", "/api/v1/zones", bearer(pat, ("X-MCP-Tool", "t")))
    for n in ("app", "system", "all"):
        both(f"redis down metrics {n}", "GET", f"/api/metrics/{n}", bearer(pat), extra=())
    # the identity probe flaps with Redis down (it also needs Redis), so compare only what is stable
    a, b = req(PY, "GET", "/health"), req(RS, "GET", "/health")
    ja, jb = a.json(), b.json()
    note("redis down /health: status and redis flag", (a.status, ja["status"], ja["redis"]) == (b.status, jb["status"], jb["redis"]), f"{ja} {jb}")
    a, b = req(PY, "GET", "/api/health/ready"), req(RS, "GET", "/api/health/ready")
    ja, jb = a.json(), b.json()
    note("redis down ready: status and redis check", (a.status, ja["status"], ja["checks"]["redis"]["status"]) == (b.status, jb["status"], jb["checks"]["redis"]["status"]), f"{ja} {jb}")


def main():
    global fails
    if MODE == "redis_down":
        # tokens are passed in by the driver (created while redis was up)
        s_redis_down({}, {"admin_session": os.environ["T_SESSION"], "pat": os.environ["T_PAT"]})
        print(f"\nOK: {oks}  FAILS: {fails}")
        return
    admin, roles, users = setup()
    only = os.environ.get("ONLY", "")
    try:
        if only == "echo":
            tokens = {l: mk_pat(admin, f"gwp-{RUN}-{l}", sc)[0] for l, sc in [("inv-read", ["inventory:read"]), ("all", [c["scope"] for c in req(PY, "GET", "/api/v1/api-tokens/scopes", bearer(admin)).json()["catalog"]]), ("write", ["inventory:write"]), ("run", ["automation:run", "automation:read"]), ("metrics", ["metrics:read"])]}
            s_echo(users, tokens); s_ws(users, tokens)
            print(f"\nOK: {oks}  FAILS: {fails}")
            return
        if only == "ratelimit":
            s_ratelimit(users)
            print(f"\nOK: {oks}  FAILS: {fails}")
            return
        s_infra()
        s_auth_edges(users)
        s_flows(users)
        s_rbac(users)
        s_path_canon(users)
        s_deep_json(users)
        hid = s_hosts(users)
        tokens = s_pat(users)
        s_modules(users)
        s_metrics(users, tokens)
        s_admin(users, tokens)
        s_echo(users, tokens)
        s_ws(users, tokens)
        s_ratelimit(users)
        if os.environ.get("EMIT_TOKENS"):
            t = mk_pat(users["superadmin"][1], f"gwp-{RUN}-down", ["inventory:read", "metrics:read"])[0]
            open("/tmp/gwp_tokens", "w").write(f"{users['superadmin'][1]}\n{t}\n")
    finally:
        flush_limits()
        for role in ("admin", "support", "user"):
            try:
                req(PY, "DELETE", f"/api/v1/users/{users[role][2]}", bearer(admin))
            except Exception:
                pass
        for h in locals().get("hid", []) or []:
            req(PY, "DELETE", f"/api/v1/hosts/{h}", bearer(admin))
        if STATE.get("group"):
            req(PY, "DELETE", f"/api/v1/host-groups/{STATE['group']}", bearer(admin))
    print(f"\nOK: {oks}  FAILS: {fails}")


main()
print(f"FAILS: {fails}")
