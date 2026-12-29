"""Python vs Rust metrics-service, same requests to both, status/headers/body compared byte for byte.
Executed inside the Python metrics-service container by rust/parity/run_metrics_parity.sh:
  PY_URL / RS_URL   the two services under test        MODE  main | degraded | nokey | cache
  GATEWAY_TEST_PRIV private half of the key both were started with as GATEWAY_SIGNING_PUB
  SERVICE_JWT_SECRET  their HS256 secret                EXPECT_DEGRADED  (degraded mode) e.g. "inventory,sessions"
"""
import asyncio, base64, os, sys, time
import httpx, jwt
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
from libs.servicetoken.signed import mint_signed

PY, RS = os.environ["PY_URL"], os.environ["RS_URL"]
MODE = os.environ.get("MODE", "main")
SECRET = os.environ["SERVICE_JWT_SECRET"]
PRIV = os.environ["GATEWAY_TEST_PRIV"]
SVC = "metrics-service"
fails = 0
total = 0


def check(name, ok, extra=""):
    global fails, total
    total += 1
    fails += not ok
    print(("PASS " if ok else "FAIL ") + name, ("" if ok else extra)[:1500])


def tok(aud=SVC, secret=SECRET, ttl=60, iss="api-gateway", alg="HS256"):
    now = int(time.time())
    return jwt.encode({"iss": iss, "aud": aud, "iat": now, "exp": now + ttl}, secret, algorithm=alg)


def ident(role="admin", uid="u1", service=SVC, priv=PRIV, extra=None):
    h = {"X-User-Id": uid, "X-User-Role": role}
    h.update(extra or {})
    return gateway_identity_header(service, h, priv)


def snap(base, method, path, headers=None, content=None):
    r = httpx.request(method, base + path, headers=headers, content=content, follow_redirects=False, timeout=30)
    hd = {k.lower(): v.replace(base.split("//")[1], "HOST") for k, v in r.headers.items() if k.lower() not in ("date", "server")}
    return r.status_code, hd, r.content


def both(name, method, path, headers=None, content=None, expect=None):
    a = snap(PY, method, path, headers, content)
    b = snap(RS, method, path, headers, content)
    ok = a == b and (expect is None or a[0] == expect)
    check(name, ok, f"py={a!r}\n rs={b!r}" if a != b else f"unexpected status {a[0]} (wanted {expect}): {a[2][:200]!r}")
    return a


def differs(name, method, path, headers, py_status, rs_status):
    """A deliberate, documented difference: the two services must answer with exactly these statuses."""
    a, b = snap(PY, method, path, headers), snap(RS, method, path, headers)
    check(f"documented difference: {name} (py {py_status}, rs {rs_status})", (a[0], b[0]) == (py_status, rs_status), f"py={a[0]} rs={b[0]}")


TOK = {"X-Service-Token": tok()}
ADM = {**TOK, **ident("admin")}


def dashboard_checks():
    D = "/api/v1/metrics/dashboard"
    # authentication matrix
    both("no headers", "GET", D, expect=401)
    both("token only", "GET", D, TOK, expect=401)
    both("user only (signed), no token", "GET", D, ident(), expect=401)
    both("unsigned X-User-Id + token", "GET", D, {**TOK, "X-User-Id": "attacker", "X-User-Role": "superadmin"}, expect=401)
    both("empty signed user id", "GET", D, {**TOK, **ident(uid="")}, expect=401)
    both("token wrong audience", "GET", D, {"X-Service-Token": tok(aud="recording-service"), **ident()}, expect=401)
    both("token wrong secret", "GET", D, {"X-Service-Token": tok(secret="x" * 40), **ident()}, expect=401)
    both("token expired", "GET", D, {"X-Service-Token": tok(ttl=-30), **ident()}, expect=401)
    both("token garbage", "GET", D, {"X-Service-Token": "a.b.c", **ident()}, expect=401)
    both("token alg none", "GET", D, {"X-Service-Token": jwt.encode({"iss": "x", "aud": SVC, "exp": int(time.time()) + 60}, None, algorithm="none"), **ident()}, expect=401)
    # PyJWT checks exp only when present, so a token without it never expires there; sr-servicetoken requires it
    differs("service token without exp", "GET", D, {"X-Service-Token": jwt.encode({"iss": "x", "aud": SVC}, SECRET, algorithm="HS256"), **ident()}, 200, 401)
    both("token other issuer ok", "GET", D, {"X-Service-Token": tok(iss="posture-service"), **ident()}, expect=None)
    both("non-ascii token header", "GET", D, {"X-Service-Token": "tok\xe9".encode("latin-1"), **ident()}, expect=401)
    both("forged identity", "GET", D, {**TOK, "X-Gateway-Identity": "forged.token.x"}, expect=403)
    both("identity wrong audience", "GET", D, {**TOK, **ident(service="recording-service")}, expect=403)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s
    other = base64.b64encode(Ed25519PrivateKey.generate().private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())).decode()
    both("identity signed by another key", "GET", D, {**TOK, **ident(priv=other)}, expect=403)
    exp_id = {"X-Gateway-Identity": mint_signed("api-gateway", "metrics-service/user", PRIV, ttl_seconds=-30, claims={"idh": {"x-user-id": "u1"}})}
    both("identity expired", "GET", D, {**TOK, **exp_id}, expect=403)
    bad_iss = {"X-Gateway-Identity": mint_signed("identity-service", "metrics-service/user", PRIV, claims={"idh": {"x-user-id": "u1"}})}
    both("identity wrong issuer", "GET", D, {**TOK, **bad_iss}, expect=403)
    no_idh = {"X-Gateway-Identity": mint_signed("api-gateway", "metrics-service/user", PRIV)}
    # signed, but names no request (method + path): refused since tokens are bound to one request
    both("identity without idh or request binding", "GET", D, {**TOK, **no_idh}, expect=403)
    both("identity idh is a string", "GET", D, {**TOK, "X-Gateway-Identity": mint_signed("api-gateway", "metrics-service/user", PRIV, claims={"idh": "x"})}, expect=403)
    both("identity on health is checked too", "GET", "/health", {"X-Gateway-Identity": "forged.token.x"}, expect=403)
    # allowed
    for role in ("admin", "superadmin", "user", "auditor", ""):
        both(f"role {role!r} dashboard", "GET", D, {**TOK, **ident(role)}, expect=200)
    both("dashboard with query string", "GET", D + "?x=1&y=%20", ADM, expect=200)
    a = both("dashboard body", "GET", D, ADM, expect=200)
    import json
    j = json.loads(a[2])
    check("dashboard is not degraded against the seeded stack", j["degraded"] == [] and j["jobs"]["week"] > 0 and j["hosts"]["total"] == 7, str(j)[:400])
    check("dashboard content-type is application/json", a[1].get("content-type") == "application/json", str(a[1]))
    # routing as FastAPI answers it
    for m in ("POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        both(f"{m} dashboard", m, D, ADM)
    both("dashboard trailing slash", "GET", D + "/", ADM)
    both("dashboard trailing slash+query", "GET", D + "/?a=b", ADM)
    both("dashboard double slash", "GET", D + "//", ADM)
    both("unknown", "GET", "/nope", ADM, expect=404)
    both("unknown unauth", "GET", "/api/v1/metrics", expect=404)
    both("root", "GET", "/", expect=404)
    both("health", "GET", "/health", expect=200)
    both("health slash", "GET", "/health/", expect=307)
    both("health post", "POST", "/health", expect=405)
    both("health head", "HEAD", "/health")
    both("health ignores bogus x-user-id", "GET", "/health", {"X-User-Id": "x"}, expect=200)
    both("metrics post", "POST", "/metrics", expect=405)
    both("metrics slash", "GET", "/metrics/", expect=307)
    # FastAPI's built-in docs pages are not part of the service contract; the Rust service does not serve them
    for p in ("/docs", "/redoc", "/openapi.json"):
        differs(f"{p} not served", "GET", p, None, 200, 404)
    # counters: same delta for the same traffic
    def m(u): return httpx.get(u + "/metrics").json()
    pre = (m(PY), m(RS))
    for _ in range(3):
        httpx.get(PY + "/health"); httpx.get(RS + "/health")
    httpx.get(PY + "/nope"); httpx.get(RS + "/nope")
    post = (m(PY), m(RS))
    dp = post[0]["requests_total"] - pre[0]["requests_total"]
    dr = post[1]["requests_total"] - pre[1]["requests_total"]
    check("requests_total delta identical", dp == dr == 5, f"{dp} {dr}")
    check("metrics keys/types identical", [(k, type(v).__name__) for k, v in post[0].items()] == [(k, type(v).__name__) for k, v in post[1].items()], f"{post}")
    check("errors_total stays 0", post[0]["errors_total"] == post[1]["errors_total"] == 0, str(post))
    # a refused identity is not counted (the identity middleware is outermost), as in Python
    pre = (m(PY), m(RS))
    httpx.get(PY + "/health", headers={"X-Gateway-Identity": "forged.token.x"}); httpx.get(RS + "/health", headers={"X-Gateway-Identity": "forged.token.x"})
    post = (m(PY), m(RS))
    check("refused identity requests are not counted (both)", post[0]["requests_total"] - pre[0]["requests_total"] == post[1]["requests_total"] - pre[1]["requests_total"] == 1, str((pre, post)))


def degraded_checks():
    D = "/api/v1/metrics/dashboard"
    a = both("degraded dashboard identical", "GET", D, ADM, expect=200)
    import json
    j = json.loads(a[2])
    want = [x for x in os.environ.get("EXPECT_DEGRADED", "").split(",") if x]
    check(f"degraded == {want}", j["degraded"] == want, str(j)[:600])
    both("degraded health stays ok", "GET", "/health", expect=200)


def real_checks():
    """The stack's own databases and credentials (read only): the same dashboard from both."""
    import json
    D = "/api/v1/metrics/dashboard"
    a = both("real stack databases: dashboard byte-identical", "GET", D, ADM, expect=200)
    j = json.loads(a[2])
    print(f"     (real stack: degraded={j['degraded']} hosts={j['hosts']} jobs.week={j['jobs'].get('week')})")
    check("real stack: nothing degraded", j["degraded"] == [], str(j["degraded"]))
    both("real stack: health", "GET", "/health", expect=200)


def nokey_checks():
    D = "/api/v1/metrics/dashboard"
    both("no key: signed identity refused 503", "GET", D, {**TOK, **ident()}, expect=503)
    both("no key: plain request has no user", "GET", D, TOK, expect=401)
    both("no key: unsigned user header dropped", "GET", D, {**TOK, "X-User-Id": "x"}, expect=401)
    both("no key: health", "GET", "/health", expect=200)
    both("no key: health with identity -> 503", "GET", "/health", {"X-Gateway-Identity": "a.b.c"}, expect=503)


def cache_checks():
    import json
    D = "/api/v1/metrics/dashboard"
    a1 = both("cache: first load", "GET", D, ADM, expect=200)
    n1 = json.loads(a1[2])["hosts"]["total"]

    async def mutate(sql):
        import asyncpg
        c = await asyncpg.connect(host=os.environ["SEED_HOST"], user="postgres", password=os.environ["SEED_PASSWORD"], database="seyalrun_inventory", ssl=False)
        await c.execute(sql)
        await c.close()

    asyncio.run(mutate("insert into za_hosts values ('hcache', true, true)"))
    try:
        a2 = both("cache: second load inside ttl is the cached body", "GET", D, ADM, expect=200)
        check("cache: stale by design (same hosts total)", json.loads(a2[2])["hosts"]["total"] == n1, str(a2[2])[:200])
        time.sleep(float(os.environ.get("TTL", "3")) + 0.5)
        a3 = both("cache: after ttl the change shows", "GET", D, ADM, expect=200)
        check("cache: refreshed (hosts total +1)", json.loads(a3[2])["hosts"]["total"] == n1 + 1, str(a3[2])[:200])
        # a refused request never touches the cache
        both("cache: unauthenticated still 401 while cached", "GET", D, TOK, expect=401)
    finally:
        asyncio.run(mutate("delete from za_hosts where id='hcache'"))


{"main": dashboard_checks, "real": real_checks, "degraded": degraded_checks, "nokey": nokey_checks, "cache": cache_checks}[MODE]()
print(f"CHECKS: {total} FAILS: {fails}")
sys.exit(1 if fails else 0)
