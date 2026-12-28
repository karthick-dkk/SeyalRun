"""Python vs Rust automation-service, part c2: notifications + housekeeping HTTP routes, the two
WebSockets, and the scheduler / housekeeping loops. Driven by run_automation_c2.sh, runs inside
the stack-automation-service image (app at /app).

  automation_c2_diff.py http          HTTP routes against PY_URL / RS_URL (DBs PY_DB / RS_DB)
  automation_c2_diff.py ws            WebSockets against both
  automation_c2_diff.py loop-seed K   seed both loop DBs (LPY_DB / LRS_DB) + both stubs for scenario K
  automation_c2_diff.py py-tick KIND  one Python tick (scheduler|housekeeping) on AUTOMATION_DB_NAME
  automation_c2_diff.py loop-compare K  compare the two loop DBs + stub call logs

Env: SERVICE_JWT_SECRET, DB_*, GATEWAY_TEST_PRIV, PY_URL, RS_URL, PY_DB, RS_DB, LPY_DB, LRS_DB,
STUB_PY, STUB_RS, REDIS_URL. Last line printed: "FAILS: <n>".
"""
import asyncio
import base64
import json
import os
import re
import socket
import struct
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/app")
import httpx  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from libs.servicetoken import mint  # noqa: E402
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)

SVC = "automation-service"
FAILS = 0
PASSES = 0


def db_url(name):
    e = os.environ
    return f"postgresql+asyncpg://{e['DB_USER']}:{e['DB_PASSWORD']}@{e['DB_HOST']}:{e.get('DB_PORT', '5432')}/{name}"


def tok(aud=SVC):
    return mint(SVC, aud, os.environ["SERVICE_JWT_SECRET"])


def ident(uid="u1", role=None, **extra):
    h = {"X-User-Id": uid, **extra}
    if role:
        h["X-User-Role"] = role
    return gateway_identity_header(SVC, h, os.environ["GATEWAY_TEST_PRIV"])


def T():
    return {"X-Service-Token": tok()}


def U(uid="u1", role=None):
    return {**T(), **ident(uid, role)}


def report(name, a, b, known=False):
    global FAILS, PASSES
    if a == b:
        PASSES += 1
        print(f"ok   {name}")
    elif known:
        print(f"KNOWN-DIFF {name}\n   py: {str(a)[:600]}\n   rs: {str(b)[:600]}")
    else:
        FAILS += 1
        print(f"FAIL {name}\n   py: {str(a)[:900]}\n   rs: {str(b)[:900]}")


async def sql(dbname, stmts, params=None):
    eng = create_async_engine(db_url(dbname))
    out = None
    async with eng.begin() as c:
        for s in stmts if isinstance(stmts, list) else [stmts]:
            r = await c.execute(text(s), params or {})
            if r.returns_rows:
                out = [dict(x._mapping) for x in r.fetchall()]
    await eng.dispose()
    return out


# ------------------------------------------------------------------------- seeding

T0 = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc)


async def seed_http(db):
    await sql(db, [
        "DELETE FROM za_notifications", "DELETE FROM za_notification_preferences",
        "DELETE FROM za_job_runs", "DELETE FROM za_schedules", "DELETE FROM za_job_templates",
        "DELETE FROM za_projects",
        # Housekeeping jobs: fixed, far-future state so the service's own loop leaves them alone.
        "UPDATE za_housekeeping_jobs SET enabled = false, next_run_at = '2099-01-01T00:00:00+00', "
        "last_run_at = NULL, last_run_status = '', last_run_error = '', manual_trigger = false, cron_override = NULL",
    ])
    rows = [
        ("n1", "u1", "info", "one", "m1", "job_run", "r1", None, 1),
        ("n2", "u1", "critical", "two é", "", "job_run", None, T0, 2),
        ("n3", None, "medium", "broadcast", "b", "security_digest", None, None, 3),
        ("n4", "u2", "info", "other user", "x", "job_run", "r2", None, 4),
        ("n5", None, "info", "broadcast read", "", "job_run", None, T0, 5),
        ("n6", "u1", "medium", "three", "m3", "job_run", None, None, 6),
        ("n7", None, "critical", "broadcast seven", "", "security_digest", None, None, 7),
        # A per-user marker (u1 has read broadcast n7): never listed, never addressable.
        ("m-seed", "u1", "info", "", "", "_bcast_read", "n7", T0, 8),
    ]
    for (i, u, sev, t, m, st, sid, ra, k) in rows:
        await sql(db, "INSERT INTO za_notifications (id, user_id, severity, title, message, source_type, source_id, read_at, created_at) "
                      "VALUES (:i, :u, :s, :t, :m, :st, :sid, :ra, :ca)",
                  dict(i=i, u=u, s=sev, t=t, m=m, st=st, sid=sid, ra=ra, ca=T0 + timedelta(minutes=k)))
    await sql(db, "INSERT INTO za_notification_preferences (user_id, muted_severities) VALUES ('u1', '[\"info\"]')")


async def http_case(name, method, path, headers=None, body=None, raw=None, ctype=None, known=False, after=None,
                    expect=None, want=None):
    """``expect`` (a status) and ``want`` (a predicate on the ``after`` state) are absolute: both
    sides must meet them, so two sides that agree on the wrong answer still fail."""
    global FAILS
    out = []
    for side in ("py", "rs"):
        before = await after(side) if after else None
        h = dict(headers or {})
        content = None
        if raw is not None:
            content = raw
        elif body is not None:
            content = json.dumps(body).encode()
            h.setdefault("content-type", "application/json")
        if ctype:
            h["content-type"] = ctype
        async with httpx.AsyncClient(base_url=os.environ[side.upper() + "_URL"], timeout=30) as c:
            r = await c.request(method, path, headers=h, content=content)
        btxt = r.content.decode("utf-8", "replace")
        if path.startswith("/api/v1/housekeeping/"):  # rows are seeded per database with random ids
            btxt = re.sub(r'"id":"[0-9a-f]{8}-[0-9a-f-]{27}"', '"id":"<ID>"', btxt)
        res = (r.status_code, r.headers.get("content-type"), r.headers.get("allow"), btxt)
        if after:
            res = res + (strip_upd(await after(side), before),)
        out.append(res)
        if expect is not None and r.status_code != expect:
            FAILS += 1
            print(f"FAIL {name} [{side}]: expected status {expect}, got {r.status_code} {btxt[:200]}")
        if want is not None and not want(res[-1]):
            FAILS += 1
            print(f"FAIL {name} [{side}]: the state afterwards is not what the case requires: {str(res[-1])[:600]}")
    report(name, out[0], out[1], known)


def strip_upd(state, before):
    """Rows without updated_at, plus whether the write bumped it (the ORM writes only real changes)."""
    if not isinstance(state, list) or not state or "updated_at" not in state[0]:
        return state
    bumped = [a["updated_at"] != b["updated_at"] for a, b in zip(state, before)]
    return [{k: v for k, v in r.items() if k != "updated_at"} for r in state], bumped


def lister(path, headers):
    async def f(side):
        async with httpx.AsyncClient(base_url=os.environ[side.upper() + "_URL"], timeout=30) as c:
            r = await c.get(path, headers=headers())
        return r.status_code, r.text
    return f


def notif_state(*users):
    """What each user is shown ({user: {id: read}}), the broadcast rows as stored, and the marker rows."""
    async def f(side):
        shown = {}
        async with httpx.AsyncClient(base_url=os.environ[side.upper() + "_URL"], timeout=30) as c:
            for u in users:
                r = await c.get("/api/v1/notifications?limit=200", headers=U(u))
                body = r.json()
                shown[u] = {"items": {i["id"]: i["read"] for i in body["items"]}, "unread": body["unread_count"]}
        db = os.environ[side.upper() + "_DB"]
        rows = await sql(db, "SELECT id, read_at IS NOT NULL AS read FROM za_notifications WHERE user_id IS NULL ORDER BY id")
        marks = await sql(db, "SELECT user_id, source_type, source_id, count(*) AS n, bool_and(read_at IS NOT NULL AND title = '' "
                              "AND severity = 'info') AS shape FROM za_notifications WHERE source_type LIKE :p "
                              "GROUP BY 1, 2, 3 ORDER BY 1, 2, 3", {"p": "\\_bcast\\_%"})
        return {"shown": shown, "broadcasts": {r["id"]: r["read"] for r in rows},
                "marks": [(m["user_id"], m["source_type"], m["source_id"], m["n"], m["shape"]) for m in marks]}
    return f


def prefs_row(uid):
    async def f(side):
        return await sql(os.environ[side.upper() + "_DB"],
                         "SELECT user_id, muted_severities::text AS m FROM za_notification_preferences WHERE user_id = :u", {"u": uid})
    return f


def hk_row(key):
    async def f(side):
        r = await sql(os.environ[side.upper() + "_DB"],
                      "SELECT job_key, enabled, cron_override, next_run_at IS NULL AS next_null, manual_trigger, "
                      "updated_at FROM za_housekeeping_jobs WHERE job_key = :k", {"k": key})
        return r
    return f


async def http_tests():
    for db in (os.environ["PY_DB"], os.environ["RS_DB"]):
        await seed_http(db)
    N = "/api/v1/notifications"
    L = lister(N, lambda: U("u1"))
    # list
    await http_case("notif list: no headers", "GET", N)
    await http_case("notif list: bad token", "GET", N, {"X-Service-Token": "zzz", **ident()})
    await http_case("notif list: wrong-audience token", "GET", N, {"X-Service-Token": tok("identity-service"), **ident()})
    await http_case("notif list: token, no user", "GET", N, T())
    await http_case("notif list: unsigned X-User-Id dropped", "GET", N, {**T(), "X-User-Id": "u1"})
    await http_case("notif list: u1", "GET", N, U("u1"))
    await http_case("notif list: u2", "GET", N, U("u2"))
    await http_case("notif list: u3 (broadcast only)", "GET", N, U("u3"))
    await http_case("notif list: unread_only=true", "GET", N + "?unread_only=true", U())
    await http_case("notif list: unread_only=0", "GET", N + "?unread_only=0", U())
    await http_case("notif list: unread_only=maybe", "GET", N + "?unread_only=maybe", U())
    await http_case("notif list: limit=1", "GET", N + "?limit=1", U())
    await http_case("notif list: limit=0", "GET", N + "?limit=0", U())
    await http_case("notif list: limit=2.0", "GET", N + "?limit=2.0", U())
    await http_case("notif list: limit=abc", "GET", N + "?limit=abc", U())
    await http_case("notif list: limit=-1 (postgres refuses)", "GET", N + "?limit=-1", U())
    await http_case("notif list: limit=999999", "GET", N + "?limit=999999", U())
    await http_case("notif list: repeated limit, last wins", "GET", N + "?limit=abc&limit=1", U())
    await http_case("notif list: no token + bad query", "GET", N + "?unread_only=x&limit=y", ident())
    # read
    await http_case("notif read: other user's", "POST", N + "/n4/read", U("u1"), after=L)
    await http_case("notif read: missing", "POST", N + "/nope/read", U("u1"))
    await http_case("notif read: no user", "POST", N + "/n1/read", T())
    await http_case("notif read: own", "POST", N + "/n1/read", U("u1"), after=L)
    # A broadcast is shared: reading it is per user, the shared row is not written.
    NS = notif_state("u1", "u2", "u3")
    mark = lambda u, kind, n: (u, kind, n, 1, True)  # noqa: E731
    await http_case("notif list: seeded marker counts for its user only", "GET", N, U("u1"), after=NS, expect=200,
                    want=lambda s: s["shown"]["u1"]["items"].get("n7") is True and s["shown"]["u2"]["items"].get("n7") is False
                    and not any(i.startswith("m-") for u in s["shown"].values() for i in u["items"]))
    await http_case("notif read: broadcast", "POST", N + "/n3/read", U("u1"), after=NS, expect=200,
                    want=lambda s: s["shown"]["u1"]["items"]["n3"] is True and s["shown"]["u2"]["items"]["n3"] is False
                    and s["shown"]["u3"]["items"]["n3"] is False and s["broadcasts"]["n3"] is False
                    and mark("u1", "_bcast_read", "n3") in s["marks"])
    await http_case("notif read: broadcast again adds no second marker", "POST", N + "/n3/read", U("u1"), after=NS, expect=200,
                    want=lambda s: mark("u1", "_bcast_read", "n3") in s["marks"])
    await http_case("notif read: a marker row is not addressable", "POST", N + "/m-seed/read", U("u1"), after=NS, expect=404)
    await http_case("notif delete: a marker row is not addressable", "DELETE", N + "/m-seed", U("u1"), after=NS, expect=404,
                    want=lambda s: mark("u1", "_bcast_read", "n7") in s["marks"])
    await http_case("notif read: already read", "POST", N + "/n2/read", U("u1"))
    await http_case("notif read-all: u2", "POST", N + "/read-all", U("u2"), after=NS, expect=200,
                    want=lambda s: s["shown"]["u2"]["unread"] == 0 and all(s["shown"]["u2"]["items"].values())
                    and s["shown"]["u3"]["unread"] == 2 and s["broadcasts"] == {"n3": False, "n5": True, "n7": False}
                    and mark("u2", "_bcast_read", "n3") in s["marks"] and mark("u2", "_bcast_read", "n7") in s["marks"]
                    and not any(m[0] == "u2" and m[2] == "n5" for m in s["marks"]))
    await http_case("notif read-all: u2 again", "POST", N + "/read-all", U("u2"), after=NS, expect=200,
                    want=lambda s: sum(1 for m in s["marks"] if m[0] == "u2") == 2 and all(m[3] == 1 for m in s["marks"]))
    await http_case("notif read-all: u1", "POST", N + "/read-all", U("u1"), after=L)
    await http_case("notif read-all: no token", "POST", N + "/read-all", ident())
    await http_case("notif GET read-all (405)", "GET", N + "/read-all", U())
    # delete
    await http_case("notif delete: other user's", "DELETE", N + "/n4", U("u1"))
    await http_case("notif delete: own", "DELETE", N + "/n6", U("u1"), after=L)
    await http_case("notif delete: again", "DELETE", N + "/n6", U("u1"))
    # Dismissing a broadcast hides it for that user; only a real admin deletes it for everybody.
    await http_case("notif delete: broadcast (not an admin: hidden for this user only)", "DELETE", N + "/n5", U("u2"), after=NS,
                    expect=204, want=lambda s: "n5" not in s["shown"]["u2"]["items"] and "n5" in s["shown"]["u1"]["items"]
                    and "n5" in s["shown"]["u3"]["items"] and "n5" in s["broadcasts"]
                    and mark("u2", "_bcast_dismissed", "n5") in s["marks"])
    await http_case("notif delete: dismissed broadcast again", "DELETE", N + "/n5", U("u2"), after=NS, expect=404)
    await http_case("notif read: dismissed broadcast", "POST", N + "/n5/read", U("u2"), after=NS, expect=404)
    await http_case("notif delete: broadcast (role vouched up to admin, really support)", "DELETE", N + "/n3",
                    {**T(), **ident("u4", "admin", **{"X-User-Real-Role": "support"})}, after=NS, expect=204,
                    want=lambda s: "n3" in s["broadcasts"] and "n3" in s["shown"]["u3"]["items"]
                    and mark("u4", "_bcast_dismissed", "n3") in s["marks"])
    await http_case("notif delete: broadcast (admin: gone for everybody, markers too)", "DELETE", N + "/n3",
                    {**T(), **ident("a1", "admin", **{"X-User-Real-Role": "admin"})}, after=NS, expect=204,
                    want=lambda s: "n3" not in s["broadcasts"] and not any(m[2] == "n3" for m in s["marks"])
                    and not any("n3" in u["items"] for u in s["shown"].values()) and "n7" in s["broadcasts"])
    await http_case("notif delete: broadcast (superadmin)", "DELETE", N + "/n7",
                    {**T(), **ident("a2", "user", **{"X-User-Real-Role": "superadmin"})}, after=NS, expect=204,
                    want=lambda s: "n7" not in s["broadcasts"] and not any(m[2] == "n7" for m in s["marks"]))
    await http_case("notif delete: no user", "DELETE", N + "/n1", T())
    # preferences
    P = N + "/preferences"
    await http_case("prefs get: u1", "GET", P, U("u1"))
    await http_case("prefs get: u9 (none)", "GET", P, U("u9"))
    await http_case("prefs get: no user", "GET", P, T())
    await http_case("prefs put: filtered", "PUT", P, U("u1"), {"muted_severities": ["info", "critical", "medium", "x", "info"]}, after=prefs_row("u1"))
    await http_case("prefs put: new user", "PUT", P, U("u7"), {"muted_severities": ["medium"]}, after=prefs_row("u7"))
    await http_case("prefs put: empty object", "PUT", P, U("u7"), {}, after=prefs_row("u7"))
    await http_case("prefs put: extra keys", "PUT", P, U("u7"), {"muted_severities": ["info"], "x": 1}, after=prefs_row("u7"))
    await http_case("prefs put: str not list", "PUT", P, U("u1"), {"muted_severities": "info"})
    await http_case("prefs put: null", "PUT", P, U("u1"), {"muted_severities": None})
    await http_case("prefs put: ints", "PUT", P, U("u1"), {"muted_severities": [1, "info", None]})
    await http_case("prefs put: body list", "PUT", P, U("u1"), [1])
    await http_case("prefs put: body null", "PUT", P, U("u1"), raw=b"null", ctype="application/json")
    await http_case("prefs put: no body", "PUT", P, U("u1"))
    await http_case("prefs put: malformed json", "PUT", P, U("u1"), raw=b'{"muted_severities": [', ctype="application/json")
    await http_case("prefs put: text/plain", "PUT", P, U("u1"), raw=b'{"muted_severities": []}', ctype="text/plain")
    await http_case("prefs put: no token, no user, bad body", "PUT", P, {}, {"muted_severities": 3})
    await http_case("prefs put: bad token beats bad body", "PUT", P, {"X-Service-Token": "x", **ident()}, {"muted_severities": 3})
    await http_case("prefs put: too-long user id (varchar 36)", "PUT", P, U("u" * 40), {"muted_severities": []})
    await http_case("prefs get: after puts", "GET", P, U("u1"))

    # housekeeping
    H = "/api/v1/housekeeping/jobs"
    A = lambda: U("a1", "admin")  # noqa: E731
    HL = lister(H, A)
    await http_case("hk list: admin", "GET", H, A())
    await http_case("hk list: superadmin", "GET", H, U("a1", "superadmin"))
    await http_case("hk list: user role", "GET", H, U("a1", "user"))
    await http_case("hk list: no role", "GET", H, U("a1"))
    await http_case("hk list: role without gateway signature", "GET", H, {**T(), "X-User-Role": "admin"})
    await http_case("hk list: no token, admin (422)", "GET", H, ident("a1", "admin"))
    await http_case("hk list: no token, user (403 wins)", "GET", H, ident("a1", "user"))
    await http_case("hk list: bad token", "GET", H, {"X-Service-Token": "x", **ident("a1", "admin")})
    J = H + "/log_backend_replay"
    await http_case("hk put: enable", "PUT", J, A(), {"enabled": True}, after=hk_row("log_backend_replay"))
    await http_case("hk put: same value again", "PUT", J, A(), {"enabled": "yes"}, after=hk_row("log_backend_replay"))
    await http_case("hk put: disable via 0", "PUT", J, A(), {"enabled": 0}, after=hk_row("log_backend_replay"))
    await http_case("hk put: override", "PUT", J, A(), {"cron_override": "*/7 * * * *"}, after=hk_row("log_backend_replay"))
    await http_case("hk put: override cleared with ''", "PUT", J, A(), {"cron_override": ""}, after=hk_row("log_backend_replay"))
    await http_case("hk put: nothing", "PUT", J, A(), {}, after=hk_row("log_backend_replay"))
    await http_case("hk put: nulls", "PUT", J, A(), {"enabled": None, "cron_override": None})
    await http_case("hk put: bad bool", "PUT", J, A(), {"enabled": "maybe"})
    await http_case("hk put: bad str", "PUT", J, A(), {"cron_override": 5, "enabled": []})
    await http_case("hk put: list body", "PUT", J, A(), [])
    await http_case("hk put: no body", "PUT", J, A())
    await http_case("hk put: unknown job", "PUT", H + "/nope", A(), {"enabled": True})
    await http_case("hk put: unknown job + bad body (422 first)", "PUT", H + "/nope", A(), {"enabled": "maybe"})
    await http_case("hk put: user role + bad body (403)", "PUT", J, U("a1", "user"), {"enabled": "maybe"})
    await http_case("hk put: malformed json beats role", "PUT", J, U("a1", "user"), raw=b"{", ctype="application/json")
    await http_case("hk trigger: unknown", "POST", H + "/nope/trigger", A())
    await http_case("hk trigger: user role", "POST", J + "/trigger", U("a1", "user"))
    # disable first so the service's own loop does not run the triggered job mid-test
    await http_case("hk trigger: ok", "POST", H + "/elasticsearch_index_rollover/trigger", A(),
                    after=hk_row("elasticsearch_index_rollover"))
    await http_case("hk trigger: again", "POST", H + "/elasticsearch_index_rollover/trigger", A(),
                    after=hk_row("elasticsearch_index_rollover"))
    await http_case("hk trigger: GET (405)", "GET", J + "/trigger", A())
    await http_case("hk list: after changes", "GET", H, A())
    await http_case("hk path with encoded slash", "POST", H + "/a%2Fb/trigger", A())


# ------------------------------------------------------------------------- websockets

def ws_connect(base, path, headers, timeout=15):
    host = base.split("//", 1)[1].rstrip("/")
    h, p = host.split(":")
    s = socket.create_connection((h, int(p)), timeout=timeout)
    s.settimeout(timeout)
    key = base64.b64encode(os.urandom(16)).decode()
    import gwbind
    extra = "".join(f"{k}: {v}\r\n" for k, v in gwbind.bound(headers, "GET", path).items())
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    head, _, rest = buf.partition(b"\r\n\r\n")
    return s, head.decode("latin-1"), rest


def norm_head(head, body=b""):
    lines = head.split("\r\n")
    status = lines[0]
    hdrs = sorted(
        (k.strip().lower(), v.strip()) for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)
        if k.strip().lower() not in ("date", "server", "sec-websocket-accept")
    )
    return status, hdrs, body


def read_frames(s, rest, secs):
    """[(opcode, payload)], 'EOF' when the server closed TCP. Pings (opcode 9) are dropped."""
    s.settimeout(0.3)
    buf, out, t0 = rest, [], time.time()
    while time.time() - t0 < secs:
        while len(buf) >= 2:
            n, off = buf[1] & 0x7F, 2
            if n == 126:
                n, off = struct.unpack(">H", buf[2:4])[0], 4
            elif n == 127:
                n, off = struct.unpack(">Q", buf[2:10])[0], 10
            if len(buf) < off + n:
                break
            op = buf[0] & 0xF
            if op != 9:
                out.append((op, buf[off:off + n].decode("utf-8", "replace")))
            buf = buf[off + n:]
        try:
            d = s.recv(65536)
            if not d:
                out.append("EOF")
                return out
            buf += d
        except socket.timeout:
            pass
        except OSError as e:
            out.append(type(e).__name__)
            return out
    return out


def split_pings(frames):
    ping = (1, '{"type": "ping"}')
    return [f for f in frames if f != ping], sum(1 for f in frames if f == ping)


async def redis_publish(ch, data):
    import redis.asyncio as aioredis
    async with aioredis.from_url(os.environ["REDIS_URL"]) as r:
        await r.publish(ch, data)


async def seed_ws(db):
    await sql(db, ["DELETE FROM za_job_runs", "DELETE FROM za_job_templates", "DELETE FROM za_projects",
                   "INSERT INTO za_projects (id, name, description, source_type, git_url, git_branch, created_at, updated_at) "
                   "VALUES ('p1','p','','local','','main', now(), now())",
                   "INSERT INTO za_job_templates (id, project_id, name, description, action_type, playbook_path, script_content, "
                   "target_scope, target_host_ids, survey_schema, default_params, enabled, created_at, updated_at, quick_action, "
                   "retry_count, retry_delay_seconds, max_parallel, requires_approval, allowed_param_keys, chain_steps) "
                   "VALUES ('t1','p1','t','','bash_script','','','hosts','[]','{}','{}',true, now(), now(), false, 0, 30, 0, false, '[]', '[]')"])
    for rid, status, lines, code in [("r-done", "success", ["a", "é", {"k": 1}], 0), ("r-fail", "failed", [], 2),
                                     ("r-live", "running", ["l1", "l2"], None), ("r-live2", "running", [], None),
                                     ("r-live3", "pending", [], None)]:
        await sql(db, "INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, host_results, exit_code, started_at) "
                      "VALUES (:i, 't1', 'user:u1', :s, '{}', CAST(:l AS json), '{}', :c, now())",
                  {"i": rid, "s": status, "l": json.dumps(lines), "c": code})


async def ws_tests():
    for db in (os.environ["PY_DB"], os.environ["RS_DB"]):
        await seed_ws(db)
    refusals = [
        ("ws refuse: unknown path", "/ws/nope", U()),
        ("ws refuse: trailing slash", "/ws/notifications/", U()),
        ("ws refuse: http route path", "/api/v1/notifications", U()),
        ("ws refuse: no service token", "/ws/notifications", ident()),
        ("ws refuse: bad service token", "/ws/jobs/r-done/log", {"X-Service-Token": "x", **ident()}),
        ("ws refuse: no user", "/ws/notifications", T()),
        ("ws refuse: unsigned user header", "/ws/jobs/r-done/log", {**T(), "X-User-Id": "u1"}),
        ("ws refuse: empty run id", "/ws/jobs//log", U()),
    ]
    for name, path, h in refusals:
        out = []
        for side in ("PY_URL", "RS_URL"):
            s, head, rest = ws_connect(os.environ[side], path, h)
            out.append(norm_head(head, rest) + (read_frames(s, b"", 1),))
            s.close()
        report(name, out[0], out[1])

    def both(path, h=None):
        conns = []
        for side in ("PY_URL", "RS_URL"):
            s, head, rest = ws_connect(os.environ[side], path, h or U())
            conns.append((s, norm_head(head), rest))
        return conns

    # job logs from the database only
    for name, rid in [("ws job log: unknown run", "nope"), ("ws job log: finished run", "r-done"),
                      ("ws job log: failed run, no lines", "r-fail")]:
        out = [(h, read_frames(s, rest, 3)) for s, h, rest in both(f"/ws/jobs/{rid}/log")]
        report(name, out[0], out[1])

    # a live run: replay, then the Redis tail
    conns = both("/ws/jobs/r-live/log")
    first = [read_frames(s, rest, 2) for s, _, rest in conns]
    await redis_publish("job:r-live:log", json.dumps({"type": "line", "line": "x é"}))
    await redis_publish("job:r-live:log", json.dumps({"type": "done", "status": "success", "exit_code": 0}))
    await redis_publish("job:r-live:log", json.dumps({"type": "line", "line": "after done"}))
    later = [read_frames(s, b"", 3) for s, _, _ in conns]
    res = []
    for (s, h, _), a, b in zip(conns, first, later):
        fa, pa = split_pings(a)
        fb, pb = split_pings(b)
        res.append((h, fa, fb))
        print(f"   pings sent: {pa + pb}")
        s.close()
    report("ws job log: live replay + tail + done, then silent open connection", res[0], res[1])

    conns = both("/ws/jobs/r-live2/log")
    for s, _, rest in conns:
        read_frames(s, rest, 1)
    await redis_publish("job:r-live2:log", "not json")
    await redis_publish("job:r-live2:log", json.dumps({"type": "line", "line": "after"}))
    res = [split_pings(read_frames(s, b"", 3))[0] for s, _, _ in conns]
    for s, _, _ in conns:
        s.close()
    report("ws job log: non-JSON message is forwarded, then the tail stops", res[0], res[1])

    # quiet live run: Python's tail loop sends {"type":"ping"} back to back (get_message has
    # timeout 0, so wait_for(15) never fires); the port sends one every 15 s.
    conns = both("/ws/jobs/r-live3/log")
    res = []
    for s, h, rest in conns:
        fr = read_frames(s, rest, 3)
        res.append(split_pings(fr)[1] > 0)
        s.close()
    report("KNOWN-DIFF ws job log: keepalive pings (py floods, rs every 15 s): py>0 rs=0 within 3 s",
           res[0], res[1], known=True)

    # notifications
    for db in (os.environ["PY_DB"], os.environ["RS_DB"]):
        await sql(db, ["DELETE FROM za_notification_preferences",
                       "INSERT INTO za_notification_preferences (user_id, muted_severities) VALUES ('u1', '[\"info\"]')"])
    conns = both("/ws/notifications", U("u1"))
    first = [read_frames(s, rest, 2) for s, _, rest in conns]
    await redis_publish("notifications:u1", json.dumps({"id": "n1", "severity": "critical", "title": "t é", "x": 1.0, "type": "z"}))
    await redis_publish("notifications:u1", json.dumps({"id": "n2", "severity": "info", "title": "muted"}))
    await redis_publish("notifications:broadcast", json.dumps({"severity": "medium", "title": "b", "n": [1, {"a": None}]}))
    await redis_publish("notifications:u2", json.dumps({"severity": "critical", "title": "not mine"}))
    await redis_publish("notifications:u1", json.dumps({"title": "no severity"}))
    await redis_publish("notifications:u1", "[1, 2]")
    await redis_publish("notifications:u1", json.dumps({"severity": "critical", "title": "after bad"}))
    later = [read_frames(s, b"", 3) for s, _, _ in conns]
    res = [(h, a, b) for (s, h, _), a, b in zip(conns, first, later)]
    for s, _, _ in conns:
        s.close()
    report("ws notifications: pings per subscription, muting, broadcast, bad payload stops", res[0], res[1])

    conns = both("/ws/notifications", U("u5"))
    first = [read_frames(s, rest, 1) for s, _, rest in conns]
    await redis_publish("notifications:u5", json.dumps({"severity": ["x"], "title": "unhashable"}))
    await redis_publish("notifications:u5", json.dumps({"severity": "info", "title": "after"}))
    later = [read_frames(s, b"", 2) for s, _, _ in conns]
    for s, _, _ in conns:
        s.close()
    report("ws notifications: unhashable severity stops the stream", (first[0], later[0]), (first[1], later[1]))

    # client close: echoed by both
    conns = both("/ws/notifications", U("u1"))
    out = []
    for s, h, rest in conns:
        read_frames(s, rest, 1)
        s.sendall(bytes([0x88, 0x82]) + b"\x00\x00\x00\x00" + b"\x03\xe8")
        out.append(read_frames(s, b"", 2))
        s.close()
    report("ws notifications: client close is echoed", out[0], out[1])


# ------------------------------------------------------------------------- loops

NOW_T = "NOW"


async def stub(side, op, data=None):
    async with httpx.AsyncClient(base_url=os.environ["STUB_" + side.upper()], timeout=10) as c:
        r = await (c.post(f"/_{op}", json=data) if data is not None else c.get(f"/_{op}"))
        return r.json()


def J(v):
    return {"status": 200, "body": json.dumps(v)}


HK_GOOD = {
    "/api/v1/internal/housekeeping/purge": J({"purged": 3}),
    "/api/v1/internal/housekeeping/tier": J({"tiered": 2, "skipped": "s3 not configured"}),
    "/api/v1/internal/credentials/weak-count": J({"weak": 1}),
    "/api/v1/internal/credentials/rotate-due": J({"rotated": 1, "notified": 2, "failed": 0}),
    "/api/v1/internal/authorizations/sweep-expired": J({"expired": 4.5}),
    "/api/v1/internal/audit/daily-summary": J({"total": 7, "by_action": {"a": 1, "b": 2, "c": 3, "d": 4, "e": 5, "f": 6}}),
    "/api/v1/log-backend/internal/shipping": J({"retention": {"audit_days": 30}}),
    "/api/v1/internal/audit/retention-status": J({"rows_past_retention": 5, "retention_days": 30}),
    "/seyalrun-*/_rollover": J({"acknowledged": True}),
}
HK_BAD = {
    "/api/v1/internal/housekeeping/purge": {"status": 500, "body": "boom"},
    "/api/v1/internal/housekeeping/tier": {"status": 200, "body": ""},
    "/api/v1/internal/credentials/weak-count": {"status": 200, "body": ""},
    "/api/v1/internal/credentials/rotate-due": J([1]),
    "/api/v1/internal/authorizations/sweep-expired": {"status": 200, "body": "not json"},
    "/api/v1/internal/audit/daily-summary": J({"total": 0, "by_action": [1]}),
    "/api/v1/log-backend/internal/shipping": {"status": 503, "body": "{}"},
    "/api/v1/internal/audit/retention-status": J({"retention_days": None}),
    "/seyalrun-*/_rollover": {"status": 400, "body": "{}"},
}
HK_ODD = {
    "/api/v1/internal/housekeeping/purge": J(None),
    "/api/v1/internal/housekeeping/tier": J({"tiered": "x", "skipped": 0}),
    "/api/v1/internal/credentials/weak-count": {"status": 404, "body": "{}"},
    "/api/v1/internal/credentials/rotate-due": J({"rotated": True, "notified": None, "failed": [1]}),
    "/api/v1/internal/authorizations/sweep-expired": {"status": 200, "body": "{\n  \"a\": 1,\n}"},
    "/api/v1/internal/audit/daily-summary": J({"by_action": {}}),
    "/api/v1/log-backend/internal/shipping": J({"retention": "x"}),
    "/api/v1/internal/audit/retention-status": J({}),
}
HK_DAYS = {
    "/api/v1/log-backend/internal/shipping": J({"retention": {"audit_days": "45"}}),
    "/api/v1/internal/audit/retention-status": J({"rows_past_retention": 0, "retention_days": 45}),
    "/api/v1/internal/audit/daily-summary": J([]),
}
SCH_STUB = {
    "/api/v1/internal/users/u-admin/roles": J({"known": True, "is_active": True, "roles": ["admin"]}),
    "/api/v1/internal/users/u-x/roles": J({"known": True, "is_active": True, "roles": ["user"]}),
    "/api/v1/internal/hosts/check-production": J({"production_host_ids": ["h-prod"]}),
    # a non-admin author is held to the hosts the schedule runs on, at every fire (run_authz)
    "/api/v1/internal/authz/host-ids": J({"host_ids": ["h-prod"]}),
    # ...and to the host's own linked credential (alpha.12): these hosts have none
    "/api/v1/credentials": J([]),
}
SCH_STUB_BAD = {**SCH_STUB, "/api/v1/internal/hosts/check-production": {"status": 200, "body": "nope"}}

SCENARIOS = {
    "hk-good": ("housekeeping", HK_GOOD), "hk-bad": ("housekeeping", HK_BAD),
    "hk-odd": ("housekeeping", HK_ODD), "hk-days": ("housekeeping", HK_DAYS),
    "hk-down": ("housekeeping", {}),
    "sch": ("scheduler", SCH_STUB), "sch-prodcheck-fails": ("scheduler", SCH_STUB_BAD),
    "sch-badcron": ("scheduler", SCH_STUB),
}

PAST = datetime(2026, 1, 1, tzinfo=timezone.utc)
FUTURE = datetime(2099, 1, 1, tzinfo=timezone.utc)
TPL_COLS = ("id, project_id, name, description, action_type, playbook_path, script_content, target_scope, target_host_ids, "
            "survey_schema, default_params, enabled, created_at, updated_at, quick_action, retry_count, retry_delay_seconds, "
            "max_parallel, requires_approval, allowed_param_keys, chain_steps")


async def seed_loop(db, scenario):
    await sql(db, ["DELETE FROM za_notifications", "DELETE FROM za_job_runs", "DELETE FROM za_schedules",
                   "DELETE FROM za_job_templates", "DELETE FROM za_projects",
                   "DELETE FROM za_housekeeping_jobs WHERE job_key LIKE 'c2_%'",
                   "UPDATE za_housekeeping_jobs SET enabled = false, next_run_at = '2099-01-01T00:00:00+00', last_run_at = NULL, "
                   "last_run_status = '', last_run_error = '', manual_trigger = false, cron_override = NULL"])
    kind, _ = SCENARIOS[scenario]
    if kind == "housekeeping":
        await sql(db, ["UPDATE za_housekeeping_jobs SET enabled = true, next_run_at = :p", ], {"p": PAST})
        await sql(db, ["UPDATE za_housekeeping_jobs SET next_run_at = NULL WHERE job_key = 'asset_reachability_test'",
                       "UPDATE za_housekeeping_jobs SET manual_trigger = true, next_run_at = '2099-01-01T00:00:00+00' WHERE job_key = 'log_backend_replay'",
                       "UPDATE za_housekeeping_jobs SET enabled = false WHERE job_key = 'authorization_ttl_sweep'" if scenario == "hk-good" else "SELECT 1",
                       "UPDATE za_housekeeping_jobs SET cron_override = '*/10 * * * *' WHERE job_key = 'weak_credential_scan'",
                       "UPDATE za_housekeeping_jobs SET cron_override = '' WHERE job_key = 'session_recording_tier'"])
        for key, cron, nxt, manual in [("c2_nohandler", "*/5 * * * *", PAST, False), ("c2_badcron", "nonsense", None, False),
                                       ("c2_badcron_due", "61 * * * *", PAST, False), ("c2_manual_new", "0 0 * * *", None, True)]:
            await sql(db, "INSERT INTO za_housekeeping_jobs (id, job_key, display_name, description, enabled, cron_expression, "
                          "last_run_status, last_run_error, next_run_at, manual_trigger, created_at, updated_at) "
                          "VALUES (:k, :k, :k, '', true, :c, '', '', :n, :m, now(), now())",
                      {"k": key, "c": cron, "n": nxt, "m": manual})
        if scenario == "hk-days":
            await sql(db, "UPDATE za_housekeeping_jobs SET enabled = (job_key IN ('audit_log_archive', 'security_digest_report', 'elasticsearch_index_rollover'))")
        return
    # scheduler
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    await sql(db, "INSERT INTO za_projects (id, name, description, source_type, git_url, git_branch, created_at, updated_at) "
                  "VALUES ('p1','p','','local','','main', :t, :t)", {"t": T0})
    tpls = [
        ("t-bash", "bash_script", [], {"a": 1, "_x": "drop", "b": 0}, "echo hi", True),
        ("t-prod", "bash_script", ["h-prod", "h2"], {}, "", True),
        ("t-prod2", "bash_script", ["h-prod"], {}, "", True),
        ("t-bash2", "bash_script", [], {"q": "é"}, "", True),
        ("t-pkg", "package_ops", [], {}, "", True),
        ("t-none", "no_such_action", [], {"z": [1, 2]}, "", True),
        ("t-off", "bash_script", [], {}, "", False),
        ("t-busy", "bash_script", [], {}, "", True),
        ("t-stall", "bash_script", [], {}, "", True),
    ]
    for tid, action, hosts, dp, script, enabled in tpls:
        await sql(db, f"INSERT INTO za_job_templates ({TPL_COLS}) VALUES (:i, 'p1', :i, '', :a, '', :sc, 'hosts', CAST(:h AS json), "
                      "'{}', CAST(:dp AS json), :en, :t, :t, false, 0, 30, 0, false, '[]', '[]')",
                  {"i": tid, "a": action, "h": json.dumps(hosts), "dp": json.dumps(dp), "sc": script, "en": enabled, "t": T0})
    runs = [("r-busy", "t-busy", "pending", {}, datetime.now(timezone.utc)),
            ("r-stall-appr", "t-stall", "pending_approval", {"k": 1}, old),
            ("r-stall-run", "t-stall", "running", {}, old),
            ("r-stall-done", "t-stall", "pending_approval", {"_stall_notified": True}, old),
            ("r-recent", "t-stall", "pending_approval", {}, datetime.now(timezone.utc))]
    for rid, tid, st, params, started in runs:
        await sql(db, "INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, host_results, started_at) "
                      "VALUES (:i, :t, 'user:u1', :s, CAST(:p AS json), '[]', '{}', :st)",
                  {"i": rid, "t": tid, "s": st, "p": json.dumps(params), "st": started})
    scheds = [
        ("s1", "t-bash", "*/5 * * * *", "UTC", {"b": 2, "_approval_waived": "forged", "c": 3}, "u-admin", ["u-admin", "u-x"], True, PAST),
        ("s2", "t-prod", "0 2 * * *", "UTC", {}, "u-admin", None, True, PAST),
        ("s3", "t-prod2", "15 4 * * 1", "Europe/Berlin", {}, "u-x", [], True, PAST),
        ("s4", "t-pkg", "0 * * * *", "UTC", {}, None, None, True, PAST),
        ("s5", "t-none", "0 * * * *", "Nowhere/Zone", {}, "u-x", ["u-x"], True, PAST),
        ("s6", "t-off", "0 * * * *", "UTC", {}, None, None, True, PAST),
        ("s7", "t-busy", "0 2 * * *", "America/New_York", {}, None, None, True, PAST),
        ("s8", "t-bash2", "30 2 * * *", "Asia/Kolkata", {}, None, None, True, PAST),
        ("s9", "t-bash", "0 * * * *", "UTC", {}, None, None, False, PAST),
        ("s10", "t-bash", "0 * * * *", "UTC", {}, None, None, True, FUTURE),
        ("s12", "t-stall", "0 3 * * *", "Europe/Berlin", {}, None, None, True, PAST),
        # refused at the fire: a non-admin author without a grant on h2, an author nobody knows, no author at all
        ("s13", "t-prod", "0 5 * * *", "UTC", {}, "u-x", ["u-x"], True, PAST),
        ("s14", "t-prod2", "0 6 * * *", "UTC", {}, "u-admin", ["u-admin", "u-gone"], True, PAST),
        ("s15", "t-prod2", "0 7 * * *", "Asia/Kolkata", {}, None, None, True, PAST),
    ]
    if scenario == "sch-badcron":
        scheds.insert(1, ("s0", "t-pkg", "61 * * * *", "UTC", {}, None, None, True, PAST))
    for sid, tid, cron, tz, po, cb, eds, en, nxt in scheds:
        await sql(db, "INSERT INTO za_schedules (id, job_template_id, name, cron_expression, timezone, params_override, enabled, "
                      "next_run_at, created_by, editor_ids, created_at) VALUES (:i, :t, :i, :c, :tz, CAST(:po AS json), :en, :n, :cb, "
                      "CAST(:ed AS json), :ca)",
                  {"i": sid, "t": tid, "c": cron, "tz": tz, "po": json.dumps(po), "en": en, "n": nxt, "cb": cb,
                   "ed": None if eds is None else json.dumps(eds), "ca": T0})


def norm_ts(v, t0):
    if v is None:
        return None
    if abs((v - t0).total_seconds()) < 180:
        return NOW_T
    base = t0.replace(second=0, microsecond=0)
    return f"now-minute+{int((v - base).total_seconds())}s"


def cron_label(v, cron, base, tz=None):
    """Which croniter result a stored next_run_at is: from `base` in UTC and/or in `tz`."""
    from croniter import croniter
    from zoneinfo import ZoneInfo
    if v is None:
        return None
    if v in (PAST, FUTURE):
        return str(v)
    labels = []
    try:
        if croniter(cron, base).get_next(datetime) == v:
            labels.append("utc")
    except Exception:  # noqa: BLE001
        pass
    if tz is not None:
        try:
            z = ZoneInfo(tz or "UTC")
        except Exception:  # noqa: BLE001
            z = timezone.utc
        try:
            if croniter(cron, base.astimezone(z)).get_next(datetime).astimezone(timezone.utc) == v:
                labels.append("local")
        except Exception:  # noqa: BLE001
            pass
    return "==croniter(" + "+".join(labels) + ")" if labels else f"OTHER {v.isoformat()}"


async def loop_state(db, t0):
    # The tick's own `now` is stored as last_run_at wherever a job ran / a schedule fired.
    r = await sql(db, "SELECT greatest((SELECT max(last_run_at) FROM za_housekeeping_jobs), "
                      "(SELECT max(last_run_at) FROM za_schedules)) AS t")
    if r and r[0]["t"] is not None:
        t0 = r[0]["t"]
    hk = await sql(db, "SELECT job_key, enabled, cron_expression, cron_override, last_run_at, last_run_status, "
                       "last_run_error, next_run_at, manual_trigger FROM za_housekeeping_jobs ORDER BY job_key")
    for r in hk:
        r["next_run_at"] = cron_label(r["next_run_at"], r["cron_override"] or r["cron_expression"], t0)
        r["last_run_at"] = norm_ts(r["last_run_at"], t0)
    seeded = {"r-busy", "r-stall-appr", "r-stall-run", "r-stall-done", "r-recent"}
    runs = await sql(db, "SELECT id, job_template_id, triggered_by, status, params::text AS params, output_lines::text AS refused FROM za_job_runs "
                         "ORDER BY triggered_by, job_template_id, id")
    new_ids = set()
    for r in runs:
        if r["id"] not in seeded:
            new_ids.add(r["id"])
            r["params"] = r["params"].replace(r["id"], "NEW")   # _run_id is the run's own (random) id
            r["id"] = "NEW"
            # what the executor did with a spawned run is the runner's business (not c2's)
            if "[refused]" in (r["refused"] or ""):
                r["status"] = "REFUSED"      # never started: a failed run that says why (kept in "refused")
                continue
            if r["status"] not in ("pending", "pending_approval"):
                r["status"] = "STARTED"
        r["refused"] = None
    sch = await sql(db, "SELECT id, cron_expression, timezone, next_run_at, last_run_at FROM za_schedules ORDER BY id")
    for r in sch:
        r["next_run_at"] = cron_label(r["next_run_at"], r["cron_expression"], t0, r["timezone"])
        r["last_run_at"] = norm_ts(r["last_run_at"], t0)
    notes = await sql(db, "SELECT user_id, severity, title, message, source_type, source_id FROM za_notifications "
                          "ORDER BY title, source_id")
    notes = [n for n in notes if n["source_id"] not in new_ids]
    return {"hk": hk, "runs": runs, "schedules": sch, "notifications": notes}


async def loop_seed(scenario):
    _, cfg = SCENARIOS[scenario]
    for side, db in (("py", os.environ["LPY_DB"]), ("rs", os.environ["LRS_DB"])):
        await seed_loop(db, scenario)
        await stub(side, "reset", {})
        await stub(side, "cfg", cfg)


async def loop_compare(scenario):
    t0p = datetime.fromtimestamp(float(os.environ["T0_PY"]), timezone.utc)
    t0r = datetime.fromtimestamp(float(os.environ["T0_RS"]), timezone.utc)
    a = await loop_state(os.environ["LPY_DB"], t0p)
    b = await loop_state(os.environ["LRS_DB"], t0r)
    for k in a:
        if k == "hk" and SCENARIOS[scenario][0] != "housekeeping":
            continue
        if k in ("runs", "schedules") and SCENARIOS[scenario][0] != "scheduler":
            continue
        report(f"loop {scenario}: {k}", a[k], b[k])
    if scenario == "sch":
        # not only the same on both sides: the fires that must be refused are, and say why
        want = {"schedule:s13": '["[refused] not authorized for host h2"]',
                "schedule:s14": '["[refused] user u-gone is unknown or disabled"]',
                "schedule:s15": '["[refused] nobody is on record for this run, so its host authorization cannot be checked"]'}
        for side, st in (("py", a), ("rs", b)):
            got = {r["triggered_by"]: r["refused"] for r in st["runs"] if r["status"] == "REFUSED"}
            report(f"loop sch: refused fires on {side}", got, want)
            fired = sorted(r["triggered_by"] for r in st["runs"] if r["id"] == "NEW" and r["status"] != "REFUSED")
            report(f"loop sch: s3 (non-admin author with the grant) still fires on {side}", "schedule:s3" in fired, True)
    ca, cb = await stub("py", "calls"), await stub("rs", "calls")
    if SCENARIOS[scenario][0] == "scheduler":
        # only the gate calls are the scheduler's; executors of spawned runs make their own
        keep = lambda c: c["path"].endswith(("/check-production", "/roles", "/authz/host-ids", "/authz/resolve"))  # noqa: E731
        ca, cb = [c for c in ca if keep(c)], [c for c in cb if keep(c)]
    # no ORDER BY in either loop: compare as multisets
    ca, cb = sorted(ca, key=json.dumps), sorted(cb, key=json.dumps)
    report(f"loop {scenario}: upstream calls", ca, cb)


async def py_tick(kind):
    if kind == "scheduler":
        from libs.pluginbase import ActionExecutor, discover_plugins
        from app import scheduler
        import app._template_version  # noqa: F401  the before_insert stamp every real process has loaded
        from app.config import get_settings
        ex = discover_plugins("app.plugins.executors", ActionExecutor)
        try:
            await scheduler._tick(ex, get_settings())
            print("C2-TICK Ok(())")
        except Exception as e:  # noqa: BLE001
            print("C2-TICK Err", type(e).__name__, e)
    else:
        from app import housekeeping
        try:
            await housekeeping._tick()
            print("C2-TICK Ok(())")
        except Exception as e:  # noqa: BLE001
            print("C2-TICK Err", type(e).__name__, e)
    await asyncio.sleep(float(os.environ.get("C2_WAIT", "0")))


def main():
    cmd = sys.argv[1]
    if cmd == "http":
        asyncio.run(http_tests())
    elif cmd == "ws":
        asyncio.run(ws_tests())
    elif cmd == "loop-seed":
        asyncio.run(loop_seed(sys.argv[2]))
        return
    elif cmd == "loop-compare":
        asyncio.run(loop_compare(sys.argv[2]))
    elif cmd == "py-tick":
        asyncio.run(py_tick(sys.argv[2]))
        return
    print(f"passes: {PASSES}")
    print(f"FAILS: {FAILS}")


if __name__ == "__main__":
    main()
