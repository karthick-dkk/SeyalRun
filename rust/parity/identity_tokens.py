"""tokens.py + audit.py section: /api-tokens (list, scopes, create, revoke) and /audit (logs, verify).
PAT verification itself (/internal/tokens/verify, cross-side) is in the internal section."""
import json, re, uuid
from datetime import datetime, timedelta, timezone
from identity_lib import pg, mkuser, audit_mark, audit_since, service_token

V = "/api/v1"
Z = "00000000-0000-0000-0000-000000000000"
NOW = lambda: datetime.now(timezone.utc)


def go(h, side, n, method, path, **kw):
    return h.obs(side, side.req(method, path, **kw), n)


def tok_obs(h, side, n, r):
    """A token response with the random prefix masked (and checked against the raw token)."""
    ob = h.obs(side, r, n)
    j = r.json()
    for row, raw in ([(ob["body"], j)] if isinstance(j, dict) else list(zip(ob["body"], j)) if isinstance(j, list) else []):
        if isinstance(raw, dict) and "token_prefix" in raw:
            p = raw["token_prefix"]
            row["token_prefix"] = ["sr_" == p[:3], len(p), ("token" not in raw) or raw["token"].startswith(p)]
            if "token" in raw:
                row["token"] = [len(raw["token"]), bool(re.fullmatch(r"sr_[A-Za-z0-9_-]{43}", raw["token"]))]
    return ob


_now = datetime.now(timezone.utc)
SOON = (_now + timedelta(days=30)).strftime("%Y-%m-%d")       # inside the 90-day maximum
SOON_TS = int((_now + timedelta(days=30)).timestamp())
LATE = (_now + timedelta(days=92)).strftime("%Y-%m-%d")       # just past it
LATE_TS = int((_now + timedelta(days=92)).timestamp())
EDGE = (_now + timedelta(days=89)).strftime("%Y-%m-%d")       # just inside


def run(h):
    ids = {}
    for side in (h.py, h.rs):
        ids[side.name] = {"u": mkuser(side, "pt-tk-u")[0], "o": mkuser(side, "pt-tk-o")[0], "adm": mkuser(side, "pt-tk-adm", roles=("admin",))[0]}

    # ---------------------------------------------------------------- gates
    routes = [("GET", "/api-tokens", None), ("GET", "/api-tokens/scopes", None), ("POST", "/api-tokens", {"name": "x"}),
              ("DELETE", f"/api-tokens/{Z}", None), ("DELETE", "/api-tokens/scopes", None), ("PUT", "/api-tokens", {}), ("GET", f"/api-tokens/{Z}", None),
              ("GET", "/audit/logs", None), ("GET", "/audit/verify", None), ("POST", "/audit/logs", {}), ("GET", "/audit", None)]
    for m, p, body in routes:
        kw = {"json": body} if body is not None else {}
        h.same(f"gate no token {m} {p}", m, V + p, token=False, user=Z, role="superadmin", **kw)
        h.same(f"gate bad audience {m} {p}", m, V + p, token=service_token(aud="x"), user=Z, role="superadmin", **kw)
        h.same(f"gate no identity {m} {p}", m, V + p, **kw)
        h.same(f"gate forged plain headers {m} {p}", m, V + p, headers={"X-User-Id": Z, "X-User-Role": "superadmin"}, **kw)
        for role in ("user", "support", "admin", "superadmin"):
            def fn(side, n, m=m, p=p, kw=kw, role=role):
                o = go(h, side, n, m, V + p, user=ids[side.name]["o"], role=role, **kw)
                if isinstance(o["body"], list):
                    o["body"] = "<list>"
                return [o]
            h.scenario(f"gate as {role} {m} {p}", fn)

    # ---------------------------------------------------------------- validation
    for body in ({}, {"name": 1}, {"name": "x", "scopes": "inventory:read"}, {"name": "x", "scopes": [1]}, {"name": "x", "scopes": None},
                 {"name": "x", "expires_at": "never"}, {"name": "x", "expires_at": 5.5}, {"name": None}, [], None,
                 {"name": "x", "scopes": ["inventory:read"], "expires_at": "2030-02-30T00:00:00Z"}):
        h.same(f"validation POST /api-tokens {json.dumps(body)[:60]}", "POST", f"{V}/api-tokens", user=Z, role="user", **({"json": body} if body is not None else {}))

    # ---------------------------------------------------------------- scopes catalog
    h.same("scopes catalog", "GET", f"{V}/api-tokens/scopes", user=Z, role="user")

    # ---------------------------------------------------------------- create / list / revoke
    def tokens(side, n):
        t = side.tag; o = []; mark = audit_mark()
        U = {"user": ids[side.name]["u"], "role": "user", "name": f"pt-tk-u-{t}"}
        O = {"user": ids[side.name]["o"], "role": "user"}
        P = f"{V}/api-tokens"
        mk = lambda body, who=U: side.req("POST", P, json=body, **who)
        o.append(tok_obs(h, side, n, side.req("GET", P, **U)))
        for body in [{"name": f"pt-t-{t}"}, {"name": f"pt-t-{t}", "scopes": []}, {"name": f"pt-t-{t}", "scopes": ["read"]}, {"name": f"pt-t-{t}", "scopes": ["write"]},
                     {"name": f"pt-t-{t}", "scopes": ["inventory:read", "credentials:read", "admin:users", "zzz", "aaa:bbb"]},
                     {"name": f"pt-t-{t}", "scopes": ["Inventory:Read"]}, {"name": f"pt-t-{t}", "scopes": [""]}, {"name": f"pt-t-{t}", "scopes": [" inventory:read"]},
                     {"name": f"pt-t-{t}", "scopes": ["*"]}, {"name": f"pt-t-{t}", "scopes": ["inventory:*"]}]:
            o.append(tok_obs(h, side, n, mk(body)))
        cat = side.req("GET", f"{P}/scopes", **U).json()["catalog"]
        names = [c.get("scope") or c.get("id") or c.get("name") if isinstance(c, dict) else c for c in cat]
        made = []
        for body in [{"name": f"pt-t1-{t}", "scopes": names[:1]}, {"name": f"pt-t2-{t}", "scopes": names, "expires_at": f"{SOON}T03:04:05Z"},
                     {"name": f"pt-t3-{t}", "scopes": [names[0], names[0]], "expires_at": f"{SOON}T03:04:05.123456+05:30"},
                     {"name": f"pt-t4-{t}", "scopes": names[-1:], "expires_at": f"{SOON}T03:04:05"},
                     {"name": f"pt-t5-{t}", "scopes": names[:2], "expires_at": "2001-01-01T00:00:00Z"},
                     {"name": "", "scopes": names[:1]}, {"name": f"pt-t1-{t}", "scopes": names[:1], "expires_at": None, "token": "sr_mine", "id": "x", "user_id": "x"},
                     {"name": "é☃ " + "n" * 300 + f"-{t}", "scopes": names[:1]}, {"name": f"pt-t9-{t}", "scopes": names[:1], "expires_at": SOON},
                     {"name": f"pt-t10-{t}", "scopes": names[:1], "expires_at": SOON_TS},
                     # L-2: a token lives at most PAT_MAX_LIFETIME_DAYS (90): later is refused, none given means the maximum
                     {"name": f"pt-t11-{t}", "scopes": names[:1], "expires_at": "2099-01-02T03:04:05Z"},
                     {"name": f"pt-t12-{t}", "scopes": names[:1], "expires_at": f"{LATE}T00:00:00Z"},
                     {"name": f"pt-t13-{t}", "scopes": names[:1], "expires_at": f"{LATE}T00:00:00"},
                     {"name": f"pt-t14-{t}", "scopes": names[:1], "expires_at": LATE_TS},
                     {"name": f"pt-t15-{t}", "scopes": names[:1], "expires_at": f"{EDGE}T00:00:00Z"}]:
            r = mk(body); o.append(tok_obs(h, side, n, r))
            if r.status == 201:
                made.append(r.json())
        o.append(["all prefixes and tokens distinct", len({m["token"] for m in made}) == len(made)])
        rows = pg("select name, token_prefix, token_hash, scopes::text s, expires_at, last_used_at, revoked_at, user_id from za_api_tokens where user_id=$1 order by created_at", U["user"])
        o.append(n.o([[r["name"], r["token_hash"].rsplit("$", 2)[0], [len(x) for x in r["token_hash"].rsplit("$", 2)[1:]], json.loads(r["s"]),
                       r["expires_at"].isoformat() if r["expires_at"] else None, r["last_used_at"], r["revoked_at"]] for r in rows]))
        # the stored hash is the peppered token: the Python verifier accepts what either side stored
        from app.security import verify_pat
        o.append(["python verify_pat accepts every stored hash", all(verify_pat(m["token"], pg("select token_hash from za_api_tokens where id=$1", m["id"])[0]["token_hash"]) for m in made)])
        aware = lambda d: d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        days = lambda m: round((aware(datetime.fromisoformat(m["expires_at"].replace("Z", "+00:00"))) - datetime.now(timezone.utc)).total_seconds() / 86400) if m.get("expires_at") else None
        o.append(["lifetimes in days (none given -> 90)", [[m["name"].replace(t, "@"), days(m), m.get("non_expiring")] for m in made]])
        # a token from before the limit: still listed, and reported as non-expiring
        pg("update za_api_tokens set expires_at=null where id=$1", made[0]["id"], write=True)
        old = [r for r in side.req("GET", P, **U).json() if r["id"] == made[0]["id"]]
        o.append(["legacy token without expiry", [[r["expires_at"], r["non_expiring"]] for r in old]])
        o.append(go(h, side, n, "POST", f"{V}/internal/tokens/verify", json={"token": made[0]["token"]}))
        lst = lambda who: (lambda ob: (ob.update(body=sorted(ob["body"], key=lambda r: r["name"])) if isinstance(ob["body"], list) else None, ob)[1])(tok_obs(h, side, n, _by_age(side.req("GET", P, **who))))
        def _by_age(r):   # the list has no ORDER BY (heap order): put it in creation order before ids are numbered
            j = r.json()
            if isinstance(j, list):
                r.text = json.dumps(sorted(j, key=lambda x: (x.get("created_at") or "", x.get("name") or "")))
            return r
        o.append(lst(U)); o.append(lst(O))
        other = mk({"name": f"pt-other-{t}", "scopes": names[:1]}, O).json()
        o.append(go(h, side, n, "DELETE", f"{P}/{other['id']}", **U))            # someone else's token: not found
        o.append(go(h, side, n, "DELETE", f"{P}/nope", **U))
        o.append(go(h, side, n, "DELETE", f"{P}/{made[0]['id']}", **U))
        first = pg("select revoked_at from za_api_tokens where id=$1", made[0]["id"])[0]["revoked_at"]
        o.append(go(h, side, n, "DELETE", f"{P}/{made[0]['id']}", **{**U, "name": ""}))   # revoking again answers 204 and re-stamps
        again = pg("select revoked_at from za_api_tokens where id=$1", made[0]["id"])[0]["revoked_at"]
        o.append(["revoked", first is not None, again >= first])
        o.append(go(h, side, n, "POST", f"{V}/internal/tokens/verify", json={"token": made[0]["token"]}))
        o.append(go(h, side, n, "POST", f"{V}/internal/tokens/verify", json={"token": made[1]["token"]}))
        o.append(go(h, side, n, "POST", f"{V}/internal/tokens/verify", json={"token": made[4]["token"]}))   # created already expired
        o.append(lst(U))
        o.append(audit_since(mark, n))
        return o
    h.scenario("api tokens create / list / revoke", tokens)

    # ---------------------------------------------------------------- audit logs: filters, paging, shapes
    def logs(side, n):
        t = side.tag; o = []
        A = {"user": ids[side.name]["adm"], "role": "admin"}
        base = f"pt.alog.{t}."
        entries = [("a.one", "success", {"k": 1}), ("a.two", "failure", {}), ("b.one", None, {"nested": {"x": [1, 2]}}), ("a.three", "success", {"é": "☃"}),
                   ("a%x", "success", {}), ("a_y", "failure", {}), ("aZy", "success", {}), ("A.UPPER", "success", {})]
        for i, (act, res, det) in enumerate(entries):
            side.req("POST", f"{V}/internal/audit", json={"action": base + act, "username": f"pt-alog-{t}", "user_id": ids[side.name]["u"], "resource_type": "thing",
                                                            "resource_id": f"r{i}", "details": det, "ip_address": "10.5.5.5", "session_id": f"s{i}", "result": res})
        for i in range(3):
            side.req("POST", f"{V}/internal/audit", json={"action": f"mcp.pt-{t}.tool{i}", "result": "success" if i else "failure"})
        def q(params, who=A, keep=None):
            r = side.req("GET", f"{V}/audit/logs", params=params, **who)
            ob = h.obs(side, r, n)
            if isinstance(ob["body"], list):
                raw = r.json()
                ob["body"] = [x for x, y in zip(ob["body"], raw) if keep is None or keep(y)]
                ob["count"] = len(raw)
                ob["keys"] = sorted({k for y in raw for k in y}) if raw else None
            for x in (ob["body"] if isinstance(ob["body"], list) else []):
                x["seq"] = isinstance(x.get("seq"), int)
            return [n.o(params), ob]
        own = lambda y: (y.get("action") or "").startswith((base, f"mcp.pt-{t}."))
        o += [q({"action": base}), q({"action": base + "a."}), q({"action": base + "a.", "result": "success"}), q({"action": base, "result": "failure"}),
              q({"action": base, "result": "nope"}), q({"action": base, "result": ""}), q({"action": base, "limit": 2}), q({"action": base, "limit": 2, "offset": 2}),
              q({"action": base, "limit": 1000, "offset": 6}), q({"action": base, "offset": 100}), q({"action": base, "limit": 0}),
              q({"action": base + "a%"}), q({"action": base + "a_"}), q({"action": base + "A"}), q({"action": base + "a\\"}), q({"action": ""}, keep=lambda y: False),
              q({"source": "mcp", "action": f"mcp.pt-{t}."}), q({"source": "mcp", "action": base}), q({"source": "mcp", "action": f"mcp.pt-{t}.", "result": "failure"}),
              # several prefixes in one `action` (any of them); empty parts are skipped
              q({"action": f"{base}a.one,{base}b."}), q({"action": f"{base}b.,,{base}a.t,"}), q({"action": f"{base}a.one,{base}a.one"}),
              q({"action": f"{base}a.,{base}b.", "result": "success"}), q({"action": f"{base}zz,{base}a_"}), q({"action": f"{base}a.,{base}b.", "limit": 2, "offset": 1}),
              q({"action": f"{base}b., {base}a.one"}), q({"action": ","}, keep=lambda y: False), q({"source": "mcp", "action": f"{base}a.,mcp.pt-{t}.tool1"}),
              q({"source": "nope"}), q({"source": ""}), q({"source": "MCP"}), q({"limit": 1001}), q({"limit": "abc"}), q({"limit": -1}), q({"offset": -1}),
              q({"offset": "x"}), q({"limit": "1.0"}), q({"limit": ""}), q({"limit": 5, "unknown": "x"}, keep=lambda y: False),
              q({"action": base}, {"user": ids[side.name]["u"], "role": "user"}), q({"action": base}, {"user": ids[side.name]["u"], "role": "support"}),
              q({"action": base}, {"user": "", "role": "admin"}), q({"action": base}, {"user": ids[side.name]["u"], "role": "superadmin"})]
        r = side.req("GET", f"{V}/audit/logs", params={"source": "mcp", "limit": 1000}, **A)
        o.append(["source=mcp returns only mcp.* rows", r.status, all(x["action"].startswith("mcp.") for x in r.json())])
        r = side.req("GET", f"{V}/audit/logs", **A); j = r.json()
        o.append(["default page", r.status, len(j) == min(100, pg("select count(*) c from za_audit_logs")[0]["c"]),
                  [x["created_at"] for x in j] == sorted((x["created_at"] for x in j), reverse=True)])
        return o
    h.scenario("audit logs filters + paging", logs)

    # ---------------------------------------------------------------- audit verify: intact, then each kind of tampering
    A = {"user": Z, "role": "admin"}
    h.same("audit verify (intact)", "GET", f"{V}/audit/verify", **A)
    row = pg("select id, seq, details::text d, prev_hash, entry_hash, username, result, session_id from za_audit_logs where action like 'pt.alog.py.%' order by seq limit 1")[0]
    tamper = [("details altered", "update za_audit_logs set details='{\"k\": 2}'::json where id=$1"),
              ("username altered", "update za_audit_logs set username='mallory' where id=$1"),
              ("result altered", "update za_audit_logs set result='failure' where id=$1"),
              ("session altered", "update za_audit_logs set session_id='other' where id=$1"),
              ("entry_hash altered", "update za_audit_logs set entry_hash=repeat('0',64) where id=$1"),
              ("prev_hash altered", "update za_audit_logs set prev_hash=repeat('0',64) where id=$1"),
              ("timestamp altered", "update za_audit_logs set created_at=created_at + interval '1 second' where id=$1"),
              ("row unchained", "update za_audit_logs set seq=null where id=$1")]
    TRG = "alter table za_audit_logs {} trigger za_audit_logs_no_modify"   # the table is append-only: a tamperer has to switch that off too
    for label, sql in tamper:
        saved = pg("select details::text d, username, result, session_id, entry_hash, prev_hash, created_at, seq from za_audit_logs where id=$1", row["id"])[0]
        try:
            pg(TRG.format("disable"), write=True)
            pg(sql, row["id"], write=True)
            pg(TRG.format("enable"), write=True)
            outs = h.same(f"audit verify ({label})", "GET", f"{V}/audit/verify", **A)
            h.check(f"audit verify ({label}) is reported broken by both", all(o["body"].get("ok") is False for o in outs), str(outs)[:300])
        finally:
            pg(TRG.format("disable"), write=True)
            pg("update za_audit_logs set details=$2::text::json, username=$3, result=$4, session_id=$5, entry_hash=$6, prev_hash=$7, created_at=$8, seq=$9 where id=$1",
               row["id"], saved["d"], saved["username"], saved["result"], saved["session_id"], saved["entry_hash"], saved["prev_hash"], saved["created_at"], saved["seq"], write=True)
            pg(TRG.format("enable"), write=True)
    outs = h.same("audit verify (restored)", "GET", f"{V}/audit/verify", **A)
    h.check("audit verify (restored) is intact on both", all(o["body"].get("ok") is True for o in outs), str(outs)[:300])
