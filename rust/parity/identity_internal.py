"""internal.py section: /api/v1/internal/* (service-token only): notifications, mail, people, audit
append + retention + summary, authorization sweep, authz host-ids / resolve, command filters,
login-ACL check, PAT verify, user roles, settings for the gateway.

Both services share ONE database. Rows with no principal ("any user") are visible to both sides,
so each scenario deletes what it inserted before returning."""
import json, re, time, uuid
from datetime import datetime, timedelta, timezone
from identity_lib import pg, stub, mkuser, role_id, Norm, service_token, set_mail_settings, TAGRE

I = "/api/v1/internal"
NOW = lambda: datetime.now(timezone.utc)


def uid():
    return str(uuid.uuid4())


def go(h, side, n, method, path, **kw):
    return h.obs(side, side.req(method, path, **kw), n)


def srt(o, *keys):
    """Sort the list-valued keys of a response body (Python builds them from sets)."""
    b = o.get("body")
    if isinstance(b, dict):
        for k in keys:
            if isinstance(b.get(k), list):
                b[k] = sorted(b[k], key=lambda x: json.dumps(x, sort_keys=True))
    return o


def mkgroup(side, base, policies=None):
    gid = uid()
    pg("insert into za_user_groups (id, name, description, policies) values ($1,$2,'',$3::text::json)",
       gid, f"{base}-{side.tag}", json.dumps(policies) if policies is not None else None, write=True)
    return gid


def member(user_id, gid):
    pg("insert into za_user_group_members (user_id, group_id) values ($1,$2)", user_id, gid, write=True)


def mkauthz(side, name, **c):
    aid = uid()
    j = lambda k: json.dumps(c.get(k) or [])
    pg("""insert into za_authorizations (id, name, user_id, user_group_id, host_id, host_group_id, credential_id, actions,
          date_start, date_expired, enabled, user_ids, user_group_ids, host_ids, host_group_ids, credential_ids, status,
          host_tag_selectors)
          values ($1,$2,$3,$4,$5,$6,$7,$8::text::json,$9,$10,$11,$12::text::json,$13::text::json,$14::text::json,
                  $15::text::json,$16::text::json,$17,$18::text::json)""",
       aid, f"{name}-{side.tag}", c.get("user_id"), c.get("user_group_id"), c.get("host_id"), c.get("host_group_id"),
       c.get("credential_id"), j("actions"), c.get("date_start"), c.get("date_expired"), c.get("enabled", True),
       j("user_ids"), j("user_group_ids"), j("host_ids"), j("host_group_ids"), j("credential_ids"),
       c.get("status", "active"), json.dumps(c["tags"]) if "tags" in c else None, write=True)
    return aid


def cleanup(side):
    t = f"%-{side.tag}"
    for tbl in ("za_authorizations", "za_command_filters", "za_command_groups", "za_login_acls"):
        pg(f"delete from {tbl} where name like $1", t, write=True)
    pg("delete from za_host_group_viewers where created_by=$1", f"pt-{side.tag}", write=True)


def audit_rows(action, n):
    rows = pg("select user_id, username, action, resource_type, resource_id, details::text as details, ip_address, "
              "session_id, result, seq, prev_hash, entry_hash from za_audit_logs where action=$1 order by seq", action)
    out = []
    for r in rows:
        chained = bool(r["seq"] and re.fullmatch(r"[0-9a-f]{64}", r["entry_hash"] or "") and r["prev_hash"])
        out.append(n.o({k: (json.loads(v) if k == "details" else v) for k, v in r.items()
                        if k not in ("seq", "prev_hash", "entry_hash")}) | {"chained": chained})
    return out


def run(h):
    for side in (h.py, h.rs):
        cleanup(side)
    h.py.req("POST", f"{I}/authorizations/sweep-expired")  # leftovers of the cloned DB must not skew counts

    # ---------------------------------------------------------------- service-token gate on every route
    Z = "00000000-0000-0000-0000-000000000000"
    routes = [("POST", "/notifications/dispatch-alert", {"user_id": Z, "subject": "s", "body": "b"}),
              ("POST", "/mail/send", {"to": [], "subject": "s", "body": "b"}), ("POST", "/people/resolve", {}),
              ("GET", "/people/directory", None), ("POST", "/audit", {"action": "pt.gate"}),
              ("GET", "/audit/retention-status", None), ("GET", "/audit/daily-summary", None),
              ("POST", "/authorizations/sweep-expired", None), ("GET", f"/authz/host-ids?user_id={Z}", None),
              ("GET", f"/command-filters?user_id={Z}", None), ("GET", f"/login-acls/check?user_id={Z}", None),
              ("GET", f"/authz/resolve?user_id={Z}&host_id={Z}", None), ("POST", "/tokens/verify", {"token": "x"}),
              ("GET", f"/users/{Z}/roles", None), ("GET", "/settings/integration", None), ("GET", "/settings/platform", None),
              ("GET", "/settings/zabbix-module", None), ("GET", "/settings/mcp", None), ("GET", "/modules", None),
              ("GET", "/integration-state", None)]
    for m, p, body in routes:
        kw = {"json": body} if body is not None else {}
        h.same(f"gate no token {m} {p.split('?')[0]}", m, I + p, token=False, **kw)
        h.same(f"gate bad token {m} {p.split('?')[0]}", m, I + p, token="garbage", **kw)
        h.same(f"gate wrong audience {m} {p.split('?')[0]}", m, I + p, token=service_token(aud="inventory-service"), **kw)
        h.same(f"gate wrong method {m} {p.split('?')[0]}", "PATCH", I + p, json={})

    # ---------------------------------------------------------------- validation (422 shapes)
    bad = [("GET", "/authz/host-ids", None), ("GET", "/authz/host-ids?user_id=a&strict=maybe", None),
           ("GET", "/authz/host-ids?user_id=a&strict=1&include_view=yes", None),
           ("GET", "/authz/host-ids?user_id=a&include_view=2", None), ("GET", "/authz/resolve", None),
           ("GET", "/authz/resolve?user_id=a", None), ("GET", "/authz/resolve?host_id=a", None),
           ("GET", "/command-filters", None), ("GET", "/command-filters?host_id=x", None),
           ("GET", "/login-acls/check", None), ("GET", "/login-acls/check?ip=1.2.3.4", None),
           ("GET", "/audit/retention-status?days=abc", None), ("GET", "/audit/retention-status?days=1.5", None),
           ("GET", "/audit/retention-status?days=", None), ("GET", "/audit/retention-status?days=99999999999999999999", None),
           ("POST", "/audit", {}), ("POST", "/audit", {"action": 5}), ("POST", "/audit", {"action": "a", "details": []}),
           ("POST", "/audit", {"action": "a", "details": "x"}), ("POST", "/audit", {"action": "a", "user_id": 7}),
           ("POST", "/audit", {"action": "a", "username": None}), ("POST", "/audit", [1]),
           ("POST", "/people/resolve", {"user_ids": "x"}), ("POST", "/people/resolve", {"user_ids": [1]}),
           ("POST", "/people/resolve", {"group_ids": None}), ("POST", "/people/resolve", None),
           ("POST", "/mail/send", {}), ("POST", "/mail/send", {"to": "a@b.c", "subject": "s", "body": "b"}),
           ("POST", "/mail/send", {"to": [1], "subject": "s", "body": "b"}),
           ("POST", "/mail/send", {"to": [], "subject": "s", "body": "b", "html": 5}),
           ("POST", "/notifications/dispatch-alert", {}), ("POST", "/notifications/dispatch-alert", {"user_id": "u", "subject": 1, "body": "b"}),
           ("POST", "/tokens/verify", {}), ("POST", "/tokens/verify", {"token": None}), ("POST", "/tokens/verify", {"token": 5}),
           ("POST", "/tokens/verify", "sr_x")]
    for m, p, body in bad:
        kw = {"json": body} if body is not None else {}
        h.same(f"validation {m} {p} {json.dumps(body)[:40]}", m, I + p, **kw)

    # ---------------------------------------------------------------- people
    def people(side, n):
        t = side.tag; o = []
        a, _ = mkuser(side, "pt-ppl-a", email=f"a-{t}@parity.example")
        b, _ = mkuser(side, "pt-ppl-b")
        c, _ = mkuser(side, "pt-ppl-c", active=False, email=f"c-{t}@parity.example")
        d, _ = mkuser(side, "pt-ppl-D", email=f"d-{t}@parity.example")
        pg("update za_users set display_name='' where id=$1", b, write=True)
        g1, g2 = mkgroup(side, "pt-pplg1"), mkgroup(side, "pt-PPLG2")
        member(b, g1); member(c, g1); member(d, g2)
        for body in [{"user_ids": [a]}, {"user_ids": [a, a, c, "nope"]}, {"group_ids": [g1]}, {"group_ids": [g1, g2], "user_ids": [a]},
                     {}, {"user_ids": [], "group_ids": []}, {"group_ids": ["nope"]}, {"user_ids": [c]}, {"extra": 1, "user_ids": [b]}]:
            o.append(srt(go(h, side, n, "POST", f"{I}/people/resolve", json=body), "users"))
        r = side.req("GET", f"{I}/people/directory")
        j = r.json() or {}
        o.append([r.status, sorted(j)])
        o.append(n.o([u for u in j.get("users", []) if u["username"].endswith(f"-{t}") and "ppl" in u["username"]]))
        o.append(n.o([g for g in j.get("groups", []) if g["name"].endswith(f"-{t}") and "ppl" in g["name"].lower()]))
        names = [u["username"].lower() for u in j.get("users", [])]
        o.append(["users sorted", names == sorted(names), "groups sorted",
                  [g["name"].lower() for g in j.get("groups", [])] == sorted(g["name"].lower() for g in j.get("groups", []))])
        return o
    h.scenario("people resolve + directory", people)

    # ---------------------------------------------------------------- audit append (DB rows + chain)
    def audit(side, n):
        t = side.tag; o = []
        act = f"pt.internal.{t}"
        u, _ = mkuser(side, "pt-aud")
        bodies = [{"action": act}, {"action": act, "user_id": u, "username": f"pt-aud-{t}", "resource_type": "host", "resource_id": "h1",
                                    "details": {"b": 2, "a": [1, {"z": None, "y": "é☃"}], "f": 1.5, "n": -0.0, "big": 2**53 + 1},
                                    "ip_address": "10.9.8.7", "session_id": "sess-1", "result": "failure"},
                  {"action": act, "user_id": None, "session_id": None, "result": None, "details": {}},
                  {"action": act, "details": {"k": "x" * 5000, "é": "😀", "quote": "\"\\/", "ctl": "\u0001\n\t"}},
                  {"action": act, "result": "weird-result", "unknown_field": 1, "username": "   "},
                  {"action": act, "details": {"e": 1e20, "s": 1e-7, "i": 10**30, "t": True}}]
        for b in bodies:
            o.append(go(h, side, n, "POST", f"{I}/audit", json=b))
        o.append(go(h, side, n, "POST", f"{I}/audit", content=b'{"action":"' + act.encode() + b'","details":{"dup":1,"dup":2,"f":1.0}}',
                    headers={"content-type": "application/json"}))
        o.append(audit_rows(act, n))
        return o
    h.scenario("internal audit append", audit)
    for side in (h.py, h.rs):
        r = side.req("GET", "/api/v1/audit/verify", user=Z, role="admin")
        h.check(f"audit chain with rows appended by both sides verifies on {side.name}",
                r.status == 200 and (r.json() or {}).get("ok") is True, r.text[:300])

    # ---------------------------------------------------------------- retention-status / daily-summary
    def retention(side, n):
        o = []
        for q in ["?days=36500", "?days=0", "", "?days=-5", "?days=007", "?days=+3", "?days=1&days=36500"]:
            before = pg("select count(*) c from za_audit_logs")[0]["c"]
            r = side.req("GET", f"{I}/audit/retention-status{q}")
            j = r.json() or {}
            c = j.get("rows_past_retention")
            o.append([q, r.status, j.get("retention_days"), sorted(j),
                      "zero" if c == 0 else ("all" if isinstance(c, int) and c >= before else "some")])
        act = f"pt.sum.{side.tag}"
        for _ in range(3):
            side.req("POST", f"{I}/audit", json={"action": act})
        r = side.req("GET", f"{I}/audit/daily-summary")
        j = r.json() or {}
        ba = j.get("by_action") or {}
        since = datetime.fromisoformat(j["since"])
        vals = list(ba.values())
        o.append([r.status, list(j), ba.get(act), j.get("total") == sum(vals), vals == sorted(vals, reverse=True),
                  abs((NOW() - since).total_seconds() - 86400) < 30, since.utcoffset() == timedelta(0),
                  re.sub(r"\d", "0", j["since"])])
        return o
    h.scenario("audit retention-status + daily-summary", retention)

    # ---------------------------------------------------------------- sweep-expired
    def sweep(side, n):
        o = []
        past, fut = NOW() - timedelta(hours=1), NOW() + timedelta(hours=1)
        ids = [mkauthz(side, "pt-sw-past", date_expired=past, user_ids=["u"]),
               mkauthz(side, "pt-sw-past2", date_expired=NOW() - timedelta(days=400), user_ids=["u"], status="pending_approval"),
               mkauthz(side, "pt-sw-future", date_expired=fut, user_ids=["u"]),
               mkauthz(side, "pt-sw-none", user_ids=["u"]),
               mkauthz(side, "pt-sw-disabled", date_expired=past, enabled=False, user_ids=["u"], status="rejected")]
        o.append(go(h, side, n, "POST", f"{I}/authorizations/sweep-expired"))
        o.append(go(h, side, n, "POST", f"{I}/authorizations/sweep-expired"))
        o.append(n.o([[r["name"], r["enabled"], r["status"]] for r in
                      pg("select name, enabled, status from za_authorizations where id = any($1::text[]) order by name", ids)]))
        rows = pg("select user_id, username, action, resource_type, resource_id, details::text d, result, ip_address from za_audit_logs "
                  "where action='authorization.auto_expired' and resource_id = any($1::text[])", ids)
        o.append([json.dumps(n.o({**r, "d": json.loads(r["d"])}), sort_keys=True) for r in sorted(rows, key=lambda r: r["d"])])   # sweep order = heap order
        cleanup(side)
        return o
    h.scenario("authorizations sweep-expired", sweep)

    # ---------------------------------------------------------------- authz host-ids
    def host_ids(side, n):
        t = side.tag; o = []
        u, _ = mkuser(side, "pt-hid-u"); adm, _ = mkuser(side, "pt-hid-adm", roles=("admin",))
        sup, _ = mkuser(side, "pt-hid-sup", roles=("superadmin",)); lone, _ = mkuser(side, "pt-hid-lone")
        g = mkgroup(side, "pt-hidg"); member(u, g)
        gadm = mkgroup(side, "pt-hidgadm"); viaG, _ = mkuser(side, "pt-hid-viag"); member(viaG, gadm)
        pg("insert into za_group_roles (group_id, role_id) values ($1,$2)", gadm, role_id("admin"), write=True)
        past, fut = NOW() - timedelta(hours=1), NOW() + timedelta(hours=1)
        mkauthz(side, "pt-h1", user_id=u, host_id="h-direct")
        mkauthz(side, "pt-h2", user_ids=[u, "x"], host_ids=["h-list1", "h-list2"], host_id="h-list1")
        mkauthz(side, "pt-h3", user_group_id=g, host_group_id="g~h-grp1~h-grp2")
        mkauthz(side, "pt-h4", user_group_ids=[g], host_group_ids=["g~h-grp3", "plain-group"], tags=["env=h-tag1~h-tag2", "", "os=h-tag3"])
        mkauthz(side, "pt-h5", user_id=u, host_id="h-notyet", date_start=fut)
        mkauthz(side, "pt-h6", user_id=u, host_id="h-expired", date_expired=past)
        mkauthz(side, "pt-h7", user_id=u, host_id="h-disabled", enabled=False)
        mkauthz(side, "pt-h8", user_id=u, host_id="h-window", date_start=past, date_expired=fut)
        mkauthz(side, "pt-h9", user_id=lone, host_id="h-other"); mkauthz(side, "pt-h9b", user_ids=["someone-else"], host_id="h-other2")
        mkauthz(side, "pt-h10", user_id=adm, host_id="h-adm")
        mkauthz(side, "pt-h11", user_id=u, host_group_id="g~fail~h-never")
        vw = lambda **c: pg("insert into za_host_group_viewers (id, host_group_id, user_id, user_group_id, created_by, tag_selector) "
                            "values ($1,$2,$3,$4,$5,$6)", uid(), c.get("hg"), c.get("u"), c.get("ug"), f"pt-{t}", c.get("tag"), write=True)
        vw(hg="g~h-view1~h-direct", u=u); vw(hg="g~h-view2", ug=g); vw(tag="team=h-view3~h-tag1", u=u); vw(tag="team=h-view4", ug=g)
        vw(hg="g~h-view-other", u=sup); vw(hg="g~h-admview", u=adm)
        K = ("host_ids", "host_group_ids", "view_host_ids", "host_tag_selectors")
        for who, name in [(u, "user"), (adm, "admin"), (sup, "superadmin"), (lone, "lone"), (viaG, "group-admin"), ("nobody", "unknown"), ("", "empty")]:
            for q in ["", "&strict=true", "&include_view=true", "&strict=true&include_view=true", "&strict=0&include_view=1",
                      "&strict=on&include_view=off", "&strict=False&include_view=TRUE", "&strict=yes"]:
                r = side.req("GET", f"{I}/authz/host-ids?user_id={who}{q}")
                ob = srt(h.obs(side, r, n), *K)
                ob["keys"] = list(r.json() or {}) if isinstance(r.json(), dict) else None
                o.append([name, q, ob])
        stub()
        side.req("GET", f"{I}/authz/host-ids?user_id={u}&include_view=true")
        o.append(sorted([c["method"], TAGRE[t].sub("@", c["path"]), c["has_service_token"]] for c in stub()))
        cleanup(side)
        return o
    h.scenario("authz host-ids", host_ids)

    # ---------------------------------------------------------------- authz resolve
    def resolve(side, n):
        t = side.tag; o = []
        u, _ = mkuser(side, "pt-res-u"); g = mkgroup(side, "pt-resg"); member(u, g)
        past, soon, later = NOW() - timedelta(hours=1), NOW() + timedelta(hours=2), NOW() + timedelta(days=2)
        def ask(host, cred=None, user=u):
            q = f"?user_id={user}&host_id={host}" + (f"&credential_id={cred}" if cred is not None else "")
            r = side.req("GET", f"{I}/authz/resolve{q}")
            ob = h.obs(side, r, n)
            ob["keys"] = list(r.json() or {}) if isinstance(r.json(), dict) else None
            return [host, cred, ob]
        o.append(ask("h-none")); o.append(ask("h-none", "c1")); o.append(ask("h0", user="nobody"))
        # rank 0 vs 1 vs 2 vs 3; union of actions at the best rank only
        mkauthz(side, "pt-r-a", user_id=u, host_id="h0", credential_id="c1", actions=["ssh", "sftp"])
        mkauthz(side, "pt-r-b", user_ids=[u], host_ids=["h0"], credential_ids=["c2", "c3"], actions=["rdp", "ssh"])
        mkauthz(side, "pt-r-c", user_id=u, host_id="h0", actions=["everything"])
        mkauthz(side, "pt-r-d", user_group_id=g, host_group_id="g~h0~h1", credential_id="c9", actions=["groupact"])
        for c in (None, "c1", "c2", "c9", "", "nope"):
            o.append(ask("h0", c))
        o.append(ask("h1")); o.append(ask("h1", "c9")); o.append(ask("h1", "c1"))
        # direct without credential (rank 1) beats group with credential (rank 2)
        mkauthz(side, "pt-r-e", user_id=u, host_id="h2", actions=[])
        mkauthz(side, "pt-r-f", user_group_ids=[g], host_group_ids=["g~h2"], credential_ids=["c5"], actions=["ssh"])
        o.append(ask("h2")); o.append(ask("h2", "c5"))
        # group / tag without credential (rank 3), tag selector with credential (rank 2)
        mkauthz(side, "pt-r-g", user_id=u, host_group_id="g~h3", actions=["a1"])
        mkauthz(side, "pt-r-h", user_id=u, tags=["env=h3~h4"], actions=["a2", "a1"])
        o.append(ask("h3")); o.append(ask("h4"))
        mkauthz(side, "pt-r-i", user_id=u, tags=["os=h4"], credential_id="c7", actions=["ssh"], date_expired=soon)
        o.append(ask("h4")); o.append(ask("h4", "c7")); o.append(ask("h4", "c8"))
        # inventory failure: group / tag grants stop applying
        mkauthz(side, "pt-r-j", user_id=u, host_group_id="g~fail~h5", credential_id="c1")
        mkauthz(side, "pt-r-k", user_id=u, tags=["k=fail~h6"], credential_id="c1")
        o.append(ask("h5", "c1")); o.append(ask("h6", "c1"))
        # date windows + access_until
        mkauthz(side, "pt-r-l", user_id=u, host_id="h7", credential_id="c1", actions=["ssh"], date_expired=soon)
        mkauthz(side, "pt-r-m", user_id=u, host_id="h7", credential_id="c1", actions=["ssh"], date_expired=later)
        mkauthz(side, "pt-r-n", user_id=u, host_id="h7", credential_id="c1", date_expired=past)
        mkauthz(side, "pt-r-o", user_id=u, host_id="h7", credential_id="c1", date_start=later)
        mkauthz(side, "pt-r-p", user_id=u, host_id="h7", credential_id="c1", enabled=False)
        o.append(ask("h7")); o.append(ask("h7", "c1")); o.append(ask("h7", "c2"))
        r = side.req("GET", f"{I}/authz/resolve?user_id={u}&host_id=h7&credential_id=c1").json() or {}
        row = pg("select date_expired from za_authorizations where name=$1", f"pt-r-m-{t}")[0]["date_expired"]
        o.append(["access_until is the later end, exact text", r.get("access_until") == row.astimezone(timezone.utc).isoformat()])
        # permanent broader rule shadowed by a narrower one that ends; sftp-only peers; empty actions
        mkauthz(side, "pt-r-q", user_group_id=g, host_group_id="g~h8", credential_id="c1", actions=["ssh"])
        mkauthz(side, "pt-r-r", user_id=u, host_id="h8", credential_id="c2", actions=["ssh"], date_expired=soon)
        o.append(ask("h8", "c2")); o.append(ask("h8", "c1"))
        mkauthz(side, "pt-r-s", user_id=u, host_id="h9", credential_id="c1", actions=["sftp"])
        o.append(ask("h9", "c1"))
        mkauthz(side, "pt-r-t", user_id=u, host_id="h10", credential_id="c1", actions=[], date_expired=soon)
        mkauthz(side, "pt-r-u", user_id=u, host_id="h10", credential_ids=["c1"], actions=["ssh"])
        o.append(ask("h10", "c1"))
        cleanup(side)
        return o
    h.scenario("authz resolve", resolve)

    # ---------------------------------------------------------------- command filters
    def cmdf(side, n):
        t = side.tag; o = []
        u, _ = mkuser(side, "pt-cf-u"); g = mkgroup(side, "pt-cfg"); member(u, g); other, _ = mkuser(side, "pt-cf-other")
        cg = lambda name, patterns, mt="regex": (lambda i: (pg(
            "insert into za_command_groups (id, name, description, patterns, match_type) values ($1,$2,'',$3::text::json,$4)",
            i, f"{name}-{t}", json.dumps(patterns), mt, write=True), i)[1])(uid())
        def cf(name, group, prio, action="deny", **c):
            pg("insert into za_command_filters (id, name, command_group_id, user_id, user_group_id, host_id, host_group_id, action, priority, enabled) "
               "values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", uid(), f"{name}-{t}", group, c.get("u"), c.get("ug"), c.get("h"), c.get("hg"),
               action, prio, c.get("enabled", True), write=True)
        g1, g2 = cg("pt-cg1", ["^rm ", "shutdown"]), cg("pt-cg2", ["ls", "é"], "exact")
        def ask(user=u, host=None):
            q = f"?user_id={user}" + (f"&host_id={host}" if host is not None else "")
            ob = go(h, side, n, "GET", f"{I}/command-filters{q}")
            if isinstance(ob["body"], dict):
                ob["body"]["filters"] = [f for f in ob["body"].get("filters", []) if f["name"].startswith("pt-")]
            return [host, ob]
        o.append(ask())
        cf("pt-f-user", g1, 90, u=u); cf("pt-f-group", g2, 80, "allow", ug=g); cf("pt-f-any", g1, 70, "confirm")
        cf("pt-f-other", g1, 60, u=other); cf("pt-f-off", g1, 55, u=u, enabled=False)
        cf("pt-f-host", g2, 50, u=u, h="hostA"); cf("pt-f-hg", g1, 40, u=u, hg="g~hostA~hostB")
        cf("pt-f-hgfail-deny", g1, 30, "deny", u=u, hg="g~fail"); cf("pt-f-hgfail-allow", g1, 29, "allow", u=u, hg="g~fail~x")
        cf("pt-f-hgfail-confirm", g1, 28, "confirm", u=u, hg="g~fail~y")
        cf("pt-f-both", g2, 10, u=u, h="hostA", hg="g~hostC")
        for host in (None, "hostA", "hostB", "hostC", ""):
            o.append(ask(host=host))
        o.append(ask(user="nobody")); o.append(ask(user="nobody", host="hostA"))
        cf("pt-f-dd-host", g1, 95, "default_deny", u=u, h="hostB")
        for host in (None, "hostA", "hostB"):
            o.append(ask(host=host))
        cf("pt-f-dd-failgroup", g1, 5, "default_deny", u=u, hg="g~fail~z")
        o.append(ask(host="hostA"))
        cleanup(side)
        return o
    h.scenario("internal command-filters", cmdf)

    # ---------------------------------------------------------------- login ACL check
    def acls(side, n):
        t = side.tag; o = []
        u, _ = mkuser(side, "pt-acl-u"); g = mkgroup(side, "pt-aclg"); member(u, g); other, _ = mkuser(side, "pt-acl-other")
        def acl(name, prio, action="deny", **c):
            pg("insert into za_login_acls (id, name, user_id, user_group_id, ip_cidr, time_start, time_end, days_of_week, action, priority, enabled) "
               "values ($1,$2,$3,$4,$5,$6,$7,$8::text::json,$9,$10,$11)", uid(), f"{name}-{t}", c.get("u"), c.get("ug"), c.get("cidr"),
               c.get("ts"), c.get("te"), json.dumps(c.get("days", [0, 1, 2, 3, 4, 5, 6])), action, prio, c.get("enabled", True), write=True)
        def ask(q, user=u):
            return [q, go(h, side, n, "GET", f"{I}/login-acls/check?user_id={user}{q}")]
        MON = "2026-01-05"  # a Monday
        o.append(ask(""))
        acl("pt-a-cidr", 90, cidr="10.1.0.0/16", u=u)
        for ip in ["10.1.2.3", "10.2.2.3", "", "not-an-ip", "::1", "10.1.2.3%20", "010.1.2.3", "10.1.2", "::ffff:10.1.2.3"]:
            o.append(ask(f"&ip={ip}"))
        cleanup(side)
        acl("pt-a-hostbits", 90, cidr="10.1.2.3/16", u=u); o.append(ask("&ip=10.1.9.9")); cleanup(side)
        acl("pt-a-badcidr", 90, cidr="nonsense", u=u); acl("pt-a-after", 10, "allow", u=u)
        o.append(ask("&ip=10.1.9.9")); o.append(ask("")); cleanup(side)
        acl("pt-a-v6", 90, cidr="2001:db8::/32", ug=g)
        for ip in ["2001:db8::1", "2001:db9::1", "10.0.0.1", "2001:DB8:0:0::5"]:
            o.append(ask(f"&ip={ip}"))
        cleanup(side)
        acl("pt-a-single", 90, cidr="192.168.5.7", u=u); o.append(ask("&ip=192.168.5.7")); o.append(ask("&ip=192.168.5.8")); cleanup(side)
        # time window + every accepted spelling of now_iso (two instants: a parse that falls back to "now" answers both the same)
        acl("pt-a-time", 90, ts="10:00", te="11:00", u=u); acl("pt-a-fallback", 1, "allow")
        fmts = ["{d}T{t}:00", "{d}T{t}:00%2B00:00", "{d}T{t}:00Z", "{d}%20{t}:00", "{d}T{t}", "{d}T{t}:00.123456", "{d}T{t}:00%2B05:30",
                "{d}T{t}:00-08:00", "{c}T{u}00", "{d}t{t}:00", "{d}T{t}:00.5", "{d}T{t}:00,5", "{d}T{t}:00%2B0000", "{d}T{t}:00%2B00",
                "{d}T{t}:00 ", "{d}T{t}:00%2B05:30:15", "{d}_{t}:00", "{d}T{t}:00z", "2026-W02-1T{t}:00", "{d}T{t}:00.1234567", "{d}T{t}:60"]
        for f in fmts:
            two = [f.format(d=MON, t=tt, c=MON.replace("-", ""), u=tt.replace(":", "")) for tt in ("10:30", "23:30")]
            o.append([f, [go(h, side, n, "GET", f"{I}/login-acls/check?user_id={u}&now_iso={x}") for x in two]])
        for x in ["2026-01-05", "20260105", "garbage", "2026-13-01T10:30:00", "2026-01-05T25:00:00", "10:30", "1767609000", " "]:
            r = side.req("GET", f"{I}/login-acls/check?user_id={u}&now_iso={x}")
            o.append([x, r.status, sorted(r.json() or {})])
        for x in ["10:00", "11:00", "09:59", "11:01"]:
            o.append(ask(f"&now_iso={MON}T{x}:59"))
        cleanup(side)
        acl("pt-a-days", 90, days=[0, 2], u=u); acl("pt-a-fallback", 1, "allow")
        for d in ("05", "06", "07", "11"):
            o.append(ask(f"&now_iso=2026-01-{d}T12:00:00"))
        o.append(ask("&now_iso=2026-01-06T00:30:00%2B05:30"))  # weekday of the given wall clock, not of UTC
        cleanup(side)
        acl("pt-a-nodays", 90, days=[], u=u); acl("pt-a-fallback", 1, "allow"); o.append(ask(f"&now_iso={MON}T12:00:00")); cleanup(side)
        acl("pt-a-7days-dup", 90, days=[0, 0, 0, 0, 0, 0, 0], u=u); o.append(ask("&now_iso=2026-01-06T12:00:00")); cleanup(side)
        acl("pt-a-halfwindow", 90, ts="10:00", u=u); o.append(ask(f"&now_iso={MON}T23:00:00")); cleanup(side)
        # priority, principals, disabled
        acl("pt-a-low", 10, "deny", u=u); acl("pt-a-high", 20, "allow", ug=g); acl("pt-a-top-off", 99, "deny", u=u, enabled=False)
        acl("pt-a-other", 98, "deny", u=other); o.append(ask("")); o.append(ask("", user="nobody")); cleanup(side)
        acl("pt-a-any", 10, "deny"); o.append(ask("", user="nobody")); o.append(ask("&ip=1.2.3.4")); cleanup(side)
        acl("pt-a-odd-action", 10, "block", u=u); o.append(ask("")); cleanup(side)
        return o
    h.scenario("login-acls check", acls)

    # ---------------------------------------------------------------- PAT verify (tokens minted by either side verify on both)
    minted = {}
    def pat(side, n):
        t = side.tag; o = []
        u, name = mkuser(side, "pt-pat-u", roles=("operator",) if role_id("operator") else ("user",))
        nor, _ = mkuser(side, "pt-pat-norole", roles=())
        adm, _ = mkuser(side, "pt-pat-adm", roles=("user", "admin"))
        scopes = _scopes(side)
        mk = lambda who, nm, **kw: side.req("POST", "/api/v1/api-tokens", user=who, role="user", name="x",
                                            json={"name": f"{nm}-{t}", "scopes": scopes[:2], **kw}).json()
        t1, t2, t3 = mk(u, "pt-t1"), mk(nor, "pt-t2"), mk(adm, "pt-t3")
        texp = mk(u, "pt-texp", expires_at=(NOW() + timedelta(days=1)).isoformat())
        trev = mk(u, "pt-trev")
        minted[t] = t1["token"]
        ver = lambda tok: go(h, side, n, "POST", f"{I}/tokens/verify", json={"token": tok})
        o += [ver(t1["token"]), ver(t2["token"]), ver(t3["token"]), ver(texp["token"])]
        row = pg("select last_used_at, token_prefix, token_hash from za_api_tokens where id=$1", t1["id"])[0]
        o.append(["last_used set", row["last_used_at"] is not None and abs((NOW() - row["last_used_at"]).total_seconds()) < 60,
                  row["token_prefix"] == t1["token"][:9], len(t1["token"]), row["token_hash"].rsplit("$", 2)[0], [len(x) for x in row["token_hash"].rsplit("$", 2)[1:]]])
        o += [ver("nope"), ver(""), ver("sr_"), ver("sr_short"), ver(t1["token"][:9] + "A" * (len(t1["token"]) - 9)),
              ver(t1["token"] + "x"), ver(" " + t1["token"]), ver(t1["token"].upper()), ver("SR_" + t1["token"][3:])]
        pg("update za_api_tokens set expires_at=now() - interval '1 minute' where id=$1", texp["id"], write=True)
        o.append(ver(texp["token"]))
        o.append(go(h, side, n, "DELETE", f"/api/v1/api-tokens/{trev['id']}", user=u, role="user"))
        o.append(ver(trev["token"]))
        before = pg("select last_used_at from za_api_tokens where id=$1", trev["id"])[0]["last_used_at"]
        o.append(["revoked token not touched", before is None])
        pg("update za_users set is_active=false where id=$1", adm, write=True)
        o.append(ver(t3["token"]))
        o.append(["inactive user's token still stamped", pg("select last_used_at from za_api_tokens where id=$1", t3["id"])[0]["last_used_at"] is not None])
        pg("delete from za_users where id=$1", nor, write=True)
        o.append(ver(t2["token"]))
        # L-2: a token is held to its owner's login IP restrictions
        vip = lambda tok, ip=...: go(h, side, n, "POST", f"{I}/tokens/verify", json={"token": tok, **({} if ip is ... else {"client_ip": ip})})
        o += [["no restriction: any address"], vip(t1["token"]), vip(t1["token"], "203.0.113.9"), vip(t1["token"], ""), vip(t1["token"], None), vip(t1["token"], "nonsense")]
        pg("update za_users set ip_restriction_enabled=true, allowed_ips=$2::json where id=$1", u, json.dumps(["10.9.0.0/16", "192.0.2.7"]), write=True)
        o += [["restricted owner"], vip(t1["token"], "10.9.4.4"), vip(t1["token"], "192.0.2.7"), vip(t1["token"], "10.8.4.4"), vip(t1["token"], "203.0.113.9"),
              vip(t1["token"]), vip(t1["token"], ""), vip(t1["token"], None), vip(t1["token"], "nonsense"), vip(t1["token"], " 10.9.4.4")]
        o += [["bad client_ip types"], vip(t1["token"], 5), vip(t1["token"], ["10.9.4.4"]), vip(t1["token"], {"a": 1})]
        pg("update za_users set ip_restriction_enabled=false where id=$1", u, write=True)
        o += [["restriction switched off"], vip(t1["token"], "203.0.113.9")]
        return o
    h.scenario("tokens verify", pat)
    for a, b in ((h.py, "rs"), (h.rs, "py")):
        r = a.req("POST", f"{I}/tokens/verify", json={"token": minted.get(b, "")})
        j = r.json() or {}
        h.check(f"PAT minted by {b} verifies on {a.name}", r.status == 200 and j.get("valid") is True and j.get("username") == f"pt-pat-u-{b}", r.text[:300])

    # ---------------------------------------------------------------- user roles
    def uroles(side, n):
        o = []
        a, _ = mkuser(side, "pt-ur-a", roles=("user", "admin")); b, _ = mkuser(side, "pt-ur-b", roles=())
        c, _ = mkuser(side, "pt-ur-c", roles=("superadmin",), active=False)
        g = mkgroup(side, "pt-urg"); member(b, g); member(a, g)
        pg("insert into za_group_roles (group_id, role_id) values ($1,$2)", g, role_id("superadmin"), write=True)
        for x in (a, b, c, "nobody", "%20", Z):
            ob = go(h, side, n, "GET", f"{I}/users/{x}/roles")
            if isinstance(ob["body"], dict) and isinstance(ob["body"].get("roles"), list):
                ob["roles_sorted"] = sorted(ob["body"].pop("roles"))
            o.append(ob)
        return o
    h.scenario("internal user roles", uroles)

    # ---------------------------------------------------------------- settings for the gateway
    keys = pg("select key, value::text v from za_settings")
    try:
        for label, mut in [("as cloned", None), ("no rows", "delete"), ("non-object rows", '"str"'), ("partial rows", '{"zabbix_api_url":"http://z","rate_limit_per_minute":7,"enabled":true,"junk":1}'),
                           ("array rows", "[1]"), ("null rows", "null")]:
            if mut == "delete":
                pg("delete from za_settings", write=True)
            elif mut:
                for k in ("integration", "platform", "zabbix_module", "mcp"):
                    pg("insert into za_settings (key, value) values ($1,$2::text::json) on conflict (key) do update set value=excluded.value", k, mut, write=True)
            for p in ("integration", "platform", "zabbix-module", "mcp"):
                h.same(f"internal settings {p} ({label})", "GET", f"{I}/settings/{p}")
    finally:
        pg("delete from za_settings", write=True)
        for r in keys:
            pg("insert into za_settings (key, value) values ($1,$2::text::json)", r["key"], r["v"], write=True)

    # ---------------------------------------------------------------- dispatch-alert + mail/send (SMTP sink)
    def mail(side, n):
        t = side.tag; o = []
        set_mail_settings()
        httpx_mail = lambda: sorted(json.dumps(_mnorm(m, side)) for m in stub("/_mail"))
        stub("/_mail")
        u, _ = mkuser(side, "pt-ml-u"); lone, _ = mkuser(side, "pt-ml-lone")
        g1 = mkgroup(side, "pt-mlg1", {"notifications_enabled": True}); g2 = mkgroup(side, "pt-mlg2", {"notifications_enabled": True})
        g3 = mkgroup(side, "pt-mlg3", {"notifications_enabled": False}); g4 = mkgroup(side, "pt-mlg4", None)
        for g in (g1, g2, g3, g4):
            member(u, g)
        nc = lambda g, sev, emails: pg("insert into za_group_notify_config (group_id, emails, min_severity) values ($1,$2::text::json,$3)",
                                       g, json.dumps(emails), sev, write=True)
        nc(g1, "info", [f"g1a-{t}@parity.example", f"shared-{t}@parity.example"]); nc(g2, "critical", [f"g2-{t}@parity.example", f"shared-{t}@parity.example"])
        nc(g3, "info", [f"g3-{t}@parity.example"]); nc(g4, "info", [f"g4-{t}@parity.example"])
        for sev in ("info", "medium", "critical", "bogus", ""):
            o.append(go(h, side, n, "POST", f"{I}/notifications/dispatch-alert", json={"user_id": u, "severity": sev, "subject": f"Alert {sev} é", "body": "line1\nline2 ünï\n.\n..dot"}))
            o.append(httpx_mail())
        o.append(go(h, side, n, "POST", f"{I}/notifications/dispatch-alert", json={"user_id": u, "subject": "default sev", "body": "b"}))
        o.append(httpx_mail())
        o.append(go(h, side, n, "POST", f"{I}/notifications/dispatch-alert", json={"user_id": lone, "severity": "critical", "subject": "s", "body": "b"}))
        o.append(go(h, side, n, "POST", f"{I}/notifications/dispatch-alert", json={"user_id": "nobody", "severity": "critical", "subject": "s", "body": "b"}))
        o.append(httpx_mail())
        A, B = f"a-{t}@parity.example", f"b-{t}@parity.example"
        sends = [{"to": [A], "subject": "plain", "body": "hello"}, {"to": [A, B, A, f" {B} ", "", "no-at", "x@y\nz", None] if False else [A, B, A, f" {B} ", "", "no-at", "x@y\nz"], "subject": "dedupe", "body": "b"},
                 {"to": [A], "subject": "html", "body": "text part", "html": "<b>html é</b>"},
                 {"to": [A], "subject": "reply", "body": "b", "reply_to": f"r-{t}@parity.example"},
                 {"to": [A], "subject": "S" * 400, "body": "long subject"}, {"to": [A], "subject": "ünïcödé subject ☃", "body": "ünï ☃ body"},
                 {"to": [], "subject": "none", "body": "b"}, {"to": ["no-at", ""], "subject": "none valid", "body": "b"},
                 {"to": [A], "subject": "html+reply", "body": "b", "html": "<p>x</p>", "reply_to": f"r-{t}@parity.example"},
                 {"to": [A], "subject": "", "body": ""}, {"to": [A], "subject": "long line", "body": "w" * 1200 + "\r\nnext"}]
        for b in sends:
            o.append(srt(go(h, side, n, "POST", f"{I}/mail/send", json=b), ))
            o.append(httpx_mail())
        pg("update za_mail_settings set enabled=false where id=1", write=True)
        o.append(go(h, side, n, "POST", f"{I}/mail/send", json={"to": [A, B], "subject": "off", "body": "b"}))
        o.append(go(h, side, n, "POST", f"{I}/notifications/dispatch-alert", json={"user_id": u, "severity": "critical", "subject": "s", "body": "b"}))
        pg("update za_mail_settings set enabled=true, provider='' where id=1", write=True)
        o.append(go(h, side, n, "POST", f"{I}/mail/send", json={"to": [A], "subject": "noprov", "body": "b"}))
        pg("update za_mail_settings set provider='smtp', smtp_port=1 where id=1", write=True)  # nothing listens: every send fails
        o.append(go(h, side, n, "POST", f"{I}/mail/send", json={"to": [A, B], "subject": "down", "body": "b"}))
        o.append(go(h, side, n, "POST", f"{I}/notifications/dispatch-alert", json={"user_id": u, "severity": "critical", "subject": "s", "body": "b"}))
        o.append(httpx_mail())
        set_mail_settings()
        return o
    h.scenario("dispatch-alert + mail/send", mail)
    for side in (h.py, h.rs):
        cleanup(side)


def _scopes(side):
    cat = (side.req("GET", "/api/v1/api-tokens/scopes", user="u", role="user").json() or {}).get("catalog") or []
    out = []
    for c in cat:
        if isinstance(c, dict):
            out.append(c.get("scope") or c.get("id") or c.get("name"))
        else:
            out.append(c)
    return [s for s in out if s]


def _mnorm(m, side):
    from identity_lib import TAGRE
    d = TAGRE[side.tag].sub("@", m["data"])
    d = re.sub(r"(?im)^(Date|Message-ID):.*\r?\n", "", d)
    d = re.sub(r"={5,}\d+==", "==BOUNDARY==", d)
    return [m["from"], [TAGRE[side.tag].sub("@", x) for x in m["to"]], d]
