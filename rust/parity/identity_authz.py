"""Authorization-family section: /authorizations (+ approval lifecycle and e-mail links),
/authorizations/host-group-viewers, /auth/access-requests, /command-groups, /command-filters,
/login-acls, /access-reviews.

Lists are global (both services share one database), so observations keep only the rows whose name
carries this side's tag, and each scenario removes what it created."""
import email, json, re, uuid
from datetime import datetime, timedelta, timezone
from identity_lib import pg, stub, mkuser, role_id, service_token, set_mail_settings, audit_mark, audit_since, mail_view, TAGRE

V = "/api/v1"
Z = "00000000-0000-0000-0000-000000000000"
NOW = lambda: datetime.now(timezone.utc)
uid = lambda: str(uuid.uuid4())


def go(h, side, n, method, path, **kw):
    return h.obs(side, side.req(method, path, **kw), n)


def race(side, calls):
    """Fire [(method, path, req kwargs)] at the same moment, one thread (and connection) each; responses in order."""
    import threading
    gate = threading.Barrier(len(calls)); out = [None] * len(calls)
    def one(i, method, path, kw):
        gate.wait(timeout=30)
        out[i] = side.req(method, path, **kw)
    ths = [threading.Thread(target=one, args=(i, *c)) for i, c in enumerate(calls)]
    for th in ths:
        th.start()
    for th in ths:
        th.join(120)
    return out


def mine(o, side, key="name"):
    """Keep only this side's rows of a list response."""
    if isinstance(o.get("body"), list):
        o["body"] = sorted((r for r in o["body"] if isinstance(r, dict) and "-@" in str(r.get(key) or "")),
                           key=lambda r: json.dumps(r, sort_keys=True))
    return o


def cleanup(side):
    t = f"%-{side.tag}%"
    pg("delete from za_authz_approval_tokens where authorization_id in (select id from za_authorizations where name like $1)", t, write=True)
    pg("delete from za_access_review_items where authorization_name like $1 or campaign_id in (select id from za_access_review_campaigns where name like $1)", t, write=True)
    for tbl in ("za_access_review_campaigns", "za_authorizations", "za_command_filters", "za_command_groups", "za_login_acls"):
        pg(f"delete from {tbl} where name like $1", t, write=True)
    pg("delete from za_host_group_viewers where created_by in (select id from za_users where username like $1) or created_by like $1", t, write=True)


class Actors:
    """usr / adm / adm2 / sup / sprt users of one side and the request kwargs to act as them."""

    def __init__(self, side, key):
        self.side = side
        t = side.tag
        mk = lambda nm, roles, mail=True: mkuser(side, f"pt-{key}-{nm}", roles=roles, email=f"{key}-{nm}-{t}@parity.example" if mail else "")[0]
        self.id = {"usr": mk("usr", ("user",)), "adm": mk("adm", ("admin",)), "adm2": mk("adm2", ("admin",)),
                   "sup": mk("sup", ("superadmin",)), "sprt": mk("sprt", ("support",)), "usr2": mk("usr2", ("user",), False)}
        self.key = key
        self.grp = {}
        for g in ("g1", "g9"):   # principals must exist: user_id / user_group_id are foreign keys
            self.grp[g] = str(uuid.uuid4())
            pg("insert into za_user_groups (id,name,description,policies,created_at) values ($1,$2,'','{}'::json,now())", self.grp[g], f"pt-{key}-{g}-{t}", write=True)

    def __call__(self, who, role=None, real=None, kiosk=None, name=True):
        """kwargs for side.req: identity `who` with gateway role `role` (default: its own)."""
        own = {"usr": "user", "usr2": "user", "adm": "admin", "adm2": "admin", "sup": "superadmin", "sprt": "support"}[who]
        extra = {}
        if real is not None:
            extra["X-User-Real-Role"] = real
        if kiosk is not None:
            extra["X-Kiosk-Host-Id"] = kiosk
        return {"user": self.id[who], "role": role or own, "name": f"pt-{self.key}-{who}-{self.side.tag}" if name else "", "extra_id": extra}

    def off(self):
        pg("update za_users set is_active=false where id = any($1::text[])", list(self.id.values()), write=True)


def authz_row(aid, n):
    r = pg("select name, user_id, user_group_id, host_id, host_group_id, credential_id, actions::text a, enabled, user_ids::text ui, "
           "user_group_ids::text ugi, host_ids::text hi, host_group_ids::text hgi, credential_ids::text ci, status, requested_by, approved_by, "
           "approved_at is not null as has_approved_at, request_kind, reason, request_duration_minutes, host_tag_selectors::text ts, "
           "date_start, date_expired, created_at from za_authorizations where id=$1", aid)
    if not r:
        return None
    r = r[0]
    for k in ("a", "ui", "ugi", "hi", "hgi", "ci", "ts"):
        r[k] = json.loads(r[k]) if r[k] is not None else None
    ds, de, ca = r.pop("date_start"), r.pop("date_expired"), r.pop("created_at")
    r["window_minutes"] = round((de - ds).total_seconds() / 60) if ds and de else None
    r["expires_in_days"] = round((de - NOW()).total_seconds() / 86400) if de else None
    r["start_is_now"] = abs((ds - NOW()).total_seconds()) < 120 if ds else None
    return n.o(r)


def run(h):
    for side in (h.py, h.rs):
        cleanup(side)
    saved = pg("select value::text v from za_settings where key='platform'")
    set_platform = lambda extra: pg("insert into za_settings (key, value) values ('platform', $1::text::json) on conflict (key) do update set value=excluded.value",
                                    json.dumps({**(json.loads(saved[0]["v"]) if saved else {}), **extra}), write=True)
    try:
        _run(h, set_platform)
    finally:
        if saved:
            pg("update za_settings set value=$1::text::json where key='platform'", saved[0]["v"], write=True)
        else:
            pg("delete from za_settings where key='platform'", write=True)
        for side in (h.py, h.rs):
            cleanup(side)


def _run(h, set_platform):
    acts = {}
    for side in (h.py, h.rs):
        acts[side.name] = Actors(side, "mx")

    # ---------------------------------------------------------------- auth matrix over every route
    AZ = {"name": "pt-mx-{tag}", "user_ids": ["u"], "host_ids": ["h"]}
    routes = [("GET", "/auth/access-requests", None), ("GET", "/auth/access-requests/options?host_id=nohost-1", None),
              ("POST", "/auth/access-requests", {"host_id": "nohost-1", "credential_id": "c", "duration": "1h", "reason": "because"}),
              ("POST", f"/auth/access-requests/{Z}/cancel", None),
              ("GET", "/authorizations/host-group-viewers", None), ("POST", "/authorizations/host-group-viewers", {}),
              ("DELETE", f"/authorizations/host-group-viewers/{Z}", None),
              ("GET", "/authorizations", None), ("GET", "/authorizations/email-action?token=x", None),
              ("POST", "/authorizations/email-action?token=x", None), ("GET", "/authorizations/email-action", None),
              ("POST", "/authorizations/email-action", None), ("POST", "/authorizations", {"name": "x"}),
              ("PUT", f"/authorizations/{Z}", AZ), ("POST", f"/authorizations/{Z}/approve", None),
              ("POST", f"/authorizations/{Z}/reject", None), ("DELETE", f"/authorizations/{Z}", None),
              ("GET", "/command-groups", None), ("POST", "/command-groups", {}), ("PUT", f"/command-groups/{Z}", {"name": "x"}),
              ("DELETE", f"/command-groups/{Z}", None), ("GET", "/command-filters", None), ("POST", "/command-filters", {"name": "x", "command_group_id": Z}),
              ("PUT", f"/command-filters/{Z}", {"name": "x", "command_group_id": Z}), ("DELETE", f"/command-filters/{Z}", None),
              ("GET", "/login-acls", None), ("POST", "/login-acls", {"name": "x"}), ("PUT", f"/login-acls/{Z}", {"name": "x"}),
              ("DELETE", f"/login-acls/{Z}", None), ("GET", "/access-reviews", None), ("POST", "/access-reviews", {}),
              ("GET", f"/access-reviews/{Z}/items", None), ("POST", f"/access-reviews/{Z}/items/{Z}/decide", {"decision": "keep"}),
              ("POST", f"/access-reviews/{Z}/complete", None),
              # Starlette first-match: static names reaching the {id} handlers, trailing slash
              ("PUT", "/authorizations/email-action", AZ), ("DELETE", "/authorizations/email-action", None),
              ("DELETE", "/authorizations/host-group-viewers", None), ("PUT", "/authorizations/host-group-viewers", AZ),
              ("POST", "/authorizations/host-group-viewers/approve", None), ("POST", "/auth/access-requests/options/cancel", None),
              ("GET", "/authorizations/", None), ("GET", f"/access-reviews/{Z}", None), ("PATCH", "/login-acls", {})]
    idents = [("none", None), ("no token", "notoken"), ("user", ("usr", None, None)), ("admin", ("adm", None, None)),
              ("superadmin", ("sup", None, None)), ("support vouched to admin", ("sprt", "admin", "support")),
              ("admin real-role user", ("adm", "admin", "user")), ("user real-role admin", ("usr", "user", "admin")),
              ("support", ("sprt", None, None))]
    for m, p, body in routes:
        for label, ident in idents:
            def fn(side, n, m=m, p=p, body=body, ident=ident):
                kw = {"json": json.loads(json.dumps(body).replace("{tag}", side.tag))} if body is not None else {}
                if ident == "notoken":
                    kw["token"] = False
                elif ident:
                    kw.update(acts[side.name](ident[0], ident[1], ident[2]))
                o = go(h, side, n, m, V + p, **kw)
                o["h"].pop("location", None)
                if isinstance(o["body"], list):
                    o["body"] = "<list>"
                return [o]
            h.scenario(f"matrix {m} {p.replace(Z, '<id>')} as {label}", fn)

    # ---------------------------------------------------------------- body validation (422 shapes), as admin
    bad = [("POST", "/authorizations", b) for b in ({}, {"name": 5}, {"name": "x", "user_ids": "u"}, {"name": "x", "user_ids": [1]},
                                                    {"name": "x", "actions": None}, {"name": "x", "date_start": "tomorrow"},
                                                    {"name": "x", "date_expired": 12}, {"name": "x", "host_tag_selectors": 5},
                                                    {"name": "x", "user_id": 7}, [], "str", {"name": None})]
    bad += [("PUT", f"/authorizations/{Z}", b) for b in ({}, {"name": "x", "host_ids": {}}, None)]
    bad += [("POST", "/command-groups", b) for b in ({}, {"name": 1}, {"name": "x", "patterns": "p"}, {"name": "x", "patterns": [1]}, {"name": "x", "match_type": None}, {"name": "x", "description": None})]
    bad += [("POST", "/command-filters", b) for b in ({}, {"name": "x"}, {"name": "x", "command_group_id": 5}, {"name": "x", "command_group_id": "g", "priority": "high"},
                                                      {"name": "x", "command_group_id": "g", "priority": 1.5}, {"name": "x", "command_group_id": "g", "enabled": "maybe"},
                                                      {"name": "x", "command_group_id": "g", "action": None})]
    bad += [("POST", "/login-acls", b) for b in ({}, {"name": "x", "days_of_week": "all"}, {"name": "x", "days_of_week": ["mon"]}, {"name": "x", "days_of_week": [1.5]},
                                                 {"name": "x", "priority": None}, {"name": "x", "ip_cidr": 5}, {"name": "x", "enabled": 2})]
    bad += [("POST", "/access-reviews", b) for b in ({}, {"name": 1}, {"name": "x", "due_date": "soon"}, {"name": "x", "due_date": 5})]
    bad += [("POST", f"/access-reviews/{Z}/items/{Z}/decide", b) for b in ({}, {"decision": 1}, {"decision": None}, None)]
    bad += [("POST", "/authorizations/host-group-viewers", b) for b in (
        {"host_group_id": "g" * 37, "user_ids": ["u"]}, {"tag_selector": "t" * 2001, "user_ids": ["u"]}, {"user_ids": ["u"] * 501, "host_group_id": "g"},
        {"user_ids": "u"}, {"user_group_ids": [1]}, {"host_group_id": 5}, None)]
    bad += [("POST", "/auth/access-requests", b) for b in (
        {}, {"host_id": "", "credential_id": "c", "duration": "1h", "reason": "because"}, {"host_id": "h" * 37, "credential_id": "c", "duration": "1h", "reason": "because"},
        {"host_id": "h", "credential_id": "", "duration": "1h", "reason": "because"}, {"host_id": "h", "credential_id": "c", "duration": "2h", "reason": "because"},
        {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "ab"}, {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "x" * 1001},
        {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "bad\u0000char"}, {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "bidi‮evil"},
        {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "zero​width"}, {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "sep line"},
        {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "\n".join("l" * 3 for _ in range(21))},
        {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "  a \t "}, {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": 5},
        {"host_id": "h", "credential_id": "c", "duration": 60, "reason": "because"}, {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "privuse"},
        {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "unassigned͸x"}, {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "esc\u001b[31m"},
        {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "nel\u0085x"}, {"host_id": "h", "credential_id": "c", "duration": "1h", "reason": "soft­hyphen"})]
    bad += [("GET", "/auth/access-requests/options", None), ("GET", "/auth/access-requests/options?host_id=", None),
            ("GET", "/auth/access-requests/options?host_id=" + "h" * 37, None), ("GET", "/authorizations/host-group-viewers?tags=maybe", None),
            ("GET", "/authorizations/host-group-viewers?host_group_id=" + "g" * 37, None)]
    for m, p, body in bad:
        def fn(side, n, m=m, p=p, body=body):
            kw = {"json": body} if body is not None else {}
            return [go(h, side, n, m, V + p, **kw, **acts[side.name]("adm", real="admin"))]
        h.scenario(f"validation {m} {p.replace(Z, '<id>')[:60]} {json.dumps(body)[:50]}", fn)

    # ---------------------------------------------------------------- command groups + filters
    def commands(side, n):
        _A = acts[side.name]; U1, U2, U9, G1, G9 = _A.id["usr"], _A.id["usr2"], _A.id["adm2"], _A.grp["g1"], _A.grp["g9"]
        t = side.tag; o = []; A = acts[side.name]; mark = audit_mark()
        adm, usr = A("adm"), A("usr")
        r = side.req("POST", f"{V}/command-groups", json={"name": f"pt-cg-{t}", "description": "d é", "patterns": ["^rm -rf", "é☃", ""], "match_type": "glob", "extra": 1}, **adm)
        o.append(h.obs(side, r, n)); gid = (r.json() or {}).get("id")
        o.append(go(h, side, n, "POST", f"{V}/command-groups", json={"name": f"pt-cg-{t}"}, **adm))
        r2 = side.req("POST", f"{V}/command-groups", json={"name": f"pt-cg2-{t}"}, **adm); o.append(h.obs(side, r2, n)); gid2 = (r2.json() or {}).get("id")
        o.append(go(h, side, n, "POST", f"{V}/command-groups", json={"name": ""}, **adm))
        pg("delete from za_command_groups where name=''", write=True)
        o.append(mine(go(h, side, n, "GET", f"{V}/command-groups", **usr), side))
        o.append(go(h, side, n, "PUT", f"{V}/command-groups/{gid}", json={"name": f"pt-cg-renamed-{t}"}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/command-groups/{gid}", json={"name": f"pt-cg2-{t}", "patterns": ["x"]}, **adm))  # duplicate name on update is not checked
        o.append(go(h, side, n, "PUT", f"{V}/command-groups/{gid}", json={"name": f"pt-cg-{t}", "patterns": ["a"], "description": "new", "match_type": "regex"}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/command-groups/nope", json={"name": "x"}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/command-groups/{gid}", json={"name": "x"}, **usr))
        # filters
        o.append(go(h, side, n, "POST", f"{V}/command-filters", json={"name": f"pt-f-{t}", "command_group_id": "nope"}, **adm))
        r = side.req("POST", f"{V}/command-filters", json={"name": f"pt-f-{t}", "command_group_id": gid}, **adm); o.append(h.obs(side, r, n)); fid = (r.json() or {}).get("id")
        r = side.req("POST", f"{V}/command-filters", json={"name": f"pt-f2-{t}", "command_group_id": gid2, "user_id": U1, "user_group_id": G1, "host_id": "h1", "host_group_id": "hg1",
                                                             "action": "weird", "priority": -5, "enabled": False}, **A("adm", name=False)); o.append(h.obs(side, r, n))
        o.append(go(h, side, n, "POST", f"{V}/command-filters", json={"name": f"pt-f3-{t}", "command_group_id": gid, "priority": "7", "enabled": "yes"}, **adm))
        o.append(mine(go(h, side, n, "GET", f"{V}/command-filters", **usr), side))
        o.append(go(h, side, n, "PUT", f"{V}/command-filters/{fid}", json={"name": f"pt-f-upd-{t}", "command_group_id": "does-not-exist", "action": "allow", "priority": 2**31 - 1}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/command-filters/{fid}", json={"name": f"pt-f-upd-{t}", "command_group_id": gid, "priority": 2**31}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/command-filters/nope", json={"name": "x", "command_group_id": gid}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/command-filters/{fid}", json={"name": f"pt-f-ok-{t}", "command_group_id": gid, "user_id": U1, "user_group_id": G1, "host_id": "h7",
                                                                             "host_group_id": "hg7", "action": "deny", "priority": 5, "enabled": False}, **adm))
        o.append(n.o(pg("select name, command_group_id, user_id, user_group_id, host_id, host_group_id, action, priority, enabled from za_command_filters where id=$1", fid)))
        r = side.req("POST", f"{V}/command-filters", json={"name": f"pt-f-del-{t}", "command_group_id": gid}, **adm); o.append(h.obs(side, r, n))
        o.append(go(h, side, n, "DELETE", f"{V}/command-filters/{(r.json() or {}).get('id')}", **adm))
        o.append(pg("select count(*) c from za_command_filters where name=$1", f"pt-f-del-{t}"))
        o.append(go(h, side, n, "DELETE", f"{V}/command-groups/{gid}", **adm))  # group in use by a filter
        o.append(go(h, side, n, "DELETE", f"{V}/command-filters/{fid}", **adm))
        o.append(go(h, side, n, "DELETE", f"{V}/command-filters/{fid}", **adm))
        o.append(go(h, side, n, "DELETE", f"{V}/command-groups/{gid2}", **adm))
        o.append(go(h, side, n, "DELETE", f"{V}/command-groups/{gid2}", **adm))
        o.append(mine(go(h, side, n, "GET", f"{V}/command-filters", **usr), side))
        o.append(mine(go(h, side, n, "GET", f"{V}/command-groups", **usr), side))
        o.append(audit_since(mark, n))
        cleanup(side)
        return o
    h.scenario("command groups + filters CRUD", commands)

    # ---------------------------------------------------------------- login ACLs
    def acls(side, n):
        _A = acts[side.name]; U1, U2, U9, G1, G9 = _A.id["usr"], _A.id["usr2"], _A.id["adm2"], _A.grp["g1"], _A.grp["g9"]
        t = side.tag; o = []; A = acts[side.name]; mark = audit_mark(); adm, usr = A("adm"), A("usr")
        o.append(go(h, side, n, "POST", f"{V}/login-acls", json={"name": f"pt-acl-{t}"}, **adm))
        o.append(go(h, side, n, "POST", f"{V}/login-acls", json={"name": f"pt-acl-{t}", "user_id": "", "user_group_id": ""}, **adm))
        r = side.req("POST", f"{V}/login-acls", json={"name": f"pt-acl-{t}", "user_id": U1}, **adm); o.append(h.obs(side, r, n)); aid = (r.json() or {}).get("id")
        o.append(go(h, side, n, "POST", f"{V}/login-acls", json={"name": f"pt-acl2-{t}", "user_group_id": G1, "ip_cidr": "not-a-cidr", "time_start": "25:99", "time_end": "",
                                                                    "days_of_week": [6, 6, 9, -1], "action": "deny", "priority": 0, "enabled": False}, **A("adm", name=False)))
        o.append(go(h, side, n, "POST", f"{V}/login-acls", json={"name": f"pt-acl3-{t}", "user_id": U1, "days_of_week": []}, **adm))
        o.append(go(h, side, n, "POST", f"{V}/login-acls", json={"name": f"pt-acl4-{t}", "user_id": U1, "days_of_week": ["1", 2.0, True]}, **adm))
        o.append(mine(go(h, side, n, "GET", f"{V}/login-acls", **usr), side))
        o.append(go(h, side, n, "PUT", f"{V}/login-acls/{aid}", json={"name": f"pt-acl-upd-{t}"}, **adm))  # no principal: allowed on update
        o.append(go(h, side, n, "PUT", f"{V}/login-acls/{aid}", json={"name": f"pt-acl-upd-{t}", "user_id": U2, "ip_cidr": "10.0.0.0/8", "time_start": "08:00", "time_end": "18:00",
                                                                        "days_of_week": [0, 1], "action": "deny", "priority": 99}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/login-acls/nope", json={"name": "x"}, **adm))
        o.append(go(h, side, n, "PUT", f"{V}/login-acls/{aid}", json={"name": "x"}, **usr))
        o.append(go(h, side, n, "DELETE", f"{V}/login-acls/{aid}", **usr))
        o.append(go(h, side, n, "DELETE", f"{V}/login-acls/{aid}", **adm))
        o.append(go(h, side, n, "DELETE", f"{V}/login-acls/{aid}", **adm))
        o.append(mine(go(h, side, n, "GET", f"{V}/login-acls", **usr), side))
        o.append(audit_since(mark, n))
        cleanup(side)
        return o
    h.scenario("login ACL CRUD", acls)

    # ---------------------------------------------------------------- authorizations: create / update / approve / reject / delete
    def authz(side, n):
        _A = acts[side.name]; U1, U2, U9, G1, G9 = _A.id["usr"], _A.id["usr2"], _A.id["adm2"], _A.grp["g1"], _A.grp["g9"]
        t = side.tag; o = []; A = acts[side.name]; mark = audit_mark()
        adm, adm2, sup, sprt = A("adm", real="admin"), A("adm2", real="admin"), A("sup", real="superadmin"), A("sprt", "admin", "support")
        P = f"{V}/authorizations"
        def create(body, who, label):
            r = side.req("POST", P, json=body, **who)
            j = r.json() if isinstance(r.json(), dict) else {}
            o.append([label, h.obs(side, r, n), authz_row(j.get("id"), n) if j.get("id") else None])
            return j.get("id")
        base = {"name": f"pt-az-{t}", "user_ids": [U1], "host_ids": ["h1"]}
        for label, body in [("no principal", {"name": f"pt-az-{t}", "host_ids": ["h"]}), ("no scope", {"name": f"pt-az-{t}", "user_ids": [U1]}),
                            ("empty strings", {"name": f"pt-az-{t}", "user_id": "", "user_ids": [""], "host_id": "", "host_ids": []}),
                            ("bad selector", {**base, "host_ids": [], "host_tag_selectors": ["no-equals"]}),
                            ("bad selector 2", {**base, "host_tag_selectors": ["a=b,,c=d"]}), ("bad selector 3", {**base, "host_tag_selectors": ["=v"]}),
                            ("bad selector 4", {**base, "host_tag_selectors": ["K=" + "v" * 300]}), ("blank selector", {**base, "host_ids": [], "host_tag_selectors": ["  "]}),
                            ("null selectors", {**base, "host_tag_selectors": None})]:
            create(body, adm, label)
        a1 = create(base, adm, "admin: active at once")
        create({**base, "name": f"pt-az-sup-{t}"}, sup, "superadmin: active at once")
        create({"name": f"pt-az-merge-{t}", "user_id": U9, "user_ids": [U1, U9, U1], "user_group_id": G9, "user_group_ids": [G1], "host_id": "h9",
                "host_ids": ["h1", "h1"], "host_group_id": "hg9", "host_group_ids": [], "credential_id": "c9", "credential_ids": ["c1", "c2"],
                "actions": ["sftp", "ssh", "sftp"], "host_tag_selectors": [" Env = Prod , app=pay ", "app=pay,env=prod", "z=1"],
                "date_start": "2026-01-01T00:00:00Z", "date_expired": "2030-06-01T12:30:00+05:30", "enabled": False, "status": "active", "approved_by": "x"}, adm, "merge legacy + arrays, client lifecycle fields ignored")
        create({"name": f"pt-az-groups-{t}", "user_group_id": G1, "host_group_id": "hg1", "actions": []}, adm, "groups only, empty actions")
        create({"name": f"pt-az-tags-{t}", "user_ids": [U1], "host_tag_selectors": ["env=prod"]}, adm, "tags only")
        create({**base, "name": f"pt-az-naive-{t}", "date_start": "2026-01-01T00:00:00", "date_expired": "2031-01-01"}, adm, "naive datetimes")
        create({**base, "name": f"pt-az-past-{t}", "date_expired": "2020-01-01T00:00:00Z"}, adm, "already expired")
        create({**base, "name": f"pt-az-noreal-{t}"}, A("adm"), "admin without X-User-Real-Role: pending")
        create({**base, "name": f"pt-az-userreal-{t}"}, A("adm", real="user"), "real role user: pending")
        create({**base, "name": f"pt-az-noname-{t}"}, A("adm", real="admin", name=False), "no actor name")
        p1 = create({**base, "name": f"pt-az-pend-{t}"}, sprt, "support vouched: pending")
        p2 = create({**base, "name": f"pt-az-pend2-{t}"}, sprt, "support vouched: pending 2")
        o.append(mine(go(h, side, n, "GET", P, **A("usr")), side))
        # approve / reject
        o.append(["approve by requester", go(h, side, n, "POST", f"{P}/{p1}/approve", **sprt)])
        o.append(["reject by requester", go(h, side, n, "POST", f"{P}/{p1}/reject", **sprt)])
        o.append(["approve by user role", go(h, side, n, "POST", f"{P}/{p1}/approve", **A("usr"))])
        o.append(["approve", go(h, side, n, "POST", f"{P}/{p1}/approve", **adm), authz_row(p1, n)])
        o.append(["approve again", go(h, side, n, "POST", f"{P}/{p1}/approve", **adm)])
        o.append(["reject active", go(h, side, n, "POST", f"{P}/{p1}/reject", **adm2)])
        o.append(["reject", go(h, side, n, "POST", f"{P}/{p2}/reject", **A("adm2", name=False)), authz_row(p2, n)])
        o.append(["reject again", go(h, side, n, "POST", f"{P}/{p2}/reject", **adm)])
        o.append(["approve rejected", go(h, side, n, "POST", f"{P}/{p2}/approve", **adm)])
        o.append(["approve unknown", go(h, side, n, "POST", f"{P}/nope/approve", **adm)])
        o.append(["reject unknown", go(h, side, n, "POST", f"{P}/nope/reject", **adm)])
        # update
        o.append(["update by support -> pending again", go(h, side, n, "PUT", f"{P}/{a1}", json={**base, "name": f"pt-az-upd-{t}", "host_ids": ["h2"], "credential_ids": ["c1"]}, **sprt), authz_row(a1, n)])
        o.append(["approve own edit", go(h, side, n, "POST", f"{P}/{a1}/approve", **sprt)])
        o.append(["update by admin -> active", go(h, side, n, "PUT", f"{P}/{a1}", json={**base, "name": f"pt-az-upd-{t}", "host_tag_selectors": ["b=2,a=1"], "host_ids": []}, **adm2), authz_row(a1, n)])
        o.append(["update invalid", go(h, side, n, "PUT", f"{P}/{a1}", json={"name": "x", "user_ids": []}, **adm), authz_row(a1, n)])
        o.append(["update unknown", go(h, side, n, "PUT", f"{P}/nope", json=base, **adm)])
        o.append(["update no identity", go(h, side, n, "PUT", f"{P}/{a1}", json=base, headers={})])
        # default TTL from platform settings
        set_platform({"authorization_default_ttl_days": 7})
        create({**base, "name": f"pt-az-ttl7-{t}"}, adm, "default ttl 7 days")
        set_platform({"authorization_default_ttl_days": "30"})
        create({**base, "name": f"pt-az-ttl30-{t}"}, adm, "default ttl '30' (string)")
        set_platform({})
        # delete
        o.append(["delete as user", go(h, side, n, "DELETE", f"{P}/{a1}", **A("usr"))])
        o.append(["delete", go(h, side, n, "DELETE", f"{P}/{a1}", **adm), authz_row(a1, n)])
        o.append(["delete again", go(h, side, n, "DELETE", f"{P}/{a1}", **adm)])
        o.append(["delete with no actor", go(h, side, n, "DELETE", f"{P}/{p2}", **A("adm", name=False))])
        o.append(mine(go(h, side, n, "GET", P, **A("usr")), side))
        o.append(audit_since(mark, n))
        cleanup(side)
        return o
    h.scenario("authorizations lifecycle", authz)

    # ---------------------------------------------------------------- approval e-mails + one-click links
    def emails(side, n):
        _A = acts[side.name]; U1, U2, U9, G1, G9 = _A.id["usr"], _A.id["usr2"], _A.id["adm2"], _A.grp["g1"], _A.grp["g9"]
        t = side.tag; o = []; A = acts[side.name]; mark = audit_mark()
        sprt, adm = A("sprt", "admin", "support"), A("adm", real="admin")
        P = f"{V}/authorizations"
        set_mail_settings(); stub("/_mail")
        mymail = lambda: sorted((m for m in stub("/_mail") if any(f"-{t}@" in x for x in m["to"])), key=lambda m: m["to"])
        tokens_of = lambda aid: n.o(sorted([r["action"], r["approver"], r["used"], round((r["expires_at"] - NOW()).total_seconds() / 86400), len(r["token_hash"])]
                                           for r in pg("select t.action, u.username approver, t.used_at is not null used, t.expires_at, t.token_hash from za_authz_approval_tokens t "
                                                       "join za_users u on u.id=t.approver_user_id where t.authorization_id=$1 and u.username like $2", aid, f"%-{t}")))
        links = lambda mails, who: _links(mails, who, t)
        base = {"name": f"pt-em <b>&'\"é-{t}", "user_ids": [U1], "host_ids": ["h1", "h2"], "actions": ["ssh", "sftp"], "date_expired": "2031-02-03T04:05:06Z"}
        # without an app public URL: mail explains, no links
        set_platform({"app_public_url": ""})
        r = side.req("POST", P, json=base, **sprt); a0 = r.json()["id"]
        m0 = mymail(); o.append(["no public url", r.status, [mail_view(m, n) for m in m0], tokens_of(a0)])
        set_platform({"app_public_url": "https://sr.example/base/"})
        r = side.req("POST", P, json=base, **sprt); a1 = r.json()["id"]
        m1 = mymail(); o.append(["with links", r.status, [mail_view(m, n) for m in m1], tokens_of(a1)])
        L = links(m1, "adm"); L2 = links(m1, "adm2"); Ls = links(m1, "sup")
        o.append(["recipients have both links", sorted(L), sorted(L2), sorted(Ls), len(set([*L.values(), *L2.values(), *Ls.values()]))])
        E = f"{P}/email-action"
        page = lambda method, tok, **kw: go(h, side, n, method, f"{E}?token={tok}", **kw)
        o.append(["GET unknown token", page("GET", "nope")])
        o.append(["GET empty token", page("GET", "")])
        o.append(["GET confirm page (approve)", page("GET", L.get("Approve"))])
        o.append(["GET confirm page (reject), no service token", page("GET", L.get("Reject"), token=False)])
        o.append(["GET is side-effect free", tokens_of(a1), authz_row(a1, n)["status"]])
        o.append(["POST unknown token", page("POST", "nope")])
        o.append(["POST token with html", page("POST", "<script>'\"&")])
        o.append(["GET token with html", page("GET", "%3Cscript%3E%27%22%26")])
        # approver loses the role / is deactivated
        pg("delete from za_user_roles where user_id=$1", A.id["adm2"], write=True)
        o.append(["approver without privileges", page("POST", L2.get("Approve")), page("GET", L2.get("Approve"))])
        pg("insert into za_user_roles (user_id, role_id) values ($1,$2)", A.id["adm2"], role_id("admin"), write=True)
        pg("update za_users set is_active=false where id=$1", A.id["adm2"], write=True)
        o.append(["approver inactive", page("POST", L2.get("Approve"))])
        pg("update za_users set is_active=true where id=$1", A.id["adm2"], write=True)
        # expired token
        pg("update za_authz_approval_tokens set expires_at=now() - interval '1 second' where token_hash=encode(sha256($1::bytea),'hex')", (Ls.get("Reject") or "").encode(), write=True)
        o.append(["expired link", page("POST", Ls.get("Reject")), page("GET", Ls.get("Reject"))])
        # approve by link: burns every token of the request
        o.append(["POST approve", page("POST", L.get("Approve")), authz_row(a1, n), tokens_of(a1)])
        o.append(["replay", page("POST", L.get("Approve")), page("GET", L.get("Approve"))])
        o.append(["other approver's link after decision", page("POST", L2.get("Reject")), page("GET", L2.get("Approve"))])
        # reject by link (second request); handled-in-console first for a third
        r = side.req("POST", P, json={**base, "name": f"pt-em2-{t}"}, **sprt); a2 = r.json()["id"]; m2 = mymail()
        o.append(["POST reject", page("POST", links(m2, "adm2").get("Reject"), token=False), authz_row(a2, n), tokens_of(a2)])
        r = side.req("POST", P, json={**base, "name": f"pt-em3-{t}"}, **sprt); a3 = r.json()["id"]; m3 = mymail()
        side.req("POST", f"{P}/{a3}/approve", **adm)
        o.append(["link after console approval", page("POST", links(m3, "sup").get("Approve")), page("GET", links(m3, "sup").get("Reject")), tokens_of(a3)])
        r = side.req("POST", P, json={**base, "name": f"pt-em4-{t}"}, **sprt); a4 = r.json()["id"]; m4 = mymail()
        side.req("DELETE", f"{P}/{a4}", **adm)
        o.append(["link after the request was deleted", page("POST", links(m4, "adm").get("Approve")), page("GET", links(m4, "adm").get("Approve"))])
        # requester is an approver candidate too: never mailed their own request
        r = side.req("POST", P, json={**base, "name": f"pt-em5-{t}"}, **A("adm", real="user")); a5 = r.json()["id"]; m5 = mymail()
        o.append(["requester not mailed", sorted(n.s(x) for m in m5 for x in m["to"]), tokens_of(a5)])
        # an update that needs re-approval mails again
        r = side.req("PUT", f"{P}/{a5}", json={**base, "name": f"pt-em5b-{t}"}, **sprt); m6 = mymail()
        o.append(["update re-mails", r.status, len(m6), [mail_view(m, n)["headers"].get("Subject") for m in m6], tokens_of(a5)])
        # broken mail setup never surfaces
        pg("update za_mail_settings set smtp_port=1 where id=1", write=True)
        r = side.req("POST", P, json={**base, "name": f"pt-em6-{t}"}, **sprt)
        o.append(["mail down", r.status, tokens_of(r.json()["id"]), mymail()])
        pg("update za_mail_settings set enabled=false, smtp_port=2525 where id=1", write=True)
        r = side.req("POST", P, json={**base, "name": f"pt-em7-{t}"}, **sprt)
        o.append(["mail disabled", r.status, tokens_of(r.json()["id"]), mymail()])
        set_mail_settings()
        o.append(audit_since(mark, n))
        cleanup(side)
        return o
    h.scenario("approval e-mails + email-action links", emails)

    # ---------------------------------------------------------------- host-tree viewers
    def viewers(side, n):
        t = side.tag; o = []; A = acts[side.name]; mark = audit_mark(); adm = A("adm")
        P = f"{V}/authorizations/host-group-viewers"
        u1, u2 = A.id["usr"], A.id["usr2"]
        g1 = uid(); pg("insert into za_user_groups (id, name, description) values ($1,$2,'')", g1, f"pt-vwg-{t}", write=True)
        HG = f"hg-{t}"
        def add(label, body, who=adm):
            r = side.req("POST", P, json=body, **who)
            ob = h.obs(side, r, n)
            o.append([label, ob]); return r.json()
        add("no principals", {"host_group_id": HG}); add("blank principals", {"host_group_id": HG, "user_ids": ["", ""], "user_group_ids": [""]})
        add("neither scope", {"user_ids": [u1]}); add("both scopes", {"user_ids": [u1], "host_group_id": HG, "tag_selector": "a=b"})
        add("empty group + empty selector", {"user_ids": [u1], "host_group_id": "", "tag_selector": ""})
        add("unknown host group", {"user_ids": [u1], "host_group_id": "nogroup-1"}); add("inventory down", {"user_ids": [u1], "host_group_id": "badinv-1"})
        add("unknown user", {"user_ids": [u1, "nobody"], "host_group_id": HG}); add("unknown user group", {"user_group_ids": ["nogrp"], "host_group_id": HG})
        add("bad selector", {"user_ids": [u1], "tag_selector": "nope"}); add("bad selector 2", {"user_ids": [u1], "tag_selector": "a=1,a=2"})
        made = add("user + group on a host group", {"user_ids": [u1, u1], "user_group_ids": [g1], "host_group_id": HG})
        add("again: only the new principal is added", {"user_ids": [u1, u2], "user_group_ids": [g1], "host_group_id": HG})
        add("nothing new", {"user_ids": [u1], "host_group_id": HG})
        tg = add("tag selector canonicalised", {"user_ids": [u1], "tag_selector": f" team = x-{t} , env=prod "})
        add("same selector, other spelling", {"user_ids": [u1, u2], "tag_selector": f"env=prod,team=x-{t}"})
        add("as user", {"user_ids": [u1], "host_group_id": HG}, A("usr")); add("real role decides (support vouched)", {"user_ids": [u1], "host_group_id": HG}, A("sprt", "admin", "support"))
        add("real role admin, role user", {"user_ids": [u2], "host_group_id": f"hg2-{t}"}, A("usr", "user", "admin"))
        add("no actor id", {"user_ids": [u1], "host_group_id": f"hg3-{t}"}, {"headers": {}})
        def lst(q, who=adm):
            ob = go(h, side, n, "GET", P + q, **who)
            if isinstance(ob["body"], list):
                ob["body"] = sorted(([r["host_group_id"], r["tag_selector"], r["user_id"], r["user_group_id"], r["created_by"], r["created_at"], sorted(r)]
                                     for r in ob["body"] if "-@" in (r["host_group_id"] or "") + (r["tag_selector"] or "")), key=lambda x: json.dumps(x))
            return [n.s(q), ob]
        o += [lst(""), lst(f"?host_group_id={HG}"), lst("?tags=true"), lst(f"?tags=1&host_group_id={HG}"), lst("?host_group_id="), lst("?tags=false"),
              lst("", A("usr")), lst("", A("sprt", "admin", "support"))]
        stub()
        vid = (made or [{}])[0].get("id") if isinstance(made, list) else None
        tid = (tg or [{}])[0].get("id") if isinstance(tg, list) else None
        o.append(go(h, side, n, "DELETE", f"{P}/{vid}", **A("usr")))
        o.append(go(h, side, n, "DELETE", f"{P}/{vid}", **adm)); o.append(go(h, side, n, "DELETE", f"{P}/{vid}", **adm))
        o.append(go(h, side, n, "DELETE", f"{P}/{tid}", **A("adm", name=False))); o.append(go(h, side, n, "DELETE", f"{P}/nope", **adm))
        o.append(lst(""))
        # effect on internal host-ids (view only)
        o.append(n.o(sorted((side.req("GET", f"{V}/internal/authz/host-ids?user_id={u2}&include_view=true").json() or {}).get("view_host_ids", []))))
        o.append(audit_since(mark, n))
        pg("delete from za_host_group_viewers where host_group_id like $1 or tag_selector like $2", f"hg%-{t}", f"%team=x-{t}%", write=True)
        cleanup(side)
        return o
    h.scenario("host-group viewers", viewers)

    # ---------------------------------------------------------------- access requests
    def requests(side, n):
        t = side.tag; o = []; A = acts[side.name]; mark = audit_mark()
        usr, usr2, adm, sup = A("usr"), A("usr2"), A("adm", real="admin"), A("sup")
        P = f"{V}/auth/access-requests"
        set_mail_settings(); set_platform({"app_public_url": "https://sr.example"}); stub("/_mail")
        mymail = lambda: sorted((m for m in stub("/_mail") if any(f"-{t}@" in x for x in m["to"])), key=lambda m: m["to"])
        hv, hn, hl = f"hv-{t}", f"hx-{t}", f"hl-{t}"   # visible (viewer), not visible, visible + already has login
        vw = lambda **c: pg("insert into za_host_group_viewers (id, host_group_id, user_id, created_by, tag_selector) values ($1,$2,$3,$4,$5)",
                            uid(), c.get("hg"), c["u"], f"pt-{t}", c.get("tag"), write=True)
        for grp in (f"g~{hv}~{hl}", f"g~noname-{t}", f"g~nohost-{t}", f"g~badinv-{t}"):   # host_group_id is varchar(36)
            vw(hg=grp, u=A.id["usr"])
        vw(tag=f"k={hv}", u=A.id["usr2"])
        pg("insert into za_authorizations (id, name, user_id, host_id, credential_id, actions, enabled, user_ids, host_ids, credential_ids, status) "
           "values ($1,$2,$3,$4,'acc-1','[\"ssh\"]'::json,true,$5::text::json,$6::text::json,'[\"acc-1\"]'::json,'active')",
           uid(), f"pt-rq-login-{t}", A.id["usr"], hl, json.dumps([A.id["usr"]]), json.dumps([hl]), write=True)
        opt = lambda host, who=usr: go(h, side, n, "GET", f"{P}/options?host_id={host}", **who)
        o.append(["list empty", go(h, side, n, "GET", P, **usr)])
        o += [["options visible", opt(hv)], ["options not visible", opt(hn)], ["options has login", opt(hl)], ["options host without name", opt(f"noname-{t}")],
              ["options inventory 404", opt(f"nohost-{t}")], ["options inventory 500", opt(f"badinv-{t}")], ["options admin sees all", opt(hn, adm)],
              ["options support sees all", opt(hn, A("sprt"))], ["options via tag viewer", opt(hv, usr2)], ["options kiosk other host", opt(hv, A("usr", kiosk=hn))],
              ["options kiosk same host", opt(hv, A("usr", kiosk=hv))], ["options unknown user id", opt(hv, {"user": "ghost", "role": "user"})]]
        last = []
        AP = f"{V}/authorizations"
        body = lambda **c: {"host_id": hv, "credential_id": "acc-1", "duration": "8h", "reason": " need it\r\nfor  the\tdeploy \n\n ", **c}
        def create(label, b, who=usr):
            r = side.req("POST", P, json=b, **who)
            j = r.json() if isinstance(r.json(), dict) else {}
            last[:] = mymail()
            o.append([label, h.obs(side, r, n), authz_row(j["id"], n) if j.get("id") else None, [mail_view(m, n) for m in last]])
            return j.get("id")
        create("not visible", body(host_id=hn)); create("kiosk other host", body(), A("usr", kiosk=hn)); create("unknown account", body(credential_id="acc-9"))
        create("already has login", body(host_id=hl)); create("inventory 404", body(host_id=f"nohost-{t}")); create("inventory 500", body(host_id=f"badinv-{t}"))
        create("unknown user", body(), {"user": "ghost", "role": "user"})
        pg("update za_users set is_active=false where id=$1", A.id["usr2"], write=True)
        create("inactive user", body(), usr2)
        pg("update za_users set is_active=true where id=$1", A.id["usr2"], write=True)
        r1 = create("created (8h)", body())
        create("duplicate pending", body(duration="1h")); r2 = create("other account, no actor name, nameless account", body(credential_id="acc-3", duration="7d", reason="x" * 1000), A("usr", name=False))
        create("30 years", body(host_id=f"noname-{t}", credential_id="acc-3", duration="30y"))
        r3 = create("host without a name", body(host_id=f"noname-{t}", credential_id="acc-2", duration="1d", reason="l1\nl2\n> quoted\nApprove: http://evil"))
        # only a SUPERADMIN is approved on creation: active, approved by themselves, no mail to approvers, audited as such.
        # Decided from the effective roles in the database, not from the role header and not from a permission.
        sup_u = A("sup", "user")   # the header says "user"
        rs_ = create("by a superadmin, role header user: approved on creation", body(host_id=hn, duration="1h"), sup_u)
        rz = side.req("GET", f"{V}/internal/authz/resolve?user_id={A.id['sup']}&host_id={hn}&credential_id=acc-1").json() or {}
        o.append(["superadmin: has access at once", opt(hn, sup_u), n.o({"credential_ids": rz.get("credential_ids"), "actions": rz.get("actions"), "time_boxed": bool(rz.get("access_until"))})])
        create("superadmin: again -> already has login", body(host_id=hn, duration="8h"), sup_u)
        o.append(["superadmin: list shows it active", go(h, side, n, "GET", P, **sup_u)])
        o.append(["superadmin: cancel an approved one", go(h, side, n, "POST", f"{P}/{rs_}/cancel", **sup_u)])
        o.append(["approve an approved one", go(h, side, n, "POST", f"{AP}/{rs_}/approve", **A("adm2", real="admin"))])
        # admin and support hold admin.authorizations (they open Access rules and decide other requests): their own still waits
        r4 = create("by an admin, role header superadmin: still pending", body(host_id=hn, duration="1h"), A("adm", "superadmin", "superadmin"))
        o.append(["admin: no access yet", opt(hn, adm)])
        create("by support: still pending", body(host_id=hn, credential_id="acc-3", duration="1d"), A("sprt", "admin", "support"))
        create("plain user with a superadmin role header: pending", body(host_id=f"noname-{t}", credential_id="acc-1", duration="1h"), A("usr", "superadmin", "superadmin"))
        # a custom role held through a group: no permission document exempts it; the superadmin role through a group does
        crole, cgrp = uid(), uid()
        def custom(doc):
            pg("update za_roles set permissions=$2::text::json where id=$1", crole, doc, write=True)
        pg("insert into za_roles (id, name, description, permissions, is_builtin) values ($1,$2,'','{}'::json,false)", crole, f"pt-rq-role-{t}", write=True)
        pg("insert into za_user_groups (id,name,description,policies,created_at) values ($1,$2,'','{}'::json,now())", cgrp, f"pt-rq-grp-{t}", write=True)
        pg("insert into za_group_roles (group_id, role_id) values ($1,$2)", cgrp, crole, write=True)
        pg("insert into za_user_group_members (user_id, group_id) values ($1,$2)", A.id["usr2"], cgrp, write=True)
        vw(hg=f"g~cr-{t}", u=A.id["usr2"])
        cr = lambda label, i: create(f"custom role: {label}", body(host_id=f"cr-{t}", credential_id=f"acc-{i}", duration="1h"), usr2)
        for i, (label, doc) in enumerate((("empty document: pending", "{}"), ("GET on authorizations (admin.authorizations): pending", '{"perms": {"authorizations": ["GET"]}}'),
                                          ("every method on authorizations: pending", '{"perms": {"authorizations": ["*"]}}'),
                                          ("all: true, not named superadmin: pending", '{"all": true}')), start=1):
            custom(doc)
            rid = cr(label, (i - 1) % 3 + 1)
            if rid:   # take it out of the way of the next one
                pg("update za_authorizations set status='cancelled' where id=$1", rid, write=True)
        pg("update za_group_roles set role_id=$2 where group_id=$1", cgrp, role_id("superadmin"), write=True)
        cr("superadmin through a group -> approved", 1)
        pg("update za_users set is_active=false where id=$1", A.id["usr2"], write=True)
        cr("superadmin but inactive -> refused", 2)
        pg("update za_users set is_active=true where id=$1", A.id["usr2"], write=True)
        pg("update za_authorizations set enabled=false, status='revoked' where requested_by=$1 and status='active'", A.id["usr2"], write=True)
        pg("delete from za_user_group_members where group_id=$1", cgrp, write=True); pg("delete from za_group_roles where group_id=$1", cgrp, write=True)
        pg("delete from za_user_groups where id=$1", cgrp, write=True); pg("delete from za_roles where id=$1", crole, write=True)
        o.append(["options shows pending", opt(hv)])
        o.append(["list", go(h, side, n, "GET", P, **usr)]); o.append(["list other user", go(h, side, n, "GET", P, **usr2)])
        o.append(["cancel someone else's", go(h, side, n, "POST", f"{P}/{r1}/cancel", **usr2)])
        o.append(["cancel unknown", go(h, side, n, "POST", f"{P}/nope/cancel", **usr)])
        o.append(["cancel", go(h, side, n, "POST", f"{P}/{r2}/cancel", **usr), authz_row(r2, n)])
        o.append(["cancel again", go(h, side, n, "POST", f"{P}/{r2}/cancel", **A("usr", name=False))])
        o.append(["approve cancelled", go(h, side, n, "POST", f"{AP}/{r2}/approve", **adm)])
        o.append(["edit a request", go(h, side, n, "PUT", f"{AP}/{r1}", json={"name": "x", "user_ids": [A.id["usr"]], "host_ids": ["h"]}, **adm)])
        o.append(["admin approves own request", go(h, side, n, "POST", f"{AP}/{r4}/approve", **adm)])
        o.append(["admin rejects own request", go(h, side, n, "POST", f"{AP}/{r4}/reject", **adm)])
        pg("update za_authorizations set requested_by=$2 where id=$1", r4, A.id["adm2"], write=True)   # beneficiary is still adm
        o.append(["beneficiary approves", go(h, side, n, "POST", f"{AP}/{r4}/approve", **adm)])
        o.append(["beneficiary rejects", go(h, side, n, "POST", f"{AP}/{r4}/reject", **adm)])
        pg("update za_authorizations set date_start=now() - interval '3 days', date_expired=now() - interval '2 days' where id=$1", r1, write=True)
        o.append(["approve: window restarts at approval", go(h, side, n, "POST", f"{AP}/{r1}/approve", **adm), authz_row(r1, n)])
        o.append(["has access now", opt(hv)]); o.append(["cancel approved", go(h, side, n, "POST", f"{P}/{r1}/cancel", **usr)])
        create("request again after approval", body())
        pg("update za_authorizations set request_duration_minutes=0 where id=$1", r3, write=True)
        o.append(["approve request without duration", go(h, side, n, "POST", f"{AP}/{r3}/approve", **adm), authz_row(r3, n)])
        pg("update za_authorizations set request_duration_minutes=null where id=$1", r3, write=True)
        o.append(["approve request with null duration", go(h, side, n, "POST", f"{AP}/{r3}/approve", **sup)])
        o.append(["reject", go(h, side, n, "POST", f"{AP}/{r3}/reject", **sup), authz_row(r3, n)])
        pg("update za_authorizations set date_expired=now() - interval '1 minute' where id=$1", r1, write=True)
        o.append(["list: approved but past its window shows expired", go(h, side, n, "GET", P, **usr)])
        # e-mail link on a request: the requester's own link is refused
        r5 = create("for the link test", body(credential_id="acc-2", duration="1h"))   # by usr: a request that waits
        # ...then made sup's, still pending (a superadmin's own is approved on creation), so the link guards meet an approver
        pg("update za_authorizations set requested_by=$2, user_id=$2, user_ids=$3::text::json where id=$1", r5, A.id["sup"], json.dumps([A.id["sup"]]), write=True)
        L = _links(last, "adm", t)
        E = f"{V}/authorizations/email-action?token="
        pg("update za_authz_approval_tokens set approver_user_id=$2 where authorization_id=$1 and approver_user_id=$3", r5, A.id["sup"], A.id["adm"], write=True)
        o.append(["requester's own link is refused", go(h, side, n, "GET", E + str(L.get("Approve"))), go(h, side, n, "POST", E + str(L.get("Approve"))), authz_row(r5, n)])
        pg("update za_authz_approval_tokens set approver_user_id=$3 where authorization_id=$1 and approver_user_id=$2", r5, A.id["sup"], A.id["adm"], write=True)
        pg("update za_authorizations set requested_by=$2 where id=$1", r5, A.id["usr"], write=True)   # sup is still the beneficiary (user_id)
        pg("update za_authz_approval_tokens set approver_user_id=$2 where authorization_id=$1 and approver_user_id=$3", r5, A.id["sup"], A.id["adm"], write=True)
        o.append(["beneficiary's link is refused", go(h, side, n, "POST", E + str(L.get("Reject"))), authz_row(r5, n)])
        pg("update za_authz_approval_tokens set approver_user_id=$3 where authorization_id=$1 and approver_user_id=$2", r5, A.id["sup"], A.id["adm"], write=True)
        o.append(["approve a request by link: window starts now", go(h, side, n, "POST", E + str(L.get("Approve"))), authz_row(r5, n)])
        o.append(audit_since(mark, n))
        pg("delete from za_host_group_viewers where created_by=$1", f"pt-{t}", write=True)
        cleanup(side)
        return o
    h.scenario("access requests", requests)

    # ---------------------------------------------------------------- a decision is made once, whoever races
    def once(side, n):
        """Requests fired at the same instant from separate connections. Validation is a read, so before the
        conditional claim both sides let several of them decide one authorization / spend one link."""
        t = side.tag; o = []; A = acts[side.name]
        adm, adm2, sup, sprt, usr = A("adm", real="admin"), A("adm2", real="admin"), A("sup", real="superadmin"), A("sprt", "admin", "support"), A("usr")
        P = f"{V}/authorizations"; E = f"{P}/email-action?token="
        set_mail_settings(); set_platform({"app_public_url": "https://sr.example"}); stub("/_mail")
        mymail = lambda: [m for m in stub("/_mail") if any(f"-{t}@" in x for x in m["to"])]
        base = {"name": f"pt-once-{t}", "user_ids": [A.id["usr"]], "host_ids": ["h1"]}
        def pending(label):
            r = side.req("POST", P, json={**base, "name": f"pt-once-{label}-{t}"}, **sprt)
            return r.json()["id"], mymail()
        status_of = lambda aid: (pg("select status from za_authorizations where id=$1", aid) or [{}])[0].get("status")
        decisions = lambda aid: pg("select count(*) c from za_audit_logs where resource_id=$1 and result='success' and action in "
                                   "('authorization.approve','authorization.reject','authorization.approve_via_email','authorization.reject_via_email','access_request.cancel')", aid)[0]["c"]
        unused = lambda aid: pg("select count(*) c from za_authz_approval_tokens where authorization_id=$1 and used_at is null", aid)[0]["c"]
        title = lambda r: (re.search(r"<title>(.*?)</title>", r.text) or [None, r.text[:80]])[1]
        detail = lambda r: (r.json() or {}).get("detail") if isinstance(r.json(), dict) else r.text[:80]
        # console: the same approval six times at once
        a1, _ = pending("c1")
        rs = race(side, [("POST", f"{P}/{a1}/approve", adm)] * 6)
        o.append(["6 x approve", sorted(r.status for r in rs), sorted({str(detail(r)) for r in rs if r.status != 200}), status_of(a1), decisions(a1)])
        # console: approve against reject, three each
        a2, _ = pending("c2")
        rs = race(side, [("POST", f"{P}/{a2}/approve", adm)] * 3 + [("POST", f"{P}/{a2}/reject", adm2)] * 3)
        st = status_of(a2)
        o.append(["approve x reject", sorted(r.status for r in rs), st in ("active", "rejected"),
                  {detail(r) for r in rs if r.status != 200} == {f"authorization is {st}, not pending approval"}, decisions(a2)])
        # one link, six clicks at once: one decision, the rest get the page a later click gets
        a3, m3 = pending("e1"); L = _links(m3, "adm", t)
        rs = race(side, [("POST", E + str(L.get("Approve")), {})] * 6)
        o.append(["6 x one link", sorted(title(r) for r in rs), sorted(r.status for r in rs), status_of(a3), decisions(a3), unused(a3)])
        o.append(["that link afterwards", go(h, side, n, "POST", E + str(L.get("Approve")))])
        # three approvers' links for one request, opposite actions, two clicks each
        a4, m4 = pending("e2")
        toks = [_links(m4, "adm", t).get("Approve"), _links(m4, "adm2", t).get("Reject"), _links(m4, "sup", t).get("Approve")]
        rs = race(side, [("POST", E + str(x), {}) for x in toks] * 2)
        won = [title(r) for r in rs if str(title(r)).startswith("Request ")]
        st = status_of(a4)
        o.append(["3 links x 2", len(toks) == len(set(toks)) and None not in toks, sorted(r.status for r in rs), len(won),
                  won[:1] == [{"active": "Request approved", "rejected": "Request rejected"}.get(st)],
                  sorted({title(r) for r in rs if not str(title(r)).startswith("Request ")}), decisions(a4), unused(a4)])
        # a link against the console
        a5, m5 = pending("e3"); L = _links(m5, "sup", t)
        rs = race(side, [("POST", E + str(L.get("Reject")), {})] * 3 + [("POST", f"{P}/{a5}/approve", adm)] * 3)
        st = status_of(a5)
        o.append(["link x console", st in ("active", "rejected"), sum(1 for r in rs[:3] if title(r) == "Request rejected") + sum(1 for r in rs[3:] if r.status == 200),
                  decisions(a5)])
        # a requester's cancel against the approval
        a6 = uid()
        pg("insert into za_authorizations (id, name, user_id, host_id, credential_id, actions, enabled, user_ids, host_ids, credential_ids, status, "
           "request_kind, requested_by, request_duration_minutes, reason) values ($1,$2,$3,'h1','acc-1','[\"ssh\"]'::json,false,$4::text::json,'[\"h1\"]'::json,"
           "'[\"acc-1\"]'::json,'pending_approval','user_request',$3,60,'race')", a6, f"pt-once-rq-{t}", A.id["usr"], json.dumps([A.id["usr"]]), write=True)
        rs = race(side, [("POST", f"{V}/auth/access-requests/{a6}/cancel", usr)] * 3 + [("POST", f"{P}/{a6}/approve", adm)] * 3)
        st = status_of(a6)
        lost = {detail(r) for r in rs if r.status != 200}
        o.append(["cancel x approve", sorted(r.status for r in rs).count(200), st in ("active", "cancelled"),
                  lost <= {f"access request is {st}, not pending", f"authorization is {st}, not pending approval"}, len(lost), decisions(a6),
                  authz_row(a6, n)["enabled"] == (st == "active")])
        cleanup(side)
        return o
    h.scenario("a decision is made once (concurrent requests)", once)

    # ---------------------------------------------------------------- access reviews
    def reviews(side, n):
        t = side.tag; o = []; A = acts[side.name]; mark = audit_mark(); adm = A("adm", real="admin")
        P = f"{V}/access-reviews"
        mk = lambda name, enabled=True, status="active": (lambda i: (pg(
            "insert into za_authorizations (id, name, user_id, host_id, actions, enabled, status) values ($1,$2,$5,'h','[]'::json,$3,$4)", i, f"{name}-{t}", enabled, status, A.id["usr"], write=True), i)[1])(uid())
        a1, a2, a3 = mk("pt-rv-a"), mk("pt-rv-b"), mk("pt-rv-off", False, "rejected")
        enabled = pg("select count(*) c from za_authorizations where enabled")[0]["c"]
        def camp(r):
            j = r.json()
            ob = h.obs(side, r, n)
            if isinstance(j, dict) and "total_items" in j:
                ob["body"]["total_items"] = "all-enabled" if j["total_items"] == enabled else j["total_items"]
                ob["body"]["pending_items"] = j["total_items"] - j["pending_items"]   # = decided
            return ob
        r = side.req("POST", P, json={"name": f"pt-camp-{t}", "due_date": "2027-03-04T05:06:07+02:00"}, **adm); o.append(camp(r)); cid = r.json()["id"]
        r = side.req("POST", P, json={"name": f"pt-camp2-{t}", "extra": 1}, **A("adm", name=False)); o.append(camp(r)); cid2 = r.json()["id"]
        o.append(go(h, side, n, "POST", P, json={"name": f"pt-camp-{t}"}, **A("usr")))
        items = lambda c: sorted((i for i in (side.req("GET", f"{P}/{c}/items", **adm).json() or []) if i["authorization_name"].endswith(f"-{t}")), key=lambda i: i["authorization_name"])
        it = items(cid); o.append(n.o(it)); o.append(go(h, side, n, "GET", f"{P}/nope/items", **adm)); o.append(go(h, side, n, "GET", f"{P}/{cid}/items", **A("usr")))
        i1, i2 = it[0]["id"], it[1]["id"]
        D = lambda c, i, d, who=adm: go(h, side, n, "POST", f"{P}/{c}/items/{i}/decide", json={"decision": d}, **who)
        o += [D(cid, i1, "maybe"), D(cid, "nope", "keep"), D(cid2, i1, "keep"), D("nope", i1, "keep"), D(cid, i1, "keep", A("usr")), D(cid, i1, "keep"),
              D(cid, i2, "revoke", A("adm2", name=False)), D(cid, i2, "keep"), D(cid, i1, "KEEP"), D(cid, i1, " keep")]
        o.append(n.o(pg("select name, enabled, status from za_authorizations where id = any($1::text[]) order by name", [a1, a2, a3])))
        pg("delete from za_authorizations where id=$1", a1, write=True)
        it2 = items(cid2); o.append(D(cid2, it2[0]["id"], "revoke"))   # authorization gone: decision recorded, nothing to revoke
        o.append(n.o(items(cid)))
        def lst(who=adm):
            r = side.req("GET", P, **who)
            j = r.json()
            if not isinstance(j, list):
                return h.obs(side, r, n)
            mine_ = [c for c in j if c["name"].endswith(f"-{t}")]
            return [r.status, n.o([{**c, "total_items": c["total_items"] - c["pending_items"], "pending_items": "x"} for c in mine_]),
                    [c["created_at"] for c in j] == sorted((c["created_at"] for c in j), reverse=True)]
        o.append(lst()); o.append(lst(A("usr")))
        r = side.req("POST", f"{P}/{cid}/complete", **adm); o.append(camp(r))
        r = side.req("POST", f"{P}/{cid}/complete", **A("adm", name=False)); o.append(camp(r))
        o.append(go(h, side, n, "POST", f"{P}/nope/complete", **adm)); o.append(go(h, side, n, "POST", f"{P}/{cid2}/complete", **A("usr")))
        o.append(D(cid, i1, "revoke"))   # deciding after completion is not refused
        o.append(lst())
        o.append(audit_since(mark, n))
        cleanup(side)
        return o
    h.scenario("access reviews", reviews)

    for side in (h.py, h.rs):
        acts[side.name].off()


def _links(mails, who, t):
    """{"Approve": raw token, "Reject": raw token} from the mail sent to this side's `who`."""
    for m in mails:
        if any(f"-{who}-{t}@" in x for x in m["to"]):
            body = mail_view(m, type("N", (), {"o": staticmethod(lambda x: x)}))["parts"][0][3]
            return dict(re.findall(r"(Approve|Reject): \S*?token=(\S+)", body))
    return {}
