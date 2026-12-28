"""users.py section: users, roles, groups (members/roles/policies/ip/notify), lockouts + unlock,
deprovision, mfa reset, delete, Zabbix sync, auth matrix, cross-side hash checks."""
import json, os, re, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from identity_lib import pg, stub, rds, TAGRE

PW = "Pw-seed-12345!"
ZLOG = []
ZTAG = {"v": ""}


class ZH(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode()
        ZLOG.append({"path": self.path, "auth": self.headers.get("authorization"),
                     "ct": self.headers.get("content-type"), "body": body})
        req = json.loads(body)
        t = ZTAG["v"]
        base = {"py": 100, "rs": 200}[t]
        if req["method"] == "usergroup.get":
            res = [{"usrgrpid": str(base + 1), "name": f"pt-zg1-{t}"}, {"usrgrpid": str(base + 2), "name": f"pt-zg2-{t}"}]
        elif req["method"] == "user.get":
            res = [{"userid": "1", "username": "guest", "usrgrps": []},
                   {"userid": str(base + 11), "username": f"pt-zu1-{t}", "usrgrps": [{"usrgrpid": str(base + 1)}, {"usrgrpid": "999"}]},
                   {"userid": str(base + 12), "username": f"pt-zu2-{t}", "usrgrps": [{"usrgrpid": str(base + 2)}]}]
        else:
            res = []
        out = {"jsonrpc": "2.0", "result": res, "id": req["id"]}
        if ZTAG.get("err"):
            out = {"jsonrpc": "2.0", "error": {"code": -32500, "message": "x", "data": "bad things"}, "id": 1}
        b = json.dumps(out).encode()
        self.send_response(200); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)


def go(h, side, n, method, path, **kw):
    return h.obs(side, side.req(method, path, **kw), n)


def role_id(name):
    return pg("select id from za_roles where name=$1", name)[0]["id"]


def mkuser(side, key, role=None, **cols):
    from app.security import hash_password
    uid = None
    import uuid
    uid = str(uuid.uuid4())
    name = f"pt-{key}-{side.tag}"
    pg("insert into za_users (id, username, password_hash, display_name, email) values ($1,$2,$3,$4,$5)",
       uid, name, hash_password(PW), name, cols.get("email", ""), write=True)
    if role:
        pg("insert into za_user_roles (user_id, role_id) values ($1,$2)", uid, role_id(role), write=True)
    side.ids[key] = uid
    return uid


def who(side, role):
    """request kwargs for an identity of `role` for this side."""
    if role is None:
        return {}
    key = {"user": "usr", "admin": "adm", "superadmin": "sup"}[role]
    return {"user": side.ids[key], "role": role, "name": f"pt-{key}-{side.tag}"}


def active_superadmins():
    return [r["id"] for r in pg(
        "select id from za_users where is_active and id in (select user_id from za_user_roles ur join za_roles r on r.id=ur.role_id where r.name='superadmin' "
        "union select m.user_id from za_user_group_members m join za_group_roles g on g.group_id=m.group_id join za_roles r on r.id=g.role_id where r.name='superadmin')")]


def run(h):
    for side in (h.py, h.rs):
        mkuser(side, "usr", "user"); mkuser(side, "adm", "admin"); mkuser(side, "sup", "superadmin")

    # ---------------------------------------------------------------- auth matrix (every route)
    Z = "00000000-0000-0000-0000-000000000000"
    routes = [
        ("GET", f"/api/v1/users/groups/{Z}/roles", None), ("PUT", f"/api/v1/users/groups/{Z}/roles", {"role_ids": []}),
        ("PUT", f"/api/v1/users/groups/{Z}/policies", {}), ("GET", f"/api/v1/users/groups/{Z}/ip-restriction", None),
        ("PUT", f"/api/v1/users/groups/{Z}/ip-restriction", {}), ("GET", f"/api/v1/users/groups/{Z}/notify-config", None),
        ("PUT", f"/api/v1/users/groups/{Z}/notify-config", {}), ("GET", "/api/v1/roles", None),
        ("POST", "/api/v1/roles", {"name": "x"}), ("PUT", f"/api/v1/roles/{Z}", {}), ("DELETE", f"/api/v1/roles/{Z}", None),
        ("GET", "/api/v1/users", None), ("POST", "/api/v1/users", {"username": "pt-matrix-{tag}", "password": "x"}),
        ("PUT", f"/api/v1/users/{Z}", {}), ("DELETE", f"/api/v1/users/{Z}", None),
        ("POST", f"/api/v1/users/{Z}/deprovision", None), ("POST", f"/api/v1/users/{Z}/mfa/reset", None),
        ("GET", "/api/v1/users/lockouts", None), ("POST", "/api/v1/users/lockouts/pt-nobody/unlock", None),
        ("GET", "/api/v1/users/groups", None), ("POST", "/api/v1/users/groups", {"name": "pt-mg-{tag}"}),
        ("PUT", f"/api/v1/users/groups/{Z}", {"name": "x"}), ("DELETE", f"/api/v1/users/groups/{Z}", None),
        ("POST", "/api/v1/users/sync-from-zabbix", None), ("GET", f"/api/v1/users/groups/{Z}/members", None),
        ("PUT", f"/api/v1/users/groups/{Z}/members", {"user_ids": []}),
        # Starlette first-match shadowing: static paths reach the {id} handlers
        ("PUT", "/api/v1/users/groups", {}), ("DELETE", "/api/v1/users/groups", None),
        ("PUT", "/api/v1/users/lockouts", {}), ("DELETE", "/api/v1/users/lockouts", None),
        ("PUT", "/api/v1/users/sync-from-zabbix", {}), ("DELETE", "/api/v1/users/sync-from-zabbix", None),
        ("PUT", "/api/v1/users", {}), ("DELETE", "/api/v1/users", None), ("GET", "/api/v1/users/", None),
        ("GET", "/api/v1/users/groups/", None),
    ]
    zid = {"X-User-Scopes": "deprovision"}
    for m, p, body in routes:
        for role in (None, "user", "admin", "superadmin"):
            def fn(side, n, m=m, p=p, body=body, role=role):
                kw = dict(json=body) if body is not None else {}
                kw.update(who(side, role))
                if role is None and "x" == "y": pass
                if m == "POST" and p == "/api/v1/roles":
                    pg("delete from za_roles where name='x'", write=True)   # one database for both sides
                r = side.req(m, p.replace("{tag}", side.tag), **kw)
                j = r.json()
                if isinstance(j, list):   # global lists: the other side's fixtures are not this side's business
                    other = TAGRE["rs" if side.tag == "py" else "py"]
                    j = [x for x in j if not other.search(json.dumps(x))]
                    j.sort(key=lambda x: json.dumps([x.get("username"), x.get("name")]) if isinstance(x, dict) else "")   # no ORDER BY in either service
                o = h.obs(side, r, n, body=False)
                o["body"] = n.o(j) if j is not None else n.s(r.text)
                if p.endswith("/") or "/users/" == p[-7:]:
                    o["h"].pop("location", None)
                return [o]
            if m == "POST" and p == "/api/v1/users" and role in ("admin", "superadmin"):
                continue  # creating users is covered below
            if m == "POST" and p.endswith("/api/v1/users/groups") and role in ("admin", "superadmin"):
                continue
            h.scenario(f"matrix {m} {p.replace(Z,'<id>')} as {role}", fn)
    def nosvc(side, n):
        return [go(h, side, n, "GET", "/api/v1/roles", token=False, **who(side, "admin")),
                go(h, side, n, "GET", "/api/v1/roles", token="garbage", **who(side, "admin")),
                go(h, side, n, "GET", "/api/v1/roles", token=__import__("identity_lib").service_token(aud="other"), **who(side, "admin")),
                go(h, side, n, "GET", "/api/v1/roles", token=__import__("identity_lib").service_token(secret="y" * 40), **who(side, "admin")),
                go(h, side, n, "GET", "/api/v1/roles", headers={"X-Gateway-Identity": "forged.jwt.token"}),
                go(h, side, n, "GET", "/api/v1/roles", headers={"X-User-Id": "u", "X-User-Role": "superadmin"}, user=None)]
    h.scenario("service token / forged identity", nosvc)

    # ---------------------------------------------------------------- roles
    def roles(side, n):
        t = side.tag; o = []
        A, S = who(side, "admin"), who(side, "superadmin")
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": f"  PT-Role-{t} ", "description": "d", "permissions": {"read": ["hosts"]}}, **A))
        rid = pg("select id from za_roles where name=$1", f"pt-role-{t}")[0]["id"]
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": f"pt-role-{t}"}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": " Admin "}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": "   "}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": "x", "permissions": {"all": True}}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": "x", "permissions": {"flags": ["reveal"]}}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": "x", "permissions": {"flags": "xrevealx"}}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": "x", "permissions": {"flags": 5}}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": f"pt-allr-{t}", "permissions": {"all": True}}, **S))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": 5}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", json={"name": "a", "permissions": []}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", content=b"{bad", headers={"content-type": "application/json"}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/roles", **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/roles/{rid}", json={"description": "new", "permissions": {"write": ["x"]}}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/roles/{rid}", json={"permissions": {"all": 1}}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/roles/{rid}", json={"description": None}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/roles/{Z}", json={}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/roles/{role_id('admin')}", json={"description": "x"}, **A))
        o.append(go(h, side, n, "DELETE", f"/api/v1/roles/{role_id('admin')}", **A))
        lst = side.req("GET", "/api/v1/roles", **who(side, "user")).json()
        o.append(sorted([TAGRE[t].sub("@", x["name"]) for x in lst if "pt-" in x["name"] and t in x["name"]]))
        o.append(sorted(x["name"] for x in lst if "pt-" not in x["name"]))
        o.append(sorted(set(k for x in lst for k in x)))
        # a user holding the role: deleting nulls role_id
        u = mkuser(side, "holder", None); pg("update za_users set role_id=$1 where id=$2", rid, u, write=True)
        o.append(go(h, side, n, "DELETE", f"/api/v1/roles/{rid}", **A))
        o.append(pg("select role_id from za_users where id=$1", u)[0]["role_id"])
        o.append(go(h, side, n, "DELETE", f"/api/v1/roles/{rid}", **A))
        o.append(pg("select count(*) c from za_roles where name like $1", f"pt-%-{t}")[0]["c"])
        o.append(sorted(TAGRE[t].sub("@", r["name"]) for r in pg("select name from za_roles where name like $1", f"pt-%-{t}")))
        return o
    h.scenario("roles CRUD + guards + db", roles)

    # ---------------------------------------------------------------- users
    def users(side, n):
        t = side.tag; o = []
        A, S = who(side, "admin"), who(side, "superadmin")
        sup_id = role_id("superadmin"); adm_id = role_id("admin"); usr_id = role_id("user")
        body = {"username": f"pt-new-{t}", "display_name": "N", "email": f"n-{t}@x.io", "password": "Secret-123456", "role_ids": [usr_id, usr_id]}
        o.append(go(h, side, n, "POST", "/api/v1/users", json=body, **A))
        uid = pg("select id from za_users where username=$1", f"pt-new-{t}")[0]["id"]
        o.append(go(h, side, n, "POST", "/api/v1/users", json=body, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={**body, "username": f"pt-s1-{t}", "role_ids": [sup_id]}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={**body, "username": f"pt-s2-{t}", "role_ids": [], "role_id": sup_id}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={**body, "username": f"pt-s3-{t}", "role_ids": [sup_id]}, **S))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={"username": f"pt-svc-{t}", "password": "Secret-123456", "role_id": adm_id, "is_service_account": True}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={"username": f"pt-bad-{t}", "password": "x", "role_ids": ["no-such-role"]}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={"username": f"pt-bad2-{t}", "password": "x", "role_id": "no-such"}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={"username": 1}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json={"username": "u", "password": "p", "role_ids": "x", "is_service_account": "maybe"}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", json=[1], **A))
        o.append(go(h, side, n, "POST", "/api/v1/users", content=b"nope", headers={"content-type": "text/plain"}, **A))
        rows = pg("select username,display_name,email,role_id is not null r,must_change_password,is_active,is_service_account,account_type,allowed_ips::text a,totp_secret from za_users where username like $1 order by username", f"pt-%-{t}")
        o.append([{k: (TAGRE[t].sub("@", str(v)) if isinstance(v, str) else v) for k, v in r.items()} for r in rows if r["username"].startswith(("pt-new", "pt-s", "pt-svc"))])
        o.append(sorted(r["role_id"] and r["name"] for r in pg("select ur.role_id, r.name from za_user_roles ur join za_roles r on r.id=ur.role_id where ur.user_id=$1", uid)))
        # update
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"display_name": "D2", "email": "e@x.io", "allowed_ips": ["10.0.0.0/8"], "ip_restriction_enabled": True, "single_session_enabled": True}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"role_ids": [adm_id]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"role_ids": [sup_id]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"role_ids": []}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"role_id": usr_id, "is_service_account": True}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"is_active": False}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"is_active": True, "password": "NewSecret-98765"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"password": ""}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"role_ids": ["nope"]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"role_id": "nope"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{uid}", json={"allowed_ips": "x", "is_active": "zz"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{Z}", json={}, **A))
        # superadmin target guard
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{side.ids['sup']}", json={"is_active": False}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{side.ids['sup']}", json={"display_name": "ok"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/{side.ids['sup']}", json={"password": "Reset-123456"}, **S))
        # last-superadmin guard: leave exactly this side's superadmin active
        others = [x for x in active_superadmins() if x != side.ids["sup"]]
        for x in others: pg("update za_users set is_active=false where id=$1", x, write=True)
        try:
            o.append(go(h, side, n, "PUT", f"/api/v1/users/{side.ids['sup']}", json={"is_active": False}, **S))
            o.append(go(h, side, n, "PUT", f"/api/v1/users/{side.ids['sup']}", json={"role_ids": [adm_id]}, **S))
            o.append(go(h, side, n, "DELETE", f"/api/v1/users/{side.ids['sup']}", **S))
            o.append(pg("select is_active from za_users where id=$1", side.ids["sup"])[0]["is_active"])
        finally:
            for x in others: pg("update za_users set is_active=true where id=$1", x, write=True)
        # list
        lst = side.req("GET", "/api/v1/users", **who(side, "user")).json()
        mine = [x for x in lst if t in x["username"] and x["username"].startswith("pt-new")]
        o.append(h.obs(side, side.req("GET", "/api/v1/users", **who(side, "user")), n, body=False))
        o.append(n.o(mine))
        o.append(sorted(set(k for x in lst for k in x)))
        # delete
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/{uid}", **A))
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/{uid}", **S))
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/{uid}", **S))
        o.append(pg("select count(*) c from za_user_roles where user_id=$1", uid)[0]["c"])
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/{side.ids['sup']}", user=side.ids["sup"], role="superadmin"))
        zu = mkuser(side, "zsync", None); pg("update za_users set zabbix_userid='42' where id=$1", zu, write=True)
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/{zu}", **S))
        return o
    h.scenario("users CRUD + guards + db", users)

    # ---------------------------------------------------------------- cross-side hash compatibility
    for a, b in ((h.py, h.rs), (h.rs, h.py)):
        nm = f"pt-x-{a.tag}"
        a_r = a.req("POST", "/api/v1/users", json={"username": nm, "password": "Cross-Pw-111111"}, **who(a, "admin"))
        l1 = b.req("POST", "/api/v1/auth/login", json={"username": nm, "password": "Cross-Pw-111111"}, ip=f"10.9.{1 if a is h.py else 2}.1")
        l2 = b.req("POST", "/api/v1/auth/login", json={"username": nm, "password": "wrong"}, ip=f"10.9.{1 if a is h.py else 2}.2")
        uid = pg("select id from za_users where username=$1", nm)[0]["id"]
        upd = b.req("PUT", f"/api/v1/users/{uid}", json={"password": "Cross-Pw-222222"}, **who(b, "admin"))
        l3 = a.req("POST", "/api/v1/auth/login", json={"username": nm, "password": "Cross-Pw-222222"}, ip=f"10.9.{1 if a is h.py else 2}.3")
        h.check(f"cross hash: {a.name} created -> {b.name} login; {b.name} reset -> {a.name} login",
                a_r.status == 201 and l1.status == 200 and l2.status == 401 and upd.status == 200 and l3.status == 200,
                f"{a_r.status} {l1.status} {l2.status} {upd.status} {l3.status}")
        hh = pg("select password_hash from za_users where username=$1", nm)[0]["password_hash"]
        h.check(f"argon2 parameters of {b.name}-written hash", hh.startswith("$argon2id$v=19$m=65536,t=3,p=4$"), hh)

    # ---------------------------------------------------------------- deprovision / mfa reset
    def dep(side, n):
        o = []; t = side.tag
        A, S = who(side, "admin"), who(side, "superadmin")
        u = mkuser(side, "dep", "user")
        stub()
        o.append(go(h, side, n, "POST", f"/api/v1/users/{u}/deprovision", **A))
        o.append(go(h, side, n, "POST", f"/api/v1/users/{u}/deprovision", headers={"X-User-Scopes": " other , deprovision "}, user=side.ids["adm"], role="admin", name=f"pt-adm-{t}"))
        o.append(go(h, side, n, "POST", f"/api/v1/users/{u}/deprovision", extra_id={"X-User-Scopes": " other , deprovision "}, user=side.ids["adm"], role="admin", name=f"pt-adm-{t}"))
        o.append(go(h, side, n, "POST", f"/api/v1/users/{Z}/deprovision", extra_id={"X-User-Scopes": "deprovision"}, user="u1", role="user"))
        o.append(go(h, side, n, "POST", f"/api/v1/users/{u}/deprovision", extra_id={"X-User-Scopes": "deprovision"}, user=side.ids["adm"], role="user", name="n"))
        o.append(pg("select is_active from za_users where id=$1", u)[0]["is_active"])
        o.append([{k: (n.s(v) if isinstance(v, str) else v) for k, v in e.items()} for e in stub()])
        o.append([dict(x, user_id=x["user_id"] == side.ids["adm"], resource_id=x["resource_id"] == u) for x in pg("select user_id,username,action,resource_type,resource_id,details::text d,result from za_audit_logs where resource_id=$1 and action='user.deprovision' order by seq", u)])
        # last superadmin
        others = [x for x in active_superadmins() if x != side.ids["sup"]]
        for x in others: pg("update za_users set is_active=false where id=$1", x, write=True)
        try:
            # a real superadmin's token (H-1: the caller's rank is read from the database), so the last-superadmin guard is reached
            o.append(go(h, side, n, "POST", f"/api/v1/users/{side.ids['sup']}/deprovision", extra_id={"X-User-Scopes": "deprovision"}, user=side.ids["sup"], role="admin"))
            # ... while an id that holds no role cannot disable a superadmin at all
            o.append(go(h, side, n, "POST", f"/api/v1/users/{side.ids['sup']}/deprovision", extra_id={"X-User-Scopes": "deprovision"}, user="u1", role="admin"))
        finally:
            for x in others: pg("update za_users set is_active=true where id=$1", x, write=True)
        # mfa reset
        pg("update za_users set mfa_method='totp', totp_secret='abc', totp_enabled=true where id=$1", u, write=True)
        o.append(go(h, side, n, "POST", f"/api/v1/users/{u}/mfa/reset", **A))
        o.append(go(h, side, n, "POST", f"/api/v1/users/{u}/mfa/reset", **S))
        o.append(pg("select mfa_method,totp_secret,totp_enabled,totp_secret_dek from za_users where id=$1", u))
        o.append(go(h, side, n, "POST", f"/api/v1/users/{Z}/mfa/reset", **S))
        o.append(pg("select action,resource_type,details::text d,result from za_audit_logs where resource_id=$1 and action='user.mfa_reset'", u))
        return [json.loads(TAGRE[t].sub("@", json.dumps(x, default=str))) for x in o]
    h.scenario("deprovision + mfa reset", dep)

    # ---------------------------------------------------------------- lockouts
    def lock(side, n):
        t = side.tag; o = []
        A = who(side, "admin")
        nm = f"pt-lk-{t}"
        for ip in (f"10.7.{1 if t=='py' else 2}.1", f"10.7.{1 if t=='py' else 2}.2"):
            for i in range(6):
                r = side.req("POST", "/api/v1/auth/login", json={"username": nm.upper(), "password": "bad"}, ip=ip)
                if i in (0, 4, 5): o.append([r.status, n.s(r.text)[:80]])
        r = side.req("GET", "/api/v1/users/lockouts", **A)
        mine = [x for x in r.json() if x["username"] == nm]
        for x in mine:
            h.check(f"lockout remaining ~900 ({side.name})", 890 <= x["remaining_seconds"] <= 900, str(x))
            x["remaining_seconds"] = "~900"; x["ips"] = sorted(i.replace("10.7.2.", "10.7.1.") for i in x["ips"])
        o.append(n.o(mine))
        o.append(go(h, side, n, "GET", "/api/v1/users/lockouts", **who(side, "user")))
        # real user locked, then admin unlock lets the right password in
        real = mkuser(side, "lk", "user")
        ip = f"10.7.{3 if t=='py' else 4}.1"
        for i in range(5):
            side.req("POST", "/api/v1/auth/login", json={"username": f"pt-lk-{t}", "password": "bad"}, ip=ip)
        o.append([side.req("POST", "/api/v1/auth/login", json={"username": f"pt-lk-{t}", "password": PW}, ip=ip).status])
        o.append(go(h, side, n, "POST", f"/api/v1/users/lockouts/{nm}/unlock", **who(side, "user")))
        o.append(json.loads(json.dumps(go(h, side, n, "POST", f"/api/v1/users/lockouts/{nm.upper()}/unlock", **A)).replace(nm.upper(), "PT-LK-@")))
        o.append(go(h, side, n, "POST", f"/api/v1/users/lockouts/{nm}/unlock", **A))
        o.append([side.req("POST", "/api/v1/auth/login", json={"username": nm, "password": PW}, ip=ip).status])
        o.append(pg("select count(*) c from za_login_attempts where key like $1", f"%{t}%")[0]["c"])
        o.append(pg("select action,resource_type,resource_id,details::text d from za_audit_logs where action='user.login_unlock' and resource_id like $1 order by seq", f"%{t}"))
        o.append(go(h, side, n, "POST", "/api/v1/users/lockouts/a%25b_c/unlock", **A))
        return json.loads(TAGRE[t].sub("@", json.dumps(o, default=str)))
    h.scenario("lockouts + admin unlock", lock)

    # ---------------------------------------------------------------- groups
    def groups(side, n):
        t = side.tag; o = []
        A, S, U = who(side, "admin"), who(side, "superadmin"), who(side, "user")
        sup_id = role_id("superadmin"); adm_id = role_id("admin")
        o.append(go(h, side, n, "POST", "/api/v1/users/groups", json={"name": f"pt-g1-{t}", "description": "d"}, **A))
        g1 = pg("select id from za_user_groups where name=$1", f"pt-g1-{t}")[0]["id"]
        o.append(go(h, side, n, "POST", "/api/v1/users/groups", json={"name": f"pt-g1-{t}"}, **A))
        o.append(go(h, side, n, "POST", "/api/v1/users/groups", json={"name": f"pt-g2-{t}"}, **A))
        g2 = pg("select id from za_user_groups where name=$1", f"pt-g2-{t}")[0]["id"]
        o.append(go(h, side, n, "POST", "/api/v1/users/groups", json={}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}", json={"name": f"pt-g2-{t}"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}", json={"name": f"pt-g1-{t}", "description": "dd"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{Z}", json={"name": "q"}, **A))
        o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{g1}/roles", **U))
        o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{Z}/roles", **U))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/roles", json={"role_ids": [adm_id, adm_id]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/roles", json={"role_ids": [sup_id]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/roles", json={"role_ids": ["nope"]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/roles", json={}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{Z}/roles", json={"role_ids": []}, **A))
        o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{g1}/roles", **U))
        # policies
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/policies", json={"setup_wizard": True, "single_session_enabled": "yes"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/policies", json={"mfa_enforced": True}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/policies", json={"mfa_enforced": True, "notifications_enabled": True, "ip_restriction_enabled": True}, **S))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/policies", json={}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/policies", json={"mfa_enforced": "x"}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{Z}/policies", json={}, **A))
        # ip restriction / notify
        for path, put in ((f"ip-restriction", {"cidrs": ["10.0.0.0/8", "::1/128"]}), ("notify-config", {"emails": ["a@x.io"], "min_severity": "critical"})):
            o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{g2}/{path}", **A))
            o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/{path}", json=put, **A))
            o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{g2}/{path}", **A))
            o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/{path}", json={"cidrs": 5, "emails": "q"}, **A))
            o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/{path}", json={}, **A))
            o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{Z}/{path}", **A))
            o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{Z}/{path}", json={}, **A))
            o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{g2}/{path}", **U))
        o.append(pg("select cidrs::text c from za_group_ip_restrictions where group_id=$1", g2))
        o.append(pg("select emails::text e,min_severity from za_group_notify_config where group_id=$1", g2))
        # members
        u1 = mkuser(side, "gm1", "user"); u2 = mkuser(side, "gm2", "user")
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/members", json={"user_ids": [u1, u2, u1]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/members", json={"user_ids": ["nope"]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g1}/members", json={}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{Z}/members", json={"user_ids": []}, **A))
        mem = side.req("GET", f"/api/v1/users/groups/{g1}/members", **U)
        o.append([mem.status, sorted(x["user_id"] for x in mem.json()) == sorted([u1, u2])])
        o.append(go(h, side, n, "GET", f"/api/v1/users/groups/{Z}/members", **U))
        # group granting superadmin: members change is superadmin-only
        pg("insert into za_group_roles (group_id, role_id) values ($1,$2)", g2, sup_id, write=True)
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/members", json={"user_ids": [u1]}, **A))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/members", json={"user_ids": [u1]}, **S))
        o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/members", json={"user_ids": []}, **S))
        pg("delete from za_group_roles where group_id=$1", g2, write=True)
        # last-superadmin via group roles
        others = [x for x in active_superadmins() if x != side.ids["sup"]]
        for x in others: pg("update za_users set is_active=false where id=$1", x, write=True)
        try:
            o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/roles", json={"role_ids": [sup_id]}, **S))
            o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/roles", json={"role_ids": []}, **S))
            pg("delete from za_user_roles where user_id=$1 and role_id=$2", side.ids["sup"], sup_id, write=True)
            o.append(go(h, side, n, "PUT", f"/api/v1/users/groups/{g2}/roles", json={"role_ids": [adm_id]}, **S))
        finally:
            pg("insert into za_user_roles (user_id, role_id) values ($1,$2) on conflict do nothing", side.ids["sup"], sup_id, write=True)
            for x in others: pg("update za_users set is_active=true where id=$1", x, write=True)
        # list + delete
        lst = side.req("GET", "/api/v1/users/groups", **U).json()
        o.append(n.o([x for x in lst if t in x["name"]]))
        o.append(sorted(set(k for x in lst for k in x)))
        pg("update za_user_groups set zabbix_usrgrpid='7' where id=$1", g2, write=True)
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/groups/{g2}", **S))
        pg("update za_user_groups set zabbix_usrgrpid=null where id=$1", g2, write=True)
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/groups/{g1}", **A))
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/groups/{g1}", **S))
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/groups/{g1}", **S))
        o.append(go(h, side, n, "DELETE", f"/api/v1/users/groups/{g2}", **S))
        o.append(pg("select count(*) c from za_user_group_members where group_id in ($1,$2)", g1, g2)[0]["c"])
        o.append(pg("select action,resource_type,details::text d,result from za_audit_logs where action like 'group.%' and resource_id in ($1,$2) order by seq", g1, g2))
        return json.loads(TAGRE[t].sub("@", json.dumps(o, default=str)))
    h.scenario("groups CRUD/policies/ip/notify/members/roles + db", groups)

    # ---------------------------------------------------------------- H-1: the caller's REAL rank decides
    def rank(side, n):
        """Every request carries X-User-Role: admin, as api-gateway vouches it for any write it lets through.
        What may be done is decided from the roles the caller really holds."""
        t = side.tag; o = []
        DENY_GRANT = {"detail": "you may not assign a role at or above your own"}
        DENY_TARGET = {"detail": "you may not change the roles, password, name, email, active flag, MFA, session or IP settings of an account whose role is at or above your own"}
        DENY_ROLE_RANK = {"detail": "you may not change or delete a role at or above your own"}
        DENY_ROLE_PERMS = {"detail": "you may not define a role that grants permissions you do not hold yourself"}
        DENY_GROUP = {"detail": "you may not change the roles or members of a group that carries a role at or above your own"}
        DENY_MEMBER = {"detail": "you may not change the group membership of an account whose role is at or above your own"}
        DENY_GROUP_IP = {"detail": "you may not change the IP restriction of a group with a member whose role is at or above your own"}
        rid = {r: role_id(r) for r in ("superadmin", "admin", "support", "user")}
        ids = {k: mkuser(side, f"rk-{k}", r) for k, r in (("sup", "support"), ("sup2", "support"), ("usr", "user"), ("adm", "admin"), ("adm2", "admin"), ("sa", "superadmin"), ("none", None))}
        SA = {"user": ids["sa"], "role": "superadmin", "name": f"pt-rk-sa-{t}"}
        side.req("POST", "/api/v1/roles", json={"name": f"pt-rk-helpdesk-{t}", "permissions": {"read": ["users"], "write": ["users"]}}, **SA)
        side.req("POST", "/api/v1/roles", json={"name": f"pt-rk-all-{t}", "permissions": {"all": True}}, **SA)
        cust, allr = role_id(f"pt-rk-helpdesk-{t}"), role_id(f"pt-rk-all-{t}")
        # ranked by what they grant: the "*" segment is all-access, a write support lacks is admin's
        side.req("POST", "/api/v1/roles", json={"name": f"pt-rk-wild-{t}", "permissions": {"perms": {"*": ["GET"]}}}, **SA)
        side.req("POST", "/api/v1/roles", json={"name": f"pt-rk-usersw-{t}", "permissions": {"perms": {"users": ["GET", "PUT", "POST"]}}}, **SA)
        wild, usersw = role_id(f"pt-rk-wild-{t}"), role_id(f"pt-rk-usersw-{t}")
        ids["cust"] = mkuser(side, "rk-cust"); pg("insert into za_user_roles (user_id, role_id) values ($1,$2)", ids["cust"], cust, write=True)
        ids["all"] = mkuser(side, "rk-all"); pg("insert into za_user_roles (user_id, role_id) values ($1,$2)", ids["all"], allr, write=True)
        # an admin only through a group
        ids["gadm"] = mkuser(side, "rk-gadm")
        for g in ("gadm", "plain"):
            side.req("POST", "/api/v1/users/groups", json={"name": f"pt-rk-{g}-{t}"}, **SA)
        gadm, gplain = (pg("select id from za_user_groups where name=$1", f"pt-rk-{g}-{t}")[0]["id"] for g in ("gadm", "plain"))
        pg("insert into za_group_roles (group_id, role_id) values ($1,$2)", gadm, rid["admin"], write=True)
        pg("insert into za_user_group_members (group_id, user_id) values ($1,$2)", gadm, ids["gadm"], write=True)

        def as_(k):   # the vouched header says admin, whoever is asking
            return {"user": ids[k], "role": "admin", "name": f"pt-rk-{k}-{t}"}

        def roles_of(u):
            return sorted(r["name"] for r in pg("select r.name from za_user_roles ur join za_roles r on r.id=ur.role_id where ur.user_id=$1", u))

        def call(label, want, body, k, method, path, **kw):
            r = side.req(method, path, **as_(k), **kw)
            o.append(h.obs(side, r, n))
            h.check(f"rank: {label} on {t}", r.status == want and (body is None or r.json() == body), [r.status, r.text[:160]])
            return r

        U = "/api/v1/users"
        # --- granting: nothing at or above your own rank
        call("support cannot make itself admin (its own account is at its own rank)", 403, DENY_TARGET, "sup", "PUT", f"{U}/{ids['sup']}", json={"role_ids": [rid["support"], rid["admin"]]})
        call("support cannot make a user admin", 403, DENY_GRANT, "sup", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["admin"]]})
        call("support cannot grant its own rank", 403, DENY_GRANT, "sup", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["user"], rid["support"]]})
        call("support cannot grant an all-access custom role", 403, DENY_GRANT, "sup", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["user"], allr]})
        call("support cannot set the legacy role_id to admin", 403, DENY_GRANT, "sup", "PUT", f"{U}/{ids['usr']}", json={"role_id": rid["admin"]})
        call("support cannot create an admin", 403, DENY_GRANT, "sup", "POST", U, json={"username": f"pt-rk-new1-{t}", "password": "Passw0rd!x-Long1", "role_ids": [rid["admin"]]})
        call("support cannot create an admin through role_id", 403, DENY_GRANT, "sup", "POST", U, json={"username": f"pt-rk-new2-{t}", "password": "Passw0rd!x-Long1", "role_id": rid["admin"]})
        call("admin cannot create another admin", 403, DENY_GRANT, "adm", "POST", U, json={"username": f"pt-rk-new3-{t}", "password": "Passw0rd!x-Long1", "role_ids": [rid["admin"]]})
        call("support cannot grant a wildcard custom role", 403, DENY_GRANT, "sup", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["user"], wild]})
        call("admin cannot grant a wildcard custom role", 403, DENY_GRANT, "adm", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["user"], wild]})
        call("support cannot grant a custom role that creates users", 403, DENY_GRANT, "sup", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["user"], usersw]})
        call("admin cannot grant a custom role of admin rank", 403, DENY_GRANT, "adm", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["user"], usersw]})
        call("a custom-role holder ranks as user: changes nobody's roles", 403, DENY_TARGET, "cust", "PUT", f"{U}/{ids['none']}", json={"role_ids": [rid["user"]]})
        call("a custom-role holder creates no account with a role", 403, DENY_GRANT, "cust", "POST", U, json={"username": f"pt-rk-new4-{t}", "password": "Passw0rd!x-Long1", "role_ids": [rid["user"]]})
        call("an id with no role grants nothing", 403, None, "none", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [rid["support"]]})
        call("an all-access custom role is not a superadmin: cannot grant admin's peer rank 0", 403, None, "all", "PUT", f"{U}/{ids['usr']}", json={"role_ids": [allr]})
        o.append([roles_of(ids[k]) for k in ("sup", "usr", "none")])
        h.check(f"rank: nothing was granted on {t}", [roles_of(ids[k]) for k in ("sup", "usr", "none")] == [["support"], ["user"], []], o[-1])
        o.append(pg("select count(*) c from za_users where username like $1", f"pt-rk-new%-{t}")[0]["c"])
        h.check(f"rank: no account was created on {t}", o[-1] == 0, o[-1])
        # --- what stays allowed
        call("support may grant user and a plain custom role", 200, None, "sup", "PUT", f"{U}/{ids['none']}", json={"role_ids": [rid["user"], cust]})
        call("admin may grant support", 200, None, "adm", "PUT", f"{U}/{ids['none']}", json={"role_ids": [rid["support"]]})
        call("admin may create a support account", 201, None, "adm", "POST", U, json={"username": f"pt-rk-ok-{t}", "password": "Passw0rd!x-Long1", "role_ids": [rid["support"]]})
        call("superadmin may grant admin", 200, None, "sa", "PUT", f"{U}/{ids['none']}", json={"role_ids": [rid["admin"]]})
        call("superadmin may take it away again", 200, None, "sa", "PUT", f"{U}/{ids['none']}", json={"role_ids": []})
        # --- changing an account at or above your own rank
        for label, body in (("password", {"password": "N3w-Passw0rd!x"}), ("active flag", {"is_active": False}), ("roles", {"role_ids": [rid["user"]]}),
                            ("allowed_ips", {"allowed_ips": ["10.0.0.0/8"]}), ("ip_restriction_enabled", {"ip_restriction_enabled": True}),
                            ("email", {"email": "taken-over@example.org"}), ("display name", {"display_name": "Renamed By Someone Below"}), ("single-session setting", {"single_session_enabled": True}),
                            ("service-account flag", {"is_service_account": True})):
            call(f"support cannot change an admin's {label}", 403, DENY_TARGET, "sup", "PUT", f"{U}/{ids['adm']}", json=body)
            call(f"support cannot change a peer's {label}", 403, DENY_TARGET, "sup", "PUT", f"{U}/{ids['sup2']}", json=body)
            call(f"admin cannot change another admin's {label}", 403, DENY_TARGET, "adm", "PUT", f"{U}/{ids['adm2']}", json=body)
            call(f"admin cannot change a group-made admin's {label}", 403, DENY_TARGET, "adm", "PUT", f"{U}/{ids['gadm']}", json=body)
        call("admin cannot change a superadmin's password (the older guard answers)", 403, {"detail": "only a superadmin may modify a superadmin account"}, "adm", "PUT", f"{U}/{ids['sa']}", json={"password": "N3w-Passw0rd!x"})
        call("admin cannot restrict a superadmin's IPs", 403, DENY_TARGET, "adm", "PUT", f"{U}/{ids['sa']}", json={"allowed_ips": ["10.0.0.0/8"]})
        o.append(pg("select username, is_active, allowed_ips::text a, ip_restriction_enabled e from za_users where id = any($1::text[]) order by username", [ids[k] for k in ("adm", "adm2", "sup2", "gadm", "sa")]))
        h.check(f"rank: none of those accounts changed on {t}", all(x["is_active"] and x["a"] in ("[]", "null", None) and not x["e"] for x in o[-1]), o[-1])
        o.append(pg("select count(*) c from za_users where display_name = 'Renamed By Someone Below'")[0]["c"])
        h.check(f"rank: nobody was renamed on {t}", o[-1] == 0, o[-1])
        call("admin may rename an account below its rank", 200, None, "adm", "PUT", f"{U}/{ids['usr']}", json={"display_name": "Renamed From Above"})
        o.append(pg("select username, email, single_session_enabled s, is_service_account v, account_type y from za_users where id = any($1::text[]) order by username", [ids[k] for k in ("adm", "adm2", "sup2", "gadm")]))
        h.check(f"rank: nor their email, session or service settings on {t}", all(x["email"] == "" and not x["s"] and not x["v"] for x in o[-1]), o[-1])
        call("support may change a user's email", 200, None, "sup", "PUT", f"{U}/{ids['usr']}", json={"email": "usr@example.org"})
        # the edit form resends the account as it is: that is not a change
        call("support may resend an admin unchanged", 200, None, "sup", "PUT", f"{U}/{ids['adm']}",
             json={"is_active": True, "role_ids": [rid["admin"]], "allowed_ips": [], "ip_restriction_enabled": False})
        call("support may not rename an admin, even with nothing else changed", 403, DENY_TARGET, "sup", "PUT", f"{U}/{ids['adm']}",
             json={"display_name": "renamed", "is_active": True, "role_ids": [rid["admin"]], "allowed_ips": [], "ip_restriction_enabled": False})
        call("support may reset a user's password", 200, None, "sup", "PUT", f"{U}/{ids['usr']}", json={"password": "N3w-Passw0rd!x"})
        call("admin may deactivate a support account", 200, None, "adm", "PUT", f"{U}/{ids['sup2']}", json={"is_active": False})
        call("admin may reactivate it", 200, None, "adm", "PUT", f"{U}/{ids['sup2']}", json={"is_active": True})
        # --- superadmin-only writes look at the real role too
        call("header-admin support cannot delete a user", 403, None, "sup", "DELETE", f"{U}/{ids['usr']}")
        call("admin cannot reset MFA", 403, None, "adm", "POST", f"{U}/{ids['usr']}/mfa/reset")
        call("admin cannot delete a group", 403, None, "adm", "DELETE", f"{U}/groups/{gplain}")
        r = side.req("DELETE", f"{U}/{ids['usr']}", user=ids["sup"], role="superadmin", name="x")
        o.append(h.obs(side, r, n)); h.check(f"rank: X-User-Role superadmin without the role deletes nothing on {t}", r.status == 403 and r.json() == {"detail": "superadmin role required"}, [r.status, r.text[:120]])
        for k, path in (("sup", f"{U}/{ids['usr']}/mfa/reset"),):
            r = side.req("POST", path, user=ids[k], role="superadmin", name="x")
            o.append(h.obs(side, r, n)); h.check(f"rank: nor resets MFA on {t}", r.status == 403, [r.status, r.text[:120]])
        r = side.req("DELETE", f"{U}/groups/{gplain}", user=ids["adm"], role="superadmin", name="x")
        o.append(h.obs(side, r, n)); h.check(f"rank: nor deletes a group on {t}", r.status == 403, [r.status, r.text[:120]])
        call("support cannot disable an admin by deprovision", 403, DENY_TARGET, "sup", "POST", f"{U}/{ids['adm']}/deprovision", extra_id={"X-User-Scopes": "deprovision"})
        # --- roles: only a real superadmin defines an all-access or reveal role
        call("admin cannot create an all-access role", 403, None, "adm", "POST", "/api/v1/roles", json={"name": f"pt-rk-x-{t}", "permissions": {"all": True}})
        call("admin cannot turn a role into all-access", 403, None, "adm", "PUT", f"/api/v1/roles/{cust}", json={"permissions": {"all": True}})
        R = "/api/v1/roles"
        call("admin cannot create a wildcard role", 403, None, "adm", "POST", R, json={"name": f"pt-rk-x-{t}", "permissions": {"perms": {"*": ["GET"]}}})
        call("admin cannot define a role with a write it lacks", 403, DENY_ROLE_PERMS, "adm", "POST", R, json={"name": f"pt-rk-x-{t}", "permissions": {"perms": {"users": ["POST"]}}})
        call("nor one that reaches its own rank", 403, DENY_ROLE_PERMS, "adm", "POST", R, json={"name": f"pt-rk-x-{t}", "permissions": {"perms": {"access-reviews": ["DELETE"]}}})
        call("admin cannot give a role a write it lacks", 403, DENY_ROLE_PERMS, "adm", "PUT", f"{R}/{cust}", json={"permissions": {"perms": {"roles": ["PUT"]}}})
        call("admin cannot edit a role of its own rank", 403, DENY_ROLE_RANK, "adm", "PUT", f"{R}/{usersw}", json={"description": "x"})
        call("admin cannot delete a role of its own rank", 403, DENY_ROLE_RANK, "adm", "DELETE", f"{R}/{usersw}")
        call("admin cannot delete a wildcard role", 403, DENY_ROLE_RANK, "adm", "DELETE", f"{R}/{wild}")
        call("a role holder cannot edit the role it holds", 403, {"detail": "you may not change a role you hold yourself"}, "cust", "PUT", f"{R}/{cust}", json={"description": "mine"})
        call("support cannot define a role with an admin's write", 403, DENY_ROLE_PERMS, "sup", "POST", R, json={"name": f"pt-rk-x-{t}", "permissions": {"perms": {"audit": ["GET"]}}})
        o.append(pg("select name, description, permissions::text p from za_roles where name like $1 order by name", f"pt-rk-%-{t}"))
        h.check(f"rank: no role was created or changed on {t}", [x["name"].rsplit("-", 1)[0] for x in o[-1]] == ["pt-rk-all", "pt-rk-helpdesk", "pt-rk-usersw", "pt-rk-wild"]
                and all(x["description"] in ("", None) for x in o[-1]), o[-1])
        call("admin may define a role within what it holds", 201, None, "adm", "POST", R, json={"name": f"pt-rk-ro-{t}", "permissions": {"perms": {"hosts": ["GET", "POST"], "audit": ["GET"]}}})
        call("admin may edit a role below its rank", 200, None, "adm", "PUT", f"{R}/{cust}", json={"description": "helpdesk"})
        call("superadmin may edit and delete any custom role", 200, None, "sa", "PUT", f"{R}/{usersw}", json={"permissions": {"perms": {"users": ["GET", "PUT", "POST", "DELETE"]}}})
        call("superadmin deletes it", 204, None, "sa", "DELETE", f"{R}/{usersw}")
        # --- lifting a lockout is a change to the account
        call("support cannot unlock an admin", 403, DENY_TARGET, "sup", "POST", f"{U}/lockouts/pt-rk-adm-{t}/unlock")
        call("support cannot unlock a peer", 403, DENY_TARGET, "sup", "POST", f"{U}/lockouts/PT-RK-SUP2-{t}/unlock")
        call("admin cannot unlock another admin", 403, DENY_TARGET, "adm", "POST", f"{U}/lockouts/pt-rk-adm2-{t}/unlock")
        call("support may unlock a user", 200, None, "sup", "POST", f"{U}/lockouts/pt-rk-usr-{t}/unlock")
        call("anyone may clear their own name's lockout rows", 200, None, "sup", "POST", f"{U}/lockouts/pt-rk-sup-{t}/unlock")
        # --- groups: roles
        G = f"{U}/groups"
        call("support cannot bind admin to a group", 403, DENY_GRANT, "sup", "PUT", f"{G}/{gplain}/roles", json={"role_ids": [rid["admin"]]})
        call("admin cannot bind admin to a group", 403, DENY_GRANT, "adm", "PUT", f"{G}/{gplain}/roles", json={"role_ids": [rid["admin"]]})
        call("admin cannot bind superadmin to a group (the older guard answers)", 403, None, "adm", "PUT", f"{G}/{gplain}/roles", json={"role_ids": [rid["superadmin"]]})
        call("admin cannot unbind roles from a group that makes admins", 403, DENY_GROUP, "adm", "PUT", f"{G}/{gadm}/roles", json={"role_ids": []})
        call("admin may bind support to a group", 200, None, "adm", "PUT", f"{G}/{gplain}/roles", json={"role_ids": [rid["support"]]})
        call("support cannot touch a group that carries its own rank", 403, DENY_GROUP, "sup", "PUT", f"{G}/{gplain}/roles", json={"role_ids": []})
        call("superadmin may bind admin to a group", 200, None, "sa", "PUT", f"{G}/{gplain}/roles", json={"role_ids": [rid["admin"]]})
        # --- groups: members
        call("support cannot join the admin group", 403, DENY_GROUP, "sup", "PUT", f"{G}/{gadm}/members", json={"user_ids": [ids["gadm"], ids["sup"]]})
        call("admin cannot add a user to the admin group", 403, DENY_GROUP, "adm", "PUT", f"{G}/{gadm}/members", json={"user_ids": [ids["gadm"], ids["usr"]]})
        call("admin cannot empty the admin group", 403, DENY_GROUP, "adm", "PUT", f"{G}/{gadm}/members", json={"user_ids": []})
        call("superadmin clears the roles of the plain group", 200, None, "sa", "PUT", f"{G}/{gplain}/roles", json={"role_ids": []})
        call("support cannot move an admin into a group", 403, DENY_MEMBER, "sup", "PUT", f"{G}/{gplain}/members", json={"user_ids": [ids["adm"]]})
        call("support may put a user into a plain group", 200, None, "sup", "PUT", f"{G}/{gplain}/members", json={"user_ids": [ids["usr"]]})
        call("admin may add a support account next to it", 200, None, "adm", "PUT", f"{G}/{gplain}/members", json={"user_ids": [ids["usr"], ids["sup2"]]})
        call("support cannot remove its peer, though the user stays", 403, DENY_MEMBER, "sup", "PUT", f"{G}/{gplain}/members", json={"user_ids": [ids["usr"]]})
        call("support resending the same members changes nothing and is allowed", 200, None, "sup", "PUT", f"{G}/{gplain}/members", json={"user_ids": [ids["sup2"], ids["usr"]]})
        o.append(sorted(x["user_id"] == ids["gadm"] for x in pg("select user_id from za_user_group_members where group_id=$1", gadm)))
        h.check(f"rank: the admin group still has exactly its one member on {t}", o[-1] == [True], o[-1])
        # --- groups: IP restriction and its switch reach every member
        call("support cannot restrict a group with a peer in it", 403, DENY_GROUP_IP, "sup", "PUT", f"{G}/{gplain}/ip-restriction", json={"cidrs": ["10.0.0.0/8"]})
        call("support cannot switch the restriction on either", 403, DENY_GROUP_IP, "sup", "PUT", f"{G}/{gplain}/policies", json={"ip_restriction_enabled": True})
        call("admin may restrict a group of support and users", 200, None, "adm", "PUT", f"{G}/{gplain}/ip-restriction", json={"cidrs": ["10.0.0.0/8"]})
        call("support resending the same list is not a change", 200, None, "sup", "PUT", f"{G}/{gplain}/ip-restriction", json={"cidrs": ["10.0.0.0/8"]})
        call("admin cannot restrict the admin group", 403, DENY_GROUP_IP, "adm", "PUT", f"{G}/{gadm}/ip-restriction", json={"cidrs": ["10.0.0.0/8"]})
        call("superadmin may", 200, None, "sa", "PUT", f"{G}/{gadm}/ip-restriction", json={"cidrs": ["10.0.0.0/8"]})
        # --- groups: name, policies and alert recipients
        DENY_SET = {"detail": "you may not change a group that carries a role, or has a member whose role is, at or above your own"}
        call("support cannot rename the admin group", 403, DENY_SET, "sup", "PUT", f"{G}/{gadm}", json={"name": f"pt-rk-ren-{t}", "description": ""})
        call("admin cannot rename the admin group", 403, DENY_SET, "adm", "PUT", f"{G}/{gadm}", json={"name": f"pt-rk-ren-{t}", "description": ""})
        call("support cannot rename a group with a peer in it", 403, DENY_SET, "sup", "PUT", f"{G}/{gplain}", json={"name": f"pt-rk-ren-{t}", "description": ""})
        call("support cannot redirect its alerts", 403, DENY_SET, "sup", "PUT", f"{G}/{gplain}/notify-config", json={"emails": ["x@evil.test"], "min_severity": "high"})
        h.check(f"rank: a refused notify change creates no row on {t}", pg("select count(*) c from za_group_notify_config where group_id=$1", gplain)[0]["c"] == 0, "")
        call("support sending the defaults changes nothing", 200, None, "sup", "PUT", f"{G}/{gplain}/notify-config", json={"emails": [], "min_severity": "medium"})
        call("support cannot switch off its single-session policy", 403, DENY_SET, "sup", "PUT", f"{G}/{gplain}/policies", json={"single_session_enabled": True})
        call("admin may set the alerts of a group of support and users", 200, None, "adm", "PUT", f"{G}/{gplain}/notify-config", json={"emails": ["ops@example.com"], "min_severity": "high"})
        call("superadmin may set the admin group's", 200, None, "sa", "PUT", f"{G}/{gadm}/notify-config", json={"emails": ["ops@example.com"], "min_severity": "high"})
        # --- the Zabbix sync returns passwords: only a real superadmin
        SO = {"detail": "superadmin role required"}
        for k in ("sup", "adm", "all", "none"):
            call(f"{k} cannot run the Zabbix sync", 403, SO, k, "POST", f"{U}/sync-from-zabbix")
        return [json.loads(TAGRE[t].sub("@", json.dumps(x, default=str))) for x in o]
    h.scenario("H-1: privilege from the caller's real roles", rank)

    # ---------------------------------------------------------------- sync-from-zabbix
    srv = HTTPServer(("0.0.0.0", 9911), ZH)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    me = urllib.parse.urlparse(os.environ["PY_URL"]).hostname
    old = pg("select value::text v from za_settings where key='integration'")
    def sync(side, n):
        t = side.tag; o = []
        A = who(side, "superadmin")
        ZTAG["v"] = t; ZTAG.pop("err", None); ZLOG.clear()
        pg("delete from za_settings where key='integration'", write=True)
        o.append(go(h, side, n, "POST", "/api/v1/users/sync-from-zabbix", **A))
        pg("insert into za_settings (key,value) values ('integration', $1::text::json)", json.dumps({"zabbix_api_url": f"http://{me}:9911/", "zabbix_api_token": " ztok "}), write=True)
        # first sync: every new account gets its own random password, returned once in default_password
        r = side.req("POST", "/api/v1/users/sync-from-zabbix", **A)
        j = r.json() or {}
        new = j.get("new_accounts") or []
        pws = {a["username"]: a["default_password"] for a in new}
        shape = all(re.fullmatch(r"[A-Za-z0-9_-]{24}", p or "") for p in pws.values())
        h.check(f"sync-from-zabbix ({side.name}): one random password per new account, never the shipped default",
                r.status == 200 and len(new) >= 2 and shape and len(set(pws.values())) == len(new) and all(sorted(a) == ["default_password", "username"] for a in new)
                and not any("seyalrun" in p.lower() for p in pws.values()), f"{r.status} {str(j)[:300]}")
        for a in new: a["default_password"] = "<random-24>" if re.fullmatch(r"[A-Za-z0-9_-]{24}", a["default_password"] or "") else a["default_password"]
        o.append([r.status, json.loads(TAGRE[t].sub("@", json.dumps(j)))])
        o.append(go(h, side, n, "POST", "/api/v1/users/sync-from-zabbix", **A))  # idempotent: nothing new, no passwords
        # an account an earlier version left on the shipped default gets its own password; one that
        # already chose a password does not
        from argon2 import PasswordHasher
        dflt = PasswordHasher().hash("seyalrun"); legacy, chosen = (sorted(pws) + ["", ""])[:2]
        keep = pg("select username, password_hash from za_users where username = any($1)", [legacy, chosen])
        pg("update za_users set password_hash=$2, must_change_password=(username=$3) where username = any($1)", [legacy, chosen], dflt, legacy, write=True)
        r = side.req("POST", "/api/v1/users/sync-from-zabbix", **A); again = (r.json() or {}).get("new_accounts") or []
        h.check(f"sync-from-zabbix ({side.name}): only the unclaimed shipped default is replaced",
                [a["username"] for a in again] == [legacy] and re.fullmatch(r"[A-Za-z0-9_-]{24}", again[0]["default_password"] or "") is not None, str(r.text)[:300])
        h.check(f"sync-from-zabbix ({side.name}): a chosen password is untouched", pg("select password_hash h from za_users where username=$1", chosen)[0]["h"] == dflt, "")
        for x in keep:
            pg("update za_users set password_hash=$2, must_change_password=true where username=$1", x["username"], x["password_hash"], write=True)
        aud = pg("select details::text d from za_audit_logs where action='user.zabbix_sync' and user_id=$1 order by created_at desc limit 1", side.ids["sup"])
        h.check(f"sync-from-zabbix ({side.name}): audited by name, without the password", bool(aud) and legacy in aud[0]["d"] and again[0]["default_password"] not in aud[0]["d"], str(aud)[:200])
        o.append(n.o(list(ZLOG)))
        o.append(pg("select username,display_name,must_change_password,is_active,account_type from za_users where username like $1 order by username", f"pt-zu%-{t}"))
        o.append(pg("select g.name, (select count(*) from za_user_group_members m where m.group_id=g.id) c from za_user_groups g where g.name like $1 order by 1", f"pt-zg%-{t}"))
        # sign in through the OTHER service: the old shared default is refused, the returned password works
        # once and forces a change; a second account's password is not this account's
        other = h.rs if side is h.py else h.py
        first, second = sorted(pws)[:2] if len(pws) >= 2 else (f"pt-zu1-{t}", f"pt-zu2-{t}")
        L = lambda user, pw, k: other.req("POST", "/api/v1/auth/login", json={"username": user, "password": pw}, ip=f"10.6.{1 if t=='py' else 2}.{k}")
        r0, r1, r2 = L(first, "seyalrun", 1), L(first, pws.get(second, "x"), 2), L(first, pws.get(first, "x"), 3)
        o.append([r0.status, r1.status, r2.status, r2.json()["user"]["must_change_password"] if r2.status == 200 else None])
        h.check(f"sync-from-zabbix ({side.name} -> {other.name}): 'seyalrun' and another account's password are refused, the account's own works and must be changed",
                r0.status == 401 and r1.status == 401 and r2.status == 200 and r2.json()["user"]["must_change_password"] is True, f"{r0.status} {r1.status} {r2.status}")
        row = pg("select password_hash, must_change_password from za_users where username=$1", first)
        h.check(f"sync-from-zabbix ({side.name}): the password is stored only as an argon2 hash", bool(row) and row[0]["password_hash"].startswith("$argon2") and pws.get(first, "?") not in row[0]["password_hash"])
        ZTAG["err"] = True
        o.append(go(h, side, n, "POST", "/api/v1/users/sync-from-zabbix", **A))
        return json.loads(TAGRE[t].sub("@", json.dumps(o, default=str)))
    h.scenario("sync-from-zabbix", sync)
    pg("delete from za_settings where key='integration'", write=True)
    for r in old:
        pg("insert into za_settings (key,value) values ('integration', $1::text::json)", r["v"], write=True)
    srv.shutdown()
