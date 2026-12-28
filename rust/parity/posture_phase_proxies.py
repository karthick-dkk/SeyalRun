# Phase "proxies": CRUD under /posture/patch-proxies (app/api/proxies.py + app/proxy_core.py validation).
# exec'd by posture_diff.py with a copy of its globals (case, update_case, compare_db, exec_sql, S, P, ...).
import time as _time


def proxy_body(**kw):
    b = {"name": "proxy-1", "url": "http://proxy.example.com:3128", "families": ["apt", "dnf"], "no_proxy": ["10.0.0.0/8", "internal.example"],
         "credential_id": None, "mode": "keep", "group_ids": ["g-web"], "tag_selectors": ["env=prod"], "enabled": True}
    b.update(kw)
    return {k: v for k, v in b.items() if v is not ...}


def phase_proxies():
    base = P + "/patch-proxies"
    auth_cases(base)
    auth_cases(base, "POST", json_body=proxy_body())
    for nm, h in (("admin", ADMIN), ("support", SUPPORT), ("limited", LIMITED), ("vouched", VOUCHED), ("kiosk admin", KIOSK)):
        case(f"list proxies empty as {nm}", "GET", base, headers=h)
    case("create proxy as support is 403", "POST", base, headers=SUPPORT, json_body=proxy_body())
    case("create proxy ok", "POST", base, headers=ADMIN, json_body=proxy_body())
    case("create proxy duplicate name", "POST", base, headers=ADMIN, json_body=proxy_body())
    case("create proxy ok with a login", "POST", base, headers=SUPER, json_body=proxy_body(name="proxy-2", credential_id="c-ok", mode="rollout", families=["zypper", "apt"]))
    case("create proxy minimal", "POST", base, headers=ADMIN, json_body={"name": "p3", "url": "https://p3.example"})
    case("create proxy audit down is 503", "POST", base, headers=ADMIN, json_body=proxy_body(name="x1"), ctl={"audit_fail": True})
    for nm, kw in {
        "name capitals": dict(name="Bad"), "name too long": dict(name="a" * 41), "name empty": dict(name=""),
        "url ftp": dict(url="ftp://p.example"), "url with login": dict(url="http://u:p@p.example:3128"),
        "url with path": dict(url="http://p.example/x"), "url port 0": dict(url="http://p.example:0"),
        "url port huge": dict(url="http://p.example:70000"), "url too long": dict(url="http://" + "a" * 300),
        "families empty": dict(families=[]), "families bad": dict(families=["apk"]), "families too many": dict(families=["apt", "dnf", "zypper", "apt"]),
        "no_proxy bad entry": dict(no_proxy=["bad host!"]), "no_proxy bad cidr": dict(no_proxy=["10.0.0.0/33"]),
        "no_proxy too many": dict(no_proxy=["h%d.example" % i for i in range(51)]), "mode bad": dict(mode="sometimes"),
        "tag selector bad": dict(tag_selectors=["=x"]), "group_ids wrong type": dict(group_ids="g-web"),
        "group_ids too many": dict(group_ids=[str(i) for i in range(201)]), "credential gone": dict(name="c1", credential_id="c-gone"),
        "credential ssh key": dict(name="c2", credential_id="c-key"), "credential without user": dict(name="c3", credential_id="c-nouser"),
        "credential not authorized": dict(name="c4", credential_id="c-deny"), "credential id too long": dict(credential_id="c" * 37),
        "enabled junk": dict(enabled="maybe"), "url missing": dict(url=...), "all missing": None,
    }.items():
        case(f"create proxy invalid: {nm}", "POST", base, headers=ADMIN, json_body=({} if kw is None else proxy_body(**kw)))
    case("create proxy: body not an object", "POST", base, headers=ADMIN, json_body=[1])
    case("create proxy: invalid json", "POST", base, headers={**ADMIN, "content-type": "application/json"}, content=b'{"name": ')
    case("create proxy: credentials upstream down", "POST", base, headers=ADMIN, json_body=proxy_body(name="c5", credential_id="c-ok"),
         ctl={"routes": {"GET /api/v1/internal/credentials/c-ok": {"status": 500, "body": {"detail": "vault down"}}}})
    for nm, h in (("admin", ADMIN), ("limited", LIMITED)):
        case(f"list proxies as {nm}", "GET", base, headers=h)
    case("list proxies: inventory down gives hosts null", "GET", base, headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts": {"status": 500, "body": {}}}})
    case("list proxies: a credential is gone", "GET", base, headers=ADMIN, ctl={"routes": {"GET /api/v1/internal/credentials/*": {"status": 404, "body": {}}}})
    upd = dict(seg="patch-proxies", col="name", table="posture_patch_proxies")
    update_case("update proxy ok", key="proxy-1", body=proxy_body(url="http://proxy2.example.com:8080"), headers=ADMIN, **upd)
    update_case("update proxy no change", key="proxy-1", body=proxy_body(url="http://proxy2.example.com:8080"), headers=ADMIN, **upd)
    update_case("update proxy as another editor", key="proxy-1", body=proxy_body(url="http://proxy2.example.com:8080", enabled=False), headers=SUPER, **upd)
    update_case("update proxy duplicate name", key="proxy-1", body=proxy_body(name="proxy-2"), headers=ADMIN, **upd)
    update_case("update proxy invalid", key="proxy-1", body=proxy_body(mode="x"), headers=ADMIN, **upd)
    update_case("update proxy login not authorized", key="proxy-2", body=proxy_body(name="proxy-2", credential_id="c-deny"), headers=ADMIN, **upd)
    update_case("update proxy as support is 403", key="proxy-1", body=proxy_body(), headers=SUPPORT, **upd)
    case("update unknown proxy is 404", "PUT", base + "/nope", headers=ADMIN, json_body=proxy_body())
    case("update unknown proxy with invalid body is 422", "PUT", base + "/nope", headers=ADMIN, json_body={})
    # a mirror reached through proxy-1 keeps it from being deleted
    ids = asyncio.run(_ids("posture_patch_proxies", "name"))
    _now = "now()"
    for k in ("py", "rs"):
        pid = ids[k].get("proxy-1", "")
        sql = ("INSERT INTO posture_patch_repos (id,slug,family,base_url,suite,components,gpg_key,group_ids,proxy_id,enabled,editor_ids,created_at,updated_at) "
               f"VALUES ('rp-1','via-proxy','deb','https://m.example/u','jammy','main','k','[]','{pid}',true,'[]',{_now},{_now})")
        async def go(k=k, sql=sql):
            conn = await S[k].db()
            try:
                await conn.execute(sql)
            finally:
                await conn.close()
        asyncio.run(go())
    case("list proxies with a mirror", "GET", base, headers=ADMIN)
    update_case("delete proxy in use by a mirror is 409", key="proxy-1", body=None, headers=ADMIN, method="DELETE", **upd)
    case("delete unknown proxy", "DELETE", base + "/nope", headers=ADMIN)
    update_case("delete proxy as support is 403", key="p3", body=None, headers=SUPPORT, method="DELETE", **upd)
    update_case("delete proxy audit down", key="p3", body=None, headers=ADMIN, method="DELETE", ctl={"audit_fail": True}, **upd)
    update_case("delete proxy", key="p3", body=None, headers=ADMIN, method="DELETE", **upd)
    compare_db("proxies", [("posture_patch_proxies", "name")])


phase("proxies", phase_proxies)
