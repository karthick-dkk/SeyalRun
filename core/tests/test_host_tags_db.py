"""Host tags and access by tag on a REAL PostgreSQL.

identity-service, inventory-service and terminal-service run in-process over ASGI;
every service-to-service call (identity -> inventory tag/group membership,
terminal -> identity authz, inventory reveal -> identity resolve, inventory ->
identity audit) goes through a router transport to the real app. Schemas come
from the real alembic migrations, including a down/up of identity 025 and
inventory 015.

Opt-in, same variables as test_host_tree_db.py (POSTURE_TEST_DB_HOST ...). Uses
its own database names so it can share a server with the other DB suites.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

if not os.environ.get("POSTURE_TEST_DB_HOST"):
    pytest.skip("POSTURE_TEST_DB_HOST not set (opt-in DB test)", allow_module_level=True)
for _mod in ("fastapi", "sqlalchemy", "asyncpg", "alembic", "httpx", "jwt"):
    pytest.importorskip(_mod)
from gwsign import SignedTransport  # noqa: E402

CORE = Path(__file__).resolve().parent.parent
SVCS = CORE / "services"
SECRET = "tags-test-secret-" + "x" * 32
DBS = {"identity": "tags_identity_test", "inventory": "tags_inventory_test", "terminal": "tags_terminal_test"}
PKGS = {"identity": "tags_idsvc", "inventory": "tags_invsvc", "terminal": "tags_termsvc"}
DIRS = {"identity": "identity-service", "inventory": "inventory-service", "terminal": "terminal-service"}


def _env() -> dict[str, str]:
    return {
        "DB_ENGINE": "postgres", "DB_SSLMODE": "disable", "DB_HOST": os.environ["POSTURE_TEST_DB_HOST"],
        "DB_PORT": os.environ.get("POSTURE_TEST_DB_PORT", "5432"),
        "DB_USER": os.environ.get("POSTURE_TEST_DB_USER", "postgres"),
        "DB_PASSWORD": os.environ.get("POSTURE_TEST_DB_PASSWORD", "postgres"),
        "IDENTITY_DB_NAME": DBS["identity"], "INVENTORY_DB_NAME": DBS["inventory"], "TERMINAL_DB_NAME": DBS["terminal"],
        "SERVICE_JWT_SECRET": SECRET, "JWT_SECRET": SECRET, "API_TOKEN_PEPPER": SECRET,
        "ZA_VAULT_PASSWORD": SECRET, "ZA_VAULT_SALT": "0123456789abcdef0123456789abcdef",
        "IDENTITY_SERVICE_URL": "http://identity", "INVENTORY_SERVICE_URL": "http://inventory",
        "LOG_PATH": os.devnull,
    }


def _load(svc: str):
    alias = PKGS[svc]
    if alias not in sys.modules:
        root = SVCS / DIRS[svc] / "app"
        spec = importlib.util.spec_from_file_location(alias, root / "__init__.py", submodule_search_locations=[str(root)])
        mod = importlib.util.module_from_spec(spec)
        sys.modules[alias] = mod
        spec.loader.exec_module(mod)
    return lambda sub: importlib.import_module(f"{alias}.{sub}")


@pytest.fixture(scope="module")
def world():
    mp = pytest.MonkeyPatch()
    for k, v in _env().items():
        mp.setenv(k, v)
    import asyncpg

    async def recreate():
        conn = await asyncpg.connect(host=os.environ["DB_HOST"], port=int(os.environ["DB_PORT"]),
                                     user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"], database="postgres")
        for db in DBS.values():
            await conn.execute(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{db}"')
        await conn.close()
    asyncio.run(recreate())

    def alembic(svc, *args):
        r = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=SVCS / DIRS[svc], capture_output=True,
                           text=True, env={**os.environ, "PYTHONPATH": f"{CORE}:{SVCS / DIRS[svc]}"})
        assert r.returncode == 0, (svc, args, r.stderr[-3000:])

    # Real migrations, and the new revisions are reversible.
    for svc, prev in (("identity", "024"), ("inventory", "014")):
        alembic(svc, "upgrade", "head")
        alembic(svc, "downgrade", prev)
        alembic(svc, "upgrade", "head")

    from libs.dbcore import Base

    before = set(Base.metadata.tables)
    mods = {svc: _load(svc) for svc in PKGS}
    try:
        yield SimpleNamespace(mp=mp, **mods)
    finally:
        for alias in PKGS.values():
            for k in [k for k in sys.modules if k == alias or k.startswith(alias + ".")]:
                del sys.modules[k]
        for name in set(Base.metadata.tables) - before:
            Base.metadata.remove(Base.metadata.tables[name])
        mp.undo()


class _Down:
    """A service that cannot be reached."""

    async def handle_async_request(self, request):
        import httpx
        raise httpx.ConnectError("unreachable", request=request)


class _Router:
    """httpx transport dispatching on the URL host to the in-process apps."""

    def __init__(self, apps):
        import httpx

        self._t = {host: SignedTransport(app=app) for host, app in apps.items()}
        self.down: set[str] = set()

    async def handle_async_request(self, request):
        host = request.url.host
        if host in self.down:
            return await _Down().handle_async_request(request)
        return await self._t[host].handle_async_request(request)

    async def aclose(self):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        pass


def run(world, scenario):
    import httpx
    from fastapi import FastAPI

    I, V, T = world.identity, world.inventory, world.terminal
    id_app, inv_app, term_app = FastAPI(), FastAPI(), FastAPI()
    for r in (I("api.internal").router, I("api.access_requests").router, I("api.host_tree").router,
              I("api.authorizations").router, I("api.my_access").router):
        id_app.include_router(r, prefix="/api/v1")
    for r in (V("api.hosts").router, V("api.credentials").router):
        inv_app.include_router(r, prefix="/api/v1")
    for r in (T("api.sessions").router, T("api.sftp").router):
        term_app.include_router(r, prefix="/api/v1")

    router = _Router({"identity": id_app, "inventory": inv_app, "terminal": term_app})
    real_client = httpx.AsyncClient

    class Routed(real_client):
        def __init__(self, *a, **kw):
            kw.pop("transport", None)
            super().__init__(*a, transport=router, **kw)

    world.mp.setattr(httpx, "AsyncClient", Routed)

    async def no_mail_cfg(session):
        return None

    async def no_send(cfg, to, subject, body):
        return None
    world.mp.setattr(I("mailer"), "get_mail_settings", no_mail_cfg)
    world.mp.setattr(I("mailer"), "send_mail_with_settings", no_send)

    async def main():
        tdb = T("database")
        async with tdb.engine.begin() as conn:
            await conn.run_sync(lambda c: tdb.Base.metadata.create_all(
                c, tables=[T("models").ZASSHSession.__table__, T("models").ZASessionCommand.__table__]))
        try:
            async with real_client(transport=router, base_url="http://x") as c:
                await scenario(Ctx(world, c, router))
        finally:
            for svc in (I, V, T):
                await svc("database").engine.dispose()
    asyncio.run(main())


class Ctx:
    AUD = {"identity": "identity-service", "inventory": "inventory-service", "terminal": "terminal-service"}

    def __init__(self, world, client, router):
        self.w, self.c, self.router = world, client, router

    async def call(self, method, svc, path, *, uid="adm1", role="admin", real=None, code=None, params=None, json=None):
        from libs.servicetoken import mint

        r = await self.c.request(method, f"http://{svc}/api/v1{path}", params=params, json=json, headers={
            "X-Service-Token": mint("api-gateway", self.AUD[svc], SECRET), "X-User-Id": uid, "X-User-Name": uid,
            "X-User-Role": role, "X-User-Real-Role": real or role})
        assert code is None or r.status_code == code, (method, path, uid, r.status_code, r.text[:500])
        return r.json() if r.content and r.headers.get("content-type", "").startswith("application/json") else r


async def seed_identity(I):
    from sqlalchemy import select

    m = I("models")
    async with I("database").SessionLocal() as s:
        roles = {}
        for name in ("superadmin", "admin", "support", "user"):
            row = (await s.execute(select(m.ZARole).where(m.ZARole.name == name))).scalar_one_or_none()
            if row is None:
                row = m.ZARole(name=name, permissions={})
                s.add(row)
                await s.flush()
            roles[name] = row.id
        for uid, role in (("adm1", "admin"), ("adm2", "admin"), ("sup1", "support"),
                          ("alice", "user"), ("bob", "user"), ("carol", "user"), ("dave", "user"), ("erin", "user")):
            s.add(m.ZAUser(id=uid, username=uid, email=f"{uid}@example.test"))
            await s.flush()
            s.add(m.ZAUserRole(user_id=uid, role_id=roles[role]))
        s.add(m.ZAUserGroup(id="ops", name="ops"))
        await s.flush()
        s.add(m.ZAUserGroupMember(user_id="bob", group_id="ops"))
        await s.commit()


async def add_credentials(V, links: dict[str, str]):
    m = V("models")
    async with V("database").SessionLocal() as s:
        for cid, host in links.items():
            s.add(m.ZACredential(id=cid, name=f"{cid}-name", username=cid.replace("c", "u", 1), secret_ciphertext="x"))
            await s.flush()
            s.add(m.ZACredentialHostLink(credential_id=cid, host_id=host))
        await s.commit()


# ── the scenario ─────────────────────────────────────────────────────────────

def test_tags_inheritance_and_access_by_tag(world):
    async def scenario(x: Ctx):
        I, V, T = world.identity, world.inventory, world.terminal
        await seed_identity(I)
        call = x.call

        # ── 1. tags on groups and hosts; validation; admin only ──────────────
        #   Prod (env=prod, team=ops)
        #    └ Pay (app=payments, team=pay)
        #       └ PayEU (region=eu)
        #   Dev (env=dev)            Alpha (tier=gold)   Zulu (tier=silver)
        g = {}
        for name, parent, tags in (("Prod", None, {"env": "prod", "team": "ops"}),
                                   ("Pay", "Prod", {"app": "payments", "team": "pay"}),
                                   ("PayEU", "Pay", {"region": "eu"}),
                                   ("Dev", None, {"env": "dev"}),
                                   ("Zulu", None, {"tier": "silver"}), ("Alpha", None, {"tier": "gold"})):
            made = await call("POST", "inventory", "/host-groups", code=201,
                              json={"name": name, "parent_id": g.get(parent), "tags": tags})
            assert made["tags"] == tags
            g[name] = made["id"]
        listed = {r["name"]: r["tags"] for r in await call("GET", "inventory", "/host-groups", code=200)}
        assert listed["Pay"] == {"app": "payments", "team": "pay"}

        for bad in ({"Env": "prod"}, {"env": "pr od"}, {"env": "prod\n"}, {"env": ""}, {"env": 5}, {"-x": "y"}):
            await call("POST", "inventory", "/host-groups", code=422, json={"name": "bad", "tags": bad})
            await call("PUT", "inventory", f"/host-groups/{g['Dev']}", code=422, json={"tags": bad})
        await call("PUT", "inventory", f"/host-groups/{g['Dev']}", uid="alice", role="user", code=403,
                   json={"tags": {"env": "prod"}})
        assert (await call("GET", "inventory", f"/host-groups/{g['Dev']}"))["tags"] == {"env": "dev"}

        h = {}
        for name, grps, tags in (("pay1", ["PayEU"], {}), ("pay2", ["Pay"], {"env": "staging"}),
                                 ("web1", ["Prod"], {"app": "web"}), ("dev1", ["Dev"], {}),
                                 ("tie1", ["Zulu", "Alpha"], {})):
            h[name] = (await call("POST", "inventory", "/hosts", code=201, json={
                "name": name, "ip": "10.0.0.1", "group_ids": [g[n] for n in grps], "tags": tags}))["id"]
        await call("POST", "inventory", "/hosts", code=422,
                   json={"name": "x", "ip": "1.1.1.1", "group_ids": [g["Dev"]], "tags": {"BAD": "x"}})
        await add_credentials(V, {"cpay": h["pay1"], "cpay2": h["pay1"], "cweb": h["web1"], "cdev": h["dev1"],
                                  "cstg": h["pay2"]})

        # ── 2. effective tags: inherited down the tree, nearest wins ────────
        hosts = {r["name"]: r for r in await call("GET", "inventory", "/hosts", code=200)}
        p1 = hosts["pay1"]
        assert p1["tags"] == {}
        assert p1["effective_tags"] == {"app": "payments", "env": "prod", "region": "eu", "team": "pay"}
        assert p1["tag_sources"] == {"app": g["Pay"], "env": g["Prod"], "region": g["PayEU"], "team": g["Pay"]}, \
            "team=pay (Pay, distance 2) beats team=ops (Prod, distance 3)"
        assert hosts["pay2"]["effective_tags"]["env"] == "staging" and hosts["pay2"]["tag_sources"]["env"] is None, \
            "the host's own tag beats every group"
        assert hosts["web1"]["effective_tags"] == {"app": "web", "env": "prod", "team": "ops"}
        assert hosts["tie1"]["effective_tags"] == {"tier": "gold"}, "a tie at one distance goes to the group named first"
        assert (await call("GET", "inventory", f"/hosts/{h['pay1']}"))["effective_tags"] == p1["effective_tags"]

        async def members(*selectors, host=None):
            params = [("selectors", s) for s in selectors] + ([("host_id", host)] if host else [])
            return await call("GET", "inventory", "/internal/host-tag-members", params=params, code=200)

        r = await members("env=prod,app=payments", "env=prod", "app=web", "nope", "env=prod,env=dev")
        assert r["selectors"] == {"app=payments,env=prod": [h["pay1"]], "env=prod": sorted([h["pay1"], h["web1"]]),
                                  "app=web": [h["web1"]]}
        assert r["invalid"] == ["nope", "env=prod,env=dev"], "malformed selectors match nothing, never everything"
        assert set(r["host_ids"]) == {h["pay1"], h["web1"]}
        assert (await members("env=prod", host=h["web1"]))["selectors"] == {"env=prod": [h["web1"]]}
        assert (await members("env=prod", host=h["dev1"]))["selectors"] == {"env=prod": []}

        # an edit that does not send tags keeps them (CSV import, older clients)
        await call("PUT", "inventory", f"/hosts/{h['pay2']}", code=200,
                   json={"name": "pay2", "ip": "10.0.0.2", "group_ids": [g["Pay"]]})
        assert (await call("GET", "inventory", f"/hosts/{h['pay2']}"))["tags"] == {"env": "staging"}
        await call("PUT", "inventory", f"/hosts/{h['pay2']}", uid="alice", role="user", code=403,
                   json={"name": "pay2", "ip": "10.0.0.2", "group_ids": [g["Pay"]], "tags": {}})

        # ── 2b. tags and membership need the REAL admin role ────────────────
        # The gateway vouches X-User-Role up to "admin" for any authorized write
        # (support and custom roles with inventory write); X-User-Real-Role keeps
        # the truth, and tags/groups/tree position decide what grants cover.
        async def as_support(method, path, json, code):
            return await call(method, "inventory", path, uid="sup1", role="admin", real="support", code=code, json=json)

        pay2 = {"name": "pay2", "ip": "10.0.0.2", "group_ids": [g["Pay"]]}
        r = await as_support("PUT", f"/hosts/{h['pay2']}", {**pay2, "tags": {"env": "prod"}}, 403)
        assert "only an admin" in r["detail"]
        await as_support("PUT", f"/hosts/{h['pay2']}", {**pay2, "tags": {}}, 403)
        await as_support("PUT", f"/hosts/{h['pay2']}", {**pay2, "group_ids": [g["PayEU"]]}, 403)
        await as_support("PUT", f"/hosts/{h['pay2']}", {**pay2, "group_ids": [g["Pay"], g["Prod"]]}, 403)
        assert (await call("GET", "inventory", f"/hosts/{h['pay2']}"))["tags"] == {"env": "staging"}
        assert (await call("GET", "inventory", f"/hosts/{h['pay2']}"))["group_ids"] == [g["Pay"]]
        # without tags (the CSV import), or re-sending what is there (the edit form): still allowed
        await as_support("PUT", f"/hosts/{h['pay2']}", {**pay2, "port": 2222}, 200)
        await as_support("PUT", f"/hosts/{h['pay2']}", {**pay2, "port": 22, "tags": {"env": "staging"}}, 200)
        r = await as_support("POST", "/hosts", {"name": "s1", "ip": "10.9.9.9", "group_ids": [g["Dev"]],
                                                "tags": {"env": "prod"}}, 403)
        sup_host = (await as_support("POST", "/hosts", {"name": "s1", "ip": "10.9.9.9", "group_ids": [g["Dev"]]},
                                     201))["id"]
        assert (await call("GET", "inventory", f"/hosts/{sup_host}"))["tags"] == {}
        await as_support("PUT", f"/host-groups/{g['Dev']}", {"tags": {"env": "prod"}}, 403)
        await as_support("PUT", f"/host-groups/{g['Dev']}", {"parent_id": g["Prod"]}, 403)
        await as_support("PUT", f"/host-groups/{g['Dev']}", {"description": "dev boxes", "tags": {"env": "dev"},
                                                            "parent_id": None}, 200)
        await as_support("POST", "/host-groups", {"name": "SupG", "tags": {"env": "prod"}}, 403)
        await as_support("POST", "/host-groups", {"name": "SupG"}, 201)
        assert (await call("GET", "inventory", f"/host-groups/{g['Dev']}"))["tags"] == {"env": "dev"}
        # an internal caller with no real-role header falls back to X-User-Role, as in identity
        await call("PUT", "inventory", f"/hosts/{sup_host}", role="admin", code=200, json={
            "name": "s1", "ip": "10.9.9.9", "group_ids": [g["Dev"]], "tags": {"team": "x"}})
        await call("DELETE", "inventory", f"/hosts/{sup_host}", code=204)

        # ── 2c. a tag change that cannot be audited is not saved ────────────
        x.router.down.add("identity")
        try:
            r = await call("PUT", "inventory", f"/host-groups/{g['Dev']}", code=503, json={"tags": {"env": "prod"}})
            assert "not saved" in r["detail"]
            await call("PUT", "inventory", f"/hosts/{h['dev1']}", code=503, json={
                "name": "dev1", "ip": "10.0.0.1", "group_ids": [g["Dev"]], "tags": {"env": "prod"}})
            await call("POST", "inventory", "/hosts", code=503, json={
                "name": "ghost", "ip": "10.0.0.9", "group_ids": [g["Dev"]], "tags": {"env": "prod"}})
        finally:
            x.router.down.discard("identity")
        assert (await call("GET", "inventory", f"/host-groups/{g['Dev']}"))["tags"] == {"env": "dev"}
        assert (await call("GET", "inventory", f"/hosts/{h['dev1']}"))["tags"] == {}
        assert "ghost" not in {r["name"] for r in await call("GET", "inventory", "/hosts", code=200)}

        # ── helpers ─────────────────────────────────────────────────────────
        async def host_ids(uid, **params):
            return await call("GET", "identity", "/internal/authz/host-ids", params={"user_id": uid, **params}, code=200)

        async def resolve(uid, host, cred=None):
            params = {"user_id": uid, "host_id": host, **({"credential_id": cred} if cred else {})}
            return await call("GET", "identity", "/internal/authz/resolve", params=params, code=200)

        async def connect(uid, host, cred=None, code=None):
            return await call("POST", "terminal", "/ssh/sessions", uid=uid, role="user", code=code,
                              json={"host_id": host, "credential_id": cred})

        async def can_reveal(uid, cred):
            inv = V("api.credentials")
            async with V("database").SessionLocal() as s:
                return await inv._credential_authorized_for_reveal(s, cred, uid, V("config").get_settings())

        async def rule(body, *, by="superadmin", code=201):
            return await call("POST", "identity", "/authorizations", uid="adm1", role="admin", real=by, code=code,
                              json={"actions": ["ssh"], **body})

        # rule validation
        for bad in (["Env=prod"], ["env=prod,env=dev"], [""], ["env"], ["env=prod;app=x"]):
            await rule({"name": "bad", "user_ids": ["alice"], "host_tag_selectors": bad}, code=400)
        r = await rule({"name": "no target", "user_ids": ["alice"]}, code=400)
        assert "tag selector" in r["detail"]
        await call("POST", "identity", "/authorizations", uid="alice", role="user", code=403,
                   json={"name": "self", "user_ids": ["alice"], "host_tag_selectors": ["env=prod"]})

        # ── 3. a tag LOGIN rule: exactly the named account, on matching hosts ─
        alice_end = (datetime.now(timezone.utc) + timedelta(days=3)).replace(microsecond=0)
        ar = await rule({"name": "alice payments", "user_ids": ["alice"],
                         "host_tag_selectors": ["env=prod,app=payments"], "credential_ids": ["cpay"],
                         "date_expired": alice_end.isoformat()})
        assert ar["status"] == "active" and ar["host_tag_selectors"] == ["app=payments,env=prod"]
        assert ar["host_ids"] == [] and ar["host_group_ids"] == []
        seen = set((await host_ids("alice", strict="true"))["host_ids"])
        assert seen == {h["pay1"]}, "pay2 is env=staging by its own tag; web1 is app=web"
        res = await resolve("alice", h["pay1"])
        assert res["credential_ids"] == ["cpay"] and res["actions"] == ["ssh"]
        assert (await connect("alice", h["pay1"], "cpay", code=201))["credential_id"] == "cpay"
        await connect("alice", h["pay1"], "cpay2", code=403)
        await connect("alice", h["pay2"], "cstg", code=403)
        await connect("alice", h["web1"], "cweb", code=403)
        creds = await call("GET", "terminal", "/ssh/credentials", uid="alice", role="user",
                           params={"host_id": h["pay1"]}, code=200)
        assert [c["id"] for c in creds["credentials"]] == ["cpay"]
        assert await can_reveal("alice", "cpay") is False, "ssh only: no reveal"

        # access_until on a tag rule: the open session learns when it ends
        assert datetime.fromisoformat((await resolve("alice", h["pay1"], "cpay"))["access_until"]) == alice_end
        assert (await resolve("alice", h["pay1"], "cpay2"))["access_until"] is None

        # ── 4. rank: a direct host rule outranks a tag rule ─────────────────
        await rule({"name": "carol prod", "user_ids": ["carol"], "host_tag_selectors": ["env=prod"],
                    "credential_ids": ["cpay2"], "actions": ["ssh", "sftp", "reveal"]})
        await rule({"name": "carol pay1", "user_ids": ["carol"], "host_ids": [h["pay1"]],
                    "credential_ids": ["cpay"], "actions": ["ssh"]})
        res = await resolve("carol", h["pay1"])
        assert res["credential_ids"] == ["cpay"] and res["actions"] == ["ssh"], "direct (rank 0) shadows tag (rank 2)"
        await connect("carol", h["pay1"], "cpay2", code=403)
        await connect("carol", h["pay1"], "cpay", code=201)
        assert await can_reveal("carol", "cpay2") is False, "the direct rule (ssh only) shadows the tag rule's reveal"
        # where only the tag rule applies it decides alone — reveal flows from it too
        assert (await resolve("carol", h["web1"]))["actions"] == ["ssh", "sftp", "reveal"]
        await rule({"name": "erin web", "user_ids": ["erin"], "host_tag_selectors": ["app=web"],
                    "credential_ids": ["cweb"], "actions": ["ssh", "reveal"]})
        assert await can_reveal("erin", "cweb") is True
        assert await can_reveal("erin", "cpay") is False

        # a tag rule ranks exactly like a group rule: peers at rank 2
        await rule({"name": "dave group", "user_ids": ["dave"], "host_group_ids": [g["Pay"]],
                    "credential_ids": ["cpay"], "actions": ["ssh"]})
        await rule({"name": "dave tag", "user_ids": ["dave"], "host_tag_selectors": ["region=eu"],
                    "credential_ids": ["cpay"], "actions": ["sftp"]})
        assert set((await resolve("dave", h["pay1"]))["actions"]) == {"ssh", "sftp"}

        # ── 5. a tag VIEW grant shows hosts, and nothing more ───────────────
        await call("POST", "identity", "/authorizations/host-group-viewers", uid="sup1", role="admin", real="support",
                   code=403, json={"tag_selector": "app=payments", "user_group_ids": ["ops"]})
        for body in ({"user_group_ids": ["ops"]},
                     {"tag_selector": "app=payments", "host_group_id": g["Pay"], "user_group_ids": ["ops"]},
                     {"tag_selector": "App=payments", "user_group_ids": ["ops"]}):
            await call("POST", "identity", "/authorizations/host-group-viewers", code=400, json=body)
        added = await call("POST", "identity", "/authorizations/host-group-viewers", code=201,
                           json={"tag_selector": " app = payments ", "user_group_ids": ["ops"]})
        assert len(added) == 1 and added[0]["tag_selector"] == "app=payments" and added[0]["host_group_id"] is None
        assert await call("POST", "identity", "/authorizations/host-group-viewers", code=201,
                          json={"tag_selector": "app=payments", "user_group_ids": ["ops"]}) == []
        listed = await call("GET", "identity", "/authorizations/host-group-viewers", params={"tags": "true"}, code=200)
        assert [v["id"] for v in listed] == [added[0]["id"]]

        assert h["pay1"] not in (await host_ids("bob"))["host_ids"], "view grants are opt-in"
        vis = await host_ids("bob", include_view="true")
        assert set(vis["view_host_ids"]) == {h["pay1"], h["pay2"]} == set(vis["host_ids"])
        assert h["web1"] not in vis["host_ids"] and h["dev1"] not in vis["host_ids"]
        assert (await host_ids("bob", strict="true", include_view="true"))["host_ids"] == []
        assert await resolve("bob", h["pay1"]) == {"credential_id": None, "credential_ids": [], "actions": [],
                                                   "access_until": None}
        r = await connect("bob", h["pay1"], "cpay", code=403)
        assert "not authorized" in r["detail"]
        assert await call("GET", "terminal", "/ssh/hosts", uid="bob", role="user", code=200) == []
        assert (await call("GET", "terminal", "/ssh/credentials", uid="bob", role="user",
                           params={"host_id": h["pay1"]}, code=200)) == {"credentials": [], "manual_allowed": False}
        assert await can_reveal("bob", "cpay") is False

        # ── 6. request access on a host seen through a tag viewer ────────────
        opts = await call("GET", "identity", "/auth/access-requests/options", uid="bob", role="user",
                          params={"host_id": h["pay1"]}, code=200)
        assert opts["has_access"] is False and {a["id"] for a in opts["accounts"]} == {"cpay", "cpay2"}
        await call("GET", "identity", "/auth/access-requests/options", uid="bob", role="user",
                   params={"host_id": h["web1"]}, code=404)
        req = await call("POST", "identity", "/auth/access-requests", uid="bob", role="user", code=201,
                         json={"host_id": h["pay1"], "credential_id": "cpay", "duration": "1h",
                               "reason": "rotate the payments cert"})
        assert req["status"] == "pending_approval"
        await connect("bob", h["pay1"], "cpay", code=403)
        await call("POST", "identity", f"/authorizations/{req['id']}/approve", uid="adm1", code=200)
        assert (await connect("bob", h["pay1"], "cpay", code=201))["credential_id"] == "cpay"
        await connect("bob", h["pay1"], "cpay2", code=403)
        vis = await host_ids("bob", include_view="true")
        assert h["pay1"] not in vis["view_host_ids"] and h["pay1"] in vis["host_ids"], "now a login, not view-only"

        # ── 7. removing a tag from a group removes access below it ──────────
        await call("PUT", "inventory", f"/host-groups/{g['Pay']}", code=200, json={"tags": {"team": "pay"}})
        assert h["pay1"] not in (await host_ids("alice", strict="true"))["host_ids"]
        await connect("alice", h["pay1"], "cpay", code=403)
        gone = await resolve("alice", h["pay1"], "cpay")
        assert gone["credential_ids"] == [] and gone["access_until"] is None, "-> an open session closes"
        vis = await host_ids("bob", include_view="true")
        assert h["pay2"] not in vis["host_ids"], "the tag viewer no longer sees it either"
        assert h["pay1"] in vis["host_ids"], "bob's approved request is a direct host rule — unaffected"
        # renaming without "tags" keeps them; putting the tag back restores access
        await call("PUT", "inventory", f"/host-groups/{g['Pay']}", code=200, json={"description": "card payments"})
        assert (await call("GET", "inventory", f"/host-groups/{g['Pay']}"))["tags"] == {"team": "pay"}
        await call("PUT", "inventory", f"/host-groups/{g['Pay']}", code=200,
                   json={"tags": {"app": "payments", "team": "pay"}})
        assert h["pay1"] in (await host_ids("alice", strict="true"))["host_ids"]
        # a nearer level overriding the key also ends the match (PayEU sets app=cards)
        await call("PUT", "inventory", f"/host-groups/{g['PayEU']}", code=200,
                   json={"tags": {"region": "eu", "app": "cards"}})
        assert h["pay1"] not in (await host_ids("alice", strict="true"))["host_ids"]
        await call("PUT", "inventory", f"/host-groups/{g['PayEU']}", code=200, json={"tags": {"region": "eu"}})
        assert h["pay1"] in (await host_ids("alice", strict="true"))["host_ids"]

        # ── 8. inventory down: tag grants authorize nothing, view included ──
        x.router.down.add("inventory")
        try:
            assert (await host_ids("alice", strict="true"))["host_ids"] == []
            assert (await resolve("alice", h["pay1"]))["credential_ids"] == []
            assert (await resolve("alice", h["pay1"], "cpay"))["access_until"] is None
            vis = await host_ids("bob", include_view="true")
            assert vis["view_host_ids"] == [] and set(vis["host_ids"]) == {h["pay1"]}, "only bob's direct rule"
            res = await resolve("carol", h["pay1"])
            assert res["credential_ids"] == ["cpay"], "a direct rule needs no inventory answer"
        finally:
            x.router.down.discard("inventory")
        assert h["pay1"] in (await host_ids("alice", strict="true"))["host_ids"]

        # ── 9. access_until: the tag rule's end, replayed through ranking ────
        m = I("models")
        async with I("database").SessionLocal() as s:
            a = await s.get(m.ZAAuthorization, ar["id"])
            a.date_expired = datetime.now(timezone.utc) - timedelta(seconds=1)
            await s.commit()
        assert h["pay1"] not in (await host_ids("alice", strict="true"))["host_ids"]
        await connect("alice", h["pay1"], "cpay", code=403)
        assert (await resolve("alice", h["pay1"], "cpay"))["access_until"] is None

        # ── 10. a tag rule follows the same approval rules as any other ──────
        pend = await rule({"name": "pending tag", "user_ids": ["dave"], "host_tag_selectors": ["team=ops"],
                           "credential_ids": ["cweb"]}, by="support")
        assert pend["status"] == "pending_approval" and pend["enabled"] is False
        assert h["web1"] not in (await host_ids("dave", strict="true"))["host_ids"]
        await call("POST", "identity", f"/authorizations/{pend['id']}/approve", uid="adm1", code=403)
        await call("POST", "identity", f"/authorizations/{pend['id']}/approve", uid="adm2", code=200)
        assert h["web1"] in (await host_ids("dave", strict="true"))["host_ids"]
        # a support user's edit re-opens approval
        edited = await call("PUT", "identity", f"/authorizations/{pend['id']}", uid="adm1", role="admin", real="support",
                            code=200, json={"name": "pending tag", "user_ids": ["dave"], "actions": ["ssh"],
                                            "host_tag_selectors": ["team=ops", "env=dev"], "credential_ids": ["cweb"]})
        assert edited["status"] == "pending_approval" and edited["host_tag_selectors"] == ["team=ops", "env=dev"]
        assert h["web1"] not in (await host_ids("dave", strict="true"))["host_ids"]
        # an admin's own tag rule, and an admin's edit of it, are active at once
        mine_admin = await rule({"name": "admin tag", "user_ids": ["dave"], "host_tag_selectors": ["team=ops"],
                                 "credential_ids": ["cweb"]}, by="admin")
        assert mine_admin["status"] == "active" and mine_admin["enabled"] is True
        assert h["web1"] in (await host_ids("dave", strict="true"))["host_ids"]
        again = await call("PUT", "identity", f"/authorizations/{mine_admin['id']}", uid="adm1", role="admin", real="admin",
                           code=200, json={"name": "admin tag", "user_ids": ["dave"], "actions": ["ssh"],
                                           "host_tag_selectors": ["team=ops", "env=dev"], "credential_ids": ["cweb"]})
        assert again["status"] == "active"
        await call("DELETE", "identity", f"/authorizations/{mine_admin['id']}", uid="adm1", code=204)
        assert h["web1"] not in (await host_ids("dave", strict="true"))["host_ids"]

        # My access lists what a rule covers by tag
        mine = (await call("GET", "identity", "/auth/my-access", uid="erin", role="user", code=200))["items"]
        assert [r["host_tag_selectors"] for r in mine] == [["app=web"]]

        # removing the tag viewer removes the visibility
        await call("DELETE", "identity", f"/authorizations/host-group-viewers/{added[0]['id']}", code=204)
        vis = await host_ids("bob", include_view="true")
        assert vis["view_host_ids"] == []

        # deleting a host or group takes its tags with it
        await call("DELETE", "inventory", f"/hosts/{h['tie1']}", code=204)
        await call("DELETE", "inventory", f"/host-groups/{g['Zulu']}", code=204)
        tm = V("models")
        from sqlalchemy import select
        async with V("database").SessionLocal() as s:
            assert (await s.execute(select(tm.ZAHostTag).where(tm.ZAHostTag.host_id == h["tie1"]))).first() is None
            assert (await s.execute(select(tm.ZAHostGroupTag).where(tm.ZAHostGroupTag.group_id == g["Zulu"]))).first() \
                is None

        # ── 11. every change is in the audit chain, with both sides ─────────
        async with I("database").SessionLocal() as s:
            rows = (await s.execute(select(m.ZAAuditLog.action, m.ZAAuditLog.details))).all()
        acts = [a for a, _ in rows]
        for want in ("host_group.create", "host_group.update", "host_group.tags_update", "host.create",
                     "host_group_viewer.add", "host_group_viewer.remove", "authorization.create",
                     "authorization.update", "authorization.approve", "access_request.create"):
            assert want in acts, want
        tag_updates = [d for a, d in rows if a == "host_group.tags_update"]
        assert {"tags": {"team": "pay"}, "previous_tags": {"app": "payments", "team": "pay"},
                "set": [], "removed": ["app"]} in tag_updates
        created = [d for a, d in rows if a == "authorization.create" and d.get("name") == "alice payments"]
        assert created and created[0]["host_tag_selectors"] == ["app=payments,env=prod"]
        viewer = [d for a, d in rows if a == "host_group_viewer.add" and d.get("tag_selector")]
        assert viewer and viewer[0]["tag_selector"] == "app=payments"
        # host edits that left tags alone wrote no tags_update: the only ones are
        # the creates with tags (from nothing) and the internal caller's edit
        host_tag_rows = [d for a, d in rows if a == "host.tags_update"]
        assert sorted(d["tags"].get("env", d["tags"].get("app", d["tags"].get("team"))) for d in host_tag_rows) \
            == ["staging", "web", "x"]
        assert all(d["previous_tags"] == {} for d in host_tag_rows)
        assert any(a == "host.create" and d.get("tags") == {"env": "staging"} for a, d in rows)

    run(world, scenario)
