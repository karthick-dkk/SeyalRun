"""Module switches through identity-service's real API on a REAL PostgreSQL:
who may switch, the reason and password rules, the audit entries, and what the
other services are told.

Opt-in, same variables as test_host_tags_db.py (POSTURE_TEST_DB_HOST ...).
"""

from __future__ import annotations

import asyncio
import base64
import importlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

if not os.environ.get("POSTURE_TEST_DB_HOST"):
    pytest.skip("POSTURE_TEST_DB_HOST not set (opt-in DB test)", allow_module_level=True)
for _mod in ("fastapi", "sqlalchemy", "asyncpg", "alembic", "httpx", "jwt"):
    pytest.importorskip(_mod)

CORE = Path(__file__).resolve().parent.parent
SVC = CORE / "services/identity-service"
SECRET = "modules-test-secret-" + "x" * 32
DB = "modules_identity_test"
ALIAS = "modules_idsvc"


def _pair():
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    k = Ed25519PrivateKey.generate()
    return (base64.b64encode(k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())).decode(),
            base64.b64encode(k.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).decode())


def test_module_switches_end_to_end():
    env = {
        "DB_ENGINE": "postgres", "DB_SSLMODE": "disable", "DB_HOST": os.environ["POSTURE_TEST_DB_HOST"],
        "DB_PORT": os.environ.get("POSTURE_TEST_DB_PORT", "5432"),
        "DB_USER": os.environ.get("POSTURE_TEST_DB_USER", "postgres"),
        "DB_PASSWORD": os.environ.get("POSTURE_TEST_DB_PASSWORD", "postgres"),
        "IDENTITY_DB_NAME": DB, "SERVICE_JWT_SECRET": SECRET, "JWT_SECRET": SECRET, "API_TOKEN_PEPPER": SECRET,
        "ZA_VAULT_PASSWORD": SECRET, "ZA_VAULT_SALT": "0123456789abcdef0123456789abcdef", "LOG_PATH": os.devnull,
    }
    KEYS = {"api-gateway": _pair(), "inventory-service": _pair(), "zabbix-integration-service": _pair()}
    env |= {"GATEWAY_SIGNING_PUB": KEYS["api-gateway"][1], "INVENTORY_SIGNING_PUB": KEYS["inventory-service"][1],
            "ZABBIX_SIGNING_PUB": KEYS["zabbix-integration-service"][1]}
    mp = pytest.MonkeyPatch()
    for k, v in env.items():
        mp.setenv(k, v)
    import asyncpg

    async def recreate():
        conn = await asyncpg.connect(host=env["DB_HOST"], port=int(env["DB_PORT"]), user=env["DB_USER"],
                                     password=env["DB_PASSWORD"], database="postgres")
        await conn.execute(f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)')
        await conn.execute(f'CREATE DATABASE "{DB}"')
        await conn.close()
    asyncio.run(recreate())
    def migrate(rev):
        r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", rev], cwd=SVC, capture_output=True, text=True,
                           env={**os.environ, "PYTHONPATH": f"{CORE}:{SVC}"})
        assert r.returncode == 0, r.stderr[-2000:]

    async def sql(q):
        conn = await asyncpg.connect(host=env["DB_HOST"], port=int(env["DB_PORT"]), user=env["DB_USER"],
                                     password=env["DB_PASSWORD"], database=DB)
        try:
            return await conn.fetchval(q)
        finally:
            await conn.close()

    # 029 deletes a Galaxy key an earlier version stored, and nothing else in the row.
    migrate("028")
    asyncio.run(sql("""INSERT INTO za_settings (key, value) VALUES ('integrations', '{"other": 1, "disabled": {"idp": ["x"]},
                       "config": {"galaxy": {"server": "s", "api_key": "old-secret"}}}')"""))
    migrate("head")
    assert json.loads(asyncio.run(sql("SELECT value FROM za_settings WHERE key = 'integrations'"))) == {
        "other": 1, "disabled": {"idp": ["x"]}, "config": {"galaxy": {"server": "s"}}}
    asyncio.run(sql("DELETE FROM za_settings WHERE key = 'integrations'"))

    from libs.dbcore import Base

    before = set(Base.metadata.tables)
    root = SVC / "app"
    spec = importlib.util.spec_from_file_location(ALIAS, root / "__init__.py", submodule_search_locations=[str(root)])
    pkg = importlib.util.module_from_spec(spec)
    sys.modules[ALIAS] = pkg
    spec.loader.exec_module(pkg)
    I = lambda sub: importlib.import_module(f"{ALIAS}.{sub}")  # noqa: E731
    try:
        import httpx
        from fastapi import FastAPI
        from sqlalchemy import select

        from libs.modules import MODULES
        from libs.servicetoken import mint
        from libs.servicetoken.signed import mint_signed

        app = FastAPI()
        api = I("api.modules")
        app.include_router(api.router, prefix="/api/v1")
        app.include_router(api.internal_router, prefix="/api/v1")
        app.include_router(I("api.internal").router, prefix="/api/v1")
        app.include_router(I("api.integrations").router, prefix="/api/v1")
        app.include_router(I("api.integrations").internal_router, prefix="/api/v1")
        M, db = I("models"), I("database")

        def hdr(uid="root1", role="superadmin"):
            return {"X-Service-Token": mint("api-gateway", "identity-service", SECRET), "X-User-Id": uid,
                    "X-User-Role": role, "X-User-Name": uid}

        async def scenario():
            async with db.SessionLocal() as s:
                s.add(M.ZAUser(id="root1", username="root1", email="r@example.test",
                               password_hash=I("security").hash_password("correct horse")))
                s.add(M.ZAUser(id="sso1", username="sso1", email="s@example.test", password_hash=""))
                await s.commit()
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://identity") as c:
                url = "/api/v1/integrations/modules"
                r = await c.get(url, headers=hdr())
                rows = {m["key"]: m for m in r.json()["modules"]}
                assert r.status_code == 200 and len(rows) == len(MODULES) and all(m["enabled"] for m in rows.values())
                assert (await c.get("/api/v1/internal/modules", headers=hdr())).json() == {"disabled": []}

                # Only a super admin; never without a service token.
                assert (await c.get(url, headers=hdr(role="admin"))).status_code == 403
                body = {"enabled": False, "reason": "not rolled out yet", "password": "correct horse"}
                assert (await c.put(f"{url}/server_policy", headers=hdr(role="admin"), json=body)).status_code == 403
                assert (await c.put(f"{url}/server_policy", json=body)).status_code == 401

                # A reason is required; the password must be the caller's own; core has no switch.
                assert (await c.put(f"{url}/server_policy", headers=hdr(), json={**body, "reason": " "})).status_code == 422
                r = await c.put(f"{url}/server_policy", headers=hdr(), json={**body, "password": "wrong"})
                assert r.status_code == 403
                assert (await c.put(f"{url}/vault", headers=hdr(), json=body)).status_code == 404
                assert (await c.get("/api/v1/internal/modules", headers=hdr())).json() == {"disabled": []}  # nothing changed

                r = await c.put(f"{url}/server_policy", headers=hdr(), json=body)
                assert r.status_code == 200, r.text
                row = {m["key"]: m for m in r.json()["modules"]}["server_policy"]
                assert row["enabled"] is False and row["changed_by"] == "root1" and row["reason"] == "not rolled out yet"
                assert row["changed_at"].startswith("20")
                # An account with no local password (single sign-on) has nothing to type.
                r = await c.put(f"{url}/mcp", headers=hdr(uid="sso1"), json={"enabled": False, "reason": "no agents here"})
                assert r.status_code == 200
                assert (await c.get("/api/v1/internal/modules", headers=hdr())).json() == {"disabled": ["mcp", "server_policy"]}
                state = (await c.get("/api/v1/internal/integration-state", headers=hdr())).json()
                assert state["modules_disabled"] == ["mcp", "server_policy"]

                # Every service can read this route with the shared token: no secret in it. An
                # older UI may still send the retired Galaxy key: it is not stored either.
                r = await c.put("/api/v1/integrations/config/galaxy", headers=hdr(),
                                json={"values": {"server": "https://hub.example", "api_key": "galaxy-secret"}})
                assert r.status_code == 200, r.text
                r = await c.get("/api/v1/internal/integration-state", headers=hdr())
                assert "galaxy-secret" not in r.text
                assert r.json()["config"] == {"galaxy": {"server": "https://hub.example"}}
                async with db.SessionLocal() as s:
                    assert "galaxy-secret" not in str((await s.get(M.ZASetting, "integrations")).value)
                    s.add(M.ZASetting(key="integration", value={"zabbix_api_token": "zbx-secret"}))
                    await s.commit()

                # The live Zabbix token: only the three services that use it, each with its own key.
                url2 = "/api/v1/internal/settings/integration"

                async def zbx(issuer, key, audience="identity-service/read"):
                    extra = {"X-Caller-Token": mint_signed(issuer, audience, key)} if issuer else {}
                    r = await c.get(url2, headers={**hdr(), **extra})
                    assert ("zbx-secret" in r.text) == (r.status_code == 200), r.text
                    return r.status_code
                for svc in ("api-gateway", "inventory-service", "zabbix-integration-service"):
                    assert await zbx(svc, KEYS[svc][0]) == 200
                assert await zbx(None, None) == 403                                         # a superadmin is not enough
                assert await zbx("metrics-service", KEYS["api-gateway"][0]) == 403           # not on the list
                assert await zbx("zabbix-integration-service", KEYS["api-gateway"][0]) == 403  # someone else's key
                assert await zbx("api-gateway", KEYS["api-gateway"][0], "inventory-service/read") == 403

                # Back on: the reason is not carried over, the last change is.
                r = await c.put(f"{url}/server_policy", headers=hdr(),
                                json={"enabled": True, "reason": "pilot starts", "password": "correct horse"})
                row = {m["key"]: m for m in r.json()["modules"]}["server_policy"]
                assert row["enabled"] is True and row["reason"] == "" and row["changed_by"] == "root1"
                assert (await c.get("/api/v1/internal/modules", headers=hdr())).json() == {"disabled": ["mcp"]}

            async with db.SessionLocal() as s:
                logs = (await s.execute(select(M.ZAAuditLog).where(M.ZAAuditLog.resource_type == "module")
                                        .order_by(M.ZAAuditLog.seq))).scalars().all()
                seen = [(a.action, a.resource_id, a.result, a.username) for a in logs]
                assert seen == [
                    ("module.disable", "server_policy", "failure", "root1"),   # the wrong password
                    ("module.disable", "server_policy", "success", "root1"),
                    ("module.disable", "mcp", "success", "sso1"),
                    ("module.enable", "server_policy", "success", "root1"),
                ], seen
                assert logs[1].details["reason"] == "not rolled out yet" and logs[1].details["was_enabled"] is True
                assert "correct horse" not in str([a.details for a in logs])   # the password is never recorded
            await db.engine.dispose()

        asyncio.run(scenario())
    finally:
        for k in [k for k in sys.modules if k == ALIAS or k.startswith(ALIAS + ".")]:
            del sys.modules[k]
        for name in set(Base.metadata.tables) - before:
            Base.metadata.remove(Base.metadata.tables[name])
        mp.undo()
