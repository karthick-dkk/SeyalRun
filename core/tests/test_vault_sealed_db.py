"""The sealed vault end to end on a REAL PostgreSQL.

identity-service and inventory-service run in-process over ASGI; identity's calls
to inventory's vault go through a router transport to the real app. Schemas come
from the real alembic migrations, including a down/up of the new revisions.

Covers: initialise and unseal from loopback only, wrong and mistyped shares,
"sealed" reported as 503 (sign-in included), old rows opening while the provider
changes, the re-wrap job across both databases (interrupted, resumed, read back,
and back to the 3.0 formats), and a mistyped KMS_PROVIDER refusing to start.

Opt-in, same variables as test_host_tags_db.py (POSTURE_TEST_DB_HOST ...).
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

if not os.environ.get("POSTURE_TEST_DB_HOST"):
    pytest.skip("POSTURE_TEST_DB_HOST not set (opt-in DB test)", allow_module_level=True)
for _mod in ("fastapi", "sqlalchemy", "asyncpg", "alembic", "httpx", "jwt", "pyotp"):
    pytest.importorskip(_mod)

CORE = Path(__file__).resolve().parent.parent
SVCS = CORE / "services"
SECRET = "vault-test-secret-" + "x" * 32
FIELD_SECRET = "vault-field-secret-" + "y" * 32
DBS = {"identity": "vault_identity_test", "inventory": "vault_inventory_test"}
PKGS = {"identity": "vault_idsvc", "inventory": "vault_invsvc"}
DIRS = {"identity": "identity-service", "inventory": "inventory-service"}


def _env() -> dict[str, str]:
    return {
        "DB_ENGINE": "postgres", "DB_SSLMODE": "disable", "DB_HOST": os.environ["POSTURE_TEST_DB_HOST"],
        "DB_PORT": os.environ.get("POSTURE_TEST_DB_PORT", "5432"),
        "DB_USER": os.environ.get("POSTURE_TEST_DB_USER", "postgres"),
        "DB_PASSWORD": os.environ.get("POSTURE_TEST_DB_PASSWORD", "postgres"),
        "IDENTITY_DB_NAME": DBS["identity"], "INVENTORY_DB_NAME": DBS["inventory"],
        "SERVICE_JWT_SECRET": SECRET, "JWT_SECRET": SECRET, "API_TOKEN_PEPPER": SECRET,
        "ZA_VAULT_PASSWORD": SECRET, "ZA_VAULT_SALT": "0123456789abcdef0123456789abcdef",
        "VAULT_FIELD_SECRET": FIELD_SECRET,
        "IDENTITY_SERVICE_URL": "http://identity", "INVENTORY_SERVICE_URL": "http://inventory",
        "KMS_PROVIDER": "env", "LOG_PATH": os.devnull,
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
    for svc, prev in (("identity", "026"), ("inventory", "015")):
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


class _Router:
    def __init__(self, apps):
        import httpx

        self._t = {host: httpx.ASGITransport(app=app) for host, app in apps.items()}

    async def handle_async_request(self, request):
        return await self._t[request.url.host].handle_async_request(request)

    async def aclose(self):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        pass


def _set_provider(world, name):
    world.mp.setenv("KMS_PROVIDER", name)
    for svc in (world.identity, world.inventory):
        svc("config").get_settings.cache_clear()
    world.identity("vault")._ready_at = 0.0


def test_sealed_vault_end_to_end(world):
    import httpx
    import pyotp
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse
    from sqlalchemy import select, text

    from libs.servicetoken import mint
    from libs.vaultkeys import VaultConfigError, VaultSealed
    from libs.vaultkeys.rewrap import LOCATIONS, Crypto, at_target, shape

    I, V = world.identity, world.inventory
    audit: list[dict] = []

    id_app, inv_app = FastAPI(), FastAPI()
    id_app.include_router(I("api.auth").router, prefix="/api/v1")
    id_app.include_router(I("api.mail_settings").router, prefix="/api/v1")

    @id_app.post("/api/v1/internal/audit")
    async def _audit(entry: dict):
        audit.append(entry)
        return {}

    VA = V("api.vault_admin")
    inv_app.include_router(VA.service_router, prefix="/api/v1")
    inv_app.include_router(VA.local_router)
    inv_app.include_router(V("api.log_backend").router, prefix="/api/v1")
    for app in (id_app, inv_app):
        @app.exception_handler(VaultSealed)
        async def _sealed(_r, _e):
            return JSONResponse(status_code=503, content={"code": "vault_sealed"}, headers={"X-Vault-State": "sealed"})

    @id_app.exception_handler(I("vault").VaultUnavailable)
    async def _unavail(_r, _e):
        return JSONResponse(status_code=503, content={"code": "vault_unavailable"})

    router = _Router({"identity": id_app, "inventory": inv_app})
    real_client = httpx.AsyncClient

    class Routed(real_client):
        def __init__(self, *a, **kw):
            kw.pop("transport", None)
            super().__init__(*a, transport=router, **kw)

    world.mp.setattr(httpx, "AsyncClient", Routed)

    vault = V("vault")
    IM, VM = I("models"), V("models")
    idb, vdb = I("database"), V("database")

    def hdr(aud, issuer="api-gateway", uid="adm1", role="superadmin"):
        return {"X-Service-Token": mint(issuer, aud, SECRET), "X-User-Id": uid, "X-User-Role": role,
                "X-User-Real-Role": role, "X-User-Name": uid}

    async def totp_secret_of(uid):
        async with idb.SessionLocal() as s:
            u = (await s.execute(select(IM.ZAUser).where(IM.ZAUser.id == uid))).scalar_one()
            return u.totp_secret, u.totp_secret_dek

    async def enroll(c, uid):
        """Set up TOTP through the API and switch it on; returns the seed."""
        r = await c.post("http://identity/api/v1/auth/mfa/setup", headers=hdr("identity-service", uid=uid))
        assert r.status_code == 200, r.text
        async with idb.SessionLocal() as s:
            u = (await s.execute(select(IM.ZAUser).where(IM.ZAUser.id == uid))).scalar_one()
            u.mfa_method, u.totp_enabled = "totp", True
            await s.commit()
        return r.json()["secret"]

    async def prove_totp(c, uid, seed, expect=200):
        """/mfa/disable checks a current code against the stored seed: it passes
        only if the seed was opened. (It also clears MFA, so one use per user.)"""
        r = await c.post("http://identity/api/v1/auth/mfa/disable", headers=hdr("identity-service", uid=uid),
                         json={"totp_code": pyotp.TOTP(seed).now()})
        assert r.status_code == expect, (uid, r.status_code, r.text[:300])
        return r

    def crypto(fail_after=None):
        from libs.dbcore import decrypt_secret, derive_key, encrypt_secret

        calls = {"n": 0}
        providers = vault._key_providers()

        def rewrap(wrapped, to):
            calls["n"] += 1
            if fail_after is not None and calls["n"] > fail_after:
                raise RuntimeError("connection lost")
            from libs.vaultkeys import provider_for
            return providers[to].wrap_dek(provider_for(providers, wrapped).unwrap_dek(wrapped))

        def check(ct, wrapped, purpose=None):
            try:
                vault.decrypt_envelope(ct, wrapped, purpose)
                return True
            except vault.VaultDecryptError:
                return False

        return Crypto(encrypt_secret, decrypt_secret,
                      derive_key(SECRET, "0123456789abcdef0123456789abcdef"), rewrap, check, lambda: os.urandom(32))

    async def all_rows():
        out = []
        for loc in LOCATIONS:
            eng = (vdb if loc.db == "inventory" else idb).engine
            async with eng.connect() as conn:
                for pk, s, d in (await conn.execute(text(
                        f"SELECT {loc.pk}, {loc.secret_col}, {loc.dek_col} FROM {loc.table}"))).all():
                    if s:
                        out.append((loc, pk, s, d))
        return out

    async def scenario():
        engines = {"inventory": vdb.engine, "identity": idb.engine}
        rewrap_run = V("vault_rewrap").run
        with open(VA.LOCAL_TOKEN_FILE) as f:
            tok = {VA.LOCAL_TOKEN_HEADER: f.read()}
        assert oct(os.stat(VA.LOCAL_TOKEN_FILE).st_mode & 0o777) == "0o600"
        local = real_client(transport=httpx.ASGITransport(app=inv_app), base_url="http://inventory", headers=tok)
        # Right token, wrong place; and right place, no token (a request this
        # service was tricked into sending to itself).
        remote = real_client(transport=httpx.ASGITransport(app=inv_app, client=("172.18.0.9", 40000)),
                             base_url="http://inventory", headers=tok)
        ssrf = real_client(transport=httpx.ASGITransport(app=inv_app), base_url="http://inventory")
        c = real_client(transport=router, base_url="http://x")
        try:
            # ── On env, exactly as 3.0 ───────────────────────────────────────
            async with idb.SessionLocal() as s:
                for uid in ("adm1", "u1", "u2", "u3", "u4"):
                    s.add(IM.ZAUser(id=uid, username=uid, email=f"{uid}@example.test"))
                await s.commit()
            seeds = {"u1": await enroll(c, "u1")}
            ct, dek = await totp_secret_of("u1")
            assert dek is None and I("vault").decrypt(ct) == seeds["u1"]  # 3.0 format, no vault call

            r = await c.put("http://identity/api/v1/settings/mail", headers=hdr("identity-service"), json={
                "provider": "smtp", "enabled": True, "from_address": "a@example.test", "from_name": "",
                "smtp_host": "mail.example.test", "smtp_port": 587, "smtp_username": "u", "smtp_use_tls": True,
                "smtp_password": "smtp-pass", "graph_tenant_id": "", "graph_client_id": "",
                "graph_sender_upn": "", "graph_client_secret": "graph-secret"})
            assert r.status_code == 200, r.text
            r = await c.put("http://inventory/api/v1/log-backend", headers=hdr("inventory-service", role="admin"), json={
                "backend": "local", "es_url": "", "es_index_prefix": "seyalrun", "es_verify_ssl": True,
                "s3_bucket": "", "s3_region": "", "s3_access_key_id": "", "s3_endpoint_url": "",
                "es_api_key": "es-key", "s3_secret_access_key": "s3-secret"})
            assert r.status_code == 200, r.text
            async with vdb.SessionLocal() as s:
                e_ct, e_dek = vault.encrypt_envelope("cred-one")
                s.add(VM.ZACredential(id="c1", name="c1", username="root", secret_ciphertext=e_ct, wrapped_dek=e_dek))
                s.add(VM.ZACredential(id="c0", name="c0", username="root", secret_ciphertext=vault.encrypt("cred-legacy")))
                h_ct, h_dek = vault.encrypt_envelope("cred-old-version")
                s.add(VM.ZACredentialHistory(credential_id="c1", secret_ciphertext=h_ct, wrapped_dek=h_dek))
                t_ct, t_dek = vault.encrypt_envelope("template-seed")
                s.add(VM.ZACredentialTemplate(id="t1", name="t1", secret_type="password",
                                              secret_ciphertext=t_ct, wrapped_dek=t_dek))
                await s.commit()
            assert not e_dek.startswith("kp1:")  # env keeps writing what 3.0 reads
            st = (await local.get("/internal/vault/status")).json()
            assert (st["provider"], st["state"], st["ready"]) == ("env", "unsealed", True)
            assert st["sealed_vault"]["state"] == "uninitialised"
            rows = await all_rows()
            assert len(rows) == 9 and all(at_target(l, s, d, "env") for l, _, s, d in rows)

            # ── Switch the provider: nothing readable is lost, vault needs init ─
            _set_provider(world, "sealed")
            st = (await local.get("/internal/vault/status")).json()
            assert st["state"] == "uninitialised" and st["ready"] is False
            with pytest.raises(VaultSealed):
                vault.encrypt_envelope("x")
            assert vault.decrypt_envelope(e_ct, e_dek) == "cred-one"  # env rows still open

            # Only this container's loopback may touch the control routes.
            for path, method in (("/status", "GET"), ("/init", "POST"), ("/unseal", "POST"), ("/seal", "POST"),
                                 ("/rewrap", "POST"), ("/check", "POST")):
                for who in (remote, ssrf):
                    r = await who.request(method, f"/internal/vault{path}", json={})
                    assert r.status_code == 404, (path, r.status_code)
            r = await ssrf.post("/internal/vault/seal", headers={VA.LOCAL_TOKEN_HEADER: "guess"})
            assert r.status_code == 404
            assert (await remote.get("/api/v1/internal/vault/status")).status_code == 401
            r = await remote.get("/api/v1/internal/vault/status", headers=hdr("inventory-service", issuer="identity-service"))
            assert r.status_code == 200 and r.json()["ready"] is False
            # The field API is identity's alone.
            r = await c.post("http://inventory/api/v1/internal/vault/open-field",
                             headers=hdr("inventory-service", issuer="terminal-service"),
                             json={"ciphertext": e_ct, "wrapped_dek": e_dek})
            assert r.status_code == 403
            # 4.1: any service holds SERVICE_JWT_SECRET and can mint iss=identity-service.
            # Without a field token signed with VAULT_FIELD_SECRET that is refused...
            forged = hdr("inventory-service", issuer="identity-service")
            r = await c.post("http://inventory/api/v1/internal/vault/open-field", headers=forged,
                             json={"ciphertext": e_ct, "wrapped_dek": e_dek})
            assert r.status_code == 403, r.text
            # ...and so is a field token signed with the shared service secret.
            r = await c.post("http://inventory/api/v1/internal/vault/open-field",
                             headers={**forged, "X-Vault-Field-Token": mint(
                                 "identity-service", "inventory-service/vault-field", SECRET)},
                             json={"ciphertext": e_ct, "wrapped_dek": e_dek})
            assert r.status_code == 403, r.text

            assert (await local.post("/internal/vault/init", json={"shares": 3, "threshold": 5})).status_code == 400
            r = await local.post("/internal/vault/init", json={"shares": 5, "threshold": 3})
            assert r.status_code == 200, r.text
            shares = r.json()["shares"]
            assert len(shares) == 5 and r.json()["state"] == "sealed"
            assert (await local.post("/internal/vault/init", json={})).status_code == 409  # never twice
            async with vdb.SessionLocal() as s:
                meta = (await s.execute(select(VM.ZAVaultMeta))).scalar_one()
            assert (meta.threshold, meta.shares) == (3, 5)
            assert all(sh.split("-")[3] not in meta.key_check for sh in shares)

            # Sign-in says "sealed" before it looks at the password.
            r = await c.post("http://identity/api/v1/auth/login", headers=hdr("identity-service"),
                             json={"username": "nobody", "password": "wrong"})
            assert r.status_code == 503 and r.json()["code"] == "vault_sealed", r.text
            r = await c.post("http://identity/api/v1/auth/mfa/setup", headers=hdr("identity-service", uid="u2"))
            assert r.status_code == 503 and r.json()["code"] == "vault_sealed"

            # Mistyped share: refused, nothing lost. Foreign shares: key check fails.
            typo = shares[0][:-1] + ("0" if shares[0][-1] != "0" else "1")
            assert (await local.post("/internal/vault/unseal", json={"share": typo})).status_code == 400
            from libs.vaultkeys import new_master_key
            foreign, _ = new_master_key(5, 3)
            await local.post("/internal/vault/unseal", json={"share": shares[0]})
            await local.post("/internal/vault/unseal", json={"share": shares[1]})
            r = await local.post("/internal/vault/unseal", json={"share": foreign[2]})
            assert r.status_code == 403
            st = (await local.get("/internal/vault/status")).json()
            assert st["state"] == "sealed" and st["shares_entered"] == 0
            r = await local.post("/internal/vault/unseal", json={"share": shares[0]})
            assert r.json()["shares_entered"] == 1 and r.json()["state"] == "sealed"
            assert (await local.post("/internal/vault/unseal", json={"share": shares[0]})).status_code == 400  # repeat
            await local.post("/internal/vault/unseal", json={"share": shares[3]})
            r = await local.post("/internal/vault/unseal", json={"share": shares[4]})
            assert r.status_code == 200 and r.json()["state"] == "unsealed" and r.json()["ready"] is True
            acts = [(a["action"], a["result"]) for a in audit]
            assert ("vault.init", "success") in acts and ("vault.unseal", "success") in acts
            assert acts.count(("vault.unseal", "failure")) == 3
            assert all(sh not in str(audit) for sh in shares)  # shares never reach the audit trail

            # ── Unsealed: new secrets go under the master key, in both services ─
            world.identity("vault")._ready_at = 0.0
            seeds["u2"] = await enroll(c, "u2")
            ct2, dek2 = await totp_secret_of("u2")
            assert dek2.startswith("kp1:sealed:")
            with pytest.raises(Exception):
                I("vault").decrypt(ct2)  # the .env key does not open it
            await prove_totp(c, "u2", seeds["u2"])
            # The field API works in its own key domain: it opens identity's seed
            # and does not open a host credential, even for identity-service itself.
            fh = {**hdr("inventory-service", issuer="identity-service"),
                  "X-Vault-Field-Token": mint("identity-service", "inventory-service/vault-field", FIELD_SECRET)}
            k_ct, k_dek = vault.encrypt_envelope("root-password")
            r = await c.post("http://inventory/api/v1/internal/vault/open-field", headers=fh,
                             json={"ciphertext": k_ct, "wrapped_dek": k_dek})
            assert r.status_code == 422, r.text
            r = await c.post("http://inventory/api/v1/internal/vault/open-field", headers=fh,
                             json={"ciphertext": e_ct, "wrapped_dek": e_dek})  # an env-wrapped credential
            assert r.status_code == 422, r.text
            with pytest.raises(vault.VaultDecryptError):
                vault.decrypt_envelope(ct2, dek2)  # and a seed is not a credential
            seeds["u3"] = await enroll(c, "u3")
            n_ct, n_dek = vault.encrypt_envelope("cred-new")
            assert n_dek.startswith("kp1:sealed:") and vault.decrypt_envelope(n_ct, n_dek) == "cred-new"

            # ── Re-wrap, interrupted part-way, then resumed ──────────────────
            log: list[str] = []
            res = await rewrap_run(engines, "sealed", crypto(), dry_run=True, out=log.append)
            assert not res.unreadable and all(at_target(l, s, d, "env") for l, _, s, d in await all_rows()
                                              if l.dek_col != "totp_secret_dek" or d is None)
            with pytest.raises(RuntimeError):
                await rewrap_run(engines, "sealed", crypto(fail_after=3), out=log.append)
            mixed = {shape(s, d) for _, _, s, d in await all_rows()}
            assert "sealed" in mixed and mixed - {"sealed"}, mixed  # genuinely half-done
            res = await rewrap_run(engines, "sealed", crypto(), verify_only=True, out=log.append)
            assert not res.ok and res.left_behind  # a half-done job never reports success
            res = await rewrap_run(engines, "sealed", crypto(), out=log.append)
            assert res.ok and res.verified == res.total == 10, (res, log[-5:])  # 9 + u3's seed
            rows = await all_rows()
            assert all(shape(s, d) == "sealed" for _, _, s, d in rows)
            assert not any("cred-" in line or "smtp-pass" in line for line in log)  # no plaintext in the output
            res = await rewrap_run(engines, "sealed", crypto(), out=log.append)
            assert res.ok and res.converted == 0  # running it again moves nothing

            # Every secret still means what it meant, read the way the services read it.
            await prove_totp(c, "u1", seeds["u1"])  # was 3.0 format before the job
            async with vdb.SessionLocal() as s:
                creds = {x.id: x for x in (await s.execute(select(VM.ZACredential))).scalars()}
                assert vault.decrypt_envelope(creds["c1"].secret_ciphertext, creds["c1"].wrapped_dek) == "cred-one"
                assert vault.decrypt_envelope(creds["c0"].secret_ciphertext, creds["c0"].wrapped_dek) == "cred-legacy"
                hist = (await s.execute(select(VM.ZACredentialHistory))).scalar_one()
                assert vault.decrypt_envelope(hist.secret_ciphertext, hist.wrapped_dek) == "cred-old-version"
                lb = (await s.execute(select(VM.ZALogBackendConfig))).scalar_one()
                assert vault.open_field(lb.es_api_key, lb.es_api_key_dek) == "es-key"
                assert vault.open_field(lb.s3_secret_access_key, lb.s3_secret_access_key_dek) == "s3-secret"
            async with idb.SessionLocal() as s:
                ms = (await s.execute(select(IM.ZAMailSettings))).scalar_one()
                assert await I("vault").open_field(ms.smtp_password, ms.smtp_password_dek) == "smtp-pass"
                assert await I("vault").open_field(ms.graph_client_secret, ms.graph_client_secret_dek) == "graph-secret"
            # The .env key alone now opens nothing in either database.
            from libs.dbcore import decrypt_secret, derive_key
            env_key = derive_key(SECRET, "0123456789abcdef0123456789abcdef")
            for _, _, s_, d_ in rows:
                for blob in (s_, d_.split(":", 2)[2]):
                    with pytest.raises(Exception):
                        decrypt_secret(blob, env_key)

            # ── Sealed again (a restart does this): reported, not broken ─────
            r = await local.post("/internal/vault/seal")
            assert r.json()["state"] == "sealed"
            world.identity("vault")._ready_at = 0.0
            r = await c.post("http://identity/api/v1/auth/login", headers=hdr("identity-service"),
                             json={"username": "u3", "password": "x"})
            assert r.status_code == 503 and r.json()["code"] == "vault_sealed"
            await prove_totp(c, "u3", seeds["u3"], expect=503)
            r = await c.get("http://inventory/api/v1/log-backend/internal/shipping", headers=hdr("inventory-service"))
            assert r.status_code == 503, r.text
            with pytest.raises(I("mailer").MailError):
                await I("mailer")._open_or_blank(ms.smtp_password, ms.smtp_password_dek)
            before = await all_rows()
            with pytest.raises(VaultSealed):  # stops with the real reason, changes nothing
                await rewrap_run(engines, "env", crypto(), out=log.append)
            assert await all_rows() == before
            for sh in (shares[1], shares[2], shares[4]):  # a different three
                r = await local.post("/internal/vault/unseal", json={"share": sh})
            assert r.json()["state"] == "unsealed"
            world.identity("vault")._ready_at = 0.0
            await prove_totp(c, "u3", seeds["u3"])

            # ── The way back: env again, in the formats 3.0 reads ────────────
            _set_provider(world, "env")
            # With env active the console must still see, and be able to open, the
            # sealed vault: its secrets have not been handed over yet.
            await local.post("/internal/vault/seal")
            st = (await local.get("/internal/vault/status")).json()
            assert st["ready"] is True and st["sealed_vault"] == {
                "state": "sealed", "shares_entered": 0, "threshold": 3, "shares": 5}
            for sh in shares[:3]:
                r = await local.post("/internal/vault/unseal", json={"share": sh})
            assert r.json()["sealed_vault"]["state"] == "unsealed" and r.json()["provider"] == "env"
            seeds["u4"] = await enroll(c, "u4")
            assert (await totp_secret_of("u4"))[1] is None
            res = await rewrap_run(engines, "env", crypto(), out=log.append)
            assert res.ok, (res, log[-5:])
            for loc, _, s_, d_ in await all_rows():
                if loc.env_form == "single":
                    assert d_ is None and decrypt_secret(s_, env_key)
                else:
                    assert d_ and not d_.startswith("kp1:")
            await local.post("/internal/vault/seal")  # the sealed vault is no longer needed for anything
            # ...so its key may be forgotten, and only now: not while it is active or holds a secret.
            forget = V("vault_rewrap").forget_sealed_key
            assert await forget(engines, "sealed", out=log.append) is False
            async with vdb.SessionLocal() as s:
                k_ct, k_dek = n_ct, n_dek  # a secret still wrapped by the sealed vault
                s.add(VM.ZACredential(id="c9", name="c9", username="root", secret_ciphertext=k_ct, wrapped_dek=k_dek))
                await s.commit()
            assert await forget(engines, "env", out=log.append) is False
            assert (await local.get("/internal/vault/status")).json()["provider"] == "env"
            async with vdb.SessionLocal() as s:
                assert (await s.execute(select(VM.ZAVaultMeta))).scalar_one_or_none() is not None
                await s.execute(text("DELETE FROM za_credentials WHERE id = 'c9'"))
                await s.commit()
            assert await forget(engines, "env", out=log.append) is True
            _set_provider(world, "sealed")
            assert (await local.get("/internal/vault/status")).json()["state"] == "uninitialised"
            r = await local.post("/internal/vault/init", json={"shares": 3, "threshold": 2})
            assert r.status_code == 200 and not set(r.json()["shares"]) & set(shares)  # a new key, new shares
            for old in shares[:3]:
                r = await local.post("/internal/vault/unseal", json={"share": old})
            assert r.status_code == 400  # the old shares are for a different split
            _set_provider(world, "env")
            await prove_totp(c, "u4", seeds["u4"])
            async with vdb.SessionLocal() as s:
                c1 = (await s.execute(select(VM.ZACredential).where(VM.ZACredential.id == "c1"))).scalar_one()
                assert vault.decrypt_envelope(c1.secret_ciphertext, c1.wrapped_dek) == "cred-one"

            # ── A mistyped provider is refused, not replaced by env ──────────
            _set_provider(world, "seald")
            with pytest.raises(VaultConfigError):
                vault.encrypt_envelope("x")
            _set_provider(world, "env")
        finally:
            for cl in (local, remote, ssrf, c):
                await cl.aclose()
            for db in (idb, vdb):
                await db.engine.dispose()

    asyncio.run(scenario())


def test_a_mistyped_provider_stops_the_service_from_starting():
    """The real entry point: importing app.main is what uvicorn does."""
    svc = SVCS / "inventory-service"
    env = {**os.environ, **_env(), "PYTHONPATH": f"{CORE}:{svc}"}
    ok = subprocess.run([sys.executable, "-c", "import app.main"], cwd=svc, env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr[-2000:]
    bad = subprocess.run([sys.executable, "-c", "import app.main"], cwd=svc,
                         env={**env, "KMS_PROVIDER": "seald"}, capture_output=True, text=True)
    assert bad.returncode != 0
    assert "VaultConfigError" in bad.stderr and "Refusing to start" in bad.stderr
    sealed = subprocess.run([sys.executable, "-c", "import app.main"], cwd=svc,
                            env={**env, "KMS_PROVIDER": "sealed"}, capture_output=True, text=True)
    assert sealed.returncode == 0, sealed.stderr[-2000:]
