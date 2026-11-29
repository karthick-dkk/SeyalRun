"""Package proxies on a REAL PostgreSQL: CRUD (admin only, audited, 409 while in use),
the mirror's proxy_id, and the rollout engine's proxy step. Uses the M4 harness
(simulated hosts and sibling services).

Opt-in, same variables as test_posture_m4_db.py; run this file on its own.
"""

from __future__ import annotations

import os

import pytest

if not os.environ.get("POSTURE_TEST_DB_HOST"):
    pytest.skip("POSTURE_TEST_DB_HOST not set (opt-in DB test)", allow_module_level=True)

from test_posture_m4_db import CFG, H, _pkg, env, run_case  # noqa: E402,F401  (env is the DB fixture)

KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----"
PROXY = {"name": "corp", "url": "http://proxy.internal:3128", "families": ["apt", "dnf", "zypper"],
         "no_proxy": ["repo.internal"], "credential_id": "cred-1", "mode": "keep", "group_ids": ["g1-web"],
         "tag_selectors": [], "enabled": True}
SECRET = "hunter2-proxy-password"


def setup(monkeypatch, tags: dict[str, set[str]] | None = None, may_reveal: set[str] | None = None):
    """Vault metadata (never a secret on this path), inventory's tag matching, and
    inventory's reveal authorization (who may put cred-1 onto hosts)."""
    clients, proxies, pc, gate = _pkg("clients"), _pkg("api.proxies"), _pkg("proxy_core"), _pkg("credgate")
    allowed = {"admin", "alice", "bob"} if may_reveal is None else may_reveal
    seen: list[tuple[str, str]] = []

    async def reveal_authorized(cid, uid):
        seen.append((cid, uid))
        return uid in allowed

    monkeypatch.setattr(gate, "reveal_authorized", reveal_authorized)
    creds = {"cred-1": {"id": "cred-1", "name": "proxy-login", "username": "bob", "secret_type": "password"},
             "key-1": {"id": "key-1", "name": "a key", "username": "bob", "secret_type": "ssh_key"}}

    async def credential(cid):
        if cid not in creds:
            raise clients.UpstreamError(404, "inventory-service: credential not found")
        return creds[cid]

    async def tag_members(selectors):
        return set().union(*((tags or {}).get(s, set()) for s in selectors)) if selectors else set()

    monkeypatch.setattr(proxies, "_credential", credential)
    monkeypatch.setattr(pc, "tag_members", tag_members)
    return seen


async def clean(models, scanning):
    from sqlalchemy import delete

    async with scanning.SessionLocal() as s:
        await s.execute(delete(models.PatchProxy))
        await s.commit()


def test_proxy_crud_is_admin_only_audited_and_never_returns_a_secret(env, monkeypatch):
    setup(monkeypatch, {"env=prod": {H[3]}})

    async def body(w, api, drive, engine, models, scanning):
        await clean(models, scanning)
        for role, real, kiosk in (("operator", None, ""), ("viewer", None, ""), ("admin", "operator", ""), ("admin", None, H[5])):
            await api("GET", "/patch-proxies", uid="x", role=role, real=real, kiosk=kiosk, code=403)
            await api("POST", "/patch-proxies", uid="x", role=role, real=real, kiosk=kiosk, code=403, **PROXY)
        for bad in ({"url": "http://bob:pw@proxy:3128"}, {"url": "http://proxy:3128/x"}, {"name": "Corp"},
                    {"no_proxy": ["*.x"]}, {"mode": "always"}, {"credential_id": "nope"}, {"credential_id": "key-1"},
                    {"families": []}, {"tag_selectors": ["env"]}):
            await api("POST", "/patch-proxies", code=400, **{**PROXY, **bad})
        # Refused requests are recorded as refused (denied / failure), never as a change.
        mine = [a for a in w.audit if a["action"].startswith("posture.patch_proxy")]
        assert mine and all(a.get("result") in ("denied", "failure") and not a.get("critical") for a in mine), mine
        p = await api("POST", "/patch-proxies", code=201, **{**PROXY, "tag_selectors": ["env=prod"]})
        assert p["credential_name"] == "proxy-login" and p["hosts"] == 2 and p["mirrors"] == []
        assert p["tag_selectors"] == ["env=prod"] and not ({"password", "secret"} & set(p))
        await api("POST", "/patch-proxies", code=409, **PROXY)
        a = next(a for a in w.audit if a["action"] == "posture.patch_proxy.create" and a.get("critical"))
        assert a["critical"] and a["details"]["credential_id"] == "cred-1" and a["resource_id"] == p["id"]
        u = await api("PUT", f"/patch-proxies/{p['id']}", uid="bob", code=200, **{**PROXY, "mode": "rollout", "credential_id": None})
        assert u["mode"] == "rollout" and u["credential_name"] == "" and u["hosts"] == 1
        async with scanning.SessionLocal() as s:
            assert (await s.get(models.PatchProxy, p["id"])).editor_ids == ["alice", "bob"]
        await api("PUT", "/patch-proxies/nope", code=404, **PROXY)
        lst = await api("GET", "/patch-proxies")
        assert [x["name"] for x in lst] == ["corp"] and SECRET not in str(lst)
        await api("DELETE", f"/patch-proxies/{p['id']}", uid="x", role="operator", code=403)
        await api("DELETE", f"/patch-proxies/{p['id']}", code=204)
        assert [a["action"] for a in w.audit if a["action"].startswith("posture.patch_proxy") and a.get("critical")] == [
            "posture.patch_proxy.create", "posture.patch_proxy.create", "posture.patch_proxy.update", "posture.patch_proxy.delete"]  # audit first, as for mirrors
    run_case(env, monkeypatch, body)


def test_mirror_proxy_field_and_delete_conflicts(env, monkeypatch):
    setup(monkeypatch)

    async def body(w, api, drive, engine, models, scanning):
        await clean(models, scanning)
        p = await api("POST", "/patch-proxies", code=201, **{**PROXY, "group_ids": []})
        repo = {"slug": "m", "family": "deb", "base_url": "http://m/d", "suite": "s", "components": "main", "gpg_key": KEY,
                "group_ids": ["g1"]}
        await api("POST", "/patch-repos", code=400, **repo, proxy_id="no-such-proxy")
        r = await api("POST", "/patch-repos", code=201, **repo, proxy_id=p["id"])
        assert r["proxy_id"] == p["id"]
        assert (await api("GET", "/patch-repos"))[0]["proxy_id"] == p["id"]
        assert (await api("GET", "/patch-proxies"))[0]["mirrors"] == ["m"]
        # A mirror reached through the proxy carries it to the host: url and credential id, no secret.
        await api("POST", f"/hosts/{H[5]}/packages", code=202, op="repo_apply")
        args = next(a for op, h, a, _ in w.args if op == "repo_apply")
        assert args["repos"][0]["proxy"] == {"url": "http://proxy.internal:3128", "credential_id": "cred-1"}
        d = await api("DELETE", f"/patch-proxies/{p['id']}", code=409)
        assert "mirror 'm'" in d["detail"]
        r = await api("PUT", f"/patch-repos/{r['id']}", code=200, **repo, proxy_id=None)
        assert r["proxy_id"] is None
        # A live rollout that uses the proxy also holds it.
        rid = (await api("POST", "/patches", code=201, name="r", group_ids=["g1"], ignore_window=True,
                         config={**CFG, "proxy": p["id"]}))["id"]
        await api("DELETE", f"/patch-proxies/{p['id']}", code=409)
        await api("POST", f"/patches/{rid}/cancel", reason="free the proxy")
        await api("DELETE", f"/patch-proxies/{p['id']}", code=204)
        await api("POST", "/patches", code=400, name="r", group_ids=["g1"], ignore_window=True, config={**CFG, "proxy": p["id"]})
    run_case(env, monkeypatch, body)


def test_engine_applies_the_proxy_first_and_removes_a_rollout_proxy_at_release(env, monkeypatch):
    setup(monkeypatch, {"env=prod": {H[3]}})

    async def body(w, api, drive, engine, models, scanning):
        await clean(models, scanning)
        # corp covers g1-web (H[4], through the group tree: g1-web only) and env=prod (H[3]);
        # alpha also covers H[3]: alphabetically first, so H[3] uses alpha and is a conflict.
        corp = await api("POST", "/patch-proxies", code=201, **{**PROXY, "mode": "rollout", "tag_selectors": ["env=prod"]})
        await api("POST", "/patch-proxies", code=201, **{**PROXY, "name": "alpha", "group_ids": [], "credential_id": None,
                                                           "tag_selectors": ["env=prod"], "families": ["dnf"]})
        assert (await api("GET", "/patch-proxies"))[1]["hosts"] == 1
        rid = (await api("POST", "/patches", code=201, name="r", group_ids=["g1"], ignore_window=True,
                         config={**CFG, "proxy_families": ["apt", "dnf"]}))["id"]
        async with scanning.SessionLocal() as s:
            plan = (await s.get(models.PatchRollout, rid)).plan
        frozen = {h["host_id"]: h["proxy"] for h in plan["hosts"]}
        assert frozen[H[4]] == {"id": corp["id"], "name": "corp", "url": "http://proxy.internal:3128", "families": ["apt", "dnf"],
                                "no_proxy": ["repo.internal"], "credential_id": "cred-1", "mode": "rollout", "scope": "rollout"}
        assert frozen[H[3]]["name"] == "alpha" and frozen[H[3]]["scope"] == "keep"
        assert frozen[H[0]] is None and SECRET not in str(plan)
        pc = _pkg("proxy_core")
        async with scanning.SessionLocal() as s:
            summary = await pc.rollout_proxy_summary(s, plan["config"], list(frozen), {H[3]: "h3"})
        assert summary["host_setting"] == {"alpha": 1, "corp": 1, "direct": 4}
        assert summary["conflicts"] == [{"host_id": H[3], "hostname": "h3", "proxies": ["alpha", "corp"], "chosen": "alpha"}]

        d = await drive(rid)
        assert d["status"] == "completed", [(h["host_id"], h["status"], h["step"], h["error"]) for h in d["host_rows"]]
        ops = {h: [(op, a) for op, hid, a, _ in w.args if hid == h and op in ("proxy_apply", "proxy_remove", "repo_apply")]
               for h in (H[0], H[3], H[4])}
        assert [op for op, _ in ops[H[4]]] == ["proxy_apply", "repo_apply", "proxy_remove"], "applied first, removed at release"
        assert ops[H[4]][0][1] == {"proxy": {"url": "http://proxy.internal:3128", "families": ["apt", "dnf"],
                                             "no_proxy": ["repo.internal"], "credential_id": "cred-1", "scope": "rollout"}}
        assert ops[H[4]][2][1] == {"only": "rollout"}
        assert [op for op, _ in ops[H[3]]] == ["proxy_apply", "repo_apply"], "a kept proxy stays after the rollout"
        assert ops[H[0]] == [("proxy_remove", {"only": "rollout"}), ("repo_apply", {"repos": []})], \
            "no proxy: only a leftover rollout proxy is removed"
        assert SECRET not in str(w.args) and SECRET not in str(d)
        # Everyone who edited a proxy in use is accountable for the rollout.
        async with scanning.SessionLocal() as s:
            assert "alice" in (await s.get(models.PatchRollout, rid)).accountable_ids
    run_case(env, monkeypatch, body)


def test_proxy_none_and_failed_proxy_step(env, monkeypatch):
    setup(monkeypatch)

    async def body(w, api, drive, engine, models, scanning):
        await clean(models, scanning)
        await api("POST", "/patch-proxies", code=201, **{**PROXY, "group_ids": ["g1"]})
        rid = (await api("POST", "/patches", code=201, name="r", group_ids=["g1"], ignore_window=True,
                         config={**CFG, "proxy": "none", "max_failures": 10}))["id"]
        async with scanning.SessionLocal() as s:
            assert all(h["proxy"] is None for h in (await s.get(models.PatchRollout, rid)).plan["hosts"])
        await api("POST", f"/patches/{rid}/cancel", reason="next")

        real = w.host_op_run

        async def failing(**kw):
            if kw["op"] == "proxy_apply":
                out = await real(**{**kw, "op": "noop"})
                w.runs[out["run_id"]] = {"status": "failed", "exit_code": 65, "output_lines": ["[host:x] the proxy login was not handed over"],
                                         "live": False}
                return out
            return await real(**kw)
        monkeypatch.setattr(_pkg("clients"), "host_op_run", failing)
        rid = (await api("POST", "/patches", code=201, name="r2", host_ids=[H[1]], ignore_window=True,
                         config={**CFG, "max_failures": 0}))["id"]
        d = await drive(rid)
        row = d["host_rows"][0]
        assert row["status"] == "failed" and row["step"] == "proxy" and "package proxy could not be set" in row["error"]
        assert not row["changed"] and "upgrade" not in [op for op, h, *_ in w.calls if h == H[1]]
    run_case(env, monkeypatch, body)


def test_putting_a_proxy_login_onto_hosts_needs_reveal_access(env, monkeypatch):
    """A proxy login ends up in root-only files on hosts, which is as good as revealing
    it: creating or editing a proxy with a login, and pointing a mirror at one, need the
    reveal authorization on that credential (inventory decides)."""
    seen = setup(monkeypatch, may_reveal={"alice"})

    async def body(w, api, drive, engine, models, scanning):
        await clean(models, scanning)
        d = await api("POST", "/patch-proxies", uid="carol", code=403, **PROXY)
        assert "same access as revealing it" in d["detail"]
        assert ("cred-1", "carol") in seen
        await api("POST", "/patch-proxies", uid="carol", code=201, **{**PROXY, "name": "nologin", "credential_id": None})
        p = await api("POST", "/patch-proxies", uid="alice", code=201, **{**PROXY, "group_ids": []})
        # Keeping someone else's login but moving it to other hosts is refused too.
        await api("PUT", f"/patch-proxies/{p['id']}", uid="carol", code=403, **{**PROXY, "group_ids": ["g1"]})
        repo = {"slug": "m", "family": "deb", "base_url": "http://m/d", "suite": "s", "components": "main", "gpg_key": KEY,
                "group_ids": ["g1"]}
        await api("POST", "/patch-repos", uid="carol", code=403, **repo, proxy_id=p["id"])
        await api("POST", "/patch-repos", uid="alice", code=201, **repo, proxy_id=p["id"])
        assert [r["proxy_id"] for r in await api("GET", "/patch-repos")] == [p["id"]]
    run_case(env, monkeypatch, body)
