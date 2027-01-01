"""posture M5 (server policy) on a REAL PostgreSQL: the policy engine and API driven over
ASGI against simulated hosts. Only sibling services are faked; the simulated hosts
answer with real worker reports (libs/serverpolicy format).

Opt-in, same variables as test_posture_m4_db.py (POSTURE_TEST_DB_HOST ...).
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import importlib
import importlib.util
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

if not os.environ.get("POSTURE_TEST_DB_HOST"):
    pytest.skip("POSTURE_TEST_DB_HOST not set (opt-in DB test)", allow_module_level=True)
for _mod in ("fastapi", "sqlalchemy", "asyncpg", "alembic"):
    pytest.importorskip(_mod)
from gwsign import SignedTransport  # noqa: E402

CORE = Path(__file__).resolve().parent.parent
SVC = CORE / "services/posture-service"
SECRET = "m5-test-secret-" + "y" * 32
H = [f"{i:08d}-0000-4000-8000-00000000005{i}" for i in range(4)]
DB = "posture_m5_policy_test" + os.environ.get("POSTURE_TEST_DB_SUFFIX", "")    # suffix: parallel checkouts, one server
sys.path.insert(0, str(CORE))
from libs import serverpolicy as sp  # noqa: E402

POLICY = {"users": [{"name": "alice", "groups": ["ops"]}], "groups": [{"name": "ops", "members": ["alice"]}],
          "sudoers": {"rules": [{"who": "%ops", "commands": ["/usr/bin/systemctl"]}]}}


def _enc(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def report(op: str, items: list[tuple], changed: int = 0, unmanaged=()) -> list[str]:
    recs = ["V\t1", f"O\t{op}", f"C\t{changed}"]
    recs += [f"I\t{sec}\t{key}\t{st}\t{_enc(exp)}\t{_enc(act)}\t{_enc(note)}" for sec, key, st, exp, act, note in items]
    recs += [f"N\t{n}\t{u}" for n, u in unmanaged]
    raw = base64.b64encode(gzip.compress("\n".join([*recs, "Z\tend"]).encode())).decode()
    return ["[host:x] op=" + op, "[host:x] SEYALRUN-POLICY-BEGIN v1 gz", f"[host:x] {raw}", "[host:x] SEYALRUN-POLICY-END"]


class World:
    """Hosts that hold some sudoers content; a check compares it with the policy."""

    def __init__(self):
        self.sudoers = {h: "" for h in H}         # what is on the host
        self.runs: dict[str, dict] = {}
        self.calls: list[dict] = []
        self.applied_tokens: set[str] = set()
        self.notes: list[str] = []
        self.pending: set[str] = set()            # run ids automation holds for approval

    async def host_op_run(self, *, action, op, args, host_id, token, requested_by, approval, accountable=None):
        assert action == "server_policy"
        spec = sp.render_spec(args["content"], args["label"])     # automation-service validates the same way
        self.calls.append({"op": op, "host": host_id, "token": token, "by": requested_by, "approval": approval,
                           "accountable": accountable, "label": args["label"]})
        want = sp.render_sudoers(sp.normalize(args["content"])["sudoers"], args["label"]) if "S\t" in spec else ""
        rid = str(uuid.uuid4())
        changed = 0
        if op == "policy_apply" and token not in self.applied_tokens:
            self.applied_tokens.add(token)
            changed = int(self.sudoers[host_id] != want)
            self.sudoers[host_id] = want
        have = self.sudoers[host_id]
        items = [] if have == want else [("sudoers", sp.SUDOERS_PATH, "drift", want, have, "")]
        self.runs[rid] = {"status": "success", "exit_code": 0, "live": False,
                          "output_lines": report(op, items, changed, unmanaged=[("carol", 1005)])}
        return {"run_id": rid, "status": "pending"}

    async def job_run(self, rid):
        return self.runs.get(rid)

    async def notify(self, **kw):
        self.notes.append(kw["title"])


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    e = {"DB_ENGINE": "postgres", "DB_HOST": os.environ["POSTURE_TEST_DB_HOST"],
         "DB_PORT": os.environ.get("POSTURE_TEST_DB_PORT", "5432"), "DB_USER": os.environ.get("POSTURE_TEST_DB_USER", "postgres"),
         "DB_PASSWORD": os.environ.get("POSTURE_TEST_DB_PASSWORD", "postgres"), "POSTURE_DB_NAME": DB, "DB_SSLMODE": "disable",
         "SERVICE_JWT_SECRET": SECRET, "POSTURE_DATA_DIR": str(tmp_path_factory.mktemp("d")),
         "LOG_PATH": str(tmp_path_factory.mktemp("l") / "p.jsonl"), "POSTURE_POLICY_CHECK_STAGGER_SECONDS": "10",
         "POSTURE_POLICY_CHECK_TIME": "off"}     # the tests start the nightly sweep themselves
    old = {k: os.environ.get(k) for k in e}
    os.environ.update(e)
    import asyncpg

    async def reset():
        conn = await asyncpg.connect(host=e["DB_HOST"], port=int(e["DB_PORT"]), user=e["DB_USER"], password=e["DB_PASSWORD"], database="postgres")
        await conn.execute(f'DROP DATABASE IF EXISTS "{DB}"')
        await conn.close()
    asyncio.run(reset())
    # Reversible: up, back to M4, up again.
    for step in (["upgrade", "head"], ["downgrade", "posture_003"], ["upgrade", "head"]):
        r = subprocess.run([sys.executable, "-m", "alembic", *step], cwd=SVC, capture_output=True, text=True,
                           env={**os.environ, "PYTHONPATH": f"{CORE}:{SVC}"})
        assert r.returncode == 0, r.stderr[-3000:]
    yield e
    for k, v in old.items():
        os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def _pkg(sub: str):
    if "posture_m5" not in sys.modules:
        spec = importlib.util.spec_from_file_location("posture_m5", SVC / "app/__init__.py", submodule_search_locations=[str(SVC / "app")])
        mod = importlib.util.module_from_spec(spec)
        sys.modules["posture_m5"] = mod
        spec.loader.exec_module(mod)
    return importlib.import_module(f"posture_m5.{sub}")


def _headers(uid, role="admin", real=None, kiosk=""):
    from libs.servicetoken import mint

    return {"X-Service-Token": mint("api-gateway", "posture-service", SECRET), "X-User-Id": uid, "X-User-Name": uid,
            "X-User-Role": role, "X-User-Real-Role": real or role, **({"X-Kiosk-Host-Id": kiosk} if kiosk else {})}


def run_case(env, monkeypatch, body):
    import httpx

    _pkg("config").get_settings.cache_clear()
    main, clients, audit, engine, models = _pkg("main"), _pkg("clients"), _pkg("audit"), _pkg("policy_engine"), _pkg("models")
    from sqlalchemy import delete

    w = World()
    w.audit = []
    # H[3] is only in g1-web, a child of g1: reached through the host tree expansion.
    inventory = [{"id": h, "name": f"h{i}", "ip": "10.0.0.1", "os_type": "linux", "enabled": True,
                  "is_production": i == 0, "group_ids": ["g1-web"] if i == 3 else (["g1"] if i < 2 else ["other"])}
                 for i, h in enumerate(H)]
    parent = {"g1": None, "g1-web": "g1", "other": None}

    async def fake_log(**kw):
        w.audit.append(kw)

    async def inv_hosts():
        return inventory

    async def inv_host(hid):
        return next((h for h in inventory if h["id"] == hid), None)

    async def visible_ids(caller):
        if caller.kiosk_host_id:
            return {caller.kiosk_host_id}
        return None if caller.sees_all_hosts else {H[1]}

    async def hosts_in_groups(gids):
        def under(g):
            while g is not None:
                if g in gids:
                    return True
                g = parent.get(g)
            return False
        return {h["id"] for h in inventory if any(under(g) for g in h["group_ids"])}

    monkeypatch.setattr(audit, "log_action", fake_log)
    for name, fn in (("hosts_in_groups", hosts_in_groups), ("inventory_hosts", inv_hosts), ("inventory_host", inv_host),
                     ("visible_host_ids", visible_ids), ("host_op_run", w.host_op_run), ("job_run", w.job_run),
                     ("notify", w.notify)):
        monkeypatch.setattr(clients, name, fn)
    engine._nightly_done = None

    async def main_():
        async with engine.SessionLocal() as s:
            for m in (models.PolicyEvent, models.PolicyRun, models.PolicyRequest, models.PolicyHost,
                      models.PolicyAssignment, models.PolicyVersion, models.Policy):
                await s.execute(delete(m))
            await s.commit()
        async with httpx.AsyncClient(transport=SignedTransport(app=main.app), base_url="http://t") as c:
            async def api(method, path, uid="alice", code=200, role="admin", real=None, kiosk="", **json):
                r = await c.request(method, f"/api/v1/posture{path}", headers=_headers(uid, role, real, kiosk), json=json or None)
                assert r.status_code == code, (method, path, r.status_code, r.text)
                return r.json() if r.content and "json" in r.headers.get("content-type", "") else r

            async def drive(n=12):
                """Ticks with every scheduled run made due at once (no waiting for the stagger)."""
                for _ in range(n):
                    async with engine.SessionLocal() as s:
                        for run in (await s.execute(engine.select(models.PolicyRun).where(
                                models.PolicyRun.status == "scheduled"))).scalars().all():
                            run.not_before = engine.now() - timedelta(seconds=1)
                        await s.commit()
                    await engine.tick()
            await body(w, api, drive, engine, models)

    async def whole():
        try:
            await main_()
        finally:
            await engine.SessionLocal.kw["bind"].dispose()
    asyncio.run(whole())


async def _legacy_request(engine, models, policy_id, *, by, kind="apply", host_ids):
    """A request that waits for a second admin, as one made before approval-at-creation (the
    policies API no longer produces them, but the approve endpoint still decides them)."""
    async with engine.SessionLocal() as s:
        p = await s.get(models.Policy, policy_id)
        req = await engine.create_request(s, p, kind=kind, host_ids=host_ids, reason="legacy", by_id=by, by_name=by, by_admin=False)
        await s.commit()
        return {"id": req.id, "content_hash": req.content_hash, "status": req.status, "host_ids": req.host_ids}


async def _setup(api, uid="alice", drift_action="report", content=POLICY):
    p = await api("POST", "/policies", uid=uid, code=201, name="baseline", drift_action=drift_action, content=content)
    await api("POST", f"/policies/{p['id']}/assignments", uid=uid, code=201, group_id="g1")
    return p


def test_check_drift_fix_and_reverted_manual_edit(env, monkeypatch):
    async def body(w, api, drive, engine, models):
        p = await _setup(api)
        assert p["current_version"] == 1 and p["sections"] == ["users", "groups", "sudoers"]
        hosts = await api("GET", f"/policies/{p['id']}/hosts")
        assert {h["host_id"] for h in hosts["items"]} == {H[0], H[1], H[3]}       # H[3] via the child group
        assert hosts["counts"]["unknown"] == 3

        r = await api("POST", f"/policies/{p['id']}/check", code=202)
        assert r["scheduled"] == 3
        await drive()
        hosts = await api("GET", f"/policies/{p['id']}/hosts")
        assert hosts["counts"] == {"compliant": 0, "drift": 3, "error": 0, "unknown": 0}
        assert all(c["op"] == "policy_check" and c["token"].startswith("pol-") for c in w.calls)

        # An admin's apply runs at once, recorded as not required.
        req = await api("POST", f"/policies/{p['id']}/apply", code=202, reason="first rollout")
        assert req["status"] == "approved" and req["approval"].startswith("not required")
        await drive()
        applies = [c for c in w.calls if c["op"] == "policy_apply"]
        assert len(applies) == 3 and all(c["approval"] is None for c in applies)
        assert all(c["label"] == "baseline v1" for c in applies)
        hosts = await api("GET", f"/policies/{p['id']}/hosts")
        assert hosts["counts"]["compliant"] == 3, hosts
        # A check ran right after each apply, on its own.
        async with engine.SessionLocal() as s:
            after = (await s.execute(engine.select(models.PolicyRun).where(models.PolicyRun.trigger == "after_apply"))).scalars().all()
            assert len(after) == 3 and all(r.status == "ok" for r in after)
            assert (await s.get(models.PolicyRequest, req["id"])).status == "done"

        # Someone edits sudoers by hand on h1: the nightly check reports it with a diff ...
        w.sudoers[H[1]] += "alice ALL=(ALL) NOPASSWD: ALL\n"
        monkeypatch.setenv("POSTURE_POLICY_CHECK_TIME", "02:00")
        _pkg("config").get_settings.cache_clear()
        engine._nightly_done = None
        at = datetime.now(UTC).replace(hour=2, minute=30, second=0, microsecond=0)
        assert await engine.schedule_nightly(at) == 3
        assert await engine.schedule_nightly(at + timedelta(minutes=5)) == 0        # once a night
        async with engine.SessionLocal() as s:
            nb = sorted(r.not_before for r in (await s.execute(engine.select(models.PolicyRun).where(
                models.PolicyRun.trigger == "nightly"))).scalars().all())
            assert [(b - nb[0]).total_seconds() for b in nb] == [0, 10, 20]      # one host every 10 s
        await drive()
        d = await api("GET", f"/policies/{p['id']}/hosts/{H[1]}")
        assert d["status"] == "drift" and d["unmanaged_accounts"] == [{"name": "carol", "uid": 1005}]
        [item] = d["items"]
        assert "+alice ALL=(ALL) NOPASSWD: ALL" not in item["diff"] and "-alice ALL=(ALL) NOPASSWD: ALL" in item["diff"]
        assert not [c for c in w.calls if c["op"] == "policy_apply" and c["host"] == H[1] and c["token"] not in
                    {a["token"] for a in applies}], "drift_action report must not fix by itself"

        # ... and Fix reverts it.
        await api("POST", f"/policies/{p['id']}/hosts/{H[1]}/fix", code=202, reason="revert the manual edit")
        await drive()
        assert "NOPASSWD: ALL" not in w.sudoers[H[1]]
        assert (await api("GET", f"/policies/{p['id']}/hosts/{H[1]}"))["status"] == "compliant"
        actions = [a["action"] for a in w.audit if a.get("critical")]
        for a in ("posture.policy.create", "posture.policy.assign", "posture.policy.check", "posture.policy.apply",
                  "posture.policy.fix"):
            assert a in actions, a
        ev = [e["event"] for e in (await api("GET", f"/policies/{p['id']}"))["events"]]
        assert "host_drift" in ev and "applied" in ev and "fix_requested" in ev
    run_case(env, monkeypatch, body)


def test_auto_fix_drift_is_fixed_at_once_and_not_requested_twice(env, monkeypatch):
    async def body(w, api, drive, engine, models):
        p = await _setup(api, drift_action="auto_fix")
        await api("POST", f"/policies/{p['id']}/hosts/{H[0]}/check", code=202)
        await drive()
        assert not (await api("GET", "/policy-requests?status=pending_approval"))["items"], "nothing waits for a second admin"
        [req] = (await api("GET", "/policy-requests"))["items"]
        assert (req["kind"], req["host_ids"], req["status"]) == ("auto_fix", [H[0]], "done")
        assert "A server policy fix is waiting for approval" not in w.notes
        [ap] = [c for c in w.calls if c["op"] == "policy_apply"]
        assert ap["approval"] is None, "the requester's own sign-off is not a second admin's approval"
        assert (await api("GET", f"/policies/{p['id']}/hosts/{H[0]}"))["status"] == "compliant"
        await api("POST", f"/policies/{p['id']}/hosts/{H[0]}/check", code=202)     # another check ...
        await drive()
        assert len([c for c in w.calls if c["op"] == "policy_check" and c["host"] == H[0]]) >= 2
        assert len((await api("GET", "/policy-requests"))["items"]) == 1           # ... does not ask twice
    run_case(env, monkeypatch, body)


def test_no_author_of_the_content_can_approve_a_waiting_request(env, monkeypatch):
    async def body(w, api, drive, engine, models):
        p = await _setup(api, uid="alice")                         # A writes v1
        edited = {**POLICY, "sudoers": {"rules": [{"who": "%ops", "commands": ["ALL"]}]}}
        p2 = await api("PUT", f"/policies/{p['id']}", uid="bob", name="baseline", content=edited, expect_version=1)
        assert p2["current_version"] == 2                          # B edits it into v2 ...
        mine = await api("POST", f"/policies/{p['id']}/apply", uid="bob", code=202, reason="roll out v2")   # an admin's own apply runs at once
        assert mine["status"] == "approved"
        await drive()
        w.calls.clear()
        # a request left waiting from before: B edited v2 and asked
        req = await _legacy_request(engine, models, p["id"], by="bob", host_ids=[H[0], H[1], H[3]])
        assert req["status"] == "pending_approval"
        await api("POST", f"/policy-requests/{req['id']}/approve", uid="bob", code=403, content_hash=req["content_hash"])
        await api("POST", f"/policy-requests/{req['id']}/approve", uid="alice", code=403, content_hash=req["content_hash"])
        await api("POST", f"/policy-requests/{req['id']}/approve", uid="carol", code=409, content_hash="0" * 64)
        assert not [c for c in w.calls if c["op"] == "policy_apply"]
        d = await api("POST", f"/policy-requests/{req['id']}/approve", uid="carol", content_hash=req["content_hash"])
        assert d["status"] == "approved" and d["approval"] == "approved by a second admin"
        await drive()
        applies = [c for c in w.calls if c["op"] == "policy_apply"]
        assert len(applies) == 3 and {c["label"] for c in applies} == {"baseline v2"}
        assert all(c["approval"]["approved_by"] == "carol" and {"alice", "bob"} <= set(c["approval"]["accountable_user_ids"])
                   for c in applies)

        # A request that waits while the policy changes is no longer the change that would be made.
        req = await _legacy_request(engine, models, p["id"], by="bob", kind="fix", host_ids=[H[0]])
        await api("PUT", f"/policies/{p['id']}", uid="dave", name="baseline", content=POLICY, expect_version=2)
        await api("POST", f"/policy-requests/{req['id']}/approve", uid="carol", code=409, content_hash=req["content_hash"])
        # An editor who joined after a request was made is barred when it is decided.
        req = await _legacy_request(engine, models, p["id"], by="bob", kind="fix", host_ids=[H[0]])
        await api("PUT", f"/policies/{p['id']}", uid="erin", name="baseline renamed", content=POLICY, expect_version=3)
        await api("POST", f"/policy-requests/{req['id']}/approve", uid="erin", code=403, content_hash=req["content_hash"])
    run_case(env, monkeypatch, body)


def test_access_versions_and_conflicts(env, monkeypatch):
    async def body(w, api, drive, engine, models):
        p = await _setup(api)
        pid = p["id"]
        # Reads for a custom-role user narrowed to their hosts; no writes for anyone but a real admin.
        hosts = await api("GET", f"/policies/{pid}/hosts", uid="sam", role="operator")
        assert [h["host_id"] for h in hosts["items"]] == [H[1]]
        await api("POST", f"/policies/{pid}/apply", uid="sam", role="admin", real="support", code=403, reason="nope")
        await api("POST", f"/policies/{pid}/hosts/{H[1]}/check", uid="sam", role="admin", real="operator", code=403)
        await api("POST", "/policies", uid="kim", kiosk=H[0], code=403, name="k", content=POLICY)
        await api("POST", f"/policies/{pid}/hosts/{H[2]}/fix", code=404, reason="not covered")
        # Invalid content never gets a version.
        for bad in ({"users": [{"name": "root"}]}, {"files": [{"path": "/etc/sudoers", "mode": "0644"}]},
                    {"sshd": {"settings": {"Port": 2222}}}, {"sudoers": {"rules": [{"who": "x", "commands": ["rm -rf /"]}]}}, {}):
            await api("PUT", f"/policies/{pid}", name="baseline", content=bad, expect_version=1, code=400)
        # Versions are immutable; a stale editor is refused.
        await api("PUT", f"/policies/{pid}", name="baseline", content={**POLICY, "files": None}, expect_version=1)
        same = await api("PUT", f"/policies/{pid}", name="baseline", description="d", content=POLICY, expect_version=1)
        assert same["current_version"] == 1                      # the same content is not a new version
        v2 = await api("PUT", f"/policies/{pid}", name="baseline", content={"sshd": {"settings": {"MaxAuthTries": 3}}},
                       expect_version=1)
        assert v2["current_version"] == 2
        await api("PUT", f"/policies/{pid}", name="baseline", content=POLICY, expect_version=1, code=409)
        v1 = await api("GET", f"/policies/{pid}/versions/1")
        assert v1["content"] == sp.normalize(POLICY) and v1["content_hash"] == sp.content_hash(sp.normalize(POLICY))
        # Two policies managing the same thing cannot share a host.
        q = await api("POST", "/policies", code=201, name="second", content={"sshd": {"settings": {"X11Forwarding": "no"}}})
        r = await api("POST", f"/policies/{q['id']}/assignments", code=409, group_id="g1-web")
        assert "sshd" in r["detail"] and "baseline" in r["detail"]
        ok = await api("POST", "/policies", code=201, name="third", content={"password": {"login_defs": {"PASS_MAX_DAYS": 90}}})
        await api("POST", f"/policies/{ok['id']}/assignments", code=201, group_id="g1")
        await api("DELETE", f"/policies/{ok['id']}", code=409)       # still assigned
    run_case(env, monkeypatch, body)


def test_approved_apply_skips_hosts_the_policy_no_longer_covers(env, monkeypatch):
    """An apply approved after its group was unassigned must not touch those hosts."""
    async def body(w, api, drive, engine, models):
        p = await _setup(api, uid="alice")
        req = await _legacy_request(engine, models, p["id"], by="bob", host_ids=[H[0], H[1], H[3]])
        assert req["status"] == "pending_approval" and req["host_ids"]
        async with engine.SessionLocal() as s:
            [a] = (await s.execute(engine.select(models.PolicyAssignment).where(
                models.PolicyAssignment.policy_id == p["id"]))).scalars().all()
        await api("DELETE", f"/policies/{p['id']}/assignments/{a.id}", uid="alice", code=204)
        await api("POST", f"/policy-requests/{req['id']}/approve", uid="carol", content_hash=req["content_hash"])
        await drive()
        assert not [c for c in w.calls if c["op"] == "policy_apply"], "no host is covered any more"
        async with engine.SessionLocal() as s:
            runs = (await s.execute(engine.select(models.PolicyRun).where(
                models.PolicyRun.request_id == req["id"]))).scalars().all()
        assert runs and all(r.status == "cancelled" and "no longer covered" in r.error for r in runs)
    run_case(env, monkeypatch, body)
