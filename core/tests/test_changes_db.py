"""Change requests on a REAL PostgreSQL: the API, the mailed links and the timed
engine driven over ASGI. Only sibling services (identity people + mail, inventory,
automation notifications, audit) are faked.

Opt-in, same variables as test_posture_m5_db.py (POSTURE_TEST_DB_HOST ...).
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import os
import re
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
SECRET = "cr-test-secret-" + "z" * 32
H = [f"{i:08d}-0000-4000-8000-0000000000c{i}" for i in range(3)]
DB = "posture_changes_test" + os.environ.get("POSTURE_TEST_DB_SUFFIX", "")
sys.path.insert(0, str(CORE))

# People: raiser priya (operator), owner ravi, L3 group, manager arun, VP meera, L1 group.
USERS = {
    "priya": "priya@x.test", "ravi": "ravi@x.test", "dev3": "dev3@x.test", "arun": "arun@x.test",
    "meera": "meera@x.test", "noc1": "noc1@x.test", "noc2": "", "eve": "eve@x.test",
}
GROUPS = {"g-l3": ["dev3"], "g-l1": ["noc1", "noc2"], "g-mgr": ["arun", "priya"]}


class World:
    def __init__(self):
        self.mails: list[dict] = []
        self.notes: list[dict] = []
        self.audit: list[dict] = []

    async def resolve_people(self, user_ids, group_ids):
        ids = set(user_ids) | {u for g in group_ids for u in GROUPS.get(g, [])}
        return [{"id": u, "username": u, "display_name": u.capitalize(), "email": USERS[u]} for u in sorted(ids) if u in USERS]

    async def send_mail(self, to, subject, body, html=None):
        self.mails.append({"to": list(to), "subject": subject, "body": body, "html": html})
        return {"sent": list(to), "failed": [], "configured": True}

    async def notify(self, **kw):
        self.notes.append(kw)

    async def platform_settings(self):
        return {"app_public_url": "https://sr.test", "default_timezone": "Asia/Kolkata"}

    def mails_to(self, user: str) -> list[dict]:
        return [m for m in self.mails if USERS[user] in m["to"]]

    def link(self, user: str, label: str) -> str:
        """The newest link with this label mailed to this user (token only)."""
        for m in reversed(self.mails_to(user)):
            hit = re.search(rf"^{re.escape(label)}: https://sr\.test/api/v1/changes/email-action\?token=(\S+)$", m["body"], re.M)
            if hit:
                return hit.group(1)
        raise AssertionError(f"no {label!r} link mailed to {user}")


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    e = {"DB_ENGINE": "postgres", "DB_HOST": os.environ["POSTURE_TEST_DB_HOST"],
         "DB_PORT": os.environ.get("POSTURE_TEST_DB_PORT", "5432"), "DB_USER": os.environ.get("POSTURE_TEST_DB_USER", "postgres"),
         "DB_PASSWORD": os.environ.get("POSTURE_TEST_DB_PASSWORD", "postgres"), "POSTURE_DB_NAME": DB, "DB_SSLMODE": "disable",
         "SERVICE_JWT_SECRET": SECRET, "POSTURE_DATA_DIR": str(tmp_path_factory.mktemp("d")),
         "LOG_PATH": str(tmp_path_factory.mktemp("l") / "p.jsonl"), "POSTURE_POLICY_CHECK_TIME": "off"}
    old = {k: os.environ.get(k) for k in e}
    os.environ.update(e)
    import asyncpg

    async def reset():
        conn = await asyncpg.connect(host=e["DB_HOST"], port=int(e["DB_PORT"]), user=e["DB_USER"], password=e["DB_PASSWORD"], database="postgres")
        await conn.execute(f'DROP DATABASE IF EXISTS "{DB}"')
        await conn.close()
    asyncio.run(reset())
    # Reversible: up, back before change requests, up again.
    for step in (["upgrade", "head"], ["downgrade", "posture_005"], ["upgrade", "head"]):
        r = subprocess.run([sys.executable, "-m", "alembic", *step], cwd=SVC, capture_output=True, text=True,
                           env={**os.environ, "PYTHONPATH": f"{CORE}:{SVC}"})
        assert r.returncode == 0, r.stderr[-3000:]
    yield e
    for k, v in old.items():
        os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def _pkg(sub: str):
    if "posture_cr" not in sys.modules:
        spec = importlib.util.spec_from_file_location("posture_cr", SVC / "app/__init__.py", submodule_search_locations=[str(SVC / "app")])
        mod = importlib.util.module_from_spec(spec)
        sys.modules["posture_cr"] = mod
        spec.loader.exec_module(mod)
    return importlib.import_module(f"posture_cr.{sub}")


def _headers(uid, role="admin", real=None):
    from libs.servicetoken import mint

    h = {"X-Service-Token": mint("api-gateway", "posture-service", SECRET)}
    if uid:
        h.update({"X-User-Id": uid, "X-User-Name": uid.capitalize(), "X-User-Role": role, "X-User-Real-Role": real or role})
    return h


def run_case(env, monkeypatch, body):
    import httpx

    _pkg("config").get_settings.cache_clear()
    main, clients, audit, engine, models = _pkg("main"), _pkg("clients"), _pkg("audit"), _pkg("changes_engine"), _pkg("models")
    from sqlalchemy import delete

    w = World()

    async def fake_log(**kw):
        w.audit.append(kw)

    async def hosts_in_groups(gids):
        return {H[0], H[1]} if "g-db" in gids else set()

    async def visible_ids(caller):
        return None if caller.sees_all_hosts else {H[2]}

    monkeypatch.setattr(audit, "log_action", fake_log)
    for name, fn in (("resolve_people", w.resolve_people), ("send_mail", w.send_mail), ("notify", w.notify),
                     ("platform_settings", w.platform_settings), ("hosts_in_groups", hosts_in_groups),
                     ("visible_host_ids", visible_ids)):
        monkeypatch.setattr(clients, name, fn)

    async def main_():
        async with engine.SessionLocal() as s:
            for m in (models.ChangeMail, models.ChangeUpdate, models.ChangeToken, models.ChangeDecision,
                      models.ChangeEvent, models.ChangeRequest, models.ChangePolicy, models.RolloutEvent,
                      models.RolloutHost, models.PatchRollout):
                await s.execute(delete(m))
            await s.commit()
        async with httpx.AsyncClient(transport=SignedTransport(app=main.app), base_url="http://t") as c:
            async def api(method, path, uid="priya", code=200, role="support", real=None, **json):
                r = await c.request(method, f"/api/v1/changes{path}", headers=_headers(uid, role, real), json=json or None)
                assert r.status_code == code, (method, path, r.status_code, r.text)
                return r.json() if r.content and "json" in r.headers.get("content-type", "") else r

            async def link(token, method="GET", **form):
                r = await c.request(method, "/api/v1/changes/email-action", params={"token": token},
                                    headers=_headers(None), data=form or None)
                assert r.status_code == 200, r.text
                return r.text
            await body(w, api, link, engine, models)

    async def whole():
        try:
            await main_()
        finally:
            await engine.SessionLocal.kw["bind"].dispose()
    asyncio.run(whole())


POLICY = {
    "name": "DB reboots", "activity": "reboot", "group_ids": ["g-db"], "notice_hours": 24,
    "raisers": {"user_ids": ["priya"]}, "consulted": {"group_ids": ["g-l3"]},
    # priya is in g-mgr too: she must never get a link for her own CR.
    "approver_steps": [{"name": "Manager", "group_ids": ["g-mgr"]}, {"name": "VP", "user_ids": ["meera"]}],
    "notify": {"group_ids": ["g-l1"]},
}


def _cr(start: datetime, **kw) -> dict:
    return {"title": "Reboot prod-db-02 for kernel 5.14.0-570", "activity": "reboot", "change_type": "normal",
            "owner_id": "ravi", "purpose": "Load the fixed kernel.", "downtime_required": True,
            "downtime": "About 5 min per host", "plan": "1. Check lag\n2. Reboot", "pre_check": "lag < 5 s",
            "post_check": "uname -r", "health_check": "no new Zabbix problems", "rollback": "Boot the old kernel",
            "planned_start": start.isoformat(), "planned_end": (start + timedelta(hours=1)).isoformat(),
            "host_ids": [H[0]], **kw}


def test_full_lifecycle_by_mail_links(env, monkeypatch):
    async def body(w, api, link, engine, models):
        await api("POST", "/policies", uid="boss", role="admin", code=201, **POLICY)
        await api("POST", "/policies", code=403, **{**POLICY, "name": "x"})          # support cannot edit policies
        assert (await api("GET", "/policies"))["default_mail_events"]["reminder"] == ["raiser"]
        start = datetime.now(UTC) + timedelta(days=3)
        # Too little notice for a Normal change.
        await api("POST", "", code=400, submit=True, **_cr(datetime.now(UTC) + timedelta(hours=2)))
        cr = await api("POST", "", code=201, submit=True, **_cr(start))
        cid = cr["id"]
        assert cr["status"] == "review" and cr["risk"] == "medium" and cr["owner_name"] == "Ravi"
        assert cr["mail_subject"] == f"CR #{cid} || Reboot prod-db-02 for kernel 5.14.0-570"
        assert dict((f["label"], f["value"]) for f in cr["mail_fields"])["Downtime"] == "About 5 min per host"
        assert "IST" in dict((f["label"], f["value"]) for f in cr["mail_fields"])["Activity Time"]

        # Mail format: subject, first line #id linking to the CR, the seven fields.
        sub = w.mails_to("priya")[0]
        assert sub["subject"] == cr["mail_subject"]
        assert sub["body"].splitlines()[0].startswith(f"#{cid} Reboot prod-db-02") and f"https://sr.test/#/changes/{cid}" in sub["body"]
        assert f'<a href="https://sr.test/#/changes/{cid}"' in sub["html"]
        for label in ("Purpose:", "Downtime:", "Risk:", "Activity Time:", "Plan:", "Rollback:", "Owner: Ravi"):
            assert label in sub["body"]

        # L3: opening the link changes nothing (mail scanners prefetch).
        tok = w.link("dev3", "No objection")
        page = await link(tok)
        assert "<form" in page and "No objection" in page
        assert (await api("GET", f"/{cid}"))["status"] == "review"
        assert "Already" not in await link(tok)                       # still usable after a GET
        assert "goes on to approval" in await link(tok, "POST", note="fine")
        assert "already used" in (await link(tok)).lower()
        d = await api("GET", f"/{cid}")
        assert d["status"] == "approval" and d["current_step"] == 0

        # The raiser is in the Manager group but gets no link; Arun does.
        assert not [m for m in w.mails_to("priya") if "Approve: " in m["body"]]
        await link(w.link("arun", "Approve"), "POST")
        d = await api("GET", f"/{cid}")
        assert d["status"] == "approval" and d["current_step"] == 1

        # VP proposes another time: the raiser hears of it; the CR keeps waiting.
        tok = w.link("meera", "Propose new time")
        assert "datetime-local" in await link(tok)
        new_local = (start + timedelta(days=7)).astimezone(_pkg("apptime").zone()).strftime("%Y-%m-%dT%H:%M")
        assert "sent to the raiser" in await link(tok, "POST", start=new_local, note="App freeze that week")
        assert any("proposes a new time" in m["body"] for m in w.mails_to("priya"))
        old_approve = w.link("meera", "Approve")
        assert "already used" in (await link(old_approve)).lower()     # propose used up Meera's links

        # Postpone: a new revision, every old link is void, the chain starts again.
        await api("POST", f"/{cid}/postpone", code=200, planned_start=(start + timedelta(days=7)).isoformat(), note="per VP")
        d = await api("GET", f"/{cid}")
        assert d["status"] == "review" and d["revision"] == 2
        assert d["planned_end"] and datetime.fromisoformat(d["planned_end"]) - datetime.fromisoformat(d["planned_start"]) == timedelta(hours=1)
        await link(w.link("dev3", "No objection"), "POST")
        await link(w.link("arun", "Approve"), "POST")
        # Reject needs a reason.
        rej = w.link("meera", "Reject")
        assert "Reason needed" in await link(rej, "POST", note="")
        await link(w.link("meera", "Approve"), "POST")
        d = await api("GET", f"/{cid}")
        assert d["status"] == "scheduled" and d["approved_at"]
        assert "moved on" in await link(rej, "POST", note="late")      # burned when the step was approved

        # Visibility: Eve is on nothing and is not an operator; Meera (plain user) is on it.
        await api("GET", f"/{cid}", uid="eve", role="user", code=404)
        assert [c["id"] for c in (await api("GET", "", uid="meera", role="user"))["changes"]] == [cid]
        await api("POST", f"/{cid}/start", uid="meera", role="admin", real="user", code=403)

        # Reminder 30 min before start, once.
        async with engine.SessionLocal() as s:
            row = await s.get(models.ChangeRequest, cid)
            row.planned_start = datetime.now(UTC) + timedelta(minutes=20)
            row.planned_end = row.planned_start + timedelta(hours=1)
            await s.commit()
        before = len(w.mails_to("priya"))
        await engine.tick()
        await engine.tick()
        reminders = [m for m in w.mails_to("priya")[before:] if "Reminder:" in m["body"]]
        assert len(reminders) == 1 and f"https://sr.test/#/changes/{cid}?postpone=1" in reminders[0]["body"]

        # Run it: start, an update to the team, complete.
        await api("POST", f"/{cid}/start", uid="ravi")
        assert any("Activity started at" in m["body"] for m in w.mails_to("noc1"))
        r = await api("POST", f"/{cid}/updates", code=201, uid="ravi", status="warn", message="prod-db-02 slow to boot", roles=["notify", "owner"])
        assert r["recipients"] == 3                                    # noc1, noc2 (no mail address), ravi
        upd = [m for m in w.mails if "Activity update · Delayed" in m["body"]][-1]
        assert upd["to"] == ["noc1@x.test", "ravi@x.test"] or sorted(upd["to"]) == ["noc1@x.test", "ravi@x.test"]
        await api("POST", f"/{cid}/complete", uid="ravi", outcome="success", note="both hosts on 5.14.0-570")
        d = await api("GET", f"/{cid}")
        assert d["status"] == "completed" and d["chain"]["ok"]
        assert [u["status_name"] for u in d["updates"]] == ["Delayed"]
        assert "no mail address: Noc2" in " ".join(m["detail"] for m in d["mails"])
        events = [e["event"] for e in d["events"]]
        for ev in ("created", "submitted", "review_requested", "no_objection", "step_approved", "time_proposed",
                   "revised", "approved", "reminder_sent", "started", "update_sent", "completed"):
            assert ev in events, ev
        csv_text = (await api("GET", f"/{cid}/audit.csv")).text
        assert "time_ist" in csv_text.splitlines()[0]

        # Tampering with one row breaks the chain from there on.
        async with engine.SessionLocal() as s:
            ev = (await s.execute(engine.select(models.ChangeEvent).where(models.ChangeEvent.change_id == cid)
                                  .order_by(models.ChangeEvent.id).offset(3).limit(1))).scalar_one()
            ev.detail = "edited"
            await s.commit()
        d = await api("GET", f"/{cid}")
        assert d["chain"] == {"ok": False, "entries": len(events), "broken_at": 3}
    run_case(env, monkeypatch, body)


def test_types_objection_and_rollout_link(env, monkeypatch):
    async def body(w, api, link, engine, models):
        await api("POST", "/policies", uid="boss", role="admin", code=201, **POLICY)
        await api("POST", "/policies", uid="boss", role="admin", code=201, name="Patching prod", activity="patching",
                  group_ids=["g-db"], notice_hours=0, approver_steps=[{"name": "Manager", "user_ids": ["arun"]}],
                  allowed_types=["normal"])
        start = datetime.now(UTC) + timedelta(days=2)

        # Standard: pre-approved, scheduled at once, no approval mail.
        std = await api("POST", "", code=201, submit=True, **_cr(start, change_type="standard"))
        assert std["status"] == "scheduled"
        # Emergency: running now, approved afterwards (no propose link).
        em = await api("POST", "", code=201, submit=True, **_cr(start, change_type="emergency", title="Disk full on prod-db-02"))
        assert em["status"] == "in_progress" and em["risk"] == "high"
        assert not [m for m in w.mails_to("arun") if "Propose new time: " in m["body"] and f"#{em['id']} " in m["body"]]
        await link(w.link("arun", "Approve"), "POST")
        await link(w.link("meera", "Approve"), "POST")
        assert (await api("GET", f"/{em['id']}"))["result"].get("approved_after") is True

        # A raiser the policy does not name; a type the patching policy does not allow.
        await api("POST", "", uid="ravi", code=403, **_cr(start))
        await api("POST", "", code=400, **_cr(start, activity="patching", change_type="standard"))

        # L3 objects: back to draft with the reason; submitting again is a new revision.
        cr = await api("POST", "", code=201, submit=True, **_cr(start))
        assert "Your objection is recorded" in await link(w.link("dev3", "Object"), "POST", note="replica lag high")
        d = await api("GET", f"/{cr['id']}")
        assert d["status"] == "draft" and "replica lag high" in d["status_reason"] and d["can"]["submit"]
        d = await api("POST", f"/{cr['id']}/submit")
        assert d["status"] == "review" and d["revision"] == 2

        # Patching: the CR's approval approves its rollout; the rollout drives the CR.
        pc = await api("POST", "", code=201, submit=True, **_cr(start, activity="patching", title="Patch prod-db"))
        assert pc["status"] == "approval"
        rid = str(uuid.uuid4())
        async with engine.SessionLocal() as s:
            s.add(models.PatchRollout(id=rid, name="db patch", plan={"hosts": [], "waves": [], "config": {}, "change_id": pc["id"]},
                                      plan_hash="x", status="pending_approval", created_by="priya", created_by_name="Priya",
                                      accountable_ids=["priya"]))
            s.add(models.RolloutHost(id=str(uuid.uuid4()), rollout_id=rid, host_id=H[0], hostname="prod-db-02", status="pending"))
            row = await s.get(models.ChangeRequest, pc["id"])
            row.linked_rollout_id = rid
            await s.commit()
        await api("POST", f"/{pc['id']}/start", code=409)                 # follows its rollout
        await link(w.link("arun", "Approve"), "POST")
        async with engine.SessionLocal() as s:
            r = await s.get(models.PatchRollout, rid)
            assert r.status == "approved" and r.approved_by == "arun" and r.approved_by_name == f"CR #{pc['id']} · Arun"
            r.status = "running"
            await s.commit()
        await engine.tick()
        assert (await api("GET", f"/{pc['id']}"))["status"] == "in_progress"
        async with engine.SessionLocal() as s:
            r = await s.get(models.PatchRollout, rid)
            r.status, r.status_reason = "completed", "1 of 1 hosts patched"
            (await s.execute(engine.select(models.RolloutHost).where(models.RolloutHost.rollout_id == rid))).scalar_one().status = "done"
            await s.commit()
        await engine.tick()
        d = await api("GET", f"/{pc['id']}")
        assert d["status"] == "completed" and d["result"]["hosts"] == [{"host": "prod-db-02", "status": "done", "detail": ""}]
        done = [m for m in w.mails if f"CR #{pc['id']} ||" in m["subject"] and "Activity completed: success" in m["body"]]
        assert done and "prod-db-02" in done[-1]["html"]

        # Cancelling a CR waiting for approval cancels its rollout too.
        pc2 = await api("POST", "", code=201, submit=True, **_cr(start, activity="patching", title="Patch again"))
        rid2 = str(uuid.uuid4())
        async with engine.SessionLocal() as s:
            s.add(models.PatchRollout(id=rid2, name="again", plan={"hosts": [], "waves": [], "config": {}, "change_id": pc2["id"]},
                                      plan_hash="y", status="pending_approval", created_by="priya", accountable_ids=[]))
            s.add(models.RolloutHost(id=str(uuid.uuid4()), rollout_id=rid2, host_id=H[1], active_host_id=H[1],
                                     hostname="prod-db-03", status="pending"))
            (await s.get(models.ChangeRequest, pc2["id"])).linked_rollout_id = rid2
            await s.commit()
        await api("POST", f"/{pc2['id']}/cancel", reason="not needed")
        async with engine.SessionLocal() as s:
            assert (await s.get(models.PatchRollout, rid2)).status == "cancelled"
            # Its hosts give up their claim, so a new rollout can take them.
            hosts2 = (await s.execute(engine.select(models.RolloutHost).where(models.RolloutHost.rollout_id == rid2))).scalars().all()
            assert hosts2 and all(h.status == "cancelled" and h.active_host_id is None for h in hosts2)
        assert "already used" in (await link(w.link("arun", "Approve"))).lower()

        # Audit CSV: text cells that a spreadsheet would run as a formula are neutralised.
        pc3 = await api("POST", "", code=201, submit=True, **_cr(start, activity="patching", title="Patch once more"))
        await api("POST", f"/{pc3['id']}/updates", code=409, message="x")
        cx = await api("POST", "", code=201, **_cr(start, title="Formula test"))
        await api("POST", f"/{cx['id']}/cancel", reason="  =HYPERLINK(1)")
        rows = (await api("GET", f"/{cx['id']}/audit.csv")).text.splitlines()
        assert any(",'  =HYPERLINK(1)," in r for r in rows), rows

        # A rollout may only use a CR that names all its hosts, under the policy for them.
        patching = _pkg("api.patching")
        from types import SimpleNamespace
        async with engine.SessionLocal() as s:
            plan = {"hosts": [{"host_id": H[0], "hostname": "prod-db-02"}, {"host_id": H[1], "hostname": "prod-db-03"}]}
            with pytest.raises(patching.HTTPException) as ex:
                await patching._change_for_rollout(s, SimpleNamespace(change_id=pc3["id"]), plan)
            assert ex.value.status_code == 409 and "does not cover prod-db-03" in ex.value.detail
            plan = {"hosts": [{"host_id": H[0], "hostname": "prod-db-02"}]}
            assert (await patching._change_for_rollout(s, SimpleNamespace(change_id=pc3["id"]), plan)).id == pc3["id"]
            assert plan["change_id"] == pc3["id"]
            (await s.get(models.ChangeRequest, pc3["id"])).policy_id = None
            with pytest.raises(patching.HTTPException) as ex:
                await patching._change_for_rollout(s, SimpleNamespace(change_id=pc3["id"]), {"hosts": plan["hosts"]})
            assert ex.value.status_code == 409 and "Patching prod" in ex.value.detail
            await s.rollback()

        # While its rollout is open, the CR's hosts cannot change; and an approval never
        # approves a rollout with hosts the CR does not name.
        rid3 = str(uuid.uuid4())
        async with engine.SessionLocal() as s:
            s.add(models.PatchRollout(id=rid3, name="wider", plan={"hosts": [{"host_id": H[0], "hostname": "prod-db-02"},
                                                                               {"host_id": H[1], "hostname": "prod-db-03"}],
                                                                    "waves": [], "config": {}, "change_id": pc3["id"]},
                                      plan_hash="z", status="pending_approval", created_by="priya", accountable_ids=[]))
            (await s.get(models.ChangeRequest, pc3["id"])).linked_rollout_id = rid3
            await s.commit()
        await api("PUT", f"/{pc3['id']}", code=409, **_cr(start, activity="patching", title="Patch once more",
                                                          host_ids=[H[0], H[1]]))
        await api("PUT", f"/{pc3['id']}", code=409, **_cr(start, activity="patching", title="Patch once more",
                                                          change_type="standard"))
        await link(w.link("arun", "Approve"), "POST")
        async with engine.SessionLocal() as s:
            assert (await s.get(models.PatchRollout, rid3)).status == "pending_approval"
        assert "rollout_not_approved" in [e["event"] for e in (await api("GET", f"/{pc3['id']}"))["events"]]
    run_case(env, monkeypatch, body)
