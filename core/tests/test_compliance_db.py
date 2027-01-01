"""posture 4.3 compliance on a REAL PostgreSQL or MySQL, over ASGI. Only sibling services are faked.

Opt-in, same variables as test_posture_m5_db.py (POSTURE_TEST_DB_HOST ...);
POSTURE_TEST_DB_ENGINE=mysql for MySQL."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

if not os.environ.get("POSTURE_TEST_DB_HOST"):
    pytest.skip("POSTURE_TEST_DB_HOST not set (opt-in DB test)", allow_module_level=True)
for _mod in ("fastapi", "sqlalchemy", "asyncpg", "alembic"):
    pytest.importorskip(_mod)

CORE = Path(__file__).resolve().parent.parent
SVC = CORE / "services/posture-service"
FIX = CORE / "tests/fixtures/compliance"
SECRET = "compliance-test-secret-" + "z" * 32
DB = "posture_compliance_test"
H = [f"{i:08d}-0000-4000-8000-00000000006{i}" for i in range(4)]     # H[3] is a Windows host
L2 = "cis:UBUNTU_24-04:cis_level2_server"
L1 = "cis:UBUNTU_24-04:cis_level1_server"
R = "xccdf_org.ssgproject.content_rule_"
sys.path.insert(0, str(CORE))
from gwsign import SignedTransport  # noqa: E402


def _pkg(sub: str):
    if "posture_cmp" not in sys.modules:
        spec = importlib.util.spec_from_file_location("posture_cmp", SVC / "app/__init__.py", submodule_search_locations=[str(SVC / "app")])
        mod = importlib.util.module_from_spec(spec)
        sys.modules["posture_cmp"] = mod
        spec.loader.exec_module(mod)
    return importlib.import_module(f"posture_cmp.{sub}")


def scan(name="l2", when: datetime | None = None, all_pass=False, tag="") -> bytes:
    """The real fixture, as if it had been run at `when` on another host."""
    x = (FIX / f"ubuntu2404-cis-{name}.xml").read_text(encoding="utf-8")
    when = when or datetime.now(UTC) - timedelta(hours=1)
    i = x.index('end-time="') + 10
    x = x[:i] + when.isoformat(timespec="seconds") + x[x.index('"', i):]
    if all_pass:
        x = x.replace("<result>fail</result>", "<result>pass</result>")
    return (x + f"<!-- {tag} -->").encode()


def test_compliance_end_to_end(tmp_path):
    env = {"DB_ENGINE": os.environ.get("POSTURE_TEST_DB_ENGINE", "postgres"), "DB_HOST": os.environ["POSTURE_TEST_DB_HOST"], "DB_PORT": os.environ.get("POSTURE_TEST_DB_PORT", "5432"),
           "DB_USER": os.environ.get("POSTURE_TEST_DB_USER", "postgres"), "DB_PASSWORD": os.environ.get("POSTURE_TEST_DB_PASSWORD", "postgres"),
           "POSTURE_DB_NAME": DB, "DB_SSLMODE": "disable", "SERVICE_JWT_SECRET": SECRET, "POSTURE_DATA_DIR": str(tmp_path / "d"),
           "LOG_PATH": str(tmp_path / "p.jsonl")}
    mp = pytest.MonkeyPatch()
    for k, v in env.items():
        mp.setenv(k, v)
    import httpx
    from libs.servicetoken import mint

    async def reset():
        if env["DB_ENGINE"] == "mysql":
            import aiomysql
            conn = await aiomysql.connect(host=env["DB_HOST"], port=int(env["DB_PORT"]), user=env["DB_USER"], password=env["DB_PASSWORD"])
            async with conn.cursor() as cur:
                await cur.execute(f"DROP DATABASE IF EXISTS `{DB}`")
            conn.close()
            return
        import asyncpg
        conn = await asyncpg.connect(host=env["DB_HOST"], port=int(env["DB_PORT"]), user=env["DB_USER"], password=env["DB_PASSWORD"], database="postgres")
        await conn.execute(f'DROP DATABASE IF EXISTS "{DB}"')
        await conn.close()
    asyncio.run(reset())
    for step in (["upgrade", "head"], ["downgrade", "posture_006"], ["upgrade", "head"]):
        r = subprocess.run([sys.executable, "-m", "alembic", *step], cwd=SVC, capture_output=True, text=True,
                           env={**os.environ, "PYTHONPATH": f"{CORE}:{SVC}"})
        assert r.returncode == 0, r.stderr[-3000:]

    _pkg("config").get_settings.cache_clear()
    main, clients, audit, collector, engine = (_pkg(m) for m in ("main", "clients", "audit", "collector", "compliance_engine"))
    from sqlalchemy import func, select
    models = _pkg("models")
    inventory = [{"id": h, "name": f"h{i}", "ip": f"10.0.0.{i}", "os_type": "windows" if i == 3 else "linux", "enabled": True} for i, h in enumerate(H)]
    log: list[dict] = []
    fail_audit = [False]

    async def fake_log(**kw):
        if fail_audit[0] and kw.get("critical"):
            raise audit.AuditWriteError("down")
        log.append(kw)

    async def inv_hosts():
        return list(inventory)

    async def inv_host(hid):
        return next((h for h in inventory if h["id"] == hid), None)

    async def visible(caller):
        return None if caller.sees_all_hosts else {H[1]}

    async def in_groups(gids):
        return {H[0], H[3]} if "g1" in gids else set()
    for m, n, f in ((audit, "log_action", fake_log), (clients, "inventory_hosts", inv_hosts), (clients, "inventory_host", inv_host),
                    (clients, "visible_host_ids", visible), (clients, "hosts_in_groups", in_groups)):
        mp.setattr(m, n, f)

    def hdr(role="admin", kiosk="", user="u1"):
        return {"X-Service-Token": mint("api-gateway", "posture-service", SECRET), "X-User-Id": user, "X-User-Name": {"u1": "alice", "u2": "bob"}[user],
                "X-User-Role": "admin", "X-User-Real-Role": role, **({"X-Kiosk-Host-Id": kiosk} if kiosk else {})}

    async def count(model):
        async with engine_session() as s:
            return (await s.execute(select(func.count()).select_from(model))).scalar_one()

    def engine_session():
        return collector.SessionLocal()

    async def management(c, get, control):
        """Here h0 is the only PCI DSS host: 2.2 fails on it, 12.1 is a paper control."""
        day = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
        wheel = R + "use_pam_wheel_group_for_su"

        async def rec(fw, cid, kind, code=201, *, user="u1", role="admin", **kw):
            body = {"kind": kind, "text": "because", "evidence": "wiki/12", "valid_until": None if kind == "owner" else day, **kw}
            r = await c.post(f"frameworks/{fw}/controls/{cid}/records", headers=hdr(role, user=user), json=body)
            assert r.status_code == code, (fw, cid, kind, r.status_code, r.text)
            return r.json()

        async def decide(rid, approve, code=200, user="u2"):
            r = await c.post(f"records/{rid}/decision", headers=hdr(user=user), json={"approve": approve, "note": "n"})
            assert r.status_code == code, r.text
            return r.json()

        paper = next(x["id"] for x in (await get("frameworks/pci_dss"))["items"] if x["coverage"] == "manual")
        await rec("pci_dss", paper, "attestation", 403, role="support")
        await rec("pci_dss", "99.9", "owner", 404)
        await rec(L2, wheel, "attestation", 400)            # a scan proves a CIS rule, not a person
        await rec("pci_dss", paper, "attestation", 400, evidence=" ")
        for bad in (None, "2020-01-01", "2999-01-01", "2027-02-30", "soon"):
            await rec("pci_dss", paper, "attestation", 400, valid_until=bad)
        fail_audit[0] = True
        await rec("pci_dss", paper, "owner", 503)
        fail_audit[0] = False
        assert await count(models.ComplianceRecord) == 0

        # an owner changes no status; an attestation passes a paper control, and never a failing one
        await rec("pci_dss", paper, "owner", text="Payments team")
        assert (await control("pci_dss", paper))["status"] == "not_assessed"
        att = await rec("pci_dss", paper, "attestation")
        got = await control("pci_dss", paper)
        assert (got["status"], got["scan_status"], [r["kind"] for r in got["records"]]) == ("passing", "not_assessed", ["attestation", "owner"])
        await rec("pci_dss", "2.2", "attestation")
        assert (await control("pci_dss", "2.2"))["status"] == "failing"
        assert log[-1]["action"] != "posture.compliance.record" or log[-1]["critical"]

        # past its last day it counts for nothing
        async with engine_session() as s:
            (await s.get(models.ComplianceRecord, att["id"])).valid_until = "2020-01-01"
            await s.commit()
        assert (await control("pci_dss", paper))["status"] == "not_assessed"
        assert (await get(f"frameworks/pci_dss/controls/{paper}"))["records"][0]["state"] == "expired"

        # an exception: counts only after ANOTHER admin approved it, and shows as accepted
        ex = await rec("pci_dss", "2.2", "exception")
        assert ex["state"] == "pending" and (await control("pci_dss", "2.2"))["status"] == "failing"
        assert [r["id"] for r in (await get("records?state=pending"))["items"]] == [ex["id"]]
        await get("records?state=pending", 403, role="support")
        await decide(ex["id"], True, 403, user="u1")
        before = (await get("frameworks/pci_dss"))["score"]
        assert (await decide(ex["id"], True))["decided_by_name"] == "bob"
        await decide(ex["id"], True, 409)
        assert (await control("pci_dss", "2.2"))["status"] == "accepted" and (await get("frameworks/pci_dss"))["score"] == before
        # asking again keeps the approved one in force until the new one is approved
        again = await rec("pci_dss", "2.2", "exception", text="still")
        assert (await control("pci_dss", "2.2"))["status"] == "accepted"
        await decide(again["id"], False)
        assert (await control("pci_dss", "2.2"))["status"] == "accepted"
        assert (await c.delete(f"records/{ex['id']}", headers=hdr("support"))).status_code == 403
        assert (await c.delete(f"records/{ex['id']}", headers=hdr())).status_code == 204
        assert (await c.delete(f"records/{ex['id']}", headers=hdr())).status_code == 409
        assert (await control("pci_dss", "2.2"))["status"] == "failing"
        assert [r["state"] for r in (await get("frameworks/pci_dss/controls/2.2"))["records"]] == ["rejected", "ended", "active"]

        # "not applicable" can hide a failing control too, so it needs the second admin as well
        na = await rec("pci_dss", "2.2", "not_applicable")
        assert (await control("pci_dss", "2.2"))["status"] == "failing"
        await decide(na["id"], True)
        snap = await c.post("frameworks/pci_dss/snapshots", headers=hdr(), json={"note": "Q1"})
        assert snap.status_code == 201, snap.text
        assert (await c.delete(f"records/{na['id']}", headers=hdr())).status_code == 204
        full = await get(f"snapshots/{snap.json()['id']}")
        kept = next(x for x in full["items"] if x["id"] == "2.2")
        assert (kept["status"], kept["scan_status"], full["hosts"][0]["hostname"]) == ("not_applicable", "failing", "h0")      # the snapshot did not move
        assert len(full["scans"]) == 2 and all(x["sha256"] for x in full["scans"])
        assert [x["id"] for x in (await get("frameworks/pci_dss/snapshots"))["items"]] == [full["id"]]
        await get(f"snapshots/{full['id']}", 403, role="support")
        await get("snapshots/nope", 404)

        # a CIS rule
        cis = await rec(L2, wheel, "exception")
        await decide(cis["id"], True)
        assert cis["title"].startswith("Enforce Usage of pam_wheel")

    async def body():
        async with httpx.AsyncClient(transport=SignedTransport(app=main.app), base_url="http://t/api/v1/posture/compliance/") as c:
            async def get(path, code=200, **kw):
                r = await c.get(path, headers=hdr(**kw))
                assert r.status_code == code, (path, r.status_code, r.text)
                return r.json()

            async def up(host, data, code=201, **kw):
                r = await c.post("benchmarks/import", headers=hdr(**kw), data={"host_id": host}, files={"file": ("r.xml", data)})
                assert r.status_code == code, (r.status_code, r.text)
                return r.json()

            async def control(fw, cid):
                return next(x for x in (await get(f"frameworks/{fw}"))["items"] if x["id"] == cid)

            # nothing imported: nothing is assessed, and nothing scores as a pass
            fws = {f["key"]: f for f in (await get("frameworks"))["items"]}
            assert list(fws) == ["pci_dss", "iso27001", "soc2"]
            assert all(f["counts"]["not_assessed"] == f["controls"] and f["score"] == 0 and f["hosts_in_scope"] == 3 for f in fws.values())

            # who may import, and what is refused
            await up(H[0], scan(), 403, role="support")
            await up(H[0], scan(), 403, kiosk=H[0])
            assert "not an inventory host" in (await up("nope", scan(), 400))["detail"]
            assert "no rule results" in (await up(H[0], b"<a/>", 400))["detail"]
            fail_audit[0] = True
            await up(H[0], scan(), 503)
            fail_audit[0] = False
            assert await count(models.BenchmarkRun) == 0

            # a real CIS Level 2 scan of h0
            now = datetime.now(UTC)
            first = scan(when=now - timedelta(hours=5))
            run = await up(H[0], first)
            assert (run["level"], run["framework"], run["current"], run["duplicate"], run["host_mismatch"]) == (2, L2, True, False, True)
            assert run["counts"]["fail"] == 4
            assert log[-1]["action"] == "posture.compliance.import" and log[-1]["critical"] and log[-1]["details"]["reported_host"] == "fixture-host"
            again = await up(H[0], first)
            assert again["id"] == run["id"] and again["duplicate"] and await count(models.BenchmarkRun) == 1

            cis = await get(f"frameworks/{L2}")
            assert (cis["kind"], cis["level"], cis["hosts_in_scope"]) == ("benchmark", 2, 1)        # only the host scanned with it
            by = {x["id"]: x for x in cis["items"]}
            assert by[R + "use_pam_wheel_group_for_su"]["status"] == "failing" and by[R + "use_pam_wheel_group_for_su"]["group"] == "5.2.7"
            assert by[R + "file_permissions_etc_shadow"]["status"] == "passing"
            assert by[R + "sshd_disable_root_login"]["status"] == "not_applicable"
            assert cis["counts"] == {"failing": 4, "incomplete": 0, "not_assessed": 0, "needs_review": 0, "accepted": 0, "passing": 3, "not_applicable": 4}
            assert cis["score"] == 42
            assert (await control("pci_dss", "2.2"))["status"] == "failing"

            # a later, clean scan of the same host; the older file again must not win
            await up(H[0], scan(when=now - timedelta(hours=2), all_pass=True))
            old = await up(H[0], scan(when=now - timedelta(hours=4), tag="late upload"))
            assert old["current"] is False
            assert (await get(f"frameworks/{L2}"))["counts"]["failing"] == 0
            pci = await control("pci_dss", "2.2")
            assert (pci["status"], pci["hosts_assessed"]) == ("incomplete", 1)                       # 1 of 3 hosts is not a pass
            d = await get("frameworks/pci_dss/controls/2.2")
            assert {h["hostname"] for h in d["hosts_without_result"]} == {"h1", "h2"} and d["rules"][0]["refs"]

            # scope: one group with h0 (and a Windows host, which does not count)
            r = await c.put("frameworks/pci_dss/scope", headers=hdr(), json={"group_ids": ["g1"]})
            assert r.status_code == 200, r.text
            pci = await control("pci_dss", "2.2")
            assert (pci["status"], (await get("frameworks/pci_dss"))["hosts_in_scope"]) == ("needs_review", 1)   # clean, but a person decides
            assert (await c.put("frameworks/pci_dss/scope", headers=hdr("support"), json={"group_ids": []})).status_code == 403
            assert (await c.put("frameworks/nope/scope", headers=hdr(), json={"group_ids": []})).status_code == 404

            # two current profiles on one host report the same rule: the newer scan counts
            await up(H[0], scan("l1", when=now - timedelta(hours=1)))
            assert (await control("pci_dss", "2.2"))["status"] == "failing"
            assert {f["key"] for f in (await get("frameworks"))["items"]} == {L1, L2, "pci_dss", "iso27001", "soc2"}

            # taking a scan back: the one before it counts again
            r = (await c.get(f"benchmarks?host_id={H[0]}", headers=hdr())).json()["items"]
            l1 = next(x for x in r if x["framework"] == L1)
            assert (await c.delete(f"benchmarks/{l1['id']}", headers=hdr("support"))).status_code == 403
            assert (await c.delete("benchmarks/nope", headers=hdr())).status_code == 404
            assert (await c.delete(f"benchmarks/{l1['id']}", headers=hdr())).status_code == 204
            assert log[-1]["action"] == "posture.compliance.delete_scan" and log[-1]["critical"]
            assert (await control("pci_dss", "2.2"))["status"] == "needs_review"
            await up(H[0], scan("l1", when=now - timedelta(hours=1)))

            # a corrected catalog applies to scans that are already stored
            lib = engine.compliance
            fw = lib.catalog()["iso27001_2013_to_2022"]
            hit = next(x for x in (await get("frameworks/iso27001"))["items"] if x["hosts_assessed"])
            moved = {k: v for k, v in fw.items() if v == hit["id"]}
            for k in moved:
                del fw[k]
            engine._contents.clear()            # what a restart with the new catalog does
            assert (await control("iso27001", hit["id"]))["status"] == "not_assessed"
            fw.update(moved)
            engine._contents.clear()

            await management(c, get, control)

            # a stale scan is neither a pass nor a fail
            await up(H[1], scan(when=now - timedelta(days=200)))
            assert (await get("frameworks/soc2/controls/CC6.1", role="user"))["status"] == "incomplete"
            # a user sees only the hosts they may see
            mine = (await get("benchmarks", role="user"))["items"]
            assert {r["host_id"] for r in mine} == {H[1]} and mine[0]["fresh"] is False
            assert L1 not in {f["key"] for f in (await get("frameworks", role="user"))["items"]}
            await get(f"frameworks/{L1}", 404, role="user")

            # only the newest runs are kept, and a deleted host takes its runs along
            for i in range(6):
                await up(H[2], scan(when=now - timedelta(minutes=50 - i), tag=str(i)))
            assert len((await get(f"benchmarks?host_id={H[2]}"))["items"]) == engine.KEEP_RUNS
            del inventory[2]
            assert await collector.forget_deleted_hosts() == [H[2]]
            assert log[-1]["details"]["benchmark_runs"] == engine.KEEP_RUNS
            assert not (await get(f"benchmarks?host_id={H[2]}"))["items"]
            inventory[:] = [inventory[2]]                                                        # only the Windows host is left
            await collector.forget_deleted_hosts()
            for m in (models.BenchmarkRun, models.BenchmarkContent):
                assert await count(m) == 0, m.__tablename__

    async def whole():
        try:
            await body()
        finally:
            await collector.SessionLocal.kw["bind"].dispose()
    try:
        asyncio.run(whole())
    finally:
        mp.undo()
