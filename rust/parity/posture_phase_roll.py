# Rollout engine phase (app/rollout_engine.py), exec'd into posture_diff.py's globals.
# The patch API is another phase: here rollouts, rollout hosts and package operations are written
# straight into both databases (approved plans shaped like the API's), the engines run them against
# the scripted upstreams of posture_stub_roll.py, and once both sides reach the expected end states
# the rollout tables are compared (row ids of events left out: rollouts advance concurrently, so the
# global sequence interleaves differently; within a rollout the order is compared). Also compared:
# what each side SENT upstream for these rollouts (host runs, hook runs, facts runs, zabbix,
# notifications, patch audits), as a sorted list: polling (GET job-runs) is timer-driven and left out.
import uuid as _uuid


def _roll_ids(n):
    return [str(_uuid.uuid4()) for _ in range(n)]


def _roll_cfg(**kw):
    from app.rollout_core import normalise_config
    return normalise_config(kw)


def _roll_host(hid, pkgs=None, **kw):
    h = {"host_id": hid, "hostname": hid + ".example", "production": False, "clusters": [],
         "packages": pkgs if pkgs is not None else [{"name": "openssl", "arch": "amd64", "current": "3.0.2", "target": "3.0.3",
                                                       "security": True, "findings": []}],
         "repos": [], "findings": []}
    h.update(kw)
    return h


def _roll_insert(rid, name, status, cfg, hosts, waves, extra=None, approved=True):
    plan = {"config": cfg, "window": None, "hosts": hosts, "waves": [[h["host_id"] for h in hosts if waves[h["host_id"]] == i]
                                                                  for i in range(max(waves.values()) + 1)],
            "selection": {"group_ids": [], "tag_selectors": [], "hosts": len(hosts), "findings": False},
            "drain_hook": None, "undrain_hook": None, "pre_playbook": None, "post_playbook": None}
    plan.update(extra or {})
    exec_sql("INSERT INTO posture_rollouts (id,name,status,status_reason,plan,plan_hash,current_wave,waiting,created_by,created_by_name,"
             "accountable_ids,approved_by,approved_by_name,approved_at,feed_version,created_at) VALUES "
             "($1,$2,$3,'',$4,'h',0,'','u-admin','admin','[\"u-acc\"]',$5,$6,now(),'2024.01',now())",
             rid, name, status, json.dumps(plan), "u-admin2" if approved else None, "admin2" if approved else "")
    for h in hosts:
        hid_row = str(_uuid.uuid5(_uuid.NAMESPACE_URL, rid + h["host_id"]))
        _ROLL_LABELS[rid] = "R-" + name.split()[0]
        _ROLL_LABELS[hid_row] = "RH-" + name.split()[0] + "-" + h["host_id"]
        exec_sql("INSERT INTO posture_rollout_hosts (id,rollout_id,host_id,active_host_id,hostname,wave,status,step,attempt,error,drained,"
                 "changed,runs,data,checks) VALUES ($1,$2,$3,$3,$4,$5,'pending','',1,'',false,false,'{}','{}','[]')",
                 hid_row, rid, h["host_id"], h["hostname"], waves[h["host_id"]])
        # the native match of the rescan step: a finished scan "after" the collection
        exec_sql("INSERT INTO posture_scans (id,scanner,kind,host_id,filename,sha256,started_at,finished_at,status,error,findings_created,"
                 "findings_updated,findings_fixed,unmatched,requested_by,requested_by_name) VALUES ($1,'native','native',$2,'','',"
                 "now() + interval '1 day',now() + interval '1 day','ok',NULL,0,0,0,0,NULL,'')", str(_uuid.uuid4()), h["host_id"])


def _roll_op(oid, host, op, status, run_id, result, age=0):
    exec_sql("INSERT INTO posture_package_ops (id,host_id,op,args,status,job_run_id,result,error,requested_by,requested_by_name,created_at) "
             "VALUES ($1,$2,$3,$4,$5,$6,$7,NULL,'u-admin','admin',now() - make_interval(secs => $8::int))",
             oid, host, op, json.dumps({"packages": [{"name": "openssl", "arch": "", "version": ""}], "repo_mode": "host"}),
             status, run_id, json.dumps(result), age)


async def _roll_state():
    out = {}
    for k, s in S.items():
        conn = await s.db()
        try:
            rs = {r["name"]: (r["status"], bool(r["waiting"]), r["soak_until"] is not None)
                  for r in await conn.fetch("SELECT name,status,waiting,soak_until FROM posture_rollouts WHERE name LIKE 'roll-%'")}
            ops = {r["host_id"]: r["status"] for r in await conn.fetch("SELECT host_id,status FROM posture_package_ops WHERE host_id LIKE 'h-rollp%'")}
            hosts = {r["host_id"]: r["collect_state"] for r in await conn.fetch("SELECT host_id,collect_state FROM posture_hosts WHERE host_id LIKE 'h-roll%'")}
        finally:
            await conn.close()
        out[k] = (rs, ops, hosts)
    return out


def _roll_done(st, want_r, want_ops):
    rs, ops, hosts = st
    for name, pred in want_r.items():
        if name not in rs or not pred(*rs[name]):
            return False
    if any(ops.get(h) != v for h, v in want_ops.items()):
        return False
    return all(v == "idle" for v in hosts.values())


async def _roll_dump():
    out = {}
    q = {
        "posture_rollouts": "SELECT name,status,status_reason,plan_hash,current_wave,waiting,created_by,approved_by,approved_at,"
                            "started_at,finished_at,soak_until FROM posture_rollouts WHERE name LIKE 'roll-%' ORDER BY name",
        "posture_rollout_hosts": "SELECT h.host_id,h.active_host_id,h.hostname,h.wave,h.status,h.step,h.step_started_at,h.attempt,h.error,"
                                 "h.drained,h.maintenance_id,h.changed,h.runs,h.data,h.checks,h.started_at,h.finished_at FROM "
                                 "posture_rollout_hosts h JOIN posture_rollouts r ON r.id=h.rollout_id WHERE r.name LIKE 'roll-%' "
                                 "ORDER BY h.host_id",
        "posture_rollout_events": "SELECT r.name,e.host_id,e.at,e.event,e.by,e.detail FROM posture_rollout_events e JOIN posture_rollouts r "
                                  "ON r.id=e.rollout_id WHERE r.name LIKE 'roll-%' ORDER BY r.name, e.id",
        "posture_package_ops": "SELECT host_id,op,args,status,job_run_id,result,error,finished_at FROM posture_package_ops "
                               "WHERE host_id LIKE 'h-rollp%' ORDER BY host_id",
    }
    for k, s in S.items():
        conn = await s.db()
        try:
            d = {}
            for t, sql in q.items():
                rows = await conn.fetch(sql)
                d[t] = s.norm([{c: (v.isoformat() if hasattr(v, "isoformat") else v) for c, v in dict(r).items()} for r in rows])
        finally:
            await conn.close()
        out[k] = d
    return out


_ROLL_LABELS = {}   # rollout / rollout-host ids -> stable labels (the norm numbers ids by first appearance)


def _roll_calls(side):
    out = []
    for e in side.log():
        p, m = e["path"], e["method"]
        # GET settings/platform is changes_engine's time-zone refresh, not the rollout engine's
        if m == "GET" and (p.startswith("/api/v1/internal/job-runs/") or p in ("/api/v1/internal/integration-state",
                                                                                "/api/v1/internal/settings/platform")):
            continue
        if p == "/api/v1/internal/audit":
            a = (e.get("body") or {}).get("action", "")
            if not (a.startswith("posture.patch.") or a == "posture.facts.ingest"):
                continue
        if p == "/api/v1/internal/posture/facts-runs" and not all(str(h).startswith("h-roll") for h in (e.get("body") or {}).get("host_ids") or []):
            continue
        t = json.dumps(e)
        for k, v in _ROLL_LABELS.items():
            t = t.replace(k, v)
        out.append(side.norm(json.loads(t)))
    return sorted(json.dumps(x, sort_keys=True) for x in out)


def phase_roll():
    for s in S.values():
        s.reset()
    win_start = (datetime_utc_now() + __import__("datetime").timedelta(hours=6)).strftime("%H:%M")
    closed = {"id": "w-roll", "name": "Later tonight", "timezone": "UTC", "days": [0, 1, 2, 3, 4, 5, 6], "start": win_start,
              "duration_minutes": 30}
    r1, r2, r3a, r3b, r4, r5, r6 = _roll_ids(7)
    hook = lambda tid, nm: {"id": tid, "name": nm, "updated_at": "2024-01-01T00:00:00+00:00"}
    # R1: one host, everything goes: repos, pre-check, maintenance, patch, facts, post-check, rescan, release
    _roll_insert(r1, "roll-1 happy", "approved", _roll_cfg(), [_roll_host("h-roll1")], {"h-roll1": 0})
    # R2: verification fails at the rescan (target the mirror does not have) -> rollback -> rolled_back -> halt (max_failures 0)
    _roll_insert(r2, "roll-2 rollback", "approved", _roll_cfg(rollback_on_failure=True),
                 [_roll_host("h-rollf", [{"name": "openssl", "arch": "amd64", "current": "3.0.2", "target": "9.9", "security": True, "findings": []}])],
                 {"h-rollf": 0})
    # R3: window closed: an approved rollout waits to start, a running one with a pending host waits too
    _roll_insert(r3a, "roll-3a window", "approved", _roll_cfg(), [_roll_host("h-rollw1")], {"h-rollw1": 0}, {"window": closed})
    _roll_insert(r3b, "roll-3b window running", "running", _roll_cfg(), [_roll_host("h-rollw2")], {"h-rollw2": 0}, {"window": closed})
    # R4: two waves, a cluster, drain/undrain hooks, the pre-check playbook, a rollout-scoped proxy, repo check; zabbix off
    proxy = {"url": "http://proxy.example:3128", "families": ["apt"], "no_proxy": "", "credential_id": None, "scope": "rollout", "name": "px"}
    _roll_insert(r4, "roll-4 waves", "approved",
                 _roll_cfg(zabbix="off", pre_checks=True, concurrency=1, drain_template_id="t-drain", undrain_template_id="t-undrain",
                           pre_playbook_id="t-pb", cluster_group_ids=["g-c1"]),
                 [_roll_host("h-roll4a", clusters=["g-c1"], proxy=proxy, repos=[{"slug": "m1", "family": "deb"}]),
                  _roll_host("h-roll4b", clusters=["g-c1"], proxy=proxy)],
                 {"h-roll4a": 0, "h-roll4b": 1},
                 {"drain_hook": hook("t-drain", "Drain LB"), "undrain_hook": hook("t-undrain", "Undrain LB"), "pre_playbook": hook("t-pb", "Health")})
    # R5: the pre-check fails (no disk space); one failure allowed -> completed, 0 of 1 patched
    _roll_insert(r5, "roll-5 precheck", "approved", _roll_cfg(max_failures=1), [_roll_host("h-rolld")], {"h-rolld": 0})
    # R6: reboot always, optional checks on -> the wave soaks (10 min) after the host is done
    _roll_insert(r6, "roll-6 soak", "approved", _roll_cfg(reboot="always", post_checks=True), [_roll_host("h-rollb")], {"h-rollb": 0})
    # package operations outside a rollout
    p = _roll_ids(6)
    _roll_op(p[0], "h-rollp1", "upgrade", "queued", "rr-op-p1", {"accountable": ["u-acc"]})
    _roll_op(p[1], "h-rollp2", "reboot", "running", None, {"reason": "kernel update"})
    _roll_op(p[2], "h-rollp3", "plan", "running", "rr-op-p3", {})
    _roll_op(p[3], "h-rollp4", "refresh", "running", "rr-op-p4", {}, age=3600)
    _roll_op(p[4], "h-rollp5", "remove", "running", "rr-op-p5", {})
    _roll_op(p[5], "h-rollp6", "upgrade", "queued", "rr-op-p6", {})
    want_r = {
        "roll-1 happy": lambda st, w, soak: st == "completed",
        "roll-2 rollback": lambda st, w, soak: st == "halted",
        "roll-3a window": lambda st, w, soak: st == "approved" and w,
        "roll-3b window running": lambda st, w, soak: st == "running" and w,
        "roll-4 waves": lambda st, w, soak: st == "completed",
        "roll-5 precheck": lambda st, w, soak: st == "completed",
        "roll-6 soak": lambda st, w, soak: st == "running" and soak,
    }
    # p3 (run errored) and p4 (orphaned run) are relaunched: queued again on a new run
    want_ops = {"h-rollp1": "ok", "h-rollp2": "failed", "h-rollp3": "queued", "h-rollp4": "queued", "h-rollp5": "failed", "h-rollp6": "awaiting_approval"}
    deadline = time.time() + 300
    st = None
    while time.time() < deadline:
        st = asyncio.run(_roll_state())
        if all(_roll_done(st[k], want_r, want_ops) for k in S):
            break
        time.sleep(2)
    else:
        report(False, "roll: both sides reach the expected end states", f"state: {st}")
    time.sleep(4)   # one more tick each: nothing may move after the end state
    d = asyncio.run(_roll_dump())
    for t in d["py"]:
        a, b = ordered(d["py"][t]), ordered(d["rs"][t])
        report(a == b, f"db roll: {t}", f"\n     py={a[:3000]}\n     rs={b[:3000]}")
    ca, cb = _roll_calls(S["py"]), _roll_calls(S["rs"])
    if ca != cb:
        sa, sb = set(ca), set(cb)
        report(False, "roll: upstream calls", f"\n     py only={sorted(sa - sb)[:8]}\n     rs only={sorted(sb - sa)[:8]}\n     counts py={len(ca)} rs={len(cb)}")
    else:
        report(True, f"roll: upstream calls ({len(ca)})")


def datetime_utc_now():
    import datetime as _dt
    return _dt.datetime.now(_dt.UTC)


phase("roll", phase_roll)
