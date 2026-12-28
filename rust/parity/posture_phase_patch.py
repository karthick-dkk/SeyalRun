# Patching slice B1 (app/api/patching.py, all but the mirrors): package operations, reboot, package-ops,
# maintenance windows, baselines, rollout preview/create/list/view, approve/reject/pause/resume/cancel,
# per-host actions and the evidence export. exec'd into posture_diff's globals.
#
# The Python engine ticks every second on the Python side only (the Rust build under test runs no engine),
# so: package operations get job runs that stay pending (posture_stub_patch.py); rollouts that become
# approved use a closed window (w-0001), and the `waiting` text the engine writes is masked (KNOWN-DIFF);
# its background upstream calls are dropped from the transcripts by a phase-local noise filter.
import hashlib as _hl
import json as _json

_VERBOSE = False  # True: print the Python status of each case
_ENGINE_PATHS = ("/api/v1/internal/posture/hook-runs", "/api/v1/internal/notifications", "/api/v1/internal/posture/facts-runs")
_base_noise = noise


def _patch_noise(log):
    out = []
    for e in _base_noise(log):
        p = e["path"]
        if p.startswith("/api/v1/internal/job-runs/") or p in _ENGINE_PATHS or p.startswith("/api/v1/internal/zabbix/"):
            continue
        if p == "/api/v1/internal/posture/host-runs" and not str((e.get("body") or {}).get("token", "")).startswith("op-"):
            continue
        out.append(e)
    return out


def _unwait(b):
    if isinstance(b, dict):
        if "waiting" in b:
            b = {**b, "waiting": "<engine>"}
        # `counts` comes from GROUP BY rollout_id, status with no ORDER BY (both sides), so its
        # key order follows each database's physical row order; compare it sorted.
        if isinstance(b.get("counts"), dict):
            b = {**b, "counts": dict(sorted(b["counts"].items()))}
        if isinstance(b.get("items"), list):
            b = {**b, "items": [_unwait(x) for x in b["items"]]}
    return b


DEFAULT_CFG = {
    "scope": "security", "versions": "exact", "include": [], "exclude": [], "reboot": "if_required",
    "canary_size": 3, "second_percent": 10, "batch_size": 50, "concurrency": 25,
    "max_failures": 0, "soak_minutes": 10, "reboot_wait_seconds": 900,
    "min_free_mb_root": 1024, "min_free_mb_boot": 100, "block_on_sessions": False,
    "health_urls": [], "ignore_services": [], "cluster_group_ids": [],
    "zabbix": "optional", "zabbix_min_severity": 3, "rollback_on_failure": False,
    "drain_template_id": None, "undrain_template_id": None, "pre_checks": False, "post_checks": False,
    "pre_health": True, "post_health": True, "health_status": 200, "health_retries": 3,
    "pre_cluster": True, "pre_repo_reachable": True,
    "pre_playbook_id": None, "pre_playbook_timeout": 5, "post_playbook_id": None, "post_playbook_timeout": 10,
    "proxy": "host", "proxy_families": ["apt", "dnf", "zypper"], "proxy_remove_after": False,
}
CLOSED_WIN = {"id": "w-0001", "name": "Sunday night", "timezone": "UTC", "days": [6], "start": "02:00", "duration_minutes": 120}

PH = {
    "h-0001": {"host_id": "h-0001", "hostname": "web-01.example", "family": "debian", "production": True, "clusters": [],
               "packages": [{"name": "openssl", "arch": "amd64", "current": "3.0.2", "target": "3.0.3", "security": True},
                            {"name": "bash", "arch": "amd64", "current": "5.1", "target": "5.2", "security": False}],
               "repos": [{"slug": "mirror-p"}],
               "findings": [{"id": "f-0001", "cve": "CVE-2024-0001", "package": "openssl", "installed": "3.0.2", "fixed": "3.0.3"},
                            {"id": "f-0002", "cve": "CVE-2024-0002", "package": "bash", "installed": "5.1", "fixed": "5.2"}], "proxy": None},
    "h-0002": {"host_id": "h-0002", "hostname": "db-01", "family": "rhel", "production": False, "clusters": [],
               "packages": [{"name": "curl", "arch": "x86_64", "current": "7.76", "target": "7.77", "security": False}],
               "repos": [], "findings": [{"id": "f-0003", "cve": "CVE-2024-0003", "package": "curl", "installed": "7.76", "fixed": "7.77"}], "proxy": None},
    "h-0003": {"host_id": "h-0003", "hostname": "win-01", "family": "", "production": False, "clusters": [],
               "packages": [{"name": "=calc", "arch": "", "current": "1", "target": "2", "security": False}], "repos": [], "findings": [], "proxy": None},
    "h-0004": {"host_id": "h-0004", "hostname": "off-01", "family": "debian", "production": False, "clusters": [],
               "packages": [{"name": "zlib", "arch": "amd64", "current": "1.2", "target": "1.3", "security": True}], "repos": [], "findings": [], "proxy": None},
}


def _plan(hosts, cfg=None, window=CLOSED_WIN, change_id=None, targets=None):
    p = {"config": {**DEFAULT_CFG, **(cfg or {})}, "window": window, "hosts": [PH[h] for h in hosts], "waves": [list(hosts)],
         "targets": targets if targets is not None else {"group_ids": ["g-web"], "group_names": ["Web"], "tag_selectors": ["env=prod"], "hosts": 2, "findings": False},
         "drain_hook": {"id": "t-drain", "name": "Drain LB", "updated_at": "x"}, "undrain_hook": None, "pre_playbook": None, "post_playbook": None}
    if change_id is not None:
        p["change_id"] = change_id
    return p


def _hash(plan):
    return _hl.sha256(_json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _seed_rollout(rid, name, status, plan, age_min, created_by="u-other", accountable=("u-super",), started=False, finished=False, hosts=()):
    exec_sql(
        "INSERT INTO posture_rollouts (id,name,status,status_reason,plan,plan_hash,current_wave,waiting,created_by,created_by_name,"
        "accountable_ids,approved_by_name,feed_version,created_at,started_at,finished_at) VALUES ($1,$2,$3,'',$4,$5,0,'',$6,$6,$7,'',"
        "'2024.01', now() - make_interval(mins => $8), CASE WHEN $9 THEN now() - interval '30 minutes' END, CASE WHEN $10 THEN now() END)",
        rid, name, status, _json.dumps(plan), _hash(plan), created_by, _json.dumps(list(accountable)), age_min, started, finished)
    for i, (hid, st, extra) in enumerate(hosts):
        exec_sql(
            "INSERT INTO posture_rollout_hosts (id,rollout_id,host_id,active_host_id,hostname,wave,status,step,attempt,error,drained,maintenance_id,"
            "changed,runs,data,checks,started_at,finished_at) VALUES ($1,$2,$3,$4,$5,0,$6,$7,1,$8,$9,$10,$11,$12,$13,$14,now(),NULL)",
            f"{rid}-h{i}", rid, hid, extra.get("active"), PH[hid]["hostname"], st, extra.get("step", ""), extra.get("error", ""),
            extra.get("drained", False), extra.get("maint"), bool(extra.get("data", {}).get("changes")),
            _json.dumps(extra.get("runs", {})), _json.dumps(extra.get("data", {})), _json.dumps(extra.get("checks", [])))


async def _rollout_ids():
    return await _ids("posture_rollouts", "name")


def pcase(name, method, rollout_name, tail="", headers=ADMIN, json_body=None, params=None, ctl=None, mask=None):
    """A case on an API-created rollout: each side uses its own rollout id."""
    ids = asyncio.run(_rollout_ids())
    res = {}
    for k, s in S.items():
        s.reset()
        if ctl:
            s.ctl(**ctl)
        path = f"{P}/patches/{ids[k].get(rollout_name, 'missing')}{tail}"
        COVERED.add((method, path))
        r, b = s.send(method, path, headers, json_body, None, params)
        if mask:
            b = mask(b)
        res[k] = dict(status=r.status_code, ct=r.headers.get("content-type"), body=s.norm(b), calls=s.norm(noise(s.log())))
    p, q = res["py"], res["rs"]
    if q["status"] == 501 and isinstance(q["body"], dict) and str(q["body"].get("detail", "")).startswith("UNPORTED"):
        report(False, name, "Rust answered UNPORTED")
        return p
    why = [f"{f}: py={p[f]!r} rs={q[f]!r}" for f in ("status", "ct") if p[f] != q[f]]
    for f in ("body", "calls"):
        if ordered(p[f]) != ordered(q[f]):
            why.append(f"{f}:\n     py={ordered(p[f])[:1500]}\n     rs={ordered(q[f])[:1500]}")
    report(not why, name, "; ".join(why))
    if _VERBOSE:
        print(f"   py={p.get('status')} {str(p.get('body'))[:160]}")
    return p


R = "SELECT id,name,baseline_id,status,status_reason,plan,plan_hash,current_wave,soak_until,created_by,created_by_name,accountable_ids," \
    "approved_by,approved_by_name,approved_at,feed_version,created_at,started_at,finished_at FROM posture_rollouts WHERE id NOT IN ('r-0001','r-0002')"
RH = "SELECT r.name AS rollout, h.host_id,h.active_host_id,h.hostname,h.wave,h.status,h.step,h.step_started_at,h.attempt,h.error,h.drained," \
     "h.maintenance_id,h.changed,h.runs,h.data,h.checks,h.started_at,h.finished_at FROM posture_rollout_hosts h JOIN posture_rollouts r ON r.id=h.rollout_id " \
     "WHERE r.id NOT IN ('r-0001','r-0002')"
RE = "SELECT r.name AS rollout, e.at, e.event, e.host_id, e.by, e.detail FROM posture_rollout_events e JOIN posture_rollouts r ON r.id=e.rollout_id"


def _patch_db(name, skip_rollouts=()):
    sk = "".join(f" AND name <> '{n}'" for n in skip_rollouts)
    skh = "".join(f" AND r.name <> '{n}'" for n in skip_rollouts)
    compare_db(name, [
        (f"({R}{sk}) x", "name"),
        (f"({RH}{skh}) x", "rollout, host_id"),
        (f"({RE} WHERE e.by <> 'engine'{skh}) x", "rollout, event, host_id NULLS FIRST, detail"),
    ])


def _body(op="install", **kw):
    b = {"op": op, "packages": [{"name": "openssl"}, {"name": "bash", "arch": "amd64", "version": "5.2"}]}
    b.update(kw)
    return {k: v for k, v in b.items() if v is not ...}


def _ops():
    base = P + "/hosts/h-0001/packages"
    auth_cases(base, "POST", json_body=_body())
    for nm, h in (("support", SUPPORT), ("vouched", VOUCHED), ("limited", LIMITED)):
        case(f"package op as {nm} is 403", "POST", base, headers=h, json_body=_body())
    for nm, b in {
        "op missing": _body(op=...), "op bad": _body(op="explode"), "op int": _body(op=3), "packages not list": _body(packages="openssl"),
        "packages item int": _body(packages=[1, {"name": "x"}]), "package name missing": _body(packages=[{"arch": "x"}]),
        "package name too long": _body(packages=[{"name": "a" * 201}]), "package arch too long": _body(packages=[{"name": "a", "arch": "b" * 21}]),
        "package version int": _body(packages=[{"name": "a", "version": 5}]), "too many packages": _body(packages=[{"name": "p"}] * 501),
        "empty object": {},
    }.items():
        case(f"package op invalid: {nm}", "POST", base, headers=ADMIN, json_body=b)
    case("package op: body a list", "POST", base, headers=ADMIN, json_body=[1])
    case("package op: no body", "POST", base, headers=ADMIN)
    case("package op: invalid json", "POST", base, headers={**ADMIN, "content-type": "application/json"}, content=b'{"op": ')
    case("package op: unknown host", "POST", P + "/hosts/h-9999/packages", headers=ADMIN, json_body=_body())
    case("package op: windows host", "POST", P + "/hosts/h-0003/packages", headers=ADMIN, json_body=_body())
    case("package op: disabled host", "POST", P + "/hosts/h-0004/packages", headers=ADMIN, json_body=_body())
    case("package op: kiosk on another host", "POST", P + "/hosts/h-0002/packages", headers=KIOSK, json_body=_body())
    case("package op: busy host install is 409", "POST", P + "/hosts/h-0002/packages", headers=ADMIN, json_body=_body())
    case("package op: busy host plan ok", "POST", P + "/hosts/h-0002/packages", headers=ADMIN, json_body=_body("plan", packages=[]))
    case("package op: install ok", "POST", base, headers=ADMIN, json_body=_body())
    case("package op: upgrade all as kiosk", "POST", base, headers=KIOSK, json_body={"op": "upgrade"})
    case("package op: repo_apply", "POST", base, headers=SUPER, json_body={"op": "repo_apply", "packages": [{"name": "ignored"}]})
    case("package op: purge needs approval", "POST", base, headers=ADMIN, json_body=_body("purge"))
    case("package op: proxy_apply without proxy", "POST", base, headers=ADMIN, json_body={"op": "proxy_apply"})
    case("package op: proxy_remove", "POST", base, headers=ADMIN, json_body={"op": "proxy_remove"})
    case("package op: audit down", "POST", base, headers=ADMIN, json_body=_body(), ctl={"audit_fail": True})
    hr = "POST /api/v1/internal/posture/host-runs"
    case("package op: automation 409", "POST", base, headers=ADMIN, json_body=_body("hold"), ctl={"routes": {hr: {"status": 409, "body": {"detail": "host busy"}}}})
    case("package op: automation 400", "POST", base, headers=ADMIN, json_body=_body("hold"), ctl={"routes": {hr: {"status": 400, "body": {"detail": "bad op"}}}})
    case("package op: automation 500 is 502", "POST", base, headers=ADMIN, json_body=_body("hold"), ctl={"routes": {hr: {"status": 500, "body": {"detail": "boom"}}}})
    case("package op: automation down", "POST", base, headers=ADMIN, json_body=_body("hold"), ctl={"routes": {hr: {"status": 503, "body": None}}})
    case("package op: no run id is 500", "POST", base, headers=ADMIN, json_body=_body("unhold"), ctl={"routes": {hr: {"status": 200, "body": {"status": "pending"}}}})

    rb = P + "/hosts/h-0001/reboot"
    auth_cases(rb, "POST", json_body={"reason": "kernel"})
    case("reboot as support is 403", "POST", rb, headers=SUPPORT, json_body={"reason": "kernel"})
    for nm, b in {"reason missing": {}, "reason short": {"reason": "ab"}, "reason long": {"reason": "x" * 1001}, "reason int": {"reason": 5}}.items():
        case(f"reboot invalid: {nm}", "POST", rb, headers=ADMIN, json_body=b)
    case("reboot: invalid json", "POST", rb, headers={**ADMIN, "content-type": "application/json"}, content=b"{")
    case("reboot: windows host", "POST", P + "/hosts/h-0003/reboot", headers=ADMIN, json_body={"reason": "kernel"})
    case("reboot: unknown host", "POST", P + "/hosts/h-9999/reboot", headers=ADMIN, json_body={"reason": "kernel"})
    case("reboot: busy host", "POST", P + "/hosts/h-0002/reboot", headers=ADMIN, json_body={"reason": "kernel"})
    case("reboot: audit down", "POST", rb, headers=ADMIN, json_body={"reason": "kernel"}, ctl={"audit_fail": True})
    case("reboot: automation 409", "POST", rb, headers=ADMIN, json_body={"reason": "kernel"}, ctl={"routes": {hr: {"status": 409, "body": {"detail": "busy"}}}})
    case("reboot ok", "POST", rb, headers=ADMIN, json_body={"reason": "  kernel 5.15 needs it  " + "y" * 600})
    case("reboot again is 409", "POST", rb, headers=ADMIN, json_body={"reason": "kernel"})

    lst = P + "/package-ops"
    auth_cases(lst)
    for nm, h in (("admin", ADMIN), ("support", SUPPORT), ("limited", LIMITED), ("nobody", NOBODY), ("kiosk", KIOSK)):
        case(f"package ops as {nm}", "GET", lst, headers=h)
    for nm, q in {"host h-0002": {"host_id": "h-0002"}, "host empty": {"host_id": ""}, "limit 2": {"limit": "2"}, "limit 0": {"limit": "0"},
                  "limit 201": {"limit": "201"}, "limit abc": {"limit": "abc"}, "limited host_id h-0003": {"host_id": "h-0003"}}.items():
        case(f"package ops {nm}", "GET", lst, headers=LIMITED if "limited" in nm else ADMIN, params=q)
    compare_db("package ops", [("(SELECT host_id,op,args,status,job_run_id,result,error,requested_by,requested_by_name,created_at,finished_at "
                                "FROM posture_package_ops) x", "created_at")])


def _win(**kw):
    b = {"name": "Thursday", "timezone": "UTC", "days": [3, 1, 3], "start": "23:30", "duration_minutes": 60, "group_ids": ["g-db", "g-db", ""]}
    b.update(kw)
    return {k: v for k, v in b.items() if v is not ...}


def _windows():
    base = P + "/patch-windows"
    auth_cases(base)
    auth_cases(base, "POST", json_body=_win())
    for nm, h in (("admin", ADMIN), ("support", SUPPORT), ("limited", LIMITED), ("nobody", NOBODY)):
        case(f"list windows as {nm}", "GET", base, headers=h)
    case("list windows: inventory down", "GET", base, headers=ADMIN, ctl={"routes": {"GET /api/v1/host-groups": {"status": 500, "body": None}}})
    for nm, h in (("support", SUPPORT), ("kiosk", KIOSK), ("vouched", VOUCHED)):
        case(f"create window as {nm} is 403", "POST", base, headers=h, json_body=_win())
    for nm, b in {
        "name empty": _win(name=""), "name missing": _win(name=...), "days empty": _win(days=[]), "days 8 items": _win(days=[0] * 8),
        "days 7": _win(days=[7]), "days str": _win(days="mon"), "start bad": _win(start="25:00"), "start too long": _win(start="012:000"),
        "duration short": _win(duration_minutes=10), "duration str": _win(duration_minutes="x"), "timezone bad": _win(timezone="Mars/Base"),
        "timezone too long": _win(timezone="x" * 65), "group_ids str": _win(group_ids="g-db"), "all missing": {},
    }.items():
        case(f"create window invalid: {nm}", "POST", base, headers=ADMIN, json_body=b)
    case("create window overlapping groups is 409", "POST", base, headers=ADMIN, json_body=_win(name="Overlap", group_ids=["g-all"]))
    case("create window ok", "POST", base, headers=ADMIN, json_body=_win())
    case("create window duplicate name", "POST", base, headers=ADMIN, json_body=_win(group_ids=[]))
    case("create window no groups", "POST", base, headers=SUPER, json_body=_win(name="Always", days=[0, 1, 2, 3, 4, 5, 6], start="00:00", duration_minutes=1440, group_ids=[]))
    case("create window audit down", "POST", base, headers=ADMIN, json_body=_win(name="Audit"), ctl={"audit_fail": True})
    case("list windows after create", "GET", base, headers=ADMIN)
    upd = dict(seg="patch-windows", col="name")
    update_case("update window ok", key="Thursday", body=_win(name="Thursday late", start="22:00"), headers=ADMIN, **upd)
    update_case("update window no change", key="Thursday late", body=_win(name="Thursday late", start="22:00"), headers=SUPER, **upd)
    update_case("update window invalid 422", key="Thursday late", body=_win(days=[]), headers=ADMIN, **upd)
    update_case("update window bad start 400", key="Thursday late", body=_win(start="24:00"), headers=ADMIN, **upd)
    update_case("update window overlap 409", key="Always", body=_win(name="Always", group_ids=["g-web"]), headers=ADMIN, **upd)
    update_case("update window duplicate name", key="Always", body=_win(name="Sunday night", group_ids=[]), headers=ADMIN, **upd)
    update_case("update window as support", key="Always", body=_win(), headers=SUPPORT, **upd)
    case("update unknown window", "PUT", base + "/nope", headers=ADMIN, json_body=_win())
    case("update unknown window invalid", "PUT", base + "/nope", headers=ADMIN, json_body={})
    case("update unknown window bad start", "PUT", base + "/nope", headers=ADMIN, json_body=_win(start="99:99"))
    for nm, h in (("admin", ADMIN), ("limited", LIMITED), ("nobody", NOBODY)):
        case(f"window hosts as {nm}", "GET", base + "/w-0001/hosts", headers=h)
    case("window hosts unknown", "GET", base + "/nope/hosts", headers=ADMIN)
    case("window hosts inventory down", "GET", base + "/w-0001/hosts", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts": {"status": 500, "body": None}}})
    update_case("window hosts (no groups)", key="Always", body=None, headers=ADMIN, method="GET", **upd) if False else None
    case("delete unknown window", "DELETE", base + "/nope", headers=ADMIN)
    update_case("delete window as support", key="Thursday late", body=None, headers=SUPPORT, method="DELETE", **upd)
    update_case("delete window audit down", key="Thursday late", body=None, headers=ADMIN, method="DELETE", ctl={"audit_fail": True}, **upd)
    update_case("delete window", key="Thursday late", body=None, headers=ADMIN, method="DELETE", **upd)
    compare_db("windows", [("posture_patch_windows", "name")])


def _baselines():
    base = P + "/patch-baselines"
    auth_cases(base)
    auth_cases(base, "POST", json_body={"name": "b"})
    for nm, h in (("admin", ADMIN), ("limited", LIMITED)):
        case(f"list baselines as {nm}", "GET", base, headers=h)
    case("create baseline as support", "POST", base, headers=SUPPORT, json_body={"name": "b"})
    case("create baseline as kiosk", "POST", base, headers=KIOSK, json_body={"name": "b"})
    for nm, b in {"name missing": {}, "name too long": {"name": "n" * 201}, "description too long": {"name": "x", "description": "d" * 2001},
                  "config not dict": {"name": "x", "config": [1]}, "unknown config key": {"name": "x", "config": {"scop": "all"}},
                  "config bad value": {"name": "x", "config": {"canary_size": 0}}, "group_ids too many": {"name": "x", "group_ids": ["g"] * 201}}.items():
        case(f"create baseline invalid: {nm}", "POST", base, headers=ADMIN, json_body=b)
    case("create baseline ok", "POST", base, headers=ADMIN, json_body={"name": "Security only", "description": "web", "group_ids": ["g-web"], "config": {"scope": "all", "canary_size": 1}})
    case("create baseline minimal", "POST", base, headers=SUPER, json_body={"name": "Minimal"})
    case("create baseline duplicate", "POST", base, headers=ADMIN, json_body={"name": "Minimal"})
    case("create baseline audit down", "POST", base, headers=ADMIN, json_body={"name": "Audit"}, ctl={"audit_fail": True})
    case("list baselines after create", "GET", base, headers=ADMIN)
    upd = dict(seg="patch-baselines", col="name")
    update_case("update baseline ok", key="Minimal", body={"name": "Minimal 2", "config": {"reboot": "never"}}, headers=ADMIN, **upd)
    update_case("update baseline duplicate", key="Minimal 2", body={"name": "Security only"}, headers=ADMIN, **upd)
    update_case("update baseline bad config", key="Minimal 2", body={"name": "Minimal 2", "config": {"x": 1}}, headers=ADMIN, **upd)
    update_case("update baseline invalid", key="Minimal 2", body={"name": ""}, headers=ADMIN, **upd)
    case("update unknown baseline", "PUT", base + "/nope", headers=ADMIN, json_body={"name": "x"})
    case("update unknown baseline bad config", "PUT", base + "/nope", headers=ADMIN, json_body={"name": "x", "config": {"x": 1}})
    case("delete unknown baseline", "DELETE", base + "/nope", headers=ADMIN)
    update_case("delete baseline as support", key="Minimal 2", body=None, headers=SUPPORT, method="DELETE", **upd)
    update_case("delete baseline", key="Minimal 2", body=None, headers=ADMIN, method="DELETE", **upd)
    compare_db("baselines", [("posture_patch_baselines", "name")])


def _ro(**kw):
    b = {"name": "Thursday patching", "host_ids": ["h-0001"], "window_id": "w-0001"}
    b.update(kw)
    return {k: v for k, v in b.items() if v is not ...}


CR_SQL = ("INSERT INTO posture_change_requests (id,title,activity,change_type,status,status_reason,risk,users_notice,purpose,services,"
          "downtime_required,downtime,plan,pre_check,post_check,health_check,rollback,host_ids,group_ids,owner_name,raised_by,raised_by_name,"
          "people,current_step,revision,result,created_at,updated_at) VALUES ($1,$2,$3,'normal',$4,'','medium','internal','','',false,'','','','','','',"
          "$5,'[]','','u-other','other','{}',0,1,'{}',now(),now())")


def _rollouts():
    exec_sql("INSERT INTO posture_patch_repos (id,slug,family,base_url,suite,components,gpg_key,group_ids,enabled,proxy_id,editor_ids,created_at,updated_at) "
             "VALUES ('rp-1','mirror-p','deb','https://m.example.com/ubuntu','jammy','main','KEY','[\"g-web\"]',true,NULL,'[\"u-repo\"]',now(),now())")
    exec_sql("INSERT INTO posture_patch_baselines (id,name,description,group_ids,config,editor_ids,created_at,updated_at) "
             "VALUES ('b-0001','Web all','', '[\"g-web\"]','{\"scope\": \"all\"}','[\"u-base\"]',now(),now())")
    for i, (act, st, hosts) in enumerate((("patching", "draft", ["h-0001"]), ("manual", "draft", ["h-0001"]), ("patching", "completed", ["h-0001"]),
                                         ("patching", "draft", ["h-0002"]), ("patching", "scheduled", ["h-0001"]), ("patching", "review", ["h-0001", "h-0002"])), 1):
        exec_sql(CR_SQL, i, f"CR {i}", act, st, _json.dumps(hosts))
    pv = P + "/patches/preview"
    auth_cases(pv, "POST", json_body=_ro())
    case("preview as support", "POST", pv, headers=SUPPORT, json_body=_ro())
    case("preview as kiosk", "POST", pv, headers=KIOSK, json_body=_ro())
    for nm, b in {
        "closed window": _ro(), "ignore window": _ro(window_id=None, ignore_window=True), "no window": _ro(window_id=...),
        "no hosts": _ro(host_ids=[]), "unknown host": _ro(host_ids=["h-0001", "h-9999", "h-9998"]), "windows host only": _ro(host_ids=["h-0003"]),
        "group web": _ro(host_ids=[], group_ids=["g-web"]), "group all": _ro(host_ids=[], group_ids=["g-all"]), "tags": _ro(host_ids=[], tag_selectors=[" env=prod ", "env=prod", ""]),
        "tag too long": _ro(tag_selectors=["x" * 501]), "findings": _ro(host_ids=[], finding_ids=["f-0001", "f-0003", "f-0004"]),
        "findings with hosts": _ro(host_ids=["h-0002"], finding_ids=["f-0001"]), "findings none open": _ro(host_ids=[], finding_ids=["f-0004"]),
        "scope findings without ids": _ro(config={"scope": "findings"}), "baseline": _ro(host_ids=[], baseline_id="b-0001"),
        "baseline unknown": _ro(baseline_id="b-nope"), "baseline with config": _ro(baseline_id="b-0001", config={"scope": "security"}),
        "window unknown": _ro(window_id="w-nope"), "bad config": _ro(config={"canary_size": "x"}), "unknown config key": _ro(config={"nope": 1}),
        "drain hook": _ro(config={"drain_template_id": "t-drain", "undrain_template_id": "t-undrain"}),
        "drain hook disabled": _ro(config={"drain_template_id": "t-off", "undrain_template_id": "t-undrain"}), "drain hook unknown": _ro(config={"drain_template_id": "t-none", "undrain_template_id": "t-undrain"}),
        "playbooks same": _ro(config={"pre_checks": True, "post_checks": True, "pre_playbook_id": "t-check", "post_playbook_id": "same"}),
        "playbooks post only": _ro(config={"post_checks": True, "post_playbook_id": "t-check", "pre_playbook_id": "t-undrain"}),
        "proxy none": _ro(config={"proxy": "none"}), "proxy unknown": _ro(config={"proxy": "px-nope"}),
        "include glob": _ro(config={"scope": "all", "include": ["open*"]}), "exclude all": _ro(config={"scope": "all", "exclude": ["*"]}),
        "name missing": _ro(name=...), "host_ids too many": _ro(host_ids=["h"] * 1001), "change_id str": _ro(change_id="x"),
        "ignore_window junk": _ro(ignore_window="maybe"), "finding_ids int": _ro(finding_ids=[1]),
    }.items():
        case(f"preview: {nm}", "POST", pv, headers=ADMIN, json_body=b)
    case("preview as limited is 403", "POST", pv, headers=LIMITED, json_body=_ro())
    case("preview: invalid json", "POST", pv, headers={**ADMIN, "content-type": "application/json"}, content=b"[")
    case("preview: inventory down", "POST", pv, headers=ADMIN, json_body=_ro(), ctl={"routes": {"GET /api/v1/hosts": {"status": 500, "body": None}}})

    cr = P + "/patches"
    auth_cases(cr, "POST", json_body=_ro())
    case("create rollout as support", "POST", cr, headers=SUPPORT, json_body=_ro())
    case("create rollout: no window", "POST", cr, headers=ADMIN, json_body=_ro(window_id=...))
    case("create rollout: audit down", "POST", cr, headers=ADMIN, json_body=_ro(), ctl={"audit_fail": True})
    case("create rollout ok (waived)", "POST", cr, headers=ADMIN, json_body=_ro(host_ids=["h-0001", "h-0002", "h-0003"], config={"drain_template_id": "t-drain", "undrain_template_id": "t-undrain"}))
    case("create rollout: host already in a live rollout", "POST", cr, headers=ADMIN, json_body=_ro(name="Again"))
    pcase("pause rollout", "POST", "Thursday patching", "/pause", json_body={"reason": "hold on"}, mask=_unwait)
    pcase("pause rollout again is 409", "POST", "Thursday patching", "/pause", json_body={"reason": "hold on"}, mask=_unwait)
    pcase("resume rollout", "POST", "Thursday patching", "/resume", json_body={"reason": "go on"}, mask=_unwait)
    pcase("get rollout", "GET", "Thursday patching", mask=_unwait)
    pcase("get rollout as limited", "GET", "Thursday patching", headers=LIMITED, mask=_unwait)
    pcase("get rollout as nobody", "GET", "Thursday patching", headers=NOBODY, mask=_unwait)
    pcase("evidence of new rollout", "GET", "Thursday patching", "/evidence")
    pcase("cancel rollout invalid reason", "POST", "Thursday patching", "/cancel", json_body={"reason": "x"})
    pcase("cancel rollout as support", "POST", "Thursday patching", "/cancel", headers=SUPPORT, json_body={"reason": "stop it"})
    pcase("cancel rollout", "POST", "Thursday patching", "/cancel", json_body={"reason": "stop it"}, mask=_unwait)
    pcase("cancel rollout again is 409", "POST", "Thursday patching", "/cancel", json_body={"reason": "stop it"})
    case("create rollout with CR", "POST", cr, headers=ADMIN, json_body=_ro(name="Via CR", window_id=None, ignore_window=True, change_id=1))
    case("create rollout: CR already linked", "POST", cr, headers=ADMIN, json_body=_ro(name="Via CR 2", window_id=None, ignore_window=True, change_id=1))
    case("create rollout: CR unknown", "POST", cr, headers=ADMIN, json_body=_ro(name="X", window_id=None, ignore_window=True, change_id=999))
    case("create rollout: CR other activity", "POST", cr, headers=ADMIN, json_body=_ro(name="X", window_id=None, ignore_window=True, change_id=2))
    case("create rollout: CR completed", "POST", cr, headers=ADMIN, json_body=_ro(name="X", window_id=None, ignore_window=True, change_id=3))
    case("create rollout: CR does not cover", "POST", cr, headers=ADMIN, json_body=_ro(name="X", window_id=None, ignore_window=True, change_id=4))
    pcase("approve rollout linked to a CR is 409", "POST", "Via CR", "/approve", headers=SUPER, json_body={"plan_hash": "0" * 64})
    pcase("get rollout via CR", "GET", "Via CR", mask=_unwait)
    pcase("reject rollout via CR", "POST", "Via CR", "/reject", json_body={"reason": "not now"})
    pcase("reject again is 409", "POST", "Via CR", "/reject", json_body={"reason": "not now"})
    case("create rollout with scheduled CR", "POST", cr, headers=SUPER, json_body=_ro(name="Scheduled CR", change_id=5))
    pcase("cancel scheduled-CR rollout", "POST", "Scheduled CR", "/cancel", json_body={"reason": "later"}, mask=_unwait)
    compare_db("change requests", [("(SELECT id,status,linked_rollout_id,host_ids FROM posture_change_requests) x", "id"),
                                   ("(SELECT change_id,event,by,detail FROM posture_change_events) x", "change_id, event")])

    # seeded rollouts: approvals, decisions, host actions, evidence
    _seed_rollout("r-pa1", "Pending one", "pending_approval", _plan(["h-0001", "h-0002"]), 50)
    _seed_rollout("r-pa2", "Pending CR", "pending_approval", _plan(["h-0001"], change_id=6), 49)
    _seed_rollout("r-ph", "Halted one", "halted", _plan(["h-0001", "h-0002", "h-0003", "h-0004"]), 48, started=True, hosts=(
        ("h-0001", "failed", {"error": "apt failed", "data": {"changes": [{"name": "openssl", "old": "3.0.2", "new": "3.0.3"}], "reboot": {"needed": True},
                                                            "snapshot_before": {"k": 1}, "maintenance_until": "2024-01-01"}, "runs": {"patch": {"run_id": "rr-1"}, "rollback": {"run_id": "rr-2"}}}),
        ("h-0002", "done", {"data": {"changes": [{"name": "curl", "old": "7.76", "new": "7.77"}]}, "runs": {"patch": {"run_id": "rr-3"}, "reboot": {"run_id": "rr-4"}}}),
        ("h-0003", "pending", {}),
        ("h-0004", "rolled_back", {"drained": True, "maint": "77", "error": "health check failed", "data": {"changes": [{"name": "zlib", "old": "1.2", "new": "1.3"}]},
                                   "checks": [{"name": "disk", "ok": True}], "runs": {"undrain": {"run_id": "rr-5"}}}),
    ))
    _seed_rollout("r-pp", "Paused unstarted", "paused", _plan(["h-0002"], cfg={"max_failures": 2}), 47, hosts=(("h-0002", "failed", {"data": {"changes": [{"name": "curl", "old": "7.76", "new": "7.77"}]}}),))
    _seed_rollout("r-pd", "Done one", "completed", _plan(["h-0001", "h-0002"], targets={"findings": True}), 46, started=True, finished=True, hosts=(
        ("h-0001", "done", {"data": {"changes": [{"name": "openssl", "old": "3.0.2", "new": "3.0.3"}, {"name": "openssl", "old": "3.0.2", "new": "3.0.4"}],
                                     "pre_playbook_output": ["ok"], "reboot": {"needed": False}}, "runs": {"patch": {"run_id": "rr-6"}}}),
        ("h-0002", "rolled_back", {"data": {"changes": [{"name": "curl", "old": "7.76", "new": "7.77"}]}}),
    ))
    _seed_rollout("r-pc", "Cancelled one", "cancelled", _plan(["h-0003"], window=None, targets={}), 45, hosts=(("h-0003", "cancelled", {}),))
    exec_sql("UPDATE posture_findings SET status='fixed', fixed_at=now() WHERE id='f-0001'") if False else None

    lst = P + "/patches"
    case("list rollouts with legacy seed plans is 500", "GET", lst, headers=ADMIN)
    # r-0002 halted: with a usable plan the Python engine would start working on the running seed
    exec_sql("UPDATE posture_rollouts SET status = CASE WHEN id = 'r-0002' THEN 'halted' ELSE status END, plan = $1 WHERE id IN ('r-0001','r-0002')", _json.dumps({"config": {"scope": "security"}, "hosts": [PH["h-0001"]], "waves": [["h-0001"]]}))
    auth_cases(lst)
    for nm, h in (("admin", ADMIN), ("support", SUPPORT), ("limited", LIMITED), ("nobody", NOBODY), ("kiosk", KIOSK)):
        case(f"list rollouts as {nm}", "GET", lst, headers=h, mask=_unwait)
    for nm, q in {"status halted": {"status": "halted"}, "status empty": {"status": ""}, "status too long": {"status": "s" * 25},
                  "limit 1": {"limit": "1"}, "limit 0": {"limit": "0"}, "limit 300": {"limit": "300"}}.items():
        case(f"list rollouts {nm}", "GET", lst, headers=ADMIN, params=q, mask=_unwait)

    g = P + "/patches/"
    auth_cases(g + "r-ph")
    for rid in ("r-pa1", "r-pa2", "r-ph", "r-pp", "r-pd", "r-pc", "r-0001"):
        case(f"get rollout {rid}", "GET", g + rid, headers=ADMIN, mask=_unwait)
    case("get rollout as limited", "GET", g + "r-ph", headers=LIMITED)
    case("get rollout as nobody", "GET", g + "r-ph", headers=NOBODY)
    case("get rollout as accountable admin", "GET", g + "r-pa1", headers=SUPER)
    case("get rollout as kiosk", "GET", g + "r-pa1", headers=KIOSK)
    case("get rollout unknown", "GET", g + "nope", headers=ADMIN)
    case("get rollout inventory down", "GET", g + "r-ph", headers=ADMIN, ctl={"routes": {"GET /api/v1/hosts": {"status": 500, "body": None}}})

    ap = g + "r-pa1/approve"
    h1 = _hash(_plan(["h-0001", "h-0002"]))
    auth_cases(ap, "POST", json_body={"plan_hash": h1})
    for nm, b in {"missing": {}, "short": {"plan_hash": "ab"}, "long": {"plan_hash": "a" * 65}, "int": {"plan_hash": 5}}.items():
        case(f"approve invalid: {nm}", "POST", ap, headers=ADMIN, json_body=b)
    case("approve unknown rollout", "POST", g + "nope/approve", headers=ADMIN, json_body={"plan_hash": h1})
    case("approve as kiosk", "POST", ap, headers=KIOSK, json_body={"plan_hash": h1})
    case("approve as support", "POST", ap, headers=SUPPORT, json_body={"plan_hash": h1})
    case("approve as accountable admin", "POST", ap, headers=SUPER, json_body={"plan_hash": h1})
    case("approve as creator", "POST", ap, headers=A("admin", "u-other"), json_body={"plan_hash": h1})
    case("approve wrong hash", "POST", ap, headers=ADMIN, json_body={"plan_hash": "0" * 64})
    case("approve audit down", "POST", ap, headers=ADMIN, json_body={"plan_hash": h1}, ctl={"audit_fail": True})
    case("approve CR rollout", "POST", g + "r-pa2/approve", headers=ADMIN, json_body={"plan_hash": "0" * 64})
    case("approve ok", "POST", ap, headers=ADMIN, json_body={"plan_hash": h1}, mask=_unwait)
    case("approve again", "POST", ap, headers=ADMIN, json_body={"plan_hash": h1})
    case("pause approved", "POST", g + "r-pa1/pause", headers=ADMIN, json_body={"reason": "wait a bit"})
    case("resume paused unstarted", "POST", g + "r-pa1/resume", headers=ADMIN, json_body={"reason": "go again"}, mask=_unwait)
    case("cancel approved", "POST", g + "r-pa1/cancel", headers=ADMIN, json_body={"reason": "no more"}, mask=_unwait)
    case("reject CR rollout", "POST", g + "r-pa2/reject", headers=SUPER, json_body={"reason": "no way"})
    case("reject CR rollout reason short", "POST", g + "r-pa2/reject", headers=SUPER, json_body={"reason": "no"})
    case("reject unknown", "POST", g + "nope/reject", headers=ADMIN, json_body={"reason": "nope"})
    case("resume halted with failures", "POST", g + "r-ph/resume", headers=ADMIN, json_body={"reason": "go on"})
    case("resume unknown", "POST", g + "nope/resume", headers=ADMIN, json_body={"reason": "go on"})
    case("pause halted is 409", "POST", g + "r-ph/pause", headers=ADMIN, json_body={"reason": "go on"})
    case("resume completed", "POST", g + "r-pd/resume", headers=ADMIN, json_body={"reason": "go on"})
    case("decision as kiosk", "POST", g + "r-ph/cancel", headers=KIOSK, json_body={"reason": "go on"})
    case("decision invalid json", "POST", g + "r-ph/cancel", headers={**ADMIN, "content-type": "application/json"}, content=b"{")

    exec_sql("UPDATE posture_rollout_hosts SET active_host_id = NULL WHERE id = 'rh-0002'")
    ha = g + "r-ph/hosts/"
    auth_cases(ha + "h-0001/retry", "POST", json_body={"reason": "again"})
    case("host action as support", "POST", ha + "h-0001/retry", headers=SUPPORT, json_body={"reason": "again"})
    case("host action invalid reason", "POST", ha + "h-0001/retry", headers=ADMIN, json_body={"reason": "a"})
    case("host action unknown action", "POST", ha + "h-0001/explode", headers=ADMIN, json_body={"reason": "again"})
    case("host action unknown rollout", "POST", g + "nope/hosts/h-0001/retry", headers=ADMIN, json_body={"reason": "again"})
    case("host action host not in rollout", "POST", ha + "h-9999/retry", headers=ADMIN, json_body={"reason": "again"})
    case("host action kiosk other host", "POST", ha + "h-0002/retry", headers=KIOSK, json_body={"reason": "again"})
    case("retry done host is 409", "POST", ha + "h-0002/retry", headers=ADMIN, json_body={"reason": "again"})
    case("skip drained host is 409", "POST", ha + "h-0004/skip", headers=ADMIN, json_body={"reason": "leave it"})
    case("rollback pending host is 409", "POST", ha + "h-0003/rollback", headers=ADMIN, json_body={"reason": "undo"})
    case("host action audit down", "POST", ha + "h-0001/retry", headers=ADMIN, json_body={"reason": "again"}, ctl={"audit_fail": True})
    case("retry failed host", "POST", ha + "h-0001/retry", headers=ADMIN, json_body={"reason": "again"})
    case("skip pending host", "POST", ha + "h-0003/skip", headers=ADMIN, json_body={"reason": "leave it"})
    case("force_release skipped host", "POST", ha + "h-0003/force_release", headers=ADMIN, json_body={"reason": "free it"})
    case("force_release rolled back host", "POST", ha + "h-0004/force_release", headers=ADMIN, json_body={"reason": "free it"})
    case("rollback done host", "POST", ha + "h-0002/rollback", headers=ADMIN, json_body={"reason": "undo it"})
    case("release unstarted rollout is 409", "POST", g + "r-pp/hosts/h-0002/release", headers=ADMIN, json_body={"reason": "free it"})
    case("rollback on unstarted paused rollout", "POST", g + "r-pp/hosts/h-0002/rollback", headers=ADMIN, json_body={"reason": "undo it"})
    case("retry on completed rollout", "POST", g + "r-pd/hosts/h-0002/retry", headers=ADMIN, json_body={"reason": "again"})
    case("release rolled back host on completed rollout", "POST", g + "r-pd/hosts/h-0002/release", headers=ADMIN, json_body={"reason": "free it"})
    case("force_release cancelled host", "POST", g + "r-pc/hosts/h-0003/force_release", headers=ADMIN, json_body={"reason": "free it"})
    case("skip on cancelled rollout host", "POST", g + "r-pc/hosts/h-0003/skip", headers=ADMIN, json_body={"reason": "free it"})

    ev = g + "r-pd/evidence"
    auth_cases(ev)
    for nm, h, q in (("json", ADMIN, None), ("csv", ADMIN, {"format": "csv"}), ("xml", ADMIN, {"format": "xml"}), ("limited csv", LIMITED, {"format": "csv"}),
                     ("nobody", NOBODY, None), ("support", SUPPORT, None)):
        case(f"evidence {nm}", "GET", ev, headers=h, params=q)
    case("evidence halted csv", "GET", g + "r-ph/evidence", headers=ADMIN, params={"format": "csv"})
    case("evidence halted json", "GET", g + "r-ph/evidence", headers=ADMIN)
    case("evidence cancelled csv", "GET", g + "r-pc/evidence", headers=ADMIN, params={"format": "csv"})
    case("evidence unknown", "GET", g + "nope/evidence", headers=ADMIN)
    case("evidence legacy seed", "GET", g + "r-0001/evidence", headers=ADMIN)
    _patch_db("rollouts")


_base_case = case


def _vcase(name, *a, **kw):
    p = _base_case(name, *a, **kw)
    if _VERBOSE:
        print(f"   py={p.get('status')} {str(p.get('body'))[:160]}")
    return p


def phase_patch():
    global noise, case
    noise = _patch_noise
    case = _vcase
    known("patch: rollout waiting", "Python's engine (it ticks on the Python side only) writes `waiting` on approved rollouts; masked")
    try:
        _ops()
        _windows()
        _baselines()
        _rollouts()
    finally:
        noise = _base_noise
        case = _base_case


phase("patch", phase_patch)
