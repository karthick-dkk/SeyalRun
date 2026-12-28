# Server-policy phase (app/api/policies.py + app/policy_engine.py), exec'd into posture_diff.py's globals.
# Policies get each side's own uuid, so paths are built per side: "@pol-a" stands for the id of the
# policy named pol-a, "@asg:pol-b:g-db" for that assignment's id. The engine runs checks/applies
# against posture_stub_pol.py; before every case both sides are settled (no scheduled or running
# policy run), and the calls the engine makes on its own clock (host runs, job-run polls, the
# coverage lookups of a tick after the case's audit row) are left out of a case's compared calls.
# What the engine did is compared afterwards: the host-run requests each side sent (sorted) and the
# policy tables.
import uuid as _puuid

POL_TABLES = [
    ("posture_policies", "name"),
    ("posture_policy_versions", "created_at"),
    ("posture_policy_assignments", "created_at"),
    ("posture_policy_hosts", "host_id, version"),
    ("posture_policy_requests", "created_at"),
    ("posture_policy_runs", "created_at, host_id"),
    ("posture_policy_events", "id"),
]
POL_ENGINE = ("/api/v1/internal/posture/host-runs",)
POL_LIVE = "('scheduled','queued','awaiting_approval','running')"
ADMIN2 = A("admin", "u-admin2")

CONTENT_A = {"sshd": {"settings": {"PermitRootLogin": "no"}}, "files": [{"path": "/etc/motd", "mode": "644"}]}
CONTENT_A2 = {"sshd": {"settings": {"PermitRootLogin": "no", "MaxAuthTries": 3}}, "files": [{"path": "/etc/motd", "mode": "0644"}]}
CONTENT_B = {"sudoers": {"rules": [{"who": "%ops", "runas": "ALL", "commands": ["/usr/bin/systemctl restart nginx"]}]},
             "password": {"login_defs": {"PASS_MAX_DAYS": 90}}}
CONTENT_C = {"sshd": {"settings": {"PasswordAuthentication": "no"}}}


async def _pol_ids_one(s):
    conn = await s.db()
    try:
        out = {}
        for r in await conn.fetch("SELECT id, name FROM posture_policies"):
            out["@" + r["name"]] = r["id"]
        for r in await conn.fetch("SELECT a.id, a.group_id, p.name FROM posture_policy_assignments a JOIN posture_policies p ON p.id=a.policy_id"):
            out[f"@asg:{r['name']}:{r['group_id']}"] = r["id"]
        return out
    finally:
        await conn.close()


def _pol_path(k, path):
    ids = asyncio.run(_pol_ids_one(S[k]))
    for t in sorted(ids, key=len, reverse=True):
        path = path.replace(t, ids[t])
    return re.sub(r"@[a-z0-9:-]+", "missing-id", path)


def _pol_calls(log):
    """The case's own upstream calls: drop the engine's (host runs, job-run polls) and what a tick
    looked up after the case's last audit row."""
    out, last_audit = [], max((i for i, e in enumerate(log) if e["path"] == "/api/v1/internal/audit"), default=-1)
    for i, e in enumerate(log):
        if e["path"] in POL_ENGINE or (e["method"] == "GET" and e["path"].startswith("/api/v1/internal/job-runs/")):
            continue
        if last_audit >= 0 and i > last_audit and e["method"] == "GET" and e["path"] in ("/api/v1/hosts", "/api/v1/internal/host-group-members"):
            continue
        out.append(e)
    return out


# the shared role headers are minted once and expire after 60 s; this phase runs longer, so each case mints its own
_POL_FRESH = {id(ADMIN): lambda: A("admin", "u-admin"), id(SUPER): lambda: A("superadmin", "u-super"),
              id(LIMITED): lambda: A("user", "u-limited", real="user"), id(NOBODY): lambda: A("user", "u-nobody", real="user"),
              id(KIOSK): lambda: A("admin", "u-kiosk", kiosk="h-0001"), id(ADMIN2): lambda: A("admin", "u-admin2")}


def pcase(name, method, path, headers=None, json_body=None, content=None, params=None, mask=None, settle=True):
    if settle:
        pol_settle()
    if headers is not None and id(headers) in _POL_FRESH:
        headers = _POL_FRESH[id(headers)]()
    res = {}
    for k, s in S.items():
        s.reset()
        real = P + _pol_path(k, path)
        COVERED.add((method, real))
        r, body = s.send(method, real, headers, json_body, content, params)
        if mask:
            body = mask(body)
        res[k] = dict(status=r.status_code, ct=r.headers.get("content-type"), body=s.norm(body), calls=s.norm(_pol_calls(noise(s.log()))))
    p, q = res["py"], res["rs"]
    if q["status"] == 501 and isinstance(q["body"], dict) and str(q["body"].get("detail", "")).startswith("UNPORTED"):
        print(f"UNPORTED {name}")
        report(False, name, "Rust answered UNPORTED")
        return p
    why = [f"{f}: py={p[f]!r} rs={q[f]!r}" for f in ("status", "ct") if p[f] != q[f]]
    for f in ("body", "calls"):
        if ordered(p[f]) != ordered(q[f]):
            why.append(f"{f}:\n     py={ordered(p[f])[:2500]}\n     rs={ordered(q[f])[:2500]}")
    report(not why, name, "; ".join(why))
    return p


async def _pol_live():
    out = {}
    for k, s in S.items():
        conn = await s.db()
        try:
            out[k] = await conn.fetchval(f"SELECT count(*) FROM posture_policy_runs WHERE status IN {POL_LIVE}")
        finally:
            await conn.close()
    return out


def pol_settle(timeout=90):
    """Wait until neither side has a live policy run, three looks in a row (a finished apply
    enqueues its follow-up check in a second step)."""
    deadline, quiet = time.time() + timeout, 0
    while time.time() < deadline:
        n = asyncio.run(_pol_live())
        quiet = quiet + 1 if not any(n.values()) else 0
        if quiet >= 3:
            return True
        time.sleep(0.7)
    report(False, "pol: engine settles", f"live runs: {n}")
    return False


def _pol_hostruns():
    out = {}
    for k, s in S.items():
        rows = []
        for e in s.log():
            if e["method"] == "POST" and e["path"] in POL_ENGINE:
                b = dict(e.get("body") or {})
                b["token"] = "pol-<run>"
                b["svc"], b["caller"] = e.get("svc"), e.get("caller")
                rows.append(json.dumps(b, sort_keys=True))
        out[k] = sorted(UUID.sub("<ID>", r) for r in rows)
    return out


async def _pol_runs():
    out = {}
    for k, s in S.items():
        conn = await s.db()
        try:
            out[k] = [tuple(r) for r in await conn.fetch("SELECT kind, \"trigger\", host_id, status, error FROM posture_policy_runs ORDER BY created_at")]
        finally:
            await conn.close()
    return out


def pol_engine_step(name, method, path, headers=None, json_body=None, want=1):
    """A case that starts runs, then: settle, compare the host runs each side dispatched (at least `want`)."""
    pcase(name, method, path, headers, json_body)
    pol_settle()
    hr = _pol_hostruns()
    report(hr["py"] == hr["rs"] and len(hr["py"]) >= want, f"pol engine after {name}: host runs ({len(hr['py'])})",
           f"\n     py={hr['py'][:6]}\n     rs={hr['rs'][:6]}\n     runs={asyncio.run(_pol_runs())}")


def _pol_pending(rid, pname, requested_by="u-other", accountable=("u-other",), hosts=("h-0002",), kind="apply"):
    exec_sql("INSERT INTO posture_policy_requests (id,policy_id,version,content_hash,kind,host_ids,status,reason,requested_by,"
             "requested_by_name,accountable_ids,approved_by,approved_by_name,approved_at,decided_reason,created_at,finished_at) "
             "SELECT $1, p.id, p.current_version, v.content_hash, $2, $3::text::json, 'pending_approval', 'please', $4, $4, $5::text::json, "
             "NULL, '', NULL, '', now(), NULL FROM posture_policies p JOIN posture_policy_versions v ON v.policy_id=p.id AND "
             "v.version=p.current_version WHERE p.name=$6",
             rid, kind, json.dumps(list(hosts)), requested_by, json.dumps(list(accountable)), pname)


def phase_pol():
    for s in S.values():
        s.reset()
    pol_settle()
    auth_cases(P + "/policies")
    auth_cases(P + "/policies", "POST", json_body={"name": "x", "content": {}})

    # schema / validate
    pcase("pol schema", "GET", "/policies/schema", ADMIN)
    pcase("pol schema limited", "GET", "/policies/schema", LIMITED)
    pcase("pol validate", "POST", "/policies/validate", ADMIN, {"content": CONTENT_A})
    pcase("pol validate bad section", "POST", "/policies/validate", ADMIN, {"content": {"nope": 1}})
    pcase("pol validate bad file", "POST", "/policies/validate", ADMIN, {"content": {"files": [{"path": "/tmp/x"}]}})
    pcase("pol validate not a dict", "POST", "/policies/validate", ADMIN, {"content": []})
    pcase("pol validate missing", "POST", "/policies/validate", ADMIN, {})
    pcase("pol validate limited", "POST", "/policies/validate", LIMITED, {"content": CONTENT_A})
    pcase("pol validate bad json", "POST", "/policies/validate", {**ADMIN, "Content-Type": "application/json"}, content=b"{nope")

    # create
    pcase("pol list empty", "GET", "/policies", ADMIN)
    pcase("pol create a", "POST", "/policies", ADMIN, {"name": " pol-a ", "description": "ssh baseline", "content": CONTENT_A, "note": "first"})
    pcase("pol create b", "POST", "/policies", SUPER, {"name": "pol-b", "drift_action": "report", "content": CONTENT_B})
    pcase("pol create c", "POST", "/policies", ADMIN, {"name": "pol-c", "content": CONTENT_C})
    pcase("pol create kiosk", "POST", "/policies", KIOSK, {"name": "pol-k", "content": CONTENT_C})
    pcase("pol create limited", "POST", "/policies", LIMITED, {"name": "pol-k", "content": CONTENT_C})
    pcase("pol create invalid fields", "POST", "/policies", ADMIN, {"name": "", "drift_action": "maybe", "content": "x", "note": 5})
    pcase("pol create bad content", "POST", "/policies", ADMIN, {"name": "pol-x", "content": {"nope": 1}})
    pcase("pol create duplicate name", "POST", "/policies", ADMIN, {"name": "pol-c", "content": CONTENT_C})
    compare_db("pol create", POL_TABLES)

    # read
    pcase("pol list", "GET", "/policies", ADMIN)
    pcase("pol get a", "GET", "/policies/@pol-a", ADMIN)
    pcase("pol get unknown", "GET", "/policies/nope", ADMIN)
    pcase("pol version 1", "GET", "/policies/@pol-a/versions/1", ADMIN)
    pcase("pol version 9", "GET", "/policies/@pol-a/versions/9", ADMIN)
    pcase("pol version abc", "GET", "/policies/@pol-a/versions/abc", ADMIN)
    pcase("pol version unknown policy", "GET", "/policies/nope/versions/1", LIMITED)

    # edit
    pcase("pol edit stale", "PUT", "/policies/@pol-a", ADMIN, {"name": "pol-a", "content": CONTENT_A, "expect_version": 3})
    pcase("pol edit missing expect", "PUT", "/policies/@pol-a", ADMIN, {"name": "pol-a", "content": CONTENT_A})
    pcase("pol edit expect 0", "PUT", "/policies/@pol-a", ADMIN, {"name": "pol-a", "content": CONTENT_A, "expect_version": 0})
    pcase("pol edit description only", "PUT", "/policies/@pol-a", SUPER, {"name": "pol-a", "description": "ssh v1", "content": CONTENT_A, "expect_version": 1})
    pcase("pol edit rename clash", "PUT", "/policies/@pol-a", ADMIN, {"name": "pol-c", "content": CONTENT_A, "expect_version": 1})
    pcase("pol edit new version", "PUT", "/policies/@pol-a", ADMIN,
          {"name": "pol-a", "description": "ssh v2", "drift_action": "auto_fix", "content": CONTENT_A2, "note": "max tries", "expect_version": 1})
    pcase("pol edit unknown", "PUT", "/policies/nope", ADMIN, {"name": "pol-a", "content": CONTENT_A, "expect_version": 1})
    pcase("pol edit limited", "PUT", "/policies/@pol-a", LIMITED, {"name": "pol-a", "content": CONTENT_A, "expect_version": 1})
    pcase("pol version 2", "GET", "/policies/@pol-a/versions/2", LIMITED)
    compare_db("pol edit", POL_TABLES)

    # assignments
    pcase("pol assign a g-web", "POST", "/policies/@pol-a/assignments", ADMIN, {"group_id": "g-web"})
    pcase("pol assign a g-web again", "POST", "/policies/@pol-a/assignments", ADMIN, {"group_id": "g-web"})
    pcase("pol assign c g-all clash", "POST", "/policies/@pol-c/assignments", ADMIN, {"group_id": "g-all"})
    pcase("pol assign b g-db", "POST", "/policies/@pol-b/assignments", SUPER, {"group_id": "g-db"})
    pcase("pol assign invalid", "POST", "/policies/@pol-b/assignments", ADMIN, {"group_id": ""})
    pcase("pol assign unknown policy", "POST", "/policies/nope/assignments", ADMIN, {"group_id": "g-db"})
    pcase("pol assign kiosk", "POST", "/policies/@pol-b/assignments", KIOSK, {"group_id": "g-db"})
    compare_db("pol assign", POL_TABLES)

    # compliance, before any check
    pcase("pol hosts a", "GET", "/policies/@pol-a/hosts", ADMIN)
    pcase("pol hosts b limited", "GET", "/policies/@pol-b/hosts", LIMITED)
    pcase("pol hosts b nobody", "GET", "/policies/@pol-b/hosts", NOBODY)
    pcase("pol host a h-0001", "GET", "/policies/@pol-a/hosts/h-0001", ADMIN)
    pcase("pol host a h-0009", "GET", "/policies/@pol-a/hosts/h-0009", ADMIN)
    pcase("pol host a h-0003 nobody", "GET", "/policies/@pol-a/hosts/h-0003", NOBODY)
    pcase("pol host policies h-0001", "GET", "/hosts/h-0001/policies", ADMIN)
    pcase("pol host policies h-0002 limited", "GET", "/hosts/h-0002/policies", LIMITED)
    pcase("pol host policies h-0009", "GET", "/hosts/h-0009/policies", ADMIN)

    # checks; a is auto_fix: the drift on h-0001 asks for a fix, the apply runs, the follow-up check drifts again (no second fix)
    pcase("pol check c not covered", "POST", "/policies/@pol-c/check", ADMIN)
    pcase("pol check kiosk", "POST", "/policies/@pol-a/check", KIOSK)
    pcase("pol check unknown", "POST", "/policies/nope/check", ADMIN)
    pol_engine_step("pol check a", "POST", "/policies/@pol-a/check", ADMIN)
    compare_db("pol after check a", POL_TABLES)
    pcase("pol host b h-0001 not covered", "POST", "/policies/@pol-b/hosts/h-0001/check", ADMIN)
    pcase("pol host check limited", "POST", "/policies/@pol-b/hosts/h-0002/check", LIMITED)
    pol_engine_step("pol host check b h-0002", "POST", "/policies/@pol-b/hosts/h-0002/check", ADMIN)
    pcase("pol hosts a after", "GET", "/policies/@pol-a/hosts", ADMIN)
    pcase("pol host a h-0001 after", "GET", "/policies/@pol-a/hosts/h-0001", ADMIN)
    pcase("pol host b h-0002 after", "GET", "/policies/@pol-b/hosts/h-0002", LIMITED)
    pcase("pol host policies h-0001 after", "GET", "/hosts/h-0001/policies", ADMIN)
    pcase("pol list after", "GET", "/policies", LIMITED)
    pcase("pol get a after", "GET", "/policies/@pol-a", ADMIN)
    pcase("pol get b nobody", "GET", "/policies/@pol-b", NOBODY)

    # apply / fix
    pcase("pol apply short reason", "POST", "/policies/@pol-b/apply", ADMIN, {"reason": "x"})
    pcase("pol apply not covered", "POST", "/policies/@pol-b/apply", ADMIN, {"reason": "roll out", "host_ids": ["h-0003", "h-0001"]})
    pcase("pol apply c none covered", "POST", "/policies/@pol-c/apply", ADMIN, {"reason": "roll out"})
    pcase("pol apply kiosk", "POST", "/policies/@pol-b/apply", KIOSK, {"reason": "roll out"})
    pol_engine_step("pol apply b", "POST", "/policies/@pol-b/apply", ADMIN, {"reason": "roll out b", "host_ids": ["h-0002", "h-0002"]})
    pcase("pol fix not covered", "POST", "/policies/@pol-a/hosts/h-0002/fix", ADMIN, {"reason": "fix it"})
    pcase("pol fix limited", "POST", "/policies/@pol-a/hosts/h-0001/fix", LIMITED, {"reason": "fix it"})
    pcase("pol fix missing reason", "POST", "/policies/@pol-a/hosts/h-0001/fix", ADMIN, {})
    pol_engine_step("pol fix a h-0001", "POST", "/policies/@pol-a/hosts/h-0001/fix", ADMIN2, {"reason": "fix it now"})
    compare_db("pol after apply", POL_TABLES)

    # approvals: requests waiting for a second admin are written straight in (the API approves admins' own at once)
    r1, r2, r3, r4 = (str(_puuid.uuid4()) for _ in range(4))
    _pol_pending(r1, "pol-b")
    _pol_pending(r2, "pol-b", requested_by="u-kiosk", accountable=("u-kiosk",))
    _pol_pending(r3, "pol-b", hosts=("h-0003",))
    pcase("pol apply busy", "POST", "/policies/@pol-b/apply", ADMIN, {"reason": "roll out again"})
    pcase("pol requests", "GET", "/policy-requests", ADMIN)
    pcase("pol requests limited", "GET", "/policy-requests", LIMITED, params={"status": "pending_approval", "limit": 2})
    pcase("pol requests bad query", "GET", "/policy-requests", ADMIN, params={"status": "x" * 30, "limit": 0})
    pcase("pol requests status", "GET", "/policy-requests", ADMIN2, params={"status": "done"})
    pcase("pol approve barred", "POST", f"/policy-requests/{r1}/approve", SUPER, {"content_hash": "0" * 64})
    pcase("pol approve short hash", "POST", f"/policy-requests/{r1}/approve", ADMIN2, {"content_hash": "0"})
    pcase("pol approve wrong hash", "POST", f"/policy-requests/{r1}/approve", ADMIN2, {"content_hash": "0" * 64})
    pcase("pol approve unknown", "POST", f"/policy-requests/{_puuid.uuid4()}/approve", ADMIN2, {"content_hash": "0" * 64})
    pcase("pol approve limited", "POST", f"/policy-requests/{r1}/approve", LIMITED, {"content_hash": "0" * 64})
    hb = pcase("pol get b for hash", "GET", "/policies/@pol-b", ADMIN2)
    h = (hb.get("body") or {}).get("content_hash", "0" * 64) if isinstance(hb.get("body"), dict) else "0" * 64
    pol_engine_step("pol approve r1", "POST", f"/policy-requests/{r1}/approve", ADMIN2, {"content_hash": h})
    pcase("pol approve r1 again", "POST", f"/policy-requests/{r1}/approve", ADMIN2, {"content_hash": h})
    pcase("pol reject short", "POST", f"/policy-requests/{r3}/reject", ADMIN, {"reason": "no"})
    pcase("pol reject kiosk", "POST", f"/policy-requests/{r3}/reject", KIOSK, {"reason": "not now"})
    pcase("pol reject r3", "POST", f"/policy-requests/{r3}/reject", ADMIN, {"reason": "not now"})
    pcase("pol reject r3 again", "POST", f"/policy-requests/{r3}/reject", ADMIN, {"reason": "not now"})
    pcase("pol cancel kiosk others", "POST", f"/policy-requests/{r1}/cancel", KIOSK, {"reason": "mine?"})
    pcase("pol cancel kiosk own", "POST", f"/policy-requests/{r2}/cancel", KIOSK, {"reason": "changed my mind"})
    _pol_pending(r4, "pol-b")
    pcase("pol cancel limited", "POST", f"/policy-requests/{r4}/cancel", LIMITED, {"reason": "changed my mind"})
    pcase("pol cancel unknown", "POST", f"/policy-requests/{_puuid.uuid4()}/cancel", ADMIN, {"reason": "changed my mind"})
    pcase("pol cancel r4", "POST", f"/policy-requests/{r4}/cancel", ADMIN, {"reason": "changed my mind"})
    # a new version supersedes what waits for approval
    r5 = str(_puuid.uuid4())
    _pol_pending(r5, "pol-b")
    pcase("pol edit b supersedes", "PUT", "/policies/@pol-b", SUPER, {"name": "pol-b", "content": CONTENT_B, "drift_action": "auto_fix", "expect_version": 1})
    pcase("pol requests after", "GET", "/policy-requests", ADMIN)
    compare_db("pol approvals", POL_TABLES)

    # unassign / delete
    pcase("pol delete a assigned", "DELETE", "/policies/@pol-a", ADMIN)
    pcase("pol unassign unknown", "DELETE", "/policies/@pol-b/assignments/nope", ADMIN)
    pcase("pol unassign wrong policy", "DELETE", "/policies/@pol-a/assignments/@asg:pol-b:g-db", ADMIN)
    pcase("pol unassign kiosk", "DELETE", "/policies/@pol-b/assignments/@asg:pol-b:g-db", KIOSK)
    pcase("pol unassign b", "DELETE", "/policies/@pol-b/assignments/@asg:pol-b:g-db", ADMIN)
    pcase("pol hosts b after unassign", "GET", "/policies/@pol-b/hosts", ADMIN)
    pcase("pol delete b", "DELETE", "/policies/@pol-b", ADMIN)
    pcase("pol delete c kiosk", "DELETE", "/policies/@pol-c", KIOSK)
    pcase("pol delete c", "DELETE", "/policies/@pol-c", ADMIN)
    pcase("pol delete unknown", "DELETE", "/policies/nope", ADMIN)
    for s in S.values():
        s.reset()
        s.ctl(audit_fail=True)
    res = {}
    for k, s in S.items():
        r, b = s.send("POST", P + "/policies", A("admin", "u-admin"), {"name": "pol-d", "content": CONTENT_C})
        res[k] = (r.status_code, ordered(s.norm(b)))
        s.reset()
    report(res["py"] == res["rs"], "pol create with the audit log down", f"py={res['py']} rs={res['rs']}")
    pcase("pol list end", "GET", "/policies", ADMIN)
    compare_db("pol end", POL_TABLES)


phase("pol", phase_pol)
