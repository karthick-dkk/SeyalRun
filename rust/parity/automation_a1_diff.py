"""Python vs Rust automation-service, part a1: the user-facing routes and the runner behind them.

  projects / job-templates (incl. import-playbook validation and /run) / schedules CRUD,
  job-runs list / get / cancel / rerun / approve / reject, /health, /metrics, /internal/plugins,
  and - through /run - the runner end to end with the real bash_script (run_local) and chain
  executors: status transitions, exit codes, output cap, retries, timeouts, audit rows,
  completion notifications, group alerts, Redis log / notification messages.

Runs INSIDE the Python stub container, started by rust/parity/run_automation_a1.sh. The same
scenario runs against each side (own database, own stub; one side after the other). For every
request the transcript keeps:
  * status, content-type, allow header and the body text (ids / timestamps normalised);
  * every row the request (and the runs it started, once they settled) inserted, changed or
    deleted in za_projects, za_job_templates, za_schedules, za_job_runs, za_notifications,
    za_notification_preferences - JSON columns as stored text;
  * what was sent upstream (check-production, roles, audit, dispatch-alert; integration-state is
    left out: it is cached for 30 s on both sides, so which request pays for it is timing);
  * the Redis messages on job:*:log and notifications:*.
Cases named "KNOWN:" are listed but not counted. Last line: "FAILS: n".

env: PY_URL RS_URL STUB_PY STUB_RS DB_PY DB_RS REDIS_URL, *_PRIV keys (GATEWAY ZABBIX INVENTORY ROGUE),
SERVICE_JWT_SECRET, DB_*; A1_ONLY=substring keeps only matching cases in the comparison.
"""
import asyncio
import json
import os
import sys
import re
import time

import asyncpg
import httpx
import jwt
import redis as redis_sync

import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
from libs.servicetoken.reader import read_audience
from libs.servicetoken.signed import AUTOMATION_INTERNAL_AUDIENCE, mint_signed

SECRET = os.environ["SERVICE_JWT_SECRET"]
SVC = "automation-service"
ONLY = os.environ.get("A1_ONLY", "")
SIDES = {
    "py": dict(url=os.environ["PY_URL"], stub=os.environ["STUB_PY"], db=os.environ["DB_PY"]),
    "rs": dict(url=os.environ["RS_URL"], stub=os.environ["STUB_RS"], db=os.environ["DB_RS"]),
}
TABLES = ["za_projects", "za_job_templates", "za_schedules", "za_job_runs", "za_notifications"]
V = "/api/v1"


def tok(aud=SVC, secret=None, exp=60):
    now = int(time.time())
    return jwt.encode({"iss": "api-gateway", "aud": aud, "iat": now, "exp": now + exp}, secret or SECRET, algorithm="HS256")


def H(user=None, role="admin", real=None, name=None, svc=True, caller=None, **extra):
    """Headers: service token, a gateway-signed identity (role = X-User-Role, real = X-User-Real-Role)."""
    h = {}
    if svc is True:
        h["X-Service-Token"] = tok()
    elif svc:
        h["X-Service-Token"] = svc
    if user is not None:
        idh = {"X-User-Id": user, "X-User-Role": role, "X-User-Real-Role": real if real is not None else role}
        if name:
            idh["X-User-Name"] = name
        h.update(gateway_identity_header(SVC, idh, os.environ["GATEWAY_PRIV"]))
    if caller:
        iss, env = caller
        h["X-Caller-Token"] = mint_signed(iss, read_audience(SVC), os.environ[f"{env}_PRIV"], ttl_seconds=60)
    h.update(extra)
    return h


ADMIN = lambda: H("admin-1", "admin", name="Ada")          # noqa: E731
ADMIN2 = lambda: H("admin-2", "admin", name="Bob")         # noqa: E731
SUPER = lambda: H("admin-9", "superadmin")                 # noqa: E731
AUTO = lambda: H("user-auto", "automation")                # noqa: E731
OPER = lambda: H("user-1", "operator")                     # noqa: E731
VOUCHED = lambda: H("user-2", "admin", real="support")     # noqa: E731  gateway-vouched write, not a real admin

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TS = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(\+00:00|Z|\+00)")
SEEDED_TS = "2026-01-02T03:04:05.123456+00:00"
TMPFILE = re.compile(r"/tmp/tmp[A-Za-z0-9_]+\.sh|/tmp/\.tmp[A-Za-z0-9_]+(\.sh)?")
LIVE = ("pending", "running")
T0 = time.time()


class Norm:
    def __init__(self):
        self.ids = {}

    def __call__(self, v):
        if not isinstance(v, str):
            return v
        v = UUID.sub(lambda m: self.ids.setdefault(m.group(0), f"<ID{len(self.ids)+1}>"), v)
        v = TS.sub(lambda m: m.group(0) if m.group(0) == SEEDED_TS else "<TS>", v)
        return TMPFILE.sub("<TMP>", v)


class Phase:
    def __init__(self, side):
        self.side, self.cfg = side, SIDES[side]
        self.url, self.stub = self.cfg["url"], self.cfg["stub"]
        self.norm = Norm()
        self.out = {}
        self.stuck = set()
        self.client = httpx.Client(timeout=60)
        self.loop = asyncio.new_event_loop()
        self.conn = self.loop.run_until_complete(asyncpg.connect(
            host=os.environ["DB_HOST"], port=int(os.environ.get("DB_PORT", "5432")), user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"], database=self.cfg["db"]))
        self.x("SET TIME ZONE 'UTC'")
        self.r = redis_sync.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
        self.ps = self.r.pubsub(ignore_subscribe_messages=True)
        self.ps.psubscribe("job:*", "notifications:*")
        self.ps.get_message(timeout=1)
        self.last = None

    def q(self, sql, *a):
        return self.loop.run_until_complete(self.conn.fetch(sql, *a))

    def x(self, sql, *a):
        return self.loop.run_until_complete(self.conn.execute(sql, *a))

    def snap(self):
        s = {}
        for t in TABLES:
            for r in self.q(f"SELECT id, row_to_json(t)::text AS j FROM {t} t"):
                s[(t, r["id"])] = r["j"]
        for r in self.q("SELECT user_id, row_to_json(t)::text AS j FROM za_notification_preferences t"):
            s[("za_notification_preferences", r["user_id"])] = r["j"]
        return s

    def settle(self, secs=40):
        """Wait until no run is pending/running and the finish hooks (audit, notification) had time."""
        end = time.time() + secs
        seen_live = False
        while time.time() < end:
            n = self.q("SELECT count(*) AS c FROM za_job_runs WHERE status = ANY($1::text[]) AND id NOT LIKE 'seed-%' "
                       "AND id <> ALL($2::text[])", list(LIVE), sorted(self.stuck))[0]["c"]
            if n == 0:
                break
            seen_live = True
            time.sleep(0.2)
        else:
            stuck = self.q("SELECT id, job_template_id, status FROM za_job_runs WHERE status = ANY($1::text[]) AND id NOT LIKE 'seed-%'", list(LIVE))
            print(f"   settle gave up after {secs}s: {[tuple(r) for r in stuck]}", file=sys.stderr, flush=True)
            # A run nothing will ever finish (e.g. no executor for its action) is waited for once only;
            # its row is still compared, so both sides must leave it the same way.
            self.stuck |= {r["id"] for r in stuck}
        time.sleep(0.9 if seen_live else 0.15)
        return seen_live

    def drain(self, keep=True):
        """keep=False: what came between two cases. Both sides share one Redis, so it may be the other side's
        (its @hourly schedule at the full hour), and must not take a number in norm."""
        msgs = []
        while True:
            m = self.ps.get_message(timeout=0.15)
            if m is None:
                break
            if keep:
                msgs.append({"channel": self.norm(m["channel"]), "data": self.norm(m["data"])})
        return msgs

    def key(self, name):
        n, i = name, 2
        while name in self.out:
            name, i = f"{n}#{i}", i + 1
        return name

    def R(self, name, method, path, headers=None, body=None, content=None, ctype=None, wait=True):
        """One request; returns the parsed JSON answer (or None)."""
        print(f"{time.time() - T0:7.1f} [{self.side}] {name}", file=sys.stderr, flush=True)  # progress: shows where a hang is
        self.client.delete(self.stub + "/_log")
        self.drain(keep=False)
        before = self.snap()
        hdrs = dict(headers or {})
        hdrs.setdefault("Connection", "close")
        if body is not None:
            content = json.dumps(body).encode()
            hdrs.setdefault("content-type", ctype or "application/json")
        elif ctype:
            hdrs["content-type"] = ctype
        try:
            r = self.client.request(method, self.url + path, headers=hdrs, content=content)
            status, text, ct, allow = r.status_code, r.text, r.headers.get("content-type"), r.headers.get("allow")
        except httpx.HTTPError as e:
            status, text, ct, allow = f"EXC {type(e).__name__}", "", None, None
        print(f"{time.time() - T0:7.1f}    .req", file=sys.stderr, flush=True)
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        entry = {"status": status, "ctype": ct, "body": self.norm(text)}
        if allow:
            entry["allow"] = allow
        if wait:
            self.settle()
        print(f"{time.time() - T0:7.1f}    .settle", file=sys.stderr, flush=True)
        after = self.snap()
        rows = {}
        def order(k):  # ids are random: rows the answer does not name are ordered by time, then content
            row = json.loads(after.get(k) or before.get(k))
            when = str(row.get("started_at") or row.get("created_at") or "")
            return (k[0], text.find(k[1]) if k[1] in text else 10**9, when, UUID.sub("", json.dumps(row, sort_keys=True)))
        for k in sorted(set(before) | set(after), key=order):
            a, b = before.get(k), after.get(k)
            if a == b:
                continue
            label = f"{k[0]}:{self.norm(k[1])}"
            if a is None:
                rows[label] = {"new": json.loads(self.norm(b))}
            elif b is None:
                rows[label] = "deleted"
            else:
                ja, jb = json.loads(self.norm(a)), json.loads(self.norm(b))
                raw_a, raw_b = json.loads(a), json.loads(b)
                rows[label] = {"changed": {c: jb[c] for c in jb if raw_a.get(c) != raw_b.get(c)}}
        if rows and wait:
            entry["rows"] = rows
        # (a run left moving: its ids are registered above, its state is compared by later cases)
        print(f"{time.time() - T0:7.1f}    .snap", file=sys.stderr, flush=True)
        ups = []
        for e in self.client.get(self.stub + "/_log").json():
            if e["path"].endswith("/integration-state"):
                continue
            ups.append({k: self.norm(v) for k, v in e.items()})
        if ups and wait:
            entry["upstream"] = ups
        print(f"{time.time() - T0:7.1f}    .log", file=sys.stderr, flush=True)
        msgs = self.drain()
        if msgs and wait:
            entry["redis"] = msgs
        self.out[self.key(name)] = entry
        self.last = parsed
        return parsed

    # ------------------------------------------------------------------ seed

    def seed(self):
        x = self.x
        x("INSERT INTO za_projects (id, name, description, source_type, git_url, git_branch, created_at, updated_at) "
          "VALUES ('prj-a1','a1','', 'local','','main','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00')")

        def tpl(tid, name, action, enabled=True, requires_approval=False, default_params=None, allowed=None,
                script="", hosts=None, cred=None, created_by="ed-1", editors=None, timeout=None, retry=0, delay=1,
                approver=None, chain=None, survey=None, created="2026-01-01T00:00:00+00:00", quick=False, subject=None):
            x("INSERT INTO za_job_templates (id, project_id, name, description, action_type, playbook_path, script_content, "
              "target_scope, target_host_ids, survey_schema, default_params, allowed_param_keys, quick_action, enabled, "
              "created_by, editor_ids, timeout_seconds, retry_count, retry_delay_seconds, max_parallel, requires_approval, "
              "approver_role, chain_steps, created_at, updated_at, credential_id, subject_credential_id) "
              "VALUES ($1,'prj-a1',$2,'', $3, '', $4, 'hosts', $5::json, $6::json, $7::json, $8::json, $9, $10, $11, $12::json, "
              "$13, $14, $15, 1, $16, $17, $18::json, $19::text::timestamptz, $20::text::timestamptz, $21, $22)",
              tid, name, action, script, json.dumps(hosts or []), json.dumps(survey or {}), json.dumps(default_params or {}),
              json.dumps(allowed or []), quick, enabled, created_by, None if editors is None else json.dumps(editors),
              timeout, retry, delay, requires_approval, approver, json.dumps(chain or []), created, SEEDED_TS, cred, subject)

        L = {"run_local": True}
        tpl("t-ok", "Local ok", "bash_script", default_params=L, script="echo one\necho two >&2\necho three", quick=True,
            created="2026-01-01T00:00:01+00:00")
        tpl("t-fail", "Local fail", "bash_script", default_params=L, script="echo before\nexit 3", created="2026-01-01T00:00:02+00:00")
        # H-3 (a): what a script on the service host can see of the service's secrets
        tpl("t-h3env", "Env probe", "bash_script", default_params=L, created="2026-01-01T00:00:50+00:00", script=(
            "echo \"secrets in env: $(env | grep -c -E 'SECRET|PASSWORD|SIGNING|PEPPER|^DB_|^REDIS_|^VAULT_')\"\n"
            "if cat /proc/$PPID/environ >/dev/null 2>&1; then echo 'service environ: readable'; else echo 'service environ: denied'; fi\n"
            "echo \"path set: ${PATH:+yes}\"\n"))
        tpl("t-h2", "Authz ok", "bash_script", default_params=L, script="echo h2", created="2026-01-01T00:00:51+00:00")
        tpl("t-many", "Many lines", "bash_script", default_params=L, script="for i in $(seq 1 12); do echo line $i; done",
            created="2026-01-01T00:00:03+00:00")
        tpl("t-retry", "Retry", "bash_script", default_params=L, script="echo try\nexit 2", retry=2, delay=1,
            created="2026-01-01T00:00:04+00:00")
        tpl("t-slow", "Slow", "bash_script", default_params=L, script="echo start\nsleep 30\necho never", timeout=2,
            created="2026-01-01T00:00:05+00:00")
        tpl("t-slow-cap", "Slow cap", "bash_script", default_params=L, script="echo start\nsleep 30", timeout=99,
            created="2026-01-01T00:00:06+00:00")
        tpl("t-ans", "Playbook", "ansible_playbook", allowed=["msg", "opts"], created="2026-01-01T00:00:30+00:00")
        tpl("t-args", "Args", "bash_script", default_params={**L, "who": "dflt"}, allowed=["who", "extra"],
            script='echo "args: $# [$1] [$2]"',
            survey={"fields": [{"name": "who", "prompt": "Who?", "validation": "[a-z ']+"},
                               {"name": "env", "type": "dropdown", "options": ["dev", "prod"], "default": "dev"},
                               {"nameless": 1}, "junk"]}, created="2026-01-01T00:00:07+00:00")
        tpl("t-appr", "Needs approval", "bash_script", default_params=L, script="echo approved-run", requires_approval=True,
            created="2026-01-01T00:00:08+00:00")
        tpl("t-appr-super", "Needs superadmin", "bash_script", default_params=L, script="echo s", requires_approval=True,
            approver="superadmin", created="2026-01-01T00:00:09+00:00")
        tpl("t-prod", "Prod host", "bash_script", default_params=L, script="echo prod", hosts=["prod-1"],
            created="2026-01-01T00:00:10+00:00")
        tpl("t-off", "Disabled", "bash_script", default_params=L, script="echo off", enabled=False,
            created="2026-01-01T00:00:11+00:00")
        tpl("t-nohost", "No hosts remote", "bash_script", script="echo remote", created="2026-01-01T00:00:12+00:00")
        tpl("t-empty", "Empty script", "bash_script", default_params=L, script="", created="2026-01-01T00:00:13+00:00")
        tpl("t-unknown", "Unknown action", "no_such_executor", created="2026-01-01T00:00:14+00:00")
        tpl("t-acct", "Acct", "disable_account", subject="subj-1", created="2026-01-01T00:00:15+00:00")
        st = lambda t, c=False: {"template_id": t, "continue_on_failure": c}  # noqa: E731
        tpl("t-chain", "Chain ok", "chain", chain=[st("t-ok"), st("t-many")], created="2026-01-01T00:00:16+00:00")
        tpl("t-chain-stop", "Chain stop", "chain", chain=[st("t-fail"), st("t-ok")], created="2026-01-01T00:00:17+00:00")
        tpl("t-chain-cont", "Chain continue", "chain",
            chain=[st("t-fail", True), st("t-missing", True), st("t-off", True), st("t-chain", True), st("t-unknown", True), st("t-ok")],
            created="2026-01-01T00:00:18+00:00")
        tpl("t-chain-appr", "Chain with approval step", "chain", chain=[st("t-ok"), st("t-appr")],
            created="2026-01-01T00:00:19+00:00")
        tpl("t-chain-prod", "Chain with prod step", "chain", chain=[st("t-prod")], created="2026-01-01T00:00:20+00:00")
        tpl("t-chain-empty", "Chain empty", "chain", created="2026-01-01T00:00:21+00:00")
        tpl("t-edit", "Editable", "bash_script", default_params={"a": 1}, script="echo e", editors=["ed-1"],
            created="2026-01-01T00:00:22+00:00")
        tpl("t-del", "Deletable", "bash_script", script="echo d", created="2026-01-01T00:00:23+00:00")
        # gate/action: templates whose own hosts differ from what a run is requested for
        tpl("t-gate", "Gated remote", "bash_script", script="echo gated", hosts=["tpl-h1"], requires_approval=True,
            cred="cred-1", created="2026-01-01T00:00:40+00:00")
        # second review round: credentials a run uses without the caller choosing them, chains, ansible_* variables
        tpl("t-pin", "Pinned credential", "bash_script", default_params=L, script="echo pin", hosts=["h1"], cred="c-deny-9",
            created="2026-01-01T00:00:52+00:00")
        tpl("t-sudo", "Sudo credential", "bash_script", default_params={**L, "sudo_credential_id": "c-deny-2"}, script="echo sudo",
            hosts=["h1"], created="2026-01-01T00:00:53+00:00")
        tpl("t-denyhost", "Host nobody is granted", "bash_script", default_params=L, script="echo deny", hosts=["deny-1"],
            created="2026-01-01T00:00:54+00:00")
        # third round: remote templates (no run_local, so the controller rule does not answer first)
        tpl("t-r3-deny", "Remote on a host nobody is granted", "bash_script", script="echo r3", hosts=["deny-1"], created="2026-01-01T00:00:58+00:00")
        tpl("t-r3-ok", "Remote on a granted host", "bash_script", script="echo r3", hosts=["h1"], created="2026-01-01T00:00:59+00:00")
        tpl("t-r3-pin", "Remote with a credential nobody is granted", "bash_script", script="echo r3", hosts=["h1"], cred="c-deny-9",
            created="2026-01-01T00:01:00+00:00")
        tpl("t-chain-pin", "Chain with a pinned credential", "chain", chain=[st("t-ok"), st("t-pin")], created="2026-01-01T00:00:55+00:00")
        tpl("t-chain-deny", "Chain reaching another host", "chain", chain=[st("t-denyhost", True)], created="2026-01-01T00:00:56+00:00")
        tpl("t-ans-res", "Playbook letting ansible_port through", "ansible_playbook", allowed=["ansible_port", "msg"],
            created="2026-01-01T00:00:57+00:00")
        tpl("t-gate-prod", "Gated prod remote", "bash_script", script="echo gated", hosts=["prod-5"], cred="cred-1",
            created="2026-01-01T00:00:41+00:00")

        def run(rid, tid, status, params, triggered="user:user-1", lines=None, exit_code=None,
                started="2026-01-03T00:00:00+00:00", ended=None, parent=None):
            x("INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, host_results, "
              "exit_code, started_at, ended_at, parent_run_id) VALUES ($1,$2,$3,$4,$5::json,$6::json,'{}'::json,$7,"
              "$8::text::timestamptz,$9::text::timestamptz,$10)",
              rid, tid, triggered, status, json.dumps(params), json.dumps(lines or []), exit_code, started, ended, parent)

        run("seed-done", "t-ok", "success", {"run_local": True, "_run_id": "seed-done", "_approved_by": "x",
                                             "_approval_waived": {"approval": "not_required"}},
            lines=["one"], exit_code=0, ended="2026-01-03T00:00:02+00:00", started="2026-01-03T00:00:01+00:00")
        run("seed-failed", "t-fail", "failed", {"run_local": True, "_accountable_user_ids": ["cfg-1"]}, triggered="schedule:s1",
            lines=["before"], exit_code=3, started="2026-01-03T00:00:02+00:00")
        run("seed-child", "t-ok", "success", {}, parent="seed-done", started="2026-01-03T00:00:03+00:00")
        run("seed-rejected", "t-ok", "rejected", {}, started="2026-01-03T00:00:04+00:00")
        run("seed-cancelled", "t-ok", "cancelled", {}, started="2026-01-03T00:00:05+00:00")
        run("seed-off", "t-off", "failed", {}, started="2026-01-03T00:00:06+00:00")
        run("seed-hook", "t-ok", "failed", {"_hook_template": SEEDED_TS}, started="2026-01-03T00:00:07+00:00")
        run("seed-pa-nover", "t-appr", "pending_approval", {"run_local": True, "_stall_notified": True}, started="2026-01-03T00:00:08+00:00")
        run("seed-pa-hook", "t-appr", "pending_approval", {"run_local": True, "_hook_template": "2020-01-01T00:00:00+00:00",
                                                           "_stall_notified": True},  # no stall alert from the scheduler mid-run
            started="2026-01-03T00:00:09+00:00")
        run("seed-timeout", "t-ok", "timeout", {"run_local": True}, started="2026-01-03T00:00:10+00:00")
        run("seed-gate-old", "t-gate-prod", "success", {}, started="2026-01-03T00:00:12+00:00")   # from before targets were recorded
        run("seed-done-hosts", "t-ok", "success", {"run_local": True, "_target_host_ids": ["h1"], "_credential_mode": "default"},
            lines=["one"], exit_code=0, started="2026-01-03T00:00:13+00:00", ended="2026-01-03T00:00:14+00:00")
        pkg = self.q("SELECT id FROM za_job_templates WHERE action_type='package_ops' ORDER BY created_at LIMIT 1")
        self.pkg_tpl = pkg[0]["id"] if pkg else "none"
        if pkg:
            run("seed-pkg", self.pkg_tpl, "failed", {}, started="2026-01-03T00:00:11+00:00")
        x("INSERT INTO za_schedules (id, job_template_id, name, cron_expression, params_override, enabled, created_at, timezone, "
          "created_by, editor_ids) VALUES ('sch-seed','t-ok','Seeded','*/5 * * * *','{}'::json,true,'2026-01-01T00:00:00+00:00','UTC',"
          "'ed-1','[\"ed-1\"]'::json)")


def scenario(p: Phase):
    R = p.R

    # ------------------------------------------------------------ plain routes
    R("health", "GET", "/health")
    R("health post", "POST", "/health")
    R("plugins", "GET", f"{V}/internal/plugins", H())
    R("plugins no token", "GET", f"{V}/internal/plugins")
    R("plugins bad token", "GET", f"{V}/internal/plugins", H(svc="a.b.c"))
    R("plugins wrong audience", "GET", f"{V}/internal/plugins", H(svc=tok(aud="inventory-service")))
    R("unknown route", "GET", f"{V}/nope", H())

    # ------------------------------------------------------------ projects
    P = f"{V}/projects"
    R("proj list no user", "GET", P, H())
    R("proj list no token", "GET", P, H("admin-1", svc=False))
    R("proj list", "GET", P, OPER())
    R("proj create operator", "POST", P, OPER(), {"name": "x"})
    R("proj create no role header", "POST", P, H(), {"name": "x"})
    R("proj create empty body", "POST", P, ADMIN(), {})
    R("proj create no body", "POST", P, ADMIN())
    R("proj create bad json", "POST", P, ADMIN(), content=b"{nope", ctype="application/json")
    R("proj create wrong types", "POST", P, ADMIN(), {"name": 5, "description": [], "git_url": None})
    R("proj create not object", "POST", P, ADMIN(), [1])
    pr = R("proj create", "POST", P, ADMIN(), {"name": "Proj A", "description": "d", "source_type": "git",
                                                "git_url": "https://example/x.git", "git_branch": "dev", "extra": 1}) or {}
    pid = pr.get("id", "missing")
    R("proj create automation role", "POST", P, AUTO(), {"name": "Proj B é"})
    R("proj get", "GET", f"{P}/{pid}", OPER())
    R("proj get 404", "GET", f"{P}/nope", OPER())
    R("proj get no user", "GET", f"{P}/{pid}", H())
    R("proj put operator", "PUT", f"{P}/{pid}", OPER(), {"name": "n"})
    R("proj put 404", "PUT", f"{P}/nope", ADMIN(), {"name": "n"})
    R("proj put", "PUT", f"{P}/{pid}", ADMIN(), {"name": "Renamed", "description": None, "git_url": "ignored"})
    R("proj put empty", "PUT", f"{P}/{pid}", ADMIN(), {})
    R("proj put wrong type", "PUT", f"{P}/{pid}", ADMIN(), {"name": 1})
    R("proj patch 405", "PATCH", f"{P}/{pid}", ADMIN(), {})
    R("proj delete operator", "DELETE", f"{P}/{pid}", OPER())
    R("proj delete 404", "DELETE", f"{P}/nope", ADMIN())
    R("proj delete", "DELETE", f"{P}/{pid}", SUPER())
    R("proj list after", "GET", P, OPER())

    # ------------------------------------------------------------ job templates: read / write
    T = f"{V}/job-templates"
    R("tpl list", "GET", T, OPER())
    R("tpl list quick", "GET", f"{T}?quick_action=true", OPER())
    R("tpl list not quick", "GET", f"{T}?quick_action=0", OPER())
    R("tpl list bad quick", "GET", f"{T}?quick_action=maybe", OPER())
    R("tpl list no user no caller", "GET", T, H())
    R("tpl list zabbix caller", "GET", f"{T}?quick_action=true", H(caller=("zabbix-integration-service", "ZABBIX")))
    R("tpl list inventory caller", "GET", f"{T}/t-ok", H(caller=("inventory-service", "INVENTORY")))
    R("tpl list rogue caller", "GET", T, H(caller=("zabbix-integration-service", "ROGUE")))
    R("tpl list posture caller not allowed", "GET", T, H(caller=("posture-service", "ROGUE")))
    R("tpl list junk caller", "GET", T, H(**{"X-Caller-Token": "junk"}))
    R("tpl get", "GET", f"{T}/t-args", OPER())
    R("tpl get disabled", "GET", f"{T}/t-off", OPER())
    R("tpl get 404", "GET", f"{T}/nope", OPER())
    R("tpl create operator", "POST", T, OPER(), {"project_id": "prj-a1", "name": "n", "action_type": "bash_script"})
    R("tpl create no user id", "POST", T, H(), {"project_id": "prj-a1", "name": "n", "action_type": "bash_script"})
    R("tpl create empty", "POST", T, ADMIN(), {})
    R("tpl create wrong types", "POST", T, ADMIN(), {
        "project_id": 1, "name": None, "action_type": "bash_script", "target_host_ids": "h", "survey_schema": [],
        "timeout_seconds": "x", "retry_count": 1.5, "quick_action": "maybe", "chain_steps": [1], "allowed_param_keys": [1]})
    R("tpl create coerced types", "POST", T, ADMIN(), {
        "project_id": "prj-a1", "name": "Coerced", "action_type": "bash_script", "timeout_seconds": "15", "retry_count": 2.0,
        "quick_action": "yes", "enabled": 0, "max_parallel": True})
    R("tpl create builtin action", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "n", "action_type": "package_ops"})
    R("tpl create reserved params", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "n", "action_type": "bash_script",
                                                         "default_params": {"_b": 1, "_a": 2, "ok": 3}})
    R("tpl create bad project", "POST", T, ADMIN(), {"project_id": "nope", "name": "n", "action_type": "bash_script"})
    tc = R("tpl create full", "POST", T, ADMIN(), {
        "project_id": "prj-a1", "name": "Full é", "description": "desc", "action_type": "ansible_playbook",
        "playbook_path": "site.yml", "script_content": "- hosts: all\n", "target_scope": "group", "target_host_ids": ["h1", "h2"],
        "target_host_group_id": "g1", "credential_id": "c1", "subject_credential_id": "s1",
        "survey_schema": {"fields": [{"name": "a"}]}, "default_params": {"z": 1, "a": [1, {"b": None}], "f": 1.50},
        "allowed_param_keys": ["z", "a"], "quick_action": True, "enabled": True, "timeout_seconds": 120, "retry_count": 1,
        "retry_delay_seconds": 5, "max_parallel": 4, "forks": 10, "requires_approval": True, "approver_role": "superadmin",
        "chain_steps": [{"template_id": "t-ok"}], "unknown_field": 1}) or {}
    tid = tc.get("id", "missing")
    R("tpl create minimal automation", "POST", T, AUTO(), {"project_id": "prj-a1", "name": "Min", "action_type": "chain"})
    R("tpl put operator", "PUT", f"{T}/t-edit", OPER(), {"name": "x"})
    R("tpl put 404", "PUT", f"{T}/nope", ADMIN(), {"name": "x"})
    R("tpl put reserved", "PUT", f"{T}/t-edit", ADMIN(), {"default_params": {"_x": 1}})
    R("tpl put to builtin action", "PUT", f"{T}/t-edit", ADMIN(), {"action_type": "host_reboot"})
    R("tpl put", "PUT", f"{T}/t-edit", ADMIN2(), {"name": "Edited", "script_content": "echo edited", "default_params": {"b": 2},
                                                   "timeout_seconds": 30, "enabled": False, "approver_role": None,
                                                   "target_host_ids": ["h9"], "chain_steps": []})
    R("tpl put same editor again", "PUT", f"{T}/t-edit", ADMIN2(), {"enabled": True})
    R("tpl put original editor", "PUT", f"{T}/t-edit", H("ed-1", "admin"), {"description": "again"})
    R("tpl put empty", "PUT", f"{T}/t-edit", ADMIN(), {})
    R("tpl put wrong type", "PUT", f"{T}/t-edit", ADMIN(), {"retry_count": "many"})
    R("tpl put builtin keeps action", "PUT", f"{T}/{p.pkg_tpl}", ADMIN(), {"action_type": "bash_script", "description": "still builtin"})
    R("tpl put builtin reserved", "PUT", f"{T}/{p.pkg_tpl}", ADMIN(), {"default_params": {"_x": 1}})
    R("tpl get created", "GET", f"{T}/{tid}", OPER())
    R("tpl delete operator", "DELETE", f"{T}/t-del", OPER())
    R("tpl delete 404", "DELETE", f"{T}/nope", ADMIN())
    R("tpl delete", "DELETE", f"{T}/t-del", ADMIN())
    R("tpl delete created", "DELETE", f"{T}/{tid}", ADMIN())

    # ------------------------------------------------------------ import-playbook (validation; one live miss)
    I = f"{T}/import-playbook"
    R("import operator", "POST", I, OPER(), {"url": "https://github.com/a/b/blob/main/x.yml"})
    R("import no body", "POST", I, ADMIN(), {})
    R("import http", "POST", I, ADMIN(), {"url": "http://github.com/a/b/blob/main/x.yml"})
    R("import other host", "POST", I, ADMIN(), {"url": "https://evil.example/a/b/blob/main/x.yml"})
    R("import userinfo trick", "POST", I, ADMIN(), {"url": "https://github.com@evil.example/a/b/blob/main/x.yml"})
    R("import host case", "POST", I, ADMIN(), {"url": "https://GitHub.com/a/b"})
    R("import not blob", "POST", I, ADMIN(), {"url": "https://github.com/a/b/tree/main/x.yml"})
    R("import short path", "POST", I, ADMIN(), {"url": "https://github.com/a/b/blob/main"})
    R("import junk", "POST", I, ADMIN(), {"url": "not a url"})
    R("import number", "POST", I, ADMIN(), {"url": 5})
    R("import live 404", "POST", I, ADMIN(),
      {"url": "https://raw.githubusercontent.com/seyalrun-parity-no-such-owner/none/main/none.yml"})

    # ------------------------------------------------------------ schedules
    S = f"{V}/schedules"
    R("sch list", "GET", S, OPER())
    R("sch list no user", "GET", S, H())
    R("sch get", "GET", f"{S}/sch-seed", OPER())
    R("sch get 404", "GET", f"{S}/nope", OPER())
    R("sch create operator", "POST", S, OPER(), {"job_template_id": "t-ok", "name": "n", "cron_expression": "* * * * *"})
    R("sch create no user id", "POST", S, H(), {"job_template_id": "t-ok", "name": "n", "cron_expression": "* * * * *"})
    R("sch create empty", "POST", S, ADMIN(), {})
    R("sch create wrong types", "POST", S, ADMIN(), {"job_template_id": 1, "name": [], "cron_expression": None,
                                                    "params_override": [], "enabled": "maybe", "timezone": 1})
    R("sch create bad cron", "POST", S, ADMIN(), {"job_template_id": "t-ok", "name": "n", "cron_expression": "61 * * * *"})
    R("sch create cron words", "POST", S, ADMIN(), {"job_template_id": "t-ok", "name": "n", "cron_expression": "every day"})
    R("sch create reserved", "POST", S, ADMIN(), {"job_template_id": "t-ok", "name": "n", "cron_expression": "* * * * *",
                                                 "params_override": {"_b": 1, "_a": 1}})
    R("sch create bad template", "POST", S, ADMIN(), {"job_template_id": "nope", "name": "n", "cron_expression": "* * * * *"})
    sc = R("sch create", "POST", S, ADMIN(), {"job_template_id": "t-ok", "name": "Nightly", "cron_expression": "0 3 * * 1-5",
                                              "timezone": "Asia/Kolkata", "params_override": {"k": "v"}, "enabled": False}) or {}
    sid = sc.get("id", "missing")
    R("sch create defaults", "POST", S, AUTO(), {"job_template_id": "t-fail", "name": "Hourly", "cron_expression": "@hourly"})
    R("sch create six fields", "POST", S, ADMIN(), {"job_template_id": "t-ok", "name": "Sec", "cron_expression": "0 0 1 1 * 30"})
    R("sch put operator", "PUT", f"{S}/{sid}", OPER(), {"name": "x"})
    R("sch put 404", "PUT", f"{S}/nope", ADMIN(), {"name": "x"})
    R("sch put bad cron", "PUT", f"{S}/{sid}", ADMIN(), {"cron_expression": "bad"})
    R("sch put reserved", "PUT", f"{S}/{sid}", ADMIN(), {"params_override": {"_x": 1}})
    R("sch put", "PUT", f"{S}/{sid}", ADMIN2(), {"name": "Renamed", "cron_expression": "*/10 * * * *", "enabled": True,
                                                 "params_override": {"n": 1}, "timezone": "UTC"})
    R("sch put name only", "PUT", f"{S}/{sid}", ADMIN(), {"name": "Again"})
    R("sch put empty cron", "PUT", f"{S}/{sid}", ADMIN(), {"cron_expression": ""})
    R("sch delete operator", "DELETE", f"{S}/{sid}", OPER())
    R("sch delete 404", "DELETE", f"{S}/nope", ADMIN())
    R("sch delete", "DELETE", f"{S}/{sid}", ADMIN())
    R("sch list after", "GET", S, OPER())

    # ------------------------------------------------------------ job runs: read
    J = f"{V}/job-runs"
    R("runs list", "GET", J, OPER())
    R("runs list no user", "GET", J, H())
    R("runs list by template", "GET", f"{J}?job_template_id=t-ok", OPER())
    R("runs list by status", "GET", f"{J}?status=failed", OPER())
    R("runs list by parent", "GET", f"{J}?parent_run_id=seed-done", OPER())
    R("runs list combined none", "GET", f"{J}?status=success&job_template_id=t-fail", OPER())
    R("runs list empty filters", "GET", f"{J}?status=&job_template_id=", OPER())
    R("run get", "GET", f"{J}/seed-done", OPER())
    R("run get child", "GET", f"{J}/seed-child", OPER())
    R("run get 404", "GET", f"{J}/nope", OPER())
    R("run get no user", "GET", f"{J}/seed-done", H())

    # ------------------------------------------------------------ run a template: validation
    run = lambda t: f"{T}/{t}/run"  # noqa: E731
    R("run no user id", "POST", run("t-ok"), H(), {})
    R("run no body", "POST", run("t-ok"), OPER())
    R("run wrong types", "POST", run("t-ok"), OPER(), {"params": [], "target_host_ids": "h", "credential_mode": 1,
                                                       "host_credentials": {"h": 1}, "dry_run": "maybe"})
    R("run 404", "POST", run("nope"), OPER(), {})
    R("run disabled", "POST", run("t-off"), OPER(), {})
    R("run builtin", "POST", run(p.pkg_tpl), OPER(), {})
    R("run param not allowed", "POST", run("t-args"), OPER(), {"params": {"who": "bob", "evil": 1}})
    R("run reserved param", "POST", run("t-args"), OPER(), {"params": {"_credential_id": "x"}})
    R("run code param", "POST", run("t-args"), OPER(), {"params": {"script_content": "echo pwned"}})
    # Where and what a bash template runs is the template's: a caller cannot move it onto the service host.
    R("run caller run_local refused", "POST", run("t-args"), OPER(), {"params": {"who": "bob", "run_local": True}})
    R("run caller inline_script refused", "POST", run("t-args"), OPER(), {"params": {"inline_script": "id"}})
    MUST["run caller run_local refused"] = (400, ["run_local"], ["new"])
    MUST["run caller inline_script refused"] = (400, ["inline_script"], ["new"])
    # Extra vars of a playbook are data: Jinja markup in a value or a key, at any depth, is refused.
    R("run playbook markup value", "POST", run("t-ans"), OPER(), {"params": {"msg": "a {{ lookup('pipe', 'id') }}"}})
    R("run playbook markup nested", "POST", run("t-ans"), OPER(), {"params": {"opts": {"a": [1, {"{% raw %}": 2}]}, "msg": "{# x #}"}})
    for n in ("run playbook markup value", "run playbook markup nested"):
        MUST[n] = (400, ["template markup"], ["new"])
    R("run survey pattern", "POST", run("t-args"), OPER(), {"params": {"who": "BOB"}})
    R("run survey blank", "POST", run("t-args"), OPER(), {"params": {"who": "  "}})
    R("run survey dropdown", "POST", run("t-args"), OPER(), {"params": {"who": "bob", "env": "qa"}})
    R("run unknown executor", "POST", run("t-unknown"), OPER(), {})

    # ------------------------------------------------------------ runner end to end
    R("run ok", "POST", run("t-ok"), OPER(), {})
    R("run ok as machine-less admin with options", "POST", run("t-ok"), ADMIN(),
      {"target_host_ids": [], "target_host_group_id": "grp-1", "credential_mode": "all", "credential_id": "c-9",
       "host_credentials": {"h": "c"}, "dry_run": False})
    R("run dry run", "POST", run("t-ok"), OPER(), {"dry_run": True, "credential_mode": "per_host", "host_credentials": {"h1": "c1"}})
    R("run fail", "POST", run("t-fail"), OPER(), {})
    R("run output cap", "POST", run("t-many"), OPER(), {})
    R("run retry", "POST", run("t-retry"), OPER(), {})
    R("run template timeout", "POST", run("t-slow"), OPER(), {})
    R("run platform timeout caps template", "POST", run("t-slow-cap"), OPER(), {})
    R("run survey args", "POST", run("t-args"), OPER(), {"params": {"who": "it's bob", "extra": "x"}})
    R("run survey defaults", "POST", run("t-args"), OPER(), {})
    R("run empty script", "POST", run("t-empty"), OPER(), {})
    R("run remote without hosts", "POST", run("t-nohost"), OPER(), {})
    R("run account template takes subject", "POST", run("t-acct"), OPER(), {"target_host_ids": []})
    R("run empty mode string", "POST", run("t-ok"), OPER(), {"credential_mode": ""})

    # busy guard + cancel while running
    slow = R("run slow (left running)", "POST", run("t-slow-cap"), OPER(), {}, wait=False) or {}
    R("run busy", "POST", run("t-slow-cap"), OPER(), {}, wait=False)
    time.sleep(1.0)
    R("cancel running", "DELETE", f"{J}/{slow.get('run_id', 'missing')}", OPER())
    R("cancel again", "DELETE", f"{J}/{slow.get('run_id', 'missing')}", OPER())
    time.sleep(5)  # the cancelled run's executor ends on the platform timeout and writes its own end
    R("cancelled run afterwards", "GET", f"{J}/{slow.get('run_id', 'missing')}", OPER())
    R("cancel 404", "DELETE", f"{J}/nope", OPER())
    R("cancel finished", "DELETE", f"{J}/seed-done", OPER())
    R("cancel rejected", "DELETE", f"{J}/seed-rejected", OPER())
    R("cancel timeout status", "DELETE", f"{J}/seed-timeout", OPER())
    # Cancel, rerun and a template run need a signed-in user (a service token alone is not one).
    R("cancel no headers", "DELETE", f"{J}/seed-done")
    R("cancel no user", "DELETE", f"{J}/seed-pa-nover", H())
    R("cancel empty user", "DELETE", f"{J}/seed-pa-nover", H(""))
    MUST["cancel no user"] = (401, ["signed-in user"], ["changed"])
    MUST["cancel empty user"] = (401, ["signed-in user"], ["changed"])
    MUST["run no user id"] = (401, ["signed-in user"], ["new"])
    MUST["rerun no user"] = (401, ["signed-in user"], ["new"])

    # ------------------------------------------------------------ chains
    R("chain ok", "POST", run("t-chain"), OPER(), {})
    R("chain stops", "POST", run("t-chain-stop"), OPER(), {})
    R("chain continues", "POST", run("t-chain-cont"), OPER(), {})
    R("chain approval step blocked", "POST", run("t-chain-appr"), OPER(), {})
    R("chain approval step admin", "POST", run("t-chain-appr"), ADMIN(), {})
    R("chain prod step blocked", "POST", run("t-chain-prod"), OPER(), {})
    R("chain prod step admin", "POST", run("t-chain-prod"), ADMIN(), {})
    R("chain empty", "POST", run("t-chain-empty"), OPER(), {})
    R("runs list children of last chain", "GET", f"{J}?status=success&job_template_id=t-many", OPER())

    # ------------------------------------------------------------ approval gate
    pa = R("run needs approval", "POST", run("t-appr"), OPER(), {}) or {}
    rid = pa.get("run_id", "missing")
    R("run needs approval busy", "POST", run("t-appr"), OPER(), {})
    A = lambda r: f"{J}/{r}/approve"  # noqa: E731
    X = lambda r: f"{J}/{r}/reject"   # noqa: E731
    R("approve no token", "POST", A(rid))
    R("approve no user", "POST", A(rid), H())
    R("approve 404", "POST", A("nope"), ADMIN())
    R("approve not pending", "POST", A("seed-done"), ADMIN())
    R("approve operator", "POST", A(rid), H("user-9", "operator"))
    R("approve vouched write is not admin", "POST", A(rid), VOUCHED())
    R("approve own run", "POST", A(rid), H("user-1", "admin"))
    R("approve before versions", "POST", A("seed-pa-nover"), ADMIN())
    R("approve stale hook", "POST", A("seed-pa-hook"), ADMIN())
    R("approve audit down", "POST", A(rid), H("noaudit-1", "admin"))
    R("approve", "POST", A(rid), H("admin-1", "admin", name="Ada"))
    R("approve twice", "POST", A(rid), ADMIN())
    R("approved run", "GET", f"{J}/{rid}", OPER())

    pa2 = R("run needs approval again", "POST", run("t-appr"), OPER(), {}) or {}
    rid2 = pa2.get("run_id", "missing")
    R("template edited while waiting", "PUT", f"{T}/t-appr", ADMIN2(), {"script_content": "echo changed"})
    R("approve after edit", "POST", A(rid2), ADMIN())
    R("reject no user", "POST", X(rid2), H())
    R("reject 404", "POST", X("nope"), ADMIN())
    R("reject not pending", "POST", X("seed-done"), ADMIN())
    R("reject other operator", "POST", X(rid2), H("user-9", "operator"), {"reason": "no"})
    R("reject wrong type", "POST", X(rid2), ADMIN(), {"reason": 5})
    R("reject own with reason", "POST", X(rid2), H("user-1", "operator", name="Uma"), {"reason": "changed my mind"})
    R("reject twice", "POST", X(rid2), ADMIN(), {})
    pa3 = R("run needs approval third", "POST", run("t-appr"), OPER(), {}) or {}
    R("reject admin no body", "POST", X(pa3.get("run_id", "missing")), ADMIN())
    R("rerun rejected", "POST", f"{J}/{pa3.get('run_id', 'missing')}/rerun", OPER())

    ps = R("run needs superadmin", "POST", run("t-appr-super"), OPER(), {}) or {}
    R("approve superadmin-only as admin", "POST", A(ps.get("run_id", "missing")), ADMIN())
    R("reject superadmin-only as admin", "POST", X(ps.get("run_id", "missing")), ADMIN(), {})
    R("approve superadmin-only", "POST", A(ps.get("run_id", "missing")), SUPER())
    R("run approval waived for admin", "POST", run("t-appr"), ADMIN(), {})
    R("run approval not waived for vouched", "POST", run("t-appr-super"), VOUCHED(), {})
    R("run prod host operator", "POST", run("t-prod"), OPER(), {})
    R("run prod host busy for admin", "POST", run("t-prod"), ADMIN(), {})
    R("run prod override hosts", "POST", run("t-ok"), OPER(), {"target_host_ids": ["prod-7", "h-1"]})
    R("run inventory down fails closed", "POST", run("t-ok"), OPER(), {"target_host_ids": ["invdown-1"]})
    R("run inventory junk", "POST", run("t-ok"), OPER(), {"target_host_ids": ["invjunk-1"]})

    # ------------------------------------------------------------ H-2: a run needs the caller's own grant on its hosts
    NOHOST = lambda: H("user-nohost", "operator")              # noqa: E731  holds no host grant at all
    R("authz: host not granted", "POST", run("t-ok"), OPER(), {"target_host_ids": ["h1", "deny-1"]})
    R("authz: no grant at all", "POST", run("t-ok"), NOHOST(), {"target_host_ids": ["h1"]})
    R("authz: template's own hosts count too", "POST", run("t-prod"), NOHOST(), {})
    R("authz: vouched role is not admin", "POST", run("t-ok"), H("user-nohost-2", "admin", real="support"), {"target_host_ids": ["h1"]})
    R("authz: real admin is not checked", "POST", run("t-h2"), H("admin-nohost", "admin"), {"target_host_ids": ["deny-1"], "dry_run": True})
    R("authz: real superadmin is not checked", "POST", run("t-h2"), H("admin-9", "superadmin"), {"target_host_ids": ["deny-1"], "dry_run": True})
    R("authz: credential not granted (all)", "POST", run("t-ok"), OPER(), {"target_host_ids": ["h1", "h2"], "credential_mode": "all", "credential_id": "c-deny-1"})
    R("authz: credential not granted (per host)", "POST", run("t-ok"), OPER(),
      {"target_host_ids": ["h1", "h2"], "credential_mode": "per_host", "host_credentials": {"h2": "c-deny-1", "h1": "c1"}})
    R("authz: credential granted", "POST", run("t-h2"), OPER(),
      {"target_host_ids": ["h1"], "credential_mode": "per_host", "host_credentials": {"h1": "c1"}, "dry_run": True})
    R("authz: default mode asks for no credential", "POST", run("t-h2"), OPER(), {"target_host_ids": ["h1"], "credential_id": "c-deny-1", "dry_run": True})
    R("authz: identity down", "POST", run("t-ok"), H("user-authzdown", "operator"), {"target_host_ids": ["h1"]})
    R("authz: identity junk", "POST", run("t-ok"), H("user-authzjunk", "operator"), {"target_host_ids": ["h1"]})
    R("authz: identity list", "POST", run("t-ok"), H("user-authzlist", "operator"), {"target_host_ids": ["h1"]})
    R("authz: resolve down", "POST", run("t-ok"), OPER(), {"target_host_ids": ["h-resolvedown-1"], "credential_mode": "all", "credential_id": "c1"})
    R("authz: no targets, nothing to check", "POST", run("t-h2"), H("user-authzdown", "operator"), {"dry_run": True})
    MUST["authz: host not granted"] = (403, ["not authorized for host deny-1"], ["run_id"])
    MUST["authz: no grant at all"] = (403, ["not authorized for host h1"], ["run_id"])
    MUST["authz: template's own hosts count too"] = (403, ["not authorized for host"], ["run_id"])
    MUST["authz: vouched role is not admin"] = (403, ["not authorized for host h1"], ["run_id"])
    MUST["authz: real admin is not checked"] = (202, ["run_id"], ["not authorized"])
    MUST["authz: real superadmin is not checked"] = (202, ["run_id"], ["not authorized"])
    MUST["authz: credential not granted (all)"] = (403, ["credential not authorized for host h1"], ["run_id"])
    MUST["authz: credential not granted (per host)"] = (403, ["credential not authorized for host h2"], ["run_id"])
    MUST["authz: credential granted"] = (202, ["run_id"], ["not authorized"])
    MUST["authz: default mode asks for no credential"] = (202, ["run_id"], ["not authorized"])
    for n in ("authz: identity down", "authz: identity junk", "authz: identity list", "authz: resolve down"):
        MUST[n] = (503, ["host authorization could not be checked"], ["run_id"])
    MUST["authz: no targets, nothing to check"] = (202, ["run_id"], [])
    # H-3: what runs on the SeyalRun server is a superadmin's to save
    R("controller: admin creates run_local", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "h3 local", "action_type": "bash_script",
                                                                  "script_content": "id", "default_params": {"run_local": True}})
    R("controller: vouched admin creates run_local", "POST", T, H("user-2", "superadmin", real="admin"),
      {"project_id": "prj-a1", "name": "h3 local v", "action_type": "bash_script", "script_content": "id", "default_params": {"run_local": 1}})
    R("controller: admin creates local play", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "h3 play", "action_type": "ansible_playbook",
                                                                   "script_content": "- hosts: localhost\n  tasks: []\n"})
    R("controller: admin creates delegate play", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "h3 play d", "action_type": "ansible_playbook",
                                                                      "script_content": "- hosts: all\n  tasks:\n    - command: id\n      delegate_to: 127.0.0.1\n"})
    R("controller: admin creates remote play", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "h3 remote", "action_type": "ansible_playbook",
                                                                    "script_content": "- hosts: all\n  tasks: []\n"})
    sl = R("controller: superadmin creates run_local", "POST", T, SUPER(), {"project_id": "prj-a1", "name": "h3 local sa", "action_type": "bash_script",
                                                                            "script_content": "echo sa", "default_params": {"run_local": True}}) or {}
    R("controller: admin edits a run_local script", "PUT", f"{T}/{sl.get('id', 'missing')}", ADMIN(), {"script_content": "echo pwned"})
    R("controller: admin renames a run_local template", "PUT", f"{T}/{sl.get('id', 'missing')}", ADMIN(), {"name": "h3 renamed"})
    R("controller: admin turns run_local on", "PUT", f"{T}/t-edit", ADMIN(), {"default_params": {"run_local": True}})
    R("controller: admin makes a play local", "PUT", f"{T}/t-ans", ADMIN(), {"script_content": "- hosts: all\n  connection: local\n"})
    R("controller: superadmin edits it", "PUT", f"{T}/{sl.get('id', 'missing')}", SUPER(), {"script_content": "echo still sa"})
    R("controller: admin turns run_local off", "PUT", f"{T}/{sl.get('id', 'missing')}", ADMIN(), {"default_params": {}})
    R("controller: stored script unchanged", "GET", f"{T}/{sl.get('id', 'missing')}", ADMIN())
    R("controller: an older run_local template still runs", "POST", run("t-h2"), OPER(), {})
    R("env: a script on the service host sees no service secret", "POST", run("t-h3env"), OPER(), {})
    MUST["env: a script on the service host sees no service secret"] = (
        202, ["secrets in env: 0", "service environ: denied", "path set: yes"], ["service environ: readable"])
    for n in ("controller: admin creates run_local", "controller: vouched admin creates run_local", "controller: admin creates local play",
              "controller: admin creates delegate play", "controller: admin edits a run_local script", "controller: admin renames a run_local template",
              "controller: admin turns run_local on", "controller: admin makes a play local"):
        MUST[n] = (403, ["only a superadmin may save a template that runs on the SeyalRun server"], [])
    MUST["controller: admin creates remote play"] = (201, ["h3 remote"], [])
    MUST["controller: superadmin creates run_local"] = (201, ["h3 local sa"], [])
    MUST["controller: superadmin edits it"] = (200, ["echo still sa"], [])
    MUST["controller: admin turns run_local off"] = (200, [], ["run_local"])
    MUST["controller: an older run_local template still runs"] = (202, ["run_id"], [])

    # second review round: every credential the run uses, a chain's steps, a schedule's author, ansible_* variables
    SUPPORT = lambda: H("user-3", "admin", real="support")     # noqa: E731  a writer by the vouched role, a non-admin for real
    R("authz2: pinned credential not granted", "POST", run("t-pin"), OPER(), {})
    R("authz2: a chosen credential replaces the pinned one", "POST", run("t-pin"), OPER(), {"credential_mode": "all", "credential_id": "c1", "dry_run": True})
    R("authz2: sudo credential not granted", "POST", run("t-sudo"), OPER(), {})
    R("authz2: admin is not held to the pinned credential", "POST", run("t-pin"), ADMIN(), {"dry_run": True})
    R("authz2: chain step's pinned credential", "POST", run("t-chain-pin"), OPER(), {})
    R("authz2: chain step's host", "POST", run("t-chain-deny"), OPER(), {})
    R("authz2: chain with no grant at all", "POST", run("t-chain-pin"), NOHOST(), {})
    R("authz2: schedule author needs the template's hosts", "POST", S, H("user-nohost-3", "admin", real="support"),
      {"job_template_id": "t-prod", "name": "r2 a", "cron_expression": "0 0 1 1 *"})
    R("authz2: schedule author needs the template's credential", "POST", S, SUPPORT(),
      {"job_template_id": "t-pin", "name": "r2 b", "cron_expression": "0 0 1 1 *"})
    R("authz2: schedule author needs a chain's steps", "POST", S, SUPPORT(),
      {"job_template_id": "t-chain-deny", "name": "r2 c", "cron_expression": "0 0 1 1 *"})
    ok_s = R("authz2: schedule author with the grants", "POST", S, SUPPORT(),
             {"job_template_id": "t-prod", "name": "r2 d", "cron_expression": "0 0 1 1 *"}) or {}
    R("authz2: schedule editor needs them too", "PUT", f"{S}/{ok_s.get('id', 'missing')}", H("user-nohost-4", "admin", real="support"), {"name": "r2 e"})
    R("authz2: schedule override ansible_host by admin", "POST", S, ADMIN(),
      {"job_template_id": "t-ok", "name": "r2 f", "cron_expression": "0 0 1 1 *", "params_override": {"ansible_host": "10.0.0.1"}})
    R("authz2: schedule override ansible_host edit", "PUT", f"{S}/{ok_s.get('id', 'missing')}", ADMIN(), {"params_override": {"ansible_connection": "local"}})
    R("reserved: admin saves an ansible_ default", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "r2 dflt", "action_type": "ansible_playbook",
                                                                       "script_content": "- hosts: all\n  tasks: []\n", "default_params": {"ansible_connection": "ssh"}})
    R("reserved: admin allows an ansible_ param", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "r2 allow", "action_type": "ansible_playbook",
                                                                      "script_content": "- hosts: all\n  tasks: []\n", "allowed_param_keys": ["ansible_python_interpreter"]})
    R("reserved: admin asks for one in a survey", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "r2 survey", "action_type": "ansible_playbook",
                                                                      "script_content": "- hosts: all\n  tasks: []\n", "survey_schema": {"fields": [{"name": "ansible_user"}]}})
    R("reserved: admin edits one in", "PUT", f"{T}/t-ans", ADMIN(), {"default_params": {"ansible_ssh_common_args": "-o ProxyCommand=id"}})
    R("reserved: superadmin saves one", "POST", T, SUPER(), {"project_id": "prj-a1", "name": "r2 sa", "action_type": "ansible_playbook",
                                                            "script_content": "- hosts: all\n  tasks: []\n", "default_params": {"ansible_port": 2222}})
    R("reserved: operator passes one to a run", "POST", run("t-ans-res"), OPER(), {"params": {"ansible_port": 22}})
    R("reserved: admin passes one to a run", "POST", run("t-ans-res"), ADMIN(), {"params": {"ansible_port": 22}})
    R("reserved: an unparsable playbook is the server's", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "r2 yaml", "action_type": "ansible_playbook",
                                                                              "script_content": "- hosts: all\n  tasks: [\n"})
    R("reserved: a host list naming localhost", "POST", T, ADMIN(), {"project_id": "prj-a1", "name": "r2 list", "action_type": "ansible_playbook",
                                                                    "script_content": "- hosts: [web, localhost]\n  tasks: []\n"})
    for n in ("authz2: pinned credential not granted", "authz2: sudo credential not granted", "authz2: chain step's pinned credential"):
        MUST[n] = (403, ["credential not authorized for host h1"], ["run_id"])
    MUST["authz2: a chosen credential replaces the pinned one"] = (202, ["run_id"], ["not authorized"])
    MUST["authz2: admin is not held to the pinned credential"] = (202, ["run_id"], ["not authorized"])
    MUST["authz2: chain step's host"] = (403, ["not authorized for host deny-1"], ["run_id"])
    MUST["authz2: chain with no grant at all"] = (403, ["not authorized for host h1"], ["run_id"])
    MUST["authz2: schedule author needs the template's hosts"] = (403, ["not authorized for host prod-1"], [])
    MUST["authz2: schedule author needs the template's credential"] = (403, ["credential not authorized for host h1"], [])
    MUST["authz2: schedule author needs a chain's steps"] = (403, ["not authorized for host deny-1"], [])
    MUST["authz2: schedule author with the grants"] = (201, ["r2 d"], [])
    MUST["authz2: schedule editor needs them too"] = (403, ["not authorized for host prod-1"], [])
    for n in ("authz2: schedule override ansible_host by admin", "authz2: schedule override ansible_host edit", "reserved: admin saves an ansible_ default",
              "reserved: admin allows an ansible_ param", "reserved: admin asks for one in a survey", "reserved: admin edits one in"):
        MUST[n] = (403, ["only a superadmin may set Ansible connection variables (ansible_*): ansible_"], [])
    MUST["reserved: superadmin saves one"] = (201, ["r2 sa"], [])
    for n in ("reserved: operator passes one to a run", "reserved: admin passes one to a run"):
        MUST[n] = (400, ["only a superadmin may set Ansible connection variables (ansible_*): ansible_port"], ["run_id"])
    for n in ("reserved: an unparsable playbook is the server's", "reserved: a host list naming localhost"):
        MUST[n] = (403, ["only a superadmin may save a template that runs on the SeyalRun server"], [])

    # third review round (alpha.12): the host's own credential, who saved the template, who may see a run
    R("authz3: host's own credential not granted", "POST", run("t-ok"), OPER(), {"target_host_ids": ["h1", "h-linkdeny-1"]})
    R("authz3: a chosen credential replaces the host's own", "POST", run("t-h2"), OPER(),
      {"target_host_ids": ["h-linkdeny-1"], "credential_mode": "all", "credential_id": "c1", "dry_run": True})
    R("authz3: admin is not held to the host's own credential", "POST", run("t-h2"), ADMIN(), {"target_host_ids": ["h-linkdeny-1"], "dry_run": True})
    R("authz3: inventory cannot name the host's credential", "POST", run("t-ok"), OPER(), {"target_host_ids": ["h-invdown-1"]})
    NEWT = lambda name, **kw: {"project_id": "prj-a1", "name": name, "action_type": "bash_script", "script_content": "echo r3", **kw}  # noqa: E731
    R("save: non-admin points a template at a host it lacks", "POST", T, SUPPORT(), NEWT("r3 a", target_host_ids=["h1", "deny-1"]))
    R("save: non-admin with no grant at all", "POST", T, H("user-nohost-5", "admin", real="support"), NEWT("r3 b", target_host_ids=["h1"]))
    R("save: non-admin pins a credential it lacks", "POST", T, SUPPORT(), NEWT("r3 c", target_host_ids=["h1"], credential_id="c-deny-3"))
    R("save: non-admin names a sudo credential it lacks", "POST", T, SUPPORT(),
      NEWT("r3 d", target_host_ids=["h1"], default_params={"sudo_credential_id": "c-deny-4"}))
    R("save: non-admin chains a step it could not run", "POST", T, SUPPORT(),
      {"project_id": "prj-a1", "name": "r3 e", "action_type": "chain", "chain_steps": [{"template_id": "t-denyhost"}]})
    R("save: identity down", "POST", T, H("user-authzdown-3", "admin", real="support"), NEWT("r3 f", target_host_ids=["h1"]))
    R("save: non-admin with the grants", "POST", T, SUPPORT(), NEWT("r3 g", target_host_ids=["h1", "h2"], credential_id="c1"))
    R("save: non-admin, no hosts, nothing to check", "POST", T, H("user-nohost-5", "admin", real="support"), NEWT("r3 h"))
    R("save: admin is not checked", "POST", T, ADMIN(), NEWT("r3 i", target_host_ids=["deny-1"], credential_id="c-deny-3"))
    R("save: non-admin edits the hosts to one it lacks", "PUT", f"{T}/t-r3-ok", SUPPORT(), {"target_host_ids": ["deny-2"]})
    R("save: non-admin edits the script of a template on hosts it lacks", "PUT", f"{T}/t-r3-deny", SUPPORT(), {"script_content": "echo mine"})
    R("save: non-admin edits the params of a template with a credential it lacks", "PUT", f"{T}/t-r3-pin", SUPPORT(), {"default_params": {"x": 1}})
    R("save: non-admin renames a template on hosts it lacks", "PUT", f"{T}/t-r3-deny", SUPPORT(), {"name": "Renamed by support"})
    R("save: admin edits the script", "PUT", f"{T}/t-r3-deny", ADMIN(), {"script_content": "echo deny"})
    for n in ("save: non-admin points a template at a host it lacks", "save: non-admin chains a step it could not run",
              "save: non-admin edits the script of a template on hosts it lacks"):
        MUST[n] = (403, ["not authorized for host deny-1"], ["created_at", "updated_at"])
    MUST["save: non-admin with no grant at all"] = (403, ["not authorized for host h1"], ["created_at"])
    for n in ("save: non-admin pins a credential it lacks", "save: non-admin names a sudo credential it lacks",
              "save: non-admin edits the params of a template with a credential it lacks"):
        MUST[n] = (403, ["credential not authorized for host h1"], ["created_at", "updated_at"])
    MUST["save: identity down"] = (503, ["host authorization could not be checked"], ["created_at"])
    MUST["save: non-admin with the grants"] = (201, ["r3 g"], [])
    MUST["save: non-admin, no hosts, nothing to check"] = (201, ["r3 h"], [])
    MUST["save: admin is not checked"] = (201, ["r3 i"], [])
    MUST["save: non-admin edits the hosts to one it lacks"] = (403, ["not authorized for host deny-2"], ["updated_at"])
    MUST["save: non-admin renames a template on hosts it lacks"] = (200, ["Renamed by support"], [])
    MUST["save: admin edits the script"] = (200, ["echo deny"], [])
    MUST["authz3: host's own credential not granted"] = (403, ["credential not authorized for host h-linkdeny-1"], ["run_id"])
    MUST["authz3: a chosen credential replaces the host's own"] = (202, ["run_id"], ["not authorized"])
    MUST["authz3: admin is not held to the host's own credential"] = (202, ["run_id"], ["not authorized"])
    MUST["authz3: inventory cannot name the host's credential"] = (503, ["could not be checked"], ["run_id"])
    # M-2: a non-admin sees the runs it started and the runs on hosts it holds a grant for
    NOHOST6 = lambda: H("user-nohost-6", "operator")           # noqa: E731
    R("see: list for a non-admin with no grant", "GET", J, NOHOST6())
    R("see: another's run on a host without a grant", "GET", f"{J}/seed-done-hosts", NOHOST6())
    R("see: another's run with no hosts", "GET", f"{J}/seed-done", NOHOST6())
    R("see: another's run on a granted host", "GET", f"{J}/seed-done-hosts", H("user-7", "operator"))
    R("see: admin sees every run", "GET", f"{J}/seed-done-hosts", H("admin-nohost-2", "admin"))
    R("see: vouched admin is still a non-admin", "GET", f"{J}/seed-done-hosts", H("user-nohost-6", "admin", real="support"))
    R("see: identity down", "GET", f"{J}/seed-done-hosts", H("user-authzdown-4", "operator"))
    R("see: identity down, list", "GET", J, H("user-authzdown-4", "operator"))
    R("see: a missing run", "GET", f"{J}/no-such-run", NOHOST6())
    for n in ("see: another's run on a host without a grant", "see: another's run with no hosts", "see: vouched admin is still a non-admin",
              "see: a missing run"):
        MUST[n] = (404, ["Not Found"], ["triggered_by", "output_lines"])
    MUST["see: list for a non-admin with no grant"] = (200, [], ["seed-done", "triggered_by"])
    MUST["see: another's run on a granted host"] = (200, ["triggered_by"], [])
    MUST["see: admin sees every run"] = (200, ["triggered_by"], [])
    for n in ("see: identity down", "see: identity down, list"):
        MUST[n] = (503, ["could not be checked"], ["triggered_by"])

    # ------------------------------------------------------------ rerun
    RR = lambda r: f"{J}/{r}/rerun"  # noqa: E731
    R("authz: rerun needs the caller's own grant", "POST", RR("seed-done-hosts"), NOHOST())
    R("authz: rerun with a grant", "POST", RR("seed-done-hosts"), OPER())
    MUST["authz: rerun needs the caller's own grant"] = (403, ["not authorized for host h1"], ["run_id"])
    MUST["authz: rerun with a grant"] = (202, ["run_id"], [])
    R("rerun no user", "POST", RR("seed-done"), H())
    R("rerun empty user", "POST", RR("seed-done"), H(""))
    R("rerun no headers", "POST", RR("seed-done"))
    R("run no headers", "POST", run("t-ok"), None, {})
    R("rerun 404", "POST", RR("nope"), OPER())
    R("rerun disabled template", "POST", RR("seed-off"), OPER())
    R("rerun builtin", "POST", RR("seed-pkg"), OPER())
    R("rerun hook", "POST", RR("seed-hook"), OPER())
    R("rerun not finished", "POST", RR("seed-pa-nover"), OPER())
    R("rerun", "POST", RR("seed-done"), OPER())
    R("rerun scheduled failure", "POST", RR("seed-failed"), H("user-3", "operator"))
    R("rerun cancelled", "POST", RR("seed-cancelled"), OPER())
    R("rerun timeout status", "POST", RR("seed-timeout"), OPER())
    R("rerun of gated template", "POST", RR(rid), OPER())
    R("rerun of gated template admin", "POST", RR(rid), ADMIN())

    # ------------------------------------------------------------ gate/action: approval starts the gated hosts
    ZBX = lambda: {"X-Service-Token": tok(), "X-Caller-Token": mint_signed(  # noqa: E731
        "zabbix-integration-service", AUTOMATION_INTERNAL_AUDIENCE, os.environ["ZABBIX_PRIV"], ttl_seconds=60)}
    trig = {"job_template_id": "t-gate", "triggered_by": "zabbix_event:77", "target_host_ids": ["eff-1", "eff-2"],
            "accountable_user_ids": ["user-1"]}
    g = R("gate: trigger for other hosts than the template's", "POST", f"{V}/internal/job-runs", ZBX(), trig) or {}
    MUST["gate: trigger for other hosts than the template's"] = (202, ["pending_approval", "_target_host_ids", "eff-1", "eff-2", "_credential_id", "_run_id"], ["tpl-h1"])
    R("gate: approval starts the hosts that were gated", "POST", A(g.get("run_id", "missing")), ADMIN())
    MUST["gate: approval starts the hosts that were gated"] = (202, ["/api/v1/internal/hosts/eff-1", "/api/v1/internal/hosts/eff-2", "job.approve"], ["hosts/tpl-h1"])
    g2 = R("gate: second trigger", "POST", f"{V}/internal/job-runs", ZBX(), trig) or {}
    p.x("UPDATE za_job_runs SET params = (params::jsonb - '_target_host_ids')::json WHERE id = $1", g2.get("run_id", "missing"))
    R("gate: approval refused without recorded targets", "POST", A(g2.get("run_id", "missing")), ADMIN())
    MUST["gate: approval refused without recorded targets"] = (409, ["no recorded target hosts"], ["hosts/tpl-h1", "job.approve", "changed"])
    R("gate: run without recorded targets hidden from an operator", "GET", f"{J}/{g2.get('run_id', 'missing')}", OPER())
    # no recorded hosts: only its starter and admins may see it (run_authz.run_targets)
    MUST["gate: run without recorded targets hidden from an operator"] = (404, [], ["pending_approval"])
    R("gate: run without recorded targets still waiting", "GET", f"{J}/{g2.get('run_id', 'missing')}", ADMIN())
    MUST["gate: run without recorded targets still waiting"] = (200, ["pending_approval"], [])
    R("gate: reject it", "POST", X(g2.get("run_id", "missing")), ADMIN(), {"reason": "no targets"})
    g3 = R("gate: rerun of a run from before targets were recorded", "POST", RR("seed-gate-old"), OPER()) or {}
    MUST["gate: rerun of a run from before targets were recorded"] = (202, ["pending_approval", "_target_host_ids", "prod-5"], [])
    R("gate: approved rerun starts the recorded hosts", "POST", A(g3.get("run_id", "missing")), ADMIN())
    MUST["gate: approved rerun starts the recorded hosts"] = (202, ["/api/v1/internal/hosts/prod-5", "job.approve"], [])

    # ------------------------------------------------------------ what is left
    R("runs list end", "GET", f"{J}?status=pending_approval", OPER())
    R("notifications of user-1", "GET", f"{V}/notifications", OPER())
    R("metrics", "GET", "/metrics")


# Absolute outcomes: name -> (status, texts the recorded case must contain, texts it must not).
# Both sides must meet them, so two sides agreeing on the wrong answer still fail.
MUST = {}


def must_fails(results):
    bad = 0
    for name, (status, has, hasnt) in MUST.items():
        for side in ("py", "rs"):
            e = results[side].get(name)
            if e is None:
                continue
            blob = json.dumps(e)
            why = []
            if e["status"] != status:
                why.append(f"status {e['status']} (wanted {status})")
            why += [f"missing {t!r}" for t in has if t not in blob]
            why += [f"has {t!r}" for t in hasnt if t in blob]
            if why:
                bad += 1
                print(f"--- MUST {name} [{side}]: {'; '.join(why)}\n  {blob[:900]}")
    return bad


def win(a, b):
    """Both values around their first difference."""
    a, b = json.dumps(a), json.dumps(b)
    k = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
    lo = max(0, k - 250)
    return f"    py: {'...' if lo else ''}{a[lo:k + 450]}\n    rs: {'...' if lo else ''}{b[lo:k + 450]}"


def metrics_shape(text):
    """/metrics: the metric names and label sets (counts and timings differ by run)."""
    try:
        return sorted(json.loads(text))  # the JSON form: its keys
    except Exception:
        pass
    names = set()
    for line in (text or "").splitlines():
        if line.startswith("#"):
            names.add(" ".join(line.split()[:4]))
        elif line.strip():
            names.add(re.sub(r"\s+[-+0-9.eE]+(inf|nan)?$", "", line.strip()))
    return sorted(names)


def main():
    results = {}
    for side in ("py", "rs"):
        p = Phase(side)
        p.seed()
        scenario(p)
        p.settle()
        results[side] = p.out
    fails = known = 0
    names = [n for n in results["py"] if not ONLY or ONLY in n]
    for n in names:
        a, b = results["py"].get(n), results["rs"].get(n)
        if n == "metrics" and a and b:
            a = {**a, "body": metrics_shape(a["body"])}
            b = {**b, "body": metrics_shape(b["body"])}
        if a == b:
            print(f"ok {n}")
            continue
        if n.startswith("import live") and any("could not reach GitHub" in str((x or {}).get("body")) for x in (a, b)):
            # The one case that needs the Internet: a side that got no answer from GitHub proves nothing.
            known += 1
            print(f"--- {n} (not counted: GitHub unreachable from one side)\n" + win(a, b))
            continue
        if n.startswith("KNOWN:"):
            known += 1
            print(f"--- {n} (not counted)\n  py: {json.dumps(a)[:900]}\n  rs: {json.dumps(b)[:900]}")
            continue
        fails += 1
        print(f"--- DIFF {n}")
        for k in sorted(set(a or {}) | set(b or {})):
            va, vb = (a or {}).get(k), (b or {}).get(k)
            if va == vb:
                continue
            if isinstance(va, dict) and isinstance(vb, dict):
                for kk in sorted(set(va) | set(vb)):
                    if va.get(kk) != vb.get(kk):
                        print(f"  {k}.{kk}\n" + win(va.get(kk), vb.get(kk)))
            elif isinstance(va, list) and isinstance(vb, list):
                print(f"  {k} (py {len(va)} entries, rs {len(vb)})")
                for i in range(max(len(va), len(vb))):
                    ea, eb = (va[i] if i < len(va) else None), (vb[i] if i < len(vb) else None)
                    if ea != eb:
                        print(f"    [{i}]\n" + win(ea, eb))
            else:
                print(f"  {k}\n" + win(va, vb))
    fails += must_fails(results)
    print(f"cases: {len(names)}, known differences: {known}")
    print(f"FAILS: {fails}")


main()
