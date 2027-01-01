"""Python vs Rust automation-service, part c1: /internal/* and /test-connection.

Runs INSIDE the Python stub container (libs/, httpx, jwt, asyncpg are there), started by
rust/parity/run_automation_c1.sh. The same scenario runs against each side (own database, own stub,
own Redis db; the two sides run one after the other). For every request the transcript keeps:
  * status, content-type and the body text (ids / timestamps normalised);
  * what the handler sent upstream (check-production, roles, job.approve audit; for test-connection
    the host / credential / secret lookups) - executor and runner traffic is excluded;
  * the job-run rows the request inserted (triggered_by, params text, status - a dispatched run's
    status is "<dispatched>", because the executors behind it differ: Python runs the real ones, the
    c1 test build has fakes) and the rows it cancelled (status, output_lines);
  * for notifications, the inserted za_notifications row.
Cases named "KNOWN:" are listed but not counted (deliberate differences / legs not yet ported).
Last line: "FAILS: n".

env: PY_URL RS_URL PYB_URL RSB_URL STUB_PY STUB_RS DB_PY DB_RS, *_PRIV keys (GATEWAY IDENTITY
INVENTORY ZABBIX POSTURE ROGUE), SERVICE_JWT_SECRET, DB_*; C1_ONLY=substring runs only matching cases.
"""
import asyncio
import json
import os
import re
import time

import asyncpg
import httpx
import jwt

import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)
from libs.servicetoken.signed import AUTOMATION_INTERNAL_AUDIENCE, CREDENTIAL_AUDIENCE, mint_signed

SECRET = os.environ["SERVICE_JWT_SECRET"]
SVC = "automation-service"
ONLY = os.environ.get("C1_ONLY", "")
SIDES = {
    "py": dict(url=os.environ["PY_URL"], urlb=os.environ["PYB_URL"], stub=os.environ["STUB_PY"], db=os.environ["DB_PY"]),
    "rs": dict(url=os.environ["RS_URL"], urlb=os.environ["RSB_URL"], stub=os.environ["STUB_RS"], db=os.environ["DB_RS"]),
}
CALLERS = {"idn": ("identity-service", "IDENTITY"), "inv": ("inventory-service", "INVENTORY"),
           "zbx": ("zabbix-integration-service", "ZABBIX"), "pos": ("posture-service", "POSTURE")}

R_RUN = "/api/v1/internal/job-runs"
R_NOT = "/api/v1/internal/notifications"
R_FACTS = "/api/v1/internal/posture/facts-runs"
R_HOST = "/api/v1/internal/posture/host-runs"
R_HTPL = "/api/v1/internal/posture/hook-templates/"
R_HOOK = "/api/v1/internal/posture/hook-runs"
R_TC = "/api/v1/test-connection"


def tok(aud=SVC, secret=None):
    now = int(time.time())
    return jwt.encode({"iss": "api-gateway", "aud": aud, "iat": now, "exp": now + 60}, secret or SECRET, algorithm="HS256")


def caller(who, aud=AUTOMATION_INTERNAL_AUDIENCE, key=None, ttl=60):
    iss, env = CALLERS.get(who, (who, None))
    return mint_signed(iss, aud, key or os.environ[f"{env}_PRIV"], ttl_seconds=ttl)


def H(svc=True, who=None, user=None, role="admin", **extra):
    h = {}
    if svc is True:
        h["X-Service-Token"] = tok()
    elif svc:
        h["X-Service-Token"] = svc
    if who:
        h["X-Caller-Token"] = caller(who) if who in CALLERS else who
    if user is not None:
        h.update(gateway_identity_header(SVC, {"X-User-Id": user, "X-User-Role": role}, os.environ["GATEWAY_PRIV"]))
    h.update(extra)
    return h


UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00")
SEEDED_TS = "2026-01-02T03:04:05.123456+00:00"


class Norm:
    def __init__(self):
        self.ids = {}

    def __call__(self, v: str) -> str:
        v = UUID.sub(lambda m: self.ids.setdefault(m.group(0), f"<ID{len(self.ids)+1}>"), v)
        return TS.sub(lambda m: m.group(0) if m.group(0) == SEEDED_TS else "<TS>", v)


DISPATCHED = {"pending", "running", "success", "failed", "error", "timeout"}
UPSTREAM_INTERNAL = re.compile(r"^/api/v1/internal/(hosts/check-production|users/.*/roles|audit)$")


class Phase:
    def __init__(self, side):
        self.side, self.cfg = side, SIDES[side]
        self.url, self.stub = self.cfg["url"], self.cfg["stub"]
        self.norm = Norm()
        self.out = {}
        self.client = httpx.Client(timeout=60)
        self.loop = asyncio.new_event_loop()
        self.conn = self.loop.run_until_complete(asyncpg.connect(
            host=os.environ["DB_HOST"], port=int(os.environ.get("DB_PORT", "5432")), user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"], database=self.cfg["db"]))
        self.last = None

    def q(self, sql, *a):
        return self.loop.run_until_complete(self.conn.fetch(sql, *a))

    def x(self, sql, *a):
        return self.loop.run_until_complete(self.conn.execute(sql, *a))

    def runs(self):
        return {r["id"]: dict(r) for r in self.q(
            "SELECT id, triggered_by, status, params::text AS params, output_lines::text AS output_lines FROM za_job_runs")}

    def notifs(self):
        return {r["id"]: dict(r) for r in self.q(
            "SELECT id, user_id, severity, title, message, source_type, source_id, read_at FROM za_notifications")}

    def key(self, name):
        n, i = name, 2
        while name in self.out:
            name, i = f"{n}#{i}", i + 1
        return name

    def R(self, name, method, path, headers=None, body=None, content=None, base=None, tc=False, ctype=None):
        """One request; returns the parsed JSON answer (or None)."""
        if ONLY and ONLY not in name:
            return None
        self.client.delete(self.stub + "/_log")
        before_runs, before_notifs = self.runs(), self.notifs()
        hdrs = dict(headers or {})
        hdrs.setdefault("Connection", "close")
        if body is not None:
            content = json.dumps(body).encode()
            hdrs.setdefault("content-type", ctype or "application/json")
        try:
            r = self.client.request(method, (base or self.url) + path, headers=hdrs, content=content)
            status, text, ct = r.status_code, r.text, r.headers.get("content-type")
        except httpx.HTTPError as e:
            status, text, ct = f"EXC {type(e).__name__}", "", None
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        entry = {"status": status, "ctype": ct, "body": self.norm(text)}
        # what the handler itself sent upstream
        ups = []
        for e in self.client.get(self.stub + "/_log").json():
            p = e["path"]
            if tc:
                if not (p.startswith("/api/v1/internal/hosts/") and p != "/api/v1/internal/hosts/check-production"
                        or p.startswith("/api/v1/credentials") or p.startswith("/api/v1/internal/credentials/")):
                    continue
            else:
                if not UPSTREAM_INTERNAL.match(p):
                    continue
                if p.endswith("/audit") and json.loads(e["body"]).get("action") != "job.approve":
                    continue
            ups.append({k: self.norm(v) if isinstance(v, str) else v for k, v in e.items()})
        entry["upstream"] = ups
        # rows
        after = self.runs()
        order = lambda rid: (text.find(rid) if rid in text else 10**9, after[rid]["params"])  # noqa: E731
        new = []
        for rid in sorted((i for i in after if i not in before_runs), key=order):
            row = after[rid]
            new.append({"id": self.norm(rid), "triggered_by": self.norm(row["triggered_by"]),
                        "status": "<dispatched>" if row["status"] in DISPATCHED else row["status"],
                        "params": self.norm(row["params"])})
        cancelled = []
        for rid in sorted(i for i in after if i in before_runs):
            if after[rid]["status"] == "cancelled" and before_runs[rid]["status"] != "cancelled":
                cancelled.append({"id": self.norm(rid), "output_lines": self.norm(after[rid]["output_lines"])})
        if new:
            entry["new_runs"] = new
        if cancelled:
            entry["cancelled"] = cancelled
        nn = [{k: v for k, v in n.items() if k != "id"} for i, n in self.notifs().items()
              if i not in before_notifs and n["source_type"] not in ("job_run", "job")]
        if nn:
            entry["new_notifications"] = nn
        self.out[self.key(name)] = entry
        self.last = parsed
        return parsed

    # ------------------------------------------------------------------ seed

    def seed(self):
        x = self.x
        x("INSERT INTO za_projects (id, name, description, source_type, git_url, git_branch, created_at, updated_at) "
          "VALUES ('prj-c1','c1','', 'local','','main',now(),now())")

        def tpl(tid, name, action, enabled=True, requires_approval=False, default_params=None, allowed=None,
                script="", playbook="", hosts=None, cred=None, created_by=None, editors=None, timeout=None,
                updated=SEEDED_TS, created="2026-01-01T00:00:00+00:00"):
            x("INSERT INTO za_job_templates (id, project_id, name, description, action_type, playbook_path, script_content, "
              "target_scope, target_host_ids, survey_schema, default_params, allowed_param_keys, quick_action, enabled, "
              "created_by, editor_ids, timeout_seconds, retry_count, retry_delay_seconds, max_parallel, requires_approval, "
              "chain_steps, created_at, updated_at, credential_id) VALUES ($1,'prj-c1',$2,'', $3, $4, $5, 'hosts', $6::json, "
              "'{}'::json, $7::json, $8::json, false, $9, $10, $11::json, $12, 0, 30, 1, $13, '[]'::json, "
              "$14::text::timestamptz, $15::text::timestamptz, $16)",
              tid, name, action, playbook, script, json.dumps(hosts or []), json.dumps(default_params or {}),
              json.dumps(allowed or []), enabled, created_by, None if editors is None else json.dumps(editors),
              timeout, requires_approval, created, updated, cred)

        tpl("tpl-web", "Webhook job", "bash_script", default_params={"foo": "d", "_secret": "x", "bar": 1},
            allowed=["foo"], script="echo hi", hosts=["h1"], cred="cred-1")
        tpl("tpl-nohosts", "No hosts", "bash_script", script="echo none")
        tpl("tpl-pkg", "Pkg copy", "package_ops", created="2030-01-01T00:00:00+00:00")
        tpl("tpl-hook", "Drain", "bash_script", default_params={"x": 1, "_y": 2, "run_local": True},
            script="drain", cred="cred-h", created_by="ed-1", editors=["ed-2", "ed-1", ""], timeout=600)
        tpl("tpl-hook-appr", "Undrain", "ansible_playbook", requires_approval=True, playbook="site.yml")
        tpl("tpl-hook-off", "it's off", "bash_script", enabled=False, script="x")
        tpl("tpl-hook-q", "a'b\"c", "bash_script", script="x", updated="2026-02-02T00:00:00+00:00")
        tpl("tpl-salt", "Salt", "salt_ssh")
        tpl("tpl-ans", "Vars", "ansible_playbook", allowed=["msg"], playbook="site.yml")
        posture = self.q("SELECT id FROM za_job_templates WHERE action_type='posture_facts' ORDER BY created_at LIMIT 1")[0]["id"]
        pkg = self.q("SELECT id FROM za_job_templates WHERE action_type='package_ops' ORDER BY created_at LIMIT 1")[0]["id"]

        def run(rid, tid, status, params, triggered="user:seed", lines=None, exit_code=None,
                started="2026-01-03T00:00:00+00:00", ended=None, lines_raw=None):
            x("INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, host_results, "
              "exit_code, started_at, ended_at) VALUES ($1,$2,$3,$4,$5::json,$6::json,'{}'::json,$7,$8::text::timestamptz,$9::text::timestamptz)",
              rid, tid, triggered, status, json.dumps(params), lines_raw or json.dumps(lines or []), exit_code, started, ended)

        run("run-pa-1", posture, "pending_approval", {"_target_host_ids": ["pa-1"]})
        op = lambda o, **a: {"op": o, "args": a}  # noqa: E731
        run("run-hr-1", pkg, "pending_approval", {"_target_host_ids": ["hr-1"], "_op_token": "tok-reuse-01",
                                                  "_host_op": op("install", packages=[{"name": "vim"}])})
        run("run-hr-2", pkg, "running", {"_target_host_ids": ["hr-2"], "_op_token": "tok-stale-01",
                                         "_host_op": op("upgrade")}, lines=["was running"])
        run("run-hr-3", pkg, "pending_approval", {"_target_host_ids": ["hr-3"], "_op_token": "tok-other-01",
                                                  "_host_op": op("install", packages=[{"name": "a"}])})
        run("run-hr-3p", pkg, "pending_approval", {"_target_host_ids": ["hr-3"], "_op_token": "tok-plan-01",
                                                   "_host_op": op("plan", packages=[{"name": "a"}])})
        run("run-appr", pkg, "error", {"_target_host_ids": ["prod-hr2"], "_op_token": "tok-appr-0001",
                                       "_host_op": op("install", packages=[{"name": "vim"}]), "_approved_by": "admin-x"})
        run("run-hr-4", pkg, "pending_approval", {"_target_host_ids": ["prod-hr4"], "_op_token": "tok-pend-04",
                                                  "_host_op": op("install")})
        run("run-hr-5a", pkg, "pending_approval", {"_target_host_ids": ["hr-5"], "_op_token": "tok-x-0005",
                                                   "_host_op": op("install")})
        run("run-hr-5b", pkg, "pending_approval", {"_target_host_ids": ["hr-5"], "_op_token": "tok-me-0005",
                                                   "_host_op": op("install")})
        run("run-get-1", "tpl-web", "failed", {}, lines=["a", "b"], exit_code=3, ended="2026-01-03T00:01:00.5+00:00")
        run("run-get-null", "tpl-web", "success", {}, lines_raw="null", started=None)
        self.posture_id = posture


def scenario(p: Phase):
    R = p.R
    pos, zbx, inv = H(who="pos"), H(who="zbx"), H(who="inv")

    # ------------------------------------------------------------ test-connection (before any dispatch)
    U = lambda: H(user="u-1")  # noqa: E731
    R("tc no user", "POST", R_TC, H(), {"host_id": "h-ok"}, tc=True)
    R("tc no svc token", "POST", R_TC, H(svc=False, user="u-1"), {"host_id": "h-ok"}, tc=True)
    R("tc no svc no user bad body", "POST", R_TC, {}, {"credential_id": 1}, tc=True)
    R("tc bad svc token", "POST", R_TC, H(svc="x.y.z", user="u-1"), {"host_id": "h-ok"}, tc=True)
    R("tc body errors", "POST", R_TC, U(), {"host_id": 5, "credential_id": []}, tc=True)
    R("tc missing body", "POST", R_TC, U(), tc=True)
    R("tc bad json", "POST", R_TC, U(), content=b"{nope", tc=True)
    R("tc host 404", "POST", R_TC, U(), {"host_id": "h-none"}, tc=True)
    R("tc host 307", "POST", R_TC, U(), {"host_id": "h-307"}, tc=True)
    R("tc host junk", "POST", R_TC, U(), {"host_id": "h-junk"}, tc=True)
    R("tc no creds", "POST", R_TC, U(), {"host_id": "h-ok-none"}, tc=True)
    R("tc creds 404", "POST", R_TC, U(), {"host_id": "h-ok-404"}, tc=True)
    R("tc creds dict", "POST", R_TC, U(), {"host_id": "h-ok-dict"}, tc=True)
    R("tc creds str", "POST", R_TC, U(), {"host_id": "h-ok-str"}, tc=True)
    R("tc creds noid", "POST", R_TC, U(), {"host_id": "h-ok-noid"}, tc=True)
    R("tc creds falsy id", "POST", R_TC, U(), {"host_id": "h-ok-falsy"}, tc=True)
    R("tc secret 404", "POST", R_TC, U(), {"host_id": "h-ok-c404"}, tc=True)
    R("tc secret junk", "POST", R_TC, U(), {"host_id": "h-ok-cjunk"}, tc=True)
    R("tc given cred 404", "POST", R_TC, U(), {"host_id": "h-ok", "credential_id": "c-404"}, tc=True)
    R("tc empty cred falls back", "POST", R_TC, U(), {"host_id": "h-ok-c404", "credential_id": ""}, tc=True)
    R("tc ansible leg, secret without the secret key (500 on both)", "POST", R_TC, U(), {"host_id": "h-ok"}, tc=True)
    R("tc ansible leg int id", "POST", R_TC, U(), {"host_id": "h-ok-intid"}, tc=True)
    R("KNOWN: tc ansible leg null secret (no ansible-playbook in this harness's rust container; b2 t01/t02 cover the leg)", "POST", R_TC, U(), {"host_id": "h-ok-cnull"}, tc=True)
    R("KNOWN: tc host id with ? is one path segment in rust", "POST", R_TC, U(), {"host_id": "h-ok-none?x=1"}, tc=True)
    R("tc host id with slash", "POST", R_TC, U(), {"host_id": "a/b"}, tc=True)
    # Python puts the raw id into inventory's internal path (httpx resolves dot segments): the
    # lookups below reach a different inventory route than the one named. Rust: one segment / refused.
    R("KNOWN: tc host id traversal (python resolves ..)", "POST", R_TC, U(), {"host_id": "x/../h-ok-none"}, tc=True)
    R("KNOWN: tc host id .. (python calls /internal/)", "POST", R_TC, U(), {"host_id": ".."}, tc=True)
    R("KNOWN: tc credential id traversal", "POST", R_TC, U(), {"host_id": "h-ok", "credential_id": "../../hosts/h-ok-none?x="}, tc=True)

    # ------------------------------------------------------------ auth matrix (body {} -> 422 once admitted)
    routes = [("job-runs", "POST", R_RUN), ("notifications", "POST", R_NOT), ("facts", "POST", R_FACTS),
              ("get-run", "GET", R_RUN + "/nope"), ("host-runs", "POST", R_HOST), ("collected", "POST", R_HOST + "/nope/collected"), ("hook-tpl", "GET", R_HTPL + "nope"),
              ("hook-runs", "POST", R_HOOK)]
    variants = [
        ("no caller", H()), ("empty caller", H(**{"X-Caller-Token": ""})), ("garbage caller", H(who="abc.def")),
        *[(f"caller {w}", H(who=w)) for w in CALLERS],
        ("forged posture", H(who=caller("pos", key=os.environ["ROGUE_PRIV"]))),
        ("wrong audience", H(who=caller("pos", aud=CREDENTIAL_AUDIENCE))),
        ("expired", H(who=caller("pos", ttl=-120))),
        ("issuer automation", H(who=mint_signed(SVC, AUTOMATION_INTERNAL_AUDIENCE, os.environ["ROGUE_PRIV"]))),
        ("no svc token, posture", H(svc=False, who="pos")), ("bad svc token", H(svc=tok(aud="identity-service"), who="pos")),
        ("nothing", {}),
    ]
    for rn, m, path in routes:
        for vn, h in variants:
            R(f"auth {rn} / {vn}", m, path, h, {} if m == "POST" else None)
        # pair B: only posture's key is configured
        for w in ("pos", "idn", "zbx"):
            R(f"authB {rn} / {w}", m, path, H(who=w), {} if m == "POST" else None, base=p.cfg["urlb"])

    # ------------------------------------------------------------ precedence
    R("prec bad json, no headers", "POST", R_FACTS, {}, content=b'{"host_ids": [')
    R("prec non-utf8 body", "POST", R_FACTS, pos, content=b'\xff\xfe')
    R("prec text/plain json", "POST", R_FACTS, pos, {"host_ids": ["a"], "requested_by": "u"}, ctype="text/plain")
    R("prec list body", "POST", R_FACTS, pos, [1])
    R("prec string body", "POST", R_FACTS, pos, "x")
    R("prec null body", "POST", R_FACTS, pos, content=b"null")
    R("prec no svc, valid caller, bad body", "POST", R_FACTS, H(svc=False, who="pos"), {"host_ids": [1]})

    # ------------------------------------------------------------ validation
    R("val job-runs types", "POST", R_RUN, zbx, {"job_template_id": 1, "triggered_by": None, "params": [],
                                                  "target_host_ids": "x", "accountable_user_ids": [1, "a", None]})
    R("val job-runs missing", "POST", R_RUN, zbx, {"params": {"a": 1}})
    R("val notif types", "POST", R_NOT, inv, {"severity": "high", "title": "x" * 301, "message": 5,
                                             "source_type": "y" * 31, "source_id": "z" * 37, "user_id": 3})
    R("val notif null severity", "POST", R_NOT, inv, {"severity": None, "title": None, "message": None, "source_id": None})
    R("val facts empty", "POST", R_FACTS, pos, {"host_ids": [], "requested_by": ""})
    R("val facts too long", "POST", R_FACTS, pos, {"host_ids": ["a"] * 1000 + [1], "requested_by": "x" * 37})
    R("val facts approval str", "POST", R_FACTS, pos, {"host_ids": [1, "a"], "requested_by": "u", "approval": "x"})
    R("val facts approval list", "POST", R_FACTS, pos, {"host_ids": ["a"], "requested_by": "u", "approval": [1]})
    R("val facts approval fields", "POST", R_FACTS, pos, {"host_ids": ["a"], "requested_by": "u", "approval": {
        "reference": "", "approved_by": "x" * 37, "accountable_user_ids": "no"}})
    R("val facts approval empty", "POST", R_FACTS, pos, {"host_ids": ["a"], "requested_by": "u", "approval": {}})
    R("val facts approval too many", "POST", R_FACTS, pos, {"host_ids": ["a"], "requested_by": "u", "approval": {
        "reference": "r", "approved_by": "a", "accountable_user_ids": [str(i) for i in range(201)]}})
    R("val host-runs", "POST", R_HOST, pos, {"action": "reboot", "op": "", "args": [], "host_id": "", "token": "short",
                                             "requested_by": "x" * 37, "accountable_user_ids": [None]})
    R("val host-runs missing", "POST", R_HOST, pos, {})
    R("val host-runs long op", "POST", R_HOST, pos, {"action": "host_reboot", "op": "o" * 21, "host_id": "h",
                                                     "token": "t" * 81, "requested_by": "u"})
    R("val hook-runs", "POST", R_HOOK, pos, {"job_template_id": "", "expect_updated_at": "x" * 41, "host_id": "h",
                                             "requested_by": "u", "extra_vars": [], "timeout_minutes": 0})
    for tm in ("abc", 121, 2.5, True, "5", 5.0, None, "1_0", " 7 "):
        R(f"val hook timeout {tm!r}", "POST", R_HOOK, pos, {"job_template_id": "missing", "expect_updated_at": "x",
                                                            "host_id": "h", "requested_by": "u", "timeout_minutes": tm})

    # ------------------------------------------------------------ job-runs
    R("run missing template", "POST", R_RUN, zbx, {"job_template_id": "nope", "triggered_by": "zabbix:1"})
    R("run patching only", "POST", R_RUN, zbx, {"job_template_id": "tpl-pkg", "triggered_by": "zabbix:1"})
    R("run reserved param", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:1",
                                                "params": {"script_content": "rm -rf /", "playbook_path": "x"}})
    # A caller cannot move a bash template onto the service host, nor put Jinja markup in a playbook's vars.
    R("run caller run_local", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:1",
                                                  "params": {"foo": "v", "run_local": True}})
    R("run caller inline_script", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:1",
                                                      "params": {"inline_script": "id"}})
    R("run playbook markup", "POST", R_RUN, zbx, {"job_template_id": "tpl-ans", "triggered_by": "zabbix:1",
                                                 "params": {"msg": {"k": ["{{ lookup('pipe','id') }}"]}}})
    for n in ("run caller run_local", "run caller inline_script", "run playbook markup"):
        MUST[n] = (400, [], ['"new"', "<dispatched>"])
    # A disabled template does not run; a template that requires approval is gated on any host.
    R("run disabled template", "POST", R_RUN, zbx, {"job_template_id": "tpl-hook-off", "triggered_by": "zabbix:1"})
    MUST["run disabled template"] = (400, ["template is disabled"], ["<dispatched>", "pending_approval"])
    R("run requires approval gated", "POST", R_RUN, zbx, {"job_template_id": "tpl-hook-appr", "triggered_by": "zabbix_event:2",
                                                         "target_host_ids": ["h2"], "accountable_user_ids": ["user-1"]})
    MUST["run requires approval gated"] = (202, ["pending_approval"], ["<dispatched>"])
    R("run requires approval no hosts gated", "POST", R_RUN, inv, {"job_template_id": "tpl-hook-appr", "triggered_by": "system:rotation"})
    MUST["run requires approval no hosts gated"] = (202, ["pending_approval"], ["<dispatched>"])
    R("run requires approval admin waived", "POST", R_RUN, zbx, {"job_template_id": "tpl-hook-appr", "triggered_by": "user:admin-1",
                                                                "target_host_ids": ["h2"]})
    MUST["run requires approval admin waived"] = (202, ["_approval_waived", "template requires approval"], ["pending_approval", "production host"])
    R("run requires approval admin waived prod", "POST", R_RUN, zbx, {"job_template_id": "tpl-hook-appr",
                                                                     "triggered_by": "user:admin-1", "target_host_ids": ["prod-1"]})
    MUST["run requires approval admin waived prod"] = (202, ["_approval_waived", "template requires approval", "production host"], ["pending_approval"])
    R("run control param", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:1", "params": {"_z": 1, "_a": 2}})
    R("run unknown params", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:1", "params": {"zz": 1, "nope": 2}})
    R("run ok template hosts", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix_event:9",
                                                   "params": {"foo": "v"}, "accountable_user_ids": ["ed-1", "ed-1", ""]})
    R("run ok no hosts", "POST", R_RUN, inv, {"job_template_id": "tpl-nohosts", "triggered_by": "system:rotation"})
    R("run prod gated", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix_event:1",
                                            "target_host_ids": ["prod-1", "h2"], "accountable_user_ids": ["user-1"]})
    R("run prod user admin waived", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "user:admin-1",
                                                        "target_host_ids": ["prod-1"], "accountable_user_ids": ["user-1"]})
    R("run prod manual trigger admins", "POST", R_RUN, zbx, {"job_template_id": "tpl-web",
                                                            "triggered_by": "manual_trigger:b1:admin-2",
                                                            "target_host_ids": ["prod-1"], "accountable_user_ids": ["admin-3"]})
    R("run prod one inactive", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:2",
                                                   "target_host_ids": ["prod-1"], "accountable_user_ids": ["admin-3", "inactive-1"]})
    R("run prod no deciders", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "schedule:5",
                                                  "target_host_ids": ["prod-1"]})
    R("run prod identity junk", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "user:idjunk-1",
                                                    "target_host_ids": ["prod-1"]})
    # third review round (alpha.12): a run asked for in a person's name needs that person's own grants
    PERSON = lambda who, hosts, **kw: {"job_template_id": "tpl-web", "triggered_by": f"manual_trigger:b9:{who}",   # noqa: E731
                                       "target_host_ids": hosts, **kw}
    R("person: no grant on the host", "POST", R_RUN, zbx, PERSON("user-nohost-1", ["h-ok"]))
    R("person: host not granted", "POST", R_RUN, zbx, PERSON("user-1", ["h-ok", "deny-1"]))
    R("person: unknown user", "POST", R_RUN, zbx, PERSON("ghost-1", ["h-ok"]))
    R("person: disabled user", "POST", R_RUN, zbx, PERSON("inactive-1", ["h-ok"]))
    R("person: nobody named", "POST", R_RUN, zbx, PERSON("", ["h-ok"]))
    R("person: user form with no id", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "user:", "target_host_ids": ["h-ok"]})
    R("person: identity down", "POST", R_RUN, zbx, PERSON("user-authzdown-1", ["h-ok"]))
    R("person: roles unreadable", "POST", R_RUN, zbx, PERSON("idjunk-2", ["h-ok"]))
    R("person: host's own credential not granted", "POST", R_RUN, zbx, {**PERSON("user-1", ["h-linkdeny-2"]), "job_template_id": "tpl-nohosts"})   # no pinned credential: the host's own is used
    R("person: inventory cannot name the host's credential", "POST", R_RUN, zbx, {**PERSON("user-1", ["h-invdown-2"]), "job_template_id": "tpl-nohosts"})
    R("person: user form, no grant", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "user:user-nohost-2", "target_host_ids": ["h-ok"]})
    R("person: bare id, no grant", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "user-nohost-3", "target_host_ids": ["h-ok"]})
    R("person: with the grants", "POST", R_RUN, zbx, PERSON("user-1", ["h-ok"]))
    R("person: with the grants, host's own credential", "POST", R_RUN, zbx, {**PERSON("user-1", ["h-ok"]), "job_template_id": "tpl-nohosts"})
    R("person: pinned credential replaces the host's own", "POST", R_RUN, zbx, PERSON("user-1", ["h-linkdeny-3"]))
    R("person: admin is not checked", "POST", R_RUN, zbx, PERSON("admin-3", ["deny-1"]))
    R("machine trigger with nobody on record runs", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix_event:77",
                                                                        "target_host_ids": ["deny-1"]})
    for n in ("person: no grant on the host", "person: user form, no grant", "person: bare id, no grant"):
        MUST[n] = (403, ["not authorized for host h-ok"], ["<dispatched>", '"new"'])
    MUST["person: host not granted"] = (403, ["not authorized for host deny-1"], ["<dispatched>", '"new"'])
    for n in ("person: unknown user", "person: disabled user", "person: nobody named", "person: user form with no id"):
        MUST[n] = (403, [], ["<dispatched>", '"new"'])
    for n in ("person: identity down", "person: roles unreadable", "person: inventory cannot name the host's credential"):
        MUST[n] = (503, [], ["<dispatched>", '"new"'])
    MUST["person: host's own credential not granted"] = (403, ["credential not authorized for host h-linkdeny-2"], ["<dispatched>", '"new"'])
    MUST["person: with the grants"] = (202, [], ["not authorized"])
    MUST["person: with the grants, host's own credential"] = (202, [], ["not authorized"])
    MUST["person: pinned credential replaces the host's own"] = (202, [], ["not authorized"])
    MUST["person: admin is not checked"] = (202, [], ["not authorized"])
    MUST["machine trigger with nobody on record runs"] = (202, [], ["not authorized"])
    R("run inventory down fails closed", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:3",
                                                             "target_host_ids": ["invdown-1"]})
    R("run inventory junk", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:3",
                                                "target_host_ids": ["invjunk-1"]})
    R("run inventory list answer", "POST", R_RUN, zbx, {"job_template_id": "tpl-web", "triggered_by": "zabbix:3",
                                                       "target_host_ids": ["invlist-1"]})

    # ------------------------------------------------------------ notifications
    R("notif minimal", "POST", R_NOT, inv, {"title": "Rotation due"})
    R("notif full", "POST", R_NOT, H(who="idn"), {"user_id": "u-9", "severity": "critical", "title": "Login spike",
                                                  "message": "ünïcode ✓", "source_type": "security", "source_id": "s" * 36})
    R("notif medium broadcast", "POST", R_NOT, pos, {"user_id": None, "severity": "medium", "title": "", "message": ""})

    # ------------------------------------------------------------ facts-runs
    R("facts two hosts dedupe", "POST", R_FACTS, pos, {"host_ids": ["f-1", "f-1", "f-2"], "requested_by": "user-1"})
    R("facts prod gated", "POST", R_FACTS, pos, {"host_ids": ["prod-f1"], "requested_by": "user-1"})
    R("facts prod reused while waiting", "POST", R_FACTS, pos, {"host_ids": ["prod-f1", "f-9"], "requested_by": "user-1"})
    R("facts admin supersedes waiting", "POST", R_FACTS, pos, {"host_ids": ["prod-f1"], "requested_by": "admin-1"})
    R("facts approval supersedes", "POST", R_FACTS, pos, {"host_ids": ["pa-1"], "requested_by": "user-1",
                                                         "approval": {"reference": "RO-1", "approved_by": "admin-9"}})
    R("facts approval on prod audited", "POST", R_FACTS, pos, {"host_ids": ["prod-f2"], "requested_by": "user-1",
                                                              "approval": {"reference": "RO-2", "approved_by": "admin-9",
                                                                           "accountable_user_ids": ["ed-1"]}})
    R("facts approver accountable rolls back", "POST", R_FACTS, pos, {
        "host_ids": ["f-3", "prod-f3"], "requested_by": "user-1",
        "approval": {"reference": "RO-3", "approved_by": "user-1"}})
    R("facts approver in accountable list", "POST", R_FACTS, pos, {
        "host_ids": ["prod-f3"], "requested_by": "user-1",
        "approval": {"reference": "RO-3", "approved_by": "ed-7", "accountable_user_ids": ["x", "ed-7"]}})
    R("facts audit down 503", "POST", R_FACTS, pos, {"host_ids": ["prod-f4"], "requested_by": "user-1",
                                                     "approval": {"reference": "RO-4", "approved_by": "noaudit-1"}})
    R("facts admin on prod waived", "POST", R_FACTS, pos, {"host_ids": ["prod-f6"], "requested_by": "admin-1"})
    p.x("UPDATE za_job_templates SET default_params = '{\"use_sudo\": true, \"other\": 1, \"sudo_credential_id\": \"sc\"}'::json "
        "WHERE id = $1", p.posture_id)
    R("facts tunable params", "POST", R_FACTS, pos, {"host_ids": ["f-5"], "requested_by": "user-2"})
    p.x("UPDATE za_job_templates SET default_params = '{}'::json WHERE id = $1", p.posture_id)
    first = R("facts slow host", "POST", R_FACTS, pos, {"host_ids": ["slow-f1"], "requested_by": "user-1"})
    time.sleep(0.7)
    R("facts slow host reused live", "POST", R_FACTS, pos, {"host_ids": ["slow-f1"], "requested_by": "user-1"})

    # ------------------------------------------------------------ get run
    rd = H(who="zbx")
    R("get seeded run", "GET", R_RUN + "/run-get-1", rd)
    R("get run null lines", "GET", R_RUN + "/run-get-null", H(who="pos"))
    R("get missing run", "GET", R_RUN + "/nope", rd)
    if first and first.get("runs"):
        R("get live run", "GET", R_RUN + "/" + first["runs"][0]["run_id"], rd)

    # ------------------------------------------------------------ host-runs
    def hr(name, host, token, op="install", action="package_ops", args=None, who="user-1", **kw):
        body = {"action": action, "op": op, "args": {"packages": [{"name": "vim"}]} if args is None else args,
                "host_id": host, "token": token, "requested_by": who, **kw}
        return R(name, "POST", R_HOST, pos, body)

    hr("hr bad token", "hr-0", "-badtoken")
    hr("hr bad token chars", "hr-0", "tok_with_underscore")
    hr("hr unknown op", "hr-0", "tok-0000-01", op="frobnicate")
    hr("hr packages not list", "hr-0", "tok-0000-01", args={"packages": "x"})
    hr("hr unknown arg", "hr-0", "tok-0000-01", args={"zzz": 1, "aaa": 2})
    hr("hr protected remove", "hr-0", "tok-0000-01", op="remove", args={"packages": [{"name": "bash"}]})
    hr("hr unhashable slug", "hr-0", "tok-0000-01", op="repo_apply", args={"repos": [{"slug": ["a"]}]})
    hr("hr reboot bad status", "hr-0", "tok-0000-01", action="host_reboot", op="snapshot", args={"health_status": 99})
    hr("hr reboot bool status", "hr-0", "tok-0000-01", action="host_reboot", op="snapshot", args={"health_status": True})
    hr("hr policy bad content", "hr-0", "tok-0000-01", action="server_policy", op="policy_check", args={"content": 5})
    p.x("UPDATE za_job_templates SET enabled = false WHERE action_type = 'server_policy'")
    hr("hr disabled template", "hr-0", "tok-0000-01", action="server_policy", op="policy_check",
       args={"content": {}, "label": "x"})
    p.x("UPDATE za_job_templates SET enabled = true WHERE action_type = 'server_policy'")
    hr("hr reuse waiting token", "hr-1", "tok-reuse-01")
    hr("hr stale token superseded", "hr-2", "tok-stale-01", op="upgrade", args={})
    hr("hr approval supersedes others", "hr-3", "tok-new-0003", approval={"reference": "REF-1", "approved_by": "admin-9"})
    hr("hr prod gated", "prod-hr1", "tok-prod-0001")
    hr("hr prod admin waived", "prod-hr1b", "tok-prod-0002", who="admin-1")
    hr("hr prod read-only gated too", "prod-hr1c", "tok-prod-0003", op="plan")
    hr("hr earlier approver", "prod-hr2", "tok-appr-0001")
    # The first prod-hr2 run must have ended on both sides: while it is live the same token is reused.
    for _ in range(100):
        if not p.q("SELECT 1 FROM za_job_runs WHERE status IN ('pending','running') AND params::text LIKE '%prod-hr2%'"):
            break
        time.sleep(0.1)
    time.sleep(0.3)  # LIVE_RUNS is cleared just after the final status is written
    hr("hr earlier approver other args", "prod-hr2", "tok-appr-0001", args={"packages": [{"name": "emacs"}]})
    hr("hr approver accountable rolls back", "prod-hr4", "tok-new-0004",
       approval={"reference": "REF-4", "approved_by": "user-1"})
    hr("hr reuse returns early, rolls back", "hr-5", "tok-me-0005",
       approval={"reference": "REF-5", "approved_by": "admin-9"})
    hr("hr audit down 503", "prod-hr6", "tok-new-0006", approval={"reference": "REF-6", "approved_by": "noaudit-2"})
    hr("hr approval on prod", "prod-hr7", "tok-new-0007", accountable_user_ids=["mirror-ed", "user-1"],
       approval={"reference": "REF-7", "approved_by": "admin-9", "accountable_user_ids": ["ed-2", "mirror-ed"]})
    hr("hr slow live", "slow-hr-a", "tok-slow-0001")
    time.sleep(0.5)
    hr("hr slow same token reused", "slow-hr-a", "tok-slow-0001")
    p.x("INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, host_results, started_at) "
        "SELECT 'run-hr-6', id, 'user:seed', 'pending_approval', $1::json, '[]'::json, '{}'::json, now() FROM za_job_templates "
        "WHERE action_type = 'package_ops' ORDER BY created_at LIMIT 1",
        json.dumps({"_target_host_ids": ["slow-hr-a"], "_op_token": "tok-wait-0006", "_host_op": {"op": "install", "args": {}}}))
    hr("hr busy 409 commits supersede", "slow-hr-a", "tok-busy-0001", op="upgrade", args={},
       approval={"reference": "REF-8", "approved_by": "admin-9"})
    # CIS scans (4.3): one level, nothing else; then the clean-up of a stored result
    for nm, op, args in (("no level", "cis_scan", {}), ("level 3", "cis_scan", {"level": 3}), ("level text", "cis_scan", {"level": "2"}), ("level true", "cis_scan", {"level": True}),
                         ("level 2.0", "cis_scan", {"level": 2.0}), ("more", "cis_scan", {"level": 2, "profile": "x"}), ("other op", "plan", {"level": 2})):
        hr(f"hr scan {nm}", "hr-0", "tok-scan-0001", action="benchmark_scan", op=op, args=args)
    hr("hr scan beside a live change", "slow-hr-a", "scan-0000-01", action="benchmark_scan", op="cis_scan", args={"level": 2})
    hr("hr scan", "hr-9", "scan-0000-02", action="benchmark_scan", op="cis_scan", args={"level": 1})
    done = lambda rid: f"{R_HOST}/{rid}/collected"      # noqa: E731
    for i, (action, status, lines) in enumerate((
            ("benchmark_scan", "success", ["[host:h] scanner: é", "[host:h] SEYALRUN-SCAN-BEGIN v1 gz x 1", "[host:h] AAAA", "[host:h] SEYALRUN-SCAN-END"]),
            ("benchmark_scan", "failed", ["[host:h] SEYALRUN-SCAN-ERROR no_scanner x"]), ("benchmark_scan", "success", []),
            ("benchmark_scan", "running", ["[host:h] SEYALRUN-SCAN-BEGIN v1 gz x 1"]), ("package_ops", "success", ["[host:h] SEYALRUN-SCAN-BEGIN v1 gz x 1"]))):
        rid = f"run-cis-{i}"
        p.x("INSERT INTO za_job_runs (id, job_template_id, triggered_by, status, params, output_lines, host_results, started_at) "
            f"SELECT '{rid}', id, 'user:seed', '{status}', '{{}}'::json, $1::json, '{{}}'::json, now() FROM za_job_templates WHERE action_type = '{action}' ORDER BY created_at LIMIT 1",
            json.dumps(lines))
        R(f"collected {action} {status} {len(lines)}", "POST", done(rid), pos)
        R(f"collected {action} {status} {len(lines)}, read", "GET", R_RUN + "/" + rid, pos)
        R(f"collected {action} {status} {len(lines)}, again", "POST", done(rid), pos)
        p.x(f"UPDATE za_job_runs SET status = 'success' WHERE id = '{rid}'")
    R("collected unknown run", "POST", done("nope"), pos)

    hr("hr busy read-only allowed", "slow-hr-a", "tok-plan-0001", op="plan")

    # ------------------------------------------------------------ hook templates / hook runs
    R("hook tpl", "GET", R_HTPL + "tpl-hook", pos)
    R("hook tpl approval", "GET", R_HTPL + "tpl-hook-appr", pos)
    R("hook tpl not hook", "GET", R_HTPL + "tpl-salt", pos)
    R("hook tpl missing", "GET", R_HTPL + "nope", pos)

    def hk(name, tid="tpl-hook", host="hk-1", who="user-1", expect=SEEDED_TS, **kw):
        return R(name, "POST", R_HOOK, pos, {"job_template_id": tid, "expect_updated_at": expect, "host_id": host,
                                             "requested_by": who, **kw})

    hk("hook missing template", tid="nope")
    hk("hook not a hook", tid="tpl-salt")
    hk("hook disabled", tid="tpl-hook-off")
    hk("hook changed", tid="tpl-hook-q")
    hk("hook changed empty expect", expect="2026")
    hk("hook unknown vars", extra_vars={"zeta": 1, "alpha": 2, "seyalrun_phase": "pre", "b" * 60: 3, "c": 1, "d": 1, "e": 1})
    hk("hook bad phase", extra_vars={"seyalrun_phase": "mid"})
    hk("hook bad rollout id", extra_vars={"seyalrun_rollout_id": "a/b"})
    hk("hook bad changes", extra_vars={"seyalrun_changes": [{"name": "{{ lookup('pipe','id') }}", "arch": "", "old": None, "new": "1"}]})
    big = [{"name": "p", "arch": "", "old": None, "new": "1"}] * 5200
    hk("hook vars too large", extra_vars={"seyalrun_changes": big})
    hk("hook ok", host="hk-1", accountable_user_ids=["acc-1", "ed-2"], timeout_minutes=5, extra_vars={
        "seyalrun_phase": "pre", "seyalrun_rollout_id": "ro-1",
        "seyalrun_changes": [{"name": "openssl", "arch": "amd64", "old": "3.0.1", "new": None}]})
    hk("hook ok empty vars", host="hk-2", extra_vars={})
    hk("hook requires approval gated", tid="tpl-hook-appr", host="hk-3")
    hk("hook requires approval admin waived", tid="tpl-hook-appr", host="hk-4", who="admin-1")
    hk("hook requires approval admin prod", tid="tpl-hook-appr", host="prod-hk1", who="admin-1", timeout_minutes=120)
    hk("hook approval on prod", tid="tpl-hook-appr", host="prod-hk2",
       approval={"reference": "RO-9", "approved_by": "admin-9", "accountable_user_ids": ["z-1"]})
    hk("hook prod gated", host="prod-hk3")
    hk("hook approver accountable", host="prod-hk4", approval={"reference": "RO-9", "approved_by": "user-1"})
    hk("hook audit down", host="prod-hk5", approval={"reference": "RO-9", "approved_by": "noaudit-3"})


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


def main():
    results = {}
    for side in ("py", "rs"):
        p = Phase(side)
        p.seed()
        scenario(p)
        results[side] = p.out
        time.sleep(7)  # let the slow runs end before the other side starts
    fails = known = 0
    names = list(results["py"])
    for n in names:
        a, b = results["py"].get(n), results["rs"].get(n)
        if a == b:
            continue
        if n.startswith("KNOWN:"):
            known += 1
            print(f"--- {n} (not counted)\n  py: {json.dumps(a)[:900]}\n  rs: {json.dumps(b)[:900]}")
            continue
        fails += 1
        print(f"--- DIFF {n}")
        for k in sorted(set(a or {}) | set(b or {})):
            if (a or {}).get(k) != (b or {}).get(k):
                print(f"  {k}\n    py: {json.dumps((a or {}).get(k))[:1500]}\n    rs: {json.dumps((b or {}).get(k))[:1500]}")
    fails += must_fails(results)
    print(f"cases: {len(names)}, known differences: {known}")
    print(f"FAILS: {fails}")


main()
