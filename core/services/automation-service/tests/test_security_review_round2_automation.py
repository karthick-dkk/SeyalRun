"""4.2 security review, second round: automation-service.

4  a chain is authorized on its steps' hosts and credentials, before the run exists and
   again before each step;
5  a schedule's author is authorized when it is saved, everyone on record each time it fires;
6  the template's pinned credential and the sudo / subject credentials are authorized too;
7  ansible_* variables are a superadmin's to set, wherever they come from, checked again
   at launch; the playbook is judged as YAML, and what cannot be judged is refused.

The JSON tables are shared with the Rust port (rust/crates/automation-service/tests).
"""

from __future__ import annotations

import ast
import asyncio
import json
import types

import pytest

from automation_test_util import APP, CORE, load

authz = load("_run_authz.py", "_automation_run_authz_r2")
controller = load("_controller.py", "_automation_controller_r2")
params_mod = load("_params.py", "_automation_params_r2")

CASES = CORE.parent / "rust" / "crates" / "automation-service" / "tests"
RUST = CORE.parent / "rust" / "crates" / "automation-service" / "src"


def cases(name: str) -> dict:
    return json.loads((CASES / name).read_text())


def src(rel: str) -> str:
    return (APP / rel).read_text()


def _identity(host_ids, resolve, seen):
    httpx = pytest.importorskip("httpx")

    def handler(request):
        seen.append((request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/internal/authz/host-ids":
            return httpx.Response(200, json={"host_ids": host_ids.get(request.url.params["user_id"], [])})
        return httpx.Response(200, json=resolve.get(request.url.params["host_id"], {"credential_ids": []}))

    return httpx.MockTransport(handler)


async def _no_linked(host_id):
    return []


def _kw(transport, **kw):
    return dict(transport=transport, base_url="http://identity", token="tok", **{"linked": _no_linked, **kw})


RESOLVE = {"h1": {"credential_ids": ["c1", "sudo1"]}, "h2": {"credential_ids": ["c2"]}}


# ------------------------------------------------------------------ 6: credentials

def test_run_pairs_and_real_role_tables():
    c = cases("run_authz_cases.json")
    for row in c["run_pairs"]:
        got = authz.run_pairs(row["targets"], row["mode"], row["credential_id"], row["host_credentials"],
                              row["pinned"], row["params"])
        assert [list(p) for p in got] == row["want"], row
    for row in c["real_role"]:
        assert authz.real_role_of(row["roles"]) == row["want"], row


def test_pinned_sudo_and_subject_credentials_need_a_grant():
    seen: list = []
    t = _identity({"u1": ["h1", "h2"]}, RESOLVE, seen)
    run = lambda **kw: asyncio.run(authz.authorize_run("user", "u1", ["h1"], "default", None, None, **_kw(t, **kw)))
    run(pinned_credential_id="c1", params={"sudo_credential_id": "sudo1"})
    for kw, host in (
        (dict(pinned_credential_id="c2"), "h1"),
        (dict(pinned_credential_id="c1", params={"sudo_credential_id": "c2"}), "h1"),
        (dict(pinned_credential_id="c1", params={"subject_credential_id": "c9"}), "h1"),
        (dict(params={"subject_cred_id": "c9"}), "h1"),
    ):
        with pytest.raises(authz.RunRefused) as e:
            run(**kw)
        assert (e.value.status, e.value.detail) == (403, f"credential not authorized for host {host}"), kw
    # a chosen credential replaces the pinned one: the pinned one is not asked for
    asyncio.run(authz.authorize_run("user", "u1", ["h1"], "all", "c1", None, **_kw(t, pinned_credential_id="c9")))
    # an admin is not checked
    seen.clear()
    asyncio.run(authz.authorize_run("admin", "u1", ["h1"], "default", None, None, **_kw(t, pinned_credential_id="c9")))
    assert seen == []


# ------------------------------------------------------------------ 4: chains

def _tmpl(**kw):
    base = dict(target_host_ids=[], credential_id=None, default_params={})
    return types.SimpleNamespace(**{**base, **kw})


def test_a_chain_is_authorized_on_every_steps_hosts_and_credentials():
    legs = authz.chain_legs([_tmpl(target_host_ids=["h1"], credential_id="c1"),
                             _tmpl(target_host_ids=["h2"], credential_id="c2", default_params={"sudo_credential_id": "c2"})])
    seen: list = []
    t = _identity({"u1": ["h1", "h2"], "u2": ["h1"]}, RESOLVE, seen)
    asyncio.run(authz.authorize_run("user", "u1", [], "default", None, None, **_kw(t, legs=legs)))
    assert [s[0] for s in seen].count("/api/v1/internal/authz/host-ids") == 1     # asked once per person
    with pytest.raises(authz.RunRefused) as e:      # no grant on the second step's host
        asyncio.run(authz.authorize_run("user", "u2", [], "default", None, None, **_kw(t, legs=legs)))
    assert (e.value.status, e.value.detail) == (403, "not authorized for host h2")
    bad = authz.chain_legs([_tmpl(target_host_ids=["h1"], credential_id="c2")])
    with pytest.raises(authz.RunRefused) as e:      # the step's pinned credential
        asyncio.run(authz.authorize_run("user", "u1", [], "default", None, None, **_kw(t, legs=bad)))
    assert e.value.detail == "credential not authorized for host h1"


def test_the_chain_executor_asks_again_before_each_step():
    s = src("plugins/executors/chain.py")
    at = s.index("await authorize_people(decided_by, target_host_ids,")
    assert "pinned_credential_id=step_tmpl.credential_id, params=stored_params" in s[at:at + 200]
    assert at < s.index("ZAJobRun(", at), "before the child run row"
    assert 'startswith(("user:", "schedule:"))' in s[at - 200:at]
    assert "chain stopped" in s[at:at + 500] and "return RunResult(ok=False" in s[at:at + 500]
    for rel in ("api/job_templates.py", "api/job_runs.py", "api/schedules.py"):
        assert "chain_legs(await step_templates(session, tmpl.chain_steps))" in src(rel), rel
    sch = src("scheduler.py")
    assert "steps = await step_templates(session, tmpl.chain_steps)" in sch and "legs = chain_legs(steps)" in sch
    rs = (RUST / "exec/chain.rs").read_text()
    assert rs.index("authorize_people(s, &w.decided_by, &[leg.clone()])") < rs.index("insert_run(\n")


# ------------------------------------------------------------------ 5: schedules

def _people(ids, roles, t, targets=("h1",), fail=None, **kw):
    async def fetch(asked):
        if fail:
            raise fail
        return {u: roles.get(u) for u in asked}

    return asyncio.run(authz.authorize_people(ids, list(targets), "default", None, None, fetch=fetch, **_kw(t, **kw)))


def test_everyone_on_record_must_be_allowed_what_a_schedule_does():
    httpx = pytest.importorskip("httpx")
    seen: list = []
    t = _identity({"u1": ["h1"], "u2": []}, RESOLVE, seen)
    roles = {"u1": ["user"], "u2": ["support"], "a1": ["admin", "user"], "gone": None}
    _people(["u1"], roles, t, pinned_credential_id="c1")
    _people(["a1", "u1", "u1"], roles, t)
    for ids, status, detail in (
        ([], 403, authz.NOBODY),
        ([None, ""], 403, authz.NOBODY),
        (["u1", "u2"], 403, "not authorized for host h1"),
        (["gone"], 403, "user gone is unknown or disabled"),
        (["u1", "never-heard-of"], 403, "user never-heard-of is unknown or disabled"),
    ):
        with pytest.raises(authz.RunRefused) as e:
            _people(ids, roles, t)
        assert (e.value.status, e.value.detail) == (status, detail), ids
    with pytest.raises(authz.RunRefused) as e:      # the template's credential, for a non-admin author
        _people(["u1"], roles, t, pinned_credential_id="c2")
    assert e.value.detail == "credential not authorized for host h1"
    with pytest.raises(authz.RunRefused) as e:      # roles could not be read
        _people(["u1"], roles, t, fail=httpx.ConnectError("down"))
    assert (e.value.status, e.value.detail) == (503, authz.UNCHECKED)
    # a run that reaches no host and uses no credential holds nobody to anything
    _people([], roles, t, targets=())


def test_schedules_are_authorized_when_saved_and_when_they_fire():
    s = src("api/schedules.py")
    assert s.count("await _authorize_author(request, session, user_id, ") == 2
    author = s[s.index("async def _authorize_author("):s.index("class ScheduleCreate")]
    assert 'request.headers.get("X-User-Real-Role")' in author and "await authorize_run(real_role, user_id," in author
    assert "pinned_credential_id=tmpl.credential_id" in author
    assert 'if names and real_role != "superadmin":' in author and "status_code=403" in author
    upd = s[s.index("async def update_schedule("):s.index("async def delete_schedule(")]
    assert upd.index("await _authorize_author(") < upd.index("setattr(s, k, v)")
    sch = src("scheduler.py")
    tick = sch[sch.index("async def _tick("):]
    assert tick.index("await _fire_refusal(session, tmpl, params, target_host_ids)") < tick.index("any_production_hosts(")
    assert "asked = list(params.get(ACCOUNTABLE_PARAM) or [])" in sch and "await authorize_people(asked, target_host_ids," in sch
    refuse = sch[sch.index("async def _refuse_fire("):sch.index("async def scheduler_loop(")]
    for needle in ('status="failed"', '[f"[refused] {reason}"]', 'action="job.refused"', "sched.next_run_at ="):
        assert needle in refuse, needle
    rs = (RUST / "scheduler.rs").read_text()
    fire = rs[rs.index("async fn fire("):]
    assert fire.index("authorize_people(s, &accountable, &legs)") < fire.index("any_production_hosts(")
    assert '"job.refused"' in fire and "[refused] {reason}" in fire


# ------------------------------------------------------------------ 7: ansible_* variables

def _decision():
    """runner.reserved_vars_decision, without importing the runner (redis, database)."""
    tree = ast.parse(src("runner.py"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "reserved_vars_decision")
    ns = {"_params": params_mod, "_controller": controller}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "runner.py", "exec"), ns)
    return ns["reserved_vars_decision"]


def test_reserved_vars_table():
    c = cases("reserved_vars_cases.json")
    for row in c["reserved"]:
        assert params_mod.reserved_vars(row["params"]) == row["want"], row
    for row in c["caller"]:
        assert params_mod.caller_reserved_vars(row["params"], row["defaults"]) == row["want"], row
    for row in c["template"]:
        got = params_mod.template_reserved_vars(row["default_params"], row["allowed_param_keys"], row["survey_schema"])
        assert got == row["want"], row
    for row in c["unapproved"]:
        assert params_mod.unapproved_reserved_vars(row["extra_vars"], row["approved"]) == row["want"], row
    for row in c["refusal"]:
        assert params_mod.reserved_refusal(row["names"]) == row["want"], row
    decide = _decision()
    for row in c["decision"]:
        got = decide(row["params"], row["defaults"], row["authors"], row["people"], row["roles"])
        assert got == row["want"], row


def test_reserved_vars_are_refused_where_they_enter_and_again_at_launch():
    t = src("api/job_templates.py")
    assert t.count("_check_reserved_vars(request, ") == 2
    check = t[t.index("def _check_reserved_vars("):t.index("def _check_reserved_vars(") + 500]
    assert 'request.headers.get("X-User-Real-Role") != "superadmin"' in check and "status_code=403" in check
    run = t[t.index("async def run_template("):]
    assert run.index("caller_reserved_vars(params, tmpl.default_params)") < run.index("run = ZAJobRun(")
    assert "caller_reserved_vars(params, tmpl.default_params)" in src("api/job_runs.py")
    internal = src("api/internal.py")
    at = internal.index("caller_reserved_vars(params, tmpl.default_params)")
    assert "if chosen:\n        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST" in internal[at:at + 200]
    r = src("runner.py")
    assert r.index("await _reserved_vars_refusal(run_id, request)") < r.index("await _warn_controller_run(run_id, request, template_name)")
    gate = r[r.index("async def _reserved_vars_refusal("):r.index("async def _refuse(")]
    assert "params.pop(_params.RESERVED_OK_PARAM, None)" in gate
    assert "return RESERVED_UNCHECKED" in gate and "params[_params.RESERVED_OK_PARAM] = names" in gate
    a = src("plugins/executors/ansible_playbook.py")
    assert a.index("unapproved_reserved_vars(extra_vars, request.params.get(RESERVED_OK_PARAM))") < a.index("return await run_ansible_playbook(")
    # the marker is an internal ("_") key: a caller, a stored default or a schedule cannot set it
    assert params_mod.RESERVED_OK_PARAM.startswith("_")


def test_a_playbook_is_judged_as_yaml_and_what_cannot_be_judged_is_refused():
    pytest.importorskip("yaml")
    local = lambda text: controller.runs_on_controller("ansible_playbook", {}, text)
    # forms the text match never saw
    for text in ("- hosts: [web, localhost]\n", "- hosts: web,localhost\n", "- hosts: \"{{ where }}\"\n",
                 "- hosts: all\n  tasks:\n    - command: id\n      delegate_to:\n        - localhost\n",
                 "- {hosts: all, vars: {ansible_connection: local}}\n"):
        assert local(text), text
    # unparsable, several documents, an unknown tag: fail closed
    for text in ("- hosts: all\n  tasks: [\n", "- hosts: a\n---\n- hosts: b\n", "- hosts: all\n  vars:\n    x: !vault |\n      abc\n"):
        assert local(text), text
        assert not controller.may_save("admin", "ansible_playbook", {}, text)
        assert controller.may_save("superadmin", "ansible_playbook", {}, text)
    assert not local("- hosts: web\n  tasks:\n    - ping:\n")
    assert not controller.runs_on_controller("bash_script", {}, "- hosts: all\n  tasks: [\n")
