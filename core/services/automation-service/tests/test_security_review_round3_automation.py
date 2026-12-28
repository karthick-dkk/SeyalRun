"""4.2 security review, third round: automation-service.

1  a run another service asks for (/internal/job-runs) is authorized for the person its
   triggered_by names, or for the people on record for the machine trigger, before the
   run row exists;
2  whoever saves a template is held to its hosts and credentials, and its author and
   editors are asked again when a schedule fires it and before each chain step;
3  the runs-on-server check reads ``ansible.builtin.local`` as local and a host pattern
   without its ``[subscript]``;
5  the host's own linked credential, where the run names no other login, needs a grant.

The JSON tables are shared with the Rust port (rust/crates/automation-service/tests).
"""

from __future__ import annotations

import asyncio
import json
import types

import pytest

from automation_test_util import APP, CORE, load

authz = load("_run_authz.py", "_automation_run_authz_r3")
controller = load("_controller.py", "_automation_controller_r3")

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


def _linked(by_host, asked=None, fail=None):
    async def linked(host_id):
        if asked is not None:
            asked.append(host_id)
        if fail is not None:
            raise fail
        return by_host.get(host_id, [])

    return linked


def _kw(transport, **kw):
    return dict(transport=transport, base_url="http://identity", token="tok", **kw)


RESOLVE = {"h1": {"credential_ids": ["c1", "sudo1"]}, "h2": {"credential_ids": ["c2"]}}
LINKED = {"h1": [{"id": "c1"}, {"id": "push1", "is_push_account": True}], "h2": [{"id": "c9"}]}


# ------------------------------------------------------------------ 5: the host's own credential

def test_linked_tables():
    c = cases("run_authz_cases.json")
    assert len(c["linked_hosts"]) >= 15 and len(c["linked_credential"]) >= 20
    for row in c["linked_hosts"]:
        got = authz.linked_hosts(row["targets"], row["mode"], row["credential_id"], row["host_credentials"],
                                 row["pinned"], row["action_type"])
        assert got == row["want"], row
    for row in c["linked_credential"]:
        if row["want"] == "error":
            with pytest.raises(ValueError):
                authz.linked_credential(row["creds"], row["action_type"])
        else:
            assert authz.linked_credential(row["creds"], row["action_type"]) == row["want"], row


def test_the_hosts_own_credential_needs_a_grant_when_the_run_names_no_login():
    seen: list = []
    asked: list = []
    t = _identity({"u1": ["h1", "h2"]}, RESOLVE, seen)
    run = lambda targets, mode="default", cred=None, hc=None, **kw: asyncio.run(authz.authorize_run(
        "user", "u1", targets, mode, cred, hc, **_kw(t, **{"linked": _linked(LINKED, asked), **kw})))
    run(["h1"], action_type="bash_script")              # h1's first linked credential is granted
    assert asked == ["h1"]
    with pytest.raises(authz.RunRefused) as e:          # h2's is not
        run(["h1", "h2"], action_type="bash_script")
    assert (e.value.status, e.value.detail) == (403, "credential not authorized for host h2")
    with pytest.raises(authz.RunRefused) as e:          # an account operation logs in with the push account
        run(["h1"], action_type="rotate_secret")
    assert e.value.detail == "credential not authorized for host h1"
    # a login the run names replaces the host's own: inventory is not even asked
    asked.clear()
    run(["h2"], "all", "c2", action_type="bash_script")
    run(["h2"], pinned_credential_id="c2", action_type="bash_script")
    run(["h2"], "per_host", None, {"h2": "c2"}, action_type="bash_script")
    assert asked == []
    with pytest.raises(authz.RunRefused):               # per-host choice that leaves a host out
        run(["h1", "h2"], "per_host", None, {"h1": "c1"}, action_type="bash_script")
    assert asked == ["h2"]
    # a host with nothing linked has nothing to grant; a chain logs in nowhere itself
    run(["h1"], linked=_linked({}), action_type="bash_script")
    asked.clear()
    run(["h2"], action_type="chain")
    assert asked == []
    # an admin is not checked
    seen.clear()
    asyncio.run(authz.authorize_run("admin", "u1", ["h2"], "default", None, None, **_kw(t, linked=_linked(LINKED, asked))))
    assert seen == [] and asked == []


def test_inventory_unreachable_or_odd_answer_refuses_the_run():
    httpx = pytest.importorskip("httpx")
    t = _identity({"u1": ["h1"]}, RESOLVE, [])
    for linked in (_linked({}, fail=httpx.ConnectError("down")), _linked({}, fail=ValueError("inventory-service answered 403")),
                   _linked({"h1": {"a": 1}}), _linked({"h1": "abc"}), _linked({"h1": ["c1"]}), _linked({"h1": None})):
        with pytest.raises(authz.RunRefused) as e:
            asyncio.run(authz.authorize_run("user", "u1", ["h1"], "default", None, None, **_kw(t, linked=linked)))
        assert (e.value.status, e.value.detail) == (503, authz.UNCHECKED)


def test_every_caller_says_what_kind_of_run_it_is():
    for rel in ("api/job_templates.py", "api/job_runs.py", "api/schedules.py", "scheduler.py", "api/internal.py"):
        assert "action_type=tmpl.action_type" in src(rel), rel
    assert src("plugins/executors/chain.py").count("action_type=step_tmpl.action_type") == 3    # 2 checks + the request
    fetch = src("_run_authz.py")
    fetch = fetch[fetch.index("async def inventory_linked("):fetch.index("async def authorize_run(")]
    assert '"/api/v1/credentials", params={"host_id": host_id}' in fetch and "caller_headers()" in fetch
    assert "if r.status_code != 200:" in fetch and "raise ValueError" in fetch
    rs = (RUST / "run_authz.rs").read_text()
    assert "inventory_linked(s, host_id).await?" in rs and "linked_credential(&linked_of[host_id], action.as_deref())?" in rs


# ------------------------------------------------------------------ 1: runs another service asks for

def test_trigger_people_table():
    rows = cases("run_authz_cases.json")["trigger_people"]
    assert len(rows) >= 20
    for row in rows:
        assert authz.trigger_people(row["triggered_by"], row["accountable"]) == row["want"], row
    assert authz.trigger_people(None, None) == []


def _people(ids, roles, t, targets=("h1",), **kw):
    async def fetch(asked):
        return {u: roles.get(u) for u in asked}

    return asyncio.run(authz.authorize_people(ids, list(targets), "default", None, None, fetch=fetch,
                                              **_kw(t, linked=_linked({}), **kw)))


def test_a_manual_trigger_is_held_to_the_person_who_fired_it():
    t = _identity({"u1": ["h1"], "u2": []}, RESOLVE, [])
    roles = {"u1": ["user"], "u2": ["support"], "a1": ["admin"]}
    who = lambda tb, acc=(): authz.trigger_people(tb, list(acc))
    _people(who("manual_trigger:b1:u1", ["a1"]), roles, t, pinned_credential_id="c1")
    _people(who("manual_trigger:b1:a1"), roles, t, targets=("h9",), pinned_credential_id="c9")      # an admin is not checked
    for tb, acc, kw, detail in (
        ("manual_trigger:b1:u2", ["a1"], {}, "not authorized for host h1"),                    # the binding's admin does not cover them
        ("manual_trigger:b1:u1", ["a1"], {"pinned_credential_id": "c2"}, "credential not authorized for host h1"),
        ("manual_trigger:b1:u1", [], {"params": {"sudo_credential_id": "c2"}}, "credential not authorized for host h1"),
        ("manual_trigger:b1:u1", [], {"legs": [{"target_host_ids": ["h2"]}]}, "not authorized for host h2"),
        ("user:gone", [], {}, "user gone is unknown or disabled"),
        ("manual_trigger:b1:", ["a1"], {}, "user ? is unknown or disabled"),
        ("zabbix_event:7", ["a1", "u2"], {}, "not authorized for host h1"),                     # a machine trigger: its binding's people
    ):
        with pytest.raises(authz.RunRefused) as e:
            _people(who(tb, acc), roles, t, **kw)
        assert (e.value.status, e.value.detail) == (403, detail), tb
    _people(who("zabbix_event:7", ["a1"]), roles, t)
    assert who("zabbix_event:7") == [] and who("system:rotation_due_sweep") == []      # nobody on record: see api/internal.py


def test_the_internal_endpoint_asks_before_the_run_row_exists():
    s = src("api/internal.py")
    fn = s[s.index("async def create_run_internal("):s.index("class InternalNotificationCreate")]
    at = fn.index("answerable = trigger_people(payload.triggered_by, payload.accountable_user_ids)")
    call = fn[at:fn.index("params[ACCOUNTABLE_PARAM]", at)]
    assert "if answerable:" in call and "await authorize_people(answerable, target_host_ids," in call
    assert "pinned_credential_id=tmpl.credential_id, params=params, legs=legs" in call
    assert "chain_legs(await step_templates(session, tmpl.chain_steps))" in call
    assert "raise HTTPException(status_code=exc.status, detail=exc.detail)" in call
    assert at < fn.index("ZAJobRun(") and at < fn.index("any_production_hosts(")
    assert at > fn.index("reserved_refusal(chosen)"), "judged on the merged params"
    assert "only a superadmin creates or edits a trigger" in fn[:at], "why a trigger with nobody on record runs"
    rs = (RUST / "api/internal.rs").read_text()
    at = rs.index("trigger_people(&p.triggered_by, &p.accountable_user_ids)")
    assert rs.index("authorize_people(&c.s, &answerable, &legs)", at) < rs.index("models::insert_run(", at)
    # the binding really is superadmin-only, in both services
    zb = (CORE / "services" / "zabbix-integration-service" / "app" / "api" / "trigger_bindings.py").read_text()
    assert zb.count('if role != "superadmin":') >= 2


# ------------------------------------------------------------------ 2: template authors

def _tmpl(**kw):
    base = dict(action_type="bash_script", target_host_ids=["h1"], credential_id=None, subject_credential_id=None,
                default_params={}, chain_steps=[], script_content="", playbook_path="", created_by="u1",
                editor_ids=["u1", "u2"], survey_schema={}, allowed_param_keys=[], requires_approval=False,
                approver_role=None)
    return types.SimpleNamespace(**{**base, **kw})


def test_template_people_leg_and_change():
    assert authz.template_people(_tmpl()) == ["u1", "u2"]
    assert authz.template_people(_tmpl(created_by=None, editor_ids=None)) == []
    assert authz.template_people(_tmpl(created_by="u9", editor_ids=["", None, 7, "u1", "u9"])) == ["u9", "u1"]
    assert authz.template_people(None) == []
    assert authz.without(["a", "b", "c"], ["b"]) == ["a", "c"]
    leg = authz.template_leg(_tmpl(credential_id="c1", default_params={"sudo_credential_id": "s"}, subject_credential_id="x"))
    assert leg == {"target_host_ids": ["h1"], "pinned_credential_id": "c1", "params": {"sudo_credential_id": "s"},
                   "action_type": "bash_script"}
    leg = authz.template_leg(_tmpl(action_type="rotate_secret", subject_credential_id="x"))
    assert leg["params"] == {"subject_credential_id": "x"}
    before = {k: getattr(_tmpl(), k) for k in authz.TEMPLATE_RUN_FIELDS}
    assert not authz.template_changed(before, dict(before))
    assert not authz.template_changed(before, {**before, "name": "other", "enabled": False})
    for k, v in (("action_type", "ansible_playbook"), ("target_host_ids", ["h1", "h2"]), ("credential_id", "c9"),
                 ("subject_credential_id", "s9"), ("script_content", "echo 2"), ("playbook_path", "x.yml"),
                 ("default_params", {"a": 2}), ("chain_steps", [{"template_id": "x"}]),
                 ("survey_schema", {"fields": [{"name": "x"}]}), ("allowed_param_keys", ["x"]),
                 ("requires_approval", True), ("approver_role", "support")):
        assert authz.template_changed(before, {**before, k: v}), k


def test_saving_a_template_is_authorized_for_whoever_saves_it():
    s = src("api/job_templates.py")
    save = s[s.index("async def _authorize_save("):s.index("class RunPayload")]
    assert 'request.headers.get("X-User-Real-Role")' in save and "await authorize_run(" in save
    assert "legs=legs, action_type=tmpl.action_type" in save and "template_leg(tmpl)" in save
    create = s[s.index("async def create_template("):s.index("async def import_playbook(")]
    assert create.index("await _authorize_save(request, session, user_id, tmpl)") < create.index("session.add(tmpl)")
    upd = s[s.index("async def update_template("):s.index("async def delete_template(")]
    assert upd.index("before = {k: getattr(tmpl, k) for k in TEMPLATE_RUN_FIELDS}") < upd.index("setattr(tmpl, k, v)")
    at = upd.index("if template_changed(before, {k: getattr(tmpl, k) for k in TEMPLATE_RUN_FIELDS}):")
    assert at < upd.index("await _authorize_save(request, session, user_id, tmpl)") < upd.index("await session.commit()")
    # the decision itself: a non-admin without the grant is refused, an admin is not asked
    seen: list = []
    t = _identity({"u1": ["h1"]}, RESOLVE, seen)
    leg = authz.template_leg(_tmpl(target_host_ids=["h1", "h2"]))
    with pytest.raises(authz.RunRefused) as e:
        asyncio.run(authz.authorize_run("user", "u1", leg["target_host_ids"], "default", None, None,
                                        **_kw(t, linked=_linked({}), pinned_credential_id=leg["pinned_credential_id"],
                                              params=leg["params"], action_type=leg["action_type"])))
    assert (e.value.status, e.value.detail) == (403, "not authorized for host h2")
    seen.clear()
    asyncio.run(authz.authorize_run("superadmin", "u1", ["h2"], "default", None, None, **_kw(t)))
    assert seen == []


def test_a_schedule_and_a_chain_step_ask_the_templates_authors_too():
    sch = src("scheduler.py")
    fire = sch[sch.index("async def _fire_refusal("):sch.index("async def _refuse_fire(")]
    assert "authors = without(template_people(tmpl), asked)" in fire
    assert fire.count("await authorize_people(") == 3
    assert "step_authors = without(template_people(step), asked)" in fire and "leg = template_leg(step)" in fire
    ch = src("plugins/executors/chain.py")
    assert "chain_authors = template_people(await session.get(ZAJobTemplate, parent.job_template_id)) if parent else []" in ch
    at = ch.index("authors = without([*chain_authors, *without(template_people(step_tmpl), chain_authors)], asked)")
    assert ch.index("await authorize_people(authors, target_host_ids,", at) < ch.index("ZAJobRun(", at), "before the child run row"
    assert "whoever wrote it" in ch[at:at + 900] and "return RunResult(ok=False" in ch[at:at + 900]
    # not only for user: / schedule: runs
    assert 'startswith(("user:", "schedule:"))' not in ch[at:at + 900]
    # an admin's (or a schedule's) run of a template a non-admin pointed at a host they lack
    t = _identity({"u1": ["h1"], "u2": []}, RESOLVE, [])
    roles = {"a1": ["admin"], "u1": ["user"], "u2": ["user"]}
    tmpl = _tmpl(target_host_ids=["h1"], created_by="u2", editor_ids=["u2", "a1"])
    asked = ["a1"]                                      # the schedule's own people: fine
    _people(asked, roles, t)
    with pytest.raises(authz.RunRefused) as e:
        _people(authz.without(authz.template_people(tmpl), asked), roles, t)
    assert (e.value.status, e.value.detail) == (403, "not authorized for host h1")
    _people(authz.without(authz.template_people(_tmpl(editor_ids=["u1", "a1"])), asked), roles, t)


# ------------------------------------------------------------------ M-2: who sees a run

def test_may_see_run_and_run_targets_tables():
    c = cases("run_authz_cases.json")
    assert len(c["may_see_run"]) >= 20
    for row in c["may_see_run"]:
        assert authz.may_see_run(row["user_id"], row["triggered_by"], row["targets"], row["allowed"]) is row["want"], row
    for row in c["run_targets"]:
        assert authz.run_targets(row["params"], row["template"]) == row["want"], row
    assert authz.run_targets(None, None) == []


def test_a_non_admin_sees_only_their_own_runs_and_runs_on_their_hosts():
    httpx = pytest.importorskip("httpx")
    seen: list = []
    t = _identity({"u1": ["h1", "h2"]}, {}, seen)
    runs = [("user:u1", ["h9"]), ("user:u2", ["h1"]), ("user:u2", ["h1", "h9"]), ("schedule:s", ["h2"]),
            ("zabbix_event:1", []), ("manual_trigger:b:u1", [])]
    see = lambda role, uid, rs, tr=t: asyncio.run(authz.visible_runs(role, uid, rs, **_kw(tr)))
    assert see("user", "u1", runs) == [True, True, False, True, False, True]
    assert [s[0] for s in seen] == ["/api/v1/internal/authz/host-ids"] and seen[0][1] == {"user_id": "u1", "strict": "true"}
    assert see("support", "u3", runs) == [False] * 6            # no grant at all: nothing of anyone else's
    seen.clear()
    for role in ("admin", "superadmin"):
        assert see(role, "a1", runs) == [True] * 6
    assert see("user", "u1", [runs[0], runs[5]]) == [True, True] and see("user", "u1", []) == []
    assert seen == [], "admins and own runs need no question"
    for bad in (httpx.MockTransport(lambda r: httpx.Response(500)), httpx.MockTransport(lambda r: httpx.Response(200, text="x")),
                httpx.MockTransport(lambda r: httpx.Response(200, json=["h1"])),
                httpx.MockTransport(lambda r: httpx.Response(200, json={"host_ids": "h1"})),
                httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("down")))):
        with pytest.raises(authz.RunRefused) as e:
            see("user", "u1", runs, bad)
        assert (e.value.status, e.value.detail) == (503, authz.UNCHECKED)


def test_list_detail_and_the_live_log_apply_it_with_the_real_role():
    s = src("api/job_runs.py")
    lst = s[s.index("async def list_runs("):s.index("async def _visible(")]
    assert "real_role: str = Depends(get_user_real_role)" in lst and "for r, ok in zip(runs, seen) if ok" in lst
    get = s[s.index("async def get_run("):s.index("_FINISHED =")]
    assert "real_role: str = Depends(get_user_real_role)" in get
    assert get.index("await _visible(real_role, user_id, [(run, tmpl)])") < get.index("return _out(run, tmpl)")
    assert "raise HTTPException(status_code=404)" in get[get.index("await _visible("):]
    ws = s[s.index("async def ws_job_log("):s.index("def _out(")]
    assert ws.index("await visible_runs(") < ws.index('{"type": "line", "line": line}')
    assert "except RunRefused:\n            seen = [False]" in ws
    assert "get_user_role" not in lst + get, "never the write-vouched role"


# ------------------------------------------------------------------ 3: runs on the server

def test_collection_qualified_local_and_subscripted_hosts_count_as_local():
    pytest.importorskip("yaml")
    play = lambda hosts="web", conn="ssh": f"- hosts: {hosts}\n  connection: {conn}\n  tasks:\n    - ping:\n"
    for conn in ("ansible.builtin.local", "Ansible.Builtin.Local", "community.general.local", "local"):
        assert controller.runs_on_controller("ansible_playbook", {}, play(conn=conn)), conn
    for conn in ("ansible.builtin.ssh", "ssh", "ansible.netcommon.network_cli", "locally"):
        assert not controller.runs_on_controller("ansible_playbook", {}, play(conn=conn)), conn
    for hosts in ('"localhost[0]"', '"127.0.0.1[0:1]"', '"web[0],localhost[0]"', '"&localhost[0]"'):
        assert controller.runs_on_controller("ansible_playbook", {}, play(hosts)), hosts
    for hosts in ('"all[0]"', '"web[0:2]"', '"web[1:],db[0]"'):
        assert not controller.runs_on_controller("ansible_playbook", {}, play(hosts)), hosts
    assert not controller.may_save("admin", "ansible_playbook", {}, play(conn="ansible.builtin.local"))
    assert controller.may_save("superadmin", "ansible_playbook", {}, play('"localhost[0]"'))
    rows = cases("controller_cases.json")["runs_on_controller"]
    assert sum("[" in r["script_content"].split("tasks")[0] or ".local" in r["script_content"].lower() for r in rows) >= 10
