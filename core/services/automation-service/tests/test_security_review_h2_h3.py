"""4.2 security review H-2 and H-3 in automation-service.

H-2: a template run (and a re-run) is held to the terminal rule: a non-admin needs a
     strict grant on every target host and on the credential they chose for it.
H-3: a child process gets an allowlisted environment and never the service's secrets;
     only a real superadmin may save a template that runs on the SeyalRun server;
     credential secrets are masked out of a playbook's output.

The JSON tables are shared with the Rust port (rust/crates/automation-service/tests):
both sides must give the same answer for every row.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys

import pytest

from automation_test_util import APP, CORE, load

authz = load("_run_authz.py", "_automation_run_authz")
controller = load("_controller.py", "_automation_controller")
child = load("_child_env.py", "_automation_child_env")

CASES = CORE.parent / "rust" / "crates" / "automation-service" / "tests"


def cases(name: str) -> dict:
    return json.loads((CASES / name).read_text())


def src(rel: str) -> str:
    return (APP / rel).read_text()


# ------------------------------------------------------------------ H-2

def test_run_authz_decision_table():
    c = cases("run_authz_cases.json")
    for row in c["pairs"]:
        got = authz.caller_pairs(row["targets"], row["mode"], row["credential_id"], row["host_credentials"])
        assert [list(p) for p in got] == row["want"], row
    for row in c["hosts"]:
        assert authz.host_refusal(row["targets"], row["allowed"]) == row["want"], row
    for row in c["granted"]:
        if row["want"] is None:
            with pytest.raises(ValueError):
                authz.granted_credentials(row["resolve"])
        else:
            assert authz.granted_credentials(row["resolve"]) == row["want"], row
    for row in c["roles"]:
        assert authz.is_admin(row["role"]) is row["admin"], row
    assert authz.credential_refusal("h1", "c1", ["c0", "c1"]) is None
    assert authz.credential_refusal("h1", "c9", ["c0", "c1"]) == "credential not authorized for host h1"


def _identity(host_ids, resolve, seen, status=200):
    httpx = pytest.importorskip("httpx")

    def handler(request):
        seen.append((request.url.path, dict(request.url.params), request.headers.get("X-Service-Token")))
        if status != 200:
            return httpx.Response(status, json={"detail": "x"})
        if request.url.path == "/api/v1/internal/authz/host-ids":
            return httpx.Response(200, json={"host_ids": host_ids, "mode": "explicit"})
        return httpx.Response(200, json=resolve.get(request.url.params["host_id"], {"credential_ids": []}))

    return httpx.MockTransport(handler)


async def _no_linked(host_id):
    """These hosts have no credential of their own (the linked-credential check has its
    own tests: test_security_review_round3_automation.py)."""
    return []


def _run(role, targets, mode, cred, host_creds, transport):
    return asyncio.run(authz.authorize_run(role, "u1", targets, mode, cred, host_creds,
                                           transport=transport, base_url="http://identity", token="tok",
                                           linked=_no_linked))


def test_admin_and_superadmin_are_not_checked():
    seen: list = []
    for role in ("admin", "superadmin"):
        _run(role, ["h9"], "all", "c9", None, _identity([], {}, seen))
    assert seen == []


@pytest.mark.parametrize("role", ["user", "support", "automation", "", None, "Admin"])
def test_non_admin_needs_a_strict_grant_on_every_host(role):
    seen: list = []
    with pytest.raises(authz.RunRefused) as e:
        _run(role, ["h1", "h2"], "default", None, None, _identity(["h1"], {}, seen))
    assert (e.value.status, e.value.detail) == (403, "not authorized for host h2")
    assert seen == [("/api/v1/internal/authz/host-ids", {"user_id": "u1", "strict": "true"}, "tok")]
    # every host granted, no credential chosen: allowed, and resolve is not asked
    seen.clear()
    _run(role, ["h1", "h2"], "default", None, None, _identity(["h2", "h1"], {}, seen))
    assert [s[0] for s in seen] == ["/api/v1/internal/authz/host-ids"]


def test_chosen_credential_must_be_granted_for_that_host():
    resolve = {"h1": {"credential_id": "c1", "credential_ids": ["c1", "c2"]}, "h2": {"credential_id": "c3", "credential_ids": ["c3"]}}
    seen: list = []
    _run("user", ["h1"], "all", "c2", None, _identity(["h1", "h2"], resolve, seen))
    assert seen[-1][:2] == ("/api/v1/internal/authz/resolve", {"user_id": "u1", "host_id": "h1"})
    with pytest.raises(authz.RunRefused) as e:   # granted on h1, not on h2
        _run("user", ["h1", "h2"], "all", "c1", None, _identity(["h1", "h2"], resolve, seen))
    assert (e.value.status, e.value.detail) == (403, "credential not authorized for host h2")
    with pytest.raises(authz.RunRefused) as e:
        _run("user", ["h1", "h2"], "per_host", None, {"h2": "c1", "h1": "c1"}, _identity(["h1", "h2"], resolve, seen))
    assert e.value.detail == "credential not authorized for host h2"
    _run("user", ["h1", "h2"], "per_host", None, {"h1": "c2", "h2": "c3"}, _identity(["h1", "h2"], resolve, seen))
    # the host check comes first: an ungranted host is refused whatever the credential
    with pytest.raises(authz.RunRefused) as e:
        _run("user", ["h1", "h9"], "all", "c1", None, _identity(["h1"], resolve, seen))
    assert e.value.detail == "not authorized for host h9"


def test_identity_unreachable_or_odd_answer_refuses_the_run():
    httpx = pytest.importorskip("httpx")
    seen: list = []
    for transport in (
        _identity([], {}, seen, status=500),
        _identity([], {}, seen, status=403),
        httpx.MockTransport(lambda r: httpx.Response(200, text="not json")),
        httpx.MockTransport(lambda r: httpx.Response(200, json=["h1"])),
        httpx.MockTransport(lambda r: httpx.Response(200, json={"host_ids": "h1"})),
        httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("down"))),
    ):
        with pytest.raises(authz.RunRefused) as e:
            _run("user", ["h1"], "default", None, None, transport)
        assert (e.value.status, e.value.detail) == (503, "host authorization could not be checked")


def test_run_and_rerun_authorize_before_a_run_row_exists():
    for rel, creates in (("api/job_templates.py", "run = ZAJobRun("), ("api/job_runs.py", "ZAJobRun(")):
        s = src(rel)
        at = s.index("await authorize_run(")
        assert ('.get("X-User-Real-Role"), user_id, ' in s[at:at + 120]
                or "authorize_run(real_role, user_id, " in s[at:at + 120] and '.get("X-User-Real-Role")' in s[:at]), rel
        assert creates in s[at:], rel
        assert "raise HTTPException(status_code=exc.status, detail=exc.detail)" in s[at:at + 700], rel
    # the real role, never the write-vouched one
    assert "authorize_run(role" not in src("api/job_templates.py") + src("api/job_runs.py")


# ------------------------------------------------------------------ H-3 (a) environment

def test_child_env_table():
    c = cases("child_env_cases.json")
    for row in c["child_env"]:
        got = child.child_env(dict(row["over"]), environ=dict(row["environ"]))
        assert [list(kv) for kv in got.items()] == row["want"], row["over"]
    for name, want in c["looks_secret"]:
        assert child.looks_secret(name) is want, name


SECRETS = ["AUTOMATION_SIGNING_KEY", "SERVICE_JWT_SECRET", "DB_PASSWORD", "DB_HOST", "DB_USER", "REDIS_URL",
           "REDIS_PASSWORD", "JWT_SECRET", "ZA_VAULT_PASSWORD", "API_TOKEN_PEPPER", "VAULT_FIELD_SECRET"]


def test_a_child_never_sees_a_service_secret():
    environ = {k: "leak-me" for k in SECRETS}
    environ.update(PATH="/usr/bin", AUTOMATION_EXEC_ENV_PASSTHROUGH=",".join(SECRETS))
    assert child.child_env({"HOME": "/tmp/x"}, environ=environ) == {"PATH": "/usr/bin", "HOME": "/tmp/x"}


def test_a_real_child_gets_only_the_allowlist(monkeypatch):
    for k in SECRETS:
        monkeypatch.setenv(k, "leak-me")
    out = subprocess.run([sys.executable, "-c", "import os, json; print(json.dumps(dict(os.environ)))"],
                         env=child.child_env({"ANSIBLE_HOME": "/tmp/a"}), capture_output=True, text=True, check=True)
    got = json.loads(out.stdout)
    assert "leak-me" not in out.stdout and not set(SECRETS) & set(got)
    assert got.get("ANSIBLE_HOME") == "/tmp/a" and got.get("PATH") == os.environ.get("PATH")


def _call(text: str, start: int) -> str:
    """The argument text of the call whose opening parenthesis ends at ``start``."""
    depth, i = 1, start
    while depth:
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        i += 1
    return text[start:i]


def test_no_executor_spawns_with_the_service_environment():
    spawns = 0
    for rel in ("plugins/executors/ansible_playbook.py", "plugins/executors/bash_script.py",
                "plugins/executors/salt_ssh.py"):
        s = src(rel)
        assert not re.search(r"(\*\*|dict\(|env=)\s*os\.environ", s), f"{rel}: only _child_env may read the service environment"
        for m in re.finditer(r"create_subprocess_exec\(", s):
            call = _call(s, m.end())
            spawns += 1
            assert "env=" in call, f"{rel}: a spawn without an explicit environment:\n{call[:200]}"
    assert spawns >= 5
    # nothing else in the service starts a process
    for path in APP.rglob("*.py"):
        text = path.read_text()
        if "subprocess" in text and path.name not in ("ansible_playbook.py", "bash_script.py", "salt_ssh.py"):
            assert not re.search(r"create_subprocess_(exec|shell)\(|subprocess\.(run|Popen|call|check_)", text), path


def test_the_service_marks_itself_non_dumpable_before_anything_else():
    main = src("main.py")
    assert main.index("harden_process()") < main.index("async def lifespan")
    # In a child of its own, so the test process itself stays as it was.
    probe = ("import importlib.util as u, os, sys; s = u.spec_from_file_location('ce', sys.argv[1]); "
             "m = u.module_from_spec(s); s.loader.exec_module(m); ok = m.harden_process(); "
             "print(ok, os.stat('/proc/self/environ').st_uid if ok else -1)")
    out = subprocess.run([sys.executable, "-c", probe, str(APP / "_child_env.py")],
                         capture_output=True, text=True, check=True).stdout.split()
    if sys.platform.startswith("linux"):
        # non-dumpable: the kernel hands /proc/<pid>/environ to root, whoever runs the service
        assert out == ["True", "0"], out
    else:
        assert out == ["False", "-1"], out


# ------------------------------------------------------------------ H-3 (b) controller

def test_controller_table():
    c = cases("controller_cases.json")
    for row in c["runs_on_controller"]:
        got = controller.runs_on_controller(row["action_type"], row["default_params"], row["script_content"])
        assert got is row["want"], row
        for role in ("superadmin", "admin", "support", "user", None, ""):
            ok = controller.may_save(role, row["action_type"], row["default_params"], row["script_content"])
            assert ok is (role == "superadmin" or not got), (role, row)
    for row in c["authors"]:
        ids = controller.authors(row["created_by"], row["editor_ids"])
        assert ids == row["want"], row
        assert controller.not_all_superadmin(ids, row["roles"]) is row["warn"], row


def test_create_and_update_judge_with_the_real_role_and_runs_warn():
    s = src("api/job_templates.py")
    assert s.count('may_save(request.headers.get("X-User-Real-Role")') == 2
    assert s.count("raise HTTPException(status_code=403, detail=SUPERADMIN_ONLY)") == 2
    # update judges the template as it would be saved, before anything is committed
    upd = s[s.index("async def update_template("):]
    upd = upd[:upd.index("\n@router.")]
    assert upd.index("setattr(tmpl, k, v)") < upd.index("may_save(") < upd.index("await session.commit()")
    r = src("runner.py")
    assert "await _warn_controller_run(run_id, request, template_name)" in r
    warn = r[r.index("async def _warn_controller_run"):r.index("def start_details")]
    assert "raise" not in warn and "logger.warning(" in warn


# ------------------------------------------------------------------ H-3 (c) masking

def test_playbook_output_masks_the_credentials_it_was_given():
    s = src("plugins/executors/ansible_playbook.py")
    assert "_register_secrets(shared_sudo_cred)" in s and "_register_secrets(cred)" in s
    masking = load("_masking.py", "_automation_masking_h3")
    masking.new_scope()
    masking.register_secret_dict({"password": "S3cret-Passw0rd!", "note": 5})
    assert "S3cret-Passw0rd!" not in masking.mask('"ansible_ssh_pass": "S3cret-Passw0rd!"')
