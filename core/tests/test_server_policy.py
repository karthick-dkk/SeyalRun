"""Server policy (3.0 M5): the schema both services validate with, what reaches the
worker, the lock-out rail, the report parser, and the executor's own refusals.
The worker script itself runs against real hosts in test_server_policy_containers.py."""

from __future__ import annotations

import asyncio
import base64
import gzip
import importlib.util
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

CORE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(CORE))
from libs import serverpolicy as sp  # noqa: E402

AUTO = CORE / "services/automation-service"
EXEC = AUTO / "app/plugins/executors"
WORKER = (EXEC / "server_policy.sh").read_text()
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop"
FULL = {
    "users": [{"name": "alice", "uid": 2001, "shell": "/bin/bash", "groups": ["wheel"], "ssh_authorized_keys": [KEY]},
              {"name": "bob", "locked": True}],
    "groups": [{"name": "ops", "gid": 3001, "members": ["bob"]}],
    "sudoers": {"rules": [{"who": "%ops", "runas": "ALL:ALL", "nopasswd": True, "commands": ["/usr/bin/systemctl restart nginx"]},
                          {"who": "alice", "commands": ["ALL"]}]},
    "sshd": {"settings": {"PermitRootLogin": "prohibit-password", "MaxAuthTries": 3, "AllowUsers": ["srlogin", "alice"],
                          "Ciphers": ["aes256-gcm@openssh.com", "aes256-ctr"]}},
    "password": {"login_defs": {"PASS_MAX_DAYS": 90}, "pwquality": {"minlen": 14}, "faillock": {"deny": 5}},
    "files": [{"path": "/etc/myapp/app.conf", "owner": "root", "group": "root", "mode": "640"}],
}


def test_canonical_form_and_hash_ignore_order():
    a = sp.normalize(FULL)
    shuffled = {**FULL, "users": list(reversed(FULL["users"])),
                "sshd": {"settings": dict(reversed(list(FULL["sshd"]["settings"].items())))}}
    b = sp.normalize(shuffled)
    assert a == b and sp.content_hash(a) == sp.content_hash(b)
    assert a["files"][0]["mode"] == "0640" and a["users"][1]["locked"] is True
    assert sp.normalize(a) == a                                        # idempotent
    assert sp.content_hash(sp.normalize({**FULL, "files": None})) != sp.content_hash(a)
    assert sp.managed_sections(sp.normalize({"sshd": {"settings": {"MaxAuthTries": 3}}})) == ["sshd"]


@pytest.mark.parametrize("bad", [
    {}, [], {"users": None}, {"bogus": {}}, {"schema": 2, "users": []},
    {"users": [{"name": "root"}]}, {"users": [{"name": "nobody"}]}, {"users": [{"name": "Alice"}]},
    {"users": [{"name": "a;id"}]}, {"users": [{"name": "a\tb"}]}, {"users": [{"name": "a\nb"}]},
    {"users": [{"name": "-x"}]}, {"users": [{"name": "alice"}, {"name": "alice"}]},
    {"users": [{"name": "alice", "uid": 0}]}, {"users": [{"name": "alice", "uid": 999}]}, {"users": [{"name": "alice", "uid": True}]},
    {"users": [{"name": "alice", "password": "secret"}]},              # never a password (M6)
    {"users": [{"name": "alice", "shell": "bash"}]}, {"users": [{"name": "alice", "shell": "/bin/../bin/sh"}]},
    {"users": [{"name": "alice", "home": "/root"}]}, {"users": [{"name": "alice", "home": "/home/../etc"}]},
    {"users": [{"name": "alice", "ssh_authorized_keys": ['command="id" ' + KEY]}]},
    {"users": [{"name": "alice", "ssh_authorized_keys": [KEY + "\nssh-rsa AAAA"]}]},
    {"users": [{"name": "alice", "locked": "yes"}]},
    {"groups": [{"name": "ops", "members": ["ghost"]}]}, {"groups": [{"name": "wheel", "gid": 4000}]},
    {"groups": [{"name": "root"}]},
    {"sudoers": {"rules": [{"who": "alice", "commands": ["systemctl"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "commands": ["/bin/sh -c id, /bin/true"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "commands": ["/usr/bin/*"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "commands": ["/usr/bin/env A=1"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "commands": ["!/bin/sh"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "commands": ["ALL", "/bin/true"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "commands": []}]}},
    {"sudoers": {"rules": [{"who": "ALL", "commands": ["ALL"]}]}},
    {"sudoers": {"rules": [{"who": "root", "commands": ["ALL"]}]}},
    {"sudoers": {"rules": [{"who": "daemon", "commands": ["ALL"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "runas": "ALL) ALL\nDefaults", "commands": ["ALL"]}]}},
    {"sudoers": {"rules": [{"who": "alice", "commands": ["ALL"], "defaults": "!requiretty"}]}},
    {"sshd": {"settings": {"Port": 2222}}}, {"sshd": {"settings": {"PermitRootLogin": "maybe"}}},
    {"sshd": {"settings": {"MaxAuthTries": 0}}}, {"sshd": {"settings": {"AllowUsers": []}}},
    {"sshd": {"settings": {"AllowUsers": ["a b"]}}}, {"sshd": {"settings": {"Ciphers": ["aes,x"]}}},
    {"sshd": {"settings": {"Match": "all"}}},
    {"password": {"login_defs": {"PASS_MAX_DAYS": 0}}}, {"password": {"login_defs": {"UMASK": "077"}}},
    {"password": {"login_defs": {"PASS_MIN_DAYS": 10, "PASS_MAX_DAYS": 5}}}, {"password": {"pwquality": {"minlen": 2}}},
    {"files": [{"path": "/root/x", "mode": "0600"}]}, {"files": [{"path": "/etc", "mode": "0755"}]},
    {"files": [{"path": "/etc/../root/x", "mode": "0600"}]}, {"files": [{"path": "/etc/.hidden", "mode": "0600"}]},
    {"files": [{"path": "/etc/*", "mode": "0600"}]}, {"files": [{"path": "/var/lib", "mode": "0600"}]},
    {"files": [{"path": "/var/lib/seyalrun/ops", "mode": "0600"}]}, {"files": [{"path": "/etc/sudoers", "mode": "0440"}]},
    {"files": [{"path": "/etc/sudoers.d/x", "mode": "0440"}]}, {"files": [{"path": "/etc/ssh/sshd_config", "mode": "0600"}]},
    {"files": [{"path": "/etc/shadow", "mode": "0000"}]}, {"files": [{"path": "/etc/pam.d/sshd", "mode": "0644"}]},
    {"files": [{"path": "/etc/x.conf", "mode": "4755"}]}, {"files": [{"path": "/etc/x.conf", "mode": "0o644"}]},
    {"files": [{"path": "/etc/x.conf"}]}, {"files": [{"path": "/etc/x.conf", "owner": "a b"}]},
    {"files": [{"path": "/etc/x.conf", "mode": "0644", "recursive": True}]},
])
def test_policies_seyalrun_will_not_apply_are_refused(bad):
    with pytest.raises(sp.PolicyError):
        sp.normalize(bad)


def test_spec_records_are_single_safe_tokens():
    """What reaches the worker: no field can carry a tab, newline or shell syntax."""
    spec = sp.render_spec(FULL, "baseline (prod) v3")
    tok = re.compile(r"[A-Za-z0-9_./,@:+=!-]+\Z")
    for line in spec.splitlines():
        fields = line.split("\t")
        assert fields[0] in "VMUGSDEPF" and all(f and tok.match(f) for f in fields), line
    recs = {ln.split("\t")[0] + ln.split("\t")[1]: ln.split("\t") for ln in spec.splitlines()}
    alice = recs["Ualice"]
    assert alice[2:7] == ["2001", "/bin/bash", "-", "0", "wheel"]
    assert base64.b64decode(alice[7]).decode() == KEY + "\n"
    assert recs["Ubob"][6] == "-" and recs["Ubob"][7] == "-"        # groups not listed: left as they are
    assert recs["Gops"][2:] == ["3001", "bob"]
    sudoers = base64.b64decode(next(f for f in spec.splitlines() if f.startswith("S\t")).split("\t")[1]).decode()
    assert sudoers.splitlines()[2:] == ["%ops ALL=(ALL:ALL) NOPASSWD: /usr/bin/systemctl restart nginx", "alice ALL=(ALL) ALL"]
    eff = {f.split("\t")[1]: base64.b64decode(f.split("\t")[2]).decode() for f in spec.splitlines() if f.startswith("E\t")}
    assert eff["permitrootlogin"] == "without-password" and eff["allowusers"] == "alice srlogin"
    assert eff["ciphers"] == "aes256-gcm@openssh.com,aes256-ctr"
    with pytest.raises(sp.PolicyError):
        sp.render_spec({"users": [{"name": "root"}]}, "x")           # renders only what validates


def test_empty_managed_sections_mean_remove_or_none():
    spec = sp.render_spec({"sudoers": {"rules": []}, "users": [{"name": "alice", "groups": [], "ssh_authorized_keys": []}]}, "x")
    assert "S\t!" in spec.splitlines()
    assert spec.splitlines()[2].split("\t")[6:] == ["!", "!"]


@pytest.mark.parametrize("pol,login,auth,hit", [
    ({"users": [{"name": "srlogin"}]}, "srlogin", "publickey", "cannot manage that account"),
    ({"sshd": {"settings": {"PermitRootLogin": "no"}}}, "root", "publickey", "PermitRootLogin"),
    ({"sshd": {"settings": {"PermitRootLogin": "prohibit-password"}}}, "root", "password", "PermitRootLogin"),
    ({"sshd": {"settings": {"PubkeyAuthentication": "no"}}}, "srlogin", "publickey", "PubkeyAuthentication"),
    ({"sshd": {"settings": {"PasswordAuthentication": "no"}}}, "srlogin", "password", "PasswordAuthentication"),
    ({"sshd": {"settings": {"AllowUsers": ["alice"]}}}, "srlogin", "publickey", "AllowUsers"),
    ({"sshd": {"settings": {"DenyUsers": ["srlogin"]}}}, "srlogin", "publickey", "DenyUsers"),
])
def test_lockout_of_seyalrun_is_seen(pol, login, auth, hit):
    problems = sp.lockout_problems(sp.normalize(pol), login, auth)
    assert problems and hit in problems[0]


@pytest.mark.parametrize("pol,login,auth", [
    ({"sshd": {"settings": {"PermitRootLogin": "prohibit-password"}}}, "root", "publickey"),
    ({"sshd": {"settings": {"PermitRootLogin": "no"}}}, "srlogin", "publickey"),
    ({"sshd": {"settings": {"PasswordAuthentication": "no"}}}, "srlogin", "publickey"),
    ({"sshd": {"settings": {"PasswordAuthentication": "no", "KbdInteractiveAuthentication": "yes"}}}, "srlogin", "password"),
    ({"sshd": {"settings": {"AllowUsers": ["srlogin", "alice"]}}}, "srlogin", "publickey"),
    (FULL, "srlogin", "publickey"),
])
def test_policies_that_keep_seyalrun_in_pass(pol, login, auth):
    assert sp.lockout_problems(sp.normalize(pol), login, auth) == []


def test_conflicts_between_policies():
    a = sp.normalize({"users": [{"name": "alice"}], "sudoers": {"rules": []}, "password": {"login_defs": {"PASS_MAX_DAYS": 90}}})
    b = sp.normalize({"users": [{"name": "bob"}], "password": {"pwquality": {"minlen": 12}}})
    assert sp.conflicts(a, b) == []
    c = sp.normalize({"users": [{"name": "alice"}], "sudoers": {"rules": []}, "password": {"login_defs": {"PASS_MAX_DAYS": 30}}})
    assert sp.conflicts(a, c) == ["users: alice", "sudoers", "password.login_defs: PASS_MAX_DAYS"]


def _payload(recs: list[str]) -> list[str]:
    raw = base64.b64encode(gzip.compress("\n".join(recs).encode())).decode()
    return ["[host:h] noise", "[host:h] SEYALRUN-POLICY-BEGIN v1 gz", f"[host:h] {raw[:10]}", f"[host:h] {raw[10:]}",
            "[host:h] SEYALRUN-POLICY-END"]


def test_report_parser():
    e = lambda s: base64.b64encode(s.encode()).decode()  # noqa: E731
    rep = sp.parse_report(_payload(["V\t1", "O\tpolicy_apply", "C\t2", f"I\tsudoers\t/x\tdrift\t{e('a')}\t{e('b')}\t",
                                    "N\tcarol\t1005", f"X\tusers\talice\t{e('created')}", "B\t/var/lib/seyalrun/b/1", "Z\tend"]))
    assert rep["changed"] == 2 and rep["items"][0] == {"section": "sudoers", "key": "/x", "status": "drift",
                                                       "expected": "a", "actual": "b", "note": ""}
    assert rep["unmanaged"] == [{"name": "carol", "uid": 1005}] and rep["changes"][0]["detail"] == "created"
    assert sp.report_status(rep) == "drift"
    assert sp.report_status({"items": [{"status": "warn"}, {"status": "ok"}]}) == "compliant"
    assert sp.report_status({"items": [{"status": "drift"}, {"status": "error"}]}) == "error"
    for recs in (["V\t1", "C\t1"], ["V\t1", "Q\tx", "Z\tend"], ["V\t2", "Z\tend"], ["V\t1", "I\ta\tb", "Z\tend"]):
        with pytest.raises(sp.ReportError):
            sp.parse_report(_payload(recs))
    with pytest.raises(sp.ReportError):
        sp.parse_report(["[host:h] nothing here"])


# ── automation-service ───────────────────────────────────────────────────────

def _host_ops():
    spec = importlib.util.spec_from_file_location("host_ops_m5", AUTO / "app/_host_ops.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_policy_arguments_are_validated_on_the_automation_side():
    ops = _host_ops()
    op, spec = ops.argv_for(ops.POLICY_ACTION, "policy_check", {"content": FULL, "label": "baseline v2"})
    assert op == "policy_check" and base64.b64decode(spec).decode() == sp.render_spec(FULL, "baseline v2")
    for opname, args in (("policy_shell", {"content": FULL}), ("policy_apply", {"content": FULL, "script": "id"}),
                         ("policy_apply", {"content": {"users": [{"name": "root"}]}}),
                         ("policy_apply", {"content": FULL, "label": "x\nDefaults !authenticate"}),
                         ("policy_apply", {"content": FULL, "label": "$(id)"})):
        with pytest.raises(ops.HostOpError):
            ops.argv_for(ops.POLICY_ACTION, opname, args)
    huge = {"users": [{"name": f"u{i}", "ssh_authorized_keys": [KEY.replace("alice", f"k{j}") for j in range(50)]}
                      for i in range(60)]}
    with pytest.raises(ops.HostOpError, match="too large"):
        ops.argv_for(ops.POLICY_ACTION, "policy_apply", {"content": huge})
    assert "policy_check" in ops.READ_ONLY_OPS and "policy_apply" not in ops.READ_ONLY_OPS
    assert ops.POLICY_ACTION in ops.NO_RERUN_ACTIONS


def test_the_worker_never_evaluates_spec_fields():
    """No eval, no unquoted expansion of a spec field into a command, no source."""
    assert not re.search(r"\beval\b|\bsource\b|^\s*\.\s", WORKER, re.M)
    for name in ("U_NAME", "U_SHELL", "U_HOME", "F_PATH", "S_VAL", "D_VAL", "P_VAL"):
        for m in re.finditer(r"\$\{" + name + r"\[", WORKER):
            line_start = WORKER.rfind("\n", 0, m.start()) + 1
            before = WORKER[line_start:m.start()].replace('\\"', "")
            # directly opened by a quote, or inside a quoted string
            assert before.endswith('"') or before.count('"') % 2 == 1, (name, WORKER[line_start:m.end() + 20])
    # the visudo and sshd -t gates come before anything is installed
    sud = WORKER[WORKER.index("sec_sudoers() {"):WORKER.index("# ── sshd")]
    assert sud.index('visudo -cf "$W/sudoers.new"') < sud.index('mv -f -- "$tmp" "$SUDOERS"')
    ssh = WORKER[WORKER.index("sec_sshd() {"):WORKER.index("# ── password")]
    assert ssh.index('-t -f "$W/sshtest/sshd_config"') < ssh.index("write_file")
    assert "restart" not in ssh and "reload_sshd" in ssh


@pytest.fixture
def auto_app():
    """automation-service's `app` package for one test; every other test's `app` is put back after."""
    def ours():
        return [k for k in sys.modules if k == "app" or k.startswith("app.")]
    saved = {k: sys.modules.pop(k) for k in ours()}
    yield
    for k in ours():
        del sys.modules[k]
    sys.modules.update(saved)


def _executor(monkeypatch, username="srlogin", secret_type="ssh_key"):
    monkeypatch.syspath_prepend(str(AUTO))
    monkeypatch.setenv("SERVICE_JWT_SECRET", "x" * 40)
    monkeypatch.setenv("DB_PASSWORD", "x")
    pytest.importorskip("asyncssh")
    mod = importlib.import_module("app.plugins.executors.server_policy")
    calls = []

    class FakeSession:
        def __init__(self):
            self.username, self._secret_type = username, secret_type

        async def run(self, script, argv, on_line, *, root):
            calls.append(("run", argv, root))
            await on_line("SEYALRUN-POLICY-END")
            return 0

    async def resolve(host_id, request):
        return FakeSession()

    async def detached(session, worker, token, argv, label, publish):
        calls.append(("detached", argv, token))
        return 0, []
    monkeypatch.setattr(mod.HostSession, "resolve", staticmethod(resolve))
    monkeypatch.setattr(mod, "run_detached", detached)
    return mod, calls


def _req(op, content):
    from libs.pluginbase import RunRequest

    return RunRequest(action_type="server_policy", target_host_ids=["h1"], credential_id=None, triggered_by="user:a",
                      params={"_host_op": {"op": op, "args": {"content": content, "label": "p v1"}},
                              "_op_token": "pol-1234567890"})


def test_executor_refuses_an_apply_that_would_lock_seyalrun_out(monkeypatch, auto_app):
    mod, calls = _executor(monkeypatch)
    ex = mod.ServerPolicyExecutor()
    lines = []

    async def pub(line):
        lines.append(line)
    r = asyncio.run(ex.execute(_req("policy_apply", {"sshd": {"settings": {"AllowUsers": ["alice"]}}}), pub))
    assert not r.ok and "lock SeyalRun out" in r.output and not calls
    # A check of the same policy still runs (read-only) so the problem shows up before anyone applies.
    r = asyncio.run(ex.execute(_req("policy_check", {"sshd": {"settings": {"AllowUsers": ["alice"]}}}), pub))
    assert r.ok and calls[0][0] == "run" and calls[0][1][:4] == ["--direct", "policy_check", "srlogin", "publickey"]
    assert calls[0][2] is True and lines == ["[host:h1] SEYALRUN-POLICY-END"]
    r = asyncio.run(ex.execute(_req("policy_apply", FULL), pub))
    assert r.ok and calls[1][0] == "detached" and calls[1][1][:3] == ["policy_apply", "srlogin", "publickey"]
    assert calls[1][2] == "pol-1234567890"


def test_executor_refuses_a_login_name_it_cannot_reason_about(monkeypatch, auto_app):
    mod, calls = _executor(monkeypatch, username="DOMAIN\\admin", secret_type="password")
    r = asyncio.run(mod.ServerPolicyExecutor().execute(_req("policy_check", FULL), lambda _: asyncio.sleep(0)))
    assert not r.ok and "login account" in r.output and not calls


def test_server_policy_is_wired_into_automation():
    internal = (AUTO / "app/api/internal.py").read_text()
    assert 'Literal["package_ops", "host_reboot", "server_policy", "benchmark_scan"]' in internal
    posture = (AUTO / "app/_posture.py").read_text()
    assert '"server_policy": ("System · Server Policy"' in posture
    clients = (CORE / "services/posture-service/app/policy_engine.py").read_text()
    assert 'ACTION = "server_policy"' in clients and "clients.host_op_run(" in clients
    assert SimpleNamespace  # keep import used


@pytest.mark.parametrize("path", [
    "/etc/ssh", "/etc/security", "/etc/sudo.conf", "/etc/cron.d", "/etc/cron.d/backup", "/etc/crontab",
    "/etc/systemd/system/x.service", "/etc/profile.d/x.sh", "/etc/ld.so.preload", "/etc/ld.so.conf.d/x.conf",
    "/etc/environment", "/etc/rc.d/rc.local", "/etc/init.d/x",
])
def test_files_cannot_loosen_paths_that_run_code_or_gate_logins(path):
    with pytest.raises(sp.PolicyError):
        sp.normalize({"files": [{"path": path, "mode": "0644"}]})


def test_ordinary_app_paths_are_still_allowed():
    out = sp.normalize({"files": [{"path": "/etc/myapp/app.conf", "mode": "0640"}, {"path": "/srv/app/data", "mode": "0750"}]})
    assert [f["path"] for f in out["files"]] == ["/etc/myapp/app.conf", "/srv/app/data"]


def test_python_and_worker_protect_the_same_paths():
    import re
    from pathlib import Path
    sh = (Path(__file__).resolve().parents[1] / "services/automation-service/app/plugins/executors/server_policy.sh").read_text()
    m = re.search(r"^PROTECTED_RE='\^\((.*)\)'$", sh, re.M)
    assert m, "PROTECTED_RE not found"
    worker = {p.replace("\\.", ".") for p in m.group(1).split("|")}
    assert worker == set(sp._PROTECTED_PREFIXES)
