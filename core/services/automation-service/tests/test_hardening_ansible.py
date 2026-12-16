"""The Ansible dispatch: extra vars with template markup never reach ansible-playbook,
and host keys are verified when a known_hosts file is configured."""

from __future__ import annotations

import asyncio
import tempfile

import pytest

pytest.importorskip("yaml")
from automation_test_util import load  # noqa: E402

params = load("_params.py", "_automation_params_for_ansible")
ap = load("plugins/executors/ansible_playbook.py", "_automation_ansible_hardening")
child_env = load("_child_env.py", "_automation_child_env_for_ansible")

HOST = {"id": "h1", "ip": "10.0.0.1"}
KEY_CRED = {"username": "ops", "secret_type": "ssh_key", "secret": {"private_key": "k"}}
PW_CRED = {"username": "ops", "secret_type": "password", "secret": {"password": "pw"}}


def test_host_key_args():
    assert ap.host_key_ssh_args("") == "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    assert ap.host_key_ssh_args("/etc/ssh/known") == "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/ssh/known"
    # One ssh argument however the path is spelled.
    assert ap.host_key_ssh_args("/a b/k'h") == "-o StrictHostKeyChecking=yes -o UserKnownHostsFile='/a b/k'\"'\"'h'"


def test_inventory_per_host_args_follow_the_host_key_setting():
    inv, _, _ = ap.build_inventory([(HOST, KEY_CRED, None)], "/t/agent.sock")
    args = inv["all"]["children"]["targets"]["hosts"]["host_h1"]["ansible_ssh_common_args"]
    assert args == "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentityAgent=/t/agent.sock"
    inv, _, _ = ap.build_inventory([(HOST, KEY_CRED, None)], "/t/agent.sock", "/kh")
    args = inv["all"]["children"]["targets"]["hosts"]["host_h1"]["ansible_ssh_common_args"]
    # The per-host value REPLACES the command-line one, so it must carry the check too.
    assert args == "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/kh -o IdentityAgent=/t/agent.sock"


class _Proc:
    returncode = 0
    pid = 1

    class _Out:
        def __aiter__(self):
            return self

        async def __anext__(self):
            raise StopAsyncIteration

    stdout = _Out()

    async def wait(self):
        return 0


def _run(monkeypatch, known_hosts, extra_vars=None):
    """run_ansible_playbook with the subprocess replaced; returns (result, lines, calls)."""
    calls, lines = [], []

    async def spawn(*cmd, **kw):
        calls.append((list(cmd), kw.get("env") or {}))
        return _Proc()

    async def publish(line):
        lines.append(line)

    monkeypatch.setattr(ap, "_markup_keys", params.markup_keys)
    monkeypatch.setattr(ap, "_child_env", child_env.child_env)
    monkeypatch.setattr(ap, "_known_hosts_path", lambda: known_hosts)
    monkeypatch.setattr(ap.asyncio, "create_subprocess_exec", spawn)
    res = asyncio.run(ap.run_ansible_playbook([(HOST, None, None)], "- hosts: all\n", publish, extra_vars))
    return res, lines, calls


@pytest.mark.parametrize("extra", [
    {"v": "{{ lookup('pipe', 'id') }}"}, {"v": {"deep": ["{% for x in y %}"]}}, {"v": 1, "{#k#}": 2},
    {"ok": "fine", "nested": [{"{{k}}": "v"}]},
])
def test_markup_in_extra_vars_refuses_the_run_before_anything_starts(monkeypatch, extra):
    def no_tempdir(*a, **kw):
        raise AssertionError("nothing may be written for a refused run")

    monkeypatch.setattr(tempfile, "TemporaryDirectory", no_tempdir)
    res, lines, calls = _run(monkeypatch, "", extra)
    assert calls == [], "ansible-playbook must not be started"
    assert res.ok is False and res.exit_code == 1 and "template markup" in res.output
    assert lines == ["[error] " + res.output]


def test_plain_extra_vars_are_passed_and_host_keys_unchecked_without_a_file(monkeypatch):
    res, _, calls = _run(monkeypatch, "", {"version": "1.2", "braces": "{ x }"})
    assert res.ok and len(calls) == 1
    cmd, env = calls[0]
    assert "--ssh-common-args=-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null" in cmd
    assert env["ANSIBLE_HOST_KEY_CHECKING"] == "False"
    assert cmd[cmd.index("--extra-vars") + 1] == '{"version": "1.2", "braces": "{ x }"}'


def test_host_keys_are_verified_when_a_known_hosts_file_is_configured(monkeypatch):
    res, _, calls = _run(monkeypatch, "/etc/seyalrun/known_hosts")
    assert res.ok and len(calls) == 1
    cmd, env = calls[0]
    assert "--ssh-common-args=-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/seyalrun/known_hosts" in cmd
    assert env["ANSIBLE_HOST_KEY_CHECKING"] == "True"
    assert not any("StrictHostKeyChecking=no" in c for c in cmd)


def test_unset_known_hosts_logs_a_warning_once(monkeypatch, caplog):
    import sys
    import types

    cfg = types.ModuleType("app.config")
    cfg.get_settings = lambda: types.SimpleNamespace(ssh_known_hosts_path="  ")
    monkeypatch.setitem(sys.modules, "app", types.ModuleType("app"))
    monkeypatch.setitem(sys.modules, "app.config", cfg)
    monkeypatch.setattr(ap, "_warned_no_hostkey", False)
    with caplog.at_level("WARNING"):
        assert ap._known_hosts_path() == "" and ap._known_hosts_path() == ""
    assert [r.message for r in caplog.records].count(
        "Ansible SSH host-key verification disabled (SSH_KNOWN_HOSTS_PATH unset) — MITM risk") == 1
    cfg.get_settings = lambda: types.SimpleNamespace(ssh_known_hosts_path=" /kh \n")
    assert ap._known_hosts_path() == "/kh"
