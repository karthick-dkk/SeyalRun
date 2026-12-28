"""Scenarios for the b2 executor diff (ansible_playbook, salt_ssh_*, run_ansible_playbook).

  python automation_exec_b2_scenarios.py > scenarios.json
`expect_diff` names fields where Python and Rust are KNOWN to differ (deliberate fixes,
listed in the port's report); the comparison reports them separately.
"""

import json

KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"
HOP_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nhopkeyhopkey\n-----END OPENSSH PRIVATE KEY-----\n"
PB = "- hosts: targets\n  gather_facts: false\n  tasks:\n    - ansible.builtin.ping:\n"


def hx(*lines):
    return [l.encode().hex() if isinstance(l, str) else l.hex() for l in lines]


H1 = {"id": "h1", "ip": "10.0.0.1", "port": 22, "hostname": "web-1"}
H2 = {"id": "h2", "ip_address": "10.0.0.2", "ssh_port": "2222"}
H3 = {"id": "h3", "hostname": "db.example", "port": "abc", "zone_id": "z1"}
H4 = {"id": "h4", "ip": "10.0.0.4", "zone_id": "z2"}
PWC = {"id": "c-pw", "username": "deploy", "secret_type": "password", "secret": {"password": "S3cretPassw0rd"}}
KEYC = {"id": "c-key", "username": "ops", "secret_type": "ssh_key", "secret": {"private_key": KEY}}
SUDOC = {"id": "c-sudo", "username": "root", "secret_type": "password", "secret": {"password": "SudoPassw0rd!"}}
HOPC = {"id": "c-hop", "username": "jump", "secret_type": "ssh_key", "secret": {"private_key": HOP_KEY}}
VAULTC = {"id": "c-vp", "username": "u", "secret_type": "vault_path", "secret": {"path": "x"}}

BASE_INV = {
    "hosts": {"h1": H1, "h2": H2, "h3": H3, "h4": H4, "h5": {"__status": 404}},
    "creds": {"c-pw": PWC, "c-key": KEYC, "c-sudo": SUDOC, "c-hop": HOPC, "c-vp": VAULTC,
              "c-bad": {"__status": 200, "__raw": "not json"}},
    "cred_lists": {"h1": [{"id": "c-pw"}, {"id": "c-key"}], "h2": [{"id": "c-key"}], "h3": [], "h4": [{"id": "c-pw"}]},
    "chains": {"z1": {"chain": [{"host": "bastion.example", "username": "jump", "port": 2200, "credential_id": "c-hop"},
                                {"host": " db.example ", "credential_id": "c-hop"}]},
               "z2": {"chain": [{"host": "gw2", "credential_id": "c-pw"}, {"host": "", "credential_id": None}]}},
}

DIFF_OUT = hx(
    "PLAY [targets] *****\n",
    "TASK [Write config] *********\n",
    "--- before: /etc/app.conf\n", "+++ after: /etc/app.conf\n", "@@ -1 +1 @@\n", "-a=1\n", "+a=2\n",
    "changed: [host_h1]\n",
    "TASK [noop] ****\n", "ok: [host_h2]\n",
    "PLAY RECAP *****\n", "host_h1 : ok=2 changed=1   \r\n",
)

S = []


def ans(name, request, stubs=None, inventory=None, **kw):
    S.append({"name": name, "executor": "ansible_playbook", "request": request,
              "stubs": stubs or {}, "inventory": inventory or BASE_INV, **kw})


def salt(name, executor, request, stubs=None, inventory=None, **kw):
    S.append({"name": name, "executor": executor, "request": request,
              "stubs": stubs or {}, "inventory": inventory or BASE_INV, **kw})


ans("a01_password_host", {"target_host_ids": ["h1"], "credential_id": "c-pw",
                          "params": {"script_content": PB, "app_version": "1.2", "_run_id": "r"}},
    {"playbook_out_hex": hx("PLAY [targets]\n", "ok: [host_h1]\n", "\n", "trailing   \t\n", "no newline at end")})
ans("a02_key_host_rc2", {"target_host_ids": ["h2"], "credential_id": "c-key", "params": {"script_content": PB}},
    {"playbook_out_hex": hx("fatal: [host_h2]: UNREACHABLE!\n"), "playbook_rc": 2})
ans("a03_mixed_sudo_dry_run_forks", {"target_host_ids": ["h1", "h2", "h4"], "params": {
    "script_content": PB, "use_sudo": True, "sudo_credential_id": "c-sudo", "_dry_run": True, "_forks": 3,
    "_host_credentials": {"h2": "c-key"}, "run_local": True, "nested": {"é": [1, 2.5, None]}}},
    {"playbook_out_hex": DIFF_OUT})
ans("a04_skips", {"target_host_ids": ["h5", "h3", "h1", "h2"], "params": {"script_content": PB, "use_sudo": 1}},
    {"playbook_out_hex": hx("ok\n")})
ans("a05_nothing_resolved", {"target_host_ids": ["h5", "h3"], "params": {"script_content": PB}})
ans("a06_no_targets", {"target_host_ids": [], "params": {"script_content": PB}})
ans("a07_no_playbook", {"target_host_ids": ["h1"], "credential_id": "c-pw", "params": {}})
ans("a08_vault_fails", {"target_host_ids": ["h1"], "credential_id": "c-pw", "params": {"script_content": PB}},
    {"vault_rc": 1, "vault_out": "ERROR! bad \xff thing\n"})
ans("a09_agent_never_starts", {"target_host_ids": ["h2"], "credential_id": "c-key", "params": {"script_content": PB}},
    {"agent_socket": False, "playbook_out_hex": hx("x\n")})
ans("a10_non_utf8_line", {"target_host_ids": ["h1"], "credential_id": "c-vp", "params": {"script_content": PB}},
    {"playbook_out_hex": hx("good line\n", b"bad \xe2\x82 line\n", "after\n")},
    expect_diff=["alive.ansible-playbook"])
ans("a11_long_line", {"target_host_ids": ["h1"], "credential_id": "c-vp", "params": {"script_content": PB}},
    {"playbook_out_hex": hx("short\n", "y" * 70000 + "\n", "after\n")},
    expect_diff=["alive.ansible-playbook"])
ans("a12_missing_binary", {"target_host_ids": ["h1"], "credential_id": "c-vp", "params": {"script_content": PB}},
    path="/nonexistent-b2:/usr/bin")
ans("a13_cancel_term", {"target_host_ids": ["h1", "h2"], "params": {"script_content": PB,
                                                                     "_host_credentials": {"h1": "c-pw", "h2": "c-key"}}},
    {"playbook_out_hex": hx("started\n"), "playbook_sleep": 60, "spawn_child": True}, cancel=True)
ans("a14_cancel_ignores_term", {"target_host_ids": ["h2"], "credential_id": "c-key", "params": {"script_content": PB}},
    {"playbook_out_hex": hx("started\n"), "playbook_sleep": 60, "ignore_term": True}, cancel=True)
ans("a15_transport_error", {"target_host_ids": ["h1"], "credential_id": "c-close", "params": {"script_content": PB}},
    inventory={**BASE_INV, "creds": {**BASE_INV["creds"], "c-close": {"__close": True}}})
ans("a16_bad_json_cred", {"target_host_ids": ["h1"], "credential_id": "c-bad", "params": {"script_content": PB}})
ans("a17_cred_list_fallback", {"target_host_ids": ["h1", "h4"], "params": {"script_content": PB, "use_sudo": True}},
    {"playbook_out_hex": hx("ok\n")})
ans("a18_sudo_shared_not_password", {"target_host_ids": ["h1"], "credential_id": "c-pw",
                                     "params": {"script_content": PB, "use_sudo": True, "sudo_credential_id": "c-key"}})
# H-3 (c): a playbook that prints the connection secrets (one debug task does it) gets them masked.
ans("a21_printed_secrets_masked", {"target_host_ids": ["h1"], "credential_id": "c-pw",
                                   "params": {"script_content": PB, "use_sudo": True, "sudo_credential_id": "c-sudo"}},
    {"playbook_out_hex": hx('ok: [host_h1] => {"ansible_ssh_pass": "S3cretPassw0rd"}\n',
                            'ok: [host_h1] => {"ansible_become_password": "SudoPassw0rd!"}\n', "done\n")},
    must={"ok": True, "has": ["ansible_ssh_pass", "done"], "lines_hasnt": ["S3cretPassw0rd", "SudoPassw0rd!"]})
# Extra vars are data: Jinja markup (value or key, any depth) is refused before anything is started.
ans("a20_markup_refused", {"target_host_ids": ["h1"], "credential_id": "c-pw", "params": {
    "script_content": PB, "zeta": {"k": ["fine", {"{% raw %}": 1}]}, "msg": "{{ lookup('pipe', 'id') }}", "ok": "plain { text }"}},
    {"playbook_out_hex": hx("must not run\n")},
    must={"ok": False, "has": ["template markup ({{, {% or {#) is not allowed in: msg, zeta"], "hasnt": ["ansible-playbook", "must not run"]})
# Host keys are verified against the configured file (a path with a space: it is quoted for ssh).
ans("a21_known_hosts", {"target_host_ids": ["h1", "h2"], "params": {
    "script_content": PB, "_host_credentials": {"h1": "c-pw", "h2": "c-key"}}},
    {"playbook_out_hex": hx("ok\n")}, known_hosts="/etc/b2 dir/known_hosts",
    must={"ok": True, "has": ["StrictHostKeyChecking=yes", "UserKnownHostsFile='/etc/b2 dir/known_hosts'",
                              '"ANSIBLE_HOST_KEY_CHECKING": "True"'], "hasnt": ["StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null"]})
ans("a22_no_known_hosts", {"target_host_ids": ["h1"], "credential_id": "c-pw", "params": {"script_content": PB}},
    {"playbook_out_hex": hx("ok\n")},
    must={"ok": True, "has": ["StrictHostKeyChecking=no", '"ANSIBLE_HOST_KEY_CHECKING": "False"'], "hasnt": ["StrictHostKeyChecking=yes"]})
ans("a19_signal_exit", {"target_host_ids": ["h1"], "credential_id": "c-vp", "params": {"script_content": PB}},
    {"playbook_rc": -9})
S.append({"name": "t01_test_connection_direct", "executor": "run_ansible_playbook",
          "direct": {"hosts": [[H1, PWC, None]], "playbook": PB}, "stubs": {"playbook_out_hex": hx("pong\n")},
          "inventory": BASE_INV})
S.append({"name": "t02_test_connection_key", "executor": "run_ansible_playbook",
          "direct": {"hosts": [[H2, KEYC, None]], "playbook": PB}, "stubs": {"playbook_rc": 4}, "inventory": BASE_INV})

SALT_JSON = json.dumps({"host_h1": {"stdout": "uptime ok S3cretPassw0rd\n", "stderr": "", "retcode": 0}})
salt("s01_command_password_masked", "salt_ssh_command",
     {"target_host_ids": ["h1"], "credential_id": "c-pw", "params": {"command": "  uptime; echo 'hi'  "}},
     {"salt_out_hex": ("[WARNING] something\n" + SALT_JSON).encode().hex()})
salt("s02_state_key_gateway", "salt_ssh_state",
     {"target_host_ids": ["h3"], "credential_id": "c-key", "params": {"script_content": "pkg.installed:\n  - name: x\n"}},
     {"salt_out_hex": json.dumps({"host_h3": {"pkg_|-x_|-x_|-installed": {"result": True, "changes": {"a": 1}, "comment": "ok"}}}).encode().hex()})
salt("s03_gateway_without_key", "salt_ssh_command",
     {"target_host_ids": ["h4"], "credential_id": "c-key", "params": {"command": "id"}})
salt("s04_no_json", "salt_ssh_command",
     {"target_host_ids": ["h1", "h2"], "params": {"command": "id", "_host_credentials": {"h1": "c-pw"}}},
     {"salt_out_hex": ("Traceback ...\nsecret S3cretPassw0rd leaked\n" + "z" * 5000).encode().hex(), "salt_rc": 0})
salt("s05_sudo_state_failed", "salt_ssh_state",
     {"target_host_ids": ["h1", "h2"], "params": {"script_content": "x", "use_sudo": True, "sudo_credential_id": "c-sudo",
                                                  "_host_credentials": {"h1": "c-pw", "h2": "c-key"}}},
     {"salt_out_hex": json.dumps({"host_h1": {"s1": {"result": False, "comment": "boom SudoPassw0rd!"}},
                                  "host_h2": "Permission denied"}).encode().hex(), "salt_rc": 11})
salt("s06_empty_command", "salt_ssh_command", {"target_host_ids": ["h1"], "params": {"command": "   "}})
salt("s07_no_targets_resolved", "salt_ssh_state", {"target_host_ids": ["h5"], "params": {"script_content": "a: b"}})
salt("s08_cancel", "salt_ssh_command", {"target_host_ids": ["h1"], "credential_id": "c-pw", "params": {"command": "sleep"}},
     {"salt_sleep": 60}, cancel=True, expect_diff=["alive.salt-ssh", "events"])  # Rust also SIGTERMs salt-ssh (Python leaves it running)
salt("s09_real_salt_binary", "salt_ssh_command",
     {"target_host_ids": ["h1"], "credential_id": "c-pw", "params": {"command": "true"}},
     path="/usr/local/bin:/usr/bin:/bin")

if __name__ == "__main__":
    print(json.dumps(S, indent=1))
