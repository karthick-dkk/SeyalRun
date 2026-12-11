"""Account push / rotation: root never writes inside a home directory, sudo always
consumes the password line, and fetched secrets are registered for masking."""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess

import pytest

from automation_test_util import APP

SRC = (APP / "_account_ops.py").read_text()
PUSH = (APP / "plugins/executors/account_push.py").read_text()
ROTATE = (APP / "plugins/executors/rotate_secret.py").read_text()


def _helpers() -> dict:
    """The pure builders of _account_ops.py (the rest of the module needs httpx and the app)."""
    ns: dict = {"re": re, "shlex": shlex}
    start = SRC.index("def sudo_exec")
    end = SRC.index("async def get_host")
    exec(compile(SRC[start:end], "<sudo_exec>", "exec"), ns)
    start = SRC.index("class UnsafeAccountValue")
    end = SRC.index("# op -> shell snippet builder")
    exec(compile(SRC[start:end], "<builders>", "exec"), ns)
    return ns


H = _helpers()
PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc it's \"me\""


def test_sudo_always_reads_the_password_line():
    cmd, stdin = H["sudo_exec"]({"username": "ops", "is_sudo": True, "secret_type": "password",
                                 "secret": {"password": "pw"}}, "SCRIPT\n")
    # -k: with a cached timestamp sudo would not ask, and "pw" would be run by bash.
    assert cmd == "sudo -k -S -p '' bash -s" and stdin == "pw\nSCRIPT\n"
    assert H["sudo_exec"]({"username": "root"}, "S") == ("bash -s", "S")
    assert H["sudo_exec"]({"username": "ops", "is_sudo": True, "secret_type": "ssh_key"}, "S") == ("sudo -n bash -s", "S")


@pytest.mark.parametrize("replace", [False, True])
def test_keys_are_written_by_the_account_not_by_root(replace):
    script = H["authorized_keys_script"]("alice", PUB, replace)
    root_part, _, user_part = script.partition("user_sh alice ")
    assert user_part, "the home-directory work is handed to user_sh"
    # Root only defines user_sh and looks the home up: no write, chown or chmod of its own.
    body = root_part.split("}\n", 1)[1]
    assert not re.search(r"\b(chown|chmod|mkdir|cat|printf|mv|cp|tee)\b|>>|[^&]>[^&/]", body), body
    assert "chown" not in script
    assert 'runuser -u "$1" -- /bin/sh -c "$4"' in script and 'su -s /bin/sh -c "$4" "$1"' in script
    for refusal in (".ssh is a symbolic link; refused", ".ssh/authorized_keys is a symbolic link; refused",
                    "is not a regular file; refused"):
        assert refusal in script
    assert script.count("exit 1") >= 4, "every refusal fails the run"
    assert "mktemp .ssh/.authorized_keys.XXXXXX" in script and 'mv -f "$t" .ssh/authorized_keys' in script
    assert ("grep -qF" in script) is (not replace)          # push appends, rotation replaces
    assert script.rstrip().endswith("</dev/null"), "the account's shell must not read the script stream"
    assert shlex.quote(PUB) in script


def test_key_script_parses_and_rejects_bad_names():
    script = H["authorized_keys_script"]("alice", PUB, False)
    if shutil.which("bash"):
        assert subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True).returncode == 0
    for bad in ("a b", "x;id", "../etc", "", "Root"):
        with pytest.raises(H["UnsafeAccountValue"]):
            H["authorized_keys_script"](bad, PUB, False)


def test_executors_use_the_builder_and_nothing_else_touches_the_home():
    for src, replace in ((PUSH, "replace=False"), (ROTATE, "replace=True")):
        assert f"authorized_keys_script(target_user, pub, {replace})" in src
        assert "chown" not in src and "/home/" not in src and "authorized_keys\"" not in src


def test_rotation_registers_the_secrets_it_fetches():
    assert ROTATE.count("_masking.register_secret_dict(") == 2       # subject and admin
    assert ROTATE.index("_masking.register_secret_dict(subject") < ROTATE.index("for hid in request.target_host_ids")
    assert "subject credential lookup failed: {subj_resp.status_code}" in ROTATE
