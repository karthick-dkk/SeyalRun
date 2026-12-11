"""Account push / rotation: root never writes inside a home directory, sudo always
consumes the password line, and fetched secrets are registered for masking."""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess

import pytest

from automation_test_util import APP, load

SRC = (APP / "_account_ops.py").read_text()
PUSH = (APP / "plugins/executors/account_push.py").read_text()
ROTATE = (APP / "plugins/executors/rotate_secret.py").read_text()


def _helpers() -> dict:
    """The pure builders of _account_ops.py (the rest of the module needs httpx and the app)."""
    ns: dict = {"re": re, "shlex": shlex, "guarded_stdin": GUARD.guarded_stdin,
                "new_sentinel": GUARD.new_sentinel, "sudo_guard": GUARD.sudo_guard}
    start = SRC.index("def sudo_exec")
    end = SRC.index("async def get_host")
    exec(compile(SRC[start:end], "<sudo_exec>", "exec"), ns)
    start = SRC.index("class UnsafeAccountValue")
    end = SRC.index("# op -> shell snippet builder")
    exec(compile(SRC[start:end], "<builders>", "exec"), ns)
    return ns


GUARD = load("_sudo_stdin.py", "_automation_sudo_stdin")
H = _helpers()
PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc it's \"me\""
PW_CRED = {"username": "ops", "is_sudo": True, "secret_type": "password", "secret": {"password": "pw"}}


def test_sudo_never_starts_the_script_shell_on_the_shared_stdin():
    cmd, stdin = H["sudo_exec"](PW_CRED, "SCRIPT\n", "MARK")
    # -k: sudo asks even with a cached timestamp. It still does not ask under NOPASSWD, so
    # what it starts is the reader, not `bash -s`: the password line is never a script line.
    assert cmd == f"sudo -k -S -p '' bash -c '{GUARD.READER}' MARK" and stdin == "pw\nMARK\nSCRIPT\n"
    assert "bash -s" not in cmd.replace(GUARD.READER, "")
    assert H["sudo_exec"]({"username": "root"}, "S") == ("bash -s", "S")
    assert H["sudo_exec"]({"username": "ops", "is_sudo": True, "secret_type": "ssh_key"}, "S") == ("sudo -n bash -s", "S")


def test_the_sentinel_is_fresh_and_unguessable():
    marks = set()
    for _ in range(50):
        cmd, stdin = H["sudo_exec"](PW_CRED, "S")
        mark = cmd.rsplit(" ", 1)[1]
        assert re.fullmatch(r"[0-9a-f]{32}", mark) and stdin == f"pw\n{mark}\nS"
        marks.add(mark)
    assert len(marks) == 50
    assert "'" not in GUARD.READER, "the reader is passed single-quoted"


def _as_sudo_would(stdin: str, *args: str, sudo_reads_password: bool):
    """What sudo starts, on the stdin sudo leaves behind: all of it under NOPASSWD, all but
    the first line when it asked for the password."""
    if sudo_reads_password:
        stdin = stdin.split("\n", 1)[1]
    return subprocess.run(["bash", "-c", GUARD.READER, "MARK", *args], input=stdin, text=True, capture_output=True, timeout=20)


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("asked", [True, False])
def test_the_password_line_is_never_run(asked, tmp_path):
    # A password that is itself a command: under NOPASSWD the old `sudo -S bash -s` ran it.
    proof = tmp_path / "ran"
    password = f"touch {proof}; echo LEAKED"
    script = 'echo "script ran: $1 $2"; cat\nthe rest of stdin\n'
    p = _as_sudo_would(GUARD.guarded_stdin(password, "MARK", script), "a", "b c", sudo_reads_password=asked)
    assert p.returncode == 0 and p.stdout == "script ran: a b c\nthe rest of stdin\n", (p.stdout, p.stderr)
    assert not proof.exists() and "LEAKED" not in p.stdout + p.stderr and password not in p.stdout + p.stderr


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_nothing_runs_without_the_sentinel():
    p = _as_sudo_would("echo LEAKED\necho script\n", sudo_reads_password=False)
    assert p.returncode == 97 and p.stdout == "" and p.stderr == ""
    # a password that is the reader's own text, or shell syntax, is still only data
    for pw in (GUARD.READER, "$(echo LEAKED)", "`echo LEAKED`", "'; echo LEAKED; '", "-n", "exit 0"):
        p = _as_sudo_would(GUARD.guarded_stdin(pw, "MARK", "echo ok\n"), sudo_reads_password=False)
        assert (p.returncode, p.stdout, p.stderr) == (0, "ok\n", ""), pw


def test_bash_executor_uses_the_same_reader():
    src = (APP / "plugins/executors/bash_script.py").read_text()
    assert "sudo -k -S -p '' -- {sudo_guard(mark, args)}" in src and "guarded_stdin(sudo_pw, mark, script)" in src
    # the only places a password is put on a stdin in front of a script
    assert 'f"{sudo_pw}\\n{script}"' not in src and 'f"{pw}\\n{script}"' not in SRC
    assert "new_sentinel()" in src and "new_sentinel()" in SRC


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
