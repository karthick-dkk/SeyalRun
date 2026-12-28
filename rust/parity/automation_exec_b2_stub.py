#!/usr/local/bin/python3 -S
"""Stub for ssh-agent, ssh-add, ansible-vault, ansible-playbook and salt-ssh (dispatch on the
invoked name). Each invocation appends one JSON record to $B2_STUB_LOG describing exactly how
it was started: argv, cwd, environment (key order + selected values), open fds, session /
process group, stdin, and the files the executor wrote for it. Behaviour (output, exit code,
sleeping, ignoring SIGTERM, a grandchild) comes from $B2_STUB_DIR/current.json.
Used by run_automation_exec_b2.sh for the Python-vs-Rust executor diff.
"""

import json
import os
import signal
import socket
import stat
import sys
import time

NAME = os.path.basename(sys.argv[0])
ARGS = sys.argv[1:]
FDS_AT_START = sorted(int(f) for f in os.listdir("/proc/self/fd"))


def cfg():
    try:
        with open(os.path.join(os.environ["B2_STUB_DIR"], "current.json")) as f:
            return json.load(f).get("stubs", {})
    except (OSError, ValueError, KeyError):
        return {}


C = cfg()


def log(rec):
    rec.setdefault("stub", NAME)
    rec.setdefault("pid", os.getpid())
    with open(os.environ["B2_STUB_LOG"], "a") as f:
        f.write(json.dumps(rec) + "\n")


def fd_table(passed=None):
    out = []
    for fd in FDS_AT_START:
        try:
            t = os.readlink("/proc/self/fd/%d" % fd)
        except OSError:
            continue  # the listdir's own directory fd, already closed
        kind = t.split(":")[0] if ":[" in t else t
        out.append(["PASS" if fd == passed else fd, kind])
    return out


def tree(root):
    """Files under root: relative path, mode, content (text)."""
    out = []
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for n in sorted(dns):
            p = os.path.join(dp, n)
            out.append([os.path.relpath(p, root) + "/", oct(stat.S_IMODE(os.lstat(p).st_mode))])
        for n in sorted(fns):
            p = os.path.join(dp, n)
            st = os.lstat(p)
            if stat.S_ISSOCK(st.st_mode):
                out.append([os.path.relpath(p, root), "socket"])
                continue
            try:
                with open(p, "rb") as f:
                    data = f.read().decode("utf-8", "replace")
            except OSError as e:
                data = "<%s>" % e
            out.append([os.path.relpath(p, root), oct(stat.S_IMODE(st.st_mode)), data])
    return out


def base():
    env_keys = list(os.environ.keys())
    sel = {k: os.environ.get(k) for k in [
        "HOME", "PYTHONUNBUFFERED", "ANSIBLE_FORCE_COLOR", "ANSIBLE_STDOUT_CALLBACK",
        "ANSIBLE_HOST_KEY_CHECKING", "ANSIBLE_HOME", "ANSIBLE_LOCAL_TEMP",
        "ANSIBLE_PERSISTENT_CONTROL_PATH_DIR", "SSH_AUTH_SOCK"]}
    return {
        "argv": ARGS,
        "cwd": os.getcwd(),
        "env_keys": env_keys,
        "env": sel,
        "session_leader": os.getsid(0) == os.getpid(),
        "group_leader": os.getpgid(0) == os.getpid(),
        "stdin": os.readlink("/proc/self/fd/0") if 0 in FDS_AT_START else None,
    }


def passed_fd():
    for i, a in enumerate(ARGS):
        if a == "--vault-password-file" and i + 1 < len(ARGS) and ARGS[i + 1].startswith("/dev/fd/"):
            return int(ARGS[i + 1][len("/dev/fd/"):])
    return None


def read_fd(fd):
    if fd is None:
        return None
    try:
        with open("/dev/fd/%d" % fd) as f:
            return f.read()
    except OSError as e:
        return "<%s>" % e


def emit(lines_hex):
    out = sys.stdout.buffer
    for h in lines_hex:
        out.write(bytes.fromhex(h))
        out.flush()


def main():
    if NAME == "ssh-agent":
        sock = ARGS[ARGS.index("-a") + 1]
        rec = base()
        rec["fds"] = fd_table()
        log(rec)

        def on_term(*_):
            log({"event": "SIGTERM"})
            os._exit(0)
        signal.signal(signal.SIGTERM, on_term)
        if C.get("agent_socket", True):
            s = socket.socket(socket.AF_UNIX)
            s.bind(sock)
            s.listen(1)
        while True:
            time.sleep(1)

    if NAME == "ssh-add":
        rec = base()
        rec["fds"] = fd_table()
        rec["stdin_data"] = sys.stdin.read()
        log(rec)
        sys.stderr.write(C.get("ssh_add_err", ""))
        sys.exit(C.get("ssh_add_rc", 0))

    if NAME == "ansible-vault":
        pfd = passed_fd()
        rec = base()
        rec["fds"] = fd_table(pfd)
        path = ARGS[1]
        rec["mode"] = oct(stat.S_IMODE(os.stat(path).st_mode))
        with open(path) as f:
            rec["plaintext"] = f.read()
        rec["password"] = read_fd(pfd)
        log(rec)
        sys.stdout.write(C.get("vault_out", "Encryption successful\n"))
        rc = C.get("vault_rc", 0)
        if rc == 0:
            with open(path, "w") as f:
                f.write("$ANSIBLE_VAULT;1.1;AES256\n" + rec["plaintext"].encode().hex() + "\n")
        sys.exit(rc)

    if NAME == "ansible-playbook":
        pfd = passed_fd()
        rec = base()
        rec["fds"] = fd_table(pfd)
        rec["password"] = read_fd(pfd)
        rec["tree"] = tree(os.getcwd())
        if C.get("spawn_child"):
            pid = os.fork()
            if pid == 0:
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                os.execv("/bin/sleep", ["sleep", "300"])
            rec["grandchild"] = pid
        if C.get("ignore_term"):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        else:
            def on_term(*_):
                log({"event": "SIGTERM"})
                os._exit(143)
            signal.signal(signal.SIGTERM, on_term)
        log(rec)
        emit(C.get("playbook_out_hex", []))
        if C.get("playbook_sleep"):
            log({"event": "running"})
            time.sleep(C["playbook_sleep"])
        rc = C.get("playbook_rc", 0)
        if rc < 0:
            sys.stdout.flush()
            os.kill(os.getpid(), -rc)
        sys.exit(rc)

    if NAME == "salt-ssh":
        rec = base()
        rec["fds"] = fd_table()
        rec["tree"] = tree(os.getcwd())
        log(rec)
        if C.get("salt_sleep"):
            def on_term(*_):
                log({"event": "SIGTERM"})
                os._exit(143)
            signal.signal(signal.SIGTERM, on_term)
            log({"event": "running"})
            time.sleep(C["salt_sleep"])
        sys.stdout.buffer.write(bytes.fromhex(C.get("salt_out_hex", "")))
        sys.exit(C.get("salt_rc", 0))

    sys.exit(127)


main()
