"""Output/exit semantics of the real _ssh_exec.run_command and HostSession.run (tag b1).

Env: SSHD_HOST, SSHD_PORT, SSH_USER, SSH_PASS. Prints JSON lines
{"case", "ok": result, "lines": [...]} or {"case", "type", "str"}. The same cases are
replayed by the Rust test (ssh::tests::live_*) against the same sshd.
"""
import asyncio, json, os, sys

sys.path[:0] = ["/svc", "/"]
from app import _ssh_exec  # noqa: E402
from app._host_session import HostSession  # noqa: E402

H, P = os.environ["SSHD_HOST"], int(os.environ.get("SSHD_PORT", "2222"))
U, PW = os.environ["SSH_USER"], os.environ["SSH_PASS"]

RC = {
    "utf8-partial": ("printf 'ok\\n'; sleep 1; printf '\\377\\n'; echo after; exit 3", None),
    "utf8-stderr": ("echo fine; printf 'bad \\377\\n' >&2; exit 4", None),
    "utf8-split": ("printf '\\303'; sleep 0.5; printf '\\251 done\\n'", None),
    "killed": ("echo before; kill -9 $PPID", None),
    "signal": ("kill -TERM $$", None),
    "exit-300": ("exit 300", None),
    "no-input-cat": ("echo x", ""),
    "stdin-large": ("wc -c", "x" * 300000),
    "crlf": ("printf 'a\\r\\nb\\r\\n\\r\\n'", None),
}
HS = {
    "lines": "echo one; printf 'two\\r\\n'; printf 'three'; echo err >&2",
    "argv": 'for a in "$@"; do printf "[%s]\\n" "$a"; done',
    "exit": "echo x; exit 9",
    "killed": "echo before; kill -9 $PPID",
    "signal": "kill -TERM $$",
    "invalid": "printf 'bad \\377\\376 end\\n'; printf 'cut \\342\\202'; sleep 0.2; printf '\\254 ok\\n'",
    "blank": "echo; echo; printf '\\n'",
    "longline": "head -c 200000 /dev/zero | tr '\\0' a; echo",
}


async def main():
    for case, (cmd, inp) in RC.items():
        try:
            r = await _ssh_exec.run_command(host=H, port=P, username=U, secret_type="password",
                                            secret={"password": PW}, command=cmd, stdin_data=inp)
            print(json.dumps({"case": "rc-" + case, "ok": list(r)}), flush=True)
        except BaseException as e:  # noqa: BLE001
            print(json.dumps({"case": "rc-" + case, "type": type(e).__name__, "str": str(e)}), flush=True)
    for case, script in HS.items():
        lines = []

        async def on(line):
            lines.append(line)
        s = HostSession(H, P, U, "password", {"password": PW}, None)
        argv = ["a b", "", "it's", "$HOME", "é"] if case == "argv" else []
        try:
            rc = await s.run(script, argv, on, root=False)
            out = {"ok": rc}
        except BaseException as e:  # noqa: BLE001
            out = {"type": type(e).__name__, "str": str(e)}
        if case == "longline":
            lines = [f"len={len(x)}" for x in lines]
        print(json.dumps({"case": "hs-" + case, **out, "lines": lines}), flush=True)


asyncio.run(main())
