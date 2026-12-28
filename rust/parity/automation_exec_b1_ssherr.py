"""Measure what the Python automation-service prints for realistic SSH failures (tag b1).

Runs the REAL app._ssh_exec.run_command / app._host_session.HostSession._connect
(asyncssh 2.x) inside the stack-automation-service image against a throwaway sshd.
Usage (env): SSHD_HOST, SSHD_PORT (2222), SSH_USER, SSH_PASS, BLACKHOLE (unroutable IP),
NOHOST_IP (unused IP on the docker network). Prints one JSON line per case:
  {"case", "type", "str", "is_lost", "is_conn_or_timeout", "mro"}
"""
import asyncio, json, os, sys, tempfile, time

sys.path[:0] = ["/svc", "/"]
import asyncssh  # noqa: E402
from app import _ssh_exec  # noqa: E402
from app._host_session import LOST_ERRORS, HostSession  # noqa: E402

H, P = os.environ["SSHD_HOST"], int(os.environ.get("SSHD_PORT", "2222"))
U, PW = os.environ["SSH_USER"], os.environ["SSH_PASS"]


def show(case, exc, t0):
    print(json.dumps({"case": case, "type": type(exc).__name__, "str": str(exc),
                      "is_lost": isinstance(exc, LOST_ERRORS),
                      "is_conn_or_timeout": isinstance(exc, (ConnectionError, TimeoutError)),
                      "mro": [c.__name__ for c in type(exc).__mro__][:4],
                      "secs": round(time.monotonic() - t0, 1)}), flush=True)


async def rc(case, **kw):
    t0 = time.monotonic()
    args = dict(host=H, port=P, username=U, secret_type="password", secret={"password": PW}, command="echo hi")
    args.update(kw)
    try:
        r = await _ssh_exec.run_command(**args)
        print(json.dumps({"case": case, "ok": list(r)}), flush=True)
    except BaseException as exc:  # noqa: BLE001
        show(case, exc, t0)


async def hs(case, host=H, port=P, user=U, secret=None, stype="password", timeout=None):
    t0 = time.monotonic()
    s = HostSession(host, port, user, stype, secret if secret is not None else {"password": PW}, None)
    try:
        coro = s.run("echo hi", [], lambda l: asyncio.sleep(0), root=False)
        r = await (asyncio.wait_for(coro, timeout) if timeout else coro)
        print(json.dumps({"case": case, "ok": r}), flush=True)
    except BaseException as exc:  # noqa: BLE001
        show(case, exc, t0)


async def main():
    os.environ["SSH_KNOWN_HOSTS_PATH"] = ""
    await rc("ok")
    await rc("refused", port=1)
    await rc("dns", host="no-such-host.invalid")
    await rc("empty-host", host="")
    await rc("bad-password", secret={"password": "wrong-password"})
    await rc("no-password", secret={})
    await rc("null-password", secret={"password": None})
    await rc("bad-key", secret_type="ssh_key", secret={"private_key": "garbage"})
    k = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    await rc("unauthorized-key", secret_type="ssh_key", secret={"private_key": k})
    await rc("exit-7", command="exit 7")
    await rc("stdout-stderr", command="echo out; echo err >&2; printf 'no-eol'")
    await rc("stdin", command="cat; echo; wc -c", stdin_data="héllo\nworld")
    await rc("killed-session", command="kill -9 $PPID")
    await rc("signal", command="kill -TERM $$")
    await rc("invalid-utf8", command="printf '\\377\\376ok\\n'")
    await rc("noroute", host=os.environ["NOHOST_IP"])
    await hs("hs-ok")
    await hs("hs-refused", port=1)
    await hs("hs-dns", host="no-such-host.invalid")
    await hs("hs-bad-password", secret={"password": "wrong-password"})
    await hs("hs-bad-key", stype="ssh_key", secret={"private_key": "garbage"})
    await hs("hs-noroute", host=os.environ["NOHOST_IP"])
    # known_hosts: wrong key, missing file, right key
    d = tempfile.mkdtemp()
    wrong = os.path.join(d, "wrong")
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    open(wrong, "w").write(f"[{H}]:{P} {other}")
    os.environ["SSH_KNOWN_HOSTS_PATH"] = wrong
    await rc("hostkey-mismatch")
    await hs("hs-hostkey-mismatch")
    os.environ["SSH_KNOWN_HOSTS_PATH"] = os.path.join(d, "missing")
    await rc("hostkey-missing-file")
    empty = os.path.join(d, "empty")
    open(empty, "w").close()
    os.environ["SSH_KNOWN_HOSTS_PATH"] = empty
    await rc("hostkey-empty-file")
    await hs("hs-hostkey-empty-file")
    os.environ["SSH_KNOWN_HOSTS_PATH"] = ""
    if os.environ.get("BLACKHOLE"):
        await hs("hs-timeout", host=os.environ["BLACKHOLE"])


asyncio.run(main())
