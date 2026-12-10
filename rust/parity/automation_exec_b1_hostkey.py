"""Host-key verification outcomes of the real app._ssh_exec.run_command (tag b1).

One process per case (get_settings() is cached): argv[1] = case name; the known_hosts
file is written BEFORE the settings are first read. Env: SSHD_HOST, SSHD_PORT, SSH_USER,
SSH_PASS, HOSTKEY (the server's real "alg base64" ed25519 public key line).
"""
import asyncio, base64, hashlib, hmac, json, os, sys, tempfile

sys.path[:0] = ["/svc", "/"]
import asyncssh  # noqa: E402

H, P = os.environ["SSHD_HOST"], int(os.environ.get("SSHD_PORT", "2222"))
REAL = os.environ.get("HOSTKEY", "")
OTHER = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()


def hashed(name):
    salt = os.urandom(20)
    h = hmac.new(salt, name.encode(), hashlib.sha1).digest()
    return f"|1|{base64.b64encode(salt).decode()}|{base64.b64encode(h).decode()}"


CASES = {
    "mismatch": f"[{H}]:{P} {OTHER}\n",
    "missing-file": None,
    "empty-file": "",
    "match-exact": f"[{H}]:{P} {REAL}\n",
    "match-noport": f"{H} {REAL}\n",                     # asyncssh retries without the port
    "match-hashed": f"{hashed(f'[{H}]:{P}')} {REAL}\n",
    "match-wildcard": f"[sr-automation-b1-*]:{P} {REAL}\n",
    "match-negated": f"[{H}]:{P},!{H}* {REAL}\n",
    "revoked": f"@revoked [{H}]:{P} {REAL}\n[{H}]:{P} {REAL}\n",
    "bad-marker": f"@foo [{H}]:{P} {REAL}\n",
    "bad-line": "justoneword\n",
    "comments-only": "# nothing\n\n",
    "other-port": f"[{H}]:2200 {REAL}\n",
    "garbage-key": f"[{H}]:{P} ssh-ed25519 AAAAnotakey\n",
}


async def main():
    case = sys.argv[1]
    d = tempfile.mkdtemp()
    path = os.path.join(d, "known_hosts")
    if CASES[case] is not None:
        open(path, "w").write(CASES[case])
    os.environ["SSH_KNOWN_HOSTS_PATH"] = path
    from app import _ssh_exec
    try:
        r = await _ssh_exec.run_command(host=H, port=P, username=os.environ["SSH_USER"], secret_type="password",
                                        secret={"password": os.environ["SSH_PASS"]}, command="echo hi")
        print(json.dumps({"case": case, "ok": list(r)}))
    except BaseException as e:  # noqa: BLE001
        print(json.dumps({"case": case, "type": type(e).__name__, "str": str(e).replace(d, "<dir>")}))


asyncio.run(main())
