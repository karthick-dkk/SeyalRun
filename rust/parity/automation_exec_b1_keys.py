"""Record how the Python automation-service handles SSH private keys (tag b1).

Runs inside the stack-automation-service image (asyncssh + cryptography + ssh-keygen).
Writes one JSON object per case to stdout:
  {"case", "key", "passphrase", "import": {...}, "load": {...}}
import = asyncssh.import_private_key(key, passphrase=passphrase)   (_ssh_exec / _host_session)
load   = cryptography load_ssh_private_key(key.encode(), password=None) -> OpenSSH public line
         (account_push / rotate_secret)
plus "gen" rows: asyncssh.generate_private_key(alg).export_private_key() output, whose
byte layout the Rust encoder must reproduce (decode+re-encode must give the same text).
"""
import json, os, subprocess, sys, tempfile, warnings

import asyncssh
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_private_key

warnings.simplefilter("ignore")


def outcome(fn):
    try:
        return {"ok": fn()}
    except BaseException as e:  # noqa: BLE001
        return {"err": str(e), "type": type(e).__name__}


def rec(case, key, passphrase):
    imp = outcome(lambda: asyncssh.import_private_key(key, passphrase=passphrase).export_public_key().decode().strip())
    ld = outcome(lambda: load_ssh_private_key(key.encode(), password=None).public_key()
                 .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode())
    print(json.dumps({"case": case, "key": key, "passphrase": passphrase, "import": imp, "load": ld}))


def keygen(t, bits, fmt, pw):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "k")
    cmd = ["ssh-keygen", "-q", "-t", t, "-N", pw, "-C", "c@x", "-f", p]
    if bits:
        cmd += ["-b", str(bits)]
    if fmt:
        cmd += ["-m", fmt]
    subprocess.run(cmd, check=True)
    return open(p).read()


kinds = [("ed25519", None), ("rsa", 2048), ("ecdsa", 256), ("ecdsa", 384), ("ecdsa", 521)]
for t, bits in kinds:
    for fmt in (None, "PEM", "PKCS8"):
        if t == "ed25519" and fmt:
            continue
        for pw in ("", "s3cret pw"):
            key = keygen(t, bits, fmt, pw)
            tag = f"{t}{bits or ''}-{fmt or 'openssh'}-{'enc' if pw else 'plain'}"
            for given in (None, "", pw, "wrong", ) if pw else (None, "", "unused"):
                rec(f"{tag}/pass={given!r}", key, given)
            if not pw:
                rec(f"{tag}/crlf", key.replace("\n", "\r\n"), None)
                rec(f"{tag}/indented", "  " + key, None)
                rec(f"{tag}/noeol", key.rstrip("\n"), None)
                rec(f"{tag}/truncated", key[: len(key) // 2], None)
                lines = key.splitlines()
                rec(f"{tag}/badb64", "\n".join(lines[:1] + ["!!!!" + lines[1][4:]] + lines[2:]) + "\n", None)
                pub = asyncssh.import_private_key(key).export_public_key().decode()
                rec(f"{tag}/public", pub, None)

# asyncssh-generated keys (what rotate_secret stores) and other odd inputs
for alg in ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
    k = asyncssh.generate_private_key(alg)
    rec(f"asyncssh-gen-{alg}", k.export_private_key().decode(), None)
    print(json.dumps({"gen": alg, "key": k.export_private_key().decode(),
                      "pub": k.export_public_key().decode()}))
for case, key in [("empty", ""), ("garbage", "hello world"), ("pem-garbage", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"),
                  ("pem-unknown", "-----BEGIN FOO PRIVATE KEY-----\nAAAA\n-----END FOO PRIVATE KEY-----\n"),
                  ("no-end", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"), ("unicode", "ключ")]:
    rec(case, key, None)
