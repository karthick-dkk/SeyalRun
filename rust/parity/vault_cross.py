"""Cross-check the Rust vault crypto (sr-secrets, sr-vaultkeys) against the Python libs, both ways.

Run inside the dev image with the repo mounted at /repo:
  docker run --rm -v "$PWD":/repo -v sr-cache:/cache -w /repo/rust seyalrun-rust-dev python parity/vault_cross.py
Builds rust/crates/sr-vaultkeys/examples/vault_xcheck, then drives it over stdin/stdout.

Python-written data must open in Rust (and the other way round); anything Python rejects
(tampered, truncated, wrong key, wrong provider, bad format) Rust must reject too, and Rust must
never crash. Exit code is 1 on any mismatch.
"""
from __future__ import annotations

import base64
import os
import random
import subprocess
import sys

sys.path.insert(0, os.environ.get("CORE", "/repo/core"))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from libs import keyshares  # noqa: E402
import importlib.util  # noqa: E402

# Load libs/dbcore/crypto.py itself, without libs.dbcore's __init__ (which pulls in sqlalchemy).
_spec = importlib.util.spec_from_file_location("dbcore_crypto", os.path.join(os.environ.get("CORE", "/repo/core"), "libs/dbcore/crypto.py"))
_crypto = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_crypto)
decrypt_secret, derive_key, encrypt_secret = _crypto.decrypt_secret, _crypto.derive_key, _crypto.encrypt_secret
from libs import vaultkeys as vk  # noqa: E402

SEED = int(os.environ.get("SEED", "1"))
ITER = int(os.environ.get("ITER", "40"))
rnd = random.Random(SEED)


def hx(b: bytes) -> str:
    return b.hex() or "-"


def hs(s: str) -> str:
    return hx(s.encode("utf-8"))


def unhx(s: str) -> bytes:
    return b"" if s == "-" else bytes.fromhex(s)


class Rust:
    def __init__(self) -> None:
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "sr-vaultkeys", "--example", "vault_xcheck"], check=True)
        tgt = os.environ.get("CARGO_TARGET_DIR", "target")
        self.p = subprocess.Popen([f"{tgt}/release/examples/vault_xcheck"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)

    def call(self, *args: str):
        self.p.stdin.write("\t".join(args) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise SystemExit(f"RUST CRASHED on {args[0]} (no answer, exit={self.p.poll()})")
        parts = line.rstrip("\n").split("\t")
        return (parts[0] == "OK", parts[1:])


R = Rust()
stats: dict[str, list[int]] = {}
fails: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    s = stats.setdefault(name, [0, 0])
    s[0 if cond else 1] += 1
    if not cond:
        fails.append(f"{name}: {detail}"[:300])


def py(fn, *a):
    try:
        return True, fn(*a)
    except Exception:  # noqa: BLE001  any rejection counts as "reject"
        return False, None


def agree(name: str, py_res, rust_res, rust_decode=lambda x: x) -> None:
    """Same class (both reject), and the same value when both accept."""
    ok_p, v_p = py_res
    ok_r, v_r = rust_res
    if ok_p != ok_r:
        check(name, False, f"python {'ok' if ok_p else 'reject'} vs rust {'ok' if ok_r else 'reject'}")
    elif ok_p:
        check(name, v_p == rust_decode(v_r), f"value differs: {v_p!r} vs {v_r!r}")
    else:
        check(name, True)


PLAINTEXTS = ["", "x", "hunter2", "pässwörd ✓ 日本語 \U0001f511", "line1\nline2\x00nul", "A" * 200_000]


def rand_pt() -> str:
    return rnd.choice(PLAINTEXTS + ["".join(rnd.choice("abcXYZ 0123!@#é€") for _ in range(rnd.randint(1, 300)))])


# ── dbcore secret text ──────────────────────────────────────────────────────
def mutations(ct_b64: str, key: bytes):
    raw = base64.b64decode(ct_b64)
    yield "wrong_key", ct_b64, os.urandom(32)
    if raw:
        i = rnd.randrange(len(raw))
        t = bytearray(raw)
        t[i] ^= 1 << rnd.randrange(8)
        yield "bitflip", base64.b64encode(bytes(t)).decode(), key
    for n in {0, 1, 11, 12, 13, 27, len(raw) - 1, len(raw) // 2}:
        if 0 <= n < len(raw):
            yield f"truncated", base64.b64encode(raw[:n]).decode(), key
    yield "extended", base64.b64encode(raw + b"\x00").decode(), key
    yield "garbage", "!!!not base64!!!", key
    yield "empty", "", key
    yield "tag_only", base64.b64encode(raw[:12] + os.urandom(16)).decode(), key


for _ in range(ITER):
    key, pt = os.urandom(32), rand_pt()
    ct = encrypt_secret(pt, key)
    ok, out = R.call("dec_secret", hx(key), hs(ct))
    check("secret py->rust", ok and unhx(out[0]) == pt.encode(), f"pt len {len(pt)}")
    ok, out = R.call("enc_secret", hx(key), hs(pt))
    rust_ct = unhx(out[0]).decode() if ok else ""
    check("secret rust->py", ok and py(decrypt_secret, rust_ct, key) == (True, pt), f"pt len {len(pt)}")
    for name, bad, k in mutations(ct, key):
        agree(f"secret reject:{name}", py(decrypt_secret, bad, k), R.call("dec_secret", hx(k), hs(bad)),
              lambda o: unhx(o[0]).decode())
# plaintext that is not UTF-8: both reject
for pt_bytes in (b"\xff\xfe", b"\xc3\x28", b""):
    key, nonce = os.urandom(32), os.urandom(12)
    ct = base64.b64encode(nonce + AESGCM(key).encrypt(nonce, pt_bytes, None)).decode()
    agree("secret non-utf8", py(decrypt_secret, ct, key), R.call("dec_secret", hx(key), hs(ct)), lambda o: unhx(o[0]).decode())

# key derivation (scrypt)
for pw, salt in [("correct horse battery staple 0123456789", os.urandom(16).hex()), ("pässwörd✓" * 5, "00"),
                 ("x" * 40, "ab cd ef 01"), ("pw", "zz"), ("pw", "abc"), ("pw", ""), ("", "00"), ("pw", " ")]:
    agree("derive_key", py(derive_key, pw, salt), R.call("derive_key", hs(pw), hs(salt)), lambda o: bytes.fromhex(o[0]))

# ── kp1 text ────────────────────────────────────────────────────────────────
texts = ["", "abc", "kp1:", "kp1:sealed", "kp1:sealed:", "kp1::x", "kp1:sealed:abc", "kp1:vault_transit:vault:v1:AAAA",
         "kp1:a:b:c:d", "KP1:sealed:x", "kp1:é:ü", ":", "kp1:::", " kp1:sealed:x"] + \
        ["".join(rnd.choice("kp1:ab") for _ in range(rnd.randint(0, 12))) for _ in range(60)]
for t in texts:
    agree("provider_of", py(vk.provider_of, t), R.call("provider_of", hs(t)), lambda o: unhx(o[0]).decode())
    for prov in ("sealed", "env", "vault_transit", "é"):
        agree("payload_of", py(vk.payload_of, t, prov), R.call("payload_of", hs(t), hs(prov)), lambda o: unhx(o[0]).decode())

# ── derived keys ────────────────────────────────────────────────────────────
for _ in range(ITER):
    dek = os.urandom(rnd.choice([16, 32, 32, 64]))
    for purpose in (None, "identity-field", "a", "x" * 300, "é"):
        agree("data_key", py(vk.data_key, dek, purpose), R.call("data_key", hx(dek), "-" if purpose is None else hs(purpose)),
              lambda o: unhx(o[0]))
    mk = os.urandom(32)
    ok, out = R.call("kcv", hx(mk))
    check("kcv", ok and out[0] == vk.key_check_value(mk))
# "-" is the wire encoding of "no purpose", so the empty-string purpose is not exercised here.

# ── sealed wrap, both ways ──────────────────────────────────────────────────
def py_vault(master: bytes, n: int, k: int, shares):
    v = vk.SealedVault()
    v.configure(vk.key_check_value(master), k)
    for x, y in shares[:k]:
        v.submit_share(keyshares.encode_share(x, y, k))
    return v


for _ in range(max(8, ITER // 2)):
    master = os.urandom(32)
    n = rnd.randint(2, 7)
    k = rnd.randint(2, n)
    parts = keyshares.split(master, n, k)
    texts_ = [keyshares.encode_share(x, y, k) for x, y in parts]
    use = ",".join(rnd.sample(texts_, k))
    kcv = vk.key_check_value(master)
    v = py_vault(master, n, k, parts)
    dek = os.urandom(rnd.choice([32, 32, 16, 1, 64]))
    w = v.wrap(dek)
    ok, out = R.call("sealed_unwrap", kcv, str(k), use, hs(w))
    check("sealed py->rust", ok and unhx(out[0]) == dek)
    ok, out = R.call("sealed_wrap", kcv, str(k), use, hx(dek))
    check("sealed rust->py", ok and py(v.unwrap, unhx(out[0]).decode()) == (True, dek))
    # rejects
    raw = base64.b64decode(w.split(":", 2)[2])
    bad_list = {
        "wrong_provider_label": vk.tag("env", w.split(":", 2)[2]),
        "other_provider": "kp1:vault_transit:" + w.split(":", 2)[2],
        "no_prefix": w.split(":", 2)[2],
        "bitflip": vk.tag("sealed", base64.b64encode(bytes([raw[0] ^ 1]) + raw[1:]).decode()),
        "tag_flip": vk.tag("sealed", base64.b64encode(raw[:-1] + bytes([raw[-1] ^ 1])).decode()),
        "truncated": vk.tag("sealed", base64.b64encode(raw[: len(raw) // 2]).decode()),
        "short": vk.tag("sealed", base64.b64encode(raw[:5]).decode()),
        "empty_payload": "kp1:sealed:",
        "garbage": "kp1:sealed:@@@@",
    }
    for name, bad in bad_list.items():
        agree(f"sealed reject:{name}", py(v.unwrap, bad), R.call("sealed_unwrap", kcv, str(k), use, hs(bad)), lambda o: unhx(o[0]))
    # wrong shares (a different vault's) and too few shares: neither unseals
    other = os.urandom(32)
    oparts = keyshares.split(other, n, k)
    otexts = ",".join(keyshares.encode_share(x, y, k) for x, y in oparts[:k])
    ok, _ = R.call("sealed_unwrap", kcv, str(k), otexts, hs(w))
    check("sealed wrong shares rejected", not ok)
    ok, _ = R.call("sealed_unwrap", kcv, str(k), ",".join(texts_[: k - 1]), hs(w))
    check("sealed too few shares rejected", not ok)

# ── env wrap + envelope, both ways ──────────────────────────────────────────
class PyEnv:
    def __init__(self, kek):
        self.kek = kek

    def wrap(self, dek):
        return encrypt_secret(base64.b64encode(dek).decode("ascii"), self.kek)

    def unwrap(self, w):
        return base64.b64decode(decrypt_secret(w, self.kek))


for _ in range(ITER):
    kek, dek = os.urandom(32), os.urandom(32)
    p = PyEnv(kek)
    ok, out = R.call("env_unwrap", hx(kek), hs(p.wrap(dek)))
    check("env wrap py->rust", ok and unhx(out[0]) == dek)
    ok, out = R.call("env_wrap", hx(kek), hx(dek))
    check("env wrap rust->py", ok and py(p.unwrap, unhx(out[0]).decode()) == (True, dek))
    for purpose in (None, "identity-field"):
        pt = rand_pt()
        d2 = os.urandom(32)
        ct = encrypt_secret(pt, vk.data_key(d2, purpose))
        w = p.wrap(d2)
        ok, out = R.call("open_env", hx(kek), hs(ct), hs(w), "-" if purpose is None else hs(purpose))
        check("envelope py->rust", ok and unhx(out[0]) == pt.encode())
        ok, out = R.call("seal_env", hx(kek), hs(pt), "-" if purpose is None else hs(purpose))
        if ok:
            rct, rw = (unhx(x).decode() for x in out)
            dec = py(lambda: decrypt_secret(rct, vk.data_key(p.unwrap(rw), purpose)))
            check("envelope rust->py", dec == (True, pt))
        else:
            check("envelope rust->py", False, "seal_env failed")
        # purpose mix-up and tampering: reject in both
        other = None if purpose else "identity-field"
        agree("envelope reject:purpose", py(lambda: decrypt_secret(ct, vk.data_key(p.unwrap(w), other))),
              R.call("open_env", hx(kek), hs(ct), hs(w), "-" if other is None else hs(other)), lambda o: unhx(o[0]).decode())
        agree("envelope reject:wrong_kek", py(lambda: decrypt_secret(ct, vk.data_key(PyEnv(os.urandom(32)).unwrap(w), purpose))),
              R.call("open_env", hx(os.urandom(32)), hs(ct), hs(w), "-" if purpose is None else hs(purpose)), lambda o: unhx(o[0]).decode())

# ── known strictness difference (documented, not a failure) ─────────────────
key = os.urandom(32)
ct = encrypt_secret("hello", key)
spaced = ct[:8] + "\n" + ct[8:]
py_ok = py(decrypt_secret, spaced, key)[0]
ru_ok = R.call("dec_secret", hx(key), hs(spaced))[0]
known = f"base64 with an embedded newline: python accepts={py_ok}, rust accepts={ru_ok} (rust is stricter; expected)"

print(f"seed={SEED} iterations={ITER}")
total_ok = total_bad = 0
for name, (g, b) in sorted(stats.items()):
    total_ok += g
    total_bad += b
    print(f"  {'FAIL' if b else 'ok  '} {name}: {g} passed, {b} failed")
print(f"known difference: {known}")
print(f"TOTAL {total_ok} passed, {total_bad} failed")
for f in fails[:20]:
    print("  MISMATCH", f)
sys.exit(1 if total_bad else 0)
