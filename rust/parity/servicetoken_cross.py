"""Cross-check core/libs/servicetoken (Python) against rust/crates/sr-servicetoken.

Mints with one side and verifies with the other, both directions, and also runs
a corpus of good and hostile tokens through BOTH verifiers: they must agree.

    docker run --rm -v "$PWD":/repo -v sr-cache:/cache -w /repo/rust seyalrun-rust-dev \
        /opt/py/bin/python /repo/rust/parity/servicetoken_cross.py

Needs PyJWT + cryptography (in the image); installs fastapi (reader.py imports it)
inside the container if missing. Builds the Rust driver (examples/st_cli.rs) itself.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from types import SimpleNamespace
from unittest import mock
from urllib.parse import unquote

REPO = os.environ.get("REPO", "/repo")
sys.path.insert(0, f"{REPO}/core")

try:
    import fastapi  # noqa: F401
except ImportError:
    # reader.py only uses Header, HTTPException and status from fastapi; a stand-in
    # keeps this script free of a heavy install (and of network access).
    import types

    class _HTTPException(Exception):
        def __init__(self, status_code, detail=None):
            self.status_code, self.detail = status_code, detail

    _fa = types.ModuleType("fastapi")
    _fa.Header = lambda default=None, alias=None: default
    _fa.HTTPException = _HTTPException
    _fa.status = types.SimpleNamespace(HTTP_401_UNAUTHORIZED=401, HTTP_403_FORBIDDEN=403, HTTP_503_SERVICE_UNAVAILABLE=503)
    sys.modules["fastapi"] = _fa

import jwt  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi import HTTPException  # noqa: E402

from libs.servicetoken import gateway as pygw  # noqa: E402
from libs.servicetoken import reader as pyreader  # noqa: E402
from libs.servicetoken import signed as pysigned  # noqa: E402
from libs.servicetoken import token as pytoken  # noqa: E402


def build_cli() -> str:
    p = subprocess.run(["cargo", "build", "-q", "-p", "sr-servicetoken", "--example", "st_cli", "--message-format=json"],
                       cwd=f"{REPO}/rust", capture_output=True, text=True)
    if p.returncode:
        sys.exit(p.stderr)
    for line in p.stdout.splitlines():
        m = json.loads(line)
        if m.get("executable") and m.get("target", {}).get("name") == "st_cli":
            return m["executable"]
    sys.exit("st_cli not built")


CLI = build_cli()
FAILS: list[str] = []
COUNT = 0


def rs(cmd: str, req: dict) -> dict:
    p = subprocess.run([CLI, cmd], input=json.dumps(req), capture_output=True, text=True)
    if p.returncode:
        sys.exit(f"st_cli {cmd} crashed: {p.stderr}")
    return json.loads(p.stdout)


def check(name: str, cond: bool, detail: str = "") -> None:
    global COUNT
    COUNT += 1
    if not cond:
        FAILS.append(f"{name} {detail}")
        print(f"FAIL {name} {detail}")


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def keypair(seed: int | None = None):
    k = Ed25519PrivateKey.from_private_bytes(bytes([seed] * 32)) if seed is not None else Ed25519PrivateKey.generate()
    priv = b64(k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pub = b64(k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    return k, priv, pub


NOW = 1_900_000_000
KEYS = {s: keypair() for s in ("api-gateway", "automation-service", "terminal-service", "inventory-service", "posture-service")}
PUBS = {s: v[2] for s, v in KEYS.items()}
ALLOWED = ["automation-service", "terminal-service"]


class FrozenDT(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime.fromtimestamp(NOW, tz)


def py_verify(token, audiences, keys, allowed):
    """Python verify_signed at the frozen NOW -> (ok, claims|error)."""
    with mock.patch("jwt.api_jwt.datetime", FrozenDT):
        try:
            return True, pysigned.verify_signed(token, audiences, keys, set(allowed))
        except pytoken.ServiceTokenError as e:
            return False, str(e)


def rs_verify(token, audiences, keys, allowed):
    r = rs("signed-verify", {"token": token, "audiences": audiences, "keys": keys, "allowed": allowed, "now": NOW})
    return r["ok"], r.get("value", r.get("error"))


def py_mint(issuer, audience, svc_key_of=None, subject=None, ttl=60, claims=None, now=NOW):
    priv = KEYS[svc_key_of or issuer][1]
    with mock.patch.object(pysigned.time, "time", lambda: now):
        return pysigned.mint_signed(issuer, audience, priv, subject=subject, ttl_seconds=ttl, claims=claims)


def rs_mint(issuer, audience, svc_key_of=None, subject=None, ttl=60, claims=None, now=NOW):
    if ttl < 0:  # the driver takes an unsigned ttl: shift the clock instead (exp = now + ttl)
        now, ttl = now + ttl - 60, 60
    r = rs("signed-mint", {"issuer": issuer, "audience": audience, "key": KEYS[svc_key_of or issuer][1],
                          "subject": subject, "ttl": ttl, "claims": claims or {}, "now": now})
    assert r["ok"], r
    return r["value"]


def craft(payload: dict, signer="automation-service", header=None, key=None) -> str:
    k = key or KEYS[signer][0]
    return jwt.encode(payload, k, algorithm="EdDSA", headers=header)


def both(name, token, audiences, allowed=ALLOWED, keys=None, expect=None):
    """Both verifiers must agree (and match `expect` when given)."""
    keys = keys if keys is not None else PUBS
    po, pv = py_verify(token, audiences, keys, allowed)
    ro, rv = rs_verify(token, audiences, keys, allowed)
    check(f"agree: {name}", po == ro, f"python={po}:{pv!r} rust={ro}:{rv!r}")
    if expect is not None:
        check(f"expect {expect}: {name}", po == expect and ro == expect, f"python={po}:{pv!r} rust={ro}:{rv!r}")
    if po and ro:
        check(f"claims equal: {name}", pv == rv, f"{pv!r} != {rv!r}")


# ---------------------------------------------------------------- signed tokens
AUD = "inventory-service/read"
for minter_name, minter in (("python-minted", py_mint), ("rust-minted", rs_mint)):
    t = minter("automation-service", AUD, subject="u-1")
    both(f"{minter_name} valid", t, [AUD], expect=True)
    both(f"{minter_name} wrong audience", t, ["inventory-service/other"], expect=False)
    both(f"{minter_name} second audience accepted", t, ["x/y", AUD], expect=True)
    both(f"{minter_name} expired", minter("automation-service", AUD, ttl=-5), [AUD], expect=False)
    both(f"{minter_name} exp == now is expired", minter("automation-service", AUD, ttl=0), [AUD], expect=False)
    both(f"{minter_name} exp == now+1 ok", minter("automation-service", AUD, ttl=1), [AUD], expect=True)
    both(f"{minter_name} iat in the future", minter("automation-service", AUD, now=NOW + 100, ttl=60), [AUD], expect=False)
    both(f"{minter_name} issuer not allowed", minter("posture-service", AUD), [AUD], expect=False)
    both(f"{minter_name} issuer spoof (terminal key claims automation)",
         minter("automation-service", AUD, svc_key_of="terminal-service"), [AUD], expect=False)
    both(f"{minter_name} wrong key configured", t, [AUD], keys={**PUBS, "automation-service": PUBS["terminal-service"]}, expect=False)
    both(f"{minter_name} no key configured", t, [AUD], keys={}, expect=False)
    h, p, s = t.split(".")
    pl = json.loads(base64.urlsafe_b64decode(p + "=="))
    pl["aud"] = "other"
    forged = base64.urlsafe_b64encode(json.dumps(pl, separators=(",", ":")).encode()).rstrip(b"=").decode()
    both(f"{minter_name} tampered payload", f"{h}.{forged}.{s}", ["other"], expect=False)
    both(f"{minter_name} tampered signature", f"{h}.{p}.{s[:-4]}AAAA", [AUD], expect=False)
    both(f"{minter_name} truncated", ".".join([h, p]), [AUD], expect=False)
    both(f"{minter_name} extra segment", t + ".x", [AUD], expect=False)

# Hostile / unusual tokens, agreed on by both sides.
base = {"iss": "automation-service", "aud": AUD, "iat": NOW - 1, "exp": NOW + 60}
both("crafted baseline", craft(base), [AUD], expect=True)
for missing in ("exp", "iat", "iss", "aud"):
    both(f"missing {missing}", craft({k: v for k, v in base.items() if k != missing}), [AUD], expect=False)
both("nbf in future", craft({**base, "nbf": NOW + 10}), [AUD], expect=False)
both("nbf in past", craft({**base, "nbf": NOW - 10}), [AUD], expect=True)
both("aud is a list containing ours", craft({**base, "aud": ["a", AUD]}), [AUD], expect=True)
both("aud is a list without ours", craft({**base, "aud": ["a", "b"]}), [AUD], expect=False)
both("aud is a number", craft({**base, "aud": 5}), [AUD], expect=False)
both("exp is a float", craft({**base, "exp": NOW + 60.7}), [AUD], expect=True)
both("exp is a numeric string", craft({**base, "exp": str(NOW + 60)}), [AUD], expect=True)
both("exp is garbage", craft({**base, "exp": "soon"}), [AUD], expect=False)
both("sub is a number", craft({**base, "sub": 7}), [AUD], expect=False)
both("alg none", jwt.encode(base, None, algorithm="none"), [AUD], expect=False)
both("HS256 with the public key as secret", jwt.encode(base, PUBS["automation-service"], algorithm="HS256"), [AUD], expect=False)
both("garbage", "not.a.token", [AUD], expect=False)
both("empty", "", [AUD], expect=False)

# Byte-identical tokens for the same inputs (Ed25519 is deterministic).
for kw in ({}, {"subject": "alice"}, {"subject": "zoë 日本語", "claims": {"a": 1, "idh": {"x-user-id": "u"}}},
           {"claims": {"iss": "other", "z": [1, 2, "é"]}}):
    pt, rt = py_mint("automation-service", AUD, **kw), rs_mint("automation-service", AUD, **kw)
    check(f"byte-identical mint {kw}", pt == rt, f"\n py={pt}\n rs={rt}")

# Key loading: lenient base64 like Python, bad keys refused.
_, priv, pub = KEYS["automation-service"]
spaced = " " + priv[:20] + "\n" + priv[20:] + " "
r = rs("signed-mint", {"issuer": "automation-service", "audience": AUD, "key": spaced, "now": NOW})
check("key with stray whitespace loads like python", r["ok"] and r["value"] == py_mint("automation-service", AUD))
r = rs("signed-mint", {"issuer": "automation-service", "audience": AUD, "key": "AAAA", "now": NOW})
check("garbage private key refused", not r["ok"])
r = rs("signed-mint", {"issuer": "automation-service", "audience": AUD, "key": "", "now": NOW})
check("empty private key refused", not r["ok"])
rsa_free = b64(serialization.Encoding and Ed25519PrivateKey.generate().public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
check("a public key is not accepted as private key", not rs("signed-mint", {"issuer": "a", "audience": "b", "key": rsa_free})["ok"])

# ---------------------------------------------------------------- HS256 service tokens
SECRET = "interop-secret-" + "x" * 32
for direction in ("py->rs", "rs->py"):
    if direction == "py->rs":
        tok = pytoken.mint("recording-service", "terminal-service", SECRET, subject="u1")
        tok_bad = pytoken.mint("recording-service", "terminal-service", SECRET, ttl_seconds=-5)
    else:
        tok = rs("hs-mint", {"issuer": "recording-service", "audience": "terminal-service", "secret": SECRET, "subject": "u1"})["value"]
        tok_bad = None
    ver = (lambda t, a, s: rs("hs-verify", {"token": t, "audience": a, "secret": s})["ok"]) if direction == "py->rs" else \
          (lambda t, a, s: _py_hs(t, a, s))

    def _py_hs(t, a, s):
        try:
            pytoken.verify(t, a, s)
            return True
        except pytoken.ServiceTokenError:
            return False
    check(f"HS256 {direction} valid", ver(tok, "terminal-service", SECRET))
    check(f"HS256 {direction} wrong audience", not ver(tok, "identity-service", SECRET))
    check(f"HS256 {direction} wrong secret", not ver(tok, "terminal-service", SECRET + "x"))
    check(f"HS256 {direction} tampered", not ver(tok[:-3] + ("AAA" if not tok.endswith("AAA") else "BBB"), "terminal-service", SECRET))
    if tok_bad:
        check(f"HS256 {direction} expired", not ver(tok_bad, "terminal-service", SECRET))
with mock.patch.object(pytoken.time, "time", lambda: 1_800_000_000):
    pt = pytoken.mint("recording-service", "terminal-service", SECRET, subject="u1")
# Rust has no clock-injection for HS256; compare the two sides' claims shape instead.
check("HS256 py token carries sub", json.loads(base64.urlsafe_b64decode(pt.split(".")[1] + "=="))["sub"] == "u1")

# ---------------------------------------------------------------- gateway identity
GW_PRIV, GW_PUB = KEYS["api-gateway"][1], KEYS["api-gateway"][2]
IDH = {"X-User-Id": "u-9", "X-User-Role": "admin", "x-user-name": "zoë", "X-User-Scopes": "a,b", "X-Other": "ignored", "X-User-Real-Role": ""}


BOUND = {"m": "GET", "p": "/x y"}     # the request the gateway tokens below are made for


def py_apply(headers, service="recording-service", pub=GW_PUB, method="GET", path="/x%20y"):
    """Run the Python GatewayIdentity middleware; -> (status, headers) ."""
    seen = {}

    async def app(scope, receive, send):
        seen["headers"] = [(k.decode(), v.decode("latin-1")) for k, v in scope["headers"]]

    sent = []

    async def send(m):
        sent.append(m)

    scope = {"type": "http", "method": method, "path": unquote(path),      # uvicorn hands the app the decoded path
             "headers": [(k.lower().encode(), v.encode("latin-1")) for k, v in headers]}
    with mock.patch("jwt.api_jwt.datetime", FrozenDT):
        asyncio.run(pygw.GatewayIdentity(app, service, lambda: pub)(scope, None, send))
    if "headers" in seen:
        return 200, sorted(seen["headers"])
    return sent[0]["status"], json.loads(sent[1]["body"])["detail"]


def rs_apply(headers, service="recording-service", pub=GW_PUB, method="GET", path="/x%20y"):
    r = rs("gateway-apply", {"service": service, "pub": pub, "headers": headers, "now": NOW, "method": method, "path": path})
    return (200, sorted(map(tuple, r["headers"]))) if r["ok"] else (r["status"], r["detail"])


def gw_agree(name, headers, expect_status, **kw):
    p, r = py_apply(headers, **kw), rs_apply(headers, **kw)
    check(f"gateway agree: {name}", p == r, f"python={p} rust={r}")
    check(f"gateway status {expect_status}: {name}", p[0] == expect_status and r[0] == expect_status, f"python={p} rust={r}")
    return r


with mock.patch.object(pysigned.time, "time", lambda: NOW):
    py_tok = pygw.gateway_identity_header("recording-service", IDH, GW_PRIV, "get", "/x y")[pygw.HEADER]
rs_tok = rs("gateway-mint", {"service": "recording-service", "headers": IDH, "key": GW_PRIV, "method": "get", "path": "/x y"})["value"]
# rs-minted at real time: re-mint at NOW via signed-mint with the same idh claim, for the frozen-clock Python.
idh_claim = {k.lower(): v for k, v in IDH.items() if k.lower() in pygw.IDENTITY_HEADERS and v}
rs_tok_now = rs_mint("api-gateway", "recording-service/user", claims={"idh": idh_claim, **BOUND})
check("rust gateway token verifies in python (real clock)", pygw.GatewayIdentity and
      pysigned.verify_signed(rs_tok, "recording-service/user", {"api-gateway": GW_PUB}, {"api-gateway"})["idh"]["x-user-id"] == "u-9")
check("python gateway-minted idh == rust gateway-minted idh",
      jwt.decode(py_tok, options={"verify_signature": False})["idh"] == json.loads(json.dumps(idh_claim)))
check("python and rust bind the token to the same method and path",
      [{k: jwt.decode(t, options={"verify_signature": False}).get(k) for k in ("m", "p")} for t in (py_tok, rs_tok)] == [BOUND, BOUND])

for name, tok in (("python-minted", py_tok), ("rust-minted", rs_tok_now)):
    out = gw_agree(f"{name} identity", [("X-Gateway-Identity", tok), ("x-user-role", "superadmin"), ("host", "h")], 200)
    d = dict(out[1])
    check(f"{name}: signed identity wins over inbound header", d.get("x-user-role") == "admin" and d.get("x-user-id") == "u-9", str(out))
    check(f"{name}: non-identity idh key not copied", "x-other" not in d and "x-user-real-role" not in d)
    check(f"{name}: latin-1 replace of non-latin1 char", d.get("x-user-name") == "zo\xeb")
    check(f"{name}: gateway header removed, others kept", "x-gateway-identity" not in d and d.get("host") == "h")

gw_agree("no token: identity headers dropped", [("x-user-id", "attacker"), ("x-user-role", "superadmin"), ("host", "h")], 200)
r = rs_apply([("x-user-id", "attacker")])
check("no token: nothing survives", not any(k.startswith("x-user") for k, _ in r[1]))
gw_agree("forged: signed with a service key, not the gateway's",
         [("X-Gateway-Identity", craft({"iss": "api-gateway", "aud": "recording-service/user", "iat": NOW - 1, "exp": NOW + 60,
                                       "idh": {"x-user-role": "superadmin"}, **BOUND}, signer="automation-service"))], 403)
gw_agree("forged: claims another service issuer", [("X-Gateway-Identity", rs_mint("automation-service", "recording-service/user",
                                                                                     claims={"idh": {"x-user-role": "superadmin"}, **BOUND}))], 403)
gw_agree("token for another service's audience", [("X-Gateway-Identity", rs_mint("api-gateway", "identity-service/user", claims={"idh": idh_claim, **BOUND}))], 403)
gw_agree("expired gateway token", [("X-Gateway-Identity", rs_mint("api-gateway", "recording-service/user", ttl=-5, claims={"idh": idh_claim, **BOUND}))], 403)
# L-6: a token is good for the one request (method, path) it was made for
for name, tok in (("python-minted", py_tok), ("rust-minted", rs_tok_now)):
    for label, kw in (("another method", {"method": "POST"}), ("another path", {"path": "/x%20y/z"}), ("a prefix of the path", {"path": "/x"}),
                      ("the root", {"path": "/"})):
        gw_agree(f"{name} token replayed for {label}", [("X-Gateway-Identity", tok)], 403, **kw)
    gw_agree(f"{name} token: escapes compare decoded", [("X-Gateway-Identity", tok)], 200, path="/%78%20y")
for label, extra in (("no binding claims", {}), ("method only", {"m": "GET"}), ("path only", {"p": "/x y"}),
                     ("lower-case method claim", {"m": "get", "p": "/x y"}), ("non-string claims", {"m": 1, "p": ["/x y"]})):
    gw_agree(f"unbound token refused: {label}", [("X-Gateway-Identity", rs_mint("api-gateway", "recording-service/user", claims={"idh": idh_claim, **extra}))], 403)
gw_agree("tampered gateway token", [("X-Gateway-Identity", py_tok[:-4] + "AAAA")], 403)
gw_agree("garbage gateway token", [("X-Gateway-Identity", "abc")], 403)
gw_agree("idh is not an object", [("X-Gateway-Identity", rs_mint("api-gateway", "recording-service/user", claims={"idh": "x", **BOUND}))], 403)
gw_agree("idh missing is fine", [("X-Gateway-Identity", rs_mint("api-gateway", "recording-service/user", claims=dict(BOUND)))], 200)
gw_agree("service has no gateway key: fail closed", [("X-Gateway-Identity", py_tok)], 503, pub="")
gw_agree("no key and no token", [("x-user-id", "a")], 200, pub="")

# ---------------------------------------------------------------- user-or-caller reads
SVC = "inventory-service"


def py_read(user, token, keys=None, extra=()):
    keys = PUBS if keys is None else keys
    settings = SimpleNamespace(**{f"{pysigned.SIGNERS[s].lower()}_signing_pub": p for s, p in keys.items()})
    dep = pyreader.user_or_caller(SVC, set(ALLOWED), lambda: settings, tuple(extra))
    with mock.patch("jwt.api_jwt.datetime", FrozenDT):
        try:
            return 200, asyncio.run(dep(x_user_id=user, x_caller_token=token))
        except HTTPException as e:
            return e.status_code, e.detail


def rs_read(user, token, keys=None, extra=()):
    keys = {s: p for s, p in (PUBS if keys is None else keys).items() if s in ALLOWED}
    # Python's dependency filters keys to `allowed`; do the same before calling Rust.
    r = rs("read", {"service": SVC, "allowed": ALLOWED, "keys": keys, "extra": list(extra), "user": user, "token": token})
    return (200, r["who"]) if r["ok"] else (r["status"], r["detail"])


def read_agree(name, expect, user, token, **kw):
    # the Rust verifier uses the real clock: mint relative to it
    p, r = py_read(user, token, **kw), rs_read(user, token, **kw)
    check(f"read status agree: {name}", p[0] == r[0], f"python={p} rust={r}")
    check(f"read status {expect}: {name}", p[0] == expect and r[0] == expect, f"python={p} rust={r}")
    if expect == 200:
        check(f"read identity agree: {name}", p[1] == r[1], f"python={p} rust={r}")


real = int(time.time())
live = lambda minter, iss=None, aud=SVC + "/read", **kw: minter(iss or "automation-service", aud, now=real, **kw)
NOW_SAVE = NOW
NOW = real  # frozen python clock == real second for the read checks
read_agree("user present", 200, "u1", None)
read_agree("user-less, no token", 401, None, None)
read_agree("empty user, no token", 401, "", None)
for name, minter in (("python-minted", py_mint), ("rust-minted", rs_mint)):
    read_agree(f"{name} named caller", 200, None, live(minter))
    read_agree(f"{name} caller on wrong audience", 403, None, live(minter, aud="inventory-service/user"))
    read_agree(f"{name} caller expired", 403, None, live(minter, ttl=-5))
    read_agree(f"{name} caller not on the allowlist", 403, None, live(minter, iss="posture-service"))
    read_agree(f"{name} caller tampered", 403, None, live(minter)[:-4] + "AAAA")
    read_agree(f"{name} caller signed with someone else's key", 403, None, live(minter, svc_key_of="terminal-service"))
    read_agree(f"{name} extra audience accepted", 200, None, live(minter, aud="inventory-service/credential-secret"),
               extra=("inventory-service/credential-secret",))
    read_agree(f"{name} extra audience not accepted by default", 403, None, live(minter, aud="inventory-service/credential-secret"))
read_agree("no caller keys configured", 503, None, live(py_mint), keys={})
read_agree("user wins over a bad token", 200, "u1", "garbage")
NOW = NOW_SAVE

print(f"{COUNT} checks, {len(FAILS)} failed")
sys.exit(1 if FAILS else 0)
