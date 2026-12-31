"""Python vs Rust terminal-service, differential run over real HTTP and WebSocket sessions.

Started by run_terminal_parity.sh inside the python image on network stack_seyalrun_net. Every scenario is run
against BOTH sides (own database, own request-recording stub, same throw-away sshd targets); the normalized
results must be equal. Output ends with "checks: n  known-diffs: k  FAILS: n".

A scenario compares, as far as it applies: the HTTP response (status, body, selected headers), what the
WebSocket client saw (handshake, control frames verbatim, markers in the terminal output, close code), the
session's database rows (za_ssh_sessions + za_session_commands) and every outbound call the service made to
identity / inventory / recording (path, query, body, service-token claims, caller-token claims, header names).

A result that contains a TIMEOUT or an exception on both sides is a FAIL (the scenario proved nothing).
Known, deliberate differences are printed as KNOWN-DIFF, masked out of the comparison, and are not failures.
"""

from __future__ import annotations

import asyncio
import hashlib
import copy
import json
import os
import re
import sys
import time
import traceback

sys.path.insert(0, "/app")

import asyncpg  # noqa: E402
import httpx  # noqa: E402
import websockets  # noqa: E402
from libs.servicetoken import mint  # noqa: E402
import os as _os, sys as _sys  # noqa: E401,E402
_sys.path[:0] = [_d for _d in (_os.path.dirname(_os.path.abspath(globals().get("__file__", "/parity/x"))), "/parity") if _d not in _sys.path]
from gwbind import gateway_identity_header  # noqa: E402  (a token is made per request: see gwbind.py)

PFX = os.environ.get("PFX", "sr-terminal")
PRIV = os.environ.get("GATEWAY_TEST_PRIV", "")
SECRET = os.environ.get("SERVICE_JWT_SECRET", "")
DBPW = os.environ.get("DB_PASSWORD", "")
SKIP_RS = bool(os.environ.get("SKIP_RS"))
ONLY = [x for x in os.environ.get("ONLY", "").split(",") if x]
SERVICE = "terminal-service"
IPS = open("/fx/ips.txt").read().split() if os.path.exists("/fx/ips.txt") else []
HOST1, HOST2, HOST3, HOST4 = (f"{PFX}-sshd{i}" for i in (1, 2, 3, 4))
IP1, IP2, IP3, IP4 = (IPS + ["", "", "", ""])[:4]

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TS_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?")


def fx(name: str) -> str:
    try:
        return open(f"/fx/{name}").read()
    except OSError:
        return ""


# --------------------------------------------------------------------------- plumbing
class Side:
    def __init__(self, name: str):
        self.name = name
        self.stub = f"http://{PFX}-stub-{name}:9000"

    def host(self, kind: str = "a") -> str:
        return f"{PFX}-{self.name}-{kind}:8103"

    def url(self, path: str, kind: str = "a") -> str:
        return f"http://{self.host(kind)}{path}"

    def wsurl(self, path: str, kind: str = "a") -> str:
        return f"ws://{self.host(kind)}{path}"

    async def db(self):
        return await asyncpg.connect(f"postgresql://seyalrun:{DBPW}@postgres:5432/sr_terminal_{self.name}")

    async def sql(self, q: str, *args):
        c = await self.db()
        try:
            return await c.fetch(q, *args)
        finally:
            await c.close()

    # stub control
    async def stub_reset(self):
        async with httpx.AsyncClient() as c:
            await c.post(self.stub + "/__reset", json={})

    async def stub_cfg(self, **patch):
        async with httpx.AsyncClient() as c:
            await c.post(self.stub + "/__cfg", json=patch)

    async def stub_log(self) -> list[dict]:
        async with httpx.AsyncClient() as c:
            return (await c.get(self.stub + "/__log")).json()


def identity(user: str | None, role: str = "user", name: str | None = None, **extra) -> dict[str, str]:
    """Gateway-signed identity headers (what api-gateway sends), or {} for no identity."""
    if user is None:
        return {}
    h = {"X-User-Id": user, "X-User-Role": role, "X-User-Name": name if name is not None else f"name-{user}"}
    h.update({k.replace("_", "-"): v for k, v in extra.items()})
    return gateway_identity_header(SERVICE, h, PRIV)


def svc_token(valid: bool = True, aud: str = SERVICE) -> dict[str, str]:
    return {"X-Service-Token": mint("api-gateway", aud, SECRET if valid else "wrong-secret-wrong-secret-wrong-secret")}


def headers(user: str | None = "u1", role: str = "user", token=True, **extra) -> dict[str, str]:
    h = {}
    if token:
        h.update(svc_token())
    h.update(identity(user, role, **extra))
    return h


KEEP_HDRS = ("content-type", "content-disposition", "content-length", "allow", "location")


async def rest(side: Side, method: str, path: str, *, kind="a", hdrs=None, json_body=None, content=None, params=None,
               files=None, data=None, timeout=40.0):
    async with httpx.AsyncClient(timeout=timeout) as c:
        r = await c.request(method, side.url(path, kind), headers=hdrs or {}, json=json_body, content=content,
                            params=params, files=files, data=data)
    try:
        body = r.json()
    except Exception:
        body = r.text
    keep = {k: v.replace(side.host(kind), "<host>") for k, v in r.headers.items() if k.lower() in KEEP_HDRS}
    return {"status": r.status_code, "body": body, "headers": keep}


async def ws_session(side: Side, path: str, *, kind="a", hdrs=None, script=None, timeout=25.0):
    """Open a WebSocket, run `script(ws, frames)`, return what the client saw.

    Result: {"refused": http status} when the handshake was rejected, else
    {"accepted": True, "frames": [...], "close": [code, reason] | marker, "script": script result}."""
    out: dict = {}
    try:
        import gwbind
        async with websockets.connect(side.wsurl(path, kind), additional_headers=gwbind.bound(hdrs or {}, "GET", path), open_timeout=30,
                                      close_timeout=3, max_size=None, ping_interval=None) as ws:
            out["accepted"] = True
            frames = []
            out["frames"] = frames
            if script is not None:
                try:
                    out["script"] = await asyncio.wait_for(script(ws, frames), timeout)
                except asyncio.TimeoutError:
                    out["script"] = "TIMEOUT"
                except websockets.ConnectionClosed as e:
                    rc = e.rcvd
                    out["script"] = "CLOSED"
                    out["close"] = (rc.code, rc.reason) if rc else "NO-CLOSE-FRAME"
            if "close" in out:
                return out
            if out.get("script") == "LEAVE":      # the client hangs up
                out["close"] = "CLIENT-LEFT"
                return out
            try:
                while True:
                    m = await asyncio.wait_for(ws.recv(), 8)
                    frames.append(m if isinstance(m, str) else ("bytes", len(m)))
            except asyncio.TimeoutError:
                out["close"] = "STILL OPEN"
            except websockets.ConnectionClosed as e:
                rc = e.rcvd
                out["close"] = (rc.code, rc.reason) if rc else "NO-CLOSE-FRAME"
    except websockets.InvalidStatus as e:
        out["refused"] = e.response.status_code
    except websockets.InvalidHandshake as e:
        out["refused"] = type(e).__name__
    except (OSError, asyncio.TimeoutError) as e:
        out["refused"] = f"{type(e).__name__}"
    return out


class T:
    """A terminal (or spectator) socket as a test script drives it."""

    def __init__(self, ws, frames):
        self.ws, self.frames, self.mark_at = ws, frames, 0

    async def send(self, obj):
        await self.ws.send(obj if isinstance(obj, (str, bytes)) else json.dumps(obj))

    async def inp(self, data: str):
        await self.send({"type": "input", "data": data})

    def out(self) -> str:
        return output_of(self.frames[self.mark_at:])

    def mark(self):
        self.mark_at = len(self.frames)

    async def recv(self, timeout: float):
        m = await asyncio.wait_for(self.ws.recv(), timeout)
        self.frames.append(m if isinstance(m, str) else ("bytes", len(m)))
        return m

    async def until(self, pred, timeout=12.0):
        end = time.monotonic() + timeout
        while not pred():
            left = end - time.monotonic()
            if left <= 0:
                raise asyncio.TimeoutError()
            await self.recv(left)

    async def until_out(self, text: str, timeout=12.0):
        await self.until(lambda: text in self.out(), timeout)

    async def until_type(self, typ: str, timeout=12.0):
        def seen():
            for f in self.frames[self.mark_at:]:
                try:
                    if isinstance(f, str) and json.loads(f).get("type") == typ:
                        return True
                except Exception:
                    pass
            return False
        await self.until(seen, timeout)

    async def prompt(self, timeout=15.0):
        # busybox ash asks for the cursor position (ESC[6n) after each prompt
        await self.until(lambda: re.search(r"[$#] (\x1b\[6n)?$", self.out()) is not None, timeout)

    async def run(self, cmd: str, expect: str, timeout=12.0):
        """Type a command line, wait for `expect` in the output that follows."""
        self.mark()
        await self.inp(cmd + "\r")
        await self.until_out(expect, timeout)

    async def quiet(self, seconds: float):
        """Collect whatever arrives for a while."""
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            try:
                await self.recv(left)
            except asyncio.TimeoutError:
                return


def output_of(frames) -> str:
    out = ""
    for f in frames:
        if isinstance(f, str):
            try:
                j = json.loads(f)
            except Exception:
                continue
            if isinstance(j, dict) and j.get("type") == "output":
                out += str(j.get("data", ""))
    return out


MARKERS = ("MARK_42", "SPEC_8", "blocked by policy", "blocked by default policy", "blocked by user decision",
           "ZMODEM transfer blocked", "of inactivity", "has taken control", "released control",
           "control released", "access to this host has ended", "Your access to this host ends at")


def wsum(o: dict, markers=MARKERS) -> dict:
    """What the client saw, in a form two implementations can be held to: control frames verbatim (raw text),
    terminal output reduced to markers (chunk boundaries and shell timing are not part of the contract)."""
    if "refused" in o:
        return {"refused": o["refused"]}
    ctrl, outp, shape_ok = [], "", True
    for f in o.get("frames", []):
        if not isinstance(f, str):
            ctrl.append(list(f))
            continue
        try:
            j = json.loads(f)
        except Exception:
            ctrl.append({"RAW": f})
            continue
        if isinstance(j, dict) and j.get("type") == "output":
            outp += str(j.get("data", ""))
            # json.dumps defaults: ", " / ": " separators, ASCII only, this key order
            shape_ok = shape_ok and f.startswith('{"type": "output", "data": "') and f.isascii() and set(j) == {"type", "data"}
        else:
            ctrl.append(f)
    m = re.search(r"ends at (\d\d:\d\d) UTC \(in (\d+) min\)", outp)
    return {"accepted": True, "control": ctrl, "out": {k: (k in outp) for k in markers}, "output_frame_shape": shape_ok,
            "warn_min": m.group(2) if m else None,
            "close": o.get("close"), "script": o.get("script")}


# --------------------------------------------------------------------------- normalization
class Norm:
    """Replace uuids / timestamps by stable placeholders, in order of appearance. A timestamp keeps its SHAPE
    (fraction digits, zone suffix) so "…Z" vs "…+00:00" still shows."""

    def __init__(self):
        self.ids: dict[str, str] = {}

    def s(self, text: str) -> str:
        def rep(m):
            return self.ids.setdefault(m.group(0), f"<uuid{len(self.ids)}>")

        def ts(m):
            frac = f".{len(m.group(1)) - 1}" if m.group(1) else ""
            return f"<ts{frac}{m.group(2) or ''}>"

        # each side talks to its own stub: its name shows up in upstream error texts
        text = re.sub(re.escape(PFX) + r"-stub-(py|rs)", f"{PFX}-stub", text)
        return TS_RE.sub(ts, UUID_RE.sub(rep, text))

    def v(self, x):
        if isinstance(x, str):
            return self.s(x)
        if isinstance(x, (list, tuple)):
            return [self.v(i) for i in x]
        if isinstance(x, dict):
            return {self.s(str(k)): self.v(v) for k, v in x.items()}
        if isinstance(x, bytes):
            return self.s(x.decode("latin-1"))
        return x


# --------------------------------------------------------------------------- check registry
RESULTS = {"checks": 0, "fails": 0}
KNOWN: list[str] = []
SIDES: list[Side] = []


def known_diff(msg: str):
    if msg not in KNOWN:
        KNOWN.append(msg)
        print(f"KNOWN-DIFF: {msg}")


def _selected(name: str) -> bool:
    return not ONLY or any(name.startswith(o) for o in ONLY)


async def check(name: str, fn, *, expect=None, seq=False, mask=None, allow_timeout=False):
    """Run `fn(side)` on both sides and compare the normalized results (as JSON text, so 1 and 1.0 differ).

    seq: run the sides one after the other (scenarios that write to the shared sshd targets).
    mask: fn(result) -> result, applied to both sides before comparing (for a documented known difference)."""
    if not _selected(name):
        return None

    async def one(s):
        try:
            r = await fn(s)
        except Exception:
            r = {"EXC": " | ".join(traceback.format_exc(limit=4).strip().splitlines()[-3:])}
        r = json.loads(json.dumps(Norm().v(r), default=repr, sort_keys=True))
        return mask(r) if mask else r

    if seq:
        results = [await one(s) for s in SIDES]
    else:
        results = list(await asyncio.gather(*(one(s) for s in SIDES)))
    texts = [json.dumps(r, sort_keys=True) for r in results]
    RESULTS["checks"] += 1
    same = all(t == texts[0] for t in texts[1:])
    broken = [t for t in texts if '"EXC"' in t or (not allow_timeout and '"TIMEOUT"' in t)]
    if same and not broken and expect is not None:
        try:
            good = bool(expect(results[0]))
        except Exception:
            good = False
        if not good:
            print(f"FAIL {name}: both sides alike, but not what the scenario is meant to show")
            print("   ", texts[0][:3000])
            RESULTS["fails"] += 1
            return results[0]
    if same and not broken:
        print(f"ok   {name}")
    else:
        RESULTS["fails"] += 1
        print(f"FAIL {name}" + ("" if not same else "  (timeout/exception inside the scenario)"))
        if same:
            print("   ", texts[0][:3000])
        else:
            for s, r in zip(SIDES, results):
                for line in _difflines(results[0], r) if s is not SIDES[0] else []:
                    print("    " + line)
            if len(texts) > 1 and len(texts[0]) < 1500:
                for s, t in zip(SIDES, texts):
                    print(f"   [{s.name}] {t}")
    return results[0]


def _difflines(a, b, path="") -> list[str]:
    """Leaf-level differences between two JSON values (py vs rs)."""
    out: list[str] = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append(f"{path}.{k}: py <absent> | rs {json.dumps(b[k])[:400]}")
            elif k not in b:
                out.append(f"{path}.{k}: py {json.dumps(a[k])[:400]} | rs <absent>")
            else:
                out += _difflines(a[k], b[k], f"{path}.{k}")
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            out += _difflines(x, y, f"{path}[{i}]")
    elif isinstance(a, list) and isinstance(b, list):
        def brief(x):
            if isinstance(x, dict) and "path" in x:
                return x["path"].rsplit("/", 1)[-1] + ":" + str((x.get("body") or {}).get("action", "") if isinstance(x.get("body"), dict) else "")
            return json.dumps(x, sort_keys=True)[:80]
        out.append(f"{path}: lengths py {len(a)} | rs {len(b)}")
        out.append(f"{path}: py {[brief(x) for x in a]}")
        out.append(f"{path}: rs {[brief(x) for x in b]}")
    elif json.dumps(a, sort_keys=True) != json.dumps(b, sort_keys=True):
        out.append(f"{path}: py {json.dumps(a, sort_keys=True)[:700]} | rs {json.dumps(b, sort_keys=True)[:700]}")
    return out[:40]


# --------------------------------------------------------------------------- fixtures (what the stub answers)
ALL_HOSTS = ["h1", "h2", "h3", "h4", "hip", "hdead", "hport", "hz", "hz2", "hzself", "hzbad", "hznocred", "hzfail",
             "hzuntrusted", "hnoip", "hznull", "hzword"]
ALL_CREDS = ["c-alice", "c-alice-bad", "c-bob-ed", "c-bob-rsa", "c-bob-pem", "c-carol", "c-carol-pem", "c-carol-nopp", "c-mallory",
             "c-badkey", "c-odd", "c-nouser", "c-missing"]


def base_cfg() -> dict:
    hosts = {
        "h1": {"id": "h1", "name": "Web One", "ip": HOST1, "port": 22, "zone_id": None, "os": "linux"},
        "h2": {"id": "h2", "name": "app two", "ip": HOST2, "port": 22},
        "h3": {"id": "h3", "name": "changed-key", "ip": HOST3, "port": 22},
        "h4": {"id": "h4", "name": "rsa-only", "ip": HOST4, "port": 22},
        "hip": {"id": "hip", "name": "by-ip", "ip": IP1, "port": None},
        "hdead": {"id": "hdead", "name": "", "ip": f"{PFX}-nohost", "port": 22},
        "hport": {"id": "hport", "name": "refused", "ip": HOST1, "port": "2222"},
        "hz": {"id": "hz", "name": "zoned", "ip": HOST1, "port": 22, "zone_id": "z1"},
        "hz2": {"id": "hz2", "name": "zoned twice", "ip": HOST1, "port": 22, "zone_id": "z2"},
        "hzself": {"id": "hzself", "name": "zoned self", "ip": HOST1, "port": 22, "zone_id": "zself"},
        "hzbad": {"id": "hzbad", "name": "zoned bad", "ip": HOST1, "port": 22, "zone_id": "zbad"},
        "hznocred": {"id": "hznocred", "name": "zoned nocred", "ip": HOST1, "port": 22, "zone_id": "znocred"},
        "hzfail": {"id": "hzfail", "name": "zone lookup fails", "ip": HOST1, "port": 22, "zone_id": "zfail"},
        "hzuntrusted": {"id": "hzuntrusted", "name": "hop with a changed key", "ip": HOST1, "port": 22, "zone_id": "zuntrusted"},
        "hnoip": {"id": "hnoip", "name": "no address"},
        "hznull": {"id": "hznull", "name": "hop port null", "ip": HOST1, "port": 22, "zone_id": "znullport"},
        "hzword": {"id": "hzword", "name": "hop port word", "ip": HOST1, "port": 22, "zone_id": "zwordport"},
    }
    pw = lambda u, p: {"username": u, "secret_type": "password", "secret": {"password": p}}  # noqa: E731
    key = lambda u, f, **kw: {"username": u, "secret_type": "ssh_key", "secret": {"private_key": fx(f), **kw}}  # noqa: E731
    cred_secret = {
        "c-alice": pw("alice", "alicepw"),
        "c-alice-bad": pw("alice", "not-the-password"),
        "c-bob-ed": key("bob", "bob_ed25519"),
        "c-bob-rsa": key("bob", "bob_rsa"),
        "c-bob-pem": key("bob", "bob_rsa_pem"),
        "c-carol": key("carol", "carol_ed25519", passphrase="hunter2"),
        "c-carol-nopp": key("carol", "carol_ed25519"),
        "c-carol-pem": key("carol", "carol_rsa_pem", passphrase="hunter2"),
        "c-mallory": key("bob", "mallory_ed25519"),
        "c-badkey": {"username": "bob", "secret_type": "ssh_key", "secret": {"private_key": "this is not a key"}},
        "c-odd": {"username": "alice", "secret_type": "token", "secret": {"token": "x"}},
        "c-nouser": {"secret_type": "password", "secret": {"password": "alicepw"}},
    }
    cred_meta = {
        "c-alice": {"id": "c-alice", "username": "alice", "name": "Alice login", "is_default": True, "is_sudo": 0},
        "c-bob-ed": {"id": "c-bob-ed", "username": "bob", "name": "", "is_default": None},
        "c-carol": {"id": "c-carol", "name": "no username here", "is_sudo": "yes"},
        "c-odd": {"__status": 500},
    }
    zones = {
        "z1": {"chain": [{"host": HOST2, "port": 22, "credential_id": "c-bob-ed", "zone_name": "dmz"}]},
        "z2": {"chain": [{"host": HOST2, "port": 22, "credential_id": "c-alice", "zone_name": "outer"},
                         {"host": HOST4, "credential_id": "c-bob-rsa", "zone_name": "inner"}]},
        "znullport": {"chain": [{"host": HOST2, "port": None, "credential_id": "c-bob-ed", "zone_name": "nullport"}]},
        "zwordport": {"chain": [{"host": HOST2, "port": "ssh", "credential_id": "c-bob-ed"}]},
        "zself": {"chain": [{"host": f"  {HOST1.upper()} ", "port": None, "credential_id": "c-alice-bad", "zone_name": "self"}]},
        "zbad": {"chain": [{"host": HOST2, "port": 22, "credential_id": "c-alice-bad", "zone_name": "badzone"}]},
        "znocred": {"chain": [{"host": HOST2, "username": "alice"}]},
        "zfail": {"__status": 500},
        "zuntrusted": {"chain": [{"host": HOST3, "port": 22, "credential_id": "c-alice", "zone_name": "changed"}]},
    }
    return {
        "host_ids": {"u1": list(ALL_HOSTS), "u2": ["h1"], "kiosk": ["h1", "h2"]},
        "resolve": {"*": {"actions": [], "credential_ids": list(ALL_CREDS), "credential_id": "c-alice"}},
        "acl": {"allowed": True, "matched_rule": None},
        "filters": {},
        "hosts": hosts,
        "cred_meta": cred_meta,
        "cred_secret": cred_secret,
        "zones": zones,
        "audit_status": 200,
        "audit_delay": 0.0,
        "recording_status": 200,
        "force": {},
        "delay": {},
        "users": {},
    }


async def setup(side: Side, **over):
    await side.stub_reset()
    cfg = base_cfg()
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict) and not v.pop("__replace", False):
            cfg[k].update(v)
        else:
            cfg[k] = v
    await side.stub_cfg(**cfg)


def _num(x):
    return f"<{type(x).__name__}>"


async def slog(side: Side, settle=0.7, ordered=True, drop=()) -> list:
    """The outbound calls the service made since the last setup(), normalized."""
    await asyncio.sleep(settle)
    out = []
    for e in await side.stub_log():
        e = dict(e)
        e.pop("t", None)
        if any(e["path"].endswith(d) for d in drop):
            continue
        b = e.get("body")
        if e["path"].endswith("/internal/recordings") and isinstance(b, dict):
            b = dict(b)
            fr = b.get("frames") or []
            b["frames"] = {
                "some": len(fr) > 0, "at_cap_50": len(fr) == 50,
                "shape": all(isinstance(f, dict) and list(f) == ["t", "d"] and isinstance(f["t"], float)
                             and round(f["t"], 3) == f["t"] and isinstance(f["d"], str) for f in fr),
                "has_MARK_42": "MARK_42" in "".join(str(f.get("d")) for f in fr if isinstance(f, dict)),
            }
            b["duration_seconds"] = _num(b.get("duration_seconds"))
            e["body"] = b
        if e["path"].endswith("/internal/audit") and isinstance(b, dict):
            b = copy.deepcopy(b)
            d = b.get("details")
            if isinstance(d, dict):
                if "duration_seconds" in d:
                    d["duration_seconds"] = _num(d["duration_seconds"])
                if "recorded_frames" in d:
                    rf = d["recorded_frames"]
                    d["recorded_frames"] = f"<{type(rf).__name__} {'0' if rf == 0 else ('50' if rf == 50 else 'some')}>"
            e["body"] = b
        out.append(e)
    if not ordered:
        out.sort(key=lambda x: json.dumps(x, sort_keys=True))
    # the recording upload is fire-and-forget on both sides: where it lands among the other calls is a race
    out.sort(key=lambda x: x["path"].endswith("/internal/recordings"))
    return out


SESSION_COLS = ("user_id", "username", "host_id", "host_name", "credential_id", "gateway_id", "status", "client_ip",
                "error_message", "elevation_used", "reviewed_by")


async def dbsnap(side: Side, sid: str) -> dict:
    rows = await side.sql("select * from za_ssh_sessions where id=$1", sid)
    if not rows:
        return {"row": None}
    r = rows[0]
    cmds = await side.sql("select command_text, matched_filter_id, action from za_session_commands "
                          "where session_id=$1 order by command_text, action", sid)   # rows are written by background
    # tasks on both sides: which insert lands first is a race, so they are compared as a set (the order the
    # /commands endpoint returns is checked with explicit timestamps in rest_sessions)
    return {"row": {**{c: r[c] for c in SESSION_COLS}, "started": r["started_at"] is not None,
                    "ended": r["ended_at"] is not None, "reviewed": r["reviewed_at"] is not None},
            "commands": [[c["command_text"], c["matched_filter_id"], c["action"]] for c in cmds]}


async def mk(side: Side, host="h1", cred="c-alice", *, user="u1", role="user", kind="a", **extra) -> str:
    body = {"host_id": host}
    if cred is not None:
        body["credential_id"] = cred
    r = await rest(side, "POST", "/api/v1/ssh/sessions", kind=kind, hdrs=headers(user, role, **extra), json_body=body)
    if r["status"] != 201:
        raise RuntimeError(f"session create failed: {r['status']} {r['body']}")
    return r["body"]["id"]


async def term(side: Side, *, host="h1", cred="c-alice", user="u1", role="user", kind="a", script=None, q="",
               timeout=25.0, pre=None, ordered=True, settle=0.7, ws_user=None, cfg=None, drop=()):
    """Create a session, open its terminal socket, run `script`; return what was seen, the rows and the calls."""
    await setup(side, **(cfg or {}))
    sid = await mk(side, host, cred, user=user, role=role, kind=kind)
    if pre is not None:
        await pre(side, sid)
    o = await ws_session(side, f"/ws/ssh/{sid}{q}", kind=kind, hdrs=headers(ws_user or user, role), script=script,
                         timeout=timeout)
    log = await slog(side, settle, ordered, drop)
    # The policy is re-read on a timer, so on a loaded machine a slower side reads it once more (either side, at
    # random). Keep the first read; the refresh itself has its own case, which looks at the raw log.
    first = next((i for i, e in enumerate(log) if e["path"].endswith("/command-filters")), len(log))
    log = [e for i, e in enumerate(log) if i <= first or not e["path"].endswith("/command-filters")]
    return {"ws": wsum(o), "db": await dbsnap(side, sid), "log": log}


def script(fn):
    """Wrap `async fn(t: T)` as a ws_session script."""
    async def run(ws, frames):
        return await fn(T(ws, frames))
    return run


@script
async def s_basic(t: T):
    await t.prompt()
    await t.run("echo MARK_$((6*7))", "MARK_42")
    await t.inp("exit\r")
    return "done"


class Live:
    """A terminal session kept open while the scenario does other things (SFTP, spectators, REST).

    On the "b" instance: the "a" instance closes a session that is silent for 5 s, and everything that rides a
    live session (SFTP, supervision, terminate events) lives in the process that holds its socket."""

    def __init__(self, side: Side, sid: str, user="u1", role="user", kind="b", timeout=150.0):
        self.side, self.sid, self.user, self.kind = side, sid, user, kind
        self.ready, self.finish = asyncio.Event(), asyncio.Event()
        self.t: T | None = None
        self.result = None
        self.task = asyncio.create_task(ws_session(side, f"/ws/ssh/{sid}", kind=kind, hdrs=headers(user, role),
                                                   script=self._script, timeout=timeout))

    async def _script(self, ws, frames):
        self.t = T(ws, frames)
        await self.t.prompt()
        self.ready.set()
        await self.finish.wait()
        return self.result

    async def up(self):
        w = asyncio.create_task(self.ready.wait())
        await asyncio.wait([w, self.task], timeout=40, return_when=asyncio.FIRST_COMPLETED)
        w.cancel()
        if not self.ready.is_set():
            self.finish.set()
            raise RuntimeError(f"live session did not reach a prompt: {wsum(await self.task) if self.task.done() else 'no result'}")
        return self

    async def end(self, how="exit") -> dict:
        """how: "exit" types exit; "leave" hangs up; "wait" only waits for the server to close."""
        try:
            if how == "exit":
                await self.t.inp("\x15exit\r")
            elif how == "leave":
                self.result = "LEAVE"
        except Exception:
            pass
        self.finish.set()
        return wsum(await self.task)


# =========================================================================== scenarios
async def http_matrix():
    """Auth, routing and validation: one request per check, status + body + headers."""
    sid_none = "00000000-0000-0000-0000-000000000000"
    token_routes = [
        ("GET", "/api/v1/ssh/hosts"), ("GET", "/api/v1/ssh/credentials?host_id=h1"), ("POST", "/api/v1/ssh/sessions"),
        ("GET", "/api/v1/ssh/sessions"), ("GET", f"/api/v1/ssh/sessions/{sid_none}"),
        ("GET", f"/api/v1/ssh/sessions/{sid_none}/commands"), ("DELETE", f"/api/v1/ssh/sessions/{sid_none}"),
        ("POST", "/api/v1/internal/ssh/sessions/terminate-by-user?target_user_id=nobody"),
        ("GET", f"/api/v1/internal/sessions/{sid_none}"), ("GET", f"/api/v1/sftp/{sid_none}/list"),
        ("GET", f"/api/v1/sftp/{sid_none}/download?path=/tmp/x"), ("POST", f"/api/v1/sftp/{sid_none}/upload"),
        ("POST", f"/api/v1/sftp/{sid_none}/mkdir"), ("POST", f"/api/v1/sftp/{sid_none}/rename"),
        ("DELETE", f"/api/v1/sftp/{sid_none}/rm?path=/tmp/x"), ("GET", "/api/v1/internal/plugins"),
    ]
    for s in SIDES:
        await setup(s)
    variants = {
        "no token": lambda: identity("u1"),
        "bad token": lambda: {**svc_token(valid=False), **identity("u1")},
        "token for another service": lambda: {**svc_token(aud="inventory-service"), **identity("u1")},
        "garbage token": lambda: {"X-Service-Token": "abc.def", **identity("u1")},
        "no user": lambda: svc_token(),
        "unsigned user headers": lambda: {**svc_token(), "X-User-Id": "u1", "X-User-Role": "superadmin"},
        "tampered gateway identity": lambda: {**svc_token(), "X-Gateway-Identity": identity("u1")["X-Gateway-Identity"][:-6] + "AAAAAA"},
        "gateway identity for another service": lambda: {**svc_token(), **gateway_identity_header("inventory-service", {"X-User-Id": "u1"}, PRIV)},
        "valid, empty/absent body": lambda: headers("u1"),
    }
    for m, p in token_routes:
        for vn, hv in variants.items():
            async def one(s, m=m, p=p, hv=hv):
                r = await rest(s, m, p, hdrs=hv())
                if isinstance(r["body"], list):      # each side's own history of rows; listing is compared in rest_sessions
                    r["body"] = "<list>"
                    r["headers"].pop("content-length", None)
                return r
            await check(f"http {m} {p.split('?')[0].replace(sid_none, '{id}')} [{vn}]", one)
    H = headers
    table = [
        ("health", "GET", "/health", {}),
        ("health strict instance", "GET", "/health", {"kind": "b"}),
        ("404", "GET", "/api/v1/nope", {}),
        ("404 root", "GET", "/", {}),
        ("404 with token", "GET", "/api/v1/ssh/nope", {"hdrs": H()}),
        ("405 POST /health", "POST", "/health", {}),
        ("405 HEAD /health", "HEAD", "/health", {}),
        ("405 PUT sessions", "PUT", "/api/v1/ssh/sessions", {"hdrs": H()}),
        ("405 PATCH session", "PATCH", f"/api/v1/ssh/sessions/{sid_none}", {"hdrs": H()}),
        ("405 GET terminate-by-user", "GET", "/api/v1/internal/ssh/sessions/terminate-by-user", {"hdrs": H()}),
        ("405 GET upload", "GET", f"/api/v1/sftp/{sid_none}/upload", {"hdrs": H()}),
        ("405 OPTIONS", "OPTIONS", "/api/v1/ssh/hosts", {}),
        ("slash redirect /health/", "GET", "/health/", {}),
        ("slash redirect sessions/", "GET", "/api/v1/ssh/sessions/?status_filter=x", {"hdrs": H()}),
        ("slash redirect POST", "POST", "/api/v1/ssh/sessions/", {"hdrs": H(), "json_body": {"host_id": "h1"}}),
        ("percent-encoded path", "GET", "/api/v1/ssh/sessions/a%2Fb", {"hdrs": H()}),
        ("plugins", "GET", "/api/v1/internal/plugins", {"hdrs": svc_token()}),
        ("404 unknown path next to the docs", "GET", "/api/v1/docs-nope", {}),
        # 422s
        ("422 create {}", "POST", "/api/v1/ssh/sessions", {"hdrs": H(), "json_body": {}}),
        ("422 create []", "POST", "/api/v1/ssh/sessions", {"hdrs": H(), "json_body": []}),
        ("422 create host_id int", "POST", "/api/v1/ssh/sessions", {"hdrs": H(), "json_body": {"host_id": 5}}),
        ("422 create credential_id list", "POST", "/api/v1/ssh/sessions", {"hdrs": H(), "json_body": {"host_id": "h1", "credential_id": []}}),
        ("422 create bad json", "POST", "/api/v1/ssh/sessions", {"hdrs": {**H(), "content-type": "application/json"}, "content": b'{"host_id": '}),
        ("422 create text body", "POST", "/api/v1/ssh/sessions", {"hdrs": {**H(), "content-type": "text/plain"}, "content": b'{"host_id": "h1"}'}),
        ("422 create no user + bad body", "POST", "/api/v1/ssh/sessions", {"hdrs": svc_token(), "json_body": {}}),
        ("422 credentials no host_id", "GET", "/api/v1/ssh/credentials", {"hdrs": H()}),
        ("422 terminate-by-user no target", "POST", "/api/v1/internal/ssh/sessions/terminate-by-user", {"hdrs": svc_token()}),
        ("422 sftp download no path", "GET", f"/api/v1/sftp/{sid_none}/download", {"hdrs": H()}),
        ("422 sftp rm no path", "DELETE", f"/api/v1/sftp/{sid_none}/rm", {"hdrs": H()}),
        ("422 sftp rm is_dir", "DELETE", f"/api/v1/sftp/{sid_none}/rm?path=/tmp/x&is_dir=maybe", {"hdrs": H()}),
        ("422 sftp mkdir {}", "POST", f"/api/v1/sftp/{sid_none}/mkdir", {"hdrs": H(), "json_body": {}}),
        ("422 sftp mkdir path int", "POST", f"/api/v1/sftp/{sid_none}/mkdir", {"hdrs": H(), "json_body": {"path": 1}}),
        ("422 sftp rename no new_path", "POST", f"/api/v1/sftp/{sid_none}/rename", {"hdrs": H(), "json_body": {"path": "/tmp/a"}}),
        ("422 sftp upload no file", "POST", f"/api/v1/sftp/{sid_none}/upload", {"hdrs": H(), "data": {"path": "/tmp"}}),
        ("422 sftp upload no path", "POST", f"/api/v1/sftp/{sid_none}/upload", {"hdrs": H(), "files": {"file": ("a.txt", b"x")}}),
        ("422 sftp upload json", "POST", f"/api/v1/sftp/{sid_none}/upload", {"hdrs": H(), "json_body": {"path": "/tmp"}}),
        ("404 sftp list unknown session", "GET", f"/api/v1/sftp/{sid_none}/list", {"hdrs": H()}),
        ("404 sftp upload unknown session", "POST", f"/api/v1/sftp/{sid_none}/upload",
         {"hdrs": H(), "data": {"path": "/tmp"}, "files": {"file": ("a.txt", b"x")}}),
        ("404 sftp mkdir unknown session", "POST", f"/api/v1/sftp/{sid_none}/mkdir", {"hdrs": H(), "json_body": {"path": "/tmp/a"}}),
        ("404 sftp rename unknown session", "POST", f"/api/v1/sftp/{sid_none}/rename",
         {"hdrs": H(), "json_body": {"path": "/tmp/a", "new_path": "/tmp/b"}}),
        ("404 sftp rm unknown session", "DELETE", f"/api/v1/sftp/{sid_none}/rm?path=/tmp/a&is_dir=true", {"hdrs": H()}),
        ("404 get session", "GET", f"/api/v1/ssh/sessions/{sid_none}", {"hdrs": H()}),
        ("404 commands", "GET", f"/api/v1/ssh/sessions/{sid_none}/commands", {"hdrs": H()}),
        ("404 delete", "DELETE", f"/api/v1/ssh/sessions/{sid_none}", {"hdrs": H()}),
        ("404 internal session", "GET", f"/api/v1/internal/sessions/{sid_none}", {"hdrs": svc_token()}),
        ("terminate-by-user nobody", "POST", "/api/v1/internal/ssh/sessions/terminate-by-user?target_user_id=nobody", {"hdrs": svc_token()}),
    ]
    for name, m, p, kw in table:
        await check(f"http {name}", lambda s, m=m, p=p, kw=kw: rest(s, m, p, **kw))

    async def metrics(s):
        r = await rest(s, "GET", "/metrics")
        b = r["body"]
        r["body"] = {k: type(v).__name__ for k, v in b.items()} if isinstance(b, dict) else b
        r["headers"].pop("content-length", None)
        return r
    await check("http metrics (keys and types)", metrics, expect=lambda r: r["status"] == 200)
    # FastAPI's generated docs (frozen copies in the Rust crate's src/docs/): byte for byte, no credentials,
    # HEAD as well (plain Starlette routes). A refreshed Python schema without a refreshed copy fails here.
    for p in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"):
        for m in ("GET", "HEAD"):
            async def docs(s, p=p, m=m):
                async with httpx.AsyncClient(timeout=40) as c:
                    r = await c.request(m, s.url(p, "a"))
                return {"status": r.status_code, "content-type": r.headers.get("content-type"),
                        "content-length": r.headers.get("content-length"), "bytes": len(r.content),
                        "sha256": hashlib.sha256(r.content).hexdigest()}
            await check(f"http docs {m} {p}", docs, expect=lambda r: r["status"] == 200)


async def rest_sessions():
    async def with_log(s, m, p, *, cfg=None, sid_key=True, **kw):
        await setup(s, **(cfg or {}))
        r = await rest(s, m, p, **kw)
        out = {"resp": r, "log": await slog(s, 0.2)}
        if sid_key and isinstance(r["body"], dict) and "id" in r["body"]:
            out["db"] = await dbsnap(s, r["body"]["id"])
        return out

    # ---- /ssh/hosts
    host_cases = {
        "no grants": {"host_ids": {"__replace": True}},
        "all hosts, sorted, counts": {},
        "identity down": {"force": {"/api/v1/internal/authz/host-ids": 503}},
        "resolve fails for all": {"resolve": {"__replace": True, "*": {"__status": 500}}},
        "ssh not among actions": {"resolve": {"__replace": True, "*": {"actions": ["sftp"], "credential_ids": ["c-alice"]}}},
        "ssh among actions": {"resolve": {"__replace": True, "*": {"actions": ["sftp", "ssh"], "credential_id": "c-alice"}}},
        "no login and no manual": {"resolve": {"__replace": True, "*": {"actions": ["ssh"], "credential_ids": []}}},
        "manual only": {"resolve": {"__replace": True, "*": {"actions": ["ssh", "manual_account"], "credential_ids": None}}},
        "mixed per host": {"host_ids": {"u1": ["h2", "h1", "gone", "h3", "hdead"]},
                           "resolve": {"__replace": True, "u1|h1": {"actions": [], "credential_ids": ["a", "b", "c"]},
                                       "u1|h2": {"actions": ["manual_account"], "credential_ids": []},
                                       "u1|h3": {"__status": 404},
                                       "u1|hdead": {"actions": [], "credential_id": "c-alice"},
                                       "u1|gone": {"actions": [], "credential_id": "c-alice"}}},
        "inventory down": {"force": {"/api/v1/hosts/": 500}},
        "host-ids not a list of strings": {"host_ids": {"u1": ["h1", 7, None]}},
    }
    for n, cfg in host_cases.items():
        await check(f"hosts: {n}", lambda s, cfg=cfg: with_log(s, "GET", "/api/v1/ssh/hosts", cfg=copy.deepcopy(cfg), hdrs=headers()))
    await check("hosts: admin role gives no bypass", lambda s: with_log(s, "GET", "/api/v1/ssh/hosts", hdrs=headers("adm", "superadmin")),
                expect=lambda r: r["resp"]["body"] == [])

    # ---- /ssh/credentials
    cred_cases = {
        "all (some metadata missing)": {},
        "none": {"resolve": {"__replace": True}},
        "single credential_id": {"resolve": {"__replace": True, "*": {"actions": ["ssh"], "credential_id": "c-alice"}}},
        "ssh not permitted": {"resolve": {"__replace": True, "*": {"actions": ["sftp", "manual_account"], "credential_ids": ["c-alice"]}}},
        "manual allowed": {"resolve": {"__replace": True, "*": {"actions": ["ssh", "manual_account"], "credential_ids": ["c-bob-ed"]}}},
        "resolve 403": {"resolve": {"__replace": True, "*": {"__status": 403}}},
        "resolve 500": {"force": {"/api/v1/internal/authz/resolve": 500}},
    }
    for n, cfg in cred_cases.items():
        await check(f"credentials: {n}", lambda s, cfg=cfg: with_log(s, "GET", "/api/v1/ssh/credentials?host_id=h1&x=1",
                                                                    cfg=copy.deepcopy(cfg), hdrs=headers()))
    await check("credentials: host id with odd characters", lambda s: with_log(
        s, "GET", "/api/v1/ssh/credentials", params={"host_id": "a b/c?d&e=é+"}, hdrs=headers()))

    # ---- POST /ssh/sessions
    future, past = str(int(time.time()) + 600), str(int(time.time()) - 5)
    create_cases = [
        ("ok", {"host_id": "h1", "credential_id": "c-alice"}, headers(), {}),
        ("ok, credential resolved from the grant", {"host_id": "h1"}, headers(), {}),
        ("ok, extra fields + gateway_id", {"host_id": "h2", "credential_id": "c-bob-ed", "gateway_id": "gw-9", "junk": [1]}, headers(), {}),
        ("ok, null credential", {"host_id": "h1", "credential_id": None, "gateway_id": None}, headers(), {}),
        ("ok, x-real-ip", {"host_id": "h1"}, {**headers(), "X-Real-IP": "203.0.113.9"}, {}),
        ("ok, no username", {"host_id": "h1"}, headers("u1", name=""), {}),
        ("ok, unicode username", {"host_id": "h1"}, headers("u1", name="Zoë é"), {}),
        ("not authorized for host", {"host_id": "zzz"}, headers(), {}),
        ("not authorized, admin without elevation", {"host_id": "zzz", "credential_id": "c-alice"}, headers("adm", "admin"), {}),
        ("not authorized, admin with expired elevation", {"host_id": "h1", "credential_id": "c-alice"},
         headers("adm", "admin", X_Elevated_Until=past), {}),
        ("not authorized, admin with garbage elevation", {"host_id": "h1", "credential_id": "c-alice"},
         headers("adm", "admin", X_Elevated_Until="soon"), {}),
        ("elevated admin, explicit credential", {"host_id": "h1", "credential_id": "c-alice"},
         headers("adm", "admin", X_Elevated_Until=future), {"resolve": {"__replace": True}}),
        ("elevated superadmin, ssh not among actions", {"host_id": "h1", "credential_id": "c-zzz"},
         headers("adm", "superadmin", X_Elevated_Until=future), {"resolve": {"__replace": True, "*": {"actions": ["sftp"]}}}),
        ("elevated admin, no credential named", {"host_id": "h1"},
         headers("adm", "admin", X_Elevated_Until=future), {"resolve": {"__replace": True}}),
        ("elevated plain user is not elevated", {"host_id": "zzz", "credential_id": "c-alice"},
         headers("u1", "user", X_Elevated_Until=future), {}),
        ("login ACL denies", {"host_id": "h1"}, headers(), {"acl": {"allowed": False, "matched_rule": "office-hours"}}),
        ("login ACL denies, no rule name", {"host_id": "h1"}, headers(), {"acl": {"allowed": False}}),
        ("login ACL without allowed", {"host_id": "h1"}, headers(), {"acl": {}}),
        ("ssh action not permitted", {"host_id": "h1"}, headers(), {"resolve": {"__replace": True, "*": {"actions": ["sftp"], "credential_ids": ["c-alice"]}}}),
        ("credential not authorized", {"host_id": "h1", "credential_id": "c-other"}, headers(), {}),
        ("no authorized credential", {"host_id": "h1"}, headers(), {"resolve": {"__replace": True, "*": {"actions": ["ssh"]}}}),
        ("empty credential falls back", {"host_id": "h1", "credential_id": ""}, headers(), {}),
        ("host lookup 404", {"host_id": "gone"}, headers(), {"host_ids": {"u1": ["gone"]}}),
        ("host lookup 500", {"host_id": "h1"}, headers(), {"hosts": {"h1": {"__status": 500}}}),
        ("host without a name", {"host_id": "hnoip"}, headers(), {}),
        ("identity host-ids 500", {"host_id": "h1"}, headers(), {"force": {"/api/v1/internal/authz/host-ids": 500}}),
        ("identity acl 502", {"host_id": "h1"}, headers(), {"force": {"/api/v1/internal/login-acls": 502}}),
        ("identity resolve 404", {"host_id": "h1"}, headers(), {"resolve": {"__replace": True, "*": {"__status": 404}}}),
        ("audit down still creates", {"host_id": "h1"}, headers(), {"audit_status": 500}),
        ("kiosk bound to another host", {"host_id": "h2"}, headers("kiosk", X_Kiosk_Host_Id="h1"), {}),
        ("kiosk first session", {"host_id": "h1"}, headers("kiosk", X_Kiosk_Host_Id="h1"), {}),
    ]
    for n, body, hdrs, cfg in create_cases:
        await check(f"create: {n}", lambda s, body=body, hdrs=hdrs, cfg=cfg: with_log(
            s, "POST", "/api/v1/ssh/sessions", cfg=copy.deepcopy(cfg), hdrs=hdrs, json_body=body))

    async def kiosk_flow(s):
        await setup(s)
        await s.sql("delete from za_ssh_sessions where user_id='kiosk2'")
        await s.stub_cfg(host_ids={"kiosk2": ["h1", "h2"]})
        H = headers("kiosk2", X_Kiosk_Host_Id="h1")
        out = {}
        r1 = await rest(s, "POST", "/api/v1/ssh/sessions", hdrs=H, json_body={"host_id": "h1"})
        out["first"] = r1
        out["second while pending"] = await rest(s, "POST", "/api/v1/ssh/sessions", hdrs=H, json_body={"host_id": "h1"})
        sid = r1["body"]["id"]
        await s.sql("update za_ssh_sessions set status='closed', ended_at=now() - interval '30 seconds' where id=$1", sid)
        r3 = await rest(s, "POST", "/api/v1/ssh/sessions", hdrs={**H, "X-Real-IP": "198.51.100.7"},
                        json_body={"host_id": "h1", "credential_id": "c-bob-ed", "gateway_id": "g2"})
        out["reuse within 2 min"] = r3
        out["same row reused"] = r3["body"].get("id") == sid
        out["row after reuse"] = await dbsnap(s, sid)
        await s.sql("update za_ssh_sessions set status='closed', ended_at=now() - interval '5 minutes' where id=$1", sid)
        r4 = await rest(s, "POST", "/api/v1/ssh/sessions", hdrs=H, json_body={"host_id": "h1"})
        out["after 2 min: new row"] = r4["body"].get("id") != sid and r4["status"] == 201
        await s.sql("update za_ssh_sessions set status='terminated', ended_at=now() where id=$1", r4["body"]["id"])
        r5 = await rest(s, "POST", "/api/v1/ssh/sessions", hdrs=H, json_body={"host_id": "h1"})
        out["after terminated: new row"] = r5["status"]
        await s.sql("update za_ssh_sessions set status='active' where id=$1", r5["body"]["id"])
        out["while active"] = await rest(s, "POST", "/api/v1/ssh/sessions", hdrs=H, json_body={"host_id": "h1"})
        out["log"] = await slog(s, 0.3)
        out["count"] = (await s.sql("select count(*) c from za_ssh_sessions where user_id='kiosk2'"))[0]["c"]
        return out
    await check("create: kiosk one-at-a-time and reuse", kiosk_flow, expect=lambda r: r["same row reused"] and r["count"] == 3)

    # ---- list / get / commands / delete / terminate-by-user / internal
    async def listing(s):
        await setup(s)
        for u in ("la", "lb"):
            await s.sql("delete from za_ssh_sessions where user_id=$1", u)
        await s.stub_cfg(host_ids={"la": ["h1", "h2"], "lb": ["h1"]})
        ids = {}
        ids["a1"] = await mk(s, "h1", user="la")
        await asyncio.sleep(0.05)
        ids["a2"] = await mk(s, "h2", "c-bob-ed", user="la")
        await asyncio.sleep(0.05)
        ids["b1"] = await mk(s, "h1", user="lb")
        await s.sql("update za_ssh_sessions set status='closed', ended_at=now(), error_message='x', reviewed_at=now(), "
                    "reviewed_by='adm' where id=$1", ids["a1"])
        await s.sql("insert into za_session_commands (id, session_id, command_text, matched_filter_id, action, executed_at) values "
                    "(substr(md5('1'||$1), 1, 30), $1, 'ls -la', null, 'logged', now() - interval '2 seconds'), "
                    "(substr(md5('2'||$1), 1, 30), $1, 'rm -rf /', 'f-1', 'deny', now())", ids["a1"])
        out = {}
        g = lambda p, u="la", role="user", **kw: rest(s, "GET", p, hdrs=headers(u, role), **kw)  # noqa: E731

        def mine(r):   # only this scenario's rows (an admin listing sees every earlier scenario's too)
            if isinstance(r["body"], list):
                r["body"] = [x for x in r["body"] if x.get("user_id") in ("la", "lb")]
                r["headers"].pop("content-length", None)
            return r
        out["own"] = await g("/api/v1/ssh/sessions")
        out["own, status filter"] = await g("/api/v1/ssh/sessions?status_filter=closed")
        out["own, host filter"] = await g("/api/v1/ssh/sessions?host_id=h2")
        out["own, both + user filter ignored"] = await g("/api/v1/ssh/sessions?host_id=h1&status_filter=pending&user_id_filter=lb")
        out["own, empty filters"] = await g("/api/v1/ssh/sessions?host_id=&status_filter=")
        out["admin all"] = mine(await g("/api/v1/ssh/sessions", "adm", "admin"))
        out["admin user filter"] = await g("/api/v1/ssh/sessions?user_id_filter=lb", "adm", "superadmin")
        out["admin filters none match"] = await g("/api/v1/ssh/sessions?user_id_filter=lb&host_id=h2", "adm", "admin")
        out["get own"] = await g(f"/api/v1/ssh/sessions/{ids['a1']}")
        out["get other's"] = await g(f"/api/v1/ssh/sessions/{ids['b1']}")
        out["get as admin"] = await g(f"/api/v1/ssh/sessions/{ids['b1']}", "adm", "admin")
        out["get unknown role"] = await g(f"/api/v1/ssh/sessions/{ids['b1']}", "x", "auditor")
        out["commands own"] = await g(f"/api/v1/ssh/sessions/{ids['a1']}/commands")
        out["commands none"] = await g(f"/api/v1/ssh/sessions/{ids['a2']}/commands")
        out["commands other's"] = await g(f"/api/v1/ssh/sessions/{ids['a1']}/commands", "lb")
        out["commands admin"] = await g(f"/api/v1/ssh/sessions/{ids['a1']}/commands", "adm", "superadmin")
        out["internal"] = await rest(s, "GET", f"/api/v1/internal/sessions/{ids['a1']}", hdrs=svc_token())
        out["internal pending"] = await rest(s, "GET", f"/api/v1/internal/sessions/{ids['b1']}", hdrs=svc_token())
        out["delete other's"] = await rest(s, "DELETE", f"/api/v1/ssh/sessions/{ids['b1']}", hdrs=headers("la"))
        out["delete own"] = await rest(s, "DELETE", f"/api/v1/ssh/sessions/{ids['a2']}", hdrs=headers("la"))
        out["delete again (already terminated)"] = await rest(s, "DELETE", f"/api/v1/ssh/sessions/{ids['a2']}", hdrs=headers("la"))
        out["delete as admin"] = await rest(s, "DELETE", f"/api/v1/ssh/sessions/{ids['a1']}", hdrs=headers("adm", "admin"))
        out["rows"] = {k: await dbsnap(s, v) for k, v in ids.items()}
        ids["a3"] = await mk(s, "h1", user="la")
        ids["a4"] = await mk(s, "h1", user="la")
        await s.sql("update za_ssh_sessions set status='active' where id=$1", ids["a4"])
        out["terminate-by-user"] = await rest(s, "POST", "/api/v1/internal/ssh/sessions/terminate-by-user?target_user_id=la", hdrs=svc_token())
        out["terminate-by-user again"] = await rest(s, "POST", "/api/v1/internal/ssh/sessions/terminate-by-user",
                                                    params={"target_user_id": "la"}, hdrs=svc_token())
        out["rows after"] = {k: (await dbsnap(s, ids[k]))["row"]["status"] for k in ("a1", "a2", "a3", "a4", "b1")}
        names = {v: f"<session {k}>" for k, v in ids.items()}
        log = json.loads(re.sub("|".join(map(re.escape, names)), lambda m: names[m.group(0)], json.dumps(await slog(s, 0.3))))
        out["log"] = sorted(log, key=lambda x: json.dumps(x, sort_keys=True))
        for k in ("commands own", "commands admin"):
            for c in out[k]["body"]:
                c["id"] = "<id>" if isinstance(c.get("id"), str) and c["id"] else c.get("id")
        return out
    await check("sessions: list, get, commands, internal, delete, terminate-by-user", listing,
                expect=lambda r: r["own"]["status"] == 200 and len(r["own"]["body"]) == 2 and r["terminate-by-user"]["body"] == {"terminated": 2})


async def ws_handshake():
    async def refusals(s):
        await setup(s)
        sid = await mk(s)
        other = await mk(s, user="u2")
        out = {}
        for path, tag in ((f"/ws/ssh/{sid}", "terminal"), (f"/ws/ssh/{sid}/spectate", "spectate")):
            cases = {
                "no token": identity("u1"),
                "bad token": {**svc_token(valid=False), **identity("u1")},
                "wrong audience": {**svc_token(aud="recording-service"), **identity("u1")},
                "no user": svc_token(),
                "unsigned user": {**svc_token(), "X-User-Id": "u1"},
                "tampered identity": {**svc_token(), "X-Gateway-Identity": identity("u1")["X-Gateway-Identity"][:-6] + "AAAAAA"},
            }
            for n, h in cases.items():
                out[f"{tag}: {n}"] = wsum(await ws_session(s, path, kind="b", hdrs=h))
        out["unknown ws path"] = wsum(await ws_session(s, "/ws/nope", hdrs=headers()))
        out["ws on a rest path"] = wsum(await ws_session(s, "/api/v1/ssh/sessions", hdrs=headers()))
        out["terminal: unknown session"] = wsum(await ws_session(s, "/ws/ssh/00000000-0000-0000-0000-000000000000", hdrs=headers()))
        out["terminal: someone else's session"] = wsum(await ws_session(s, f"/ws/ssh/{other}", hdrs=headers("u1")))
        out["terminal: admin on someone else's session"] = wsum(await ws_session(s, f"/ws/ssh/{other}", hdrs=headers("adm", "superadmin")))
        await s.sql("update za_ssh_sessions set status='closed' where id=$1", other)
        out["terminal: closed session"] = wsum(await ws_session(s, f"/ws/ssh/{other}", hdrs=headers("u2")))
        await s.sql("update za_ssh_sessions set status='terminated' where id=$1", other)
        out["terminal: terminated session"] = wsum(await ws_session(s, f"/ws/ssh/{other}", hdrs=headers("u2")))
        out["spectate: unknown session"] = wsum(await ws_session(s, "/ws/ssh/00000000-0000-0000-0000-000000000000/spectate", hdrs=headers("adm", "admin")))
        out["spectate: pending session, owner"] = wsum(await ws_session(s, f"/ws/ssh/{sid}/spectate", hdrs=headers("u1")))
        out["spectate: pending session, admin"] = wsum(await ws_session(s, f"/ws/ssh/{sid}/spectate", kind="b", hdrs=headers("adm", "admin")))
        out["spectate: not owner, not admin"] = wsum(await ws_session(s, f"/ws/ssh/{sid}/spectate", hdrs=headers("u2")))
        out["rows"] = [await dbsnap(s, sid), await dbsnap(s, other)]
        out["log"] = await slog(s, 0.3)
        return out
    await check("ws: handshake refusals and pre-connect closes", refusals,
                expect=lambda r: r["terminal: no token"] == {"refused": 403} and r["terminal: unknown session"]["close"] == [4404, ""])

    async def fetch_fail(s, cfg):
        async def pre(side, sid):
            await side.stub_cfg(**cfg)
        return await term(s, pre=pre)
    await check("ws: host lookup fails -> 4500", lambda s: fetch_fail(s, {"force": {"/api/v1/hosts/": 500}}),
                expect=lambda r: r["ws"]["close"] == [4500, ""])
    await check("ws: credential secret refused -> 4500", lambda s: fetch_fail(s, {"force": {"/api/v1/internal/credentials/": 403}}),
                expect=lambda r: r["ws"]["close"] == [4500, ""])
    await check("ws: credential gone -> 4500", lambda s: term(s, cred="c-missing"), expect=lambda r: r["ws"]["close"] == [4500, ""])


def _connected(r):
    return r["ws"]["out"]["MARK_42"] and r["ws"]["close"] == [1000, ""] and r["db"]["row"]["status"] == "closed"


async def ws_connect():
    # ---- every way an account logs in (open instance: no host-key file)
    for cred in ("c-alice", "c-bob-ed", "c-bob-rsa", "c-bob-pem", "c-carol-pem"):
        await check(f"ssh login: {cred}", lambda s, cred=cred: term(s, cred=cred, script=s_basic), expect=_connected)
    # OpenSSH-format key with a passphrase: asyncssh needs the optional `bcrypt` package to decrypt it, and the
    # Python image does not ship it, so the Python handler dies on import; russh decrypts it and the port connects.
    if _selected("ssh login: c-carol"):
        got = [await term(s, cred="c-carol", script=s_basic) for s in SIDES]
        st = [g["db"]["row"]["status"] + "/" + str(g["ws"]["out"]["MARK_42"]) for g in got]
        RESULTS["checks"] += 1
        if len(SIDES) == 2 and st == ["pending/False", "closed/True"]:
            known_diff("passphrase-protected OpenSSH-format key (ed25519): the Python image has no `bcrypt`, asyncssh cannot "
                       "decrypt the key and the handler dies (session stays 'pending'); the Rust port decrypts it and connects. "
                       "A passphrase-protected PEM key works on both (ssh login: c-carol-pem)")
        elif len(set(st)) == 1:
            print(f"ok   ssh login: c-carol (both: {st[0]})")
        else:
            RESULTS["fails"] += 1
            print(f"FAIL ssh login: c-carol: {st}")
    await check("ssh login: by IP address, port null", lambda s: term(s, host="hip", script=s_basic), expect=_connected)
    await check("ssh login: initial size from the query", lambda s: term(s, q="?cols=132&rows=43&x=1", script=script(_size)),
                expect=lambda r: r["ws"]["script"] == "43 132")
    await check("ssh login: tiny size is raised to 20x5", lambda s: term(s, q="?cols=3&rows=1", script=script(_size)),
                expect=lambda r: r["ws"]["script"] == "5 20")

    # ---- connection failures: the error frame, close 4502, the row
    fails = {
        "wrong password": dict(cred="c-alice-bad"),
        "key not authorized": dict(cred="c-mallory"),
        "credential of an unknown type": dict(cred="c-odd"),
        "name does not resolve": dict(host="hdead"),
        "port refused": dict(host="hport"),
    }
    for n, kw in fails.items():
        await check(f"ssh failure: {n}", lambda s, kw=kw: term(s, script=s_basic, **kw), mask=mask_ssh_detail,
                    expect=lambda r: r["ws"]["close"] == [4502, ""] and r["db"]["row"]["status"] == "error")
    # ---- what Python lets escape the handler (no error frame, no close code of its own)
    for n, kw in {"key that does not parse": dict(cred="c-badkey"), "passphrase missing": dict(cred="c-carol-nopp"),
                  "credential without a username": dict(cred="c-nouser"), "host without an address": dict(host="hnoip")}.items():
        await check(f"ssh failure: {n} (handler dies)", lambda s, kw=kw: term(s, script=s_basic, **kw), mask=mask_abrupt,
                    expect=lambda r: not r["ws"]["out"]["MARK_42"])

    # ---- ProxyJump
    await check("proxyjump: one hop (key)", lambda s: term(s, host="hz", script=s_basic), expect=_connected)
    await check("proxyjump: two hops (password, then RSA key; port absent)", lambda s: term(s, host="hz2", script=s_basic), expect=_connected)
    await check("proxyjump: a hop that is the target is skipped", lambda s: term(s, host="hzself", script=s_basic), expect=_connected)
    await check("proxyjump: zone lookup fails -> direct", lambda s: term(s, host="hzfail", script=s_basic), expect=_connected)
    await check("proxyjump: hop port null -> 4502 with Python's own message",
                lambda s: term(s, host="hznull", script=s_basic), expect=lambda r: r["ws"]["close"] == [4502, ""])
    # a word as the port already fails where the chain is compared with the target, outside any handler
    await check("proxyjump: hop port that is a word (handler dies)",
                lambda s: term(s, host="hzword", script=s_basic),
                expect=lambda r: r["db"]["row"]["status"] == "pending" and not r["ws"]["out"]["MARK_42"])
    await check("proxyjump: hop login fails -> 4502", lambda s: term(s, host="hzbad", script=s_basic), mask=mask_gateway,
                expect=lambda r: r["ws"]["close"] == [4502, ""])
    await check("proxyjump: hop without a credential -> 4502", lambda s: term(s, host="hznocred", script=s_basic), mask=mask_gateway,
                expect=lambda r: r["ws"]["close"] == [4502, ""])
    await check("proxyjump: hop secret unavailable -> 4502",
                lambda s: term(s, host="hz", script=s_basic, cfg={"cred_secret": {"c-bob-ed": {"__status": 500}}}),
                mask=mask_gateway, expect=lambda r: r["ws"]["close"] == [4502, ""])


async def _size(t: T):
    await t.prompt()
    t.mark()
    await t.inp("stty size | tr ' ' _ | sed 's/^/SZ=/'\r")
    await t.until(lambda: re.search(r"SZ=\d+_\d+", t.out()) is not None)
    m = re.search(r"SZ=(\d+)_(\d+)", t.out())
    await t.inp("exit\r")
    return f"{m.group(1)} {m.group(2)}"


DETAIL_NOTE = ("SSH failure wording: the reason text after 'SSH connection failed: ' / 'gateway … connection failed: ' "
               "differs")


def mask_ssh_detail(r):
    """Nothing is masked: the reason text (asyncssh's wording, reproduced by the port) is compared verbatim."""
    return r


def mask_gateway(r):
    return r


def mask_abrupt(r):
    """Python: an exception escapes the handler after accept (uvicorn then closes 1011); the port drops the socket."""
    return r


async def ws_frames():
    @script
    async def chatter(t: T):
        await t.prompt()
        await t.send({"type": "ping"})
        await t.until_type("pong")
        await t.send("this is not json")
        await t.send("")
        await t.send({"type": "nope", "data": "x"})
        await t.send({"data": "no type"})
        await t.send({"type": "input"})
        await t.send({"type": "input", "data": ""})
        await t.send({"type": "confirm", "allow": True})
        await t.send({"type": "resize", "rows": 40, "cols": 100})
        await t.send({"type": "resize", "rows": 40, "cols": 100})
        await t.send({"type": "resize", "rows": "30", "cols": 90.9})
        await t.send({"type": "resize"})
        await t.send({"type": "resize", "rows": -1, "cols": 0})
        await t.send({"type": "resize", "rows": 50, "cols": 120})
        t.mark()
        await t.inp("stty size | tr ' ' _ | sed 's/^/SZ=/'\r")
        await t.until(lambda: re.search(r"SZ=\d+_\d+", t.out()) is not None)
        size = re.search(r"SZ=(\d+_\d+)", t.out()).group(1)
        for ch in "echo MARK_$((6*7))":
            await t.inp(ch)
        await t.inp("\r")
        await t.until_out("MARK_42")
        await t.inp("echo \x1b[Dx  \t y\r")
        await t.quiet(0.4)                  # audit rows are written by background tasks: keep their order unambiguous
        await t.inp("  \r")
        await t.inp("echo ünï → 💡\n")
        await t.quiet(1.0)
        await t.send({"type": "ping", "extra": 1})
        await t.until(lambda: sum(1 for f in t.frames if isinstance(f, str) and '"pong"' in f) >= 2)
        await t.inp("exit\r")
        return size
    await check("frames: ping, resize, junk, typed character by character, command audit rows",
                lambda s: term(s, script=chatter, timeout=40), expect=lambda r: r["ws"]["script"] == "50_120" and len(r["db"]["commands"]) == 5)

    def ender(payload, binary=False):
        @script
        async def run(t: T):
            await t.prompt()
            await t.run("echo MARK_$((6*7))", "MARK_42")
            await t.send(payload if not binary else payload.encode())
            return "sent"
        return run
    enders = {
        "json array": "[1, 2]", "json string": '"input"', "json number": "7", "json null": "null",
        "resize with words": json.dumps({"type": "resize", "rows": "many"}),
        "resize with null": json.dumps({"type": "resize", "rows": None, "cols": 80}),
        "input data is a number": json.dumps({"type": "input", "data": 5}),
        "input data is a list": json.dumps({"type": "input", "data": ["ls", "\r"]}),
    }
    for n, p in enders.items():
        await check(f"frames: {n} ends the session", lambda s, p=p: term(s, script=ender(p)),
                    expect=lambda r: r["db"]["row"]["status"] == "closed" and r["ws"]["close"] == [1000, ""])
    await check("frames: a binary frame ends the session", lambda s: term(s, script=ender('{"type": "ping"}', binary=True)),
                expect=lambda r: r["db"]["row"]["status"] == "closed")
    await check("frames: bad cols in the query", lambda s: term(s, q="?cols=wide", script=s_basic, settle=1.0), mask=mask_bad_cols,
                expect=lambda r: not r["ws"]["out"]["MARK_42"])


def mask_bad_cols(r):
    known_diff("?cols=<not a number>: Python parses it AFTER connecting and dies there, leaving the SSH connection "
               "registered (the row stays 'pending' since activation moved under the handler's teardown; it was left 'active' "
               "before); the port rejects it before connecting (row stays 'pending', nothing to leak). "
               "Client view (no terminal, socket dropped) is compared")
    r["db"]["row"]["status"] = "<active|pending>"
    r["log"] = "<calls up to the failure differ>"
    r["ws"]["close"] = "<abnormal>" if r["ws"]["close"] != [1000, ""] else r["ws"]["close"]
    return r


F_DENY = {"id": "f-1", "name": "no-rm", "match_type": "regex", "patterns": ["^nothing$", r"^rm\b"], "action": "deny"}
F_CONFIRM = {"id": "f-2", "name": "careful", "match_type": "regex", "patterns": ["^reboot"], "action": "confirm"}
F_ALLOW = {"id": "f-3", "name": "echo ok", "match_type": "regex", "patterns": ["^echo", "^exit$"], "action": "allow"}


async def ws_policy():
    def flt(filters, default_deny=False):
        return {"filters": {"*": {"filters": filters, "default_deny": default_deny}}}

    @script
    async def deny(t: T):
        await t.prompt()
        t.mark()
        await t.inp("rm -rf /tmp/zz\r")
        await t.until_out("blocked by policy: no-rm")
        await t.run("echo MARK_$((6*7))", "MARK_42")
        for ch in "rm x":
            await t.inp(ch)
        t.mark()
        await t.inp("\r")
        await t.until_out("blocked by policy")
        # the remote line was discarded (Ctrl-U): what follows runs on its own
        await t.run("echo SPEC_$((2*4))", "SPEC_8")
        await t.inp("exit\r")
        return "done"
    await check("policy: deny clears the remote line and audits", lambda s: term(s, script=deny, cfg=flt([F_DENY])),
                expect=lambda r: [c[2] for c in r["db"]["commands"]].count("deny") == 2 and r["ws"]["out"]["SPEC_8"])

    @script
    async def default_deny(t: T):
        await t.prompt()
        await t.run("echo MARK_$((6*7))", "MARK_42")
        t.mark()
        await t.inp("ls /\r")
        await t.until_out("blocked by default policy")
        await t.inp("\r")
        await t.inp("exit\r")
        return "done"
    await check("policy: default deny, allow-list filter", lambda s: term(s, script=default_deny, cfg=flt([F_ALLOW], True)),
                expect=lambda r: ["ls /", None, "denied_by_default"] in r["db"]["commands"] and r["ws"]["close"] == [1000, ""])

    odd = [{"patterns": ["^skipme"], "match_type": "glob", "action": "deny", "name": "other matcher", "id": "g"},
           {"patterns": ["^whoami"]},                                        # no action, name, id: deny, "", null
           {"patterns": ["^id$"], "action": "audit", "name": "just log", "id": 77},
           {"patterns": [], "action": "deny", "name": "empty", "id": "e"}]

    @script
    async def oddities(t: T):
        await t.prompt()
        t.mark()
        await t.inp("whoami\r")
        await t.until_out("blocked by policy: ]")
        await t.run("skipme 2>/dev/null; echo MARK_$((6*7))", "MARK_42")
        await t.run("id", "uid=")
        await t.inp("exit\r")
        return "done"
    await check("policy: missing action/name/id, unknown matcher, unknown action", lambda s: term(s, script=oddities, cfg=flt(odd)),
                # the filter with a numeric id matches and is applied, but its audit row cannot be stored (text column)
                expect=lambda r: ["whoami", None, "deny"] in r["db"]["commands"] and not any(c[0] == "id" for c in r["db"]["commands"]))

    @script
    async def one_line(t: T):
        await t.prompt()
        await t.run("echo MARK_$((6*7))", "MARK_42")
        await t.inp("echo again\r")
        return "sent"
    await check("policy: a pattern that is not a valid regex ends the session",
                lambda s: term(s, script=one_line, cfg=flt([{"patterns": ["("], "action": "deny", "name": "broken", "id": "b"}])),
                expect=lambda r: r["db"]["row"]["status"] == "closed" and r["db"]["commands"] == [])
    await check("policy: filters as a plain list", lambda s: term(s, script=deny, cfg={"filters": {"*": [F_DENY]}}),
                expect=lambda r: r["ws"]["out"]["blocked by policy"])
    await check("policy: filter lookup fails at connect -> none applied",
                lambda s: term(s, script=s_basic, cfg={"filters": {"*": {"__status": 500}}}), expect=_connected)

    async def refreshed(s):
        await setup(s)
        sid = await mk(s)

        @script
        async def run(t: T):
            await t.prompt()
            await t.run("echo MARK_$((6*7))", "MARK_42")
            await s.stub_cfg(filters={"*": {"filters": [F_DENY], "default_deny": False}})
            await asyncio.sleep(2.6)                      # TERMINAL_POLICY_REFRESH_SECONDS=2 on this instance
            t.mark()
            await t.inp("rm now\r")
            await t.until_out("blocked by policy: no-rm")
            await s.stub_cfg(filters={"*": {"__status": 500}})
            await asyncio.sleep(2.6)                      # a failed refresh keeps the last policy
            t.mark()
            await t.inp("rm again\r")
            await t.until_out("blocked by policy: no-rm")
            await t.inp("exit\r")
            return "done"
        o = await ws_session(s, f"/ws/ssh/{sid}", hdrs=headers(), script=run, timeout=30)
        log = [e for e in await slog(s) if e["path"].endswith("command-filters")]
        return {"ws": wsum(o), "db": await dbsnap(s, sid), "filter_calls": len(log) >= 3}
    await check("policy: refreshed while the session is open", refreshed, expect=lambda r: r["filter_calls"] and r["ws"]["script"] == "done")

    @script
    async def confirm(t: T):
        await t.prompt()
        t.mark()
        await t.inp("reboot now\r")
        await t.until_type("confirm_required")
        await t.send({"type": "confirm", "allow": True})
        await t.until_out("blocked by user decision", 40)
        await t.run("echo MARK_$((6*7))", "MARK_42")
        await t.inp("exit\r")
        return "done"
    await check("policy: confirm (the reply cannot be read while waiting: denied after 30 s)",
                lambda s: term(s, script=confirm, cfg=flt([F_CONFIRM]), timeout=60),
                expect=lambda r: r["ws"]["out"]["blocked by user decision"] and ["reboot now", "f-2", "confirm"] in r["db"]["commands"])

    @script
    async def zmodem(t: T):
        await t.prompt()
        t.mark()
        await t.inp("printf '\\052\\052\\030B00000000000000\\n'\r")
        await t.until_out("ZMODEM transfer blocked")
        await t.quiet(0.5)
        await t.inp("\x15exit\r")
        return "done"
    await check("zmodem: blocked, cancelled, audited", lambda s: term(s, script=zmodem, ordered=False, settle=1.2),
                expect=lambda r: any(e["body"].get("action") == "terminal.zmodem_blocked" for e in r["log"] if e["path"].endswith("/audit")))


async def ws_lifecycle():
    @script
    async def flood(t: T):
        await t.prompt()
        await t.run("seq 1 120000 | tail -c 600000; echo MARK_$((6*7))", "MARK_42", 40)
        await t.inp("exit\r")
        return "done"
    await check("recording: capped at TERMINAL_RECORDING_MAX_FRAMES (50), posted with the session",
                # (whether the policy is re-read at "exit" depends on how long the flood took: not compared here)
                lambda s: term(s, script=flood, timeout=60, settle=2.0, drop=("/command-filters",)),
                expect=lambda r: any(e["path"].endswith("/recordings") and e["body"]["frames"]["at_cap_50"] for e in r["log"]))
    await check("recording: recording-service down does not matter",
                lambda s: term(s, script=s_basic, cfg={"recording_status": 500}), expect=_connected)
    await check("audit: identity down at session.end does not matter",
                lambda s: term(s, script=s_basic, cfg={"audit_status": {"session.end": 500}}), expect=_connected)

    @script
    async def leave(t: T):
        await t.prompt()
        await t.run("echo MARK_$((6*7))", "MARK_42")
        return "LEAVE"
    await check("lifecycle: the browser goes away", lambda s: term(s, script=leave, settle=2.0),
                expect=lambda r: r["db"]["row"]["status"] == "closed" and r["db"]["row"]["ended"])

    @script
    async def idle(t: T):
        await t.prompt()
        await t.send({"type": "ping"})      # not input: does not count as activity
        await t.until_out("of inactivity", 40)
        return "idle"
    await check("lifecycle: idle timeout (IDLE_TIMEOUT_SECONDS=5)", lambda s: term(s, script=idle, timeout=50),
                expect=lambda r: r["ws"]["out"]["of inactivity"] and r["ws"]["close"] == [1000, ""])

    async def killed(s, how):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        if how == "delete":
            resp = await rest(s, "DELETE", f"/api/v1/ssh/sessions/{sid}", kind="b", hdrs=headers())
        elif how == "admin":
            resp = await rest(s, "DELETE", f"/api/v1/ssh/sessions/{sid}", kind="b", hdrs=headers("adm", "admin"))
        else:
            resp = await rest(s, "POST", "/api/v1/internal/ssh/sessions/terminate-by-user?target_user_id=u1", kind="b", hdrs=svc_token())
            resp["body"] = {"terminated>=1": resp["body"].get("terminated", 0) >= 1}
            resp["headers"].pop("content-length", None)
        ws = await live.end("wait")
        after = wsum(await ws_session(s, f"/ws/ssh/{sid}", hdrs=headers()))
        log = [e for e in await slog(s, ordered=False) if (e.get("body") or {}).get("resource_id") == sid or "recordings" in e["path"]]
        return {"resp": resp, "ws": ws, "reconnect": after, "db": await dbsnap(s, sid), "log": log}
    for how in ("delete", "admin", "terminate-by-user"):
        await check(f"lifecycle: live session ended by {how}", lambda s, how=how: killed(s, how),
                    expect=lambda r: r["db"]["row"]["status"] == "terminated" and r["ws"]["close"] == [1000, ""]
                    and r["reconnect"]["close"] == [4400, ""])

    async def reconnect(s):
        await setup(s)
        sid = await mk(s)
        first = wsum(await ws_session(s, f"/ws/ssh/{sid}", hdrs=headers(), script=s_basic))
        again = wsum(await ws_session(s, f"/ws/ssh/{sid}", hdrs=headers(), script=s_basic))
        return {"first": first, "again": again, "db": await dbsnap(s, sid)}
    await check("lifecycle: a closed session cannot be reopened", reconnect, expect=lambda r: r["again"]["close"] == [4400, ""])

    async def two_sockets(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        second = wsum(await ws_session(s, f"/ws/ssh/{sid}", kind="b", hdrs=headers(), script=s_basic))
        first = await live.end("exit")
        return {"second socket on the active session": second, "first": first["close"], "db": await dbsnap(s, sid)}
    await check("lifecycle: a second socket on an active session", two_sockets, expect=lambda r: r["second socket on the active session"]["out"]["MARK_42"])


async def ws_revocation():
    """An account that stops while one of its SSH sessions is still CONNECTING gets no shell: the terminate event
    exists from the first moment of the handler, the row is activated only from pending/active, and the account
    is asked about once more just before the shell starts."""
    @script
    async def shell_or_closed(t: T):
        await t.prompt()            # ConnectionClosed when the handler refuses: recorded as "CLOSED" + the close frame
        await t.run("echo MARK_$((6*7))", "MARK_42")
        return "SHELL"

    def refused(code, message):
        def ok(r):
            return (r["ws"]["script"] == "CLOSED" and r["ws"]["close"] == [code, ""] and not r["ws"]["out"]["MARK_42"]
                    and r["ws"]["control"] == [json.dumps({"type": "error", "message": message})]
                    and r["db"]["row"]["status"] == "terminated" and r["db"]["row"]["ended"])
        return ok

    def roles_asked(r):
        return [e["path"] for e in r["log"] if e["path"].endswith("/roles")] == ["/api/v1/internal/users/u1/roles"]

    # the account is asked about just before the shell, and only an explicit yes starts one
    await check("revocation: an active account gets its shell, identity asked once (GET /internal/users/{id}/roles)",
                lambda s: term(s, script=s_basic), expect=lambda r: _connected(r) and roles_asked(r))
    for label, users in (("disabled", {"u1": {"roles": ["admin"], "known": True, "is_active": False}}),
                         ("unknown to identity", {"u1": {"roles": [], "known": False, "is_active": False}}),
                         ("identity does not say (no is_active)", {"u1": {"roles": ["admin"], "known": True}}),
                         ("identity answers 500", {"u1": {"__status": 500}}),
                         ("identity answers 404", {"u1": {"__status": 404}})):
        await check(f"revocation: account {label} -> no shell, 4403, row terminated",
                    lambda s, users=users: term(s, script=shell_or_closed, cfg={"users": users}),
                    expect=lambda r: refused(4403, "account is disabled")(r) and roles_asked(r))
    await check("revocation: identity unreachable for the account check -> no shell (fails closed)",
                lambda s: term(s, script=shell_or_closed, cfg={"force": {"/api/v1/internal/users/": 503}}),
                expect=refused(4403, "account is disabled"))

    async def killed_while_connecting(s, slow, how):
        """`slow`: the upstream call the handler is held in when the kill lands."""
        await setup(s, delay={slow: 4.0})
        sid = await mk(s)
        sock = asyncio.create_task(ws_session(s, f"/ws/ssh/{sid}", hdrs=headers(), script=shell_or_closed, timeout=30))
        # Kill as soon as the stub has the held call (it logs a request before it delays the answer), not after a fixed
        # sleep: on a loaded machine that landed after the 4 s hold, on a session that rightly had its shell.
        for _ in range(400):
            if any(e["path"].startswith(slow) for e in await s.stub_log()):
                break
            await asyncio.sleep(0.05)
        before = (await dbsnap(s, sid))["row"]["status"]
        if how == "terminate-by-user":
            resp = await rest(s, "POST", "/api/v1/internal/ssh/sessions/terminate-by-user?target_user_id=u1", hdrs=svc_token())
            resp = [resp["status"], resp["body"]]
        else:
            resp = [(await rest(s, "DELETE", f"/api/v1/ssh/sessions/{sid}", hdrs=headers()))["status"]]
        o = await sock
        await asyncio.sleep(0.7)
        again = wsum(await ws_session(s, f"/ws/ssh/{sid}", hdrs=headers()))
        return {"status when killed": before, "kill": resp, "ws": wsum(o), "db": await dbsnap(s, sid), "reconnect": again["close"]}
    for how in ("terminate-by-user", "delete"):
        # (1) the kill lands before the SSH connection exists (the handler is fetching the command filters): the row
        #     is still "pending". The old handler had no event registered yet and wrote "active" over "terminated".
        await check(f"revocation: {how} while the session is still connecting (row pending) -> no shell, row stays terminated",
                    lambda s, how=how: killed_while_connecting(s, "/api/v1/internal/command-filters", how),
                    expect=lambda r: r["status when killed"] == "pending" and refused(4400, "session is terminated")(r)
                    and r["reconnect"] == [4400, ""])
        # (2) ... and after the row went "active", while identity is being asked about the account
        await check(f"revocation: {how} while the account is being re-checked (row active) -> no shell, row stays terminated",
                    lambda s, how=how: killed_while_connecting(s, "/api/v1/internal/users/", how),
                    expect=lambda r: r["status when killed"] == "active" and refused(4400, "session is terminated")(r)
                    and r["reconnect"] == [4400, ""])


async def ws_holders():
    """A session with more than one socket, a row that does not say what is live, and a watcher whose own
    account stops: the row is ended by the LAST socket only, terminate-by-user goes by what is live (not by the
    row's status), and it closes the spectate sockets of the account and releases the controls it holds."""
    BY_USER = "/api/v1/internal/ssh/sessions/terminate-by-user?target_user_id="
    DISABLED = json.dumps({"type": "error", "message": "account is disabled"})

    async def second_leaves(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        second = wsum(await ws_session(s, f"/ws/ssh/{sid}", kind="b", hdrs=headers(), script=s_basic))
        await asyncio.sleep(1.0)
        mid = (await dbsnap(s, sid))["row"]
        await live.t.run("echo STILL_$((2*3))", "STILL_6")       # the first socket is still a shell
        first = await live.end("exit")
        await asyncio.sleep(0.7)
        return {"second": second, "row while the first is live": [mid["status"], mid["ended"]], "first": first,
                "db": await dbsnap(s, sid)}
    await check("holders: a second socket leaves -> the row stays active until the last one ends it", second_leaves,
                expect=lambda r: r["second"]["out"]["MARK_42"] and r["row while the first is live"] == ["active", False]
                and r["db"]["row"]["status"] == "closed" and r["db"]["row"]["ended"])

    async def both_killed(s):
        await setup(s)
        sid = await mk(s)
        one = await Live(s, sid).up()
        two = await Live(s, sid).up()
        resp = await rest(s, "POST", BY_USER + "u1", kind="b", hdrs=svc_token())
        a, b = await one.end("wait"), await two.end("wait")
        await asyncio.sleep(0.7)
        return {"kill": [resp["status"], resp["body"].get("terminated", 0) >= 1], "first": a["close"], "second": b["close"],
                "db": await dbsnap(s, sid)}
    await check("holders: terminate-by-user reaches both sockets of one session", both_killed,
                expect=lambda r: r["first"] == [1000, ""] and r["second"] == [1000, ""] and r["db"]["row"]["status"] == "terminated")

    async def row_says_closed(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        await s.sql("update za_ssh_sessions set status='closed', ended_at=now() where id=$1", sid)
        resp = await rest(s, "POST", BY_USER + "u1", kind="b", hdrs=svc_token())
        ws = await live.end("wait")
        await asyncio.sleep(0.7)
        audit = [e["body"] for e in await slog(s, ordered=False)
                 if e["path"].endswith("/audit") and (e.get("body") or {}).get("resource_id") == sid]
        return {"kill": [resp["status"], resp["body"].get("terminated", 0) >= 1], "ws": ws["close"], "db": await dbsnap(s, sid),
                "audit": sorted(a.get("action") for a in audit)}
    await check("holders: terminate-by-user with the row already 'closed' still ends the live socket", row_says_closed,
                expect=lambda r: r["kill"] == [200, True] and r["ws"] == [1000, ""] and r["db"]["row"]["status"] == "terminated"
                and "session.terminate" in r["audit"])

    @script
    async def take_and_wait(t: T):
        await t.send({"type": "takeover"})
        await t.until_type("control")
        await t.until(lambda: False, 40)          # until the server closes the socket
        return "never closed"

    @script
    async def watch_and_wait(t: T):
        await t.until(lambda: False, 40)
        return "never closed"

    async def watcher_deactivated(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        path = f"/ws/ssh/{sid}/spectate"
        driver = asyncio.create_task(ws_session(s, path, kind="b", hdrs=headers("adm", "admin"), script=take_and_wait, timeout=60))
        await live.t.until_out("has taken control")
        watcher = asyncio.create_task(ws_session(s, path, kind="b", hdrs=headers("adm", "admin"), script=watch_and_wait, timeout=60))
        other = asyncio.create_task(ws_session(s, path, kind="b", hdrs=headers("adm2", "admin"), script=watch_and_wait, timeout=6))
        await asyncio.sleep(1.5)
        resp = await rest(s, "POST", BY_USER + "adm", kind="b", hdrs=svc_token())
        d, w = wsum(await driver), wsum(await watcher)
        await live.t.until_out("control released")
        await live.t.run("echo STILL_$((2*3))", "STILL_6")       # the operator's own session is untouched

        @script
        async def next_admin(t: T):                              # the control is free again
            await t.send({"type": "takeover"})
            await t.until_type("control")
            return "LEAVE"
        nxt = wsum(await ws_session(s, path, kind="b", hdrs=headers("adm2", "admin"), script=next_admin))
        o = wsum(await other)
        op = await live.end("exit")
        return {"kill": resp["status"], "driver": [d["script"], d["close"], d["control"][-1:]],
                "watcher": [w["script"], w["close"], w["control"][-1:]], "another admin's socket": [o["script"], o["close"]],
                "next admin takes over": nxt["control"], "operator": op, "db": await dbsnap(s, sid)}
    await check("holders: spectator and controller sockets close when THEIR account is deactivated", watcher_deactivated,
                expect=lambda r: r["driver"] == ["CLOSED", [4403, ""], [DISABLED]] and r["watcher"] == ["CLOSED", [4403, ""], [DISABLED]]
                and r["another admin's socket"] == ["TIMEOUT", "STILL OPEN"] and r["operator"]["out"]["control released"]
                and r["db"]["row"]["status"] == "closed", allow_timeout=True)

    async def join_inactive(s, users):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        await s.stub_cfg(users=users)
        joined = wsum(await ws_session(s, f"/ws/ssh/{sid}/spectate", kind="b", hdrs=headers("adm", "admin"), script=watch_and_wait))
        audit = [e["body"].get("action") for e in await slog(s, ordered=False)
                 if e["path"].endswith("/audit") and (e.get("body") or {}).get("action") == "session.join"]
        op = await live.end("exit")
        return {"join": [joined["script"], joined["close"], joined["control"]], "join audited": audit, "operator": op["close"]}
    for label, users in (("disabled", {"adm": {"roles": ["admin"], "known": True, "is_active": False}}),
                         ("identity answers 500", {"adm": {"__status": 500}})):
        await check(f"holders: spectate join refused, account {label} -> 4403, no join", lambda s, users=users: join_inactive(s, users),
                    expect=lambda r: r["join"] == ["CLOSED", [4403, ""], [DISABLED]] and r["join audited"] == [])

    async def acts_when_inactive(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        path = f"/ws/ssh/{sid}/spectate"
        off = {"adm": {"roles": ["admin"], "known": True, "is_active": False}}
        out = {}
        for what, frame in (("takeover", {"type": "takeover"}), ("terminate", {"type": "terminate"})):
            go = asyncio.Event()

            @script
            async def act(t: T, frame=frame, go=go):
                await go.wait()
                await t.send(frame)
                await t.until(lambda: False, 20)
                return "never closed"
            task = asyncio.create_task(ws_session(s, path, kind="b", hdrs=headers("adm", "admin"), script=act))
            await asyncio.sleep(1.5)                             # joined while the account was active
            await s.stub_cfg(users=off)
            go.set()
            r = wsum(await task)
            out[what] = [r["script"], r["close"], r["control"]]
            await s.stub_cfg(users={})
        go = asyncio.Event()

        @script
        async def drive(t: T):
            await t.send({"type": "takeover"})
            await t.until_type("control")
            await t.send({"type": "input", "data": "echo SPEC_$((2*4))\r"})
            await t.until_out("SPEC_8")
            await go.wait()
            await t.send({"type": "input", "data": "echo NOPE_$((1+1))\r"})
            await t.until(lambda: False, 20)
            return "never closed"
        task = asyncio.create_task(ws_session(s, path, kind="b", hdrs=headers("adm", "admin"), script=drive, timeout=40))
        await live.t.until_out("SPEC_8")
        await s.stub_cfg(users=off)
        go.set()
        r = wsum(await task)
        out["input"] = [r["script"], r["close"], r["control"][-1:]]
        await live.t.until_out("control released")
        await s.stub_cfg(users={})
        await live.t.run("echo STILL_$((2*3))", "STILL_6")
        out["typed by the disabled account"] = "NOPE_2" in live.t.out()
        op = await live.end("exit")
        out["operator"] = op
        out["db"] = await dbsnap(s, sid)
        out["audit"] = sorted(e["body"].get("action") for e in await slog(s, ordered=False)
                              if e["path"].endswith("/audit") and (e.get("body") or {}).get("resource_id") == sid
                              and (e["body"].get("action") or "").startswith("session.t"))
        return out
    await check("holders: takeover / terminate / input from an account that is no longer active -> 4403, nothing done",
                acts_when_inactive,
                expect=lambda r: all(r[k][:2] == ["CLOSED", [4403, ""]] for k in ("takeover", "terminate", "input"))
                and r["takeover"][2] == [DISABLED] and r["terminate"][2] == [DISABLED] and r["input"][2] == [DISABLED]
                and not r["typed by the disabled account"] and r["db"]["row"]["status"] == "closed"
                and r["audit"] == ["session.takeover"])


async def ws_expiry():
    def grant(until=None, creds=("c-alice",), actions=()):
        g = {"actions": list(actions), "credential_ids": list(creds), "credential_id": creds[0] if creds else None}
        if until is not None:
            g["access_until"] = until
        return g

    def iso(delta: float, z=False) -> str:
        t = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + delta))
        return t + ("Z" if z else "+00:00")

    async def run(s, first, later=None, wait=0.0, script_fn=None, elevated=False):
        await setup(s)
        if elevated:
            sid = await mk(s, "h1", "c-alice", user="adm", role="admin", X_Elevated_Until=str(int(time.time()) + 600))
        else:
            sid = await mk(s)
        await s.stub_cfg(resolve={"*": first() if callable(first) else first})

        @script
        async def default(t: T):
            await t.prompt()
            if later is not None:
                await s.stub_cfg(resolve={"*": later() if callable(later) else later})
            if wait:
                await asyncio.sleep(wait)
            await t.send({"type": "ping"})
            await t.until_type("pong")
            await t.quiet(1.5)
            await t.send({"type": "ping"})
            await t.quiet(1.0)
            await t.inp("exit\r")
            return "done"
        u = ("adm", "admin") if elevated else ("u1", "user")
        o = await ws_session(s, f"/ws/ssh/{sid}", hdrs=headers(*u), script=script_fn or default, timeout=40)
        log = [e for e in await slog(s) if e["path"].endswith("/resolve") or e["path"].endswith("/audit")]
        return {"ws": wsum(o), "db": await dbsnap(s, sid), "log": log}

    ended = lambda r: r["db"]["row"]["status"] == "expired" and r["ws"]["out"]["access to this host has ended"]  # noqa: E731
    stays = lambda r: r["db"]["row"]["status"] == "closed" and not r["ws"]["out"]["access to this host has ended"]  # noqa: E731
    await check("expiry: permanent grant, no watch", lambda s: run(s, grant()), expect=stays)
    await check("expiry: far end, nothing shown", lambda s: run(s, lambda: grant(iso(3600))),
                expect=lambda r: stays(r) and not r["ws"]["out"]["Your access to this host ends at"])
    await check("expiry: ends within 5 min -> one warning", lambda s: run(s, lambda: grant(iso(170))),
                expect=lambda r: stays(r) and r["ws"]["warn_min"] == "3")
    await check("expiry: end already passed at the first look -> closed", lambda s: run(s, lambda: grant(iso(2, z=True)), wait=3.0), expect=ended)
    await check("expiry: grant gone at connect -> closed at once", lambda s: run(s, grant(creds=("c-other",))), expect=ended)
    await check("expiry: ssh no longer among the actions -> closed", lambda s: run(s, grant(actions=("sftp",))), expect=ended)
    await check("expiry: extended before the end -> stays, warns for the new end",
                lambda s: run(s, lambda: grant(iso(2)), later=lambda: grant(iso(200)), wait=3.0),
                expect=lambda r: stays(r) and r["ws"]["warn_min"] == "3")
    await check("expiry: made permanent before the end -> stays", lambda s: run(s, lambda: grant(iso(2)), later=grant(), wait=3.0), expect=stays)
    await check("expiry: identity down at the end -> closed anyway",
                lambda s: run(s, lambda: grant(iso(2)), later={"__status": 500}, wait=3.0), expect=ended)
    await check("expiry: identity down at the warning -> warned, end kept",
                lambda s: run(s, lambda: grant(iso(100)), later={"__status": 500}),
                expect=lambda r: stays(r) and r["ws"]["warn_min"] == "2")
    await check("expiry: unparseable end counts as permanent", lambda s: run(s, grant("next tuesday")), expect=stays)
    await check("expiry: naive end is UTC", lambda s: run(s, lambda: grant(iso(170)[:19])), expect=lambda r: r["ws"]["warn_min"] == "3")
    await check("expiry: elevated session is not watched", lambda s: run(s, grant(creds=("c-other",)), elevated=True),
                expect=lambda r: stays(r) and not any(e["path"].endswith("/resolve") and "credential_id" in e["query"] for e in r["log"]))


async def spectating():
    async def supervised(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        out = {}
        path = f"/ws/ssh/{sid}/spectate"

        @script
        async def owner_watch(t: T):
            for kind in ("takeover", "release", "input", "terminate"):
                await t.send({"type": kind, "data": "echo no\r"})
            await t.until(lambda: len(t.frames) >= 4)
            return "LEAVE"
        out["owner watching own session"] = wsum(await ws_session(s, path, kind="b", hdrs=headers("u1"), script=owner_watch))

        adm = asyncio.Event()
        adm_go = asyncio.Queue()
        res = {}

        @script
        async def admin(t: T):
            res["t"] = t
            adm.set()
            while True:
                step = await adm_go.get()
                if step is None:
                    return "LEAVE"
                await step(t)
        task = asyncio.create_task(ws_session(s, path, kind="b", hdrs=headers("adm", "admin"), script=admin, timeout=120))
        await asyncio.wait_for(adm.wait(), 20)
        at: T = res["t"]

        async def do(step):
            fut = asyncio.get_running_loop().create_future()

            async def wrapped(t):
                try:
                    fut.set_result(await step(t))
                except Exception as e:  # noqa: BLE001
                    fut.set_result(f"ERR {type(e).__name__}")
            await adm_go.put(wrapped)
            return await asyncio.wait_for(fut, 30)

        # the operator's output reaches the spectator
        await live.t.run("echo MARK_$((6*7))", "MARK_42")
        out["output is teed"] = await do(lambda t: t.until_out("MARK_42"))

        async def before(t):
            await t.send("not json")
            await t.send("[1]")
            await t.send({"type": "ping"})
            await t.send({"type": "input", "data": "echo SHOULD_NOT_RUN\r"})     # not the controller yet
            await t.send({"type": "release"})
            await t.until_type("control")
        out["before takeover"] = await do(before)

        async def take(t):
            t.mark()
            await t.send({"type": "takeover"})
            await t.until_type("control")
        out["takeover"] = await do(take)
        await live.t.until_out("has taken control")

        @script
        async def second_admin(t: T):
            await t.send({"type": "takeover"})
            await t.until_type("denied")
            await t.send({"type": "input", "data": "echo NOT_YOURS\r"})
            await t.send({"type": "release"})
            await t.until_type("control")
            return "LEAVE"
        out["second admin is denied"] = wsum(await ws_session(s, path, kind="b", hdrs=headers("adm2", "superadmin"), script=second_admin))

        async def drive(t):
            t.mark()
            await t.send({"type": "input", "data": "echo SPEC_$((2*4))\r"})
            await t.send({"type": "input", "data": ""})
            await t.until_out("SPEC_8")
        out["controller types"] = await do(drive)
        await live.t.until_out("SPEC_8")

        async def again(t):
            t.mark()
            await t.send({"type": "takeover"})       # already the controller
            await t.until_type("control")
            t.mark()
            await t.send({"type": "release"})
            await t.until_type("control")
        out["takeover again, release"] = await do(again)
        await live.t.until_out("released control")

        async def retake_and_drop(t):
            t.mark()
            await t.send({"type": "takeover"})
            await t.until_type("control")
        out["retake"] = await do(retake_and_drop)
        await adm_go.put(None)                        # the supervisor's socket goes away while in control
        out["admin socket"] = wsum(await task)
        await live.t.until_out("control released")

        @script
        async def killer(t: T):
            await t.send({"type": "terminate"})
            await t.until_type("terminated")
            await t.quiet(1.5)
            await t.send({"type": "takeover"})       # the session is gone by now
            await t.until_type("denied")
            await t.send({"type": "terminate"})      # nothing left to terminate: audited as a failure, no frame
            await t.quiet(1.0)
            return "LEAVE"
        out["terminate from the joined view"] = wsum(await ws_session(s, path, kind="b", hdrs=headers("adm", "admin"), script=killer))
        out["operator"] = await live.end("wait")
        out["db"] = await dbsnap(s, sid)
        log = [e for e in await slog(s, ordered=False) if e["path"].endswith("/audit")]
        out["audit"] = log
        return out
    await check("supervision: join, tee, takeover, input, release, drop, terminate", supervised,
                expect=lambda r: r["db"]["row"]["status"] == "terminated" and r["operator"]["out"]["SPEC_8"]
                and ["SHOULD_NOT_RUN", None, "logged"] not in r["db"]["commands"])

    async def join_unlogged(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        await s.stub_cfg(audit_status={"session.join": 500})
        joined = wsum(await ws_session(s, f"/ws/ssh/{sid}/spectate", kind="b", hdrs=headers("adm", "admin")))
        await s.stub_cfg(audit_status={"session.takeover": 503})

        @script
        async def take(t: T):
            await t.send({"type": "takeover"})
            await t.quiet(2.0)
            return "waited"
        takeover = wsum(await ws_session(s, f"/ws/ssh/{sid}/spectate", kind="b", hdrs=headers("adm", "admin"), script=take))
        await live.t.run("echo MARK_$((6*7))", "MARK_42")
        op = await live.end("exit")
        return {"join when the audit row cannot be written": joined, "takeover when it cannot be written": takeover,
                "operator": op, "db": await dbsnap(s, sid)}
    await check("supervision: no audit row, no join / no takeover", join_unlogged, mask=mask_takeover_unlogged,
                expect=lambda r: r["join when the audit row cannot be written"]["close"] == [4500, ""]
                and not r["operator"]["out"]["has taken control"])


def mask_takeover_unlogged(r):
    return r


async def sftp_all():
    async def sf(s, sid, m, op, user="u1", role="user", **kw):
        extra = kw.pop("extra", {})
        return await rest(s, m, f"/api/v1/sftp/{sid}/{op}", kind="b", hdrs=headers(user, role, **extra), **kw)

    def lst(r):
        """A listing reduced to what does not depend on the moment: names, kinds, sizes, modes (mtime as a type)."""
        b = r["body"]
        if isinstance(b, dict) and isinstance(b.get("entries"), list):
            b["entries"] = [{**e, "mtime": _num(e.get("mtime"))} for e in b["entries"] if not str(e.get("name", "")).startswith("ssh-")]
            r["headers"].pop("content-length", None)
        return r

    async def before_live(s):
        await setup(s)
        sid = await mk(s)
        out = {}
        out["pending: list"] = await sf(s, sid, "GET", "list")
        out["pending: download"] = await sf(s, sid, "GET", "download", params={"path": "/tmp/hello.txt"})
        out["pending: upload"] = await sf(s, sid, "POST", "upload", data={"path": "/tmp"}, files={"file": ("a.txt", b"x")})
        out["pending: mkdir"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/tmp/a"})
        out["pending: rename"] = await sf(s, sid, "POST", "rename", json_body={"path": "/tmp/a", "new_path": "/tmp/b"})
        out["pending: rm"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/a"})
        out["someone else's"] = await sf(s, sid, "GET", "list", user="u2")
        out["admin is not the owner"] = await sf(s, sid, "GET", "list", user="adm", role="superadmin")
        await s.sql("update za_ssh_sessions set status='active' where id=$1", sid)
        out["active but no connection"] = await sf(s, sid, "GET", "list")
        await s.stub_cfg(resolve={"*": {"actions": [], "credential_ids": []}})
        out["active, grant gone"] = await sf(s, sid, "GET", "list")
        await s.sql("update za_ssh_sessions set status='closed' where id=$1", sid)
        out["closed"] = await sf(s, sid, "GET", "list")
        out["log"] = await slog(s, 0.3)
        return out
    await check("sftp: refused without a live session (each audited)", before_live,
                expect=lambda r: r["pending: list"]["status"] == 409 and r["someone else's"]["status"] == 404)

    async def browse(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        out = {}
        for n, p in {"default": None, "root": "/tmp", "relative dir": "dir1", "trailing slash": "/tmp/dir1/",
                     "dot dot inside": "/tmp/dir1/..", "symlink inside the root": "/tmp/inlink",
                     "symlink out of the root": "/tmp/escape", "symlink out, deeper": "/tmp/escape/ssh",
                     "absolute outside": "/etc", "dot dot out": "../etc", "slash": "/", "prefix trick": "/tmpx",
                     "missing": "/tmp/nope", "a file": "/tmp/hello.txt", "empty": ""}.items():
            out[f"list {n}"] = lst(await sf(s, sid, "GET", "list", params={"path": p} if p is not None else None))
        for n, p in {"file": "/tmp/hello.txt", "relative": "dir1/inner.txt", "through inside symlink": "/tmp/inlink/inner.txt",
                     "directory": "/tmp/dir1", "missing": "/tmp/nope.txt", "outside": "/etc/passwd",
                     "through escaping symlink": "/tmp/escape/passwd", "dot dot": "/tmp/../etc/hostname",
                     "over the 1 GiB limit (sparse 1100 MiB file)": "/tmp/huge.bin"}.items():
            out[f"download {n}"] = await sf(s, sid, "GET", "download", params={"path": p})
        out["log"] = await slog(s, 0.3)
        out["operator"] = (await live.end("exit"))["close"]
        out["after the session: list"] = await sf(s, sid, "GET", "list")
        return out
    await check("sftp: browse and download, confinement to the root", browse, seq=True,
                expect=lambda r: r["list default"]["status"] == 200 and r["download file"]["body"] == "hello-from-target\n"
                and r["list symlink out of the root"]["status"] == 403 and r["download outside"]["status"] == 403
                and r["download through escaping symlink"]["status"] == 403
                and r["download over the 1 GiB limit (sparse 1100 MiB file)"]["status"] == 413)

    async def writes(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        out = {}
        up = lambda path, name, data=b"payload-1\n": sf(s, sid, "POST", "upload", data={"path": path}, files={"file": (name, data)})  # noqa: E731
        out["upload to the root"] = await up("/tmp", "pt-up.txt")
        out["upload read back"] = await sf(s, sid, "GET", "download", params={"path": "/tmp/pt-up.txt"})
        out["upload overwrites"] = await up("/tmp", "pt-up.txt", b"second")
        out["upload relative root"] = await up(".", "pt-up2.txt", b"")
        out["upload name with directories"] = await up("/tmp", "../../etc/pt-up3.txt", b"abc")
        out["upload below the root"] = await up("/tmp/dir1", "pt-up4.txt")
        out["upload via inside symlink"] = await up("/tmp/inlink", "pt-up5.txt")
        out["upload outside"] = await up("/etc", "pt-up6.txt")
        out["upload onto a directory name"] = await up("/tmp", "dir1")
        out["upload big"] = await up("/tmp", "pt-big.bin", bytes(range(256)) * 2048)
        big = await sf(s, sid, "GET", "download", params={"path": "/tmp/pt-big.bin"})
        out["big read back"] = {"status": big["status"], "len": len(big["body"]) if isinstance(big["body"], str) else None,
                                "headers": big["headers"]}
        out["mkdir"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/tmp/pt-dir"})
        out["mkdir again"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/tmp/pt-dir"})
        out["mkdir relative nested"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "pt-dir/sub", "junk": 1})
        out["mkdir parent missing"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/tmp/pt-none/sub"})
        out["mkdir outside"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/etc/pt-dir"})
        out["mkdir through escaping symlink"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/tmp/escape/pt-dir"})
        out["rename"] = await sf(s, sid, "POST", "rename", json_body={"path": "/tmp/pt-up.txt", "new_path": "/tmp/pt-dir/moved.txt"})
        out["rename missing"] = await sf(s, sid, "POST", "rename", json_body={"path": "/tmp/pt-nope", "new_path": "/tmp/pt-x"})
        out["rename out of the root"] = await sf(s, sid, "POST", "rename", json_body={"path": "/tmp/pt-up2.txt", "new_path": "/etc/pt-x"})
        out["rename from outside"] = await sf(s, sid, "POST", "rename", json_body={"path": "/etc/hostname", "new_path": "/tmp/pt-x"})
        out["listing"] = lst(await sf(s, sid, "GET", "list", params={"path": "/tmp/pt-dir"}))
        out["rm file as dir"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-up2.txt", "is_dir": "true"})
        out["rm dir as file"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-dir/sub"})
        out["rm non-empty dir"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-dir", "is_dir": "1"})
        out["rm outside"] = await sf(s, sid, "DELETE", "rm", params={"path": "/etc/hostname"})
        out["rm missing"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-nope", "is_dir": "false"})
        for p, d in (("/tmp/pt-dir/moved.txt", "0"), ("/tmp/pt-dir/sub", "yes"), ("/tmp/pt-dir", "on"), ("/tmp/pt-up2.txt", "off"),
                     ("/tmp/pt-up3.txt", "no"), ("/tmp/pt-big.bin", "False"), ("/tmp/dir1/pt-up4.txt", "0"), ("/tmp/dir1/pt-up5.txt", "0")):
            out[f"rm {p} is_dir={d}"] = await sf(s, sid, "DELETE", "rm", params={"path": p, "is_dir": d})
        out["root afterwards"] = lst(await sf(s, sid, "GET", "list"))
        out["log"] = await slog(s, 0.3)
        out["operator"] = (await live.end("exit"))["close"]
        return out
    await check("sftp: upload (pinned to the root), mkdir, rename, delete", writes, seq=True,
                expect=lambda r: r["upload to the root"]["status"] == 201 and r["upload read back"]["body"] == "payload-1\n"
                and r["upload below the root"]["status"] == 403 and r["big read back"]["len"] is not None
                and not any(e["name"].startswith("pt-") for e in r["root afterwards"]["body"]["entries"]))

    async def grants(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        out = {}

        async def all_ops(tag, **kw):
            out[f"{tag}: list"] = lst(await sf(s, sid, "GET", "list", **kw))
            out[f"{tag}: download"] = await sf(s, sid, "GET", "download", params={"path": "/tmp/hello.txt"}, **kw)
            out[f"{tag}: upload"] = await sf(s, sid, "POST", "upload", data={"path": "/tmp"}, files={"file": ("pt-g.txt", b"g")}, **kw)
            out[f"{tag}: mkdir"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/tmp/pt-gd"}, **kw)
            out[f"{tag}: rename"] = await sf(s, sid, "POST", "rename", json_body={"path": "/tmp/pt-gd", "new_path": "/tmp/pt-gd2"}, **kw)
            out[f"{tag}: rm dir"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-gd2", "is_dir": "true"}, **kw)
            out[f"{tag}: rm file"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-g.txt"}, **kw)
        for tag, g in {
            "sftp only": {"actions": ["ssh", "sftp"], "credential_ids": ["c-alice"]},
            "download only": {"actions": ["ssh", "download"], "credential_ids": ["c-alice"]},
            "upload + sftp": {"actions": ["upload", "sftp"], "credential_ids": ["c-alice"]},
            "ssh only": {"actions": ["ssh"], "credential_ids": ["c-alice"]},
            "no actions, a credential (unrestricted)": {"actions": [], "credential_id": "c-alice"},
            "no grant at all": {"actions": [], "credential_ids": []},
        }.items():
            await s.stub_cfg(resolve={"*": g})
            await all_ops(tag)
        await s.stub_cfg(resolve={"*": {"__status": 500}})
        out["identity down: list"] = await sf(s, sid, "GET", "list")
        out["identity down: download"] = await sf(s, sid, "GET", "download", params={"path": "/tmp/hello.txt"})
        out["log"] = await slog(s, 0.3)
        out["operator"] = (await live.end("exit"))["close"]
        return out
    await check("sftp: each action needs its own grant", grants, seq=True,
                expect=lambda r: r["sftp only: list"]["status"] == 200 and r["sftp only: download"]["status"] == 403
                and r["download only: download"]["status"] == 200 and r["download only: list"]["status"] == 403
                and r["no grant at all: list"]["status"] == 403 and r["ssh only: upload"]["status"] == 403)

    async def elevated(s):
        await setup(s)
        E = {"X_Elevated_Until": str(int(time.time()) + 600)}
        sid = await mk(s, "h1", "c-alice", user="adm", role="admin", **E)
        live = await Live(s, sid, user="adm", role="admin").up()
        await s.stub_cfg(resolve={"*": {"actions": [], "credential_ids": []}})
        out = {}
        out["elevated admin, no grant: list"] = lst(await sf(s, sid, "GET", "list", user="adm", role="admin", extra=E))
        out["elevated admin, no grant: download"] = await sf(s, sid, "GET", "download", params={"path": "/tmp/hello.txt"},
                                                             user="adm", role="admin", extra=E)
        out["same admin, elevation over"] = await sf(s, sid, "GET", "list", user="adm", role="admin",
                                                    extra={"X_Elevated_Until": str(int(time.time()) - 1)})
        out["same admin, no elevation header"] = await sf(s, sid, "GET", "list", user="adm", role="admin")
        await s.stub_cfg(resolve={"*": {"actions": ["ssh"], "credential_ids": ["c-alice"]}})
        out["elevated admin, action not granted"] = await sf(s, sid, "GET", "download", params={"path": "/tmp/hello.txt"},
                                                             user="adm", role="admin", extra=E)
        out["log"] = await slog(s, 0.3)
        out["operator"] = (await live.end("exit"))["close"]
        out["db"] = await dbsnap(s, sid)
        return out
    await check("sftp: elevation stands in for a grant", elevated, seq=True,
                expect=lambda r: r["elevated admin, no grant: list"]["status"] == 200 and r["same admin, elevation over"]["status"] == 403
                and r["db"]["row"]["elevation_used"] is True)

    async def unaudited(s):
        await setup(s)
        sid = await mk(s)
        live = await Live(s, sid).up()
        await s.stub_cfg(audit_status=500)
        out = {}
        out["list (not critical)"] = lst(await sf(s, sid, "GET", "list"))
        out["download"] = await sf(s, sid, "GET", "download", params={"path": "/tmp/hello.txt"})
        out["escape"] = await sf(s, sid, "GET", "list", params={"path": "/etc"})
        out["upload"] = await sf(s, sid, "POST", "upload", data={"path": "/tmp"}, files={"file": ("pt-na.txt", b"written before the row")})
        out["mkdir (not critical)"] = await sf(s, sid, "POST", "mkdir", json_body={"path": "/tmp/pt-nad"})
        out["delete dir"] = await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-nad", "is_dir": "true"})
        await s.stub_cfg(audit_status=200)
        out["what is left"] = lst(await sf(s, sid, "GET", "list"))
        out["cleanup"] = [(await sf(s, sid, "DELETE", "rm", params={"path": "/tmp/pt-na.txt"}))["status"]]
        out["log"] = await slog(s, 0.3)
        out["operator"] = (await live.end("exit"))["close"]
        return out
    await check("sftp: a transfer that cannot be audited does not happen", unaudited, seq=True,
                expect=lambda r: r["download"]["status"] == 500 and r["list (not critical)"]["status"] == 200)


async def strict_hostkeys():
    """The 'b' instances: SSH_KNOWN_HOSTS_PATH set. sshd1 plain entry, sshd2 hashed entry, sshd3 listed with
    another server's key, sshd4 listed with its RSA key only, [sshd1]:2222 for another port; no entry by IP."""
    ok = {"listed by name": "h1", "listed hashed": "h2", "listed with its RSA key only": "h4"}
    for n, h in ok.items():
        await check(f"host key: {n} -> connects", lambda s, h=h: term(s, host=h, kind="b", script=s_basic), expect=_connected)
    bad = {"key changed": "h3", "only listed by name, connecting by IP": "hip"}
    for n, h in bad.items():
        await check(f"host key: {n} -> refused", lambda s, h=h: term(s, host=h, kind="b", script=s_basic), mask=mask_ssh_detail,
                    expect=lambda r: r["ws"]["close"] == [4502, ""] and r["db"]["row"]["status"] == "error" and not r["ws"]["out"]["MARK_42"])
    await check("host key: every hop is verified (hashed hop, plain target)", lambda s: term(s, host="hz", kind="b", script=s_basic),
                expect=_connected)
    await check("host key: two hops incl. the RSA-only one", lambda s: term(s, host="hz2", kind="b", script=s_basic), expect=_connected)
    await check("host key: a hop with a changed key -> refused", lambda s: term(s, host="hzuntrusted", kind="b", script=s_basic),
                mask=mask_gateway, expect=lambda r: r["ws"]["close"] == [4502, ""] and not r["ws"]["out"]["MARK_42"])

    async def wording(s):
        r = await term(s, host="h3", kind="b", script=s_basic)
        f = [json.loads(x) for x in r["ws"]["control"] if isinstance(x, str) and '"error"' in x]
        return {"says the key is not trusted": bool(f) and "not trusted" in f[0].get("detail", "").lower(),
                "row": "not trusted" in (r["db"]["row"]["error_message"] or "").lower()}
    await check("host key: the refusal names the reason on both sides", wording, expect=lambda r: all(r.values()))


async def ssh_wording():
    """The library's own reason text, compared word for word. A difference here is a KNOWN-DIFF, not a failure."""
    cases = {"wrong password": dict(cred="c-alice-bad"), "key not authorized": dict(cred="c-mallory"),
             "credential of an unknown type": dict(cred="c-odd"), "name does not resolve": dict(host="hdead"),
             "port refused": dict(host="hport"), "host key changed": dict(host="h3", kind="b"),
             "gateway login fails": dict(host="hzbad"), "gateway without credential": dict(host="hznocred")}
    if not _selected("wording"):
        return
    for n, kw in cases.items():
        got = []
        for s in SIDES:
            r = await term(s, script=s_basic, **kw)
            msg = [json.loads(x).get("message") for x in r["ws"]["control"] if isinstance(x, str) and '"error"' in x]
            got.append(msg[0] if msg else None)
        if len(set(got)) > 1:
            known_diff(f"{DETAIL_NOTE}. [{n}] py: {got[0]!r} | rs: {got[-1]!r}")
        else:
            print(f"ok   wording: {n}: {got[0]!r}")


async def reaper_seed():
    for s in SIDES:
        await s.sql("delete from za_ssh_sessions where id in ('reap-old', 'reap-new', 'reap-active')")
        await s.sql("insert into za_ssh_sessions (id, user_id, username, host_id, host_name, credential_id, status, client_ip, "
                    "started_at, error_message, elevation_used) values "
                    "('reap-old', 'r', 'r', 'h1', 'x', 'c', 'pending', '', now() - interval '1 hour', '', false), "
                    "('reap-new', 'r', 'r', 'h1', 'x', 'c', 'pending', '', now() + interval '1 hour', '', false), "
                    "('reap-active', 'r', 'r', 'h1', 'x', 'c', 'active', '', now() - interval '1 hour', '', false)")


async def reaper_check(t0: float):
    async def reaped(s):
        for _ in range(40):
            if (await dbsnap(s, "reap-old"))["row"]["status"] != "pending":
                break
            await asyncio.sleep(2)
        return {k: (await dbsnap(s, k))["row"] for k in ("reap-old", "reap-new", "reap-active")}
    await check("reaper: a session never connected is closed after PENDING_REAP_SECONDS; others are left", reaped,
                expect=lambda r: r["reap-old"]["status"] == "closed" and r["reap-old"]["error_message"] == "abandoned — never connected"
                and r["reap-new"]["status"] == "pending" and r["reap-active"]["status"] == "active")


async def main():
    SIDES.append(Side("py"))
    if not SKIP_RS:
        SIDES.append(Side("rs"))
    t0 = time.time()
    await reaper_seed()
    for group in (http_matrix, rest_sessions, ws_handshake, ws_connect, ws_frames, ws_policy, ws_lifecycle, ws_revocation, ws_holders, ws_expiry,
                  spectating, sftp_all, strict_hostkeys, ssh_wording):
        try:
            await group()
        except Exception:
            RESULTS["fails"] += 1
            print(f"FAIL group {group.__name__} aborted: " + " | ".join(traceback.format_exc(limit=6).strip().splitlines()[-4:]))
    await reaper_check(t0)
    print(f"elapsed: {time.time() - t0:.0f}s")
    print(f"checks: {RESULTS['checks']}  known-diffs: {len(KNOWN)}  FAILS: {RESULTS['fails']}")


if __name__ == "__main__":
    asyncio.run(main())
