"""Python vs Rust terminal-service, differential run over real HTTP and WebSocket sessions.

Started by run_terminal_parity.sh inside the python image on network stack_seyalrun_net. Every scenario is run
against BOTH sides (own database, own request-recording stub, same throw-away sshd targets); the normalized
results must be equal. Output ends with "FAILS: n".

Known, deliberate differences are printed as KNOWN-DIFF and are not failures.
"""

from __future__ import annotations

import asyncio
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
from libs.servicetoken.gateway import gateway_identity_header  # noqa: E402

PFX = os.environ.get("PFX", "sr-terminal")
PRIV = os.environ.get("GATEWAY_TEST_PRIV", "")
SECRET = os.environ.get("SERVICE_JWT_SECRET", "")
DBPW = os.environ.get("DB_PASSWORD", "")
SKIP_RS = bool(os.environ.get("SKIP_RS"))
SERVICE = "terminal-service"
IPS = open("/fx/ips.txt").read().split() if os.path.exists("/fx/ips.txt") else []
HOST1, HOST2, HOST3 = f"{PFX}-sshd1", f"{PFX}-sshd2", f"{PFX}-sshd3"
IP1, IP2, IP3 = (IPS + ["", "", ""])[:3]

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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
    return {"X-Service-Token": mint("api-gateway", aud, SECRET if valid else "wrong-secret")}


def headers(user: str | None = "u1", role: str = "user", token=True, **extra) -> dict[str, str]:
    h = {}
    if token:
        h.update(svc_token())
    h.update(identity(user, role, **extra))
    return h


async def rest(side: Side, method: str, path: str, *, kind="a", hdrs=None, json_body=None, content=None, params=None,
               files=None, data=None, ctype=None, timeout=30.0):
    async with httpx.AsyncClient(timeout=timeout) as c:
        r = await c.request(method, side.url(path, kind), headers=hdrs or {}, json=json_body, content=content,
                            params=params, files=files, data=data)
    try:
        body = r.json()
    except Exception:
        body = r.text
    keep = {k: v for k, v in r.headers.items() if k.lower() in ("content-type", "content-disposition", "content-length")}
    return {"status": r.status_code, "body": body, "headers": keep, "raw": r.content}


class Closed(Exception):
    pass


async def ws_session(side: Side, path: str, *, kind="a", hdrs=None, script=None, timeout=20.0):
    """Open a WebSocket, run `script(ws)` (async, may send/recv), return what the client saw.

    Result: {"refused": http status} when the handshake was rejected, else
    {"accepted": True, "frames": [...], "close": (code, reason) or None, ...script result...}."""
    out: dict = {}
    try:
        async with websockets.connect(side.wsurl(path, kind), additional_headers=hdrs or {}, open_timeout=timeout,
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
                    out["close"] = (rc.code, rc.reason) if rc else "ABRUPT(1006)"
            # drain until the server closes (bounded)
            if "close" in out:
                return out
            try:
                while True:
                    m = await asyncio.wait_for(ws.recv(), 6)
                    frames.append(m if isinstance(m, str) else ("bytes", len(m)))
            except asyncio.TimeoutError:
                out["close"] = "STILL OPEN"
            except websockets.ConnectionClosed as e:
                rc = e.rcvd
                out["close"] = (rc.code, rc.reason) if rc else None
    except websockets.InvalidStatus as e:
        out["refused"] = e.response.status_code
    except websockets.InvalidHandshake as e:
        out["refused"] = type(e).__name__
    except (OSError, asyncio.TimeoutError) as e:
        out["refused"] = f"{type(e).__name__}"
    return out


# --------------------------------------------------------------------------- normalization
class Norm:
    """Replace uuids / timestamps by stable placeholders, per side, in order of appearance."""

    def __init__(self):
        self.ids: dict[str, str] = {}

    def s(self, text: str) -> str:
        def rep(m):
            return self.ids.setdefault(m.group(0), f"<uuid{len(self.ids)}>")

        text = UUID_RE.sub(rep, text)
        text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?", "<ts>", text)
        return text

    def v(self, x):
        if isinstance(x, str):
            return self.s(x)
        if isinstance(x, list):
            return [self.v(i) for i in x]
        if isinstance(x, tuple):
            return [self.v(i) for i in x]
        if isinstance(x, dict):
            return {self.s(str(k)): self.v(v) for k, v in x.items()}
        if isinstance(x, bytes):
            return self.s(x.decode("latin-1"))
        return x


# --------------------------------------------------------------------------- check registry
RESULTS = {"checks": 0, "fails": 0}
KNOWN: list[str] = []


def known_diff(msg: str):
    KNOWN.append(msg)
    print(f"KNOWN-DIFF: {msg}")


async def check(name: str, fn, *, sides=None, expect=None, normalize=True):
    """Run `fn(side)` on both sides and compare the normalized results."""
    sides = sides or SIDES
    results = []
    for s in sides:
        n = Norm()
        try:
            r = await fn(s)
        except Exception:
            r = {"EXC": traceback.format_exc(limit=3).strip().splitlines()[-1]}
        results.append(json.loads(json.dumps(n.v(r) if normalize else r, default=repr, sort_keys=True)))
    RESULTS["checks"] += 1
    ok = all(r == results[0] for r in results[1:])
    if ok and expect is not None:
        try:
            ok = bool(expect(results[0]))
        except Exception:
            ok = False
        if not ok:
            print(f"FAIL {name}: result did not meet the scenario's own expectation (both sides alike)")
            print("   ", json.dumps(results[0], sort_keys=True)[:1500])
            RESULTS["fails"] += 1
            return results[0]
    if ok:
        print(f"ok   {name}")
    else:
        RESULTS["fails"] += 1
        print(f"FAIL {name}")
        for s, r in zip(sides, results):
            print(f"   [{s.name}] {json.dumps(r, sort_keys=True)[:2500]}")
    return results[0]


SIDES: list[Side] = []
