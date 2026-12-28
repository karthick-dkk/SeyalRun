"""The address the rate limit is keyed on (4.2 security review L-3).

Every request reaches the gateway through edge-proxy, so the TCP peer is the proxy's
address for everybody: a rate limit keyed on it puts every anonymous caller in ONE bucket
(one noisy client locks all the others out of login) and tells nothing about who to slow
down. edge-proxy overwrites X-Real-IP with the address it accepted the connection from;
that header is believed only when the peer is the edge proxy (RATE_LIMIT_TRUSTED_PROXIES:
addresses, CIDRs or host names), so a caller that reaches the gateway some other way
cannot pick its own bucket. Anything else falls back to the peer address.

Rust: rust/crates/api-gateway/src/clientip.rs. Shared cases:
rust/crates/api-gateway/tests/client_ip_cases.json.
"""
from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import time

RESOLVE_TTL_SECONDS = 30.0
_cache: dict[str, tuple[float, list[str]]] = {}


def _addr(text: str):
    if "%" in text:      # a scoped IPv6 address: Rust's parser has no such form
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _is_trusted(peer, entry: str) -> bool:
    entry = entry.strip()
    if "/" in entry:
        base, _, bits = entry.partition("/")
        if not (bits.isascii() and bits.isdigit()) or _addr(base.strip()) is None:   # "/24", never a netmask
            return False
        entry = f"{base.strip()}/{bits}"
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
        return peer.version == net.version and peer in net
    return _addr(entry) == peer


def client_ip(peer: str, real_ip: str | None, trusted: list[str]) -> str:
    """`real_ip` (the X-Real-IP header) when `peer` is a trusted proxy and the header is
    one address; else `peer`."""
    p = _addr(peer)
    if p is None or not any(_is_trusted(p, t) for t in trusted):
        return peer
    named = (real_ip or "").strip()
    return named if _addr(named) is not None else peer


def entries(spec: str) -> list[str]:
    return [e.strip() for e in (spec or "").split(",") if e.strip()]


def is_literal(entry: str) -> bool:
    """An address or CIDR (anything else is a host name to resolve)."""
    return "/" in entry or _addr(entry) is not None


async def trusted(spec: str) -> list[str]:
    """`spec` with its host names resolved (cached for RESOLVE_TTL_SECONDS). A name that
    does not resolve trusts nobody: the limit is then keyed on the peer, as before."""
    now = time.monotonic()
    hit = _cache.get(spec)
    if hit and now - hit[0] < RESOLVE_TTL_SECONDS:
        return hit[1]
    out: list[str] = []
    for e in entries(spec):
        if is_literal(e):
            out.append(e)
            continue
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(e, None)
        except OSError:
            continue
        out.extend(sorted({i[4][0] for i in infos}))
    _cache[spec] = (now, out)
    return out


# The client address of the request being served: what a Personal Access Token is checked
# against (its owner's login IP restrictions, review L-2). Set by ClientAddress below.
current: contextvars.ContextVar[str] = contextvars.ContextVar("client_ip", default="")


class ClientAddress:
    """ASGI middleware: work out the client address once per request or upgrade."""

    def __init__(self, app, spec):
        self.app, self.spec = app, spec

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            peer = (scope.get("client") or ("", 0))[0] or ""
            named = next((v.decode("latin-1") for k, v in scope.get("headers") or [] if k == b"x-real-ip"), None)
            spec = self.spec() if callable(self.spec) else self.spec
            current.set(client_ip(peer, named, await trusted(spec)))
        await self.app(scope, receive, send)
