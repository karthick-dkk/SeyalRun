"""User identity, signed by api-gateway.

Services authorize users from X-User-* headers (id, role, scopes, elevation)
that api-gateway sets after it authenticates the user. Every service holds
SERVICE_JWT_SECRET, so before 4.1 any compromised service could call another
one directly with `X-User-Role: superadmin` and be believed.

Now the gateway also sends X-Gateway-Identity: a short-lived Ed25519 token
signed with api-gateway's own key (GATEWAY_SIGNING_KEY), audience
`<service>/user`, whose `idh` claim carries those header values and whose `m`
and `p` claims name the one request it was made for (method and URL path, as
the service receives them: 4.2 security review L-6, so a token seen on the
internal network cannot be replayed against another route or with another
method while it is still fresh). The GatewayIdentity middleware on each service:

- always removes inbound identity headers;
- puts them back only from a verified gateway token whose `m` and `p` are this
  request's (a WebSocket upgrade is a GET; the path is compared percent-decoded,
  without the query);
- 403 for a gateway token that does not verify, 503 when the service has no
  GATEWAY_SIGNING_PUB (fail closed).

A request without the token simply has no user: routes that need one refuse it
as they would any anonymous call. Pure ASGI, so WebSocket upgrades are covered
too (Starlette's http middleware skips them).
"""

from __future__ import annotations

import json
import logging

from .signed import mint_signed, verify_signed
from .token import ServiceTokenError

GATEWAY = "api-gateway"
HEADER = "X-Gateway-Identity"
IDENTITY_HEADERS = (
    "x-user-id", "x-user-role", "x-user-real-role", "x-user-name",
    "x-kiosk-host-id", "x-user-scopes", "x-elevated-until",
)
_HEADER_B = HEADER.lower().encode()
_IDENTITY_B = {h.encode() for h in IDENTITY_HEADERS}

log = logging.getLogger("libs.servicetoken.gateway")


def audience(service: str) -> str:
    return f"{service}/user"


def bound_to(claims: dict, method: str, path: str) -> bool:
    """Was this token made for this request? Both claims must be present strings."""
    m, p = claims.get("m"), claims.get("p")
    return isinstance(m, str) and isinstance(p, str) and m == method.upper() and p == path


def gateway_identity_header(service: str, headers: dict[str, str], private_key: str,
                            method: str, path: str) -> dict[str, str]:
    """{X-Gateway-Identity: token} carrying the identity headers in `headers`
    (matched case-insensitively), for one request: `method` and the percent-decoded
    URL `path` the service will receive (no query). {} without a key: the service then
    sees no user."""
    if not private_key:
        return {}
    idh = {k.lower(): str(v) for k, v in headers.items() if k.lower() in IDENTITY_HEADERS and v not in (None, "")}
    return {HEADER: mint_signed(GATEWAY, audience(service), private_key,
                                claims={"idh": idh, "m": method.upper(), "p": path})}


class GatewayIdentity:
    """ASGI middleware; add it LAST (outermost) so everything below sees the
    rebuilt headers. `public_key` is a callable returning GATEWAY_SIGNING_PUB."""

    def __init__(self, app, service: str, public_key):
        self.app, self.service, self.public_key = app, service, public_key

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        kept, stripped, token = [], [], None
        for k, v in scope.get("headers", []):
            lk = k.lower()
            if lk in _IDENTITY_B:
                if v:
                    stripped.append(lk.decode())
            elif lk == _HEADER_B:
                token = v.decode("latin-1")
            else:
                kept.append((k, v))
        if token:
            pub = self.public_key() or ""
            if not pub:
                return await _refuse(scope, receive, send, 503, "gateway identity key is not configured")
            try:
                claims = verify_signed(token, audience(self.service), {GATEWAY: pub}, {GATEWAY})
            except ServiceTokenError as exc:
                log.warning("refused a gateway identity token: %s", exc,
                            extra={"event_type": "gateway_identity_refused", "path": scope.get("path")})
                return await _refuse(scope, receive, send, 403, "gateway identity not accepted")
            # A WebSocket upgrade is a GET; scope["path"] is already percent-decoded.
            method = scope.get("method", "GET") if scope["type"] == "http" else "GET"
            if not bound_to(claims, method, scope.get("path") or ""):
                log.warning("refused a gateway identity token made for another request",
                            extra={"event_type": "gateway_identity_refused", "path": scope.get("path")})
                return await _refuse(scope, receive, send, 403, "gateway identity not accepted")
            idh = claims.get("idh") or {}
            if not isinstance(idh, dict):
                return await _refuse(scope, receive, send, 403, "gateway identity not accepted")
            for k, v in idh.items():
                if k in IDENTITY_HEADERS:
                    kept.append((k.encode(), str(v).encode("latin-1", "replace")))
        elif stripped:
            log.warning("dropped identity headers sent without a gateway signature: %s", ",".join(sorted(stripped)),
                        extra={"event_type": "gateway_identity_missing", "path": scope.get("path")})
        scope = dict(scope)
        scope["headers"] = kept
        return await self.app(scope, receive, send)


async def _refuse(scope, receive, send, status: int, detail: str) -> None:
    if scope["type"] == "websocket":
        await receive()  # the websocket.connect message
        await send({"type": "websocket.close", "code": 4403 if status == 403 else 1011})
        return
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
