"""gateway_identity_header for the parity scenarios.

Since 4.2.0-alpha.12 an X-Gateway-Identity token is good for one request only: its method
and URL path are signed into it (core/libs/servicetoken/gateway.py, review L-6). The
scenarios build their identity headers once and reuse them for many requests, so this
stand-in returns a placeholder and the real token is minted when httpx sends the request,
for exactly that request, as api-gateway does. Pass method and path to mint at once (raw
sockets, websockets, a token that is deliberately for another request).

    from gwbind import gateway_identity_header        # instead of libs.servicetoken.gateway
"""
import base64
import json

import httpx
from libs.servicetoken import gateway as _gw

HEADER = _gw.HEADER
_MARK = "bind."


def gateway_identity_header(service, headers, private_key, method=None, path=None):
    if method is not None:
        return _gw.gateway_identity_header(service, headers, private_key, method, path)
    if not private_key:
        return {}
    packed = json.dumps([service, {k: v for k, v in dict(headers).items()}, private_key], default=str)
    return {HEADER: _MARK + base64.urlsafe_b64encode(packed.encode()).decode()}


def bind(request: httpx.Request) -> None:
    """Replace a placeholder with the token for this request. Anything else (a forged,
    tampered or real token) goes out as it is."""
    value = request.headers.get(HEADER)
    if not value or not value.startswith(_MARK):
        return
    try:
        service, headers, key = json.loads(base64.urlsafe_b64decode(value[len(_MARK):]))
    except ValueError:
        return
    request.headers[HEADER] = _gw.gateway_identity_header(service, headers, key, request.method, request.url.path)[HEADER]


def _patch(cls):
    send = cls.send

    if cls is httpx.AsyncClient:
        async def bound(self, request, *a, **kw):
            bind(request)
            return await send(self, request, *a, **kw)
    else:
        def bound(self, request, *a, **kw):
            bind(request)
            return send(self, request, *a, **kw)
    cls.send = bound


_patch(httpx.Client)
_patch(httpx.AsyncClient)


def bound(headers: dict, method: str, path: str) -> dict:
    """`headers` with a placeholder replaced by the token for this request: for callers
    that do not send through httpx (raw sockets, the websockets library). `path` is the
    URL path as sent (percent-encoded or not; no query)."""
    from urllib.parse import unquote

    out = dict(headers)
    for k in list(out):
        v = out[k]
        if k.lower() == HEADER.lower() and isinstance(v, str) and v.startswith(_MARK):
            try:
                service, idh, key = json.loads(base64.urlsafe_b64decode(v[len(_MARK):]))
            except ValueError:
                continue
            out[k] = _gw.gateway_identity_header(service, idh, key, method, unquote(path.split("?", 1)[0]))[HEADER]
    return out
