"""X-User-* headers are trusted only when api-gateway signed them.

Every service holds SERVICE_JWT_SECRET, so before this any compromised service
could call another directly with `X-User-Role: superadmin` and be believed.
libs/servicetoken/gateway.py strips inbound identity headers and rebuilds them
only from a token signed with api-gateway's own Ed25519 key.
"""

from __future__ import annotations

import asyncio
import base64
import re
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

import jwt  # noqa: E402
from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from libs.servicetoken.gateway import GatewayIdentity, audience, gateway_identity_header  # noqa: E402
from libs.servicetoken.signed import mint_signed  # noqa: E402

CORE = Path(__file__).resolve().parents[1]
SERVICES = ["identity-service", "inventory-service", "terminal-service", "recording-service",
            "automation-service", "zabbix-integration-service", "metrics-service", "posture-service"]


def _pair():
    k = Ed25519PrivateKey.generate()
    return (base64.b64encode(k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())).decode(),
            base64.b64encode(k.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).decode())


GW, OTHER = _pair(), _pair()
ADMIN = {"X-User-Id": "u-1", "X-User-Role": "superadmin", "X-User-Real-Role": "superadmin",
         "X-User-Name": "Admin", "X-Elevated-Until": "1999999999"}


def _run(headers: dict, pub=GW[1], kind="http", service="inventory-service", method="GET", path="/api/v1/x"):
    """Drive the middleware once; return (status sent, headers the app saw)."""
    seen, sent = {}, {}

    async def app(scope, receive, send):
        seen.update({k.decode(): v.decode() for k, v in scope["headers"]})
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive():
        return {"type": "websocket.connect"} if kind == "websocket" else {"type": "http.request", "body": b""}

    async def send(msg):
        if msg["type"] == "http.response.start":
            sent["status"] = msg["status"]
        elif msg["type"] == "websocket.close":
            sent["status"] = msg["code"]

    scope = {"type": kind, "path": path, "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
    if kind == "http":
        scope["method"] = method
    asyncio.run(GatewayIdentity(app, service, lambda: pub)(scope, receive, send))
    return sent.get("status"), seen


def test_signed_identity_is_rebuilt():
    status, seen = _run({"X-Service-Token": "t", **ADMIN, **gateway_identity_header("inventory-service", ADMIN, GW[0], "GET", "/api/v1/x")})
    assert status == 200
    assert seen["x-user-role"] == "superadmin" and seen["x-user-id"] == "u-1" and seen["x-elevated-until"] == "1999999999"
    assert seen["x-service-token"] == "t"


def test_unsigned_identity_headers_are_dropped():
    """What a compromised service does: HS256 token plus self-asserted admin."""
    status, seen = _run({"X-Service-Token": "t", **ADMIN})
    assert status == 200
    assert not any(k.startswith("x-user-") or k == "x-elevated-until" for k in seen)


def test_headers_beside_a_valid_token_are_replaced_not_merged():
    signed = gateway_identity_header("inventory-service", {"X-User-Id": "u-2", "X-User-Role": "user"}, GW[0], "GET", "/api/v1/x")
    _, seen = _run({**signed, "X-User-Role": "superadmin", "X-Elevated-Until": "1999999999"})
    assert seen["x-user-role"] == "user" and "x-elevated-until" not in seen


@pytest.mark.parametrize("forge", ["other_key", "other_audience", "hs256", "expired", "not_identity_header"])
def test_forged_gateway_tokens_are_refused(forge):
    now = int(time.time())
    if forge == "other_key":
        tok = gateway_identity_header("inventory-service", ADMIN, OTHER[0], "GET", "/api/v1/x")["X-Gateway-Identity"]
    elif forge == "other_audience":  # a token the gateway made for another service, replayed here
        tok = gateway_identity_header("metrics-service", ADMIN, GW[0], "GET", "/api/v1/x")["X-Gateway-Identity"]
    elif forge == "hs256":
        tok = jwt.encode({"iss": "api-gateway", "aud": audience("inventory-service"), "iat": now, "exp": now + 60,
                          "idh": {"x-user-role": "superadmin"}}, "shared-secret", algorithm="HS256")
    elif forge == "expired":
        tok = mint_signed("api-gateway", audience("inventory-service"), GW[0], ttl_seconds=-5,
                          claims={"idh": {"x-user-role": "superadmin"}})
    else:  # a valid token cannot smuggle a non-identity header such as X-Service-Token
        tok = mint_signed("api-gateway", audience("inventory-service"), GW[0],
                          claims={"idh": {"x-service-token": "forged", "x-user-role": "user"}, "m": "GET", "p": "/api/v1/x"})
        status, seen = _run({"X-Gateway-Identity": tok})
        assert status == 200 and "x-service-token" not in seen and seen["x-user-role"] == "user"
        return
    status, seen = _run({"X-Gateway-Identity": tok, **ADMIN})
    assert status == 403 and not seen


def test_a_token_is_good_for_one_request_only():
    """L-6: method and path are signed in. A token read off the internal network cannot
    be replayed against another route, or with another method, while it is fresh."""
    signed = gateway_identity_header("inventory-service", ADMIN, GW[0], "post", "/api/v1/credentials/a b")
    ok = dict(method="POST", path="/api/v1/credentials/a b")
    status, seen = _run(signed, **ok)
    assert status == 200 and seen["x-user-role"] == "superadmin"
    for kw in (dict(ok, method="GET"), dict(ok, method="DELETE"), dict(ok, path="/api/v1/credentials"),
               dict(ok, path="/api/v1/credentials/a b/reveal"), dict(ok, path="/api/v1/users"), dict(ok, path="/")):
        status, seen = _run({**signed, **ADMIN}, **kw)
        assert status == 403 and not seen, kw
    # a WebSocket upgrade is a GET of its path
    ws = gateway_identity_header("terminal-service", ADMIN, GW[0], "GET", "/ws/ssh/s1")
    assert _run(ws, kind="websocket", service="terminal-service", path="/ws/ssh/s1")[1]["x-user-id"] == "u-1"
    assert _run(ws, kind="websocket", service="terminal-service", path="/ws/ssh/s2")[0] == 4403
    # a token that names no request (an older gateway), or names it oddly, is not accepted
    for claims in ({}, {"m": "GET"}, {"p": "/api/v1/x"}, {"m": "get", "p": "/api/v1/x"}, {"m": 1, "p": "/api/v1/x"},
                   {"m": "GET", "p": ["/api/v1/x"]}):
        tok = mint_signed("api-gateway", audience("inventory-service"), GW[0], claims={"idh": {"x-user-role": "admin"}, **claims})
        status, seen = _run({"X-Gateway-Identity": tok})
        assert status == 403 and not seen, claims


def test_the_gateway_binds_every_token_it_mints():
    gw = CORE / "services/api-gateway/app"
    for f, needle in (("proxy.py", 'request.method, f"/api/v1/{path}")'), ("ws_proxy.py", '"GET", f"/ws/{path}")'),
                      ("collectors.py", '"GET", f"/api/v1{path}".split("?", 1)[0])'), ("main.py", '"GET", "/api/v1/roles")')):
        assert needle in (gw / f).read_text(), f
    assert (gw / "proxy.py").read_text().count('_system_identity("inventory-service", "GET", "/api/v1/hosts")') == 3
    rs = CORE.parent / "rust/crates"
    for svc in ("automation-service", "identity-service", "inventory-service", "metrics-service", "posture-service",
                "recording-service", "terminal-service", "zabbix-integration-service"):
        src = (rs / svc / "src/main.rs").read_text()
        at = src.index("apply_gateway_identity(")
        assert re.search(r"gw_method, &gw_path|&gw_method,\s+&gw_path|method\.as_str\(\),\s+uri\.path\(\)", src[at:at + 300]), svc


def test_another_service_cannot_sign_as_gateway():
    tok = mint_signed("posture-service", audience("inventory-service"), OTHER[0], claims={"idh": {"x-user-role": "admin"}})
    assert _run({"X-Gateway-Identity": tok})[0] == 403


def test_missing_verify_key_fails_closed():
    signed = gateway_identity_header("inventory-service", ADMIN, GW[0], "GET", "/api/v1/x")
    assert _run(signed, pub="")[0] == 503


def test_websocket_upgrades_are_covered():
    status, seen = _run({**ADMIN}, kind="websocket")
    assert "x-user-role" not in seen
    bad = gateway_identity_header("inventory-service", ADMIN, OTHER[0], "GET", "/api/v1/x")
    assert _run(bad, kind="websocket")[0] == 4403


def test_every_service_installs_it_outermost():
    for svc in SERVICES:
        src = (CORE / f"services/{svc}/app/main.py").read_text()
        m = re.search(r'app\.add_middleware\(GatewayIdentity, service="([^"]+)"', src)
        assert m and m.group(1) == svc, svc
        after = src[m.end():]
        assert not re.search(r"add_middleware|\.middleware\(", after), f"{svc}: middleware added after GatewayIdentity"


def test_gateway_signs_everything_it_forwards():
    gw = CORE / "services/api-gateway/app"
    for f in ("proxy.py", "ws_proxy.py", "collectors.py"):
        assert "gateway_identity_header(" in (gw / f).read_text(), f
    # Nothing but the gateway sets user headers on an outgoing call.
    for svc in SERVICES:
        for f in (CORE / f"services/{svc}/app").rglob("*.py"):
            src = f.read_text()
            hits = re.findall(r'["\']X-(?:User-[A-Za-z-]+|Elevated-Until|Kiosk-Host-Id)["\']\s*:', src)
            assert not hits, f"{f.relative_to(CORE)} sets a user header itself"


def test_real_route_refuses_self_asserted_admin(tmp_path):
    """inventory's admin-only route, behind the middleware, with the database stubbed."""
    for m in ("fastapi", "sqlalchemy", "pydantic_settings"):
        pytest.importorskip(m)
    import importlib
    import importlib.util
    import os
    import sys

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from libs.servicetoken import mint

    secret = "s" * 64
    mp = pytest.MonkeyPatch()
    for k, v in {"DB_ENGINE": "postgres", "DB_PASSWORD": "x", "SERVICE_JWT_SECRET": secret, "JWT_SECRET": secret,
                 "ZA_VAULT_PASSWORD": secret, "ZA_VAULT_SALT": "0" * 32, "LOG_PATH": os.devnull}.items():
        mp.setenv(k, v)
    alias = "inv_gwid_app"
    root = CORE / "services/inventory-service/app"
    spec = importlib.util.spec_from_file_location(alias, root / "__init__.py", submodule_search_locations=[str(root)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    from libs.dbcore import Base
    before = set(Base.metadata.tables)
    try:
        importlib.import_module(f"{alias}.config").get_settings.cache_clear()
        creds = importlib.import_module(f"{alias}.api.credentials")
        database = importlib.import_module(f"{alias}.database")

        class _Rows:
            async def execute(self, *_a, **_k):
                class R:
                    def scalars(self):
                        return self

                    def all(self):
                        return []
                return R()

        async def no_db():
            yield _Rows()

        api = FastAPI()
        api.include_router(creds.router, prefix="/api/v1")
        api.dependency_overrides[database.get_session] = no_db
        api.add_middleware(GatewayIdentity, service="inventory-service", public_key=lambda: GW[1])
        c = TestClient(api)
        hs = {"X-Service-Token": mint("posture-service", "inventory-service", secret)}
        assert c.get("/api/v1/credentials/weak", headers={**hs, "X-User-Role": "superadmin"}).status_code == 403
        signed = gateway_identity_header("inventory-service", {"X-User-Id": "u", "X-User-Role": "admin"}, GW[0],
                                        "GET", "/api/v1/credentials/weak")
        assert c.get("/api/v1/credentials/weak", headers={**hs, **signed}).status_code == 200
    finally:
        for k in [k for k in sys.modules if k == alias or k.startswith(alias + ".")]:
            del sys.modules[k]
        for name in set(Base.metadata.tables) - before:
            Base.metadata.remove(Base.metadata.tables[name])
        mp.undo()
