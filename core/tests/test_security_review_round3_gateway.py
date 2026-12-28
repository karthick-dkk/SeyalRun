"""4.2 security review, alpha.12: the gateway and edge items (L-1 to L-5).

L-1  the session token in a /ws/ query string does not reach the edge access log
L-2  a Personal Access Token has a maximum lifetime and is held to its owner's login IP
     restrictions
L-3  the rate limit is keyed on the client's own address, taken from the edge proxy only
L-4  writes under the always-allowed segments are not forwarded as 'admin'
L-5  changing the Zabbix API URL drops the stored token

Rust runs the same tables (rust/crates/api-gateway/src/clientip.rs, rbac.rs); the identity
handlers are compared end to end by rust/parity/identity_*.py.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parents[1]
ROOT = CORE.parent
RS = ROOT / "rust/crates"
GW = CORE / "services/api-gateway/app"
IDENT = CORE / "services/identity-service/app"


@pytest.fixture
def clientip(load_module):
    return load_module("services/api-gateway/app/clientip.py", "gw_clientip")


@pytest.fixture
def rbac(load_module):
    return load_module("services/api-gateway/app/rbac.py", "gw_rbac_r3")


# ------------------------------------------------------------------------------- L-1
@pytest.mark.parametrize("path", ["core/services/edge-proxy/templates/default.conf.template", "packaging/nginx.conf.template"])
def test_ws_requests_are_logged_without_their_query(path):
    src = (ROOT / path).read_text()
    fmt = re.search(r"log_format seyalrun_noquery ((?:\s*'[^']*')+);", src)
    assert fmt, "the query-less log format is defined"
    for leak in ("$request ", "$request_uri", "$args", "$query_string", "$arg_token", "$http_referer"):
        assert leak not in fmt.group(1), leak
    assert "$uri" in fmt.group(1)
    ws = src[src.index("location /ws/ {"):]
    ws = ws[:ws.index("}")]
    assert "access_log /var/log/nginx/access.log seyalrun_noquery;" in ws


# ------------------------------------------------------------------------------- L-3
def _ip_cases():
    return json.loads((RS / "api-gateway/tests/client_ip_cases.json").read_text())["cases"]


@pytest.mark.parametrize("case", _ip_cases(), ids=lambda c: c["name"])
def test_client_ip_cases(clientip, case):
    assert clientip.client_ip(case["peer"], case["header"], case["trusted"]) == case["want"]


def test_client_ip_table_is_not_empty():
    assert len(_ip_cases()) >= 19


def test_trusted_names_are_resolved_and_literals_kept(clientip):
    t = asyncio.run(clientip.trusted("10.0.0.0/8, localhost ,192.0.2.1,no-such-host.invalid"))
    assert "10.0.0.0/8" in t and "192.0.2.1" in t
    assert {"127.0.0.1", "::1"} & set(t)
    assert not any("invalid" in a for a in t)
    assert asyncio.run(clientip.trusted("")) == []


def test_only_the_edge_proxy_names_the_client(clientip):
    """A caller that reaches the gateway directly cannot choose its rate-limit bucket."""
    trusted = ["172.18.0.5"]
    assert clientip.client_ip("172.18.0.77", "1.1.1.1", trusted) == "172.18.0.77"
    assert {clientip.client_ip("172.18.0.5", ip, trusted) for ip in ("198.51.100.1", "198.51.100.2")} == {"198.51.100.1", "198.51.100.2"}


def test_the_middleware_sets_the_request_address(clientip):
    seen = []

    async def app(scope, receive, send):
        seen.append(clientip.current.get())

    mw = clientip.ClientAddress(app, spec="10.0.0.1")
    for client, hdr in ((("10.0.0.1", 1), b"203.0.113.9"), (("10.0.0.2", 1), b"203.0.113.9"), (("10.0.0.1", 1), None), (None, b"203.0.113.9")):
        scope = {"type": "http", "client": client, "headers": [(b"x-real-ip", hdr)] if hdr else []}
        asyncio.run(mw(scope, None, None))
    assert seen == ["203.0.113.9", "10.0.0.2", "10.0.0.1", ""]


def test_rate_limit_and_pat_use_the_client_address():
    main = (GW / "main.py").read_text()
    assert 'rate_key = f"{rate_ip}:' in main and "clientip.client_ip(client_ip, request.headers.get(\"x-real-ip\")" in main
    assert "app.add_middleware(clientip.ClientAddress" in main
    assert '"client_ip": clientip.current.get()' in (GW / "security.py").read_text()
    rs = (RS / "api-gateway/src/handlers.rs").read_text()
    assert 'format!("{}:{}", client_ip, user_key)' in rs and 'format!("{}:{}", ctx.peer_ip, user_key)' not in rs
    assert '"client_ip": crate::clientip::current()' in (RS / "api-gateway/src/auth.rs").read_text()
    assert "clientip::CURRENT" in (RS / "api-gateway/src/main.rs").read_text()
    for src in ((GW / "config.py").read_text(), (RS / "api-gateway/src/state.rs").read_text()):
        assert "edge-proxy,127.0.0.1,::1" in src


# ------------------------------------------------------------------------------- L-4
@pytest.mark.parametrize("seg", ["auth", "notifications", "ssh"])
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "GET"])
@pytest.mark.parametrize("roles", [["user"], ["support"], ["operator"], ["user", "support"]])
def test_always_allowed_segments_never_vouch_admin(rbac, seg, method, roles):
    got = rbac.downstream_role(roles, method, seg)
    assert got != "admin" and got == rbac.primary_role(roles)


def test_downstream_role_elsewhere_is_unchanged(rbac):
    assert rbac.downstream_role(["admin"], "POST", "notifications") == "admin"
    assert rbac.downstream_role(["user", "superadmin"], "POST", "auth") == "superadmin"
    assert rbac.downstream_role(["support"], "POST", "hosts") == "admin"
    assert rbac.downstream_role(["support"], "GET", "hosts") == "support"


def test_no_service_needs_admin_under_an_always_allowed_segment():
    """What made the forwarded 'admin' safe to drop: nothing under auth/ or notifications/
    gates on the vouched role."""
    for f in (IDENT / "api/auth.py", IDENT / "api/my_access.py", CORE / "services/automation-service/app/api/notifications.py"):
        src = f.read_text()
        assert "require_admin" not in src and "require_superadmin" not in src, f
    assert "get_user_real_role" in (CORE / "services/automation-service/app/api/notifications.py").read_text()


# ------------------------------------------------------------------------------- L-2
def test_token_out_declares_non_expiring():
    src = (IDENT / "schemas.py").read_text()
    out = src[src.index("class ApiTokenOut("):src.index("class ApiTokenCreated(")]
    assert "@computed_field" in out and "def non_expiring(self) -> bool:" in out and "return self.expires_at is None" in out
    req = src[src.index("class TokenVerifyRequest("):src.index("class TokenVerifyResponse(")]
    assert "client_ip: str | None = None" in req


def test_token_out_reports_a_token_without_expiry(load_module):
    pytest.importorskip("pydantic")     # not in the minimal CI image; the parity run covers it end to end
    from datetime import datetime, timezone
    schemas = load_module("services/identity-service/app/schemas.py", "ident_schemas_r3")
    now = datetime.now(timezone.utc)
    base = dict(id="t", name="n", token_prefix="sr_abcdef", scopes=[], created_at=now)
    assert schemas.ApiTokenOut(**base).model_dump()["non_expiring"] is True
    assert schemas.ApiTokenOut(**base, expires_at=now).model_dump()["non_expiring"] is False
    assert list(schemas.ApiTokenCreated(**base, token="sr_x").model_dump())[-2:] == ["token", "non_expiring"]
    assert schemas.TokenVerifyRequest(token="x").client_ip is None


def test_pat_lifetime_and_ip_checks_are_wired_on_both_sides():
    py = (IDENT / "api/tokens.py").read_text()
    assert "pat_max_lifetime_days" in py and "expires_at = latest" in py and "a token may live at most" in py
    assert "pat_max_lifetime_days: int = 90" in (IDENT / "config.py").read_text()
    ver = (IDENT / "api/internal.py").read_text()
    at = ver.index("async def verify_token(")
    body = ver[at:ver.index("@router.get", at)]
    assert 'ip_login_allowed(session, user, payload.client_ip or "")' in body
    assert body.index("ip_login_allowed") < body.index("valid=True")
    rs = (RS / "identity-service/src/r_audit_tokens.rs").read_text()
    assert "pat_max_lifetime_days" in rs and "a token may live at most" in rs and '"non_expiring"' in rs
    assert 'env_int("PAT_MAX_LIFETIME_DAYS", 90)' in (RS / "identity-service/src/main.rs").read_text()
    rv = (RS / "identity-service/src/r_internal.rs").read_text()
    at = rv.index("async fn tokens_verify(")
    body = rv[at:rv.index("\nasync fn ", at + 10)]
    assert "rbac::ip_login_allowed(" in body and body.index("ip_login_allowed") < body.index('"valid": true')


# ------------------------------------------------------------------------------- L-5
def test_a_new_zabbix_url_drops_the_stored_token():
    py = (IDENT / "api/settings.py").read_text()
    assert 'new["zabbix_api_url"] != current.get("zabbix_api_url", "")' in py and 'new["zabbix_api_token"] = ""' in py
    rs = (RS / "identity-service/src/r_settings.rs").read_text()
    assert "url_changed" in rs and re.search(r'else if url_changed \{\s*json!\(""\)', rs)
