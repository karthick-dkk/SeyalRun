"""The WebSocket upgrade enforces the same session-state and PAT-scope gates as the REST
catch-all, and the catch-all refuses a path that would be judged differently from how it is
forwarded (an encoded ? / # or a control character).

Source-structure checks plus a behavioural one on the path rule; the live behaviour (Python vs
Rust gateway, incl. WS handshakes for pwc / MFA-pending / PAT-without-scope sessions) is in
rust/parity/gateway_diff.py.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WS = (ROOT / "services/api-gateway/app/ws_proxy.py").read_text()
MAIN = (ROOT / "services/api-gateway/app/main.py").read_text()


def _ws_body() -> str:
    tree = ast.parse(WS)
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "ws_gateway")
    return ast.get_source_segment(WS, fn)


def test_ws_refuses_pending_sessions_before_accept():
    body = _ws_body()
    gate = body.index('identity.get("pwc")')
    assert 'identity.get("mfa_pending")' in body and 'identity.get("mfa_setup_required")' in body
    assert gate < body.index("websocket.accept()"), "the gate must run before the upgrade is accepted"
    assert gate < body.index("rbac.is_authorized"), "session-state gate first, like the REST catch-all"


def test_ws_confines_pats_to_their_scopes():
    body = _ws_body()
    assert 'identity.get("is_pat")' in body and "scope_allows(" in body
    assert body.index("scope_allows(") < body.index("websocket.accept()")
    assert "from libs.apiscopes import scope_allows" in WS


def test_rest_catch_all_refuses_query_fragment_and_control_chars():
    m = re.search(r'if "\?" in path or "#" in path or any\(ord\(c\) < 32 or ord\(c\) == 127 for c in path\):\s+raise HTTPException\(status_code=status\.HTTP_400_BAD_REQUEST, detail="invalid path"\)', MAIN)
    assert m, "the catch-all must refuse ?, # and control characters in the decoded path"
    dot = MAIN.index('seg in (".", "..")')
    assert dot < m.start() < MAIN.index("platform_settings.module_refusal(path)"), \
        "refused before any module/auth/RBAC decision"


def test_path_rule_matches_what_is_forwarded():
    bad = ["users?x", "users#f", "hosts/a\nb", "hosts/a\x00", "a\rb", "x\x7f"]
    ok = ["users", "hosts/abc-1/test", "job-templates/7/run", "auth/mfa/verify-login"]
    refuse = lambda p: "?" in p or "#" in p or any(ord(c) < 32 or ord(c) == 127 for c in p)  # noqa: E731
    assert all(refuse(p) for p in bad) and not any(refuse(p) for p in ok)


def test_gateway_own_endpoints_refuse_pending_sessions():
    tree = ast.parse(MAIN)
    guarded = {"mcp_policy", "integration_info", "integrations_plugins", "admin_attest", "admin_health"}
    open_for_login_flow = {"auth_nav", "auth_prefs", "auth_session", "auth_touch", "auth_logout"}
    seen = set()
    for fn in (n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)):
        src = ast.get_source_segment(MAIN, fn) or ""
        if fn.name in guarded:
            seen.add(fn.name)
            assert "_require_settled_session(identity)" in src, f"{fn.name} must refuse pwc / MFA-pending sessions"
            assert src.index("resolve_identity(") < src.index("_require_settled_session(identity)")
        if fn.name in open_for_login_flow:
            assert "_require_settled_session" not in src, f"{fn.name} is part of the login flow"
    assert seen == guarded


def test_ws_path_rule_refuses_traversal_and_delimiters():
    body = _ws_body()
    assert '(".", "..")' in body and '"?" in path' in body and '"#" in path' in body
    assert body.index('(".", "..")') < body.index("WS_SERVICE_ROUTES.get(segment)"), \
        "path rule runs before the route lookup and the upgrade"
