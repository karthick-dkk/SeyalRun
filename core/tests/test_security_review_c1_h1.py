"""4.2 security review C-1 and H-1.

C-1: /auth/sso-init (trusted by caller address) is gone from identity-service, and
     api-gateway refuses the path the way it refuses internal/.
H-1: every write on users, groups and roles in identity-service decides privilege from
     the caller's REAL roles (database), never from the write-vouched X-User-Role.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AUTH_PY = (ROOT / "services/identity-service/app/api/auth.py").read_text()
USERS_PY = (ROOT / "services/identity-service/app/api/users.py").read_text()
GATEWAY_PY = (ROOT / "services/api-gateway/app/main.py").read_text()


# ------------------------------------------------------------------ C-1

def test_sso_init_route_is_gone_and_no_route_trusts_the_peer_address():
    routes = re.findall(r'@router\.\w+\("([^"]+)"', AUTH_PY)
    assert "/sso-init" not in routes and "/zbx-sso-init" in routes and "/sso-exchange" in routes
    # no handler decides anything from "the caller is on loopback"
    code = "\n".join(l for l in AUTH_PY.splitlines() if not l.lstrip().startswith("#"))
    assert not re.search(r"is_loopback|127\.0\.0\.1|::1|_is_local", code)
    # the peer address is read by one statement only: the audit/lockout client address
    assert re.findall(r"^.*request\.client\.host(?! is always).*$", code, re.M) == [
        '    return request.client.host if request.client else ""']


def test_gateway_never_proxies_internal_or_sso_init():
    ns: dict = {}
    tree = ast.parse(GATEWAY_PY)
    for node in tree.body:
        if (isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "_NEVER_PROXIED") or (
                isinstance(node, ast.FunctionDef) and node.name == "_never_proxied"):
            exec(compile(ast.Module([node], []), "gw", "exec"), ns)  # noqa: S102 - two pure definitions
    never = ns["_never_proxied"]
    for path in ("internal", "internal/x", "auth/sso-init", "auth/sso-init/x"):
        assert never(path), path
    for path in ("auth/zbx-sso-init", "auth/sso-exchange", "auth/sso-initx", "internals", "users", "auth/login"):
        assert not never(path), path
    gw = GATEWAY_PY[GATEWAY_PY.index("async def _gateway("):]
    assert gw.index("_never_proxied(path)") < gw.index("httpx") if "httpx" in gw else True
    assert "_never_proxied(path)" in gw


# ------------------------------------------------------------------ H-1: rank rule

@pytest.fixture
def rb(load_module):
    return load_module("libs/rbaccore/__init__.py", "za_rbaccore_h1")


def test_rank_follows_precedence_and_custom_roles_rank_as_user(rb):
    assert [rb.role_rank(n, None) for n in ("superadmin", "admin", "support", "user")] == [0, 1, 2, 3]
    # a built-in name ranks by name whatever its stored document says
    assert rb.role_rank("support", {"all": True}) == 2
    assert rb.role_rank("helpdesk", {"hosts": {"read": True}}) == 3
    assert rb.role_rank("helpdesk", None) == 3 and rb.role_rank("helpdesk", "x") == 3
    assert rb.role_rank("breakglass", {"all": True}) == 0
    assert rb.role_rank("breakglass", {"all": False}) == 3
    assert rb.highest_rank([]) == 3 and rb.highest_rank([3, 1, 2]) == 1


def test_nobody_but_a_superadmin_reaches_their_own_rank_or_above(rb):
    for actor in range(4):
        for other in range(4):
            assert rb.outranks(actor, False, other) is (other > actor), (actor, other)
            assert rb.outranks(actor, True, other) is True
    # an all-access custom role ranks as superadmin but is not one: it stops at rank 0 too
    assert rb.outranks(0, False, 0) is False
    # a plain user outranks nobody
    assert not any(rb.outranks(3, False, r) for r in range(4))


# ------------------------------------------------------------------ H-1: every write uses it

def _handlers() -> dict[str, str]:
    tree = ast.parse(USERS_PY)
    out = {}
    for node in tree.body:
        if isinstance(node, ast.AsyncFunctionDef):
            for d in node.decorator_list:
                if isinstance(d, ast.Call) and getattr(d.func, "attr", "") in ("post", "put", "patch", "delete"):
                    out[node.name] = ast.get_source_segment(USERS_PY, node)
    return out


PRIVILEGED = {
    "set_group_roles": ["_guard_group(", "_guard_grant("],
    "set_group_policies": ["_guard_group_mfa_enforce(", "_guard_users(", "_guard_group_settings("],
    "put_group_notify_config": ["_guard_group_settings("],
    "update_group": ["_guard_group_settings("],
    "sync_users_from_zabbix": ["_guard_real_superadmin("],
    "put_group_ip_restriction": ["_guard_users("],
    "create_role": ["_guard_grants_allpower("],
    "update_role": ["_guard_grants_allpower("],
    "create_user": ["_guard_grant("],
    "update_user": ["_guard_superadmin_target(", "_guard_target(", "_guard_superadmin_bind(", "_guard_grant("],
    "delete_user": ["_guard_real_superadmin("],
    "deprovision_user": ["_guard_target("],
    "reset_user_mfa": ["_guard_real_superadmin("],
    "unlock_login_lockout": ["_guard_superadmin_target("],
    "delete_group": ["_guard_real_superadmin("],
    "set_group_members": ["_guard_group(", "_guard_users("],
}


def test_every_privileged_write_reads_the_callers_real_roles():
    handlers = _handlers()
    for name, guards in PRIVILEGED.items():
        body = handlers[name]
        assert "_real_actor(session, actor_id)" in body, name
        for g in guards:
            assert g in body, (name, g)
        # the guards run before anything is written
        first_write = min((body.index(w) for w in ("session.add(", "session.delete(", "await session.execute(delete(",
                                                   "await session.commit()", "await _set_user_roles(") if w in body),
                          default=len(body))
        assert body.index("_real_actor(session, actor_id)") < first_write, name


def test_no_decision_is_taken_from_the_vouched_role_header():
    for name, body in _handlers().items():
        sig, _, rest = body.partition("):\n")
        # X-User-Role may stay in a signature (the frozen OpenAPI), never in a decision
        uses = [l for l in rest.splitlines() if re.search(r"\bactor_role\b", l)]
        allowed = [l for l in uses if "(await _real_actor(session, actor_id)).role" in l
                   or "_guard_superadmin_target(" in l and name == "unlock_login_lockout"]
        assert uses == allowed, (name, uses)
    assert "X-User-Real-Role" not in USERS_PY   # the database, not another header


def test_refusals_are_403_with_the_fixed_messages():
    for msg in ("you may not assign a role at or above your own",
                "you may not change the roles or members of a group that carries a role at or above your own",
                "you may not change the group membership of an account whose role is at or above your own",
                "you may not change the IP restriction of a group with a member whose role is at or above your own"):
        assert f'"{msg}"' in USERS_PY
    assert "of an account whose role is at or above your own" in USERS_PY
    assert "return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)" in USERS_PY
    # the same text in the Rust port
    rs = (ROOT.parent / "rust/crates/identity-service/src/x_users.rs").read_text()
    for msg in re.findall(r'^_DENY_\w+ = "([^"]+)"', USERS_PY, re.M):
        assert f'"{msg}"' in rs, msg
