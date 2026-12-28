"""4.2 security review, second round: identity-service and rbaccore.

A custom role ranks by what its document grants, never by its name; nobody defines a
role that grants more than they hold, edits a role they hold, or changes a role at or
above their own; every account-control field of update_user and the lockout unlock are
rank-guarded.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
USERS_PY = (ROOT / "services/identity-service/app/api/users.py").read_text()
R_USERS = (ROOT.parent / "rust/crates/identity-service/src/r_users.rs").read_text()
X_USERS = (ROOT.parent / "rust/crates/identity-service/src/x_users.rs").read_text()


@pytest.fixture
def rb(load_module):
    return load_module("libs/rbaccore/__init__.py", "za_rbaccore_r2")


def _handler(name: str) -> str:
    for node in ast.parse(USERS_PY).body:
        if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)) and node.name == name:
            return ast.get_source_segment(USERS_PY, node)
    raise AssertionError(name)


# ------------------------------------------------------------------ finding 8: rank from capability

def test_a_custom_role_ranks_by_what_it_grants(rb):
    rank = rb.role_rank
    # all-access, by flag or by the wildcard segment
    assert rank("x", {"all": True}) == 0
    assert rank("x", {"perms": {"*": ["GET"]}}) == 0
    assert rank("x", {"perms": {"*": "*"}}) == 0
    assert rank("x", {"perms": {"*": []}}) == 3
    # reveal / mfa, or a write support does not have: admin
    assert rank("x", {"flags": ["reveal"]}) == 1
    assert rank("x", {"flags": ["mfa"], "perms": {}}) == 1
    assert rank("x", {"perms": {"users": ["POST"]}}) == 1
    assert rank("x", {"perms": {"roles": ["PUT"]}}) == 1
    assert rank("x", {"perms": {"settings": "*"}}) == 1
    assert rank("x", {"perms": {"access-reviews": ["DELETE"]}}) == 1
    # a write support has and user does not: support
    assert rank("x", {"perms": {"users": ["GET", "PUT"]}}) == 2
    assert rank("x", {"perms": {"job-templates": ["POST"]}}) == 2
    # read-only, or only what every user may write: user
    assert rank("x", {"perms": {"users": ["GET"], "audit": ["GET"]}}) == 3
    assert rank("x", {"perms": {"ssh": ["GET", "POST", "DELETE"], "playbook-run": ["POST"]}}) == 3
    # a name proves nothing, an unreadable document grants nothing
    assert rank("superadmin2", {"perms": {"hosts": ["GET"]}}) == 3
    for junk in (None, "x", 5, [], {"perms": "x"}, {"perms": {"users": 7}}, {"flags": 3}):
        assert rank("x", junk) == 3, junk
    # the built-in copies rank as their built-ins when stored under another name
    assert rank("x", rb.BUILTIN_ROLE_PERMS["superadmin"]) == 0
    assert rank("x", rb.BUILTIN_ROLE_PERMS["admin"]) == 1
    assert rank("x", rb.BUILTIN_ROLE_PERMS["support"]) == 2
    assert rank("x", rb.BUILTIN_ROLE_PERMS["user"]) == 3


def test_doc_within_is_a_subset_test(rb):
    b = rb.BUILTIN_ROLE_PERMS
    within = rb.doc_within
    assert within(b["user"], [b["support"]]) is False       # playbook-run is user's only
    assert within(b["user"], [b["support"], b["user"]])
    assert within(b["support"], [b["admin"]])
    assert within(b["admin"], [b["support"]]) is False
    assert within({"all": True}, [b["admin"]]) is False
    assert within({"all": True}, [b["superadmin"]])
    assert within({"perms": {"*": ["GET"]}}, [b["admin"]]) is False
    assert within({"perms": {"anything": ["DELETE"]}}, [{"perms": {"*": ["DELETE"]}}])
    assert within({"flags": ["reveal"]}, [b["support"]]) is False
    assert within({"flags": ["reveal"]}, [b["admin"]])
    assert within({"flags": ["made-up"]}, [b["admin"]]) is False
    assert within({"perms": {"users": ["GET", "PUT"]}}, [b["support"]])
    assert within({"perms": {"users": ["POST"]}}, [b["support"]]) is False
    assert within({"perms": {"users": "*"}}, [b["admin"]]) is False
    assert within({"perms": {"users": ["GET"]}}, []) is False
    assert within({"perms": {}}, []) and within(None, []) and within({}, None)
    # holders that cannot be read hold nothing
    assert within({"perms": {"users": ["GET"]}}, [None, "x", {"perms": 5}]) is False


# ------------------------------------------------------------------ finding 2: role definitions

def test_role_definitions_are_guarded():
    create, update, delete = _handler("create_role"), _handler("update_role"), _handler("delete_role")
    assert "_guard_grants_allpower(" in create and "_guard_role_definition(name, payload.permissions, actor)" in create
    assert create.index("_guard_role_definition(") < create.index("session.add(")
    assert update.index("_guard_role_change(role, actor, editing=True)") < update.index("_guard_role_definition(")
    assert update.index("_guard_role_definition(") < update.index("await session.commit()")
    assert "_guard_role_change(role, await _real_actor(session, actor_id), editing=False)" in delete
    assert delete.index("_guard_role_change(") < delete.index("session.delete(")
    definition, change, allpower = (_handler("_guard_role_definition"), _handler("_guard_role_change"),
                                    _handler("_guard_grants_allpower"))
    for g in (definition, change):
        assert g.index("if actor.is_super:") < g.index("raise")          # the built-in superadmin keeps full rights
    assert "doc_within(permissions, [d for _n, d in actor.roles])" in definition
    assert "actor.outranks(role_rank(name, permissions))" in definition
    assert "any(n == role.name for n, _d in actor.roles)" in change
    assert "actor.outranks(role_rank(role.name, role.permissions))" in change
    assert '"*"' in allpower


def test_account_control_fields_and_unlock_are_rank_guarded():
    upd = _handler("update_user")
    guard = upd[:upd.index("await _guard_target(session, user_id, actor)")]
    guard = guard[guard.rindex("\n    if "):]
    for field in ("email", "display_name", "is_active", "single_session_enabled", "is_service_account"):
        assert f"payload.{field}" in guard, field
    unlock = _handler("unlock_login_lockout")
    assert unlock.index("await _guard_target(session, uid, actor)") < unlock.index("await clear_username(")
    assert unlock.index("await _guard_target(session, uid, actor)") < unlock.index("guard.admin_clear(")


def test_the_rust_port_has_the_same_guards_and_messages():
    import re
    for msg in re.findall(r'^_DENY_\w+ = \(?"([^"]+)"', USERS_PY, re.M):
        assert msg in X_USERS, msg
    for fn in ("fn guard_role_definition(", "fn guard_role_change("):
        assert fn in X_USERS, fn
    assert R_USERS.count("guard_role_definition(") >= 2 and R_USERS.count("guard_role_change(") >= 2
    assert "sr_rbaccore::doc_within(" in X_USERS or "doc_within(" in X_USERS
