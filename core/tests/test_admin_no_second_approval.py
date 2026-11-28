"""An admin's own request never waits for a second admin.

Unit level: libs/adminapproval, and identity-service's access-rule lifecycle run for
real (the function is lifted out of authorizations.py so no database is needed). The
rollout, package, facts, hook, job, schedule, webhook and chain gates are exercised
end to end in the opt-in DB suites (test_posture_m4_db.py, test_automation_host_ops_db.py)
and in test_rerun_approval.py.
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
from libs import adminapproval, hosttags

CORE = Path(__file__).resolve().parent.parent
SERVICES = CORE / "services"


def test_admin_roles_are_admin_and_superadmin_only():
    assert adminapproval.is_admin_role("admin") and adminapproval.is_admin_role("superadmin")
    for role in (None, "", "support", "user", "automation", "Admin"):
        assert not adminapproval.is_admin_role(role)


def test_waiver_names_why_and_what_was_skipped():
    w = adminapproval.waiver(["production host", "production host", "template requires approval"])
    assert w == {"approval": "not required (requested by an admin)",
                 "skipped": ["production host", "template requires approval"]}


def test_the_switch_is_gone():
    assert not hasattr(adminapproval, "approval_required") and not hasattr(adminapproval, "ENV_NAME")
    for svc in ("posture-service", "automation-service", "identity-service"):
        assert "seyalrun_admin_approval" not in (SERVICES / svc / "app/config.py").read_text(), svc


# ── identity-service: access rules ───────────────────────────────────────────

class _HTTPError(Exception):
    def __init__(self, status_code, detail=""):
        super().__init__(detail)
        self.status_code = status_code


def _lifecycle():
    src = (SERVICES / "identity-service/app/api/authorizations.py").read_text()
    tree = ast.parse(src)
    keep = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ("_merge", "_apply_and_require_reapproval")]
    assert len(keep) == 2
    for n in keep:
        for a in [*n.args.args, *n.args.kwonlyargs]:
            a.annotation = None
        n.returns = None
    g = {"HTTPException": _HTTPError, "status": NS(HTTP_400_BAD_REQUEST=400), "datetime": datetime,
         "timedelta": timedelta, "timezone": timezone, "NOT_REQUIRED": adminapproval.NOT_REQUIRED,
         "is_admin_role": adminapproval.is_admin_role,
         "canonical_selectors": hosttags.canonical_selectors, "TagError": hosttags.TagError}
    exec(compile(ast.Module(keep, []), "authorizations", "exec"), g)
    return g["_apply_and_require_reapproval"]


def _payload(target="host"):
    """A rule on one host, or (target="tag") on a tag selector only."""
    hosts, sels = (["h"], []) if target == "host" else ([], ["env=prod,app=payments"])
    return NS(name="r", user_ids=["u"], user_id=None, user_group_ids=[], user_group_id=None, host_ids=hosts, host_id=None,
              host_group_ids=[], host_group_id=None, host_tag_selectors=sels, credential_ids=[], credential_id=None,
              actions=["connect"], date_start=None, date_expired=None)


def _apply(role, *, target="host"):
    authz = NS()
    note = _lifecycle()(authz, _payload(target), 90, "actor-1", role)
    return authz, note


@pytest.mark.parametrize("role,status", [("admin", "active"), ("superadmin", "active"), ("support", "pending_approval")])
def test_a_tag_target_is_decided_like_any_rule(role, status):
    """The lifecycle does not care what the rule targets: a tag selector rule gets
    exactly the decision a host rule gets."""
    tag, _ = _apply(role, target="tag")
    host, _ = _apply(role, target="host")
    assert tag.status == host.status == status
    assert tag.enabled is host.enabled is (status == "active")
    assert tag.host_tag_selectors == ["app=payments,env=prod"], "stored canonical"
    assert tag.host_ids == [] and tag.host_id is None


def test_a_malformed_tag_selector_is_refused_before_anything_is_set():
    p = _payload("tag")
    p.host_tag_selectors = ["Env=prod"]
    authz = NS()
    with pytest.raises(_HTTPError) as e:
        _lifecycle()(authz, p, 90, "a", "admin")
    assert e.value.status_code == 400 and not hasattr(authz, "status")


@pytest.mark.parametrize("role", ["admin", "superadmin"])
def test_admin_rule_is_active_at_once(role):
    authz, note = _apply(role)
    assert authz.status == "active" and authz.enabled is True
    assert authz.requested_by == authz.approved_by == "actor-1" and authz.approved_at is not None
    assert note == adminapproval.NOT_REQUIRED, "the audit row must say why no second admin approved it"


@pytest.mark.parametrize("role", ["support", "user", None, ""])
def test_non_admin_rule_still_waits(role):
    """A non-admin's request (including the user "request access" flow) always needs an admin."""
    authz, note = _apply(role)
    assert authz.status == "pending_approval" and authz.enabled is False and authz.approved_by is None
    assert note is None


def test_an_edit_re_opens_approval_unless_by_an_admin():
    apply = _lifecycle()
    authz = NS()
    apply(authz, _payload(), 90, "a", "admin")
    assert authz.status == "active"
    apply(authz, _payload(), 90, "s", "support")
    assert authz.status == "pending_approval" and authz.enabled is False


def test_identity_endpoints_audit_the_note():
    src = (SERVICES / "identity-service/app/api/authorizations.py").read_text()
    for route in ("async def create_authorization", "async def update_authorization"):
        body = src.split(route, 1)[1].split("@router", 1)[0]
        assert "await _default_ttl_days(session), actor_id, actor_role)" in body, route
        assert '**({"approval": waived} if waived else {})' in body, route
        # actor_role is the REAL role, never the write-vouched X-User-Role
        assert 'actor_role: str | None = Header(default=None, alias="X-User-Real-Role")' in body, route


def test_approve_is_untouched():
    """Anything already pending keeps working with the existing endpoints."""
    src = (SERVICES / "identity-service/app/api/authorizations.py").read_text()
    approve = src.split("async def approve_authorization", 1)[1].split("@router", 1)[0]
    assert "is_admin_role" not in approve and "NOT_REQUIRED" not in approve
    assert "the requester cannot approve their own authorization" in approve


# ── identity-service: who counts as an admin for automation-service ──────────

def test_roles_endpoint_reports_a_deactivated_user_as_inactive(monkeypatch):
    """automation-service's admin check requires is_active=True: a deactivated admin's
    roles still say "admin", so without the flag their schedules would skip approval."""
    import asyncio
    import sys
    import types

    src = (SERVICES / "identity-service/app/api/internal.py").read_text()
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.AsyncFunctionDef) and n.name == "internal_user_roles")
    fn.decorator_list, fn.args.defaults, fn.returns = [], [], None
    for a in fn.args.args:
        a.annotation = None

    async def effective_roles(session, uid):
        return ["admin"]
    for name, mod in (("identpkg", types.ModuleType("identpkg")), ("identpkg.api", types.ModuleType("identpkg.api")),
                      ("identpkg.rbacresolve", NS(effective_roles=effective_roles))):
        monkeypatch.setitem(sys.modules, name, mod)
    users = {"on": NS(is_active=True), "off": NS(is_active=False)}

    class Session:
        async def get(self, model, uid):
            return users.get(uid)
    g = {"ZAUser": object, "__package__": "identpkg.api", "__name__": "identpkg.api.internal"}
    exec(compile(ast.Module([fn], []), "internal", "exec"), g)
    call = g["internal_user_roles"]
    assert asyncio.run(call("on", Session())) == {"roles": ["admin"], "known": True, "is_active": True}
    assert asyncio.run(call("off", Session())) == {"roles": ["admin"], "known": True, "is_active": False}
    assert asyncio.run(call("ghost", Session()))["is_active"] is False
