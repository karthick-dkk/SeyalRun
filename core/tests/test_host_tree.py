"""Host tree, view-only tree membership and self-service access requests —
the properties that hold without a database.

  * the tree stays a tree: no cycles, at most MAX_DEPTH levels, and expansion
    terminates even on a corrupted table;
  * a grant on a group covers its descendants, because the ONE membership
    endpoint every authorization caller goes through expands them;
  * view membership is opt-in visibility: only visibility consumers ask for it,
    no login-type consumer can receive it, and resolve never reads it;
  * a user's access request is pending and decided by someone else, and its
    window starts at approval — except for a superadmin, whose own request is
    approved on creation, with no mail to approvers and an audit row saying so
    (admin, support and custom roles wait like any user).

The behaviour end to end (real PostgreSQL, real endpoints) is in
test_host_tree_db.py; this file is the part that runs in every suite.
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
SVC = ROOT / "services"
INV_HOSTS = SVC / "inventory-service/app/api/hosts.py"
ID_INTERNAL = SVC / "identity-service/app/api/internal.py"
ID_AUTHZ = SVC / "identity-service/app/api/authorizations.py"
ID_REQ = SVC / "identity-service/app/api/access_requests.py"


@pytest.fixture
def tree(load_module):
    return load_module("services/inventory-service/app/grouptree.py", "grouptree_under_test")


@pytest.fixture
def ar(load_module):
    pytest.importorskip("fastapi")
    return load_module("services/identity-service/app/accessrequest.py", "accessrequest_under_test")


def _fn(path: Path, name: str) -> str:
    src = path.read_text()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(src, node) or ""
    raise AssertionError(f"{name} not found in {path.name}")


# ── the tree ─────────────────────────────────────────────────────────────────

CHAIN = {"a": None, "b": "a", "c": "b", "x": None}


def test_descendants_cover_the_whole_subtree(tree):
    assert tree.descendants(CHAIN, ["a"]) == {"a", "b", "c"}
    assert tree.descendants(CHAIN, ["b"]) == {"b", "c"}
    assert tree.descendants(CHAIN, ["x"]) == {"x"}


def test_descendants_terminate_on_a_cycle(tree):
    """A cycle written behind the API's back must not hang the connect path."""
    assert tree.descendants({"a": "b", "b": "a"}, ["a"]) == {"a", "b"}
    assert tree.depth_of({"a": "b", "b": "a"}, "a") == 2


def test_parent_cannot_be_self_or_a_descendant(tree):
    assert "own parent" in tree.parent_error(CHAIN, "a", "a")
    assert "cycle" in tree.parent_error(CHAIN, "a", "c")
    assert "cycle" in tree.parent_error(CHAIN, "a", "b")
    assert tree.parent_error(CHAIN, "x", "c") is None
    assert tree.parent_error(CHAIN, "c", None) is None
    assert tree.parent_error(CHAIN, None, "missing") == "parent group not found"


def test_depth_limit_counts_the_moved_subtree(tree):
    assert tree.MAX_DEPTH == 8
    chain = {f"g{i}": (f"g{i - 1}" if i else None) for i in range(8)}   # g0..g7: 8 levels
    assert tree.depth_of(chain, "g7") == 8
    assert "levels deep" in tree.parent_error(chain, None, "g7"), "a 9th level must be refused"
    assert tree.parent_error(chain, None, "g6") is None, "the 8th level is allowed"
    # Moving a 2-level subtree under level 7 makes 9 levels.
    sub = {**chain, "s": None, "s1": "s"}
    assert "levels deep" in tree.parent_error(sub, "s", "g6")
    assert tree.parent_error(sub, "s", "g5") is None


def test_membership_endpoint_expands_descendants():
    """Every authorization caller reaches group membership through this one
    endpoint (identity's _hosts_in_groups), so this is where the tree has to apply."""
    body = _fn(INV_HOSTS, "internal_host_group_members")
    assert "descendants(await _group_parents(session), ids)" in body
    assert "ZAHostGroupMember.group_id.in_(sorted(expanded))" in body


def test_group_parents_is_one_query():
    body = _fn(INV_HOSTS, "_group_parents")
    assert body.count("session.execute(") == 1


def test_create_and_update_validate_the_parent():
    assert "parent_error(" in _fn(INV_HOSTS, "create_host_group")
    assert "parent_error(" in _fn(INV_HOSTS, "update_host_group")


def test_delete_refuses_a_group_with_children():
    body = _fn(INV_HOSTS, "delete_host_group")
    assert "ZAHostGroup.parent_id == group_id" in body
    assert "HTTP_409_CONFLICT" in body
    assert body.index("HTTP_409_CONFLICT") < body.index("session.delete(group)")


def test_host_accounts_never_carry_a_secret():
    body = _fn(INV_HOSTS, "internal_host_accounts")
    code = body.split('"""')[-1]          # after the docstring
    assert "secret" not in code.lower() and "decrypt" not in code.lower()
    assert "select(ZACredential.id, ZACredential.name, ZACredential.username)" in code


# ── view membership is visibility, never access ──────────────────────────────

LOGIN_CONSUMERS = {
    "terminal session create / connectable hosts": SVC / "terminal-service/app/api/sessions.py",
    "sftp": SVC / "terminal-service/app/api/sftp.py",
    "credential reveal": SVC / "inventory-service/app/api/credentials.py",
    "recordings": SVC / "recording-service/app/api/recordings.py",
}
VISIBILITY_CONSUMERS = {
    "gateway host list": SVC / "api-gateway/app/proxy.py",
    "posture": SVC / "posture-service/app/clients.py",
}


@pytest.mark.parametrize("name", sorted(LOGIN_CONSUMERS))
def test_login_consumers_never_ask_for_view_grants(name):
    src = LOGIN_CONSUMERS[name].read_text()
    assert "include_view" not in src, f"{name} must not receive view-only hosts"


@pytest.mark.parametrize("name", sorted(VISIBILITY_CONSUMERS))
def test_visibility_consumers_opt_in(name):
    assert '"include_view": "true"' in VISIBILITY_CONSUMERS[name].read_text()


def test_view_grants_are_opt_in_and_never_strict():
    body = _fn(ID_INTERNAL, "authz_host_ids")
    assert "include_view: bool = Query(default=False)" in body
    assert "if include_view and not strict:" in body


def test_resolve_never_reads_view_membership():
    """resolve is what picks a credential and the allowed actions for login, SFTP
    and reveal; it must only ever see za_authorizations."""
    body = _fn(ID_INTERNAL, "authz_resolve")
    assert "ZAHostGroupViewer" not in body and "_viewer_host_groups" not in body
    assert "select(ZAAuthorization)" in body


def test_view_membership_is_not_an_authorization_row():
    """Its own table with no access-shaped column, so nothing can read it as one."""
    tree_ = ast.parse((SVC / "identity-service/app/models.py").read_text())
    cls = next(n for n in tree_.body if isinstance(n, ast.ClassDef) and n.name == "ZAHostGroupViewer")
    cols = {n.target.id for n in cls.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
    assert {"host_group_id", "user_id", "user_group_id"} <= cols
    assert not cols & {"actions", "credential_id", "credential_ids", "enabled", "status"}


def test_sftp_refuses_when_no_rule_matches():
    """An expired request leaves an open session whose resolve is empty; empty
    actions alone must not read as unrestricted."""
    body = _fn(SVC / "terminal-service/app/api/sftp.py", "_authorize")
    assert "if not granted and not elevated:" in body
    assert body.index("if not granted and not elevated:") < body.index("if actions and action not in actions")


# ── access requests ──────────────────────────────────────────────────────────

def _req(**kw):
    base = dict(request_kind="user_request", requested_by="alice", user_id="alice", user_ids=["alice"],
                request_duration_minutes=60, status="pending_approval", date_start=None, date_expired=None)
    return SimpleNamespace(**{**base, **kw})


def test_requester_and_beneficiary_cannot_decide(ar):
    from fastapi import HTTPException

    for who in ("alice", None, ""):
        with pytest.raises(HTTPException) as e:
            ar.guard_decision(_req(), who)
        assert e.value.status_code == 403
    with pytest.raises(HTTPException):
        ar.guard_decision(_req(requested_by="carol", user_ids=["alice"], user_id=None), "alice")
    ar.guard_decision(_req(), "bob")                               # someone else: fine
    ar.guard_decision(_req(request_kind=None), "alice")            # admin rules: not this check's business


def test_window_starts_at_approval(ar):
    now = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
    a = _req(request_duration_minutes=480, date_start=now - timedelta(days=3), date_expired=now - timedelta(days=2))
    ar.start_window(a, now)
    assert (a.date_start, a.date_expired) == (now, now + timedelta(hours=8))
    admin_rule = _req(request_kind=None, date_expired="untouched")
    ar.start_window(admin_rule, now)
    assert admin_rule.date_expired == "untouched"


def test_request_without_duration_is_not_open_ended(ar):
    from fastapi import HTTPException

    with pytest.raises(HTTPException):
        ar.start_window(_req(request_duration_minutes=None), datetime.now(timezone.utc))


def test_only_the_documented_durations(ar):
    assert {k: m for k, (m, _) in ar.DURATIONS.items()} == {"1h": 60, "8h": 480, "1d": 1440, "7d": 10080,
                                                               "30d": 43200, "30y": 15778080}
    assert ar.duration_label(15778080) == "30 years" and ar.duration_label(61) == "61 minutes"
    assert ar.REQUEST_ACTIONS == ["ssh"], "a request grants a login, not sftp/reveal"


def test_display_status_marks_lapsed_grants_expired(ar):
    now = datetime.now(timezone.utc)
    assert ar.display_status(_req(status="active", date_expired=now - timedelta(seconds=1)), now) == "expired"
    assert ar.display_status(_req(status="active", date_expired=now + timedelta(hours=1)), now) == "active"


def test_approve_paths_apply_both_request_rules():
    for fn in ("approve_authorization", "reject_authorization"):
        assert "guard_decision(authz, actor_id)" in _fn(ID_AUTHZ, fn)
    assert "start_window(authz, now)" in _fn(ID_AUTHZ, "approve_authorization")
    assert "start_window(authz, now)" in _fn(ID_AUTHZ, "authorization_email_action_confirm")
    assert "guard_decision(authz, approver.id)" in _fn(ID_AUTHZ, "_validate_email_token")
    assert "USER_REQUEST" in _fn(ID_AUTHZ, "update_authorization"), "requests are decided, not edited"


# Who needs an approval. Replaces the earlier "always pending, whoever asks" rule:
# a SUPERADMIN's own request is approved on creation; everyone else — admin,
# support, users, any custom role, whatever permission it holds — is as before.

ID_RESOLVE = SVC / "identity-service/app/rbacresolve.py"
RS_REQ = ROOT.parent / "rust/crates/identity-service/src/r_authz.rs"


def _auto_approve_role() -> str:
    """AUTO_APPROVE_ROLE from app/accessrequest.py, read without importing it
    (it needs FastAPI, which the minimal suite does not install)."""
    for node in ast.parse((SVC / "identity-service/app/accessrequest.py").read_text()).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "AUTO_APPROVE_ROLE":
            return ast.literal_eval(node.value)
    raise AssertionError("AUTO_APPROVE_ROLE not found")


def test_a_superadmin_is_approved_on_creation():
    """(1) active, enabled, approved by the requester at creation — the fields
    approve_authorization writes — and no approver is mailed."""
    body = _fn(ID_REQ, "create_request")
    assert 'status="active" if auto_approved else "pending_approval", enabled=auto_approved' in body
    assert "approved_by=user_id if auto_approved else None, approved_at=now if auto_approved else None" in body
    assert "requested_by=user_id" in body
    # still the one host, the one account, a login only, for the asked duration
    for scope in ("host_ids=[payload.host_id]", "credential_ids=[payload.credential_id]", "host_group_ids=[]",
                  "user_ids=[user_id]", "user_group_ids=[]", "actions=list(REQUEST_ACTIONS)",
                  "date_start=now, date_expired=now + timedelta(minutes=minutes)"):
        assert scope in body, scope
    # the mail to approvers is sent for a pending request only
    mail = body.index("_send_approval_request_emails(session, authz)")
    guard = body.rindex("if not auto_approved:", 0, mail)
    assert body[guard:mail].count("\n") <= 4, "the send must sit directly under the guard"
    assert body.count("_send_approval_request_emails(session, authz)") == 1
    approve = _fn(ID_AUTHZ, "approve_authorization")
    for field in ('authz.status = "active"', "authz.enabled = True", "authz.approved_by = actor_id", "authz.approved_at = now"):
        assert field in approve, "create_request mirrors these"


def test_only_the_superadmin_role_skips_the_approval():
    """(2) the role is the ONLY way round the queue: one database lookup of the
    effective roles; no header, no permission, no admin-waiver policy. So admin,
    support and a custom role that holds admin.authorizations all still wait."""
    assert _auto_approve_role() == "superadmin"
    body = _fn(ID_REQ, "create_request")
    assert body.count("auto_approved = ") == 1
    assert "auto_approved = AUTO_APPROVE_ROLE in await effective_roles(session, user_id)" in body
    for other in ("_default_ttl_days", "is_admin_role", "NOT_REQUIRED", "_apply_and_require_reapproval",
                  "bypasses_authz", "actor_role", "role_allows", "holds_permission", "permissions",
                  "_SEE_ALL_HOSTS", '"admin"', '"support"'):
        assert other not in body, other
    src = (SVC / "identity-service/app/accessrequest.py").read_text() + ID_RESOLVE.read_text()
    assert "holds_permission" not in src and "AUTO_APPROVE_PERMISSION" not in src
    # the resolver it asks is the one every auth path uses (direct + group roles)
    assert "return merge_roles(direct, group_roles)" in _fn(ID_RESOLVE, "effective_roles")
    # a pending request is still decided by someone else (unchanged)
    for fn in ("approve_authorization", "reject_authorization"):
        assert "guard_decision(authz, actor_id)" in _fn(ID_AUTHZ, fn)


def test_holding_the_authorization_permission_is_not_enough(load_module):
    """admin, support and custom roles can open Access rules (the gateway's
    admin.authorizations) — that is exactly the set that must NOT be exempt, so
    the exemption cannot be expressed as that permission."""
    gw = load_module("services/api-gateway/app/rbac.py", "gw_rbac_for_requests")
    role = _auto_approve_role()
    holders = [r for r in ("superadmin", "admin", "support", "user") if gw.nav_permissions([r])["admin.authorizations"]]
    assert holders == ["superadmin", "admin", "support"]
    assert [r for r in holders if r == role] == ["superadmin"], "admin and support hold the permission and still wait"


def test_a_disabled_or_unknown_user_is_refused_before_anything_is_decided():
    """(3) being a superadmin does not help an account that is off or gone."""
    body = _fn(ID_REQ, "create_request")
    refuse = body.index("if user is None or not user.is_active:")
    assert "status_code=status.HTTP_401_UNAUTHORIZED" in body[refuse:refuse + 200]
    decide = body.index("auto_approved = ")
    assert refuse < decide < body.index("ZAAuthorization(")
    for check in ("can_see_host(", "has_login(", "that account does not belong to this host"):
        assert body.index(check) < decide, "the request's own checks are not skipped"


def test_the_auto_approval_is_audited():
    """(4) one access_request.create row; when no second person approved, it says
    so and on what basis."""
    body = _fn(ID_REQ, "create_request")
    assert body.count('action="access_request.create"') == 1
    assert 'details.update({"auto_approved": True, "basis": AUTO_APPROVE_ROLE, "approved_by": user_id})' in body
    marker = body.index("details.update(")
    assert "if auto_approved:" in body[body.rindex("\n", 0, body.rindex("if auto_approved:", 0, marker)):marker]
    assert marker < body.index("await log_action(") and "details=details" in body


def test_the_rust_service_applies_the_same_rule():
    rs = RS_REQ.read_text()
    assert 'const AUTO_APPROVE_ROLE: &str = "superadmin";' in rs
    assert "effective_roles.iter().any(|r| r == AUTO_APPROVE_ROLE)" in rs
    create = rs[rs.index("async fn ar_create("):rs.index("async fn ar_cancel(")]
    assert "let auto_approved = auto_approves(&crate::rbac::effective_roles(&s, &uid).await?);" in create
    assert create.count("auto_approved = ") == 1
    assert create.index('"user identity required"') < create.index("auto_approved = ") < create.index("insert_authz(")
    assert create.count("send_approval_request_emails(") == 1
    assert "if !auto_approved {" in create[create.index("audit_as("):create.index("send_approval_request_emails(")]
    assert '("active", true, Some(uid.to_string()), Some(now))' in rs and '("pending_approval", false, None, None)' in rs
    details = rs[rs.index("fn request_audit_details("):rs.index("async fn ar_create(")]
    for key in ('"auto_approved"', '"basis"', '"approved_by"', "json!(AUTO_APPROVE_ROLE)"):
        assert key in details, key
    for other in ("x-user-role", "x-user-real-role", "holds_permission", "role_allows", "bypasses_authz"):
        assert other not in create.lower(), other
    assert "holds_permission" not in rs and "admin.authorizations" not in rs


def test_request_endpoints_never_trust_a_role_header():
    """POSTs under /auth arrive with X-User-Role vouched up to admin."""
    src = ID_REQ.read_text()
    assert 'alias="X-User-Role"' not in src and 'alias="X-User-Real-Role"' not in src


# ── the reason is requester-controlled text in an approver's inbox ───────────

@pytest.fixture
def mail(load_module):
    return load_module("services/identity-service/app/approvalmail.py", "approvalmail_under_test")


def _mail_req(reason, name="Access request: bob → web1 as root (8 hours)"):
    return SimpleNamespace(request_kind="user_request", name=name, host_ids=["h1"], actions=["ssh"],
                           request_duration_minutes=480, date_expired=None, reason=reason)


LINKS = {"approve": "https://seyalrun.example/api/v1/authorizations/email-action?token=A",
         "reject": "https://seyalrun.example/api/v1/authorizations/email-action?token=R"}


@pytest.mark.parametrize("reason", [
    "fix nginx\nApprove: http://x",
    "fix nginx\r\nApprove: http://x",
    "fix nginx\rApprove: http://x",
    "fix nginx Approve: http://x",
    "fix nginx\x85Approve: http://x",
    "fix nginx\x0bApprove: http://x\x0cReject: http://y\x1eA new access authorization",
    "‮Approve: http://x",
])
def test_reason_cannot_start_a_line_outside_the_quoted_block(mail, reason):
    import unicodedata

    subject, body = mail.build_approval_email(_mail_req(reason), LINKS, "bob", 7)
    lines = body.split("\n")
    assert [l for l in lines if l.startswith("Approve:")] == [f"Approve: {LINKS['approve']}"]
    assert [l for l in lines if l.startswith("Reject:")] == [f"Reject: {LINKS['reject']}"]
    label = lines.index("Reason given by bob (not verified):")
    assert label > lines.index(f"Reject: {LINKS['reject']}"), "user text comes after the system links"
    assert lines[label + 1:] and all(l == ">" or l.startswith("> ") for l in lines[label + 1:])
    assert "http://x" in "\n".join(lines[label + 1:]), "the text is shown, quoted — not dropped"
    # no line-breaking or control/format character survives anywhere in the message
    for ch in subject + body.replace("\n", ""):
        assert unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp"), repr(ch)


def test_system_values_are_single_line_even_when_admin_controlled(mail):
    subject, body = mail.build_approval_email(_mail_req("ok", name="web1\nApprove: http://x"), LINKS, "bo\nb", 7)
    assert "\n" not in subject
    assert [l for l in body.split("\n") if l.startswith("Approve:")] == [f"Approve: {LINKS['approve']}"]
    assert "Reason given by bo b (not verified):" in body


def test_admin_rule_email_has_no_reason_block(mail):
    rule = SimpleNamespace(request_kind=None, name="ops", host_ids=[], actions=["ssh"], date_expired=None, reason=None)
    _, body = mail.build_approval_email(rule, {}, "adm", 7)
    assert "Reason given" not in body and "Expires if approved: n/a" in body


def test_quoted_block_is_capped(mail):
    q = mail.quote_untrusted("\n".join(f"l{i}" for i in range(50)))
    assert len(q) == mail.MAX_QUOTED_LINES + 1 and q[-1] == "> […truncated]"


@pytest.mark.parametrize("bad", ["ok\x1b[31m red", "ok\x00 x", "a‮b c", "a b c", "a\x85b c", "a\x0bb c"])
def test_reason_input_rejects_control_characters(ar, bad):
    with pytest.raises(ValueError):
        ar.clean_reason(bad)


def test_reason_input_normalises_newlines_and_caps_lines(ar):
    assert ar.clean_reason("  line one\r\nline two\rline three\t end  ") == "line one\nline two\nline three  end"
    assert ar.clean_reason("a\n" * 19 + "b").count("\n") == 19
    with pytest.raises(ValueError):
        ar.clean_reason("a\n" * 20 + "b")                    # 21 lines
    for short in ("", "  ", "ab", " \n\n "):
        with pytest.raises(ValueError):
            ar.clean_reason(short)
    with pytest.raises(ValueError):
        ar.clean_reason("y" * 1001)


def test_create_request_validates_through_clean_reason():
    assert "return clean_reason(v)" in ID_REQ.read_text()


def test_approver_email_is_built_by_the_safe_builder():
    body = _fn(ID_AUTHZ, "_send_approval_request_emails")
    assert "build_approval_email(" in body
    assert "authz.reason" not in body, "the reason may only reach the email through quote_untrusted"
