"""An authorization is decided once, and an approval link is spent once.

Every path that takes a za_authorizations row out of pending_approval (approve /
reject in the console, the e-mailed links, a requester's cancel) used to read the
row, check `status` in the handler and write it back unconditionally — two
requests racing each other (a double click, two approvers) both passed the check
and both decided. The check now IS the write: a conditional UPDATE whose row
count is tested, with the whole decision rolled back when it changes nothing.

These are the properties that hold without a database, for the Python service
and its Rust port alike. The race itself (six simultaneous requests, exactly one
decision, the others answered like a later request) runs against a real
PostgreSQL on both in rust/parity/identity_authz.py, scenario "a decision is
made once".
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
API = ROOT / "services/identity-service/app/api"
PY_AUTHZ = API / "authorizations.py"
PY_REQ = API / "access_requests.py"
RS_AUTHZ = ROOT.parent / "rust/crates/identity-service/src/r_authz.rs"


def _py_fn(path: Path, name: str) -> str:
    src = path.read_text()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(src, node)
    raise AssertionError(f"{name} not found in {path.name}")


def _rs_fn(name: str) -> str:
    src = RS_AUTHZ.read_text()
    m = re.search(rf"^async fn {name}\b.*?^}}\n", src, re.S | re.M)
    assert m, f"{name} not found in r_authz.rs"
    return m.group(0)


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_claim_is_one_conditional_update_with_its_row_count_checked():
    py = _flat(_py_fn(PY_AUTHZ, "claim_pending"))
    assert "update(ZAAuthorization)" in py
    assert 'ZAAuthorization.id == authz_id, ZAAuthorization.status == "pending_approval"' in py
    assert "rowcount == 1" in py
    assert "no_autoflush" in py, "nothing may reach the row before the claim"
    rs = _flat(_rs_fn("claim_pending"))
    assert "UPDATE za_authorizations SET status = $2 WHERE id = $1 AND status = 'pending_approval'" in rs
    assert "rows_affected() == 1" in rs


@pytest.mark.parametrize("fn,new_status", [("approve_authorization", "active"), ("reject_authorization", "rejected")])
def test_console_decisions_claim_before_they_write(fn, new_status):
    body = _py_fn(PY_AUTHZ, fn)
    claim = f'if not await claim_pending(session, authz_id, "{new_status}"):'
    assert claim in body
    assert body.index(claim) < body.index(f'authz.status = "{new_status}"') < body.index("session.commit()")
    assert "raise await _refuse_not_pending(session, authz_id)" in body


def test_a_lost_claim_is_rolled_back_and_answered_like_a_later_request():
    refuse = _py_fn(PY_AUTHZ, "_refuse_not_pending")
    assert refuse.index("session.rollback()") < refuse.index("select(ZAAuthorization.status)")
    # the wording the status check in approve/reject already returns
    wording = 'detail=f"authorization is {authz.status}, not pending approval"'
    assert wording in _py_fn(PY_AUTHZ, "approve_authorization")
    assert 'detail=f"authorization is {current}, not pending approval"' in refuse
    rs = _flat(_rs_fn("az_decide"))
    assert rs.count("not pending approval") == 2
    assert 'format!("authorization is {st}, not pending approval")' in rs
    assert rs.index("claim_pending(&mut tx") < rs.index("tx.rollback()") < rs.index("save_authz(&mut *tx") < rs.index("tx.commit()")
    assert "save_authz(&s.db" not in rs, "the decision is written inside the claiming transaction only"


def test_the_emailed_link_is_spent_conditionally_and_only_with_the_claim():
    py = _flat(_py_fn(PY_AUTHZ, "authorization_email_action_confirm"))
    token_update = ("update(ZAAuthorizationApprovalToken) .where(ZAAuthorizationApprovalToken.id == tok.id, "
                    "ZAAuthorizationApprovalToken.used_at.is_(None))")
    assert token_update in py
    assert "burned.rowcount == 1" in py
    # claim first, then the token; either failing rolls back and re-validates,
    # which yields the existing "Already used" / "Already handled" page
    assert py.index("claim_pending(session, authz.id") < py.index(token_update) < py.index("session.rollback()")
    assert py.index("session.rollback()") < py.index("_validate_email_token(session, token)", py.index("session.rollback()"))
    assert py.index("session.rollback()") < py.index('authz.status, authz.enabled = "active", True') < py.index("session.commit()")
    assert "tok.used_at = datetime.now" not in py, "no unconditional burn"

    rs = _flat(_rs_fn("az_email_post"))
    assert "UPDATE za_authz_approval_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL" in rs
    assert "SET used_at = $2 WHERE id = $1\"" not in rs
    assert rs.index("claim_pending(&mut tx") < rs.index("AND used_at IS NULL") < rs.index("tx.rollback()")
    assert rs.index("tx.rollback()") < rs.index("validate_email_token(&s, &token)", rs.index("tx.rollback()"))
    assert rs.index("tx.rollback()") < rs.index("save_authz(&mut *tx") < rs.index("tx.commit()")


def test_the_refusal_pages_are_the_existing_ones_on_both_sides():
    py, rs = PY_AUTHZ.read_text(), RS_AUTHZ.read_text()
    for page in ('"Already used", "This approval link has already been used."',):
        assert py.count(page) == 2 and rs.count(page) == 2   # the validation and the fallback after a lost race
    assert "This request is already '{authz.status}' — no action was taken." in py
    assert "This request is already '{}' — no action was taken." in rs


def test_a_cancel_cannot_win_alongside_an_approval():
    py = _py_fn(PY_REQ, "cancel_request")
    claim = 'if not await claim_pending(session, request_id, "cancelled"):'
    assert claim in py
    assert py.index(claim) < py.index("session.rollback()") < py.index('authz.status = "cancelled"') < py.index("session.commit()")
    assert 'detail=f"access request is {current}, not pending"' in py
    rs = _flat(_rs_fn("ar_cancel"))
    assert rs.index('claim_pending(&mut tx, &a.id, "cancelled")') < rs.index("tx.rollback()") < rs.index("save_authz(&mut *tx") < rs.index("tx.commit()")
    assert 'format!("access request is {st}, not pending")' in rs


def test_no_decision_path_writes_an_authorization_unconditionally():
    """Every handler that moves a row out of pending_approval goes through the claim."""
    rs = RS_AUTHZ.read_text()
    for fn in ("az_decide", "az_email_post", "ar_cancel"):
        body = _rs_fn(fn)
        assert "claim_pending(" in body and "save_authz(&s.db" not in body, fn
    # the only remaining pool-level save is the edit, which re-opens approval rather than deciding
    assert rs.count("save_authz(&s.db") == 1 and "save_authz(&s.db" in _rs_fn("az_update")
    for path, fns in ((PY_AUTHZ, ("approve_authorization", "reject_authorization", "authorization_email_action_confirm")),
                      (PY_REQ, ("cancel_request",))):
        for fn in fns:
            assert "claim_pending(" in _py_fn(path, fn), fn
