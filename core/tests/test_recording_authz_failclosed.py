"""Recording reads fail closed. A non-admin is only let through when
terminal-service proves who owns the session; an unknown session (terminal-service
down, or the session row gone) must hide the recording, not expose it."""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "services/recording-service/app/api/recordings.py"


def _fn(name: str) -> ast.AsyncFunctionDef:
    tree = ast.parse(SRC.read_text())
    return next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == name)


def _has_none_guard(fn: ast.AST, action: type) -> bool:
    """`if sess_info is None and not is_admin: <action>` exists in fn."""
    for n in ast.walk(fn):
        if isinstance(n, ast.If) and isinstance(n.test, ast.BoolOp) and isinstance(n.test.op, ast.And):
            src = ast.unparse(n.test)
            if "sess_info is None" in src and "not is_admin" in src:
                if any(isinstance(b, action) or (isinstance(b, ast.Raise)) for b in n.body):
                    return True
    return False


def test_list_hides_recordings_with_unknown_session_for_non_admins():
    assert _has_none_guard(_fn("list_recordings"), ast.Continue)


def test_detail_denies_unknown_session_for_non_admins():
    assert _has_none_guard(_fn("get_recording"), ast.Raise)


def test_frames_deny_unknown_session_for_non_admins():
    assert _has_none_guard(_fn("get_recording_frames"), ast.Raise)
