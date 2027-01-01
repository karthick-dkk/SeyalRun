"""An open terminal session ends when the time-boxed grant behind it ends.

The deadline logic (terminal-service ws/_expiry.py) and identity's end-of-grant
calculation (_ssh_access_until) are pure, so the properties are checked here
without a database: warn 5 minutes before, re-ask before acting, close at the
end, a renewal keeps the session open, an outage at the end still closes it,
and a session with no end is never watched. The wiring into the session loop is
pinned at the bottom; the resolve field end to end is in test_host_tree_db.py.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
TERMINAL = ROOT / "services/terminal-service/app/ws/terminal.py"
T0 = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def ex(load_module):
    return load_module("services/terminal-service/app/ws/_expiry.py", "expiry_under_test")


class Identity:
    """What authz/resolve would say, and how often it was asked."""

    def __init__(self, answer):
        self.answer, self.asked = answer, 0

    async def __call__(self):
        self.asked += 1
        return self.answer


def step(d, now, idn):
    return asyncio.run(d.step(now, idn))


def test_quiet_until_five_minutes_before(ex):
    end = T0 + timedelta(hours=1)
    d, idn = ex.AccessDeadline(end), Identity(end)
    assert step(d, T0, idn) is None
    assert step(d, end - timedelta(minutes=5, seconds=1), idn) is None
    assert idn.asked == 0, "nothing is asked of identity while the end is far away"


def test_warns_once_then_closes_at_the_end(ex):
    end = T0 + timedelta(hours=1)
    d, idn = ex.AccessDeadline(end), Identity(end)
    assert step(d, end - timedelta(minutes=5), idn) == "warn"
    assert step(d, end - timedelta(minutes=2), idn) is None, "one warning, not one per tick"
    assert step(d, end, idn) == "expire"
    assert idn.asked == 2, "re-asked at the warning and again before closing"


def test_renewed_before_the_warning_moves_the_deadline_silently(ex):
    end, later = T0 + timedelta(hours=1), T0 + timedelta(hours=9)
    d, idn = ex.AccessDeadline(end), Identity(later)
    assert step(d, end - timedelta(minutes=4), idn) is None
    assert d.until == later
    assert step(d, end + timedelta(minutes=1), idn) is None, "the old end no longer closes it"
    assert step(d, later - timedelta(minutes=5), idn) == "warn"


def test_renewed_after_the_warning_keeps_the_session_open(ex):
    end, later = T0 + timedelta(hours=1), T0 + timedelta(hours=2)
    idn = Identity(end)
    d = ex.AccessDeadline(end)
    assert step(d, end - timedelta(minutes=5), idn) == "warn"
    idn.answer = later
    assert step(d, end, idn) is None
    assert d.until == later and not d.warned, "the new end gets its own warning"


def test_made_permanent_stops_the_watch(ex):
    end = T0 + timedelta(hours=1)
    d = ex.AccessDeadline(end)
    assert step(d, end, Identity(ex.FOREVER)) is None
    assert not d.active
    assert step(d, end + timedelta(days=30), Identity(ex.GONE)) is None


def test_grant_gone_or_identity_down_at_the_end_closes(ex):
    end = T0 + timedelta(hours=1)
    for answer in (ex.GONE, ex.UNKNOWN, end, end - timedelta(minutes=1)):
        d = ex.AccessDeadline(end)
        assert step(d, end + timedelta(seconds=10), Identity(answer)) == "expire", answer


def test_identity_down_at_the_warning_still_warns_and_keeps_the_end(ex):
    end = T0 + timedelta(hours=1)
    d = ex.AccessDeadline(end)
    assert step(d, end - timedelta(minutes=3), Identity(ex.UNKNOWN)) == "warn"
    assert d.until == end


def test_shortened_grant_closes_at_the_new_end(ex):
    end = T0 + timedelta(hours=1)
    d = ex.AccessDeadline(end)
    now = end - timedelta(minutes=4)
    assert step(d, now, Identity(now - timedelta(seconds=1))) == "expire"


def test_no_end_is_never_watched(ex):
    d, idn = ex.AccessDeadline(None), Identity(ex.GONE)
    assert step(d, T0 + timedelta(days=365), idn) is None and idn.asked == 0


def test_resolve_is_read_like_session_creation(ex):
    iso = (T0 + timedelta(hours=1)).isoformat()
    ok = {"credential_ids": ["c1", "c2"], "actions": ["ssh", "sftp"], "access_until": iso}
    assert ex.answer_from_resolve(ok, "c2") == T0 + timedelta(hours=1)
    assert ex.answer_from_resolve({**ok, "access_until": None}, "c1") is ex.FOREVER
    assert ex.answer_from_resolve(ok, "c3") is ex.GONE, "another account's grant does not keep this one"
    assert ex.answer_from_resolve({**ok, "actions": ["sftp"]}, "c1") is ex.GONE
    assert ex.answer_from_resolve({**ok, "actions": []}, "c1") == T0 + timedelta(hours=1), "empty = no per-action limit"
    assert ex.answer_from_resolve({"credential_id": "c1", "access_until": iso.replace("+00:00", "Z")}, "c1") \
        == T0 + timedelta(hours=1)
    assert ex.answer_from_resolve({"credential_ids": [], "actions": [], "access_until": None}, "c1") is ex.GONE


# ── identity: until when a grant lasts ───────────────────────────────────────

def _until_fn():
    """_ssh_access_until and the resolve helpers it replays, lifted out of
    identity's internal.py without importing the service (its imports need the
    app package)."""
    import ast

    src = (ROOT / "services/identity-service/app/api/internal.py").read_text()
    want = {"_ssh_access_until", "_grants_ssh_with", "_union_best_rank_actions"}
    nodes = [n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name in want]
    assert {n.name for n in nodes} == want
    ns: dict = {"datetime": datetime, "ZAAuthorization": object}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "internal.py", "exec"), ns)
    return ns["_ssh_access_until"]


def rule(creds=("c1",), actions=("ssh",), end=None, rank=0):
    return rank, SimpleNamespace(credential_ids=list(creds), credential_id=None, actions=list(actions), date_expired=end)


def test_grant_end_replays_the_login_decision():
    until = _until_fn()
    a, b = T0 + timedelta(hours=1), T0 + timedelta(hours=8)
    assert until([rule(end=a), rule(end=b)], "c1") == b, "the grant lasts while any peer rule lasts"
    assert until([rule(end=a), rule()], "c1") is None, "a permanent rule means no end"
    assert until([rule(end=a), rule(creds=("c2",), rank=0)], "c1") == a, \
        "a permanent rule for ANOTHER account does not keep this one"
    assert until([rule(end=a), rule(actions=("sftp",))], "c1") == a, "a peer without ssh adds no ssh"
    assert until([rule(creds=("c2",), end=a)], "c1") is None, "not granted now: nothing to watch"
    # ssh coming from one peer and the account from another: ends when either goes
    assert until([rule(actions=("sftp",)), rule(creds=("c2",), end=a)], "c1") == a
    # a permanent group rule (rank 2) is shadowed by a narrower direct rule that
    # names another account; the direct temporary grant's end still counts
    assert until([rule(end=a), rule(creds=("c9",), actions=("sftp",)), rule(rank=2)], "c1") == a
    # ...but once nothing narrower is left, the broader permanent rule does keep it
    assert until([rule(end=a), rule(rank=2)], "c1") is None


def test_session_loop_uses_the_deadline():
    src = TERMINAL.read_text()
    loop = src[src.index("async with asyncio.timeout(_LOOP_STUCK_SECONDS) as guard:"):]
    assert "while True:" in loop[:900], "the whole loop runs under the guard"
    assert "deadline.step(" in loop[:4000]
    assert 'sess.status = "expired"' in loop[:5500]
    assert 'credential_id=sess.credential_id' in src, "the end asked for is this session's account"
    assert "if sess.elevation_used:" in src
    load = src[src.index("async def _load_deadline"):]
    assert "if first is _expiry.GONE:" in load[:1500], "a session whose grant is already gone is closed, not left unwatched"
    assert '("error", "terminated", "expired")' in src, "teardown must not overwrite the expired status"
