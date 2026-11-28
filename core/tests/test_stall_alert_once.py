"""A stalled run is alerted once, even while Redis is down.

Staging, 2026-11-28: Redis crash-looped for 11 hours. create_notification saved
the row and then raised on the Redis publish, so the stalled-run sweep never
recorded that it had alerted, and a fresh "Job run has outlived its timeout"
was saved every minute (198 for one run). This runs the real
_alert_stalled_runs and create_notification (taken out of their modules, no
database or Redis) through several scheduler ticks with Redis failing.
"""
from __future__ import annotations

import ast
import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as NS

AUTO = Path(__file__).resolve().parent.parent / "services/automation-service/app"


class Col:
    """Stands in for a column in the sweep's WHERE clause."""
    def __eq__(self, other):
        return True

    def __lt__(self, other):
        return True

    __hash__ = object.__hash__


def _functions(path: Path, names: set[str]) -> list[ast.AST]:
    out = []
    for n in ast.parse(path.read_text()).body:
        if isinstance(n, (ast.AsyncFunctionDef, ast.FunctionDef)) and n.name in names:
            n.body = [b for b in n.body if not isinstance(b, ast.ImportFrom)]  # injected below
            out.append(n)
    assert {n.name for n in out} == names
    return out


def run_ticks(ticks: int, redis_up: bool):
    saved: list = []
    commits: list = []
    run = NS(id="run-1", status="running", params={"_op_token": "t"})

    class Result:
        def scalars(self):
            return self

        def all(self):
            return [run]

    class SweepSession:
        async def execute(self, _q):
            return Result()

        async def commit(self):
            commits.append(dict(run.params or {}))

    class NotifSession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        def add(self, n):
            saved.append(n)

        async def commit(self):
            pass

        async def refresh(self, n):
            n.id, n.created_at = f"n{len(saved)}", datetime.now(timezone.utc)

    class Redis:
        async def publish(self, channel, payload):
            if not redis_up:
                raise ConnectionError("redis down")

    class Query:
        def where(self, *a):
            return self

        def limit(self, *a):
            return self

    ns = {
        "select": lambda *a: Query(), "or_": lambda *a: True, "and_": lambda *a: True,
        "ZAJobRun": NS(status=Col(), started_at=Col()),
        "get_settings": lambda: NS(job_exec_timeout_seconds=600),
        "ZANotification": lambda **kw: NS(**kw), "SessionLocal": NotifSession,
        "get_redis": Redis, "json": json, "logger": logging.getLogger("stall-test"),
        "_dispatch_group_alert": None, "STALE_APPROVAL_SECONDS": 3600, "STUCK_RUN_GRACE_SECONDS": 300,
    }
    from datetime import timedelta
    ns["timedelta"] = timedelta
    nodes = _functions(AUTO / "scheduler.py", {"_alert_stalled_runs"}) + \
        _functions(AUTO / "runner.py", {"create_notification"})
    for n in nodes:
        n.decorator_list = []
        for a in n.args.args + n.args.kwonlyargs:
            a.annotation = None
        n.returns = None
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "stall", "exec"), ns)
    errors = []
    for _ in range(ticks):
        try:
            asyncio.run(ns["_alert_stalled_runs"](SweepSession(), datetime.now(timezone.utc)))
        except Exception as exc:  # the scheduler logs and carries on; count it
            errors.append(exc)
    return saved, commits, errors


def test_redis_down_still_one_alert():
    saved, commits, errors = run_ticks(5, redis_up=False)
    assert len(saved) == 1, f"{len(saved)} alerts for one stalled run"
    assert errors == [], "a failed live push is not a failed alert"
    assert commits and commits[0].get("_stall_notified") is True


def test_redis_up_one_alert():
    saved, _, errors = run_ticks(3, redis_up=True)
    assert len(saved) == 1 and errors == []
    assert saved[0].title == "Job run has outlived its timeout without finishing"
