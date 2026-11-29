"""credgate.require_use: placing a vault credential onto hosts (a package proxy
login) needs what revealing it needs — inventory's reveal authorization for the
caller, or an admin's active JIT elevation. Fails closed."""

from __future__ import annotations

import asyncio
import importlib
import sys
import time
import types
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("pydantic_settings")
pytest.importorskip("httpx")

SVC = Path(__file__).resolve().parent.parent / "services/posture-service/app"


def _load():
    if "posture_credgate_pkg" not in sys.modules:
        pkg = types.ModuleType("posture_credgate_pkg")
        pkg.__path__ = [str(SVC)]
        sys.modules["posture_credgate_pkg"] = pkg
    return importlib.import_module("posture_credgate_pkg.credgate")


gate = _load()
deps = sys.modules["posture_credgate_pkg.deps"]
clients = sys.modules["posture_credgate_pkg.clients"]
from fastapi import HTTPException  # noqa: E402


class Req:
    def __init__(self, elevated: str = ""):
        self.headers = {"X-Elevated-Until": elevated} if elevated else {}


def caller(role="admin", uid="u1"):
    return deps.Caller(user_id=uid, username=uid, role=role, real_role=role, kiosk_host_id=None, ip="")


def run(coro):
    return asyncio.run(coro)


def answers(monkeypatch, result):
    calls = []

    async def reveal_authorized(cid, uid):
        calls.append((cid, uid))
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(gate, "reveal_authorized", reveal_authorized)
    return calls


def test_authorized_caller_may_use(monkeypatch):
    calls = answers(monkeypatch, True)
    run(gate.require_use(caller(), Req(), "c1"))
    assert calls == [("c1", "u1")]


def test_unauthorized_caller_is_refused(monkeypatch):
    answers(monkeypatch, False)
    with pytest.raises(HTTPException) as e:
        run(gate.require_use(caller(), Req(), "c1"))
    assert e.value.status_code == 403


def test_elevated_admin_skips_the_lookup_but_an_expired_or_forged_value_does_not(monkeypatch):
    calls = answers(monkeypatch, False)
    run(gate.require_use(caller(), Req(str(int(time.time()) + 600)), "c1"))
    assert calls == []
    for bad in (str(int(time.time()) - 5), "soon", "-1"):
        with pytest.raises(HTTPException):
            run(gate.require_use(caller(), Req(bad), "c1"))


def test_elevation_counts_only_for_admins(monkeypatch):
    answers(monkeypatch, False)
    with pytest.raises(HTTPException):
        run(gate.require_use(caller(role="operator"), Req(str(int(time.time()) + 600)), "c1"))


def test_inventory_down_fails_closed(monkeypatch):
    answers(monkeypatch, clients.UpstreamError(0, "inventory-service unreachable"))
    with pytest.raises(HTTPException) as e:
        run(gate.require_use(caller(), Req(), "c1"))
    assert e.value.status_code == 502
