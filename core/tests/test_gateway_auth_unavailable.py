"""A credential that could not be CHECKED is 503, never 401.

Runs the gateway's real security module with identity-service and Redis stubbed.
Needs the gateway's own dependencies (redis, fastapi), so it is skipped in the
minimal CI environment and runs wherever the service suites run.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import sys
from pathlib import Path

import pytest

for _mod in ("fastapi", "redis", "httpx"):
    pytest.importorskip(_mod)

CORE = Path(__file__).resolve().parent.parent
ALIAS = "authun_gw"
SECRET = "gateway-auth-test-secret-" + "x" * 32


@pytest.fixture
def sec(monkeypatch):
    for k, v in {"SERVICE_JWT_SECRET": SECRET, "JWT_SECRET": SECRET, "REDIS_URL": "redis://127.0.0.1:1/0",
                 "LOG_PATH": "/dev/null"}.items():
        monkeypatch.setenv(k, v)
    root = CORE / "services/api-gateway/app"
    spec = importlib.util.spec_from_file_location(ALIAS, root / "__init__.py", submodule_search_locations=[str(root)])
    pkg = importlib.util.module_from_spec(spec)
    sys.modules[ALIAS] = pkg
    spec.loader.exec_module(pkg)
    try:
        yield importlib.import_module(f"{ALIAS}.security"), importlib.import_module(f"{ALIAS}.http")
    finally:
        for k in [k for k in sys.modules if k == ALIAS or k.startswith(ALIAS + ".")]:
            del sys.modules[k]


class _Resp:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body or {}

    def json(self):
        return self._body


def _stub_identity(monkeypatch, http_mod, outcome):
    class Client:
        async def post(self, *a, **kw):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
    monkeypatch.setattr(http_mod, "client", Client())


def test_identity_not_answering_is_503_not_401(sec, monkeypatch):
    import httpx
    from fastapi import HTTPException

    security, http_mod = sec
    for failure in (httpx.ReadTimeout("slow"), httpx.ConnectError("down"), _Resp(500), _Resp(503)):
        _stub_identity(monkeypatch, http_mod, failure)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(security.verify_pat("srpat_whatever"))
        assert ei.value.status_code == 503 and ei.value.headers.get("Retry-After")
        assert not isinstance(ei.value, security.AuthError)  # must pass through `except AuthError` -> 401


def test_a_token_identity_rejects_is_still_401_material(sec, monkeypatch):
    security, http_mod = sec
    for rejected in (_Resp(200, {"valid": False}), _Resp(401), _Resp(404)):
        _stub_identity(monkeypatch, http_mod, rejected)
        with pytest.raises(security.AuthError):
            asyncio.run(security.verify_pat("srpat_whatever"))


def test_session_store_down_is_503_and_grants_nothing(sec, monkeypatch):
    import redis
    from fastapi import HTTPException

    security, _ = sec

    class Down:
        async def get(self, key):
            raise redis.ConnectionError("no redis")
    monkeypatch.setattr(security, "redis_client", Down())
    with pytest.raises(HTTPException) as ei:
        asyncio.run(security.lookup_session("opaque-session-token"))
    assert ei.value.status_code == 503
