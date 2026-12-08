"""One host by id (GET /hosts/{id}, POST /hosts/{id}/test) is held to the same
visibility rule as the host list. Inventory does not filter these routes, so
without the gateway check any signed-in user could read any host by id."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import os
import sys
import types
from pathlib import Path

import httpx
import pytest

CORE = Path(__file__).resolve().parents[1]
GW = CORE / "services/api-gateway"
sys.path.insert(0, str(CORE))

H_OWN, H_GROUP, H_OTHER = "11111111-aaaa", "22222222-bbbb", "33333333-cccc"
HOSTS = [{"id": H_OWN, "group_ids": []}, {"id": H_GROUP, "group_ids": ["g-web"]}, {"id": H_OTHER, "group_ids": ["g-db"]}]


def _stub_service_deps():
    """CI installs only the minimal test deps (no fastapi / pydantic-settings). The
    proxy uses a handful of names from them; stand those in so this security test
    runs in CI too. With the real packages installed (local runs) nothing is stubbed.
    Returns the fastapi names stubbed, so they can be removed once the proxy is
    imported — other tests' importorskip("fastapi") must still see it missing."""
    stubbed = []
    try:
        import fastapi  # noqa: F401
    except ImportError:
        fa = types.ModuleType("fastapi")

        class HTTPException(Exception):
            def __init__(self, status_code, detail=None):
                super().__init__(detail)
                self.status_code, self.detail = status_code, detail

        fa.HTTPException, fa.Request, fa.Response = HTTPException, object, object
        fa.status = types.SimpleNamespace(HTTP_502_BAD_GATEWAY=502, HTTP_404_NOT_FOUND=404)
        resp = types.ModuleType("fastapi.responses")
        resp.JSONResponse = lambda content=None, **kw: content
        fa.responses = resp
        sys.modules.update({"fastapi": fa, "fastapi.responses": resp})
        stubbed += ["fastapi", "fastapi.responses"]
    try:
        import pydantic_settings  # noqa: F401
    except ImportError:
        cfg = types.ModuleType("gw_hostdetail.config")
        cfg.get_settings = lambda: types.SimpleNamespace(
            service_jwt_secret="test-secret-test-secret-test-secret",
            identity_service_url="http://identity", inventory_service_url="http://inventory",
            gateway_signing_key="")
        sys.modules["gw_hostdetail.config"] = cfg
    return stubbed


def _pkg(sub: str):
    if "gw_hostdetail" not in sys.modules:
        os.environ.setdefault("SERVICE_JWT_SECRET", "test-secret-test-secret-test-secret")
        stubbed = _stub_service_deps()
        spec = importlib.util.spec_from_file_location("gw_hostdetail", GW / "app/__init__.py",
                                                      submodule_search_locations=[str(GW / "app")])
        mod = importlib.util.module_from_spec(spec)
        sys.modules["gw_hostdetail"] = mod
        spec.loader.exec_module(mod)
        try:
            importlib.import_module("gw_hostdetail.proxy")
        finally:
            for k in stubbed:
                sys.modules.pop(k, None)
    return importlib.import_module(f"gw_hostdetail.{sub}")


@pytest.fixture
def proxy(monkeypatch):
    p = _pkg("proxy")
    state = {"authz": {"is_admin": False, "host_ids": [H_OWN], "host_group_ids": ["g-web"]}, "down": False}

    def handler(req: httpx.Request) -> httpx.Response:
        if state["down"]:
            raise httpx.ConnectError("down", request=req)
        if req.url.path.endswith("/internal/authz/host-ids"):
            assert req.url.params["include_view"] == "true"
            return httpx.Response(200, json=state["authz"])
        if req.url.path.endswith("/api/v1/hosts"):
            return httpx.Response(200, json=HOSTS)
        return httpx.Response(404)

    monkeypatch.setattr(p, "_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    p._state = state
    return p


@pytest.mark.parametrize("path,want", [
    (f"hosts/{H_OTHER}", H_OTHER), (f"hosts/{H_OTHER}/", H_OTHER), (f"hosts/{H_OTHER}/test", H_OTHER),
    ("hosts", None), ("hosts/sync-from-zabbix", None), ("posture/hosts/x", None), ("hostsx/y", None),
    # Anything not plainly hosts/<id>[/test] is refused, never passed through unchecked:
    (f"hosts/{H_OTHER}?x=1", ""), (f"hosts/{H_OTHER}#f", ""), (f"hosts/{H_OWN}/../{H_OTHER}", ""),
    (f"hosts/../hosts/{H_OTHER}", ""), (f"hosts/{H_OTHER}/accounts", ""), ("hosts/", ""), ("hosts//", ""),
    (f"hosts/{H_OTHER} ", ""), (f"hosts/{H_OTHER}%2Ftest", ""), (f"hosts/./{H_OTHER}", ""),
])
def test_which_host_paths_are_checked_or_refused(proxy, path, want):
    assert proxy.host_path_target(path) == want


def test_a_user_sees_only_their_own_and_group_hosts(proxy):
    me = {"user_id": "u1"}
    assert asyncio.run(proxy.host_visible(me, H_OWN))
    assert asyncio.run(proxy.host_visible(me, H_GROUP))
    assert not asyncio.run(proxy.host_visible(me, H_OTHER))
    assert not asyncio.run(proxy.host_visible(me, "no-such-host"))


def test_admin_answer_from_identity_sees_every_host(proxy):
    proxy._state["authz"] = {"is_admin": True}
    assert asyncio.run(proxy.host_visible({"user_id": "u1"}, H_OTHER))


def test_kiosk_login_sees_only_its_bound_host(proxy):
    k = {"user_id": "u1", "kiosk_host_id": H_GROUP}
    assert asyncio.run(proxy.host_visible(k, H_GROUP))
    assert not asyncio.run(proxy.host_visible(k, H_OWN))      # even a host the user could otherwise see


def test_upstream_down_refuses_rather_than_allowing(proxy):
    proxy._state["down"] = True
    with pytest.raises(Exception) as e:
        asyncio.run(proxy.host_visible({"user_id": "u1"}, H_OWN))
    assert getattr(e.value, "status_code", None) == 502


def test_gateway_routes_single_host_reads_through_the_check():
    src = (GW / "app/main.py").read_text()
    i = src.index("target = host_path_target(path)")
    j = src.index("response = await proxy(request, path, identity or {})")
    assert i < j, "the visibility check must run before the request is proxied"
    block = src[i-400:j]
    assert "host_visible(identity, target)" in block and "HTTP_404_NOT_FOUND" in block
    assert "target is not None and not (target and" in block, "an empty target must be refused"
    assert "kiosk_host_id" in block and "sees_all_hosts" in block
