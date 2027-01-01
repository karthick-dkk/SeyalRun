"""Every public route needs a gateway-signed user, or names why it does not.

X-User-* headers survive only when api-gateway signed them
(libs/servicetoken/gateway.py). A route that reads none of them is reachable by
any service holding SERVICE_JWT_SECRET, so each such route must be on the list
below with its reason. Adding a route without a user dependency fails here.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parents[1]
SERVICES = ["identity-service", "inventory-service", "terminal-service", "recording-service",
            "automation-service", "zabbix-integration-service", "metrics-service", "posture-service"]

NO_USER_BY_DESIGN = {
    # Before login there is no user: these authenticate the person.
    "/api/v1/auth/login", "/api/v1/auth/zbx-sso-init",
    "/api/v1/auth/sso-exchange", "/api/v1/auth/jumpserver-login",
    # One-time approval links from email; the link's own signed token is the authority.
    "/api/v1/authorizations/email-action", "/api/v1/changes/email-action",
    # Zabbix calls these; HMAC-signed with ZABBIX_WEBHOOK_HMAC_SECRET.
    "/api/v1/webhook/zabbix", "/api/v1/webhook/zabbix/execute", "/api/v1/webhook/zabbix/monitor",
    # Prometheus counters, internal network only.
    "/metrics",
}

_PROBE = r'''
import importlib, json, os, sys
root, svc = sys.argv[1], sys.argv[2]
for k, v in {"DB_ENGINE": "postgres", "DB_PASSWORD": "x", "SERVICE_JWT_SECRET": "s"*64, "JWT_SECRET": "s"*64,
             "ZA_VAULT_PASSWORD": "s"*64, "ZA_VAULT_SALT": "0"*32, "API_TOKEN_PEPPER": "p"*64, "LOG_PATH": os.devnull,
             "ZABBIX_WEBHOOK_HMAC_SECRET": "h"*64, "REDIS_URL": "redis://x:6379/0", "VAULT_FIELD_SECRET": "f"*64}.items():
    os.environ.setdefault(k, v)
sys.path.insert(0, root); sys.path.insert(0, f"{root}/services/{svc}")
from fastapi.routing import iter_route_contexts
app = importlib.import_module("app.main").app
def hdrs(d, acc):
    for p in d.header_params: acc.add((p.field_info.alias or p.name).lower().replace("_", "-"))
    for x in d.dependencies: hdrs(x, acc)
    return acc
out = []
# app.routes holds one object per included router; only this walk reaches the routes inside.
for r in iter_route_contexts(app.routes):
    if getattr(r, "dependant", None) is not None:
        out.append([r.path, sorted(getattr(r, "methods", None) or ["WS"]), sorted(hdrs(r.dependant, set()))])
print(json.dumps(out))
'''


@pytest.mark.parametrize("svc", SERVICES)
def test_route_needs_user_or_is_listed(svc):
    for m in ("fastapi", "sqlalchemy", "pydantic_settings", "redis", "httpx", "cryptography"):
        pytest.importorskip(m)
    p = subprocess.run([sys.executable, "-c", _PROBE, str(CORE), svc], capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        why = (p.stderr.strip().splitlines() or ["no output"])[-1]
        if "ModuleNotFoundError" in why:      # a package only this service needs
            pytest.skip(f"{svc} app does not import here: {why}")
        pytest.fail(f"{svc}: its routes could not be read: {why}")
    bad = []
    routes = json.loads(p.stdout.strip().splitlines()[-1])
    declared = sum(len(re.findall(r"^@(?:router|app)\.(?:get|post|put|patch|delete)\(", f.read_text(), re.M))
                   for f in (CORE / "services" / svc / "app").rglob("*.py"))
    assert len(routes) >= declared > 0, f"{svc}: saw {len(routes)} of {declared} routes, so this test proves nothing"
    for path, methods, headers in routes:
        if "/internal/" in path or path.endswith("/health") or path in NO_USER_BY_DESIGN:
            continue
        if methods == ["WS"]:
            continue  # WebSockets authenticate with a short-lived ticket in the URL
        if not any(h.startswith("x-user-") for h in headers):
            bad.append(f"{','.join(methods)} {path}")
    assert not bad, f"{svc}: routes reachable with the shared service token alone: {bad}"
