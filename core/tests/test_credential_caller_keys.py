"""inventory's credential secret route needs a token signed with the calling
service's OWN Ed25519 key, not just the shared HS256 service token.

Before 4.1 every service held SERVICE_JWT_SECRET, so a compromised metrics- or
posture-service could mint `iss=automation-service` and read every host
credential. Drives the real inventory router (database swapped for a stub that
finds no row: a 404 means the caller got past authentication).
"""

from __future__ import annotations

import base64
import importlib
import importlib.util
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

import jwt  # noqa: E402
from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from libs.servicetoken import ServiceTokenError, mint  # noqa: E402
from libs.servicetoken.signed import CREDENTIAL_AUDIENCE, mint_signed, verify_signed  # noqa: E402

CORE = Path(__file__).resolve().parents[1]
REPO = CORE.parent
SECRET = "s" * 64
ALIAS = "inv_credcaller_app"


def _pair():
    k = Ed25519PrivateKey.generate()
    priv = base64.b64encode(k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())).decode()
    pub = base64.b64encode(k.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).decode()
    return priv, pub


AUTO, TERM, ROGUE = _pair(), _pair(), _pair()


class _NoRows:
    async def execute(self, *_a, **_k):
        class R:
            def scalar_one_or_none(self):
                return None
        return R()


@pytest.fixture(scope="module")
def inv():
    # The route tests need the service stack; CI's minimal deps run the rest.
    for m in ("fastapi", "sqlalchemy", "pydantic_settings"):
        pytest.importorskip(m)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    mp = pytest.MonkeyPatch()
    env = {
        "DB_ENGINE": "postgres", "DB_PASSWORD": "x", "SERVICE_JWT_SECRET": SECRET, "JWT_SECRET": SECRET,
        "ZA_VAULT_PASSWORD": SECRET, "ZA_VAULT_SALT": "0" * 32, "LOG_PATH": os.devnull,
        "AUTOMATION_SIGNING_PUB": AUTO[1], "TERMINAL_SIGNING_PUB": TERM[1],
    }
    for k, v in env.items():
        mp.setenv(k, v)
    root = CORE / "services/inventory-service/app"
    spec = importlib.util.spec_from_file_location(ALIAS, root / "__init__.py", submodule_search_locations=[str(root)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[ALIAS] = mod
    spec.loader.exec_module(mod)
    from libs.dbcore import Base
    before = set(Base.metadata.tables)
    config = importlib.import_module(f"{ALIAS}.config")
    config.get_settings.cache_clear()
    creds = importlib.import_module(f"{ALIAS}.api.credentials")
    database = importlib.import_module(f"{ALIAS}.database")
    app = FastAPI()
    app.include_router(creds.router, prefix="/api/v1")

    async def no_db():
        yield _NoRows()
    app.dependency_overrides[database.get_session] = no_db
    try:
        yield TestClient(app), config, mp
    finally:
        for k in [k for k in sys.modules if k == ALIAS or k.startswith(ALIAS + ".")]:
            del sys.modules[k]
        for name in set(Base.metadata.tables) - before:
            Base.metadata.remove(Base.metadata.tables[name])
        mp.undo()


def test_signature_must_match_the_claimed_service():
    """Library level, no web stack: the property the route relies on."""
    keys = {"automation-service": AUTO[1], "terminal-service": TERM[1]}
    both = {"automation-service", "terminal-service"}
    ok = mint_signed("automation-service", CREDENTIAL_AUDIENCE, AUTO[0], subject="u1")
    assert verify_signed(ok, CREDENTIAL_AUDIENCE, keys, both)["sub"] == "u1"
    now = int(time.time())
    bad = [
        mint_signed("automation-service", CREDENTIAL_AUDIENCE, TERM[0]),       # another service's key
        mint_signed("automation-service", CREDENTIAL_AUDIENCE, ROGUE[0]),      # a key nobody trusts
        mint_signed("posture-service", CREDENTIAL_AUDIENCE, ROGUE[0]),         # not on the allowlist
        mint_signed("automation-service", "inventory-service", AUTO[0]),       # wrong audience
        mint_signed("automation-service", CREDENTIAL_AUDIENCE, AUTO[0], ttl_seconds=-5),
        jwt.encode({"iss": "automation-service", "aud": CREDENTIAL_AUDIENCE, "iat": now, "exp": now + 60},
                   SECRET, algorithm="HS256"),                                 # shared-secret forgery
        "not-a-token",
    ]
    for tok in bad:
        with pytest.raises(ServiceTokenError):
            verify_signed(tok, CREDENTIAL_AUDIENCE, keys, both)
    with pytest.raises(ServiceTokenError):  # terminal is not allowed where only automation is
        verify_signed(mint_signed("terminal-service", CREDENTIAL_AUDIENCE, TERM[0]), CREDENTIAL_AUDIENCE, keys,
                      {"automation-service"})


def _hs(iss="automation-service"):
    return {"X-Service-Token": mint(iss, "inventory-service", SECRET)}


def _signed(iss, priv, aud=CREDENTIAL_AUDIENCE, **kw):
    return {"X-Caller-Token": mint_signed(iss, aud, priv, **kw)}


URL = "/api/v1/internal/credentials/c1/secret"


def test_real_callers_get_through(inv):
    c, _, _ = inv
    assert c.get(URL, headers={**_hs(), **_signed("automation-service", AUTO[0])}).status_code == 404
    assert c.get(URL, headers={**_hs("terminal-service"), **_signed("terminal-service", TERM[0])}).status_code == 404
    r = c.put(URL, json={"secret": {}}, headers={**_hs(), **_signed("automation-service", AUTO[0])})
    assert r.status_code == 404


def test_shared_secret_alone_is_refused(inv):
    """What a compromised metrics-service can do: HS256 with any issuer it likes."""
    c, _, _ = inv
    assert c.get(URL, headers=_hs("automation-service")).status_code == 403
    assert c.put(URL, json={"secret": {}}, headers=_hs("automation-service")).status_code == 403


def test_another_services_name_with_the_wrong_key_is_refused(inv):
    c, _, _ = inv
    for priv in (TERM[0], ROGUE[0]):
        assert c.get(URL, headers={**_hs(), **_signed("automation-service", priv)}).status_code == 403
    # An HS256 token in the signed header, made with the shared secret.
    forged = jwt.encode({"iss": "automation-service", "aud": CREDENTIAL_AUDIENCE, "iat": int(time.time()),
                         "exp": int(time.time()) + 60}, SECRET, algorithm="HS256")
    assert c.get(URL, headers={**_hs(), "X-Caller-Token": forged}).status_code == 403


def test_unlisted_issuer_and_wrong_method_are_refused(inv):
    c, _, _ = inv
    # posture/metrics have no key in the allowlist even if they generate one.
    assert c.get(URL, headers={**_hs(), **_signed("posture-service", ROGUE[0])}).status_code == 403
    # terminal-service reads credentials but never writes them.
    r = c.put(URL, json={"secret": {}}, headers={**_hs(), **_signed("terminal-service", TERM[0])})
    assert r.status_code == 403


def test_wrong_audience_and_expired_are_refused(inv):
    c, _, _ = inv
    assert c.get(URL, headers={**_hs(), **_signed("automation-service", AUTO[0], aud="inventory-service")}).status_code == 403
    assert c.get(URL, headers={**_hs(), **_signed("automation-service", AUTO[0], ttl_seconds=-5)}).status_code == 403


def test_no_verify_keys_fails_closed(inv):
    c, config, mp = inv
    mp.setenv("AUTOMATION_SIGNING_PUB", "")
    mp.setenv("TERMINAL_SIGNING_PUB", "")
    config.get_settings.cache_clear()
    try:
        assert c.get(URL, headers={**_hs(), **_signed("automation-service", AUTO[0])}).status_code == 503
    finally:
        mp.setenv("AUTOMATION_SIGNING_PUB", AUTO[1])
        mp.setenv("TERMINAL_SIGNING_PUB", TERM[1])
        config.get_settings.cache_clear()


def test_every_caller_signs_its_credential_fetches():
    auto = CORE / "services/automation-service/app"
    sites = 0
    for f in auto.rglob("*.py"):
        src = f.read_text()
        for m in re.finditer(r'internal/credentials/\{[^}]+\}/secret"', src):
            sites += 1
            window = src[m.end():m.end() + 160]
            assert "caller_headers(" in window, f"{f.relative_to(CORE)} fetches a credential unsigned"
    assert sites >= 10
    term = (CORE / "services/terminal-service/app/ws/terminal.py").read_text()
    assert 'mint_signed("terminal-service", CREDENTIAL_AUDIENCE' in term


@pytest.mark.parametrize("runner", ["ensure", "install"])
def test_key_generation_is_idempotent_and_derives_the_public_half(tmp_path, runner):
    if subprocess.run(["openssl", "version"], capture_output=True).returncode != 0:
        pytest.skip("no openssl")
    env_file = tmp_path / ".env"
    other = _pair()
    # A stale public key must be replaced by the one derived from the private key.
    env_file.write_text(f"X=1\nTERMINAL_SIGNING_KEY={TERM[0]}\nTERMINAL_SIGNING_PUB={other[1]}\n")
    if runner == "ensure":
        cmd = ["bash", str(REPO / "ops/ensure-signing-keys.sh"), str(env_file)]
    else:
        src = (REPO / "install.sh").read_text()
        block = src[src.index("_sk_b64() {"):src.index("done\n", src.index("for _svc in AUTOMATION TERMINAL")) + 5]
        script = tmp_path / "block.sh"
        script.write_text("set -euo pipefail\nok() { echo \"$*\"; }\ncd " + str(tmp_path) + "\n" + block)
        cmd = ["bash", str(script)]
    subprocess.run(cmd, check=True, capture_output=True)
    first = env_file.read_text()
    subprocess.run(cmd, check=True, capture_output=True)
    assert env_file.read_text() == first
    vals = dict(line.split("=", 1) for line in first.splitlines())
    assert vals["TERMINAL_SIGNING_KEY"] == TERM[0]
    assert vals["TERMINAL_SIGNING_PUB"] == TERM[1]
    tok = mint_signed("automation-service", CREDENTIAL_AUDIENCE, vals["AUTOMATION_SIGNING_KEY"])
    assert verify_signed(tok, CREDENTIAL_AUDIENCE, {"automation-service": vals["AUTOMATION_SIGNING_PUB"]},
                         {"automation-service"})["iss"] == "automation-service"


# ── automation-service /internal endpoints ───────────────────────────────────
from libs.servicetoken.signed import AUTOMATION_INTERNAL_AUDIENCE, SIGNERS  # noqa: E402

KEYS = {svc: _pair() for svc in ("identity-service", "inventory-service", "zabbix-integration-service",
                                 "posture-service", "metrics-service")}
AUTO_ALIAS = "auto_internalcaller_app"


class _Empty:
    async def get(self, *_a, **_k):
        return None

    async def execute(self, *_a, **_k):
        raise AssertionError("not reached in these tests")


@pytest.fixture(scope="module")
def auto():
    for m in ("fastapi", "sqlalchemy", "pydantic_settings"):
        pytest.importorskip(m)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    mp = pytest.MonkeyPatch()
    env = {"DB_ENGINE": "postgres", "DB_PASSWORD": "x", "SERVICE_JWT_SECRET": SECRET, "LOG_PATH": os.devnull}
    for svc, (_, pub) in KEYS.items():
        if svc in SIGNERS:
            env[f"{SIGNERS[svc]}_SIGNING_PUB"] = pub
    for k, v in env.items():
        mp.setenv(k, v)
    root = CORE / "services/automation-service/app"
    spec = importlib.util.spec_from_file_location(AUTO_ALIAS, root / "__init__.py", submodule_search_locations=[str(root)])
    mod = importlib.util.module_from_spec(spec)
    # The service imports itself as `app`; alias that for the duration.
    saved = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in saved:
        del sys.modules[k]
    sys.modules[AUTO_ALIAS] = mod
    sys.modules["app"] = mod
    spec.loader.exec_module(mod)
    from libs.dbcore import Base
    before = set(Base.metadata.tables)
    try:
        importlib.import_module("app.config").get_settings.cache_clear()
        internal = importlib.import_module("app.api.internal")
        database = importlib.import_module("app.database")
    except Exception as exc:  # noqa: BLE001 - a dependency this venv lacks
        pytest.skip(f"automation app not importable here: {exc}")
    api = FastAPI()
    api.include_router(internal.router, prefix="/api/v1")

    async def no_db():
        yield _Empty()
    api.dependency_overrides[database.get_session] = no_db
    try:
        yield TestClient(api)
    finally:
        for k in [k for k in sys.modules if k in (AUTO_ALIAS, "app") or k.startswith(("app.", AUTO_ALIAS + "."))]:
            del sys.modules[k]
        sys.modules.update(saved)
        for name in set(Base.metadata.tables) - before:
            Base.metadata.remove(Base.metadata.tables[name])
        mp.undo()


def _as(svc, key=None):
    h = {"X-Service-Token": mint(svc, "automation-service", SECRET)}
    h["X-Caller-Token"] = mint_signed(svc, AUTOMATION_INTERNAL_AUDIENCE, key or KEYS[svc][0])
    return h


# endpoint -> services that may call it. Anything past auth answers 422 (empty
# body) or 404 (no such row); a refused caller gets 403.
ROUTES = {
    ("POST", "/api/v1/internal/job-runs"): {"inventory-service", "zabbix-integration-service"},
    ("POST", "/api/v1/internal/notifications"): {"identity-service", "inventory-service", "posture-service"},
    ("POST", "/api/v1/internal/posture/facts-runs"): {"posture-service"},
    ("POST", "/api/v1/internal/posture/host-runs"): {"posture-service"},
    ("POST", "/api/v1/internal/posture/host-runs/r1/collected"): {"posture-service"},
    ("POST", "/api/v1/internal/posture/hook-runs"): {"posture-service"},
    ("GET", "/api/v1/internal/posture/hook-templates/t1"): {"posture-service"},
    ("GET", "/api/v1/internal/job-runs/r1"): {"posture-service", "zabbix-integration-service"},
}


def test_internal_routes_admit_only_their_callers(auto):
    for (method, path), allowed in ROUTES.items():
        for svc in KEYS:
            r = auto.request(method, path, headers=_as(svc), json={} if method == "POST" else None)
            if svc in allowed:
                assert r.status_code in (404, 422), (method, path, svc, r.status_code, r.text[:200])
            else:
                assert r.status_code == 403, (method, path, svc, r.status_code)


def test_internal_routes_refuse_shared_secret_and_borrowed_names(auto):
    for (method, path), allowed in ROUTES.items():
        body = {} if method == "POST" else None
        hs_only = {"X-Service-Token": mint(next(iter(allowed)), "automation-service", SECRET)}
        assert auto.request(method, path, headers=hs_only, json=body).status_code == 403, path
        # metrics-service signs with its own key but claims to be an allowed caller.
        claimed = _as(next(iter(allowed)), key=KEYS["metrics-service"][0])
        assert auto.request(method, path, headers=claimed, json=body).status_code == 403, path


def test_internal_router_has_no_unguarded_route():
    src = (CORE / "services/automation-service/app/api/internal.py").read_text()
    routes = re.findall(r"@router\.(?:get|post|put|patch|delete)\((.*)\)", src)
    assert routes and all("dependencies=_" in r for r in routes), routes
    assert len(routes) == len(ROUTES)


def test_every_key_generator_covers_every_signer():
    prefixes = list(SIGNERS.values())
    words = " ".join(prefixes)
    assert f"for svc in {words};" in (REPO / "ops/ensure-signing-keys.sh").read_text()
    assert f"for _svc in {words};" in (REPO / "install.sh").read_text()
    assert "SIGNERS = (" + ", ".join(f'"{p}"' for p in prefixes) + ")" in (REPO / "packaging/seyalrunctl").read_text()
    env_example = (REPO / ".env.example").read_text()
    from libs.secrets.scope import HOLDERS
    for svc, p in SIGNERS.items():
        assert f"\n{p}_SIGNING_KEY=" in env_example and f"\n{p}_SIGNING_PUB=" in env_example, p
        assert HOLDERS[f"{p}_SIGNING_KEY"] == frozenset({svc}), p
