"""Recordings are evidence: writing one needs terminal-service's own signature, purging or
tiering needs automation-service's. The shared service token alone is refused."""

from __future__ import annotations

import base64
import importlib
import sys
from pathlib import Path

import pytest

for _mod in ("fastapi", "httpx", "sqlalchemy", "cryptography"):
    pytest.importorskip(_mod)

from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

CORE = Path(__file__).resolve().parent.parent
SVC = CORE / "services/recording-service"
SECRET = "x" * 40


def _pair():
    k = Ed25519PrivateKey.generate()
    return (base64.b64encode(k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())).decode(),
            base64.b64encode(k.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).decode())


@pytest.fixture()
def client(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    keys = {"terminal-service": _pair(), "automation-service": _pair()}
    for k, v in {"DB_PASSWORD": "x", "SERVICE_JWT_SECRET": SECRET, "LOG_PATH": "/dev/null",
                 "TERMINAL_SIGNING_PUB": keys["terminal-service"][1], "AUTOMATION_SIGNING_PUB": keys["automation-service"][1]}.items():
        monkeypatch.setenv(k, v)
    saved = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in saved:
        del sys.modules[k]
    monkeypatch.syspath_prepend(str(SVC))
    try:
        internal = importlib.import_module("app.api.internal")
        database = importlib.import_module("app.database")
        app = FastAPI()
        app.include_router(internal.router, prefix="/api/v1")

        class Reached(Exception):
            """The request passed every check and asked for the database."""

        async def no_db():
            raise Reached
            yield
        app.dependency_overrides[database.get_session] = no_db
        yield TestClient(app), keys, Reached, sys.modules["app.deps"]
    finally:
        from libs.dbcore import Base
        if "za_recordings" in Base.metadata.tables:
            Base.metadata.remove(Base.metadata.tables["za_recordings"])
        for k in [k for k in sys.modules if k == "app" or k.startswith("app.")]:
            del sys.modules[k]
        sys.modules.update(saved)


@pytest.mark.parametrize("path,svc,other", [
    ("recordings", "terminal-service", "automation-service"),
    ("housekeeping/purge", "automation-service", "terminal-service"),
    ("housekeeping/tier", "automation-service", "terminal-service"),
])
def test_only_the_one_signed_caller(client, path, svc, other):
    from libs.servicetoken import mint
    from libs.servicetoken.reader import read_header
    c, keys, reached, deps = client
    base = {"X-Service-Token": mint(svc, "recording-service", SECRET)}
    body = {"session_id": "s1", "frames": [], "duration_seconds": 1}

    def post(extra):
        return c.post(f"/api/v1/internal/{path}", headers={**base, **extra}, json=body).status_code
    assert post({}) == 403
    assert post(read_header(other, "recording-service", keys[other][0])) == 403     # the wrong service
    assert post(read_header(svc, "recording-service", keys[other][0])) == 403       # someone else's key
    assert post(read_header(svc, "identity-service", keys[svc][0])) == 403          # signed for another service
    good = read_header(svc, "recording-service", keys[svc][0])
    with pytest.raises(reached):
        post(good)
    deps.get_settings.cache_clear()
    import os
    os.environ.pop({"terminal-service": "TERMINAL", "automation-service": "AUTOMATION"}[svc] + "_SIGNING_PUB")
    assert post(good) == 503                                                        # no key configured: refused
