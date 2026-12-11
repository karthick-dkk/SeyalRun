"""Revoking an account's sessions holds under concurrency, and ends its SSH sessions too.

Three properties:
  1. A request in flight while identity-service deletes a session cannot write it back:
     api-gateway's sliding-expiry write is key-must-exist (SET ... XX) and a write that
     did not apply is a 401.
  2. revoke_user stamps revoked_before:<uid> BEFORE it walks the sessions, and the gateway
     refuses any session created at or before that second (a key the walk never saw).
  3. Deactivating, deleting and deprovisioning an account all go through one helper that
     revokes the Redis sessions AND terminates the live SSH sessions.

The gateway half runs its real security module against a fake Redis (needs the
gateway's own dependencies, so it is skipped in the minimal CI environment); the
identity half loads sessions.py by path and runs the users.py helper from source.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parent.parent
USERS_PY = (CORE / "services/identity-service/app/api/users.py").read_text()
ALIAS = "revoke_gw"
SECRET = "gateway-revoke-test-secret-" + "x" * 32


class FakeRedis:
    """GET / SET [EX] [XX] / DEL / SCAN with a log of every call, in order."""

    def __init__(self):
        self.data: dict[str, str] = {}
        self.ttl: dict[str, int] = {}
        self.calls: list[tuple] = []
        self.after_get = None          # callable(key): runs right after a GET answered

    async def get(self, key):
        self.calls.append(("get", key))
        val = self.data.get(key)
        if self.after_get:
            self.after_get(key)
        return val

    async def set(self, key, value, ex=None, xx=False, nx=False):
        self.calls.append(("set", key, ex, xx))
        if xx and key not in self.data:
            return None
        if nx and key in self.data:
            return None
        self.data[key] = value
        self.ttl[key] = ex
        return True

    async def delete(self, *keys):
        self.calls.append(("delete", *keys))
        return sum(1 for k in keys if self.data.pop(k, None) is not None)

    async def scan_iter(self, match=None, count=None):
        self.calls.append(("scan", match))
        prefix = match.rstrip("*")
        for k in list(self.data):
            if k.startswith(prefix):
                yield k


def _blob(uid, created_at, **more):
    return json.dumps({"user_id": uid, "username": "u", "role": "admin", "roles": ["admin"], "created_at": created_at, **more})


# ───────────────────────── api-gateway: lookup_session ─────────────────────────

@pytest.fixture
def security(monkeypatch):
    for mod in ("fastapi", "redis", "httpx"):
        pytest.importorskip(mod)
    for k, v in {"SERVICE_JWT_SECRET": SECRET, "JWT_SECRET": SECRET, "REDIS_URL": "redis://127.0.0.1:1/0",
                 "LOG_PATH": "/dev/null"}.items():
        monkeypatch.setenv(k, v)
    root = CORE / "services/api-gateway/app"
    spec = importlib.util.spec_from_file_location(ALIAS, root / "__init__.py", submodule_search_locations=[str(root)])
    pkg = importlib.util.module_from_spec(spec)
    sys.modules[ALIAS] = pkg
    spec.loader.exec_module(pkg)
    try:
        sec = importlib.import_module(f"{ALIAS}.security")
        fake = FakeRedis()
        monkeypatch.setattr(sec, "redis_client", fake)
        yield sec, fake
    finally:
        for k in [k for k in sys.modules if k == ALIAS or k.startswith(ALIAS + ".")]:
            del sys.modules[k]


def test_session_deleted_mid_request_is_refused_and_not_written_back(security):
    sec, r = security
    now = int(time.time())
    r.data["session:live"] = _blob("u1", now)
    r.data["session:gone"] = _blob("u1", now)

    # untouched session: accepted, and slid with a key-must-exist write
    ident = asyncio.run(sec.lookup_session("live"))
    assert ident["user_id"] == "u1" and "last_seen_at" in r.data["session:live"]

    # identity-service's revoke_user (or a logout) deletes the key between this request's
    # GET and its sliding write: the deactivated user's concurrent request must not resurrect it
    def revoke(key):
        if key == "session:gone":
            r.data.pop("session:gone", None)
    r.after_get = revoke
    with pytest.raises(sec.AuthError):       # main.py answers AuthError with 401
        asyncio.run(sec.lookup_session("gone"))
    assert "session:gone" not in r.data, "the sliding write re-created a revoked session"
    sets = [c for c in r.calls if c[0] == "set"]
    assert len(sets) == 2 and all(c[3] is True and c[2] >= 1 for c in sets), sets   # every session write is XX + EX
    # and the token stays dead on the next request
    r.after_get = None
    with pytest.raises(sec.AuthError):
        asyncio.run(sec.lookup_session("gone"))


def test_session_created_at_or_before_the_revocation_marker_is_refused(security):
    sec, r = security
    now = int(time.time())
    cases = {  # token: (user, created_at, marker, survives)
        "before": ("u-before", now - 60, str(now), False),
        "same": ("u-same", now - 5, str(now - 5), False),
        "after": ("u-after", now, str(now - 60), True),
        "junk": ("u-junk", now, "junk", False),
        "none": ("u-none", now - 60, None, True),
    }
    r.data["revoked_before:someone-else"] = str(now)
    for tok, (uid, created, marker, _) in cases.items():
        r.data[f"session:{tok}"] = _blob(uid, created)
        if marker is not None:
            r.data[f"revoked_before:{uid}"] = marker
    for tok, (uid, _, _, survives) in cases.items():
        if survives:
            assert asyncio.run(sec.lookup_session(tok))["user_id"] == uid
            assert f"session:{tok}" in r.data
        else:
            with pytest.raises(sec.AuthError):
                asyncio.run(sec.lookup_session(tok))
            assert f"session:{tok}" not in r.data, tok     # removed, not left to idle out
    # the gateway reads the marker under the exact key identity-service writes
    sessions_src = (CORE / "services/identity-service/app/sessions.py").read_text()
    assert 'REVOKED_BEFORE_PREFIX = "revoked_before:"' in sessions_src
    assert sec.REVOKED_BEFORE_PREFIX == "revoked_before:"


# ───────────────────────── identity-service: revoke_user ─────────────────────────

def test_revoke_user_stamps_the_marker_before_it_walks_the_sessions(load_module):
    sessions = load_module("services/identity-service/app/sessions.py", "za_sessions_marker")
    r = FakeRedis()
    r.data.update({"session:a": _blob("u1", 1), "session:b": _blob("u2", 1)})
    t0 = int(time.time())
    assert asyncio.run(sessions.revoke_user(r, "u1")) == 1
    t1 = int(time.time())
    # first Redis call of all: the marker, with the longest configurable absolute lifetime
    assert r.calls[0] == ("set", "revoked_before:u1", 168 * 3600, False)
    assert [c[0] for c in r.calls].index("scan") > 0
    assert t0 <= int(r.data["revoked_before:u1"]) <= t1
    assert "revoked_before:u2" not in r.data and "session:b" in r.data and "session:a" not in r.data
    # 168 h is the ceiling api/settings.py clamps session_absolute_hours to
    settings_src = (CORE / "services/identity-service/app/api/settings.py").read_text()
    assert "min(payload.session_absolute_hours, 168)" in settings_src


def test_a_session_minted_during_the_walk_is_dead_at_the_gateway(security, load_module):
    """End to end over one fake Redis: identity's revoke_user, then the gateway's lookup of a
    session of that user the walk never saw (written after the SCAN passed it)."""
    sec, r = security
    sessions = load_module("services/identity-service/app/sessions.py", "za_sessions_e2e")
    now = int(time.time())
    r.data["session:seen"] = _blob("u1", now - 10)
    asyncio.run(sessions.revoke_user(r, "u1"))
    assert "session:seen" not in r.data
    r.data["session:missed"] = _blob("u1", now - 10)       # same vintage, re-appears after the walk
    with pytest.raises(sec.AuthError):
        asyncio.run(sec.lookup_session("missed"))
    assert "session:missed" not in r.data


# ───────────────────────── identity-service: one helper ends web AND SSH ─────────────────────────

def _func(src: str, name: str) -> str:
    m = re.search(rf"^(?:async )?def {name}\(.*?(?=^(?:@|async def |def |class |# ── ))", src, re.S | re.M)
    assert m, f"{name} not found"
    return m.group(0)


class _HTTPError(Exception):
    pass


def _run_helper(post_outcome):
    """Run users.py's _end_user_access from source with its collaborators faked."""
    log: list = []

    class Client:
        def __init__(self, **kw):
            log.append(("client", kw))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, path, **kw):
            log.append(("post", path, kw))
            if post_outcome is not None:
                raise post_outcome

    async def revoke_user(client, user_id):
        log.append(("revoke_user", client, user_id))
        return 1

    class Settings:
        service_jwt_secret = "s3cret"
        terminal_service_url = "http://terminal:8103"

    ns = {
        "revoke_user": revoke_user, "redis_client": "REDIS", "get_settings": lambda: Settings(),
        "mint": lambda iss, aud, secret: f"tok:{iss}>{aud}:{secret}",
        "httpx": type("httpx", (), {"AsyncClient": Client, "HTTPError": _HTTPError}),
    }
    exec(_func(USERS_PY, "_end_user_access"), ns)
    asyncio.run(ns["_end_user_access"]("user-7"))
    return log


def test_end_user_access_revokes_redis_sessions_and_terminates_ssh():
    log = _run_helper(None)
    assert log[0] == ("revoke_user", "REDIS", "user-7")
    assert log[1] == ("client", {"base_url": "http://terminal:8103", "timeout": 5.0})
    assert log[2] == ("post", "/api/v1/internal/ssh/sessions/terminate-by-user",
                      {"params": {"target_user_id": "user-7"},
                       "headers": {"X-Service-Token": "tok:identity-service>terminal-service:s3cret"}})
    # terminal-service unreachable: best effort, the account action itself still succeeds
    assert [e[0] for e in _run_helper(_HTTPError("down"))] == ["revoke_user", "client", "post"]


def test_deactivate_delete_and_deprovision_all_use_the_one_helper():
    upd, dele, dep = (_func(USERS_PY, f) for f in ("update_user", "delete_user", "deprovision_user"))
    assert "if payload.is_active is False:\n        await _end_user_access(user.id)" in upd
    for body in (upd, dele, dep):
        assert body.index("await session.commit()") < body.index("await _end_user_access(")
        # no handler revokes or terminates on its own: that would let the two drift apart again
        assert "revoke_user(" not in body and "terminate-by-user" not in body
    assert USERS_PY.count("terminate-by-user") == 1 and USERS_PY.count("await revoke_user(") == 1
    assert USERS_PY.count("await _end_user_access(") == 3
