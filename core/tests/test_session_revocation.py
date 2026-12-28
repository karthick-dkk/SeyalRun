"""Revoking an account's sessions holds under concurrency, and ends its SSH sessions too.

Three properties:
  1. A request in flight while identity-service deletes a session cannot write it back:
     api-gateway's sliding-expiry write is key-must-exist (SET ... XX) and a write that
     did not apply is a 401.
  2. revoke_user stamps revoked_before:<uid> BEFORE it walks the sessions, and the gateway
     refuses any session created at or before that second (a key the walk never saw).
  3. Deactivating, deleting and deprovisioning an account all go through one helper that
     revokes the Redis sessions AND terminates the live SSH sessions. The two are independent:
     both always run, a failure of either is raised after the other has run, and the audit
     entry is written whatever the outcome. delete_user deactivates and revokes BEFORE it
     deletes the row.
  4. Minting fails closed: create_session re-reads is_active after it has written the key and
     deletes it when the account is disabled or gone. Sessions carry the user's revocation
     generation ("gen", a counter, not a clock): a session minted before a revocation is dead
     at the gateway, one minted after it in the very same second is not.
  5. The gateway refuses a session when identity's roles endpoint says the account is
     disabled or unknown.
  6. terminal-service registers a session's terminate event before it reads the row, activates
     the row with a conditional UPDATE and asks identity whether the account is active just
     before the shell starts.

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

    async def incr(self, key):
        self.calls.append(("incr", key))
        self.data[key] = str(int(self.data.get(key, "0")) + 1)
        return int(self.data[key])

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
    pytest.importorskip("redis")  # identity sessions.py imports it; CI keeps minimal deps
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
    pytest.importorskip("redis")  # identity sessions.py imports it; CI keeps minimal deps
    sessions = load_module("services/identity-service/app/sessions.py", "za_sessions_marker")
    r = FakeRedis()
    r.data.update({"session:a": _blob("u1", 1), "session:b": _blob("u2", 1)})
    t0 = int(time.time())
    assert asyncio.run(sessions.revoke_user(r, "u1")) == 1
    t1 = int(time.time())
    # first Redis call of all: the marker, with the longest configurable absolute lifetime
    assert r.calls[0] == ("set", "revoked_before:u1", 168 * 3600, False)
    # ... then the generation bump, and only then the walk
    assert r.calls[1] == ("incr", "revoked_gen:u1") and r.data["revoked_gen:u1"] == "1" and "revoked_gen:u1" not in r.ttl
    assert [c[0] for c in r.calls].index("scan") == 2
    assert t0 <= int(r.data["revoked_before:u1"]) <= t1
    assert "revoked_before:u2" not in r.data and "session:b" in r.data and "session:a" not in r.data
    # 168 h is the ceiling api/settings.py clamps session_absolute_hours to
    settings_src = (CORE / "services/identity-service/app/api/settings.py").read_text()
    assert "min(payload.session_absolute_hours, 168)" in settings_src


def test_a_session_minted_during_the_walk_is_dead_at_the_gateway(security, load_module):
    pytest.importorskip("redis")  # identity sessions.py imports it; CI keeps minimal deps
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


# ───────────────────────── minting fails closed; the generation counter ─────────────────────────

def _mint(sessions, r, uid="u1", active=True, single=False, on_check=None):
    async def still_active():
        if on_check:
            await on_check()
        return active() if callable(active) else active
    return asyncio.run(sessions.create_session(
        r, user_id=uid, username="u", role="admin", roles=["admin"], idle_minutes=30,
        single_session_enabled=single, still_active=still_active))


def test_create_session_refuses_and_deletes_when_the_account_is_disabled_by_then(load_module):
    pytest.importorskip("redis")  # identity sessions.py imports it; CI keeps minimal deps
    sessions = load_module("services/identity-service/app/sessions.py", "za_sessions_mint")
    r = FakeRedis()
    tok = _mint(sessions, r)
    blob = json.loads(r.data[f"session:{tok}"])
    assert blob["gen"] == 0 and blob["user_id"] == "u1"
    # the re-read runs AFTER the session key is written (a check before it is the race itself)
    seen = []

    async def on_check():
        seen.append(sorted(k for k in r.data if k.startswith("session:")))
    tok2 = _mint(sessions, r, on_check=on_check)
    assert seen == [sorted([f"session:{tok}", f"session:{tok2}"])]
    # disabled (or deleted: the callable answers False for a missing row) by the time it is asked
    before = dict(r.data)
    with pytest.raises(sessions.SessionRefused):
        _mint(sessions, r, active=False, single=True)
    assert r.data == before, "a refused mint left a session or a pointer behind"
    # the question itself failing mints nothing either
    def boom():
        raise RuntimeError("db down")
    with pytest.raises(RuntimeError):
        _mint(sessions, r, active=boom)
    assert r.data == before
    # still_active is not optional: no caller can mint without the re-read
    with pytest.raises(TypeError):
        asyncio.run(sessions.create_session(r, user_id="u1", username="u", role="a", roles=[], idle_minutes=1))
    # a counter that is not a number mints nothing
    r.data["revoked_gen:u9"] = "junk"
    with pytest.raises(ValueError):
        _mint(sessions, r, uid="u9")
    assert not [k for k in r.data if k.startswith("session:") and "u9" in r.data[k]]


def test_the_login_that_races_a_deactivation_never_holds_a_working_session(security, load_module):
    pytest.importorskip("redis")  # identity sessions.py imports it; CI keeps minimal deps
    """Every interleaving of mint (read gen, write key, re-read is_active) with a deactivation
    (commit is_active=false, then revoke_user: bump gen, walk). `db` is the committed row."""
    sec, r = security
    sessions = load_module("services/identity-service/app/sessions.py", "za_sessions_race")
    for land_at in ("before mint", "after the key is written", "after the mint returned"):
        r.data.clear()
        db = {"active": True}

        def deactivate():
            db["active"] = False                              # the commit ...
            asyncio.run(sessions.revoke_user(r, "u1"))        # ... then the revocation

        async def on_check():
            if land_at == "after the key is written":
                db["active"] = False
                await sessions.revoke_user(r, "u1")

        if land_at == "before mint":
            deactivate()
        tok = None
        try:
            tok = _mint(sessions, r, active=lambda: db["active"], on_check=on_check)
        except sessions.SessionRefused:
            pass
        if land_at == "after the mint returned":
            assert tok is not None
            raw = r.data[f"session:{tok}"]
            deactivate()
            assert f"session:{tok}" not in r.data          # the walk saw it (written before the bump)
            r.data[f"session:{tok}"] = raw                 # ... and even if the walk had missed it:
        if tok is None:
            assert not [k for k in r.data if k.startswith("session:")], land_at
            continue
        with pytest.raises(sec.AuthError):                 # its generation is stale at the gateway
            asyncio.run(sec.lookup_session(tok))
        assert f"session:{tok}" not in r.data, land_at


def test_generation_counter_is_exact_inside_one_second(security, load_module):
    pytest.importorskip("redis")  # identity sessions.py imports it; CI keeps minimal deps
    """The time marker cannot tell a login just before a revocation from one just after it in
    the same second. The generation can: revoke, re-enable, log in again, all at once."""
    sec, r = security
    sessions = load_module("services/identity-service/app/sessions.py", "za_sessions_gen")
    old = _mint(sessions, r)
    raw_old = r.data[f"session:{old}"]
    asyncio.run(sessions.revoke_user(r, "u1"))
    new = _mint(sessions, r)                                 # same second as the revocation, account re-enabled
    created, marker = json.loads(r.data[f"session:{new}"])["created_at"], int(r.data["revoked_before:u1"])
    assert created <= marker + 1
    r.data["revoked_before:u1"] = str(created)               # force the same-second case exactly
    assert asyncio.run(sec.lookup_session(new))["user_id"] == "u1"       # not silently refused
    r.data[f"session:{old}"] = raw_old                       # the pre-revocation session, re-appearing
    with pytest.raises(sec.AuthError):
        asyncio.run(sec.lookup_session(old))
    # a second revocation kills the new one too; nobody else's counter matters
    r.data["revoked_gen:someone-else"] = "7"
    assert asyncio.run(sec.lookup_session(new))
    asyncio.run(sessions.revoke_user(r, "u1"))
    assert r.data["revoked_gen:u1"] == "2"
    assert sec.REVOKED_GEN_PREFIX == sessions.REVOKED_GEN_PREFIX == "revoked_gen:"


def test_gateway_reads_gen_strictly(security):
    sec, r = security
    now = int(time.time())
    cases = {  # token: (gen in blob, counter, survives)
        "g0-none": (0, None, True), "g0-0": (0, "0", True), "g2-2": (2, "2", True), "pad": (2, " 2 ", True),
        "stale": (1, "2", False), "ahead": (3, "2", False), "g0-1": (0, "1", False),
        "junk-counter": (1, "junk", False), "str-gen": ("1", "1", False), "float-gen": (1.0, "1", False),
        "bool-gen": (True, "1", False), "null-gen": (None, None, False),
    }
    for tok, (gen, counter, _) in cases.items():
        r.data[f"session:{tok}"] = _blob(f"u-{tok}", now, gen=gen)
        if counter is not None:
            r.data[f"revoked_gen:u-{tok}"] = counter
        r.data[f"revoked_before:u-{tok}"] = str(now + 60)     # ignored once a session carries gen
    for tok, (_, _, survives) in cases.items():
        if survives:
            assert asyncio.run(sec.lookup_session(tok))["user_id"] == f"u-{tok}", tok
            assert json.loads(r.data[f"session:{tok}"])["gen"] == cases[tok][0]      # kept by the sliding write
        else:
            with pytest.raises(sec.AuthError):
                asyncio.run(sec.lookup_session(tok))
            assert f"session:{tok}" not in r.data, tok


def test_gateway_refuses_a_session_identity_calls_disabled_or_unknown(security, monkeypatch):
    sec, _ = security
    answers = {
        "ok": {"roles": ["admin"], "known": True, "is_active": True},
        "legacy": {"roles": ["admin"], "known": True},                 # an identity that does not say
        "off": {"roles": ["admin"], "known": True, "is_active": False},
        "gone": {"roles": [], "known": False, "is_active": False},
        "unknown": {"roles": ["admin"], "known": False},
    }

    class Resp:
        status_code = 200

        def __init__(self, uid):
            self.uid = uid

        def json(self):
            return answers[self.uid]

    class Client:
        async def get(self, url, **kw):
            return Resp(url.rsplit("/", 2)[1])

    monkeypatch.setattr(sec._http, "client", Client(), raising=False)
    monkeypatch.setattr(sec, "mint", lambda *a, **k: "tok")
    for uid in ("ok", "legacy"):
        assert asyncio.run(sec._live_roles(uid, ["user"])) == ["admin"]
    for uid in ("off", "gone", "unknown"):
        with pytest.raises(sec.AuthError):
            asyncio.run(sec._live_roles(uid, ["admin"]))
        assert uid not in sec._role_cache                    # a refusal is asked again, never cached
    body = (CORE / "services/api-gateway/app/security.py").read_text()
    # every session path goes through the live-roles call
    assert body.count("await _with_live_roles(await lookup_session(") == 3


# ───────────────────────── identity-service: one helper ends web AND SSH ─────────────────────────

def _func(src: str, name: str) -> str:
    m = re.search(rf"^(?:async )?def {name}\(.*?(?=^(?:@|async def |def |class |# ── |_[A-Za-z_]+ = |_[a-z_]+: )|\Z)", src, re.S | re.M)
    assert m, f"{name} not found"
    return m.group(0)


class _HTTPError(Exception):
    pass


def _run_helper(post_outcome=None, revoke_outcome=None, status=200, finish=None, **audit):
    """Run users.py's _end_user_access (and the _revoke_all under it) from source with their
    collaborators faked. Returns (log of everything that happened in order, raised error)."""
    log: list = []

    class Resp:
        status_code = status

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
            return Resp()

    async def revoke_user(client, user_id):
        log.append(("revoke_user", client, user_id))
        if revoke_outcome is not None:
            raise revoke_outcome
        return 1

    async def log_action(session, **kw):
        log.append(("audit", session, kw))

    class Settings:
        service_jwt_secret = "s3cret"
        terminal_service_url = "http://terminal:8103"

    ns = {
        "revoke_user": revoke_user, "redis_client": "REDIS", "get_settings": lambda: Settings(),
        "mint": lambda iss, aud, secret: f"tok:{iss}>{aud}:{secret}", "log_action": log_action,
        "httpx": type("httpx", (), {"AsyncClient": Client, "HTTPError": _HTTPError}),
        "AsyncSession": object,
    }
    exec("from __future__ import annotations\n" + _func(USERS_PY, "_revoke_all") + _func(USERS_PY, "_end_user_access"), ns)
    raised = None
    kw = {"finish": finish} if finish else {}
    try:
        asyncio.run(ns["_end_user_access"]("DB", "user-7", **kw, **audit))
    except Exception as exc:  # noqa: BLE001
        raised = exc
    return log, raised


AUDIT = dict(user_id="actor", username="root", action="user.update", resource_type="user", resource_id="user-7")


def test_end_user_access_revokes_redis_sessions_and_terminates_ssh():
    log, raised = _run_helper(**AUDIT)
    assert raised is None
    assert log[0] == ("revoke_user", "REDIS", "user-7")
    assert log[1] == ("client", {"base_url": "http://terminal:8103", "timeout": 5.0})
    assert log[2] == ("post", "/api/v1/internal/ssh/sessions/terminate-by-user",
                      {"params": {"target_user_id": "user-7"},
                       "headers": {"X-Service-Token": "tok:identity-service>terminal-service:s3cret"}})
    assert log[3] == ("audit", "DB", {**AUDIT, "result": "success"}) and len(log) == 4


def test_a_failed_revocation_never_skips_the_other_and_is_never_reported_as_done():
    """The finding: Redis raising used to skip the SSH kill. Each half runs whatever the other
    did, the first error comes out after both have run, and the audit entry says "failure"."""
    redis_down, term_down = RuntimeError("redis down"), _HTTPError("terminal down")
    steps = lambda log: [e[0] for e in log]  # noqa: E731
    # Redis down: the SSH sessions are still terminated, then the Redis error is raised
    log, raised = _run_helper(revoke_outcome=redis_down, **AUDIT)
    assert steps(log) == ["revoke_user", "client", "post", "audit"] and raised is redis_down
    assert log[-1][2] == {**AUDIT, "details": {"revocation_failed": ["web_sessions"]}, "result": "failure"}
    # terminal-service unreachable: the Redis sessions are still revoked, and it is an error now
    log, raised = _run_helper(post_outcome=term_down, **AUDIT)
    assert steps(log) == ["revoke_user", "client", "post", "audit"] and raised is term_down
    assert log[-1][2]["details"] == {"revocation_failed": ["ssh_sessions"]} and log[-1][2]["result"] == "failure"
    # ... as is terminal-service answering an error
    log, raised = _run_helper(status=503, **AUDIT)
    assert steps(log) == ["revoke_user", "client", "post", "audit"] and "503" in str(raised)
    assert log[-1][2]["result"] == "failure"
    # both down: both were tried, the FIRST error is the one raised, the entry names both
    log, raised = _run_helper(revoke_outcome=redis_down, post_outcome=term_down, **AUDIT)
    assert steps(log) == ["revoke_user", "client", "post", "audit"] and raised is redis_down
    assert log[-1][2]["details"] == {"revocation_failed": ["web_sessions", "ssh_sessions"]}
    # the action's own details survive next to it
    log, _ = _run_helper(revoke_outcome=redis_down, **{**AUDIT, "details": {"username": "bob"}})
    assert log[-1][2]["details"] == {"username": "bob", "revocation_failed": ["web_sessions"]}
    # exactly one audit entry either way, and `finish` (delete_user's row removal) runs only on success
    done = []

    async def finish():
        done.append(1)
    log, raised = _run_helper(revoke_outcome=redis_down, finish=finish, **AUDIT)
    assert done == [] and steps(log).count("audit") == 1
    log, raised = _run_helper(finish=finish, **AUDIT)
    assert done == [1] and raised is None and log[-1][2]["result"] == "success"


def test_deactivate_delete_and_deprovision_all_use_the_one_helper():
    upd, dele, dep = (_func(USERS_PY, f) for f in ("update_user", "delete_user", "deprovision_user"))
    assert "if payload.is_active is False or payload.password:\n        await _end_user_access(session, user.id, **audit)" in upd
    for body in (upd, dele, dep):
        assert body.index("await session.commit()") < body.index("await _end_user_access(")
        # no handler revokes or terminates on its own: that would let the two drift apart again
        assert "revoke_user(" not in body and "terminate-by-user" not in body and "_revoke_all(" not in body
    assert USERS_PY.count("terminate-by-user") == 1 and USERS_PY.count("await revoke_user(") == 1
    assert USERS_PY.count("await _end_user_access(") == 3 and USERS_PY.count("await _revoke_all(") == 1
    # no handler writes "success" for a deactivation on its own: the helper owns that entry
    assert 'result="success"' not in dele and 'result="success"' not in dep


def test_delete_user_disables_and_revokes_before_the_row_goes():
    """Deleting the row first left a failed revocation unrepeatable (the retry answered 404 with
    the sessions alive). Now: is_active=false is committed, access is ended, and only then is
    the row removed, as the helper's `finish`."""
    dele = _func(USERS_PY, "delete_user")
    order = [dele.index(x) for x in ("user.is_active = False", "await _guard_last_superadmin(session)",
                                     "await session.commit()", "async def remove_row()",
                                     "await session.delete(user)",
                                     "await _end_user_access(session, user_id, finish=remove_row, **audit)")]
    assert order == sorted(order)
    # the row is deleted nowhere but inside remove_row
    inner = dele[dele.index("async def remove_row()"):dele.index("await _end_user_access(")]
    assert dele.count("session.delete(") == inner.count("session.delete(") == 3
    helper = _func(USERS_PY, "_end_user_access")
    assert helper.index("if failed:") < helper.index("raise failed[0][1]") < helper.index("await finish()")


# ───────────────────────── terminal-service: the SSH connect race ─────────────────────────

TERMINAL_PY = (CORE / "services/terminal-service/app/ws/terminal.py").read_text()


def test_terminate_event_is_registered_before_the_session_row_is_read():
    outer = _func(TERMINAL_PY, "handle_terminal")
    inner = _func(TERMINAL_PY, "_handle_terminal")
    assert outer.index("_claim_terminate_event(terminate_events, session_id)") < outer.index("await _handle_terminal(")
    assert "return _release_terminate_event(terminate_events, session_id, terminate_event)" in outer
    assert "finally:\n        leave()" in outer
    # the handler never makes an event of its own and never touches the registry
    assert "asyncio.Event()" not in inner and "terminate_events" not in inner
    assert "select(ZASSHSession)" in inner and "select(ZASSHSession)" not in outer


def test_terminate_event_is_shared_by_a_second_socket_and_leaves_with_the_last():
    ns: dict = {"asyncio": asyncio}
    exec("from __future__ import annotations\n_event_holders: dict = {}\n_event_owners: dict = {}\n"
         + _func(TERMINAL_PY, "_claim_terminate_event") + _func(TERMINAL_PY, "_release_terminate_event"), ns)
    claim, release, reg = ns["_claim_terminate_event"], ns["_release_terminate_event"], {}
    a = claim(reg, "s1")
    assert reg == {"s1": a} and not a.is_set()
    b = claim(reg, "s1")                       # a second socket (or a stranger's attempt) on the same session
    assert b is a, "a second connection replaced the event the kill has to reach"
    reg["s1"].set()                            # terminate-by-user
    assert a.is_set()
    release(reg, "s1", b)
    assert reg == {"s1": a}, "the first handler lost its event when the second one left"
    release(reg, "s1", a)
    assert reg == {} and ns["_event_holders"] == {}
    c = claim(reg, "s1")                       # a later connection starts clean
    assert c is not a and not c.is_set()


def test_session_is_activated_conditionally_and_the_account_rechecked_before_the_shell():
    inner = _func(TERMINAL_PY, "_handle_terminal")
    # no unconditional write of "active" from the copy read at the top
    assert 'sess.status = "active"' not in TERMINAL_PY
    upd = inner.index("update(ZASSHSession)")
    assert '.where(ZASSHSession.id == session_id, ZASSHSession.status.in_(("pending", "active")))' in inner
    assert '.values(status="active")' in inner
    order = [upd, inner.index("if activated.rowcount != 1 or terminate_event.is_set():"),
             inner.index("if not await _user_is_active(user_id, settings):"),
             inner.index("if terminate_event.is_set():       # a terminate that landed while identity was asked"),
             inner.index("ssh_conn.create_process(")]
    assert order == sorted(order)
    # all of it inside the try whose finally tears the SSH connection down
    assert inner.index("        try:\n            # pending -> active") < upd
    refusals = inner[upd:inner.index("ssh_conn.create_process(")]
    assert refusals.count("return") == 3 and "close(code=4400)" in refusals and "close(code=4403)" in refusals


def test_user_is_active_only_on_an_explicit_yes():
    calls = []

    def run_with(answer):
        async def _identity_get(path, settings, **params):
            calls.append(path)
            if isinstance(answer, Exception):
                raise answer
            return answer
        ns = {"_identity_get": _identity_get, "re": re}
        exec("from __future__ import annotations\n_SAFE_ID_RE = re.compile(r\"[A-Za-z0-9._:@~-]{1,256}\")\n"
             + _func(TERMINAL_PY, "_user_is_active"), ns)
        return lambda uid="u-1": asyncio.run(ns["_user_is_active"](uid, None))

    assert run_with({"roles": [], "known": True, "is_active": True})() is True
    assert calls == ["/internal/users/u-1/roles"]
    for answer in ({"roles": ["admin"], "known": True, "is_active": False}, {"roles": [], "known": False, "is_active": False},
                   {"roles": ["admin"], "known": True}, {"known": True, "is_active": 1}, {"known": "yes", "is_active": True},
                   ["is_active"], None, RuntimeError("identity down")):
        assert run_with(answer)() is False, answer
    # an id that could change WHICH route is called is never sent
    calls.clear()
    ok = run_with({"known": True, "is_active": True})
    for bad in ("", "..", ".", "a/b", "a?b", "a%2f", "x" * 257, "a b"):
        assert ok(bad) is False
    assert calls == []
    assert '_SAFE_ID_RE = re.compile(r"[A-Za-z0-9._:@~-]{1,256}")' in TERMINAL_PY


# ───────────── terminal-service: a second socket, a row that lies, a deactivated watcher ─────────────

SESSIONS_PY = (CORE / "services/terminal-service/app/api/sessions.py").read_text()
SPECTATE_PY = (CORE / "services/terminal-service/app/ws/spectate.py").read_text()
SUPERVISION_PY = (CORE / "services/terminal-service/app/supervision.py").read_text()


def _holds():
    ns: dict = {"asyncio": asyncio}
    exec("from __future__ import annotations\n_event_holders: dict = {}\n_event_owners: dict = {}\n"
         + _func(TERMINAL_PY, "_claim_terminate_event") + _func(TERMINAL_PY, "_release_terminate_event")
         + _func(TERMINAL_PY, "live_sessions_of"), ns)
    return ns


def test_only_the_last_holder_of_a_session_is_told_it_is_the_last():
    ns = _holds()
    claim, release, reg = ns["_claim_terminate_event"], ns["_release_terminate_event"], {}
    a, b = claim(reg, "s1"), claim(reg, "s1")
    ns["_event_owners"]["s1"] = "u1"
    assert release(reg, "s1", b) is False, "the first socket to leave was told to end the row"
    assert ns["live_sessions_of"]("u1") == ["s1"] and reg == {"s1": a}
    assert release(reg, "s1", a) is True
    assert ns["live_sessions_of"]("u1") == [] and ns["_event_owners"] == {} and reg == {}


def test_the_handler_gives_its_hold_back_once_and_writes_the_end_only_as_the_last():
    outer = _func(TERMINAL_PY, "handle_terminal")
    inner = _func(TERMINAL_PY, "_handle_terminal")
    assert "if left:\n            return False\n        left = True" in outer
    assert "await _handle_terminal(websocket, session_id, terminate_event, leave)" in outer
    # the owner is recorded once the row is known to be this user's, before any connect work
    own = inner.index("_event_owners[session_id] = user_id")
    assert inner.index("sess.user_id != user_id") < own < inner.index("_inventory_get(")
    # both places that end the row ask first
    fail = inner.index("await websocket.close(code=4502)")
    assert inner[fail:].index("if leave():") < inner[fail:].index('sess.status = "error"')
    tail = inner[inner.index("duration = time.monotonic() - t0"):]
    order = [tail.index("last = leave()"), tail.index("if not last:"), tail.index("db.expunge(sess)"),
             tail.index('sess.status = "closed" if not terminate_event.is_set() else "terminated"'),
             tail.index("if last:\n                await db.commit()")]
    assert order == sorted(order)
    assert inner.count("leave()") == 2 and tail.count("await db.commit()") == 1


def test_terminate_by_user_ends_what_is_live_before_it_reads_a_row():
    f = _func(SESSIONS_PY, "terminate_sessions_by_user")
    order = [f.index("live = live_sessions_of(target_user_id)"), f.index("kick_user(target_user_id)"),
             f.index("released = supervision.release_all_of(target_user_id)"), f.index("await db.execute("),
             f.index("await db.commit()"), f.index("disconnected; control released."),
             f.index('return {"terminated": len(ended)}')]
    assert order == sorted(order)
    # nothing awaited before every live thing was signalled
    assert "await" not in f[f.index("live = live_sessions_of"):f.index("released = supervision")]


def test_a_deactivated_account_loses_every_control_it_holds():
    ns: dict = {}
    src = SUPERVISION_PY[SUPERVISION_PY.index("class SessionControl"):]
    exec("from __future__ import annotations\n" + src, ns)
    mk = lambda owner: ns["SessionControl"](write=None, notify=None, owner_id=owner, owner_name=owner)  # noqa: E731
    a, b, c = mk("u1"), mk("u2"), mk("u3")
    for sid, ctl in (("s1", a), ("s2", b), ("s3", c)):
        ns["register"](sid, ctl)
    a.controller_id, a.controller_name = "adm", "Admin"
    b.controller_id, b.controller_name = "adm", "Admin"
    c.controller_id, c.controller_name = "adm2", "Other"
    assert ns["release_all_of"]("adm") == [(a, "Admin"), (b, "Admin")]
    assert not a.taken and not b.taken and c.controller_id == "adm2"
    assert ns["release_all_of"]("adm") == []


def test_spectate_sockets_are_registered_by_user_and_kicked():
    ns: dict = {"asyncio": asyncio}
    exec("from __future__ import annotations\n_watchers: dict = {}\n" + _func(SPECTATE_PY, "kick_user"), ns)
    k1, k2, k3 = asyncio.Event(), asyncio.Event(), asyncio.Event()
    ns["_watchers"].update({"adm": [k1, k2], "adm2": [k3]})
    assert ns["kick_user"]("adm") == 2 and k1.is_set() and k2.is_set() and not k3.is_set()
    assert ns["kick_user"]("nobody") == 0


def test_a_spectator_is_asked_about_after_it_is_registered_and_before_it_acts():
    h = SPECTATE_PY[SPECTATE_PY.index("async def handle_spectate"):]
    order = [h.index("_watchers.setdefault(user_id, []).append(kick)"),
             h.index("if not await _user_is_active(user_id, settings) or kick.is_set():"),
             h.index('action="session.join"'),
             h.index("await asyncio.wait({recv_task, kick_task}, return_when=asyncio.FIRST_COMPLETED)"),
             h.index("if kick.is_set():\n                await _refuse_disabled()\n                break")]
    assert order == sorted(order)
    # the three frames that act: the account is asked again first, and a no ends the socket
    for before, act in (('if kind == "takeover":', "ctl.controller_id, ctl.controller_name = user_id, username"),
                        ('elif kind == "input":', "await ctl.write(data)"),
                        ('elif kind == "terminate":', "ev = terminate_events.get(session_id)")):
        seg = h[h.index(before):h.index(act)]
        assert "if not await _still_active():\n" in seg and "break" in seg, before
    still = h[h.index("async def _still_active"):h.index("kick_task = asyncio.create_task")]
    assert still.index("active = await _user_is_active(user_id, settings)") < still.index("if kick.is_set() or not active:")
    assert "close(code=4403)" in h[h.index("async def _refuse_disabled"):h.index("if not await _user_is_active")]
    # leaving takes the socket out of both registries
    assert h.count("_unregister()") >= 3 and "_watchers.pop(user_id, None)" in h


def test_spectate_refuses_and_kicks_for_real():
    """handle_spectate itself, with a fake socket: refused when identity does not say yes, closed
    4403 when the account is kicked mid-watch, and refused at the frame that would act."""
    ns = _spectate_module()
    if ns is None:
        pytest.skip("terminal-service dependencies not importable here")
    mod, FakeWS = ns

    async def scenario(active_answers, frames, kick_after=None):
        answers = list(active_answers)

        async def is_active(user_id, settings):
            return answers.pop(0) if answers else True
        mod._user_is_active = is_active
        ws = FakeWS(frames)
        spectators: dict = {}
        task = asyncio.create_task(mod.handle_spectate(ws, "s1", spectators, {}))
        if kick_after is not None:
            await asyncio.sleep(kick_after)
            assert mod.kick_user("adm") == 1
        await asyncio.wait_for(task, 5)
        return ws, spectators

    ws, spectators = asyncio.run(scenario([False], []))
    assert ws.closed == 4403 and ws.sent == [{"type": "error", "message": "account is disabled"}]
    assert spectators == {} and mod._watchers == {}

    ws, spectators = asyncio.run(scenario([True], [], kick_after=0.05))
    assert ws.closed == 4403 and ws.sent[-1] == {"type": "error", "message": "account is disabled"}
    assert spectators == {} and mod._watchers == {}

    ws, _ = asyncio.run(scenario([True, False], [{"type": "takeover"}]))
    assert ws.closed == 4403 and mod.CTL.controller_id is None and mod.CTL.notified == []

    ws, _ = asyncio.run(scenario([True, True, False], [{"type": "takeover"}, {"type": "input", "data": "id\r"}]))
    assert ws.closed == 4403 and mod.CTL.written == [] and mod.CTL.controller_id is None
    assert any("disconnected; control released" in n for n in mod.CTL.notified)


def _spectate_module():
    """spectate.py with its collaborators replaced: no database, no identity, one live control."""
    import types
    src = SPECTATE_PY[SPECTATE_PY.index("logger = logging.getLogger"):]

    class WebSocketDisconnect(Exception):
        pass

    class FakeWS:
        def __init__(self, frames):
            self.headers = {"x-service-token": "t", "x-user-id": "adm", "x-user-name": "Admin", "x-user-role": "admin"}
            self.frames, self.sent, self.closed, self.accepted = list(frames), [], None, False

        async def accept(self):
            self.accepted = True

        async def receive_text(self):
            if self.frames:
                return json.dumps(self.frames.pop(0))
            await asyncio.sleep(0.3)           # the peer says nothing more, then goes away
            raise WebSocketDisconnect()

        async def send_text(self, text):
            self.sent.append(json.loads(text))

        async def close(self, code=1000):
            if self.closed is None:
                self.closed = code

    class Ctl:
        def __init__(self):
            self.controller_id, self.controller_name, self.written, self.notified = None, "", [], []

        @property
        def taken(self):
            return self.controller_id is not None

        async def write(self, data):
            self.written.append(data)

        async def notify(self, text):
            self.notified.append(text)

    class Sess:
        user_id, username, host_name, status = "u1", "alice", "h1", "active"

    class _Result:
        def scalar_one_or_none(self):
            return Sess()

    class _DB:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def execute(self, q):
            return _Result()

    mod = types.ModuleType("spectate_under_test")
    sup = types.SimpleNamespace()

    def fresh():
        mod.CTL = Ctl()
        return mod.CTL
    sup.get = lambda sid: mod.CTL

    def release_if_controller(sid, uid):
        if mod.CTL.controller_id == uid:
            mod.CTL.controller_id, mod.CTL.controller_name = None, ""
            return True
        return False
    sup.release_if_controller = release_if_controller

    async def log_action(**kw):
        return None

    class _Sel:
        def where(self, *a):
            return self

    class _Col:
        def __eq__(self, other):
            return True

    mod.__dict__.update(
        asyncio=asyncio, json=json, logging=__import__("logging"), WebSocket=object, WebSocketDisconnect=WebSocketDisconnect,
        select=lambda *a: _Sel(), ServiceTokenError=Exception, verify=lambda *a: None, supervision=sup, log_action=log_action,
        get_settings=lambda: types.SimpleNamespace(service_jwt_secret="s"), SessionLocal=_DB,
        ZASSHSession=types.SimpleNamespace(id=_Col()),
    )
    exec("from __future__ import annotations\n" + src, mod.__dict__)
    real = mod.handle_spectate

    async def handle_spectate(*a, **kw):
        fresh()
        return await real(*a, **kw)
    mod.handle_spectate = handle_spectate
    return mod, FakeWS
