"""identity-service hardening (4.2): TOTP lockout + replay guard, verified SMTP
STARTTLS, random first passwords for synced accounts, and no session for a
disabled account on any login path.

The guard, TLS and password helpers are dependency-free modules loaded by path;
the wiring in api/auth.py, api/users.py and mailer.py is checked as source.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import re
import socket
import ssl
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "services/identity-service/app"
AUTH_PY = (APP / "api/auth.py").read_text()
USERS_PY = (APP / "api/users.py").read_text()
MAILER_PY = (APP / "mailer.py").read_text()
MAIL_SETTINGS_PY = (APP / "api/mail_settings.py").read_text()
MODELS_PY = (APP / "models.py").read_text()


def _func(src: str, name: str) -> str:
    """Source of one top-level (async) function."""
    m = re.search(rf"^(?:async )?def {name}\(.*?(?=^(?:@|async def |def |class |# ── )|\Z)", src, re.S | re.M)
    assert m, f"{name} not found"
    return m.group(0)


# ───────────────────────── TOTP guard ─────────────────────────

class FakeRedis:
    """The few commands _totpguard uses, with a hand-moved clock."""

    def __init__(self):
        self.data: dict[str, tuple[str, float | None]] = {}
        self.now = 1000.0

    def _live(self, key):
        v = self.data.get(key)
        if v and v[1] is not None and v[1] <= self.now:
            del self.data[key]
            return None
        return v

    async def set(self, key, value, ex=None, nx=False):
        return self._set(key, value, ex, nx)

    def _set(self, key, value, ex=None, nx=False):
        if nx and self._live(key):
            return None
        self.data[key] = (str(value), self.now + ex if ex else None)
        return True

    def _incr(self, key):
        v = self._live(key)
        n = int(v[0]) + 1 if v else 1
        self.data[key] = (str(n), v[1] if v else None)
        return n

    async def ttl(self, key):
        v = self._live(key)
        if not v:
            return -2
        return -1 if v[1] is None else int(v[1] - self.now)

    async def delete(self, *keys):
        return sum(1 for k in keys if self.data.pop(k, None) is not None)

    async def eval(self, script, numkeys, *args):
        """RESERVE_LUA, step for step (the real script runs against Redis in the parity suite).
        Atomic here as it is there: nothing awaits between the check and the count."""
        assert numkeys == 2 and "redis.call('INCR', KEYS[1])" in script
        fail, lock, mx, lockout, window = args
        v = self._live(lock)
        if v:
            return [0, int(v[1] - self.now)]
        n = self._incr(fail)
        if self.data[fail][1] is None:
            self.data[fail] = (str(n), self.now + window)
        if n >= mx:
            self._set(lock, "1", ex=lockout)
            self.data.pop(fail, None)
            return [n, 1]
        return [n, 0]

    def pipeline(self, transaction=True):
        assert transaction, "the counter and its expiry must be set in one transaction"
        outer, ops = self, []

        class Pipe:
            def set(self, *a, **k):
                ops.append(lambda: outer._set(*a, **k))

            def incr(self, key):
                ops.append(lambda: outer._incr(key))

            async def execute(self):
                return [op() for op in ops]

        return Pipe()


LIMITS = dict(max_failures=5, lockout_seconds=900, window_seconds=900)


@pytest.fixture
def guard(load_module):
    return load_module("services/identity-service/app/_totpguard.py", "za_totpguard")


def run(coro):
    return asyncio.run(coro)


def fail(guard, r, uid="u1"):
    """One wrong code: reserve, compare (wrong), nothing more. -> (locked seconds, now locked)."""
    return run(guard.reserve_attempt(r, uid, **LIMITS))


def test_locks_on_the_fifth_failure_and_reports_time_left(guard):
    r = FakeRedis()
    for _ in range(4):
        assert fail(guard, r) == (None, False)
        assert run(guard.locked_for(r, "u1")) is None
    assert fail(guard, r) == (None, True)          # the fifth is still compared, and locks
    assert run(guard.locked_for(r, "u1")) == 900
    assert guard.fail_key("u1") not in r.data
    r.now += 100
    assert fail(guard, r) == (800, False)          # refused: nothing is compared, nothing counted
    assert guard.fail_key("u1") not in r.data
    assert guard.locked_detail(800) == "too many failed attempts; try again in 800s"


def test_lock_expires_and_counting_starts_again(guard):
    r = FakeRedis()
    for _ in range(5):
        fail(guard, r)
    r.now += 901
    assert run(guard.locked_for(r, "u1")) is None
    # a served lock must not re-lock on the very next failure
    assert fail(guard, r) == (None, False)


def test_failure_counter_always_has_an_expiry_and_the_window_slides_out(guard):
    r = FakeRedis()
    for _ in range(4):
        fail(guard, r)
        assert r.data[guard.fail_key("u1")][1] is not None
    r.now += 901  # the four failures age out
    assert fail(guard, r) == (None, False)
    assert r.data[guard.fail_key("u1")][0] == "1"


def test_success_resets_the_counter(guard):
    r = FakeRedis()
    for _ in range(4):
        fail(guard, r)
    assert run(guard.reserve_attempt(r, "u1", **LIMITS)) == (None, True)   # the fifth attempt, right code
    run(guard.clear_failures(r, "u1", unlock=True))
    assert run(guard.locked_for(r, "u1")) is None
    for _ in range(4):
        assert fail(guard, r) == (None, False)
    # a success that did not set the lock itself leaves somebody else's lock alone
    assert fail(guard, r) == (None, True)
    run(guard.clear_failures(r, "u1"))
    assert run(guard.locked_for(r, "u1")) == 900


def test_lock_is_per_user(guard):
    r = FakeRedis()
    for _ in range(5):
        fail(guard, r)
    assert run(guard.locked_for(r, "u2")) is None
    assert fail(guard, r, "u2") == (None, False)


def test_concurrent_guesses_cannot_exceed_the_limit(guard):
    """200 guesses started together: each reserves before it compares, so exactly 5 codes are
    looked at however they interleave (check-then-count let all 200 through)."""
    r = FakeRedis()
    compared = []

    async def guess(i):
        await asyncio.sleep(0)                      # all in flight before any is decided
        locked, locks = await guard.reserve_attempt(r, "u1", **LIMITS)
        if locked is not None:
            return 429
        await asyncio.sleep(0.001 * (i % 7))        # "comparing": others run meanwhile
        compared.append(i)
        return 401

    async def burst():
        return await asyncio.gather(*(guess(i) for i in range(200)))

    out = run(burst())
    assert len(compared) == 5 and out.count(401) == 5 and out.count(429) == 195
    assert run(guard.locked_for(r, "u1")) == 900


def test_the_attempt_is_reserved_in_one_redis_step(guard):
    lua = guard.RESERVE_LUA
    # lock check, count and lock in the same script; no separate check-then-record API is left
    assert lua.index("redis.call('TTL', KEYS[2])") < lua.index("redis.call('INCR', KEYS[1])") < lua.index("redis.call('SET', KEYS[2]")
    assert "EXPIRE', KEYS[1]" in lua, "a counter is never left without an expiry"
    assert not hasattr(guard, "record_failure")
    src = (APP / "_totpguard.py").read_text()
    assert src.count("redis.eval(") == 1 and "pipeline" not in src


def test_a_time_step_is_accepted_once(guard):
    r = FakeRedis()
    assert run(guard.claim_step(r, "u1", 58_000_000)) is True
    assert run(guard.claim_step(r, "u1", 58_000_000)) is False       # replay
    assert run(guard.claim_step(r, "u1", 58_000_001)) is True        # the next code is fine
    assert run(guard.claim_step(r, "u2", 58_000_000)) is True        # another user's step
    # remembered for longer than a code stays acceptable (valid_window=1 => 90s)
    assert guard.USED_TTL >= 90
    r.now += 91
    assert run(guard.claim_step(r, "u1", 58_000_000)) is False


def test_every_totp_check_goes_through_the_guard():
    # pyotp is used to verify in exactly one function
    assert "valid_window" not in AUTH_PY.replace("verify(valid_window=1), unrolled", "")
    assert AUTH_PY.count("pyotp.utils.strings_equal") == 1
    body = _func(AUTH_PY, "_verify_totp")
    for needle in ("guard.reserve_attempt", "HTTP_429_TOO_MANY_REQUESTS", "guard.claim_step",
                   "guard.clear_failures(redis_client, user.id, unlock=locks)", 'action="mfa.totp_failed"', 'result="failure"',
                   "login_max_failures", "login_lockout_seconds", "login_attempt_window_seconds"):
        assert needle in body, needle
    # the attempt is reserved (and a lock honoured) before the code is looked at, and nothing
    # checks the lock or counts a failure as a separate step
    assert body.index("guard.reserve_attempt") < body.index("HTTP_429_TOO_MANY_REQUESTS") < body.index("strings_equal")
    assert "guard.locked_for" not in body and "guard.record_failure" not in AUTH_PY
    for handler in ("mfa_enable", "mfa_disable", "mfa_verify_login", "mfa_verify", "elevate_verify"):
        assert "await _verify_totp(" in _func(AUTH_PY, handler), handler


# ───────────────────────── disabled accounts ─────────────────────────

def test_no_session_for_a_disabled_account_on_any_path():
    refuse = _func(AUTH_PY, "_refuse_disabled")
    assert "user.is_active" in refuse and "HTTP_403_FORBIDDEN" in refuse
    assert 'action="login_denied_disabled"' in refuse and 'result="failure"' in refuse
    mint = _func(AUTH_PY, "_mint_session")
    assert mint.index("await _refuse_disabled(") < mint.index("_create_session_checked(")
    # every create_session outside _mint_session comes after _require_user, which refuses
    for handler in ("mfa_enable", "mfa_verify_login"):
        body = _func(AUTH_PY, handler)
        assert body.index("await _require_user(session, x_user_id, request)") < body.index("_create_session_checked(")
    # the delegated paths mint only through _mint_session
    for handler in ("sso_exchange", "jumpserver_login", "change_password", "login"):
        body = _func(AUTH_PY, handler)
        assert "_mint_session(" in body and "create_session" not in body
    # ... and every one of them through the helper that re-reads is_active after the key is written
    assert AUTH_PY.count("await _create_session_checked(") == 3
    assert AUTH_PY.count("create_session(") == 1       # the helper's one real call, nothing else mints
    assert "create_session(redis_client, still_active=still_active, **kw)" in _func(AUTH_PY, "_create_session_checked")


def test_a_disabled_account_is_refused_wherever_the_caller_is_loaded():
    """elevate/verify and mfa/verify used to load the user without the check. It now lives in
    _require_user, and nothing loads the calling user any other way."""
    req = _func(AUTH_PY, "_require_user")
    assert "await _refuse_disabled(session, user, _client_ip(request)" in req
    assert req.index("await _refuse_disabled(") < req.index("return user")
    handlers = ("change_password", "mfa_status", "mfa_setup", "mfa_setup_email", "mfa_enable",
                "mfa_disable_request_code", "mfa_disable", "mfa_verify_login", "mfa_resend",
                "mfa_reveal_request_code", "mfa_verify", "elevate_request_code", "elevate_verify", "setup_complete",
                "create_link_token")
    for handler in handlers:
        body = _func(AUTH_PY, handler)
        assert "await _require_user(session, x_user_id, request)" in body, handler
        # before any code is checked, any window granted, any token or session minted
        first = body.index("await _require_user(")
        for later in ("_verify_totp(", "_consume_otp(", "_issue_otp(", "elevate(redis_client", "pyjwt.encode(", "_create_session_checked("):
            assert later not in body or first < body.index(later), (handler, later)
    assert AUTH_PY.count("await _require_user(") == len(handlers)
    # X-User-Id is turned into a ZAUser nowhere else in this module
    assert AUTH_PY.count("ZAUser.id == user_id") == 1 and "session.get(ZAUser" not in AUTH_PY


def test_link_token_loads_the_caller_and_changes_nothing_else():
    """/auth/link-token used to sign a token for whatever X-User-Id said: a deactivated (or
    deleted) account still got one. The shared check now runs first; the claims are as before."""
    body = _func(AUTH_PY, "create_link_token")
    assert "session: AsyncSession = Depends(get_session)" in body
    assert body.index("await _require_user(session, x_user_id, request)") < body.index("claims: dict") < body.index("pyjwt.encode(")
    # no second, private wording for the refusal: 401/404/403 all come from _require_user
    assert "HTTPException" not in body
    for claim in ('"sub":      x_user_id', '"username": x_user_name or ""', '"role":     x_user_role or "user"',
                  '"lt":       True', '"exp":      now + 600'):
        assert claim in body, claim


def test_admin_unlock_lifts_the_totp_lock_but_keeps_spent_steps(guard):
    r = FakeRedis()
    step = 58_000_000
    assert run(guard.claim_step(r, "u1", step)) is True              # a code already accepted
    assert [fail(guard, r)[1] for _ in range(5)] == [False] * 4 + [True]
    assert fail(guard, r) == (900, False)                             # locked: a correct code is not looked at
    run(guard.reserve_attempt(r, "u2", **LIMITS)); run(guard.claim_step(r, "u2", step))
    run(guard.admin_clear(r, "u1"))
    assert sorted(k for k in r.data if k.split(":")[1] == "u1") == ["totp_used:u1:58000000"]
    # right away: an attempt is reserved (first of a fresh window) and a fresh code is accepted
    assert run(guard.reserve_attempt(r, "u1", **LIMITS)) == (None, False)
    assert r.data["totp_fail:u1"][0] == "1"
    assert run(guard.claim_step(r, "u1", step + 1)) is True
    # ... but the code that was already accepted is still a replay
    assert run(guard.claim_step(r, "u1", step)) is False
    # another user's state is untouched
    assert r.data["totp_fail:u2"][0] == "1" and "totp_used:u2:58000000" in r.data
    src = _func((APP / "_totpguard.py").read_text(), "admin_clear")
    assert "used_key" not in src and "scan" not in src


def test_admin_unlock_route_clears_the_totp_guard_and_adds_no_account_lock():
    body = USERS_PY.split("async def unlock_login_lockout", 1)[1].split("@router.", 1)[0]
    assert body.index("await clear_username(session, username)") < body.index("await guard.admin_clear(redis_client, uid)") \
        < body.index('action="user.login_unlock"')
    # never the caller's own TOTP lock (a locked admin must not unlock themselves and keep guessing) ...
    assert "others = [uid for uid in ids if uid != actor_id]" in body
    assert body.count("guard.admin_clear(") == 1
    assert "for uid in others:\n        await guard.admin_clear(redis_client, uid)" in body
    # ... and a superadmin's only by a superadmin: the shared guard, before anything is cleared
    g = "for uid in others:\n        _guard_superadmin_target(await _target_is_superadmin(session, uid), actor.role)"
    assert body.index("others = [") < body.index(g) < body.index("await clear_username(session, username)")
    # "superadmin" is the caller's REAL role, read from the database (4.2 security review H-1)
    assert "actor = await _real_actor(session, actor_id)" in body
    # second review round: and every other rank only from above the account, judged before anything is cleared
    rank = "for uid in others:\n        await _guard_target(session, uid, actor)"
    assert body.index(g) < body.index(rank) < body.index("await clear_username(session, username)")
    assert 'request.headers.get("x-user-role")' not in body
    # the role is not a new Header parameter: the published OpenAPI of the route is unchanged
    assert "X-User-Role" not in body.split('"""', 1)[0]
    assert "func.lower(ZAUser.username) == (username or \"\").lower()" in body
    # still only a throttle being removed: nothing is written to the account, the audit row is as before
    assert "is_active" not in body and "session.add(" not in body
    assert 'details={"username": username, "rows_cleared": removed}' in body


def test_deactivation_ends_sessions_and_elevation(load_module):
    pytest.importorskip("redis")  # identity sessions.py imports it; CI keeps minimal deps
    sessions = load_module("services/identity-service/app/sessions.py", "za_sessions_revoke")

    class R(FakeRedis):
        async def get(self, key):
            v = self._live(key)
            return v[0] if v else None

        async def incr(self, key):
            return self._incr(key)

        async def scan_iter(self, match=None, count=None):
            assert match == "session:*"
            for k in list(self.data):
                if k.startswith("session:"):
                    yield k

    r = R()
    blob = lambda uid: json.dumps({"user_id": uid, "role": "admin"})
    for key, val in (("session:a", blob("u1")), ("session:b", blob("u1")), ("session:c", blob("u2")), ("session:bad", "{not json"),
                     ("user_session:u1", "a"), ("elevated:u1", "{}"), ("user_session:u2", "c"), ("elevated:u2", "{}")):
        run(r.set(key, val, ex=600))
    assert run(sessions.revoke_user(r, "u1")) == 2
    assert sorted(r.data) == ["elevated:u2", "revoked_before:u1", "revoked_gen:u1", "session:bad", "session:c", "user_session:u2"]
    assert r.data["revoked_gen:u1"] == ("1", None)       # a counter with no expiry
    # called on every way an account stops: deactivate, deprovision, delete (through the one
    # helper that also ends the SSH sessions, see test_session_revocation.py), each time
    # AFTER is_active=false is committed
    users = (APP / "api/users.py").read_text()
    upd, dep, dele = (_func(users, f) for f in ("update_user", "deprovision_user", "delete_user"))
    assert "if payload.is_active is False or payload.password:\n        await _end_user_access(session, user.id, **audit)" in upd
    assert upd.index("await session.commit()") < upd.index("await _end_user_access(")
    for body in (dep, dele):
        assert body.index("user.is_active = False") < body.index("await session.commit()") < body.index("await _end_user_access(")
    assert "await revoke_user(redis_client, user_id)" in _func(users, "_revoke_all")
    assert "await _revoke_all(target_user_id)" in _func(users, "_end_user_access")


def test_initial_password_is_random_and_policy_compliant(load_module):
    policy = load_module("services/identity-service/app/_pwpolicy.py", "za_pwpolicy_init")
    seen = {policy.generate_initial_password() for _ in range(200)}
    assert len(seen) == 200
    for pw in seen:
        assert len(pw) >= 20 and re.fullmatch(r"[A-Za-z0-9_-]+", pw)
        # acceptable to the same policy a user's own choice goes through
        assert policy.validate_new_password("someone", "old-password", pw) is None
        assert pw.lower() != policy.DEFAULT_SEED_PASSWORD


def test_zabbix_sync_never_uses_the_shipped_default():
    body = _func(USERS_PY, "sync_users_from_zabbix")
    assert "hash_password(DEFAULT_SEED_PASSWORD)" not in body
    assert "initial_password = generate_initial_password()" in body
    assert "password_hash=hash_password(initial_password)" in body
    assert '"default_password": initial_password' in body
    assert "must_change_password=True" in body


# ───────────────────────── SMTP STARTTLS ─────────────────────────

@pytest.fixture
def smtptls(load_module):
    return load_module("services/identity-service/app/_smtptls.py", "za_smtptls")


def test_default_context_verifies_chain_and_host_name(smtptls):
    ctx = smtptls.tls_context(True)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    off = smtptls.tls_context(False)
    assert off.verify_mode == ssl.CERT_NONE and off.check_hostname is False


def test_failure_wording(smtptls):
    t = smtptls.tls_verify_error
    assert t(18) == "server certificate verification failed: the certificate is not issued by a trusted authority"
    assert t(20) == t(19) == t(18)
    assert t(62) == "server certificate verification failed: the certificate does not match the server name"
    assert t(10) == "server certificate verification failed: the certificate has expired"
    assert t(9) == "server certificate verification failed: the certificate is not yet valid"
    assert t(7) == "server certificate verification failed: the certificate is not valid"


def _cert(tmp, cn, sans, issuer=None):
    """(cert_path, key_path, cert, key); issuer=(cert, key) signs it, else self-signed CA."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer[0].subject if issuer else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = b.sign(issuer[1] if issuer else key, hashes.SHA256())
    cp, kp = tmp / f"{cn}.pem", tmp / f"{cn}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return cp, kp, cert, key


def _handshake(ctx, cert, key, server_hostname):
    """One TLS handshake against a throw-away local server; returns None or the exception."""
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(cert, key)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        try:
            srv_ctx.wrap_socket(c, server_side=True).close()
        except Exception:
            c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        with socket.create_connection(srv.getsockname(), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_hostname):
                return None
    except ssl.SSLError as exc:
        return exc
    finally:
        t.join(2)
        srv.close()


def test_real_handshakes(smtptls, tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    ca_pem, _, ca, ca_key = _cert(tmp_path, "test-ca", None)
    good, good_key, *_ = _cert(tmp_path, "mail.test", ["mail.test"], issuer=(ca, ca_key))
    rogue, rogue_key, *_ = _cert(tmp_path, "rogue", ["mail.test"])

    # A certificate nobody we trust issued: refused by default, accepted only on the opt-out.
    exc = _handshake(smtptls.tls_context(True), rogue, rogue_key, "mail.test")
    assert isinstance(exc, ssl.SSLCertVerificationError)
    assert smtptls.tls_verify_error(exc.verify_code).endswith("not issued by a trusted authority")
    assert _handshake(smtptls.tls_context(False), rogue, rogue_key, "mail.test") is None

    # Trusted issuer (SSL_CERT_FILE, as an operator with a private CA would set it).
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_pem))
    assert _handshake(smtptls.tls_context(True), good, good_key, "mail.test") is None
    exc = _handshake(smtptls.tls_context(True), good, good_key, "other.test")
    assert isinstance(exc, ssl.SSLCertVerificationError)
    assert smtptls.tls_verify_error(exc.verify_code).endswith("does not match the server name")


def test_mailer_uses_the_verifying_context_and_the_setting():
    send = MAILER_PY[MAILER_PY.index("async def _send_smtp("):MAILER_PY.index("async def _send_graph(")]
    assert "smtp.starttls(context=tls_context(cfg.smtp_tls_verify))" in send
    assert "smtp.starttls()" not in MAILER_PY
    assert "ssl.SSLCertVerificationError" in send and "tls_verify_error(exc.verify_code)" in send
    # stored, exposed and writable like the other mail settings; on unless switched off
    assert re.search(r"smtp_tls_verify: Mapped\[bool\] = mapped_column\(Boolean, default=True", MODELS_PY)
    assert '"smtp_tls_verify": cfg.smtp_tls_verify' in MAIL_SETTINGS_PY
    assert re.search(r"smtp_tls_verify: bool = True", MAIL_SETTINGS_PY)
    assert "cfg.smtp_tls_verify = payload.smtp_tls_verify" in MAIL_SETTINGS_PY
    mig = (ROOT / "services/identity-service/migrations/versions/028_smtp_tls_verify.py").read_text()
    assert 'down_revision = "027"' in mig and "server_default=sa.true()" in mig and "nullable=False" in mig
