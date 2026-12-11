"""identity-service hardening (4.2): TOTP lockout + replay guard, verified SMTP
STARTTLS, random first passwords for synced accounts, and no session for a
disabled account on any login path.

The guard, TLS and password helpers are dependency-free modules loaded by path;
the wiring in api/auth.py, api/users.py and mailer.py is checked as source.
"""

from __future__ import annotations

import asyncio
import datetime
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
    m = re.search(rf"^(?:async )?def {name}\(.*?(?=^(?:@|async def |def |class |# ── ))", src, re.S | re.M)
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

    async def delete(self, key):
        self.data.pop(key, None)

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


def test_locks_on_the_fifth_failure_and_reports_time_left(guard):
    r = FakeRedis()
    for _ in range(4):
        assert run(guard.record_failure(r, "u1", **LIMITS)) is False
        assert run(guard.locked_for(r, "u1")) is None
    assert run(guard.record_failure(r, "u1", **LIMITS)) is True
    assert run(guard.locked_for(r, "u1")) == 900
    r.now += 100
    assert run(guard.locked_for(r, "u1")) == 800
    assert guard.locked_detail(800) == "too many failed attempts; try again in 800s"


def test_lock_expires_and_counting_starts_again(guard):
    r = FakeRedis()
    for _ in range(5):
        run(guard.record_failure(r, "u1", **LIMITS))
    r.now += 901
    assert run(guard.locked_for(r, "u1")) is None
    # a served lock must not re-lock on the very next failure
    assert run(guard.record_failure(r, "u1", **LIMITS)) is False


def test_failure_counter_always_has_an_expiry_and_the_window_slides_out(guard):
    r = FakeRedis()
    for _ in range(4):
        run(guard.record_failure(r, "u1", **LIMITS))
        assert r.data[guard.fail_key("u1")][1] is not None
    r.now += 901  # the four failures age out
    assert run(guard.record_failure(r, "u1", **LIMITS)) is False
    assert r.data[guard.fail_key("u1")][0] == "1"


def test_success_resets_the_counter(guard):
    r = FakeRedis()
    for _ in range(4):
        run(guard.record_failure(r, "u1", **LIMITS))
    run(guard.clear_failures(r, "u1"))
    for _ in range(4):
        assert run(guard.record_failure(r, "u1", **LIMITS)) is False


def test_lock_is_per_user(guard):
    r = FakeRedis()
    for _ in range(5):
        run(guard.record_failure(r, "u1", **LIMITS))
    assert run(guard.locked_for(r, "u2")) is None
    assert run(guard.record_failure(r, "u2", **LIMITS)) is False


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
    for needle in ("guard.locked_for", "HTTP_429_TOO_MANY_REQUESTS", "guard.claim_step", "guard.record_failure",
                   "guard.clear_failures", 'action="mfa.totp_failed"', 'result="failure"',
                   "login_max_failures", "login_lockout_seconds", "login_attempt_window_seconds"):
        assert needle in body, needle
    # the lock is checked before the code is looked at
    assert body.index("guard.locked_for") < body.index("strings_equal")
    for handler in ("mfa_enable", "mfa_disable", "mfa_verify_login", "mfa_verify", "elevate_verify"):
        assert "await _verify_totp(" in _func(AUTH_PY, handler), handler


# ───────────────────────── disabled accounts ─────────────────────────

def test_no_session_for_a_disabled_account_on_any_path():
    refuse = _func(AUTH_PY, "_refuse_disabled")
    assert "user.is_active" in refuse and "HTTP_403_FORBIDDEN" in refuse
    assert 'action="login_denied_disabled"' in refuse and 'result="failure"' in refuse
    mint = _func(AUTH_PY, "_mint_session")
    assert mint.index("await _refuse_disabled(") < mint.index("create_session(")
    # every create_session outside _mint_session is preceded by the same check
    for handler in ("mfa_enable", "mfa_verify_login"):
        body = _func(AUTH_PY, handler)
        assert body.index("await _refuse_disabled(") < body.index("create_session(")
    # the delegated paths mint only through _mint_session
    for handler in ("sso_exchange", "jumpserver_login", "change_password", "login"):
        body = _func(AUTH_PY, handler)
        assert "_mint_session(" in body and "create_session(" not in body
    assert AUTH_PY.count("await create_session(") == 3


# ───────────────────────── synced-account passwords ─────────────────────────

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
    assert "DEFAULT_SEED_PASSWORD" not in body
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
