"""Ending sessions on a password change, first-login steps, group settings, accounts created
by the Zabbix sync, and secret file modes. Each block covers a way in that used to work:

  * whoever was signed in as a user stayed signed in after the password was changed or reset;
  * an account needing both a password change and MFA could complete neither;
  * anyone the gateway let write users could rename a group that carries a higher role;
  * the sync handed sign-in passwords to any caller, and left old shared ones in place;
  * the installer left .env and the TLS key readable by every account on the host.

The Rust services carry the same rules; rust/parity compares the two live.
"""

from __future__ import annotations

import re
import stat
import subprocess
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parent.parent
ROOT = CORE.parent
USERS_PY = (CORE / "services/identity-service/app/api/users.py").read_text()
AUTH_PY = (CORE / "services/identity-service/app/api/auth.py").read_text()


def func(src: str, name: str) -> str:
    return re.search(rf"^async def {name}\(.*?(?=^(?:@|async def |def )|\Z)", src, re.S | re.M).group(0)


def test_changing_your_password_ends_other_sessions_but_not_the_new_one():
    body = func(AUTH_PY, "change_password")
    order = [body.index(x) for x in ("await session.commit()", "await revoke_user(redis_client, user.id)", "await _mint_session(")]
    assert order == sorted(order)


def test_a_password_reset_ends_what_the_account_has_open():
    body = func(USERS_PY, "update_user")
    assert "if payload.is_active is False or payload.password:\n        await _end_user_access(" in body


@pytest.mark.parametrize("claims,step", [
    ({}, None),
    ({"pwc": True}, "auth/change-password"),
    ({"mfa_pending": True}, "auth/mfa/verify-login"),
    ({"mfa_setup_required": True}, "auth/mfa/enable"),
    ({"pwc": True, "mfa_pending": True}, "auth/change-password"),
    ({"pwc": True, "mfa_setup_required": True}, "auth/change-password"),
])
def test_every_combination_has_exactly_one_way_forward(load_module, claims, step):
    gate = load_module("services/api-gateway/app/session_gate.py", "za_session_gate")
    steps = {"auth/change-password", "auth/mfa/verify-login", "auth/mfa/enable"}
    assert {p for p in steps if gate.refusal(claims, p) is None} == ({step} if step else steps)
    assert gate.refusal(claims, "auth/nav") is None
    for data_path in ("hosts", ""):
        assert (gate.refusal(claims, data_path) is None) is (step is None)


@pytest.mark.parametrize("name", ["set_group_policies", "put_group_notify_config", "update_group"])
def test_group_settings_need_a_rank_above_the_group(name):
    body = func(USERS_PY, name)
    assert body.index("await _guard_group_settings(") < body.index("await session.commit()")
    helper = func(USERS_PY, "_guard_group_settings")
    assert "_guard_group(" in helper and "_guard_users(" in helper


def test_sync_is_superadmin_only_and_replaces_the_shipped_default():
    body = func(USERS_PY, "sync_users_from_zabbix")
    assert body.index("await _guard_real_superadmin(") < body.index("get_integration_value(session)")
    assert "hash_password(DEFAULT_SEED_PASSWORD)" not in body
    assert "user.must_change_password and user.username != seed_admin" in body
    audit = body[body.index('action="user.zabbix_sync"'):body.rindex("return {")]
    assert 'a["username"] for a in new_accounts' in audit and "default_password" not in audit


@pytest.mark.parametrize("script", ["install.sh", "ops/_staging-bootstrap.sh"])
@pytest.mark.parametrize("reused", [False, True])
def test_secret_files_are_private_to_the_installing_user(tmp_path, script, reused):
    """Run the script's own file-mode lines, for a new and an already readable .env."""
    env = tmp_path / ".env"
    (tmp_path / ".env.example").write_text("X=1\n")
    lines = [ln.strip() for ln in (ROOT / script).read_text().splitlines()]

    def sh(cmd):
        subprocess.run(["bash", "-ec", "umask 022\n" + cmd], cwd=tmp_path, check=True)

    if reused:
        env.write_text("X=1\n")
        env.chmod(0o644)
    else:
        sh(next(ln for ln in lines if "cp .env.example .env" in ln))
        assert stat.S_IMODE(env.stat().st_mode) == 0o600, "never readable, not even before the chmod"
    sh("\n".join([next(ln for ln in lines if ln.startswith("chmod 600 .env")), "mkdir -p tls",
                  next(ln for ln in lines if ln.startswith("chmod 700 tls"))]))
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "tls").stat().st_mode) == 0o700
