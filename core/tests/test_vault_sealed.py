"""Sealed vault: recovery shares, key check value, seal state, provider selection.

Imports the real libs.keyshares and libs.vaultkeys (both free of database
imports for exactly this reason), not a copy of their logic.
"""

from __future__ import annotations

import itertools
import os

import pytest

from libs import keyshares, vaultkeys
from libs.vaultkeys import (
    KeyCheckFailed,
    SealedVault,
    ShareRejected,
    VaultConfigError,
    VaultSealed,
    active_provider,
    new_master_key,
    provider_for,
    provider_of,
)


# ── shares ───────────────────────────────────────────────────────────────────
def test_any_k_shares_rebuild_the_secret_and_fewer_do_not():
    secret = os.urandom(32)
    shares = keyshares.split(secret, 5, 3)
    for combo in itertools.combinations(shares, 3):
        assert keyshares.combine(list(combo)) == secret
    for combo in itertools.combinations(shares, 2):
        assert keyshares.combine(list(combo)) != secret


def test_share_text_roundtrip_and_typo_is_caught_on_entry():
    x, y = keyshares.split(os.urandom(32), 3, 2)[0]
    text = keyshares.encode_share(x, y, 2)
    assert keyshares.decode_share(text) == (x, y, 2)
    assert keyshares.decode_share("  " + text.upper() + "\n") == (x, y, 2)
    payload = text.split("-")[3]
    swapped = "a" if payload[5] != "a" else "b"
    typo = text.replace(payload, payload[:5] + swapped + payload[6:])
    with pytest.raises(ValueError):
        keyshares.decode_share(typo)
    with pytest.raises(ValueError):
        keyshares.decode_share("not a share")


# ── seal state ───────────────────────────────────────────────────────────────
def _vault(shares=5, threshold=3):
    texts, kcv = new_master_key(shares, threshold)
    v = SealedVault()
    v.configure(kcv, threshold)
    return v, texts, kcv


def test_uninitialised_and_sealed_vaults_refuse_to_wrap_or_unwrap():
    v = SealedVault()
    assert v.state == "uninitialised"
    with pytest.raises(VaultSealed):
        v.wrap(os.urandom(32))
    with pytest.raises(VaultSealed):
        v.submit_share("srk1-3-1-aaaa-00000000")
    v, _, _ = _vault()
    assert v.state == "sealed"
    with pytest.raises(VaultSealed):
        v.wrap(os.urandom(32))
    with pytest.raises(VaultSealed):
        v.unwrap("kp1:sealed:AAAA")


def test_unseal_takes_k_shares_then_wraps_and_a_reseal_closes_it():
    v, texts, _ = _vault()
    assert v.submit_share(texts[4]) is False
    assert v.progress() == (1, 3)
    assert v.submit_share(texts[0]) is False
    assert v.state == "sealed"
    assert v.submit_share(texts[2]) is True
    assert v.state == "unsealed"
    dek = os.urandom(32)
    wrapped = v.wrap(dek)
    assert wrapped.startswith("kp1:sealed:")
    assert v.unwrap(wrapped) == dek
    assert v.wrap(dek) != wrapped  # fresh nonce every time
    v.seal()
    with pytest.raises(VaultSealed):
        v.unwrap(wrapped)
    # A different three shares open the same vault and read the same DEK.
    for t in texts[1:4]:
        v.submit_share(t)
    assert v.unwrap(wrapped) == dek


def test_shares_of_another_vault_fail_the_key_check_and_change_nothing():
    v, texts, _ = _vault()
    other, _ = new_master_key(5, 3)
    v.submit_share(other[0])
    v.submit_share(other[1])
    with pytest.raises(KeyCheckFailed):
        v.submit_share(other[2])
    assert v.state == "sealed"
    assert v.progress() == (0, 3)  # the bad set is dropped, not kept for a retry
    # Mixing two right shares with one foreign share must not open it either.
    v.submit_share(texts[0])
    v.submit_share(texts[1])
    with pytest.raises(KeyCheckFailed):
        v.submit_share(other[2])
    assert v.state == "sealed"
    for t in texts[:3]:
        v.submit_share(t)
    assert v.state == "unsealed"


def test_unusable_shares_are_refused_and_keep_what_was_entered():
    v, texts, _ = _vault()
    v.submit_share(texts[0])
    with pytest.raises(ShareRejected):
        v.submit_share(texts[0])  # the same share twice is not two shares
    with pytest.raises(ShareRejected):
        v.submit_share("srk1-3-2-garbage-deadbeef")
    two_of_three, _ = new_master_key(3, 2)
    with pytest.raises(ShareRejected):
        v.submit_share(two_of_three[0])  # different threshold: different vault
    assert v.progress() == (1, 3)


def test_half_entered_shares_are_forgotten_after_the_time_limit():
    now = [1000.0]
    texts, kcv = new_master_key(5, 3)
    v = SealedVault(clock=lambda: now[0])
    v.configure(kcv, 3)
    v.submit_share(texts[0])
    v.submit_share(texts[1])
    now[0] += vaultkeys.PENDING_SHARE_TTL + 1
    assert v.progress() == (0, 3)
    assert v.submit_share(texts[2]) is False
    assert v.state == "sealed"


def test_a_wrapped_key_from_another_vault_does_not_unwrap():
    a, ta, _ = _vault()
    b, tb, _ = _vault()
    for t in ta[:3]:
        a.submit_share(t)
    for t in tb[:3]:
        b.submit_share(t)
    wrapped = a.wrap(os.urandom(32))
    with pytest.raises(ValueError):
        b.unwrap(wrapped)
    tampered = wrapped[:-6] + ("AAAAAA" if not wrapped.endswith("AAAAAA") else "BBBBBB")
    with pytest.raises(ValueError):
        a.unwrap(tampered)


def test_changing_the_expected_key_seals_the_vault():
    v, texts, kcv = _vault()
    for t in texts[:3]:
        v.submit_share(t)
    v.configure(kcv, 3)  # same key: stays open (start-up reload must not seal it)
    assert v.state == "unsealed"
    _, other_kcv = new_master_key(5, 3)
    v.configure(other_kcv, 3)
    assert v.state == "sealed"


def test_the_key_check_value_is_not_the_wrap_key():
    key = os.urandom(32)
    assert vaultkeys.key_check_value(key) != vaultkeys._derive(key, b"seyalrun/kp1/sealed/wrap").hex()
    assert vaultkeys.key_check_value(key) != key.hex()


# ── wrapped-key format and provider selection ───────────────────────────────
def test_unprefixed_wrapped_keys_belong_to_env():
    assert provider_of("c29tZSBiYXNlNjQ=") == "env"
    assert provider_of("kp1:sealed:abcd") == "sealed"
    assert provider_of("kp1:vault_transit:vault:v1:abcd") == "vault_transit"
    for bad in ("kp1:", "kp1::x", "kp1:sealed:", "kp1:sealed"):
        with pytest.raises(ValueError):
            provider_of(bad)


def test_unknown_provider_name_refuses_instead_of_falling_back_to_env():
    providers = {"env": object(), "sealed": object()}
    assert active_provider(providers, "env") is providers["env"]
    assert active_provider(providers, "sealed") is providers["sealed"]
    for typo in ("seald", "Sealed", "", "hsm"):
        with pytest.raises(VaultConfigError) as ei:
            active_provider(providers, typo)
        assert "Refusing to start" in str(ei.value)
    with pytest.raises(VaultConfigError):
        active_provider({}, "env")  # nothing loaded at all


def test_a_row_is_opened_by_the_provider_that_wrapped_it():
    providers = {"env": "E", "sealed": "S"}
    assert provider_for(providers, "legacybase64==") == "E"
    assert provider_for(providers, "kp1:sealed:abcd") == "S"
    with pytest.raises(ValueError):
        provider_for(providers, "kp1:hsm:abcd")


def test_inventory_vault_uses_the_fail_closed_lookup():
    """The service must call the shared lookup, and must not have grown its own
    fallback back. Read from the source because app.vault imports the database."""
    from pathlib import Path

    core = Path(__file__).resolve().parent.parent
    vault = (core / "services/inventory-service/app/vault.py").read_text()
    main = (core / "services/inventory-service/app/main.py").read_text()
    assert "active_provider(_key_providers(), get_settings().kms_provider)" in vault
    assert 'providers["env"]' not in vault and ".get(name)" not in vault
    # Checked at import, before the app object exists, so a typo stops start-up.
    assert main.index("_key_provider()") < main.index("app = FastAPI(")


# ── the console tool, driven as an operator drives it ────────────────────────
class _FakeService:
    """Answers vaultctl the way inventory-service's /internal/vault routes do,
    backed by a real SealedVault."""

    def __init__(self, provider):
        self.provider, self.vault, self.shares = provider, SealedVault(), []

    def init(self, n=5, k=3):
        self.shares, kcv = new_master_key(n, k)
        self.vault.configure(kcv, k)

    def status(self):
        entered, need = self.vault.progress()
        sv = {"state": self.vault.state, "shares_entered": entered, "threshold": need}
        if self.provider != "sealed":
            return {"provider": self.provider, "state": "unsealed", "ready": True, "sealed_vault": sv}
        return {"provider": "sealed", "state": self.vault.state, "ready": not self.vault.sealed, **sv, "sealed_vault": sv}

    def call(self, method, path, body=None):
        if path == "/status":
            return 200, self.status()
        if path == "/unseal":
            try:
                self.vault.submit_share(body["share"])
            except ShareRejected as exc:
                return 400, {"detail": str(exc)}
            except KeyCheckFailed:
                return 403, {"detail": "These shares do not open this vault."}
            return 200, self.status()
        raise AssertionError(path)


@pytest.fixture
def ctl(load_module, monkeypatch):
    mod = load_module("services/inventory-service/app/vaultctl.py", "za_vaultctl")

    def wire(service, typed):
        feed = iter(typed)
        monkeypatch.setattr(mod, "_call", service.call)
        monkeypatch.setattr(mod, "_read_share", lambda _prompt: next(feed, ""))
        return mod
    return wire


def test_console_unseals_a_sealed_vault_that_is_no_longer_the_active_provider(ctl, capsys):
    """Moving back to env: KMS_PROVIDER is already env, the secrets are still
    under the sealed vault, and the re-wrap needs it open. The console refused
    here once ("nothing to unseal"), which made the way back impossible."""
    svc = _FakeService("env")
    svc.init()
    mod = ctl(svc, svc.shares[:3])
    assert mod.cmd_unseal() == 0
    assert svc.vault.state == "unsealed"
    assert mod.cmd_status() == 0
    assert "sealed vault (not the active provider): unsealed" in capsys.readouterr().out


def test_console_unseal_on_the_active_sealed_provider_and_its_exit_codes(ctl, capsys):
    svc = _FakeService("sealed")
    mod = ctl(svc, [])
    assert mod.cmd_unseal() == 1 and mod.cmd_status() == 3  # not initialised yet
    svc.init()
    mod = ctl(svc, [svc.shares[0], "srk1-3-9-typo-00000000", svc.shares[0], svc.shares[1]])
    monkey_tty = type("T", (), {"isatty": lambda self: True, "readline": lambda self: ""})()
    import sys
    real, sys.stdin = sys.stdin, monkey_tty  # at a terminal a bad share is asked for again
    try:
        assert mod.cmd_unseal() == 3  # ran out of input with 2 of 3 entered
        assert svc.vault.progress() == (2, 3) and mod.cmd_status() == 3
        mod = ctl(svc, [svc.shares[4]])
        assert mod.cmd_unseal() == 0 and mod.cmd_status() == 0
    finally:
        sys.stdin = real
    assert all(s not in capsys.readouterr().out for s in svc.shares)  # never echoed


def test_console_says_so_when_there_is_no_sealed_vault_at_all(ctl, capsys):
    mod = ctl(_FakeService("env"), [])
    assert mod.cmd_unseal() == 0
    assert "nothing to unseal" in capsys.readouterr().out
