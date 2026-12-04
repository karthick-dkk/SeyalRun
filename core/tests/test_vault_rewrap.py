"""Re-wrap rules: every secret column is covered, and a move between providers
keeps every plaintext readable in both directions.

Runs the real libs.vaultkeys.rewrap rules with the real AES-GCM primitives and a
real SealedVault; only the database is replaced by a list of rows.
"""

from __future__ import annotations

import base64
import os
import re
from pathlib import Path

import pytest

from libs.vaultkeys import IDENTITY_FIELD, SealedVault, data_key, new_master_key, provider_for
from libs.vaultkeys.rewrap import LOCATIONS, Crypto, at_target, convert, opens, shape

CORE = Path(__file__).resolve().parent.parent


@pytest.fixture
def world(load_module):
    aes = load_module("libs/dbcore/crypto.py", "za_crypto_rewrap")
    env_key = aes.derive_key("a-very-long-vault-password-32chars!!", "00112233445566778899aabbccddeeff")
    shares, kcv = new_master_key(5, 3)
    vault = SealedVault()
    vault.configure(kcv, 3)
    for s in shares[:3]:
        vault.submit_share(s)

    class Env:
        def wrap_dek(self, dek):
            return aes.encrypt_secret(base64.b64encode(dek).decode(), env_key)

        def unwrap_dek(self, wrapped):
            return base64.b64decode(aes.decrypt_secret(wrapped, env_key))

    class Sealed:
        wrap_dek = staticmethod(vault.wrap)
        unwrap_dek = staticmethod(vault.unwrap)

    providers = {"env": Env(), "sealed": Sealed()}

    def rewrap(wrapped, to):
        return providers[to].wrap_dek(provider_for(providers, wrapped).unwrap_dek(wrapped))

    def read(secret, dek, purpose=None):
        """What the services do to use a secret."""
        if not dek:
            return aes.decrypt_secret(secret, env_key)
        return aes.decrypt_secret(secret, data_key(provider_for(providers, dek).unwrap_dek(dek), purpose))

    def check(secret, dek, purpose=None):
        from libs.vaultkeys import VaultSealed

        try:
            read(secret, dek, purpose)
            return True
        except VaultSealed:
            raise
        except Exception:  # noqa: BLE001
            return False

    crypto = Crypto(aes.encrypt_secret, aes.decrypt_secret, env_key, rewrap, check, lambda: os.urandom(32))

    def env_row(loc, plaintext, legacy=False):
        if loc.env_form == "single" or legacy:
            return aes.encrypt_secret(plaintext, env_key), None
        dek = os.urandom(32)
        return aes.encrypt_secret(plaintext, dek), providers["env"].wrap_dek(dek)

    class W:
        pass

    w = W()
    w.crypto, w.read, w.env_row, w.vault, w.aes, w.env_key = crypto, read, env_row, vault, aes, env_key
    return w


def test_every_wrapped_dek_column_in_the_models_is_in_the_list():
    """A secret column the job does not know about is orphaned by the next key
    change. Read both services' models and compare."""
    found = set()
    for db, svc in (("inventory", "inventory-service"), ("identity", "identity-service")):
        src = (CORE / "services" / svc / "app/models.py").read_text()
        table = None
        for line in src.splitlines():
            m = re.match(r'\s+__tablename__\s*=\s*"(\w+)"', line)
            if m:
                table = m.group(1)
            m = re.match(r"\s+(wrapped_dek|\w+_dek): Mapped\[", line)
            if m:
                found.add((db, table, m.group(1)))
    listed = {(l.db, l.table, l.dek_col) for l in LOCATIONS}
    assert found == listed, f"models and LOCATIONS disagree: {found ^ listed}"
    assert len(found) == 8


def test_env_to_sealed_and_back_keeps_every_plaintext(world):
    c = world.crypto
    rows = {}
    for i, loc in enumerate(LOCATIONS):
        rows[(loc, "a")] = (f"secret-{i}", *world.env_row(loc, f"secret-{i}"))
    legacy_loc = LOCATIONS[0]
    rows[(legacy_loc, "legacy")] = ("old-secret", *world.env_row(legacy_loc, "old-secret", legacy=True))

    # env -> sealed
    for key, (plain, s, d) in list(rows.items()):
        loc = key[0]
        assert at_target(loc, s, d, "env")
        assert not at_target(loc, s, d, "sealed")
        s2, d2 = convert(loc, s, d, "sealed", c)
        assert shape(s2, d2) == "sealed" and d2.startswith("kp1:sealed:")
        assert at_target(loc, s2, d2, "sealed")
        assert opens(loc, s2, d2, c) and world.read(s2, d2, loc.purpose) == plain
        assert convert(loc, s2, d2, "sealed", c) == (s2, d2)  # running it again changes nothing
        rows[key] = (plain, s2, d2)

    # The point of the move: the .env key alone opens none of it any more.
    for (loc, _), (plain, s, d) in rows.items():
        with pytest.raises(Exception):
            world.aes.decrypt_secret(s, world.env_key)
        with pytest.raises(Exception):
            world.aes.decrypt_secret(d.split(":", 2)[2], world.env_key)

    # While sealed, nothing opens and nothing can be converted.
    world.vault.seal()
    from libs.vaultkeys import VaultSealed

    for (loc, _), (plain, s, d) in rows.items():
        with pytest.raises(VaultSealed):  # "sealed", not "this row is damaged"
            opens(loc, s, d, c)
        with pytest.raises(VaultSealed):
            convert(loc, s, d, "env", c)


def test_sealed_to_env_restores_the_3_0_formats(world):
    c = world.crypto
    for i, loc in enumerate(LOCATIONS):
        plain = f"p-{i}"
        s, d = convert(loc, *world.env_row(loc, plain), "sealed", c)
        s2, d2 = convert(loc, s, d, "env", c)
        assert at_target(loc, s2, d2, "env")
        assert world.read(s2, d2, loc.purpose) == plain
        if loc.env_form == "single":
            # 3.0 has no wrapped-DEK column here: it decrypts the field with the env key.
            assert d2 is None and world.aes.decrypt_secret(s2, world.env_key) == plain
        else:
            assert d2 and not d2.startswith("kp1:")  # the unprefixed text 3.0 wrote


def test_empty_rows_are_left_alone_and_a_wrong_key_is_reported_not_raised(world):
    c = world.crypto
    for loc in LOCATIONS:
        for empty in ((None, None), ("", None)):
            assert at_target(loc, *empty, "sealed") and opens(loc, *empty, c)
            assert convert(loc, *empty, "sealed", c) == empty
    other = world.aes.derive_key("another-vault-password-that-is-long", "ffeeddccbbaa99887766554433221100")
    foreign = world.aes.encrypt_secret("x", other)
    assert opens(LOCATIONS[0], foreign, None, c) is False
    assert opens(LOCATIONS[0], foreign, "kp1:sealed:AAAA", c) is False


def test_identity_fields_and_credentials_are_separate_key_domains(world):
    """The API that opens identity's fields must not open a host credential, and
    the reverse: same vault, same master key, different data keys."""
    c = world.crypto
    cred = next(l for l in LOCATIONS if l.table == "za_credentials")
    totp = next(l for l in LOCATIONS if l.table == "za_users")
    assert cred.purpose is None and totp.purpose == IDENTITY_FIELD
    assert {l.purpose for l in LOCATIONS if l.db == "identity"} == {IDENTITY_FIELD}
    cs, cd = convert(cred, *world.env_row(cred, "root-password"), "sealed", c)
    ts, td = convert(totp, *world.env_row(totp, "totp-seed"), "sealed", c)
    assert world.read(cs, cd, None) == "root-password" and world.read(ts, td, IDENTITY_FIELD) == "totp-seed"
    with pytest.raises(Exception):
        world.read(cs, cd, IDENTITY_FIELD)  # a credential handed to the field API
    with pytest.raises(Exception):
        world.read(ts, td, None)
    assert c.check(cs, cd, IDENTITY_FIELD) is False and c.check(ts, td, None) is False
    dek = os.urandom(32)
    assert data_key(dek, None) == dek and data_key(dek, IDENTITY_FIELD) != dek
    assert data_key(dek, IDENTITY_FIELD) != data_key(dek, "something-else")
