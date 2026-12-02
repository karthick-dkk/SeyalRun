"""Moving every stored secret from one key provider to another: the rules.

Pure (no database, no crypto imports): the driver in inventory-service's
app/vault_rewrap.py supplies the rows and the crypto, and the unit suite runs
these rules as they are.

Where secrets live
    ``LOCATIONS`` is the complete list. A secret column that is not listed here is
    left behind under the old key and becomes unreadable the day that key goes
    away. tests/test_vault_rewrap.py reads both services' models and fails when a
    wrapped-DEK column exists that this list does not name.

The shapes a stored secret can have
    empty    nothing stored.
    single   3.0 format: ciphertext straight under the .env key, no wrapped DEK.
    <name>   envelope: ciphertext under a per-row DEK, DEK wrapped by provider
             <name> (unprefixed wrapped text is ``env``, see libs.vaultkeys).

What "at the target" means
    target is not env: the row is an envelope wrapped by the target.
    target is env:     credential tables keep an env-wrapped envelope (3.0 reads
                       it); single fields go back to ``single`` (3.0 has no
                       wrapped-DEK column for them and reads nothing else).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Callable

from . import ENV_PROVIDER, IDENTITY_FIELD, data_key, provider_of

DEK_LEN = 32


@dataclass(frozen=True)
class Location:
    db: str  # "inventory" | "identity"
    table: str
    pk: str
    secret_col: str
    dek_col: str
    # What a row looks like when the provider is env: an env-wrapped envelope
    # ("envelope") or the 3.0 single-key ciphertext ("single").
    env_form: str
    # Key domain of the envelope (libs.vaultkeys.data_key). identity-service's
    # fields have their own, so the API that opens them cannot open credentials.
    purpose: str | None = None


LOCATIONS: tuple[Location, ...] = (
    Location("inventory", "za_credentials", "id", "secret_ciphertext", "wrapped_dek", "envelope"),
    Location("inventory", "za_credential_history", "id", "secret_ciphertext", "wrapped_dek", "envelope"),
    Location("inventory", "za_credential_templates", "id", "secret_ciphertext", "wrapped_dek", "envelope"),
    Location("inventory", "za_log_backend_config", "id", "es_api_key", "es_api_key_dek", "single"),
    Location("inventory", "za_log_backend_config", "id", "s3_secret_access_key", "s3_secret_access_key_dek", "single"),
    Location("identity", "za_users", "id", "totp_secret", "totp_secret_dek", "single", IDENTITY_FIELD),
    Location("identity", "za_mail_settings", "id", "smtp_password", "smtp_password_dek", "single", IDENTITY_FIELD),
    Location("identity", "za_mail_settings", "id", "graph_client_secret", "graph_client_secret_dek", "single", IDENTITY_FIELD),
)


def shape(secret: str | None, dek: str | None) -> str:
    if not secret:
        return "empty"
    if not dek:
        return "single"
    return provider_of(dek)


def at_target(loc: Location, secret: str | None, dek: str | None, target: str) -> bool:
    s = shape(secret, dek)
    if s == "empty":
        return True
    if target == ENV_PROVIDER:
        if loc.env_form == "single":
            return s == "single"
        # A credential row still in the 3.0 single-key format was always valid
        # under env and is converted on its next write; leave it as it is.
        return s in ("single", ENV_PROVIDER)
    return s == target


@dataclass(frozen=True)
class Crypto:
    """Everything the rules need done for them.

    encrypt/decrypt are libs.dbcore's AES-256-GCM (text, key) functions; env_key
    is the .env-derived key; rewrap(wrapped_dek, provider) asks the running vault
    to re-wrap a DEK without ever handing the DEK out; check(ciphertext,
    wrapped_dek) asks it whether an envelope opens (False: it does not; raising:
    the vault is sealed or unreachable); new_dek() is os.urandom(32).
    """

    encrypt: Callable[[str, bytes], str]
    decrypt: Callable[[str, bytes], str]
    env_key: bytes
    rewrap: Callable[[str, str], str]
    check: Callable[[str, str, str | None], bool]
    new_dek: Callable[[], bytes]


def _env_wrap(dek: bytes, c: Crypto) -> str:
    return c.encrypt(base64.b64encode(dek).decode("ascii"), c.env_key)


def _env_unwrap(wrapped: str, c: Crypto) -> bytes:
    return base64.b64decode(c.decrypt(wrapped, c.env_key))


def convert(loc: Location, secret: str, dek: str | None, target: str, c: Crypto) -> tuple[str, str | None]:
    """New (secret, dek) for a row that is not at the target. The plaintext is the same."""
    s = shape(secret, dek)
    if s == "empty" or at_target(loc, secret, dek, target):
        return secret, dek
    if target != ENV_PROVIDER:
        if s == "single":
            # Give it an envelope: a fresh DEK, wrapped by the target. The DEK is
            # wrapped under the env key here only so that it can be handed to the
            # vault for re-wrapping; it is never sent bare.
            new = c.new_dek()
            sealed = c.encrypt(c.decrypt(secret, c.env_key), data_key(new, loc.purpose))
            return sealed, c.rewrap(_env_wrap(new, c), target)
        return secret, c.rewrap(dek, target)
    # target is env
    env_wrapped = dek if s == ENV_PROVIDER else c.rewrap(dek, ENV_PROVIDER)
    if loc.env_form == "envelope":
        return secret, env_wrapped
    plaintext = c.decrypt(secret, data_key(_env_unwrap(env_wrapped, c), loc.purpose))
    return c.encrypt(plaintext, c.env_key), None


def opens(loc: Location, secret: str | None, dek: str | None, c: Crypto) -> bool:
    """Whether a stored secret can be read right now."""
    s = shape(secret, dek)
    if s == "empty":
        return True
    if s == "single":
        try:
            c.decrypt(secret, c.env_key)
            return True
        except Exception:  # noqa: BLE001  (a wrong key raises InvalidTag, bad text ValueError)
            return False
    # "The vault could not be asked" (sealed, unreachable) is not "this secret is
    # damaged": check() raises for the first and answers False only for the second,
    # so a sealed vault stops the job with its real reason instead of a list of
    # rows that look broken and are not.
    return bool(c.check(secret, dek, loc.purpose))
