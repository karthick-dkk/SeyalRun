"""Credential encryption — AES-256-GCM via libs/dbcore, key derived once at import time.

PCI DSS Phase C: encrypt()/decrypt() (single KEK, no envelope) stay exactly as
they were — still used by log_backend.py for ES/S3 credentials, out of this
phase's scope. encrypt_envelope()/decrypt_envelope() are the new key-hierarchy
path, used only by credentials.py's ZACredential.secret_ciphertext (the actual
PAM vault): a random per-row DEK encrypts the secret, and the active
KeyProvider plugin (env-derived KEK by default) wraps that DEK — so a future
HSM/cloud-KMS provider is a drop-in (app/plugins/kms/<name>.py) that only ever
touches small wrapped-DEK blobs, never re-encrypts every credential in the DB.
"""

from __future__ import annotations

import os
from functools import lru_cache

from cryptography.exceptions import InvalidTag

from libs.dbcore import decrypt_secret, derive_key, encrypt_secret
from libs.pluginbase import KeyProvider, discover_plugins
from libs.vaultkeys import VaultConfigError, VaultSealed, active_provider, data_key, provider_for

from .config import get_settings


class VaultDecryptError(Exception):
    """Raised when a stored ciphertext can't be decrypted with the current key
    (typically ZA_VAULT_PASSWORD/ZA_VAULT_SALT were rotated without re-encrypting)."""


@lru_cache
def _key() -> bytes:
    settings = get_settings()
    return derive_key(settings.za_vault_password, settings.za_vault_salt)


def encrypt(plaintext: str) -> str:
    return encrypt_secret(plaintext, _key())


def decrypt(ciphertext: str) -> str:
    try:
        return decrypt_secret(ciphertext, _key())
    except (InvalidTag, ValueError) as exc:
        # Named, actionable failure instead of a bare 500 / stack trace.
        raise VaultDecryptError(
            "credential could not be decrypted — vault key mismatch. If "
            "ZA_VAULT_PASSWORD/ZA_VAULT_SALT were changed, re-encrypt existing "
            "rows with ops/rotate-vault-key.sh (using the OLD key)."
        ) from exc


_DEK_LEN = 32  # AES-256


@lru_cache
def _key_providers() -> dict[str, KeyProvider]:
    # Relative to this package, not the literal "app": the DB test suites load the
    # service under an alias, and a hard-coded name finds no providers there.
    return discover_plugins(f"{__package__}.plugins.kms", KeyProvider)


def _key_provider() -> KeyProvider:
    """The provider named by KMS_PROVIDER. Raises VaultConfigError for a name that
    is not loaded: there is no silent fallback to the .env key (see main.py, which
    calls this at import so a typo stops the service instead of degrading it)."""
    provider = active_provider(_key_providers(), get_settings().kms_provider)
    # A provider that needs settings (an address, a token) checks that it has
    # them, so "chosen but not configured" also stops start-up with its reason.
    check = getattr(provider, "validate", None)
    if check is not None:
        check()
    return provider


def encrypt_envelope(plaintext: str, purpose: str | None = None) -> tuple[str, str]:
    """Returns (ciphertext, wrapped_dek) — a fresh random DEK encrypts plaintext,
    the active KeyProvider wraps the DEK. Both must be stored together."""
    dek = os.urandom(_DEK_LEN)
    ciphertext = encrypt_secret(plaintext, data_key(dek, purpose))
    wrapped_dek = _key_provider().wrap_dek(dek)
    return ciphertext, wrapped_dek


def decrypt_envelope(ciphertext: str, wrapped_dek: str, purpose: str | None = None) -> str:
    # The wrapped DEK names the provider that wrapped it (libs.vaultkeys), so a row
    # written before a provider change still opens while the re-wrap is under way.
    # VaultSealed is deliberately not caught here: "sealed" is a state to report
    # as such (503), not a decryption failure.
    try:
        dek = provider_for(_key_providers(), wrapped_dek).unwrap_dek(wrapped_dek)
        return decrypt_secret(ciphertext, data_key(dek, purpose))
    except (InvalidTag, ValueError) as exc:
        raise VaultDecryptError(
            "credential could not be decrypted — its wrapped DEK does not open "
            "under the key provider that wrapped it (wrong vault key, or that "
            "provider is not loaded)."
        ) from exc


# ── single secret fields (log backend, and identity's MFA/mail secrets) ──────
# These were encrypted straight under the .env key. Under any other provider they
# get the same envelope as credentials, with the wrapped DEK in a `<field>_dek`
# column. Under `env` they keep the 3.0 format (no wrapped DEK), so a site that
# stays on `env` writes nothing 3.0 cannot read.
def seal_field(plaintext: str) -> tuple[str, str | None]:
    """Returns (ciphertext, wrapped_dek or None)."""
    if get_settings().kms_provider == "env":
        return encrypt(plaintext), None
    return encrypt_envelope(plaintext)


def open_field(ciphertext: str, wrapped_dek: str | None) -> str:
    if wrapped_dek:
        return decrypt_envelope(ciphertext, wrapped_dek)
    return decrypt(ciphertext)


__all__ = [
    "VaultConfigError",
    "VaultDecryptError",
    "VaultSealed",
    "decrypt",
    "decrypt_envelope",
    "encrypt",
    "encrypt_envelope",
    "open_field",
    "seal_field",
]
