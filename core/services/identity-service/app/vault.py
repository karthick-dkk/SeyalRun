"""Secrets identity-service stores: MFA (TOTP) seeds and mail credentials.

Two modes, chosen by KMS_PROVIDER (the same variable inventory-service reads).

``env`` (default)
    AES-256-GCM under the ZA_VAULT_PASSWORD/ZA_VAULT_SALT key, in this process,
    exactly as in 3.0. No wrapped DEK is stored and no other service is involved.

anything else (``sealed``, an external key service)
    The secret is sealed by inventory-service's vault: it returns a ciphertext and
    a wrapped per-field DEK, which are stored together (``<field>`` and
    ``<field>_dek``). Opening it means asking the vault again. This service never
    holds the master key, so a copy of its database plus its .env opens nothing.
    The cost is stated plainly: while the vault is sealed, no MFA code can be
    checked and no mail can be sent, so nobody can sign in.

A row says which mode wrote it (wrapped DEK present or not), so old rows keep
opening while the re-wrap job (ops/vault_rewrap.py) converts them.
"""

from __future__ import annotations

import time
from functools import lru_cache

import httpx

from libs.dbcore import decrypt_secret, derive_key, encrypt_secret
from libs.servicetoken import mint
from libs.vaultkeys import VaultSealed

from .config import get_settings


class VaultUnavailable(Exception):
    """inventory-service's vault could not be reached or refused the request."""


@lru_cache
def _key() -> bytes:
    settings = get_settings()
    return derive_key(settings.za_vault_password, settings.za_vault_salt)


def encrypt(plaintext: str) -> str:
    return encrypt_secret(plaintext, _key())


def decrypt(ciphertext: str) -> str:
    return decrypt_secret(ciphertext, _key())


def uses_central_vault() -> bool:
    return get_settings().kms_provider != "env"


FIELD_AUDIENCE = "inventory-service/vault-field"


async def _vault_call(method: str, path: str, body: dict | None = None) -> dict:
    settings = get_settings()
    token = mint("identity-service", "inventory-service", settings.service_jwt_secret)
    headers = {"X-Service-Token": token}
    if path in ("/seal-field", "/open-field"):
        # Second credential that only identity- and inventory-service hold: the
        # service token alone can be minted by any service (shared secret).
        if not settings.vault_field_secret:
            raise VaultUnavailable("VAULT_FIELD_SECRET is not set")
        headers["X-Vault-Field-Token"] = mint(
            "identity-service", FIELD_AUDIENCE, settings.vault_field_secret)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.request(
                method,
                f"{settings.inventory_service_url}/api/v1/internal/vault{path}",
                json=body,
                headers=headers,
            )
    except httpx.HTTPError as exc:
        raise VaultUnavailable("the vault service is unreachable") from exc
    if resp.status_code == 503 and resp.headers.get("X-Vault-State") == "sealed":
        raise VaultSealed("the vault is sealed")
    if resp.status_code != 200:
        raise VaultUnavailable(f"the vault service answered {resp.status_code}")
    return resp.json()


async def seal_field(plaintext: str) -> tuple[str, str | None]:
    """Returns (ciphertext, wrapped_dek or None). Store both."""
    if not uses_central_vault():
        return encrypt(plaintext), None
    out = await _vault_call("POST", "/seal-field", {"plaintext": plaintext})
    return out["ciphertext"], out["wrapped_dek"]


async def open_field(ciphertext: str, wrapped_dek: str | None) -> str:
    if not wrapped_dek:
        return decrypt(ciphertext)
    out = await _vault_call("POST", "/open-field", {"ciphertext": ciphertext, "wrapped_dek": wrapped_dek})
    return out["plaintext"]


# Sign-in asks this before it asks for a password, so a sealed vault is reported
# as such instead of as a wrong MFA code. Cached briefly: every login attempt
# would otherwise cost a call to inventory-service.
_READY_TTL = 3.0
_ready_at = 0.0


async def require_vault_open() -> None:
    """Raise VaultSealed / VaultUnavailable unless stored secrets can be read."""
    global _ready_at
    if not uses_central_vault() or time.monotonic() - _ready_at < _READY_TTL:
        return
    status = await _vault_call("GET", "/status")
    if not status.get("ready"):
        if status.get("state") == "unavailable":
            raise VaultUnavailable("the key service is unreachable")
        raise VaultSealed("the vault is sealed")
    _ready_at = time.monotonic()
