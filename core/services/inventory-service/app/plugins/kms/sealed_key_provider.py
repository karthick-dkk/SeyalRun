from __future__ import annotations

from libs.pluginbase import KeyProvider
from libs.vaultkeys import SEALED_PROVIDER, SealedVault

# One vault per process: the unsealed master key lives here and nowhere else.
# inventory-service runs a single uvicorn worker, so "this process" is the service.
_VAULT = SealedVault()


def sealed_vault() -> SealedVault:
    return _VAULT


class SealedKeyProvider(KeyProvider):
    """Built-in sealed vault. The master key is rebuilt from recovery shares by
    `seyalrunctl unseal` and held in memory only; a restart seals it again.
    Wrapping or unwrapping while sealed raises libs.vaultkeys.VaultSealed."""

    name = SEALED_PROVIDER

    def wrap_dek(self, dek: bytes) -> str:
        return _VAULT.wrap(dek)

    def unwrap_dek(self, wrapped: str) -> bytes:
        return _VAULT.unwrap(wrapped)
