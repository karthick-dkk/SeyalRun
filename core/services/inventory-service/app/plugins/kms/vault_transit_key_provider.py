from __future__ import annotations

import time

from libs.pluginbase import KeyProvider
from libs.vaultkeys import KeyServiceUnavailable, VaultConfigError
from libs.vaultkeys.transit import PROVIDER, TransitClient, TransitConfig

from ...config import get_settings

_PROBE_TTL = 10.0


class VaultTransitKeyProvider(KeyProvider):
    """HashiCorp Vault Transit: Vault holds the master key and wraps each DEK.
    Nothing to unseal after a restart; Vault must be reachable to read any secret.
    See libs/vaultkeys/transit.py."""

    name = PROVIDER

    def __init__(self) -> None:
        # Built on first use: this plugin is discovered on every install, and
        # only a site that chose it has Vault settings to build a client from.
        self._client: TransitClient | None = None
        self._probe_at = 0.0
        self._probe_ok = False

    def _config(self) -> TransitConfig:
        s = get_settings()
        return TransitConfig(
            addr=s.vault_addr, key=s.vault_transit_key, mount=s.vault_transit_mount, token=s.vault_token,
            role_id=s.vault_role_id, secret_id=s.vault_secret_id, namespace=s.vault_namespace,
            cacert=s.vault_cacert, cache_seconds=s.vault_transit_cache_seconds,
        )

    def validate(self) -> None:
        """Called at start-up when this is the active provider. Settings only: a
        Vault that is down must not stop the service from starting, it must be
        reported as unavailable while the service waits for it."""
        problems = self._config().problems()
        if problems:
            raise VaultConfigError("KMS_PROVIDER=vault_transit but " + "; ".join(problems))

    def client(self) -> TransitClient:
        if self._client is None:
            self.validate()
            self._client = TransitClient(self._config())
        return self._client

    def wrap_dek(self, dek: bytes) -> str:
        return self.client().wrap(dek)

    def unwrap_dek(self, wrapped: str) -> bytes:
        return self.client().unwrap(wrapped)

    def state(self) -> str:
        """"unsealed" when Vault serves us, "unavailable" when it does not.
        Probed at most every few seconds: sign-in asks this on every attempt."""
        now = time.monotonic()
        if now - self._probe_at > _PROBE_TTL:
            try:
                self.client().probe()
                self._probe_ok = True
            except (KeyServiceUnavailable, ValueError):
                self._probe_ok = False
            self._probe_at = now
        return "unsealed" if self._probe_ok else "unavailable"
