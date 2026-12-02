"""HashiCorp Vault Transit as the key provider: the master key never leaves Vault.

SeyalRun sends each per-secret DEK to Vault's Transit engine to be encrypted
("wrapped") and sends the result back to be decrypted when the secret is used.
Vault holds the key and does the cryptography; this service holds a token that
may call encrypt and decrypt on one named key, nothing more. A copy of the
SeyalRun server's disk and databases opens nothing without Vault as well, and
Vault's own audit log records every unwrap.

Unlike the sealed vault there is nothing to unseal here after a restart, which
is the reason to choose it. The cost: Vault is now needed for every secret, so
its availability is SeyalRun's availability.

Pure (httpx only, no database imports) so the unit suite runs this client itself
against a fake Vault.
"""

from __future__ import annotations

import base64
import logging
import time
from dataclasses import dataclass

import httpx

from . import KeyServiceDenied, KeyServiceUnavailable, payload_of, tag

logger = logging.getLogger(__name__)

PROVIDER = "vault_transit"
_RETRY_DELAYS = (0.2, 0.6)  # two retries after the first attempt
# After Vault has failed a full round of attempts, calls fail at once for this
# long instead of each waiting out its own timeouts. These calls are made from
# request handlers, so without it one Vault outage would stall every request to
# this service, not only the ones that need a secret.
_BREAKER_SECONDS = 5.0
_CACHE_MAX = 2048


@dataclass(frozen=True)
class TransitConfig:
    addr: str
    key: str = "seyalrun"
    mount: str = "transit"
    token: str = ""
    role_id: str = ""
    secret_id: str = ""
    namespace: str = ""
    cacert: str = ""
    timeout: float = 3.0
    # How long an unwrapped DEK may be reused from memory. Without it a 300-host
    # rollout is 300 calls to Vault, one after another. With it, revoking this
    # service's access in Vault takes up to this long to bite. 0 turns it off.
    cache_seconds: float = 60.0

    def problems(self) -> list[str]:
        out = []
        if not self.addr:
            out.append("VAULT_ADDR is not set")
        elif not self.addr.startswith(("https://", "http://")):
            out.append("VAULT_ADDR must start with https:// (or http:// for a lab)")
        if not self.token and not (self.role_id and self.secret_id):
            out.append("set VAULT_TOKEN, or VAULT_ROLE_ID and VAULT_SECRET_ID (AppRole)")
        if not self.key:
            out.append("VAULT_TRANSIT_KEY is empty")
        return out


class TransitClient:
    def __init__(self, cfg: TransitConfig, *, transport: httpx.BaseTransport | None = None,
                 sleep=time.sleep, clock=time.monotonic) -> None:
        self.cfg = cfg
        self._sleep, self._clock = sleep, clock
        self._token = cfg.token
        self._cache: dict[str, tuple[bytes, float]] = {}
        self._down_until = 0.0
        headers = {"X-Vault-Namespace": cfg.namespace} if cfg.namespace else {}
        self._http = httpx.Client(
            base_url=cfg.addr.rstrip("/"), timeout=cfg.timeout, headers=headers,
            verify=cfg.cacert or True, transport=transport,
        )

    # ── auth ─────────────────────────────────────────────────────────────────
    @property
    def _approle(self) -> bool:
        return bool(self.cfg.role_id and self.cfg.secret_id)

    def _login(self) -> None:
        resp = self._http.post("/v1/auth/approle/login",
                               json={"role_id": self.cfg.role_id, "secret_id": self.cfg.secret_id})
        if resp.status_code != 200:
            raise KeyServiceDenied(f"Vault refused the AppRole login ({resp.status_code})")
        self._token = resp.json()["auth"]["client_token"]

    # ── one call, with the retry and renewal rules ───────────────────────────
    def _post(self, path: str, body: dict) -> dict:
        """Timeouts and 5xx (a sealed or restarting Vault answers 503) are retried
        twice with a short wait. A 403 is retried once after a fresh AppRole login,
        which is what an expired token looks like; with a static token there is
        nothing to renew and it is reported as denied."""
        if self._clock() < self._down_until:
            raise KeyServiceUnavailable("Vault is unreachable (failing fast after a recent failure)")
        relogged = False
        attempt = 0
        while True:
            try:
                if not self._token and self._approle:
                    self._login()
                resp = self._http.post(path, json=body, headers={"X-Vault-Token": self._token})
            except httpx.HTTPError as exc:
                resp, err = None, exc
            if resp is not None:
                if resp.status_code == 200:
                    return resp.json()["data"]
                if resp.status_code == 403:
                    if self._approle and not relogged:
                        relogged = True
                        self._token = ""
                        continue
                    logger.error("Vault denied %s (403): token expired, revoked, or policy changed", path)
                    raise KeyServiceDenied("Vault denied the request: check the token and its policy")
                if resp.status_code < 500:
                    # 400/404: a ciphertext this key did not make, or no such key.
                    detail = "; ".join(resp.json().get("errors", [])) if resp.content else ""
                    raise ValueError(f"Vault rejected the request ({resp.status_code}): {detail[:200]}")
            if attempt >= len(_RETRY_DELAYS):
                why = f"answered {resp.status_code}" if resp is not None else f"is unreachable ({type(err).__name__})"
                logger.error("Vault %s after %d attempts", why, attempt + 1)
                self._down_until = self._clock() + _BREAKER_SECONDS
                raise KeyServiceUnavailable(f"Vault {why}")
            self._sleep(_RETRY_DELAYS[attempt])
            attempt += 1

    # ── KeyProvider operations ───────────────────────────────────────────────
    def wrap(self, dek: bytes) -> str:
        data = self._post(f"/v1/{self.cfg.mount}/encrypt/{self.cfg.key}",
                          {"plaintext": base64.b64encode(dek).decode("ascii")})
        return tag(PROVIDER, data["ciphertext"])

    def unwrap(self, wrapped: str) -> bytes:
        ciphertext = payload_of(wrapped, PROVIDER)
        now = self._clock()
        hit = self._cache.get(wrapped)
        if hit and hit[1] > now:
            return hit[0]
        data = self._post(f"/v1/{self.cfg.mount}/decrypt/{self.cfg.key}", {"ciphertext": ciphertext})
        dek = base64.b64decode(data["plaintext"])
        if self.cfg.cache_seconds > 0:
            if len(self._cache) >= _CACHE_MAX:
                self._cache = {k: v for k, v in self._cache.items() if v[1] > now}
                if len(self._cache) >= _CACHE_MAX:
                    self._cache.clear()
            self._cache[wrapped] = (dek, now + self.cfg.cache_seconds)
        return dek

    def probe(self) -> None:
        """Wrap and unwrap a throwaway key. Raises if Vault cannot serve us."""
        probe = b"\x00" * 32
        wrapped = self.wrap(probe)
        data = self._post(f"/v1/{self.cfg.mount}/decrypt/{self.cfg.key}",
                          {"ciphertext": payload_of(wrapped, PROVIDER)})
        if base64.b64decode(data["plaintext"]) != probe:
            raise KeyServiceUnavailable("Vault returned a different key than it was given")

    def forget_cached(self) -> None:
        self._cache.clear()
