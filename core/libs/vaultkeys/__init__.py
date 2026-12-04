"""The sealed vault's master key: wrapped-DEK format, key check value, seal state.

Pure (cryptography + libs.keyshares only, no database imports) so the security
unit suite exercises this module itself rather than a copy of it.

Wrapped-DEK text
    ``kp1:<provider>:<payload>`` names the provider that wrapped it, so a row says
    which key opens it and two providers can coexist while a re-wrap is under way.
    Text without the prefix is the 3.0 format and belongs to the ``env`` provider;
    ``env`` keeps writing that format, so a site that stays on ``env`` can still go
    back to 3.0.

Master key
    32 random bytes, never written anywhere. It exists as ``n`` recovery shares
    (any ``k`` rebuild it, see libs.keyshares) and, once unsealed, in this
    process's memory. A restart seals the vault again.

Key check value
    Any ``k`` well-formed shares combine to *some* 32 bytes. The key check value,
    derived from the master key with its own label, is what tells the right key
    from a wrong one before the vault changes state. It is safe to store beside
    the data: it is a one-way derivation and reveals nothing about the wrap key.
"""

from __future__ import annotations

import base64
import hmac
import os
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from libs import keyshares

PREFIX = "kp1"
ENV_PROVIDER = "env"
SEALED_PROVIDER = "sealed"
MASTER_KEY_LEN = 32
_NONCE_LEN = 12
# Shares typed so far are forgotten after this long, so a half-finished unseal
# does not leave k-1 shares sitting in memory indefinitely.
PENDING_SHARE_TTL = 15 * 60


class VaultSealed(Exception):
    """The master key is not in memory: the vault is sealed or was never initialised."""


class KeyServiceUnavailable(Exception):
    """An external key service (Vault Transit) cannot be reached or is failing.
    Like VaultSealed this is a state to report (503), not a damaged secret."""


class KeyServiceDenied(KeyServiceUnavailable):
    """The key service refused us: token expired or revoked, or its policy changed."""


class KeyCheckFailed(Exception):
    """The shares combine to a key, but not this vault's key."""


class ShareRejected(ValueError):
    """A share is mistyped, malformed, a repeat, or from a different split."""


def provider_of(wrapped: str) -> str:
    """Which provider wrapped this DEK. Unprefixed text is the 3.0 ``env`` format."""
    if wrapped.startswith(PREFIX + ":"):
        parts = wrapped.split(":", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise ValueError("malformed wrapped key")
        return parts[1]
    return ENV_PROVIDER


def tag(provider: str, payload: str) -> str:
    return f"{PREFIX}:{provider}:{payload}"


def payload_of(wrapped: str, provider: str) -> str:
    if provider_of(wrapped) != provider or not wrapped.startswith(PREFIX + ":"):
        raise ValueError(f"wrapped key does not belong to the {provider} provider")
    return wrapped.split(":", 2)[2]


def _derive(master_key: bytes, label: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=label).derive(master_key)


IDENTITY_FIELD = "identity-field"


def data_key(dek: bytes, purpose: str | None) -> bytes:
    """The key that actually encrypts a secret, given its unwrapped DEK.

    Credentials (purpose None) are encrypted with the DEK itself, as in 3.0. A
    secret sealed for another service is encrypted with a key derived from the
    DEK and a purpose label. The two cannot stand in for each other: handing a
    credential's envelope to the field API yields a key that does not open it,
    so that API cannot be used to read host passwords.
    """
    if purpose is None:
        return dek
    return _derive(dek, b"seyalrun/kp1/purpose/" + purpose.encode("ascii"))


def key_check_value(master_key: bytes) -> str:
    return _derive(master_key, b"seyalrun/kp1/sealed/kcv").hex()


def new_master_key(shares: int, threshold: int) -> tuple[list[str], str]:
    """Make a master key and return (recovery shares as text, key check value).

    The key itself is not returned and is not kept: the caller shows the shares
    once and stores only the key check value. The vault then has to be unsealed
    with those shares, which also proves they were written down correctly.
    """
    key = os.urandom(MASTER_KEY_LEN)
    parts = keyshares.split(key, shares, threshold)
    return [keyshares.encode_share(x, y, threshold) for x, y in parts], key_check_value(key)


class SealedVault:
    """Seal state for one process.

    UNINITIALISED --configure(kcv, k)--> SEALED --k right shares--> UNSEALED
    UNSEALED --seal() or restart--> SEALED. Wrong shares never change the state.
    """

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._kcv: str | None = None
        self._threshold = 0
        self._wrap_key: bytes | None = None
        self._pending: dict[int, bytes] = {}
        self._pending_since = 0.0

    # ── state ────────────────────────────────────────────────────────────────
    def configure(self, kcv: str, threshold: int) -> None:
        """Tell the vault which key it is waiting for. Seals it if the key changed."""
        if self._kcv != kcv:
            self.seal()
        self._kcv, self._threshold = kcv, threshold

    @property
    def initialised(self) -> bool:
        return self._kcv is not None

    @property
    def sealed(self) -> bool:
        return self._wrap_key is None

    @property
    def state(self) -> str:
        if not self.initialised:
            return "uninitialised"
        return "sealed" if self.sealed else "unsealed"

    def progress(self) -> tuple[int, int]:
        """(shares entered so far, shares needed)."""
        self._expire_pending()
        return len(self._pending), self._threshold

    def seal(self) -> None:
        self._wrap_key = None
        self._pending.clear()

    def forget(self) -> None:
        """Back to uninitialised: no key in memory and none expected."""
        self.seal()
        self._kcv, self._threshold = None, 0

    def _expire_pending(self) -> None:
        if self._pending and self._clock() - self._pending_since > PENDING_SHARE_TTL:
            self._pending.clear()

    # ── unseal ───────────────────────────────────────────────────────────────
    def submit_share(self, text: str) -> bool:
        """Take one recovery share. Returns True once the vault is unsealed.

        Raises ShareRejected for a share that cannot be used (the shares entered
        so far are kept), and KeyCheckFailed when ``k`` usable shares do not make
        this vault's key (the shares entered so far are dropped).
        """
        if not self.initialised:
            raise VaultSealed("the vault has not been initialised")
        if not self.sealed:
            return True
        try:
            x, y, k = keyshares.decode_share(text)
        except ValueError as exc:
            raise ShareRejected(str(exc)) from exc
        if k != self._threshold or len(y) != MASTER_KEY_LEN:
            raise ShareRejected("share is from a different vault")
        self._expire_pending()
        if x in self._pending:
            raise ShareRejected("this share was already entered")
        if not self._pending:
            self._pending_since = self._clock()
        self._pending[x] = y
        if len(self._pending) < self._threshold:
            return False
        candidate = keyshares.combine(list(self._pending.items()))
        self._pending.clear()
        if not hmac.compare_digest(key_check_value(candidate), self._kcv or ""):
            raise KeyCheckFailed("these shares do not open this vault")
        self._wrap_key = _derive(candidate, b"seyalrun/kp1/sealed/wrap")
        return True

    # ── wrap / unwrap ────────────────────────────────────────────────────────
    def _key(self) -> bytes:
        if self._wrap_key is None:
            raise VaultSealed(
                "the vault is sealed" if self.initialised else "the vault has not been initialised"
            )
        return self._wrap_key

    def wrap(self, dek: bytes) -> str:
        nonce = os.urandom(_NONCE_LEN)
        ct = AESGCM(self._key()).encrypt(nonce, dek, PREFIX.encode() + b":" + SEALED_PROVIDER.encode())
        return tag(SEALED_PROVIDER, base64.b64encode(nonce + ct).decode("ascii"))

    def unwrap(self, wrapped: str) -> bytes:
        key = self._key()
        raw = base64.b64decode(payload_of(wrapped, SEALED_PROVIDER))
        try:
            return AESGCM(key).decrypt(
                raw[:_NONCE_LEN], raw[_NONCE_LEN:], PREFIX.encode() + b":" + SEALED_PROVIDER.encode()
            )
        except InvalidTag as exc:
            raise ValueError("wrapped key does not open under this vault's master key") from exc


# ── provider selection ───────────────────────────────────────────────────────
class VaultConfigError(RuntimeError):
    """KMS_PROVIDER names a key provider this service does not have."""


def active_provider(providers: dict, name: str):
    """The provider new secrets are wrapped with.

    Fails closed. An unknown or mistyped name used to fall back to ``env``
    silently, which left a site that asked for a sealed vault running on the
    ``.env`` key without knowing it. ``env`` is used only when it is named.
    """
    if name not in providers:
        known = ", ".join(sorted(providers)) or "none loaded"
        raise VaultConfigError(
            f"KMS_PROVIDER={name!r} is not a key provider this service has "
            f"(available: {known}). Refusing to start rather than fall back to the .env key."
        )
    return providers[name]


def provider_for(providers: dict, wrapped: str):
    """The provider that wrapped this DEK, whichever provider is active now."""
    name = provider_of(wrapped)
    if name not in providers:
        raise ValueError(f"wrapped key belongs to the {name!r} provider, which is not loaded")
    return providers[name]
