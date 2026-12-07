"""Sealed-vault control: initialise, unseal, seal, status.

Two routers.

``local_router`` (/internal/vault/*) answers only a caller on this container's
loopback interface, which in practice is `seyalrunctl` running
`docker compose exec inventory-service python -m app.vaultctl ...` on the server.
There is deliberately no way to unseal through the web UI or the API gateway:
while the vault is sealed nobody can pass MFA (the MFA seeds are inside it), so
an unseal that needed a login could never be reached. Being able to run a
command on the server is the authority here, as it already is for the .env key.

``service_router`` (/api/v1/internal/vault/status) lets the other services ask
whether the vault is open, so they can say "vault sealed" instead of failing
with an opaque error.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from libs.servicetoken import ServiceTokenError, verify
from libs.vaultkeys import (
    IDENTITY_FIELD,
    SEALED_PROVIDER,
    KeyServiceUnavailable,
    KeyCheckFailed,
    ShareRejected,
    VaultSealed,
    new_master_key,
)

from ..audit import log_action
from ..config import get_settings
from ..database import get_session
from ..deps import require_service_token, service_token_issuer
from ..models import ZAVaultMeta
from ..plugins.kms.sealed_key_provider import sealed_vault

logger = logging.getLogger(__name__)

_LOOPBACK = {"127.0.0.1", "::1"}


# A request from loopback is not proof that the operator sent it: this service
# itself makes outbound requests to admin-chosen URLs (log shipping), and one
# pointed at localhost would arrive from 127.0.0.1 too. So the control routes
# also want a token that exists only in a 0600 file inside this container. The
# console tools read it; a request this service was tricked into sending cannot.
LOCAL_TOKEN_FILE = os.environ.get("VAULT_LOCAL_TOKEN_FILE", "/tmp/seyalrun-vault-local.token")
LOCAL_TOKEN_HEADER = "X-Vault-Local-Token"


def _new_local_token() -> str:
    token = secrets.token_urlsafe(32)
    try:
        os.unlink(LOCAL_TOKEN_FILE)
    except FileNotFoundError:
        pass
    # O_EXCL: never write through a file or link somebody else put there.
    fd = os.open(LOCAL_TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token)
    return token


_LOCAL_TOKEN = _new_local_token()


async def require_loopback(
    request: Request, x_vault_local_token: str | None = Header(default=None)
) -> None:
    """Loopback peer AND the local token file's contents.

    uvicorn rewrites the client address from X-Forwarded-For only when the peer
    is itself 127.0.0.1 (its default trusted-proxy list), so a caller elsewhere
    on the Docker network cannot make itself look local. 404, not 403: these
    routes do not exist as far as anything else is concerned.
    """
    host = request.client.host if request.client else ""
    if host not in _LOOPBACK or not hmac.compare_digest(x_vault_local_token or "", _LOCAL_TOKEN):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")


async def load_vault_meta(session: AsyncSession) -> ZAVaultMeta | None:
    """Read the stored key check value into the in-memory vault (idempotent)."""
    meta = await session.get(ZAVaultMeta, SEALED_PROVIDER)
    if meta is not None:
        sealed_vault().configure(meta.key_check, meta.threshold)
    else:
        sealed_vault().forget()  # the key was retired (vault_rewrap --forget-sealed-key)
    return meta


def vault_status(meta: ZAVaultMeta | None = None) -> dict:
    """State of the key provider this service wraps new secrets with."""
    provider = get_settings().kms_provider
    vault = sealed_vault()
    entered, threshold = vault.progress()
    # The sealed vault's own state, whichever provider is active. It matters when
    # it is NOT the active one: moving back to `env` needs the sealed vault open
    # so that it can hand its secrets over, and the console has to be able to see
    # and unseal it then.
    sealed = {"state": vault.state, "shares_entered": entered, "threshold": threshold}
    if meta is not None:
        sealed["shares"] = meta.shares
    if provider != SEALED_PROVIDER:
        # `env` is usable as soon as it loads. A provider that depends on an
        # outside service (Vault Transit) says whether that service answers.
        from ..vault import _key_providers

        probe = getattr(_key_providers().get(provider), "state", None)
        state = probe() if probe is not None else "unsealed"
        return {"provider": provider, "state": state, "ready": state == "unsealed", "sealed_vault": sealed}
    return {"provider": provider, "state": vault.state, "ready": not vault.sealed, **sealed, "sealed_vault": sealed}


async def _audit(action: str, result: str, details: dict | None = None) -> None:
    # Not `critical`: the audit chain lives in identity-service, and an unseal that
    # refused to work while identity was down would turn one outage into two.
    await log_action(
        user_id=None,
        username="host-console",
        action=action,
        resource_type="vault",
        resource_id=SEALED_PROVIDER,
        details=details or {},
        ip_address="127.0.0.1",
        result=result,
    )


local_router = APIRouter(prefix="/internal/vault", dependencies=[Depends(require_loopback)])
service_router = APIRouter(prefix="/internal/vault", dependencies=[Depends(require_service_token)])


class InitIn(BaseModel):
    shares: int = Field(default=5, ge=2, le=16)
    threshold: int = Field(default=3, ge=2, le=16)


class ShareIn(BaseModel):
    share: str = Field(min_length=1, max_length=400)


@local_router.get("/status")
async def local_status(session: AsyncSession = Depends(get_session)):
    meta = await load_vault_meta(session)
    # Off the event loop: for Vault Transit this may probe Vault (blocking).
    return await asyncio.to_thread(vault_status, meta)


@service_router.get("/status")
async def service_status(session: AsyncSession = Depends(get_session)):
    meta = await load_vault_meta(session)
    # Off the event loop: for Vault Transit this may probe Vault (blocking).
    return await asyncio.to_thread(vault_status, meta)


@local_router.post("/init")
async def init_vault(payload: InitIn, session: AsyncSession = Depends(get_session)):
    """Make the master key, store its check value, return the shares once.

    The key is not kept: the vault comes out of this sealed, and the operator
    unseals it with the shares just shown. That is on purpose. It proves the
    shares were written down correctly while the vault is still empty, which is
    the only moment a mistake costs nothing.
    """
    if payload.threshold > payload.shares:
        raise HTTPException(status_code=400, detail="threshold cannot be larger than the number of shares")
    if await session.get(ZAVaultMeta, SEALED_PROVIDER) is not None:
        # A second init would replace the key check value and orphan every secret
        # wrapped under the first key. Changing the key is a re-wrap, not an init.
        raise HTTPException(status_code=409, detail="the vault is already initialised")
    shares, kcv = new_master_key(payload.shares, payload.threshold)
    session.add(
        ZAVaultMeta(provider=SEALED_PROVIDER, key_check=kcv, threshold=payload.threshold, shares=payload.shares)
    )
    await session.commit()
    sealed_vault().configure(kcv, payload.threshold)
    await _audit("vault.init", "success", {"shares": payload.shares, "threshold": payload.threshold})
    return {"shares": shares, "threshold": payload.threshold, "state": sealed_vault().state}


@local_router.post("/unseal")
async def unseal(payload: ShareIn, session: AsyncSession = Depends(get_session)):
    meta = await load_vault_meta(session)
    if meta is None:
        raise HTTPException(status_code=409, detail="the vault has not been initialised")
    vault = sealed_vault()
    was_sealed = vault.sealed
    try:
        opened = vault.submit_share(payload.share)
    except ShareRejected as exc:
        await _audit("vault.unseal", "failure", {"reason": "share_rejected"})
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyCheckFailed as exc:
        await _audit("vault.unseal", "failure", {"reason": "key_check_failed"})
        raise HTTPException(status_code=403, detail="These shares do not open this vault.") from exc
    if opened and was_sealed:
        logger.warning("vault unsealed from the host console")
        await _audit("vault.unseal", "success")
    return vault_status(meta)


@local_router.post("/seal")
async def seal(session: AsyncSession = Depends(get_session)):
    meta = await load_vault_meta(session)
    was_open = not sealed_vault().sealed
    sealed_vault().seal()
    if was_open:
        logger.warning("vault sealed from the host console")
        await _audit("vault.seal", "success")
    return vault_status(meta)


# ── re-wrap support (used by app/vault_rewrap.py, same loopback rule) ────────
class RewrapIn(BaseModel):
    wrapped_dek: str = Field(min_length=1, max_length=8192)
    to: str = Field(min_length=1, max_length=40)


class CheckIn(BaseModel):
    ciphertext: str = Field(min_length=1, max_length=1_000_000)
    wrapped_dek: str = Field(min_length=1, max_length=8192)
    purpose: str | None = Field(default=None, max_length=40)


@local_router.post("/rewrap")
async def rewrap_dek(payload: RewrapIn):
    """Unwrap a DEK with the provider that wrapped it and wrap it with another.
    The DEK itself never leaves this process."""
    from libs.vaultkeys import provider_for

    from ..vault import _key_providers

    providers = _key_providers()
    if payload.to not in providers:
        raise HTTPException(status_code=400, detail=f"no key provider named {payload.to!r}")
    try:
        dek = provider_for(providers, payload.wrapped_dek).unwrap_dek(payload.wrapped_dek)
    except (VaultSealed, KeyServiceUnavailable):
        raise  # "cannot ask the key holder right now", not "this key is wrong"
    except Exception as exc:  # noqa: BLE001  (InvalidTag, ValueError: wrong key or bad text)
        raise HTTPException(status_code=422, detail="wrapped key does not open") from exc
    return {"wrapped_dek": providers[payload.to].wrap_dek(dek)}


@local_router.post("/check")
async def check_envelope(payload: CheckIn):
    """Whether an envelope opens. Answers yes or no, never the plaintext."""
    from ..vault import VaultDecryptError, decrypt_envelope

    try:
        decrypt_envelope(payload.ciphertext, payload.wrapped_dek, payload.purpose)
    except VaultDecryptError:
        return {"ok": False}
    return {"ok": True}


# ── secrets that live in another service's database ─────────────────────────
# identity-service keeps MFA seeds and mail credentials in its own database but
# must not hold the master key. It sends the secret here to be sealed and stores
# what comes back; to use the secret it sends that back. Only identity-service
# may call these, and they work in their own key domain (IDENTITY_FIELD, see
# libs.vaultkeys.data_key): a host credential's ciphertext and wrapped DEK sent
# to open-field do not open, so this API cannot be used to read the credential
# vault, whoever is calling.
_FIELD_CALLERS = {"identity-service"}


FIELD_AUDIENCE = "inventory-service/vault-field"


async def require_field_caller(
    issuer: str = Depends(service_token_issuer),
    x_vault_field_token: str | None = Header(default=None),
) -> str:
    """Two proofs: the usual service token, and a field token signed with
    VAULT_FIELD_SECRET, which only identity- and inventory-service hold. The
    service token alone is not enough: every service holds SERVICE_JWT_SECRET
    and could mint one claiming to be identity-service."""
    secret = get_settings().vault_field_secret
    if not secret:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="vault field API is off: VAULT_FIELD_SECRET is not set")
    if not x_vault_field_token:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="not allowed to use the vault field API")
    try:
        claims = verify(x_vault_field_token, FIELD_AUDIENCE, secret)
    except ServiceTokenError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="not allowed to use the vault field API")
    if issuer not in _FIELD_CALLERS or claims.get("iss") != issuer:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="not allowed to use the vault field API")
    return issuer


class SealIn(BaseModel):
    plaintext: str = Field(min_length=1, max_length=8192)


class OpenIn(BaseModel):
    ciphertext: str = Field(min_length=1, max_length=65536)
    wrapped_dek: str = Field(min_length=1, max_length=8192)


@service_router.post("/seal-field", dependencies=[Depends(require_field_caller)])
async def seal_field_api(payload: SealIn):
    from ..vault import encrypt_envelope

    ciphertext, wrapped_dek = encrypt_envelope(payload.plaintext, IDENTITY_FIELD)
    return {"ciphertext": ciphertext, "wrapped_dek": wrapped_dek}


@service_router.post("/open-field", dependencies=[Depends(require_field_caller)])
async def open_field_api(payload: OpenIn):
    from ..vault import VaultDecryptError, decrypt_envelope

    try:
        return {"plaintext": decrypt_envelope(payload.ciphertext, payload.wrapped_dek, IDENTITY_FIELD)}
    except VaultDecryptError as exc:
        raise HTTPException(status_code=422, detail="secret does not open under the vault key") from exc
