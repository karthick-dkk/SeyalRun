from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from libs.apiscopes import SCOPE_CATALOG, validate_agent_scopes

from ..audit import log_action
from ..config import get_settings
from ..database import get_session
from ..deps import current_user_id, require_service_token
from ..models import ZAApiToken
from ..schemas import ApiTokenCreate, ApiTokenCreated, ApiTokenOut
from ..security import generate_pat, hash_pat, pat_prefix

router = APIRouter(prefix="/api-tokens", tags=["api-tokens"], dependencies=[Depends(require_service_token)])


@router.get("", response_model=list[ApiTokenOut])
async def list_tokens(
    session: AsyncSession = Depends(get_session),
    user_id: str = Depends(current_user_id),
):
    result = await session.execute(select(ZAApiToken).where(ZAApiToken.user_id == user_id))
    return result.scalars().all()


@router.get("/scopes", dependencies=[Depends(current_user_id)])
async def list_grantable_scopes():
    """The scopes an admin may put on a token — for the issuance UI. Reads are the
    baseline; actions (automation:run, inventory:write, sessions:open,
    notifications:ack) are opt-in. credentials:* and admin:* are intentionally
    absent — no token can read a secret or administer identity/access."""
    return {"catalog": SCOPE_CATALOG}


@router.post("", response_model=ApiTokenCreated, status_code=status.HTTP_201_CREATED)
async def create_token(
    payload: ApiTokenCreate,
    session: AsyncSession = Depends(get_session),
    user_id: str = Depends(current_user_id),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    # Only the fine-grained agent scopes may be granted. credentials:* / admin:* are
    # rejected here — even though the gateway would also deny them, failing at
    # issuance is clearer than minting a token that silently can't do what its
    # scopes claim. The legacy coarse read/write are refused as well (F-1).
    if not payload.scopes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="a token needs at least one scope — pick from the agent scope catalog (GET /api-tokens/scopes)",
        )
    bad = validate_agent_scopes(payload.scopes)
    if bad:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"scopes not grantable to a token: {sorted(bad)} — pick from the agent scope catalog (GET /api-tokens/scopes)",
        )
    # A token does not live for ever (review L-2): no expiry given means the maximum,
    # and a later one is refused.
    expires_at = payload.expires_at
    max_days = get_settings().pat_max_lifetime_days
    if max_days > 0:
        latest = datetime.now(timezone.utc) + timedelta(days=max_days)
        if expires_at is None:
            expires_at = latest
        elif (expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)) > latest:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"a token may live at most {max_days} days — pick an earlier expires_at, or leave it out for the maximum",
            )
    raw_token = generate_pat()
    token = ZAApiToken(
        user_id=user_id,
        name=payload.name,
        token_hash=hash_pat(raw_token),
        token_prefix=pat_prefix(raw_token),
        scopes=payload.scopes,
        expires_at=expires_at,
    )
    session.add(token)
    await session.commit()
    await session.refresh(token)

    await log_action(
        session, user_id=user_id, username=actor_name or "", action="api_token.create",
        resource_type="api_token", resource_id=token.id, details={"name": token.name, "scopes": token.scopes},
        result="success",
    )

    return ApiTokenCreated(
        id=token.id,
        name=token.name,
        token_prefix=token.token_prefix,
        scopes=token.scopes,
        expires_at=token.expires_at,
        last_used_at=token.last_used_at,
        created_at=token.created_at,
        revoked_at=token.revoked_at,
        token=raw_token,
    )


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_token(
    token_id: str,
    session: AsyncSession = Depends(get_session),
    user_id: str = Depends(current_user_id),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    result = await session.execute(select(ZAApiToken).where(ZAApiToken.id == token_id, ZAApiToken.user_id == user_id))
    token = result.scalar_one_or_none()
    if token is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="token not found")

    token.revoked_at = datetime.now(timezone.utc)
    await session.commit()

    await log_action(
        session, user_id=user_id, username=actor_name or "", action="api_token.revoke",
        resource_type="api_token", resource_id=token_id,
        result="success",
    )
