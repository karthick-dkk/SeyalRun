"""Module switches: which parts of SeyalRun this site has switched off.

The definition of each module (what it is, which API paths it owns) lives in
libs/modules, shared by every service. This file is the only writer of the
state: a super admin switches a module, gives a reason, confirms with their own
password, and the change is written to the audit chain before it takes effect.

Nothing here installs or removes code. A switch is a configuration decision; the
data of a module that is off stays where it is.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from libs import modules

from ..audit import log_action
from ..database import get_session
from ..deps import require_service_token, require_superadmin
from ..models import ZASetting, ZAUser
from ..security import verify_password

router = APIRouter(prefix="/integrations/modules", tags=["modules"], dependencies=[Depends(require_service_token)])
internal_router = APIRouter(prefix="/internal", tags=["internal"], dependencies=[Depends(require_service_token)])

STATE_KEY = "modules"
REASON_MIN = 3


class ModuleSwitch(BaseModel):
    enabled: bool
    reason: str = Field(default="", max_length=500)
    password: str = Field(default="", max_length=1024)


async def load_state(session: AsyncSession) -> dict:
    row = await session.get(ZASetting, STATE_KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


async def save_state(session: AsyncSession, value: dict) -> None:
    row = await session.get(ZASetting, STATE_KEY)
    if row is None:
        session.add(ZASetting(key=STATE_KEY, value=value))
    else:
        row.value = dict(value)  # reassign: SQLAlchemy does not see in-place JSON edits


async def module_enabled(session: AsyncSession, key: str) -> bool:
    return modules.is_enabled(await load_state(session), key)


def switch_refusal(key: str, reason: str) -> tuple[int, str] | None:
    """(status, detail) when a switch request cannot be accepted. Pure."""
    if key not in modules.BY_KEY:
        return (status.HTTP_404_NOT_FOUND, f"unknown module: {key}")
    if len(reason.strip()) < REASON_MIN:
        return (status.HTTP_422_UNPROCESSABLE_ENTITY, "A reason is required.")
    return None


@router.get("", dependencies=[Depends(require_superadmin)])
async def list_modules(session: AsyncSession = Depends(get_session)):
    return {"modules": modules.describe(await load_state(session))}


@router.put("/{key}", dependencies=[Depends(require_superadmin)])
async def switch_module(
    key: str,
    payload: ModuleSwitch,
    request: Request,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    refusal = switch_refusal(key, payload.reason)
    if refusal is not None:
        raise HTTPException(status_code=refusal[0], detail=refusal[1])
    actor = (await session.execute(select(ZAUser).where(ZAUser.id == (actor_id or "")))).scalar_one_or_none()
    if actor is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="not authenticated")
    # The person at the keyboard confirms it is them. An account with no local
    # password (single sign-on) has nothing to type here; its session and the
    # super admin role are then the whole authority, as for every other setting.
    if actor.password_hash and not verify_password(payload.password, actor.password_hash):
        await log_action(session, user_id=actor.id, username=actor.username,
                         action="module.disable" if not payload.enabled else "module.enable",
                         resource_type="module", resource_id=key, details={"reason": "wrong password"},
                         ip_address=request.headers.get("X-Real-IP", ""), result="failure")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Password is not correct.")

    state = await load_state(session)
    was_enabled = modules.is_enabled(state, key)
    at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    new_state = modules.set_enabled(state, key, payload.enabled, by=actor_name or actor.username, at=at,
                                    reason=payload.reason.strip())
    await save_state(session, new_state)
    # log_action commits: the state change and its audit entry land together, and a
    # failed audit write leaves the switch where it was.
    await log_action(session, user_id=actor.id, username=actor.username,
                     action="module.enable" if payload.enabled else "module.disable",
                     resource_type="module", resource_id=key,
                     details={"reason": payload.reason.strip(), "was_enabled": was_enabled,
                              "label": modules.BY_KEY[key].label},
                     ip_address=request.headers.get("X-Real-IP", ""), result="success")
    await session.commit()
    return {"modules": modules.describe(new_state)}


@internal_router.get("/modules")
async def internal_modules(session: AsyncSession = Depends(get_session)):
    """For the other services: only which keys are off."""
    return {"disabled": sorted(modules.disabled_keys(await load_state(session)))}
