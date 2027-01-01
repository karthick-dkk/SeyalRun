"""Integration registry state: which discovered plugins are switched off, and the
connection config for the integrations that have one.

Plugins are NOT installed here. They ship inside the image and are discovered at
startup (libs/pluginbase) — this endpoint only records an admin's decision to
stop using one, which is a configuration change rather than a code change. That
distinction is the whole security posture: nothing in this file can add code to
a running deployment.

Two axes have no off switch at all (see libs.pluginbase.registry.AXES): turning
off the key provider or a credential kind is not a configuration change but an
outage, so ``disable`` refuses them rather than offering a switch that bricks the
vault.

No integration config holds a secret. The Galaxy API key was one until 4.2.2, but
nothing ever used it; it is dropped on write, never returned, and migration 029
deletes the stored value.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from libs.pluginbase import AXES

from ..audit import log_action
from ..database import get_session
from ..deps import require_admin, require_service_token, require_superadmin
from ..models import ZASetting

router = APIRouter(prefix="/integrations", tags=["integrations"], dependencies=[Depends(require_service_token)])
internal_router = APIRouter(prefix="/internal", tags=["internal"], dependencies=[Depends(require_service_token)])

STATE_KEY = "integrations"

# config blocks this API accepts, and fields an older client may still send that
# must be neither stored nor returned
_CONFIG_KINDS: dict[str, tuple[str, ...]] = {
    "galaxy": ("api_key",),
}


def toggle_refusal(axis: str) -> tuple[int, str] | None:
    """(status, detail) if this axis may not be toggled, else None.

    Pure, so the rule that protects the vault is testable without a database or a
    running service — see core/tests/test_integration_registry.py.
    """
    meta = AXES.get(axis)
    if meta is None:
        return (status.HTTP_404_NOT_FOUND, f"unknown plugin axis: {axis}")
    _label, togglable, locked_reason = meta
    if not togglable:
        return (status.HTTP_409_CONFLICT, locked_reason)
    return None


def apply_toggle(disabled: dict, axis: str, name: str, enabled: bool) -> dict:
    """The new disabled-map after this toggle. Pure and idempotent: enabling twice
    leaves one absence, disabling twice leaves one entry, not two."""
    out = {k: list(v) for k, v in (disabled or {}).items()}
    current = list(out.get(axis, []))
    if enabled:
        current = [n for n in current if n != name]
    elif name not in current:
        current.append(name)
    out[axis] = sorted(current)
    return out


class PluginToggle(BaseModel):
    enabled: bool


class ConfigIn(BaseModel):
    values: dict = {}


async def get_integration_state(session: AsyncSession) -> dict:
    """Public reader for other modules in this service (auth.py's IdP gate)."""
    return await _load(session)


async def _load(session: AsyncSession) -> dict:
    row = await session.get(ZASetting, STATE_KEY)
    value = dict(row.value) if row and isinstance(row.value, dict) else {}
    value.setdefault("disabled", {})
    value.setdefault("config", {})
    return value


async def _save(session: AsyncSession, value: dict) -> None:
    row = await session.get(ZASetting, STATE_KEY)
    if row is None:
        session.add(ZASetting(key=STATE_KEY, value=value))
    else:
        # Reassign rather than mutate: SQLAlchemy does not see in-place edits of a
        # JSON column, so an in-place update would commit nothing.
        row.value = dict(value)
    await session.commit()


def _clean(config: dict) -> dict:
    """The config without its retired fields."""
    return {kind: {k: v for k, v in (values or {}).items() if k not in _CONFIG_KINDS.get(kind, ())}
            for kind, values in (config or {}).items()}


@router.get("/state", dependencies=[Depends(require_admin)])
async def get_state(session: AsyncSession = Depends(get_session)):
    """Admin view: what's switched off, and the integration config."""
    value = await _load(session)
    return {"disabled": value["disabled"], "config": _clean(value["config"])}


@router.put("/plugins/{axis}/{name}", dependencies=[Depends(require_superadmin)])
async def toggle_plugin(
    axis: str,
    name: str,
    payload: PluginToggle,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    refusal = toggle_refusal(axis)
    if refusal is not None:
        raise HTTPException(status_code=refusal[0], detail=refusal[1])

    value = await _load(session)
    value["disabled"] = apply_toggle(value["disabled"], axis, name, payload.enabled)
    await _save(session, value)

    await log_action(
        session, user_id=actor_id, username=actor_name or "",
        action="integration.plugin_enabled" if payload.enabled else "integration.plugin_disabled",
        resource_type="plugin", resource_id=f"{axis}/{name}",
        details={"axis": axis, "plugin": name, "enabled": payload.enabled},
        result="success",
    )
    return {"disabled": value["disabled"]}


@router.put("/config/{kind}", dependencies=[Depends(require_superadmin)])
async def put_config(
    kind: str,
    payload: ConfigIn,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    if kind not in _CONFIG_KINDS:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"unknown integration: {kind}")
    value = await _load(session)
    config = dict(value["config"])
    incoming = {k: (v.strip() if isinstance(v, str) else v) for k, v in (payload.values or {}).items()}
    config[kind] = incoming
    config = _clean(config)
    value["config"] = config
    await _save(session, value)

    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="integration.config_update",
        resource_type="integration", resource_id=kind,
        details={"integration": kind, "fields": sorted(config[kind])},
        result="success",
    )
    return config[kind]


@internal_router.get("/integration-state")
async def internal_integration_state(session: AsyncSession = Depends(get_session)):
    """Service-to-service view: what is switched off, and the integration config.
    Every service polls this with the shared service token, so never add a secret
    here: all of them could read it.
    Never reachable from the browser: api-gateway does not route /internal.
    """
    value = await _load(session)
    # Module switches ride along: every service already polls this endpoint, so
    # none of them needs a second poller to learn that its module is off.
    from libs import modules as _modules

    from .modules import load_state as _module_state

    return {"disabled": value["disabled"], "config": _clean(value["config"]),
            "modules_disabled": sorted(_modules.disabled_keys(await _module_state(session)))}
