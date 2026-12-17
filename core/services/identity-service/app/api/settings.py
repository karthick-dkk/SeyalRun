"""Superadmin-editable settings (Zabbix integration URL/token).

- GET  /api/v1/settings/integration  (admin)      — redacted (token shown only as a bool)
- PUT  /api/v1/settings/integration  (superadmin)  — upsert; blank token keeps existing

The full token is only exposed to the gateway server-side via the internal endpoint
in api/internal.py (never to the browser).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import log_action
from ..database import get_session
from ..deps import require_admin, require_service_token, require_superadmin
from ..models import ZASetting

router = APIRouter(prefix="/settings", tags=["settings"], dependencies=[Depends(require_service_token)])

INTEGRATION_KEY = "integration"


class IntegrationSettingsIn(BaseModel):
    zabbix_console_url: str = ""
    zabbix_api_url: str = ""
    zabbix_api_token: str = ""  # blank = keep the existing token


async def get_integration_value(session: AsyncSession) -> dict:
    row = await session.get(ZASetting, INTEGRATION_KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def _redacted(v: dict) -> dict:
    return {
        "zabbix_console_url": v.get("zabbix_console_url", ""),
        "zabbix_api_url": v.get("zabbix_api_url", ""),
        "zabbix_api_token_configured": bool(v.get("zabbix_api_token")),
    }


@router.get("/integration", dependencies=[Depends(require_admin)])
async def get_integration(session: AsyncSession = Depends(get_session)):
    return _redacted(await get_integration_value(session))


@router.put("/integration", dependencies=[Depends(require_superadmin)])
async def put_integration(
    payload: IntegrationSettingsIn,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    current = await get_integration_value(session)
    new = {
        "zabbix_console_url": payload.zabbix_console_url.strip(),
        "zabbix_api_url": payload.zabbix_api_url.strip(),
        # blank token = keep existing (never overwrite a set token with an empty one)
        "zabbix_api_token": payload.zabbix_api_token.strip() or current.get("zabbix_api_token", ""),
    }
    # ...unless the API URL changes: the stored token belongs to the old server and is
    # never sent to a new one. A new URL needs its token in the same request (review L-5).
    if not payload.zabbix_api_token.strip() and new["zabbix_api_url"] != current.get("zabbix_api_url", ""):
        new["zabbix_api_token"] = ""
    row = await session.get(ZASetting, INTEGRATION_KEY)
    if row is None:
        session.add(ZASetting(key=INTEGRATION_KEY, value=new))
    else:
        row.value = new
    await session.commit()
    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="settings.update",
        resource_type="settings", resource_id=INTEGRATION_KEY,
        details={"zabbix_console_url": new["zabbix_console_url"], "zabbix_api_url": new["zabbix_api_url"],
                 "token_set": bool(new["zabbix_api_token"])},
        result="success",
    )
    return _redacted(new)


# ── Platform tunables + Zabbix-module trust settings (Zabbix embed feature) ──
#
# DB-backed overrides for a handful of SAFE, non-secret values — applied live
# by api-gateway's background settings cache (app/platform_settings.py), .env
# stays the fallback when no row exists yet. Real secrets (ZA_VAULT_PASSWORD,
# JWT_SECRET, SERVICE_JWT_SECRET, ZABBIX_MODULE_SECRET, DB_*, ...) are never
# accepted or returned by any endpoint in this file — changing them here would
# silently break decryption of every stored credential, so they stay .env-only.

PLATFORM_KEY = "platform"
ZABBIX_MODULE_KEY = "zabbix_module"


class PlatformSettingsIn(BaseModel):
    rate_limit_requests: int = 600
    rate_limit_window_seconds: int = 60
    session_idle_minutes: int = 30
    session_absolute_hours: int = 8
    log_level: str = "INFO"
    # PCI DSS Phase A JIT elevation window (see app/sessions.py::elevate) — how long
    # an admin/superadmin's re-proved-MFA elevation lasts before it must be renewed.
    elevated_session_minutes: int = 30
    # PCI DSS Phase B (7.2.4) — default expiry applied to an authorization when the
    # creator doesn't set one explicitly (see api/authorizations.py::_apply).
    authorization_default_ttl_days: int = 90
    # Base URL (scheme + host, no trailing slash) used to build clickable links in
    # outbound email, e.g. one-click authorization approval (see
    # api/authorizations.py::_send_approval_request_emails). Empty by default — no
    # safe default exists across deployments, and an empty value degrades
    # gracefully to a console-only instruction rather than a broken link.
    app_public_url: str = ""
    # The time zone every screen, mail and report shows times in. Times are still
    # stored in UTC; this only changes how they are shown. SeyalRun defaults to IST.
    default_timezone: str = "Asia/Kolkata"

    @field_validator("default_timezone")
    @classmethod
    def _known_zone(cls, v: str) -> str:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

        v = (v or "").strip() or "Asia/Kolkata"
        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"unknown time zone: {v}") from exc
        return v


class ZabbixModuleSettingsIn(BaseModel):
    enabled: bool = False
    trusted_ips: list[str] = []
    elevated_rate_limit: int = 5000


_PLATFORM_DEFAULTS = PlatformSettingsIn().model_dump()
_ZABBIX_MODULE_DEFAULTS = ZabbixModuleSettingsIn().model_dump()


async def _get_value(session: AsyncSession, key: str) -> dict:
    row = await session.get(ZASetting, key)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


async def _put_value(session: AsyncSession, key: str, value: dict, actor_id: str | None, actor_name: str | None) -> None:
    row = await session.get(ZASetting, key)
    if row is None:
        session.add(ZASetting(key=key, value=value))
    else:
        row.value = value
    await session.commit()
    await log_action(
        session, user_id=actor_id, username=actor_name or "", action="settings.update",
        resource_type="settings", resource_id=key, details=value,
        result="success",
    )


@router.get("/platform", dependencies=[Depends(require_admin)])
async def get_platform(session: AsyncSession = Depends(get_session)):
    return {**_PLATFORM_DEFAULTS, **(await _get_value(session, PLATFORM_KEY))}


@router.put("/platform", dependencies=[Depends(require_superadmin)])
async def put_platform(
    payload: PlatformSettingsIn,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    # Bounded so a fat-fingered value can't lock everyone (including the editor)
    # out of the API or expire every session instantly.
    new = {
        "rate_limit_requests": max(10, min(payload.rate_limit_requests, 100_000)),
        "rate_limit_window_seconds": max(1, min(payload.rate_limit_window_seconds, 3600)),
        "session_idle_minutes": max(1, min(payload.session_idle_minutes, 1440)),
        "session_absolute_hours": max(1, min(payload.session_absolute_hours, 168)),
        "elevated_session_minutes": max(5, min(payload.elevated_session_minutes, 240)),
        "authorization_default_ttl_days": max(1, min(payload.authorization_default_ttl_days, 3650)),
        "log_level": payload.log_level.upper() if payload.log_level.upper() in
            ("DEBUG", "INFO", "WARNING", "ERROR") else "INFO",
        "app_public_url": payload.app_public_url.strip(),
    }
    await _put_value(session, PLATFORM_KEY, new, actor_id, actor_name)
    return new


@router.get("/zabbix-module", dependencies=[Depends(require_admin)])
async def get_zabbix_module(session: AsyncSession = Depends(get_session)):
    return {**_ZABBIX_MODULE_DEFAULTS, **(await _get_value(session, ZABBIX_MODULE_KEY))}


@router.put("/zabbix-module", dependencies=[Depends(require_superadmin)])
async def put_zabbix_module(
    payload: ZabbixModuleSettingsIn,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    new = {
        "enabled": bool(payload.enabled),
        "trusted_ips": [ip.strip() for ip in payload.trusted_ips if ip.strip()],
        "elevated_rate_limit": max(10, min(payload.elevated_rate_limit, 1_000_000)),
    }
    await _put_value(session, ZABBIX_MODULE_KEY, new, actor_id, actor_name)
    return new


# ── MCP (AI-agent) settings ────────────────────────────────────────────────
#
# Shape, defaults and normalisation live in libs/mcpsettings (shared with the
# gateway and mcp-server). Defaults == behaviour before this setting existed, so
# no row means nothing changes on upgrade. Read by api-gateway on demand (short
# cache) via /internal/settings/mcp; mcp-server gets the switches it enforces
# from the gateway's GET /api/v1/mcp/policy.
#
# Edit tier = superadmin, like every other platform setting in this file (the
# gateway's `settings` segment is superadmin-only in libs/rbaccore). Turning MCP
# off, or narrowing the playbook list, is a platform-wide change to what every
# agent token may do.

MCP_KEY = "mcp"


class McpSettingsIn(BaseModel):
    enabled: bool = True
    allow_write_tools: bool = True
    calls_per_minute: int = 60
    # None = any enabled playbook (today's behaviour); a list = only these ids.
    agent_template_ids: list[str] | None = None


async def get_mcp_value(session: AsyncSession) -> dict:
    from libs.mcpsettings import normalize
    return normalize(await _get_value(session, MCP_KEY))


@router.get("/mcp", dependencies=[Depends(require_admin)])
async def get_mcp(session: AsyncSession = Depends(get_session)):
    return await get_mcp_value(session)


@router.put("/mcp", dependencies=[Depends(require_superadmin)])
async def put_mcp(
    payload: McpSettingsIn,
    session: AsyncSession = Depends(get_session),
    actor_id: str | None = Header(default=None, alias="X-User-Id"),
    actor_name: str | None = Header(default=None, alias="X-User-Name"),
):
    from fastapi import HTTPException
    from libs.mcpsettings import CALLS_PER_MINUTE_CHOICES, clean_template_ids

    # Refuse rather than clamp: a silently-changed rate limit is a setting the
    # admin did not choose.
    if payload.calls_per_minute not in CALLS_PER_MINUTE_CHOICES:
        raise HTTPException(
            status_code=422,
            detail=f"calls_per_minute must be one of {', '.join(map(str, CALLS_PER_MINUTE_CHOICES))}",
        )
    ids = payload.agent_template_ids
    new = {
        "enabled": bool(payload.enabled),
        "allow_write_tools": bool(payload.allow_write_tools),
        "calls_per_minute": payload.calls_per_minute,
        "agent_template_ids": None if ids is None else clean_template_ids(ids),
    }
    await _put_value(session, MCP_KEY, new, actor_id, actor_name)
    return new
