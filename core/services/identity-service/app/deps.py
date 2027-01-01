from __future__ import annotations

from fastapi import Header, HTTPException, status

from libs.servicetoken import ServiceTokenError, verify
from libs.servicetoken.reader import read_audience
from libs.servicetoken.signed import public_keys, verify_signed

from .config import get_settings


async def require_service_token(x_service_token: str | None = Header(default=None)) -> None:
    """Every request must carry a short-lived service-to-service JWT minted by api-gateway."""
    settings = get_settings()
    if not x_service_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing X-Service-Token")
    try:
        verify(x_service_token, "identity-service", settings.service_jwt_secret)
    except ServiceTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"invalid service token: {exc}") from exc


# The services that talk to the Zabbix API with the token saved in the UI.
ZABBIX_SETTINGS_CALLERS = {"api-gateway", "inventory-service", "zabbix-integration-service"}


async def zabbix_settings_caller(x_caller_token: str | None = Header(default=None)) -> None:
    """The route returns the live Zabbix API token, so the shared service token is
    not enough: the caller signs with its own Ed25519 key. A user identity does not
    replace it; the browser never needs this route."""
    keys = public_keys(get_settings(), ZABBIX_SETTINGS_CALLERS)
    if not keys:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="caller keys are not configured")
    if not x_caller_token:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="missing X-Caller-Token")
    try:
        verify_signed(x_caller_token, read_audience("identity-service"), keys, ZABBIX_SETTINGS_CALLERS)
    except ServiceTokenError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"caller not accepted: {exc}") from exc


async def current_user_id(x_user_id: str | None = Header(default=None)) -> str:
    if not x_user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing X-User-Id")
    return x_user_id


async def current_user_role(x_user_role: str | None = Header(default=None)) -> str:
    return x_user_role or "user"


async def require_admin(role: str = Header(default="user", alias="X-User-Role")) -> None:
    if role not in ("admin", "superadmin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="admin role required")


async def require_superadmin(role: str = Header(default="user", alias="X-User-Role")) -> None:
    if role != "superadmin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="superadmin role required")
