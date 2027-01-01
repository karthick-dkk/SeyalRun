from __future__ import annotations

from fastapi import Depends, Header, HTTPException, status

from libs.servicetoken import ServiceTokenError, verify
from libs.servicetoken.reader import read_audience
from libs.servicetoken.signed import public_keys, verify_signed

from .config import get_settings


def require_service_token(x_service_token: str = Header(default="")) -> None:
    settings = get_settings()
    try:
        verify(x_service_token, "recording-service", settings.service_jwt_secret)
    except (ServiceTokenError, Exception):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid service token")


def signed_caller(service: str):
    """Recordings are evidence: the shared service token is not enough to write or purge
    them. `service` signs with its own Ed25519 key; nobody else is accepted."""
    async def dep(x_caller_token: str | None = Header(default=None)) -> None:
        keys = public_keys(get_settings(), {service})
        if not keys:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="caller keys are not configured")
        if not x_caller_token:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="missing X-Caller-Token")
        try:
            verify_signed(x_caller_token, read_audience("recording-service"), keys, {service})
        except ServiceTokenError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="caller not accepted") from exc
    return dep


def current_user_id(x_user_id: str = Header(default="")) -> str:
    if not x_user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing user id")
    return x_user_id


def current_user_role(x_user_role: str = Header(default="user")) -> str:
    return x_user_role
