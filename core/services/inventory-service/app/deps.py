from __future__ import annotations

from fastapi import Header, HTTPException, status

from libs.servicetoken import ServiceTokenError, verify

from .config import get_settings


async def require_service_token(x_service_token: str | None = Header(default=None)) -> None:
    settings = get_settings()
    if not x_service_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing X-Service-Token")
    try:
        verify(x_service_token, "inventory-service", settings.service_jwt_secret)
    except ServiceTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"invalid service token: {exc}") from exc


async def service_token_claims(x_service_token: str | None = Header(default=None)) -> dict:
    """Verified claims from the caller's service token.

    Attribution written into the tamper-evident audit chain is read from here, not
    from headers: `iss` names the calling service and `sub` (when present) names
    the end user it is acting for. Both are covered by the signature, so neither
    can be forged independently of it. Reading the actor from a plain X-User-Id
    header let any service-token holder attribute a credential fetch to any user.
    """
    settings = get_settings()
    if not x_service_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing X-Service-Token")
    try:
        return verify(x_service_token, "inventory-service", settings.service_jwt_secret)
    except ServiceTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"invalid service token: {exc}") from exc


def credential_caller(*allowed: str):
    """Dependency: the X-Caller-Token signed with the calling service's OWN
    Ed25519 key (libs.servicetoken.signed). The HS256 service token above only
    proves "some SeyalRun service", and every service can mint one, so on the
    credential secret routes it is not enough on its own.

    503 when inventory has no verify keys (fail closed, never fall back to
    HS256-only); 403 when the token is missing, forged or from a service that
    may not call this route."""
    from libs.servicetoken.signed import CREDENTIAL_AUDIENCE, CREDENTIAL_SIGNERS

    allowed_set = set(allowed)

    async def dep(x_caller_token: str | None = Header(default=None)) -> dict:
        from libs.servicetoken.signed import verify_signed

        settings = get_settings()
        keys = {svc: getattr(settings, f"{prefix.lower()}_signing_pub", "")
                for svc, prefix in CREDENTIAL_SIGNERS.items() if svc in allowed_set}
        keys = {k: v for k, v in keys.items() if v}
        if not keys:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                detail="credential caller keys are not configured")
        if not x_caller_token:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="missing X-Caller-Token")
        try:
            return verify_signed(x_caller_token, CREDENTIAL_AUDIENCE, keys, allowed_set)
        except ServiceTokenError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"caller not accepted: {exc}") from exc

    return dep


def host_reader():
    """Dependency for GET /hosts and /hosts/{id}: a gateway-signed user, or
    posture-service / terminal-service proving themselves with their own key
    (they read hosts for jobs and sessions with no user in the call)."""
    from libs.servicetoken.signed import INVENTORY_HOSTS_AUDIENCE, public_keys, verify_signed

    allowed = {"posture-service", "terminal-service"}

    async def dep(x_user_id: str | None = Header(default=None),
                  x_caller_token: str | None = Header(default=None)) -> str:
        if x_user_id:
            return x_user_id
        if not x_caller_token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="a signed-in user is required")
        keys = public_keys(get_settings(), allowed)
        if not keys:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="caller keys are not configured")
        try:
            claims = verify_signed(x_caller_token, INVENTORY_HOSTS_AUDIENCE, keys, allowed)
        except ServiceTokenError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"caller not accepted: {exc}") from exc
        return f"service:{claims['iss']}"

    return dep


host_reader = host_reader()


async def service_token_issuer(x_service_token: str | None = Header(default=None)) -> str:
    """Which service made this call, from the token's verified `iss`."""
    claims = await service_token_claims(x_service_token)
    return str(claims.get("iss", "unknown"))


async def current_user_id(x_user_id: str | None = Header(default=None)) -> str:
    if not x_user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing X-User-Id")
    return x_user_id


async def require_admin(role: str = Header(default="user", alias="X-User-Role")) -> None:
    if role not in ("admin", "superadmin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="admin role required")
