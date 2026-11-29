"""Using a vault credential where the caller could read it.

A package proxy login is written onto hosts (apt/dnf/zypper config, root-only), so
pointing a credentialed proxy at hosts — creating or editing the proxy, a mirror
reached through it, or a rollout that overrides the proxy — is as good as revealing
the credential to whoever can reach those hosts. Each of those therefore requires
what inventory's /credentials/{id}/reveal requires: an authorization covering
reveal on that credential, or an admin's active JIT elevation (X-Elevated-Until is
set by api-gateway from server-side state, never by the client).
"""

from __future__ import annotations

from fastapi import HTTPException, Request
from libs.elevation import elevation_active

from . import clients
from .config import get_settings
from .deps import Caller


async def reveal_authorized(cred_id: str, user_id: str) -> bool:
    s = get_settings()
    r = await clients._call("GET", s.inventory_service_url, "inventory-service",
                            f"/api/v1/internal/credentials/{cred_id}/reveal-authorized", params={"user_id": user_id})
    return r.get("authorized") is True


async def require_use(caller: Caller, request: Request, cred_id: str) -> None:
    if caller.is_admin and elevation_active(request.headers.get("X-Elevated-Until", "")):
        return
    try:
        ok = await reveal_authorized(cred_id, caller.user_id)
    except clients.UpstreamError as exc:
        if exc.status == 404:
            raise HTTPException(status_code=400, detail="the proxy's login credential is not in the vault") from exc
        raise HTTPException(status_code=502, detail=exc.detail) from exc
    if not ok:
        raise HTTPException(status_code=403, detail=(
            "not authorized to use this proxy's login credential: it needs the same access as revealing it "
            "(request access in Admin → Authorizations, or elevate)"))
