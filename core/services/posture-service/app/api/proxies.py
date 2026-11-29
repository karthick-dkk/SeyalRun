"""Package proxies (patching redesign): CRUD under /posture/patch-proxies.

Admin only (also to read: a proxy names a vault credential and the networks it
reaches), every change audited critically first, like the mirrors in patching.py.
The proxy's login is a vault credential referenced by id; its password never
passes through posture-service.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import clients, credgate, proxy_core
from ..config import get_settings
from ..database import get_session
from ..deps import Caller, require_fleet_admin
from ..models import PatchProxy, PatchRepo, PatchRollout
from ..rollout_engine import LIVE_ROLLOUT
from .patching import _audit_critical, _bad, _commit_unique, _editors, _get, _iso

router = APIRouter(prefix="/posture", tags=["posture-patching"])


class ProxyIn(BaseModel):
    name: str = Field(max_length=40)
    url: str = Field(max_length=300)
    families: list[str] = Field(default_factory=lambda: list(proxy_core.FAMILIES), max_length=3)
    no_proxy: list[str] = Field(default_factory=list, max_length=proxy_core.MAX_NO_PROXY)
    credential_id: str | None = Field(default=None, max_length=36)
    mode: str = Field(default="keep", max_length=16)
    group_ids: list[str] = Field(default_factory=list, max_length=proxy_core.MAX_GROUPS)
    tag_selectors: list[str] = Field(default_factory=list, max_length=proxy_core.MAX_SELECTORS)
    enabled: bool = True


async def _credential(cred_id: str) -> dict:
    """Metadata only (inventory never sends the secret on this path)."""
    s = get_settings()
    return await clients._call("GET", s.inventory_service_url, "inventory-service", f"/api/v1/internal/credentials/{cred_id}")


async def _check(payload: ProxyIn) -> dict:
    try:
        d = proxy_core.validate(payload.model_dump())
    except proxy_core.ProxyError as exc:
        raise _bad(str(exc)) from exc
    if d["credential_id"]:
        try:
            cred = await _credential(d["credential_id"])
        except clients.UpstreamError as exc:
            if exc.status == 404:
                raise _bad("credential_id: no such credential in the vault") from exc
            raise _bad(exc.detail, 502) from exc
        # Only a username and password can go into a package manager's proxy setting.
        if cred.get("secret_type") != "password" or not cred.get("username"):
            raise _bad("credential_id must be a username/password credential")
    return d


async def _names(cred_ids: set[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for cid in sorted(cred_ids):
        try:
            out[cid] = (await _credential(cid)).get("name") or ""
        except clients.UpstreamError:
            out[cid] = ""       # a list must not fail because one credential is gone
    return out


async def _outputs(session: AsyncSession, caller: Caller, rows: list[PatchProxy]) -> list[dict]:
    repos = (await session.execute(select(PatchRepo.slug, PatchRepo.proxy_id).where(PatchRepo.proxy_id.is_not(None))
                                   .order_by(PatchRepo.slug))).all()
    names = await _names({r.credential_id for r in rows if r.credential_id})
    try:
        chosen, _ = await proxy_core.defaults(session)
        visible = await clients.visible_host_ids(caller)
        counts: dict[str, int] | None = {}
        for hid, p in chosen.items():
            if visible is None or hid in visible:
                counts[p["id"]] = counts.get(p["id"], 0) + 1
    except HTTPException:
        counts = None       # inventory down: say "unknown", not 0
    return [{"id": r.id, "name": r.name, "url": r.url, "families": list(r.families or []), "no_proxy": list(r.no_proxy or []),
             "credential_id": r.credential_id, "credential_name": names.get(r.credential_id, "") if r.credential_id else "",
             "mode": r.mode, "group_ids": list(r.group_ids or []), "tag_selectors": list(r.tag_selectors or []),
             "enabled": bool(r.enabled), "hosts": None if counts is None else counts.get(r.id, 0),
             "mirrors": [slug for slug, pid in repos if pid == r.id], "updated_at": _iso(r.updated_at)} for r in rows]


def _audit_details(d: dict) -> dict:
    return {k: d[k] for k in ("name", "url", "families", "no_proxy", "credential_id", "mode", "group_ids", "tag_selectors", "enabled")}


@router.get("/patch-proxies")
async def list_proxies(caller: Caller = Depends(require_fleet_admin), session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(select(PatchProxy).order_by(PatchProxy.name))).scalars().all()
    return await _outputs(session, caller, list(rows))


@router.post("/patch-proxies", status_code=201)
async def create_proxy(payload: ProxyIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                       session: AsyncSession = Depends(get_session)):
    d = await _check(payload)
    if d["credential_id"]:
        await credgate.require_use(caller, request, d["credential_id"])
    row = PatchProxy(id=str(uuid.uuid4()), **d, editor_ids=[caller.user_id])
    await _audit_critical(request, caller, "posture.patch_proxy.create", "patch_proxy", row.id, _audit_details(d))
    session.add(row)
    await _commit_unique(session, "a proxy with this name")
    return (await _outputs(session, caller, [row]))[0]


@router.put("/patch-proxies/{proxy_id}")
async def update_proxy(proxy_id: str, payload: ProxyIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                       session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchProxy, proxy_id, "proxy")
    d = await _check(payload)
    # Any edit of a proxy with a login: changing its groups or tags moves the login
    # onto other hosts, so keeping someone else's binding is checked as well.
    if d["credential_id"]:
        await credgate.require_use(caller, request, d["credential_id"])
    await _audit_critical(request, caller, "posture.patch_proxy.update", "patch_proxy", row.id, _audit_details(d))
    for k, v in d.items():
        setattr(row, k, v)
    row.editor_ids = _editors(row.editor_ids, caller.user_id)
    await _commit_unique(session, "a proxy with this name")
    return (await _outputs(session, caller, [row]))[0]


async def _in_use(session: AsyncSession, proxy_id: str) -> str:
    slugs = (await session.execute(select(PatchRepo.slug).where(PatchRepo.proxy_id == proxy_id)
                                   .order_by(PatchRepo.slug))).scalars().all()
    if slugs:
        return f"mirror {slugs[0]!r} is reached through this proxy"
    live = (await session.execute(select(PatchRollout).where(PatchRollout.status.in_(LIVE_ROLLOUT))
                                  .order_by(PatchRollout.created_at))).scalars().all()
    for r in live:
        plan = r.plan or {}
        if (plan.get("config") or {}).get("proxy") == proxy_id or any(
                (h.get("proxy") or {}).get("id") == proxy_id for h in plan.get("hosts") or []):
            return f"rollout {r.name!r} uses this proxy"
    return ""


@router.delete("/patch-proxies/{proxy_id}", status_code=204)
async def delete_proxy(proxy_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                       session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchProxy, proxy_id, "proxy")
    why = await _in_use(session, proxy_id)
    if why:
        raise _bad(f"the proxy is in use: {why}", 409)
    await _audit_critical(request, caller, "posture.patch_proxy.delete", "patch_proxy", row.id, {"name": row.name})
    await session.delete(row)
    await session.commit()
    return Response(status_code=204)
