"""M3/M4 API: mirrors, package operations, windows, baselines, rollouts.

Reads: any caller the gateway let through for posture GET, narrowed to visible
hosts. Writes: admin only, on the REAL role. Anything that can change a host also
writes a critical audit row first, so an unrecordable change is refused.
"""

from __future__ import annotations

import asyncio
import csv
import io
import re
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from libs.adminapproval import NOT_REQUIRED
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, changes_core, clients, credgate, facts, proxy_core, rollout_core as core, rollout_engine as engine, scanning
from ..config import get_settings
from ..database import get_session
from ..deps import Caller, get_caller, require_admin, require_fleet_admin
from ..models import (
    ChangeRequest,
    PackageOp,
    PatchBaseline,
    PatchProxy,
    PatchRepo,
    PatchRollout,
    PatchWindow,
    PostureFinding,
    PostureHost,
    PostureInstalledPackage,
    PosturePendingUpdate,
    RolloutEvent,
    RolloutHost,
)
from .hosts import GroupIndex, _visible_inventory_host, window_members

router = APIRouter(prefix="/posture", tags=["posture-patching"])

_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")
_URL = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/%+$-]*)?\Z")
# The same rule automation-service applies when it writes the key to a host.
_KEY = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----[A-Za-z0-9+/=\s:.,()@<>_-]+-----END PGP PUBLIC KEY BLOCK-----\s*\Z")
_SUITE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,79}\Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}\Z")
MAX_ROLLOUT_HOSTS = 1000
# A reboot from the host page waits this long for the host to come back (as a rollout does by default).
REBOOT_WAIT_SECONDS = 900
FAMILY = {"dpkg": "deb", "rpm": "rpm"}


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).isoformat()


def _bad(detail: str, code: int = 400) -> HTTPException:
    return HTTPException(status_code=code, detail=detail)


def _editors(existing: list | None, user_id: str) -> list[str]:
    out = list(existing or [])
    return out if user_id in out else [*out, user_id]


async def _audit_critical(request: Request, caller: Caller, action: str, rtype: str, rid: str, details: dict) -> None:
    try:
        await audit.log_action(user_id=caller.user_id, username=caller.username, action=action, resource_type=rtype,
                               resource_id=rid[:36], details=details, ip_address=caller.ip[:64], result="success", critical=True)
    except audit.AuditWriteError as exc:
        raise _bad("the change could not be recorded in the audit log and was not made", 503) from exc
    request.state.audited = True


async def _commit_unique(session: AsyncSession, what: str) -> None:
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise _bad(f"{what} already exists", 409) from exc


async def _get(session: AsyncSession, model, oid: str, what: str):
    row = await session.get(model, oid)
    if row is None:
        raise _bad(f"{what} not found", 404)
    return row


# ── mirrors ──────────────────────────────────────────────────────────────────

class RepoIn(BaseModel):
    slug: str = Field(max_length=40)
    family: str = Field(pattern="^(deb|rpm|zypp)$")
    base_url: str = Field(max_length=500)
    suite: str = Field(default="", max_length=80)
    components: str = Field(default="", max_length=200)
    gpg_key: str = Field(max_length=32768)
    group_ids: list[str] = Field(default_factory=list, max_length=200)
    enabled: bool = True
    # The package proxy this mirror is reached through; None = no proxy of its own.
    proxy_id: str | None = Field(default=None, max_length=36)


def _repo_out(r: PatchRepo) -> dict:
    return {"id": r.id, "slug": r.slug, "family": r.family, "base_url": r.base_url, "suite": r.suite,
            "components": r.components, "gpg_key": r.gpg_key, "group_ids": list(r.group_ids or []),
            "enabled": bool(r.enabled), "proxy_id": r.proxy_id, "updated_at": _iso(r.updated_at)}


async def _check_repo_proxy(session: AsyncSession, p: RepoIn, caller: Caller, request: Request) -> None:
    if p.proxy_id is None:
        return
    px = await session.get(PatchProxy, p.proxy_id)
    if px is None:
        raise _bad("proxy_id: no such package proxy")
    # The mirror's files carry the proxy login onto the mirror's hosts.
    if px.credential_id:
        await credgate.require_use(caller, request, px.credential_id)


def _check_repo(p: RepoIn) -> None:
    if not _SLUG.match(p.slug):
        raise _bad("slug: lower-case letters, digits and hyphens")
    if not _URL.match(p.base_url):
        raise _bad("base_url must be a plain http(s) URL without credentials")
    if p.family == "deb":
        if not _SUITE.match(p.suite) or not all(_SUITE.match(c) for c in p.components.split()):
            raise _bad("a deb repo needs a valid suite and components")
        if not p.suite.endswith("/") and not p.components.split():
            raise _bad("a deb repo needs at least one component")
    if not _KEY.match(p.gpg_key.strip() + "\n"):
        raise _bad("an ASCII-armoured OpenPGP public key is required; unsigned mirrors are not supported")


@router.get("/patch-repos")
async def list_repos(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    return [_repo_out(r) for r in (await session.execute(select(PatchRepo).order_by(PatchRepo.slug))).scalars().all()]


@router.post("/patch-repos", status_code=201)
async def create_repo(payload: RepoIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                      session: AsyncSession = Depends(get_session)):
    _check_repo(payload)
    await _check_repo_proxy(session, payload, caller, request)
    row = PatchRepo(id=str(uuid.uuid4()), **payload.model_dump(), editor_ids=[caller.user_id])
    await _audit_critical(request, caller, "posture.patch_repo.create", "patch_repo", row.id,
                          {"slug": row.slug, "base_url": row.base_url, "group_ids": row.group_ids, "proxy_id": row.proxy_id})
    session.add(row)
    await _commit_unique(session, "a repo with this slug")
    return _repo_out(row)


@router.put("/patch-repos/{repo_id}")
async def update_repo(repo_id: str, payload: RepoIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                      session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchRepo, repo_id, "repo")
    _check_repo(payload)
    await _check_repo_proxy(session, payload, caller, request)
    await _audit_critical(request, caller, "posture.patch_repo.update", "patch_repo", row.id,
                          {"slug": payload.slug, "base_url": payload.base_url, "group_ids": payload.group_ids,
                           "proxy_id": payload.proxy_id})
    for k, v in payload.model_dump().items():
        setattr(row, k, v)
    row.editor_ids = _editors(row.editor_ids, caller.user_id)
    await _commit_unique(session, "a repo with this slug")
    return _repo_out(row)


@router.delete("/patch-repos/{repo_id}", status_code=204)
async def delete_repo(repo_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                      session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchRepo, repo_id, "repo")
    await _audit_critical(request, caller, "posture.patch_repo.delete", "patch_repo", row.id, {"slug": row.slug})
    await session.delete(row)
    await session.commit()
    return Response(status_code=204)


async def repos_for(session: AsyncSession, inv: dict, host: PostureHost | None) -> tuple[list[dict], list[str]]:
    """(repo definitions for this host, ids of everyone who edited them)."""
    fam = "deb" if host is not None and host.pkg_manager == "dpkg" else \
        ("zypp" if host is not None and host.distro_family == "suse" else "rpm")
    groups = set(inv.get("group_ids") or [])
    rows = (await session.execute(select(PatchRepo).where(PatchRepo.enabled.is_(True), PatchRepo.family == fam)
                                  .order_by(PatchRepo.slug))).scalars().all()
    hit = [r for r in rows if groups & set(r.group_ids or [])]
    # A mirror reached through a proxy carries it (url and vault credential id, never
    # the secret); automation-service writes it into that mirror's own definition.
    pids = sorted({r.proxy_id for r in hit if r.proxy_id})
    px = {p.id: p for p in (await session.execute(select(PatchProxy).where(PatchProxy.id.in_(pids)))).scalars().all()} if pids else {}
    out, editors = [], {e for r in hit for e in r.editor_ids or []}
    for r in hit:
        d = {"slug": r.slug, "family": r.family, "base_url": r.base_url, "suite": r.suite, "components": r.components,
             "gpg_key": r.gpg_key}
        via = proxy_core.repo_proxy(px.get(r.proxy_id)) if r.proxy_id else None
        if via:
            d["proxy"] = via
            editors |= set(px[r.proxy_id].editor_ids or [])
        out.append(d)
    return out, sorted(editors)


async def freeze_proxies(session: AsyncSession, cfg: dict, hosts: list[dict]) -> list[str]:
    """Freeze each planned host's effective package proxy into its plan entry (never
    the secret). Returns the ids of everyone who edited a proxy in use.

    On an install with no package proxy at all there is nothing to apply and nothing
    SeyalRun could have left on a host, so the hosts get no proxy entry and the
    engine skips the step (one SSH job less per host)."""
    if cfg["proxy"] in ("host", "none") and (await session.execute(select(PatchProxy.id).limit(1))).first() is None:
        return []
    try:
        chosen, _, editors = await proxy_core.rollout_proxies(session, cfg, [h["host_id"] for h in hosts])
    except proxy_core.ProxyError as exc:
        raise _bad(str(exc)) from exc
    for h in hosts:
        h["proxy"] = chosen[h["host_id"]]
    return editors


# ── package operations on one host ───────────────────────────────────────────

class PackageRef(BaseModel):
    name: str = Field(max_length=200)
    arch: str = Field(default="", max_length=20)
    version: str = Field(default="", max_length=200)


class PackageOpIn(BaseModel):
    op: str = Field(pattern="^(plan|refresh|install|upgrade|remove|purge|hold|unhold|pin|repo_apply|proxy_apply|proxy_remove)$")
    packages: list[PackageRef] = Field(default_factory=list, max_length=500)


def _op_out(o: PackageOp) -> dict:
    return {"id": o.id, "host_id": o.host_id, "op": o.op, "packages": (o.args or {}).get("packages") or [],
            "status": o.status, "job_run_id": o.job_run_id,
            "result": {k: v for k, v in (o.result or {}).items() if k not in ("accountable", "tries")}, "error": o.error,
            "requested_by": o.requested_by, "requested_by_name": o.requested_by_name,
            "created_at": _iso(o.created_at), "finished_at": _iso(o.finished_at)}


@router.post("/hosts/{host_id}/packages", status_code=202)
async def package_op(host_id: str, payload: PackageOpIn, request: Request, caller: Caller = Depends(require_admin),
                     session: AsyncSession = Depends(get_session)):
    inv = await _visible_inventory_host(caller, host_id)
    if clients.os_family(inv.get("os_type")) != "linux" or inv.get("enabled") is False:
        raise _bad("only enabled Linux hosts are supported")
    host = await session.get(PostureHost, host_id)
    busy = (await session.execute(select(RolloutHost.id).where(
        RolloutHost.active_host_id == host_id, RolloutHost.status == "running"))).scalar_one_or_none()
    if busy and payload.op not in ("plan", "refresh"):
        raise _bad("a patch rollout is working on this host", 409)
    full = next((h for h in await clients.inventory_hosts() if h["id"] == host_id), inv)
    repos, editors = await repos_for(session, full, host)
    args: dict = {"repos": repos} if payload.op == "repo_apply" else {
        "packages": [p.model_dump() for p in payload.packages], "repo_mode": "managed" if repos else "host"}
    if payload.op in ("proxy_apply", "proxy_remove"):
        args, editors = await _proxy_op_args(session, payload.op, host_id)
    op = PackageOp(id=str(uuid.uuid4()), host_id=host_id, op=payload.op, args=args, status="queued",
                   result={"accountable": editors},
                   requested_by=caller.user_id, requested_by_name=caller.username)
    await _audit_critical(request, caller, f"posture.package.{payload.op}", "host", host_id,
                          {"packages": [p.name for p in payload.packages][:100], "op_id": op.id})
    try:
        run = await clients.host_op_run(action="package_ops", op=op.op, args=args, host_id=host_id, token=f"op-{op.id}",
                                        requested_by=caller.user_id, approval=None, accountable=editors)
    except clients.UpstreamError as exc:
        raise _bad(exc.detail, exc.status if exc.status in (400, 409) else 502) from exc
    op.job_run_id = run["run_id"]
    op.status = "awaiting_approval" if run.get("status") == "pending_approval" else "queued"
    session.add(op)
    await session.commit()
    return _op_out(op)


async def _proxy_op_args(session: AsyncSession, op: str, host_id: str) -> tuple[dict, list[str]]:
    """From the host page: apply the host's own default proxy, or remove whatever
    proxy setting SeyalRun wrote."""
    if op == "proxy_remove":
        return {"only": "any"}, []
    proxies = await proxy_core.all_proxies(session)
    chosen, _ = await proxy_core.defaults(session, proxies)
    p = proxy_core.frozen(chosen[host_id], {"proxy_families": list(proxy_core.FAMILIES)}) if host_id in chosen else None
    if p is None:
        raise _bad("no package proxy applies to this host")
    editors = next((list(x.editor_ids or []) for x in proxies if x.id == p["id"]), [])
    return {"proxy": {k: p[k] for k in ("url", "families", "no_proxy", "credential_id", "scope")}}, editors


class RebootIn(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/hosts/{host_id}/reboot", status_code=202)
async def reboot_host(host_id: str, payload: RebootIn, request: Request, caller: Caller = Depends(require_admin),
                      session: AsyncSession = Depends(get_session)):
    """Reboot one host now. Tracked as a package operation (op "reboot") so it shows with the
    host's other operations; production hosts follow the same approval rules."""
    inv = await _visible_inventory_host(caller, host_id)
    if clients.os_family(inv.get("os_type")) != "linux" or inv.get("enabled") is False:
        raise _bad("only enabled Linux hosts are supported")
    busy = (await session.execute(select(RolloutHost.id).where(
        RolloutHost.active_host_id == host_id, RolloutHost.status == "running"))).scalar_one_or_none()
    if busy:
        raise _bad("a patch rollout is working on this host", 409)
    queued = (await session.execute(select(PackageOp.id).where(
        PackageOp.host_id == host_id, PackageOp.op == "reboot",
        PackageOp.status.in_(("queued", "running", "awaiting_approval"))))).scalar_one_or_none()
    if queued:
        raise _bad("a reboot of this host is already queued", 409)
    args = {"health_urls": [], "wait_seconds": REBOOT_WAIT_SECONDS}
    op = PackageOp(id=str(uuid.uuid4()), host_id=host_id, op="reboot", args=args, status="queued",
                   result={"accountable": [], "reason": payload.reason.strip()},
                   requested_by=caller.user_id, requested_by_name=caller.username)
    await _audit_critical(request, caller, "posture.host.reboot", "host", host_id,
                          {"op_id": op.id, "reason": payload.reason.strip()[:500]})
    try:
        run = await clients.host_op_run(action=engine.op_action(op.op), op=op.op, args=args, host_id=host_id,
                                        token=f"op-{op.id}", requested_by=caller.user_id, approval=None, accountable=[])
    except clients.UpstreamError as exc:
        raise _bad(exc.detail, exc.status if exc.status in (400, 409) else 502) from exc
    op.job_run_id = run["run_id"]
    op.status = "awaiting_approval" if run.get("status") == "pending_approval" else "queued"
    session.add(op)
    await session.commit()
    return _op_out(op)


@router.get("/package-ops")
async def list_package_ops(host_id: str | None = None, limit: int = Query(default=50, ge=1, le=200),
                           caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    allowed = await clients.visible_host_ids(caller)
    q = select(PackageOp).order_by(PackageOp.created_at.desc()).limit(limit)
    if host_id:
        q = q.where(PackageOp.host_id == host_id)
    if allowed is not None:
        q = q.where(PackageOp.host_id.in_(sorted(allowed) or [""]))
    return [_op_out(o) for o in (await session.execute(q)).scalars().all()]


# ── windows ──────────────────────────────────────────────────────────────────

class WindowIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    timezone: str = Field(default="Asia/Kolkata", max_length=64)
    days: list[int] = Field(min_length=1, max_length=7)
    start: str = Field(max_length=5)
    duration_minutes: int
    # The servers it covers (child groups included). A server is in at most one window.
    group_ids: list[str] = Field(default_factory=list, max_length=200)


def _win_dict(w: PatchWindow) -> dict:
    """What a rollout plan freezes (and the audit records) of a window."""
    return {"id": w.id, "name": w.name, "timezone": w.timezone, "days": list(w.days or []), "start": w.start,
            "duration_minutes": w.duration_minutes}


class _WinCtx:
    """Group tree and the caller's visible hosts, read once per request. ``hosts``
    None: inventory could not answer (servers is then unknown, never 0)."""

    def __init__(self, index: GroupIndex, hosts: list[dict] | None):
        self.index, self.hosts = index, hosts

    def hosts_of(self, w: PatchWindow) -> list[dict]:
        groups = self.index.descendants(w.group_ids or [])
        return [h for h in self.hosts or [] if groups & set(h.get("group_ids") or [])] if groups else []


async def _win_ctx(caller: Caller, *, soft: bool = False) -> _WinCtx:
    """``soft``: for display only, so an inventory outage does not hide the windows."""
    try:
        return _WinCtx(GroupIndex(await clients.host_groups()), await clients.visible_hosts(caller))
    except HTTPException:
        if not soft:
            raise
        return _WinCtx(GroupIndex([]), None)


def _win_state(d: dict, at: datetime | None = None) -> dict:
    at = at or datetime.now(UTC)
    end = core.window_end(d, at)
    return {"open_now": end is not None, "next_open": _iso(core.next_open(d, at)), "closes_at": _iso(end)}


def _win_out(w: PatchWindow, ctx: _WinCtx) -> dict:
    d = _win_dict(w)
    state = _win_state(d)
    return {**d, **state, "open_until": state["closes_at"], "group_ids": list(w.group_ids or []),
            "group_names": [ctx.index.names.get(g, g) for g in w.group_ids or []],
            "servers": len(ctx.hosts_of(w)) if ctx.hosts is not None else None}


def _check_win(p: WindowIn) -> dict:
    d = p.model_dump()
    d["days"] = sorted(set(d["days"]))
    d["group_ids"] = list(dict.fromkeys(g for g in d["group_ids"] if g))
    try:
        core.check_window(d)
    except core.PlanError as exc:
        raise _bad(str(exc)) from exc
    return d


# Window saves are checked against each other: one at a time (single-process service).
_WINDOW_SAVE = asyncio.Lock()


async def _exclusive(session: AsyncSession, window_id: str | None, name: str, group_ids: list[str],
                     caller: Caller) -> None:
    """409 if a server would then be in two windows. Checked on EVERY host, not only the
    ones the caller sees, and fails closed (502) when inventory cannot answer."""
    if not group_ids:
        return
    others = [w for w in (await session.execute(select(PatchWindow).order_by(PatchWindow.name))).scalars().all()
              if w.id != window_id and w.group_ids]
    if not others:
        return
    index = GroupIndex(await clients.host_groups())
    mine = index.descendants(group_ids)
    members = window_members(others, index)
    for h in sorted(await clients.inventory_hosts(), key=lambda x: x.get("name") or x["id"]):
        hg = set(h.get("group_ids") or [])
        if not hg & mine:
            continue
        other = next((w for w in others if hg & members[w.id]), None)
        if other is not None:
            # Every host is checked, but only one the caller may see is named.
            allowed = await clients.visible_host_ids(caller)
            who = f"server {h.get('name') or h['id']}" if allowed is None or h["id"] in allowed else \
                "a server outside the hosts you can see"
            raise _bad(f"{who} would be in two maintenance windows: "
                       f"{name!r} and {other.name!r}; a server belongs to at most one", 409)


@router.get("/patch-windows")
async def list_windows(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(select(PatchWindow).order_by(PatchWindow.name))).scalars().all()
    ctx = await _win_ctx(caller, soft=True)
    return [_win_out(w, ctx) for w in rows]


@router.post("/patch-windows", status_code=201)
async def create_window(payload: WindowIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    d = _check_win(payload)
    async with _WINDOW_SAVE:
        await _exclusive(session, None, d["name"], d["group_ids"], caller)
        row = PatchWindow(id=str(uuid.uuid4()), **d, editor_ids=[caller.user_id])
        await _audit_critical(request, caller, "posture.patch_window.create", "patch_window", row.id,
                              {**_win_dict(row), "group_ids": row.group_ids})
        session.add(row)
        await _commit_unique(session, "a window with this name")
    return _win_out(row, await _win_ctx(caller, soft=True))


@router.put("/patch-windows/{window_id}")
async def update_window(window_id: str, payload: WindowIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchWindow, window_id, "window")
    d = _check_win(payload)
    async with _WINDOW_SAVE:
        await _exclusive(session, row.id, d["name"], d["group_ids"], caller)
        await _audit_critical(request, caller, "posture.patch_window.update", "patch_window", row.id, d)
        for k, v in d.items():
            setattr(row, k, v)
        row.editor_ids = _editors(row.editor_ids, caller.user_id)
        await _commit_unique(session, "a window with this name")
    return _win_out(row, await _win_ctx(caller, soft=True))


@router.get("/patch-windows/{window_id}/hosts")
async def window_hosts(window_id: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    """The servers in this window that the caller may see."""
    row = await _get(session, PatchWindow, window_id, "window")
    hosts = (await _win_ctx(caller)).hosts_of(row)
    names: dict[str, str] = {}
    if hosts:
        names = {r.host_id: r.hostname for r in (await session.execute(select(PostureHost).where(
            PostureHost.host_id.in_([h["id"] for h in hosts])))).scalars().all() if r.hostname}
    out = [{"host_id": h["id"], "hostname": names.get(h["id"]) or h.get("name") or "", "ip": h.get("ip") or ""}
           for h in hosts]
    return sorted(out, key=lambda x: (x["hostname"], x["host_id"]))


@router.delete("/patch-windows/{window_id}", status_code=204)
async def delete_window(window_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchWindow, window_id, "window")
    await _audit_critical(request, caller, "posture.patch_window.delete", "patch_window", row.id, {"name": row.name})
    await session.delete(row)
    await session.commit()
    return Response(status_code=204)


# ── baselines ────────────────────────────────────────────────────────────────

class BaselineIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    group_ids: list[str] = Field(default_factory=list, max_length=200)
    config: dict = Field(default_factory=dict)


def _base_out(b: PatchBaseline) -> dict:
    return {"id": b.id, "name": b.name, "description": b.description, "group_ids": list(b.group_ids or []),
            "config": b.config, "updated_at": _iso(b.updated_at)}


def _config(raw: dict) -> dict:
    try:
        return core.normalise_config(raw)
    except core.PlanError as exc:
        raise _bad(str(exc)) from exc


@router.get("/patch-baselines")
async def list_baselines(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(select(PatchBaseline).order_by(PatchBaseline.name))).scalars().all()
    return {"items": [_base_out(b) for b in rows], "defaults": core.DEFAULTS}


@router.post("/patch-baselines", status_code=201)
async def create_baseline(payload: BaselineIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                          session: AsyncSession = Depends(get_session)):
    row = PatchBaseline(id=str(uuid.uuid4()), name=payload.name, description=payload.description,
                        group_ids=payload.group_ids, config=_config(payload.config), editor_ids=[caller.user_id])
    await _audit_critical(request, caller, "posture.patch_baseline.create", "patch_baseline", row.id,
                          {"name": row.name, "config": row.config})
    session.add(row)
    await _commit_unique(session, "a baseline with this name")
    return _base_out(row)


@router.put("/patch-baselines/{baseline_id}")
async def update_baseline(baseline_id: str, payload: BaselineIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                          session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchBaseline, baseline_id, "baseline")
    cfg = _config(payload.config)
    await _audit_critical(request, caller, "posture.patch_baseline.update", "patch_baseline", row.id,
                          {"name": payload.name, "config": cfg})
    row.name, row.description, row.group_ids, row.config = payload.name, payload.description, payload.group_ids, cfg
    row.editor_ids = _editors(row.editor_ids, caller.user_id)
    await _commit_unique(session, "a baseline with this name")
    return _base_out(row)


@router.delete("/patch-baselines/{baseline_id}", status_code=204)
async def delete_baseline(baseline_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                          session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchBaseline, baseline_id, "baseline")
    await _audit_critical(request, caller, "posture.patch_baseline.delete", "patch_baseline", row.id, {"name": row.name})
    await session.delete(row)
    await session.commit()
    return Response(status_code=204)


# ── rollouts ─────────────────────────────────────────────────────────────────

class RolloutIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    baseline_id: str | None = Field(default=None, max_length=36)
    config: dict = Field(default_factory=dict)          # overrides on top of the baseline
    host_ids: list[str] = Field(default_factory=list, max_length=MAX_ROLLOUT_HOSTS)
    group_ids: list[str] = Field(default_factory=list, max_length=200)
    # OR of selectors such as "env=prod,app=db", on effective tags (inventory decides).
    tag_selectors: list[str] = Field(default_factory=list, max_length=50)
    finding_ids: list[str] = Field(default_factory=list, max_length=5000)
    window_id: str | None = Field(default=None, max_length=36)
    # Running outside a window is a choice someone makes, never a missing field.
    ignore_window: bool = False
    # The change request this rollout carries out. A CR policy for patching on these
    # hosts can require one; the rollout then waits for the CR's approval.
    change_id: int | None = None


# Host statuses as the progress bar groups them.
_PROGRESS = {"done": "done", "running": "running", "failed": "failed", "rolled_back": "failed",
             "skipped": "skipped", "cancelled": "skipped", "pending": "pending"}


def _progress(counts: dict[str, int]) -> dict[str, int]:
    out = dict.fromkeys(("done", "running", "failed", "skipped", "pending"), 0)
    for st, n in counts.items():
        out[_PROGRESS.get(st, "pending")] += n
    return {**out, "total": sum(out.values())}


def _targets(r: PatchRollout, hosts: int) -> str:
    """A short label of what the rollout was aimed at."""
    t = r.plan.get("targets") or {}
    if t.get("findings") or (not t and r.plan["config"].get("scope") == "findings"):
        return f"From findings · {hosts} hosts"
    parts = [*(t.get("group_names") or []), *(f"tag {x}" for x in t.get("tag_selectors") or [])]
    if not parts:
        return f"{hosts} hosts"
    label = ", ".join(parts[:3]) + (f" +{len(parts) - 3}" if len(parts) > 3 else "")
    return label + (f" + {t['hosts']} hosts" if t.get("hosts") else "")


def _rollout_out(r: PatchRollout, counts: dict[str, int] | None = None, allowed: set[str] | None = None) -> dict:
    mine = [h for h in r.plan.get("hosts") or [] if allowed is None or h["host_id"] in allowed]
    return {"id": r.id, "name": r.name, "status": r.status, "status_reason": r.status_reason, "waiting": r.waiting,
            "baseline_id": r.baseline_id, "plan_hash": r.plan_hash, "current_wave": r.current_wave,
            "waves": len(r.plan.get("waves") or []), "wave_count": len(r.plan.get("waves") or []),
            "hosts": len(mine), "packages": sum(len(h["packages"]) for h in mine),
            "progress": _progress(counts or {}), "targets": _targets(r, len(mine)),
            "scope": r.plan["config"].get("scope"),
            "window": r.plan.get("window"), "soak_until": _iso(r.soak_until), "feed_version": r.feed_version,
            "created_by": r.created_by, "created_by_name": r.created_by_name, "approved_by": r.approved_by,
            "approved_by_name": r.approved_by_name, "approved_at": _iso(r.approved_at), "approval": engine.approval_note(r),
            "created_at": _iso(r.created_at), "change_id": r.plan.get("change_id"),
            "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at), "counts": counts or {}}


def _host_out(h: RolloutHost) -> dict:
    d = h.data or {}
    return {"host_id": h.host_id, "hostname": h.hostname, "wave": h.wave, "status": h.status, "step": h.step,
            "attempt": h.attempt, "error": h.error, "drained": bool(h.drained), "in_maintenance": bool(h.maintenance_id),
            "changed": bool(h.changed), "changes": d.get("changes") or [], "held": d.get("held") or [],
            "reboot": d.get("reboot"), "checks": list(h.checks or []),
            "runs": {k: v.get("run_id") for k, v in (h.runs or {}).items()},
            "started_at": _iso(h.started_at), "finished_at": _iso(h.finished_at)}


async def _hook_ref(template_id: str | None, what: str, accountable: list[str]) -> dict | None:
    if not template_id:
        return None
    try:
        t = await clients.hook_template(template_id)
    except clients.UpstreamError as exc:
        raise _bad(f"{what} template: {exc.detail}") from exc
    # A hook cannot wait for its own approval in the middle of a rollout; an admin's
    # rollout (the only kind) needs none.
    if not t["enabled"]:
        raise _bad(f"{what} template {t['name']!r} must be enabled")
    accountable += t.get("editor_ids") or []
    return {"id": t["id"], "name": t["name"], "updated_at": t["updated_at"]}


class Built:
    """A plan and what was learnt making it; create stores it, preview only shows it."""

    def __init__(self, plan: dict, accountable: list[str], skipped: list[tuple[str, str, str]], kev: set[str]):
        self.plan, self.accountable, self.skipped, self.kev = plan, accountable, skipped, kev


async def _build_plan(session: AsyncSession, payload: RolloutIn, caller: Caller) -> Built:
    """Validate the request and make the plan. Reads only: nothing is stored here."""
    accountable = [caller.user_id]
    base = None
    if payload.baseline_id:
        base = await _get(session, PatchBaseline, payload.baseline_id, "baseline")
        accountable += base.editor_ids or []
    cfg = _config({**((base.config if base else None) or {}), **payload.config})
    if payload.finding_ids and cfg["scope"] != "findings":
        cfg = _config({**cfg, "scope": "findings"})
    if cfg["scope"] == "findings" and not payload.finding_ids:
        raise _bad("scope 'findings' needs at least one finding")
    window = None
    if payload.window_id:
        win = await _get(session, PatchWindow, payload.window_id, "window")
        window = _win_dict(win)
        accountable += win.editor_ids or []
    elif not payload.ignore_window:
        raise _bad("choose a maintenance window, or set ignore_window to run as soon as it is approved")
    selectors = list(dict.fromkeys(x.strip() for x in payload.tag_selectors if x.strip()))
    if any(len(x) > 500 for x in selectors):
        raise _bad("a tag selector is too long")

    inventory = {h["id"]: h for h in await clients.visible_hosts(caller)}
    explicit = bool(payload.host_ids or payload.group_ids or selectors)
    groups = set(payload.group_ids or (base.group_ids if base and not explicit else []) or [])
    wanted = list(dict.fromkeys(payload.host_ids))
    # A group target covers its child groups too (host tree), like an access rule on it.
    members = await clients.hosts_in_groups(groups)
    wanted += [hid for hid in inventory if hid in members and hid not in wanted]
    # Tag targets: effective tags, matched by inventory (fails closed, 502).
    tagged = await clients.hosts_with_tags(selectors)
    wanted += [hid for hid in inventory if hid in tagged and hid not in wanted]
    by_host: dict[str, list[PostureFinding]] = {}
    if payload.finding_ids:
        rows = (await session.execute(select(PostureFinding).where(
            PostureFinding.id.in_(payload.finding_ids), PostureFinding.status == "open"))).scalars().all()
        for f in rows:
            by_host.setdefault(f.host_id, []).append(f)
        wanted = [h for h in wanted if h in by_host] if wanted or explicit else sorted(by_host)
    unknown = [h for h in wanted if h not in inventory]
    if unknown:
        raise _bad(f"{len(unknown)} host(s) not found", 404)
    if not wanted:
        raise _bad("no hosts selected")
    if len(wanted) > MAX_ROLLOUT_HOSTS:
        raise _bad(f"at most {MAX_ROLLOUT_HOSTS} hosts per rollout")

    clusters = set(cfg["cluster_group_ids"])
    hosts, skipped, kev = [], [], set()
    for hid in wanted:
        inv = inventory[hid]
        name = inv.get("name") or hid
        row = await session.get(PostureHost, hid)
        if clients.os_family(inv.get("os_type")) != "linux" or inv.get("enabled") is False:
            skipped.append((hid, name, "not an enabled Linux host"))
            continue
        if row is None or row.collected_at is None:
            skipped.append((hid, name, "no facts collected yet"))
            continue
        if not facts.updates_known(row.warnings):
            skipped.append((hid, name, "the last scan could not list its updates; rescan the host"))
            continue
        pend = (await session.execute(select(PosturePendingUpdate).where(PosturePendingUpdate.host_id == hid))).scalars().all()
        inst = (await session.execute(select(PostureInstalledPackage).where(PostureInstalledPackage.host_id == hid))).scalars().all()
        if payload.finding_ids:
            found = by_host.get(hid, [])
        else:
            found = (await session.execute(select(PostureFinding).where(
                PostureFinding.host_id == hid, PostureFinding.status == "open"))).scalars().all()
        pend_d = [{"name": p.name, "arch": p.arch, "current": p.current, "available": p.available, "security": p.security} for p in pend]
        inst_d = [{"name": p.name, "arch": p.arch, "source": p.source} for p in inst]
        pkgs = core.select_packages(pend_d, inst_d, [{"package": f.package} for f in found], cfg)
        pkgs = [p for p in pkgs if _NAME.match(p["name"])]
        if not pkgs:
            skipped.append((hid, name, "nothing to patch"))
            continue
        src = {p["name"]: p["source"] or p["name"] for p in inst_d}
        covered = {p["name"] for p in pkgs} | {src.get(p["name"], p["name"]) for p in pkgs}
        repos, editors = await repos_for(session, inv, row)
        accountable += editors
        kev |= {f.cve_id for f in found if f.package in covered and getattr(f, "kev", False)}
        hosts.append({"host_id": hid, "hostname": row.hostname or name, "family": row.distro_family or row.pkg_manager,
                      "production": bool(inv.get("is_production")), "clusters": sorted(clusters & set(inv.get("group_ids") or [])),
                      "packages": pkgs, "repos": repos,
                      "findings": [{"id": f.id, "cve": f.cve_id, "package": f.package, "installed": f.installed_version,
                                    "fixed": f.fixed_version} for f in found if f.package in covered]})
    if not hosts:
        raise _bad("no host to patch: " + "; ".join(f"{n}: {w}" for _, n, w in skipped[:5]))
    accountable += await freeze_proxies(session, cfg, hosts)
    names = {}
    if groups:
        try:
            names = GroupIndex(await clients.host_groups()).names
        except HTTPException:
            names = {}      # only the label: never a reason to refuse the plan
    plan = {"config": cfg, "window": window, "hosts": hosts, "waves": core.plan_waves(hosts, cfg),
            "targets": {"group_ids": sorted(groups), "group_names": [names.get(g, g) for g in sorted(groups)],
                        "tag_selectors": selectors, "hosts": len(payload.host_ids), "findings": bool(payload.finding_ids)},
            "drain_hook": await _hook_ref(cfg["drain_template_id"], "drain", accountable),
            "undrain_hook": await _hook_ref(cfg["undrain_template_id"], "undrain", accountable)}
    # Health-check playbooks, frozen like the hooks: a template edited after approval does not run.
    pre_id = cfg["pre_playbook_id"]
    post_id = pre_id if cfg["post_playbook_id"] == "same" else cfg["post_playbook_id"]
    pre = await _hook_ref(pre_id, "pre-check playbook", accountable) if cfg["pre_checks"] or (
        cfg["post_checks"] and post_id == pre_id) else None
    plan["pre_playbook"] = pre if cfg["pre_checks"] else None
    if cfg["post_checks"] and post_id:
        plan["post_playbook"] = pre if post_id == pre_id and pre else await _hook_ref(post_id, "post-check playbook", accountable)
    else:
        plan["post_playbook"] = None
    return Built(plan, list(dict.fromkeys(accountable)), skipped, kev)


def _preview_out(b: Built) -> dict:
    plan, w = b.plan, b.plan["window"]
    state = _win_state(w) if w else None
    return {"hosts": len(plan["hosts"]), "packages": sum(len(h["packages"]) for h in plan["hosts"]),
            "security_updates": sum(1 for h in plan["hosts"] for p in h["packages"] if p["security"]),
            "kev": len(b.kev),
            "waves": [{"index": i, "hosts": len(x)} for i, x in enumerate(plan["waves"])],
            "skipped": [{"host_id": hid, "hostname": n, "reason": why} for hid, n, why in b.skipped],
            "proxy": None,      # filled in by preview_rollout
            "window": {"id": w["id"], "name": w["name"], "next_open": state["next_open"], "open_now": state["open_now"]}
            if w else None,
            "config": plan["config"]}


@router.post("/patches/preview")
async def preview_rollout(payload: RolloutIn, caller: Caller = Depends(require_fleet_admin),
                          session: AsyncSession = Depends(get_session)):
    """What POST /patches would plan, with the same validation. Nothing is stored."""
    try:
        b = await _build_plan(session, payload, caller)
        out = _preview_out(b)
        try:
            out["proxy"] = await proxy_core.rollout_proxy_summary(
                session, b.plan["config"], [h["host_id"] for h in b.plan["hosts"]],
                {h["host_id"]: h["hostname"] for h in b.plan["hosts"]})
        except proxy_core.ProxyError as exc:
            raise _bad(str(exc)) from exc
        host_ids = [h["host_id"] for h in b.plan["hosts"]]
        policy = await changes_core.match_policy(session, "patching", host_ids)
        out["change"] = {"required": bool(policy and policy.required), "policy": policy.name if policy else None,
                         "host_ids": host_ids}
        return out
    finally:
        await session.rollback()


async def _change_for_rollout(session: AsyncSession, payload: RolloutIn, plan: dict):
    """The CR a new rollout carries out, checked and locked; None when there is none
    and no CR policy asks for one. Writes plan["change_id"] (part of the plan hash)."""
    host_ids = [h["host_id"] for h in plan["hosts"]]
    if not await clients.module_enabled("changes"):
        # Change management is switched off: there is nothing to link to and no CR
        # policy to satisfy. The rollout's own approval rule still applies (a
        # second admin, unless an admin created it).
        if payload.change_id is not None:
            raise _bad("Change management is switched off: create the rollout without a change request", 409)
        return None
    if payload.change_id is None:
        policy = await changes_core.match_policy(session, "patching", host_ids)
        if policy is not None and policy.required:
            raise _bad(f"CR policy {policy.name} needs a change request for these hosts: "
                       "raise one from this plan or link an approved one", 409)
        return None
    cr = await session.get(ChangeRequest, payload.change_id, with_for_update=True)
    if cr is None:
        raise _bad("change request not found", 404)
    if cr.activity != "patching":
        raise _bad(f"CR #{cr.id} is for {changes_core.ACTIVITY_NAMES.get(cr.activity, cr.activity).lower()}, not patching")
    if cr.status not in ("draft", "review", "approval", "scheduled"):
        raise _bad(f"CR #{cr.id} is {changes_core.STATUS_NAMES.get(cr.status, cr.status).lower()}", 409)
    if cr.linked_rollout_id:
        other = await session.get(PatchRollout, cr.linked_rollout_id)
        if other is not None and other.status not in ("completed", "cancelled", "rejected"):
            raise _bad(f"CR #{cr.id} already belongs to rollout {other.name}", 409)
    # The CR's approval stands for this rollout, so it must have been about these very
    # hosts, under the policy that governs them (not a laxer one for other hosts).
    outside = [h["hostname"] for h in plan["hosts"] if h["host_id"] not in set(cr.host_ids or [])]
    if outside:
        more = f" and {len(outside) - 5} more" if len(outside) > 5 else ""
        raise _bad(f"CR #{cr.id} does not cover {', '.join(outside[:5])}{more}: add them to the CR or raise one for this plan", 409)
    policy = await changes_core.match_policy(session, "patching", host_ids)
    if policy is not None and cr.policy_id != policy.id:
        raise _bad(f"CR #{cr.id} was not raised under CR policy {policy.name}, which governs these hosts: "
                   "edit the CR so the policy applies, or raise one for this plan", 409)
    plan["change_id"] = cr.id
    return cr


@router.post("/patches", status_code=201)
async def create_rollout(payload: RolloutIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                         session: AsyncSession = Depends(get_session)):
    built = await _build_plan(session, payload, caller)
    plan, accountable, skipped = built.plan, built.accountable, built.skipped
    # Overriding the proxy puts its login onto hosts the caller picked: the same rule
    # as binding the login (credgate). A host's own default proxy was bound by
    # someone allowed to, for those hosts.
    if plan["config"]["proxy"] not in ("host", "none"):
        px = await session.get(PatchProxy, plan["config"]["proxy"])
        if px is not None and px.credential_id:
            await credgate.require_use(caller, request, px.credential_id)
    # An admin's rollout is approved as it is created, bound to this plan hash. approved_by is the creator, which the approve endpoint
    # never allows, so it reads as "not required" (engine.approval_note), never as
    # an independent approver.
    waived = caller.is_admin
    cr = await _change_for_rollout(session, payload, plan)
    if cr is not None:
        # The CR's approval chain is the approval: no self-approval, no second admin.
        waived = False
    needs = not waived and not (cr is not None and cr.status == "scheduled")
    snap = await scanning.active_snapshot(session)
    r = PatchRollout(id=str(uuid.uuid4()), name=payload.name, baseline_id=payload.baseline_id, plan=plan,
                     plan_hash=core.plan_hash(plan), status="pending_approval" if needs else "approved", status_reason="",
                     waiting="", created_by=caller.user_id, created_by_name=caller.username, accountable_ids=accountable,
                     approved_by=caller.user_id if waived else None,
                     approved_by_name=caller.username if waived else (f"CR #{cr.id}" if cr is not None and not needs else ""),
                     approved_at=engine.now() if (waived or not needs) else None,
                     feed_version=snap.version if snap else "", current_wave=0)
    wave_of = {hid: i for i, w in enumerate(plan["waves"]) for hid in w}
    await _audit_critical(request, caller, "posture.patch.create", "patch_rollout", r.id,
                          {"name": r.name, "hosts": len(plan["hosts"]), "plan_hash": r.plan_hash, "needs_approval": needs,
                           **({"approval": NOT_REQUIRED} if waived else {})})
    session.add(r)
    for h in plan["hosts"]:
        session.add(RolloutHost(id=str(uuid.uuid4()), rollout_id=r.id, host_id=h["host_id"], active_host_id=h["host_id"],
                                hostname=h["hostname"][:255], wave=wave_of[h["host_id"]], status="pending", step="",
                                attempt=1, error="", drained=False, changed=False, runs={}, data={}, checks=[]))
    engine.add_event(session, r.id, "created", by=caller.username)
    if waived:
        engine.add_event(session, r.id, "approved", by=caller.username, detail=f"{NOT_REQUIRED}; plan {r.plan_hash[:12]}")
    if cr is not None:
        cr.linked_rollout_id = r.id
        if not cr.host_ids:
            cr.host_ids = [h["host_id"] for h in plan["hosts"]]
        await changes_core.add_event(session, cr, "rollout_linked", by=caller.username,
                                     detail=f"patch rollout {r.name}: {len(plan['hosts'])} hosts")
        engine.add_event(session, r.id, "change_linked", by=caller.username,
                         detail=f"CR #{cr.id}" + ("; approved" if not needs else "; waits for the CR's approval"))
        if not needs:
            engine.add_event(session, r.id, "approved", by=f"CR #{cr.id}", detail="approved through its change request")
    for hid, _, why in skipped:     # host-scoped: readers who may not see a host do not see its event
        engine.add_event(session, r.id, "host_left_out", host_id=hid, by=caller.username, detail=why)
    await _commit_unique(session, "a live rollout for one of these hosts")
    if needs and cr is None:
        # Everyone receives a broadcast, so it says only that there is something to approve.
        await clients.notify(user_id=None, severity="medium", title="A patch rollout is waiting for approval", source_id=r.id)
    return {**_rollout_out(r), "skipped": [f"{n}: {w}" for _, n, w in skipped]}


async def _counts(session: AsyncSession, ids: list[str], allowed: set[str] | None = None) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {i: {} for i in ids}
    if ids:
        q = select(RolloutHost.rollout_id, RolloutHost.status, func.count()).where(RolloutHost.rollout_id.in_(ids))
        if allowed is not None:
            q = q.where(RolloutHost.host_id.in_(sorted(allowed) or [""]))
        for rid, st, n in (await session.execute(q.group_by(RolloutHost.rollout_id, RolloutHost.status))).all():
            out[rid][st] = n
    return out


async def _visible_rollout(caller: Caller, r: PatchRollout) -> set[str] | None:
    """Host ids to show, or None for all. 404 when the caller may see none of them."""
    allowed = await clients.visible_host_ids(caller)
    if allowed is not None and not allowed & {h["host_id"] for h in r.plan["hosts"]}:
        raise _bad("rollout not found", 404)
    return allowed


@router.get("/patches")
async def list_rollouts(status_: str | None = Query(default=None, alias="status", max_length=24),
                        limit: int = Query(default=50, ge=1, le=200), caller: Caller = Depends(get_caller),
                        session: AsyncSession = Depends(get_session)):
    q = select(PatchRollout).order_by(PatchRollout.created_at.desc()).limit(limit)
    if status_:
        q = q.where(PatchRollout.status == status_)
    allowed = await clients.visible_host_ids(caller)
    if allowed is not None:     # before the limit, or a page could come back empty
        q = q.where(PatchRollout.id.in_(select(RolloutHost.rollout_id).where(RolloutHost.host_id.in_(sorted(allowed) or [""]))))
    rows = (await session.execute(q)).scalars().all()
    counts = await _counts(session, [r.id for r in rows], allowed)
    return {"items": [_rollout_out(r, counts[r.id], allowed) for r in rows]}


async def _hosts(session: AsyncSession, rid: str) -> list[RolloutHost]:
    return list((await session.execute(select(RolloutHost).where(RolloutHost.rollout_id == rid)
                                       .order_by(RolloutHost.wave, RolloutHost.hostname))).scalars().all())


async def _host_facts(session: AsyncSession, ids: list[str]) -> tuple[dict, dict, GroupIndex]:
    """(inventory rows, posture rows, group tree) of these hosts, for display only:
    an inventory outage leaves the IP and groups empty rather than failing the page."""
    inv: dict = {}
    index = GroupIndex([])
    if ids:
        try:
            want = set(ids)
            inv = {h["id"]: h for h in await clients.inventory_hosts() if h["id"] in want}
            index = GroupIndex(await clients.host_groups())
        except HTTPException:
            pass
    rows = {r.host_id: r for r in (await session.execute(select(PostureHost).where(
        PostureHost.host_id.in_(ids or [""])))).scalars().all()}
    return inv, rows, index


def _waves_out(r: PatchRollout, hosts: list[RolloutHost], groups_of: dict[str, list[str]]) -> list[dict]:
    out = []
    for i in range(len(r.plan.get("waves") or [])):
        mine = [h for h in hosts if h.wave == i]
        p = _progress({st: sum(1 for h in mine if h.status == st) for st in {h.status for h in mine}})
        names = sorted({g for h in mine for g in groups_of.get(h.host_id, [])})
        out.append({"index": i, "total": p["total"], "done": p["done"], "running": p["running"],
                    "failed": p["failed"], "pending": p["pending"], "skipped": p["skipped"], "groups": names})
    return out


@router.get("/patches/{rollout_id}")
async def get_rollout(rollout_id: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    r = await _get(session, PatchRollout, rollout_id, "rollout")
    allowed = await _visible_rollout(caller, r)
    hosts = [h for h in await _hosts(session, r.id) if allowed is None or h.host_id in allowed]
    plan_by = {h["host_id"]: h for h in r.plan["hosts"]}
    events = (await session.execute(select(RolloutEvent).where(RolloutEvent.rollout_id == r.id)
                                    .order_by(RolloutEvent.id.desc()).limit(300))).scalars().all()
    events = [e for e in events if allowed is None or e.host_id is None or e.host_id in allowed]
    # Event hosts too: a host left out of the plan has events but no row.
    ids = list(dict.fromkeys([h.host_id for h in hosts] + [e.host_id for e in events if e.host_id]))
    inv, prow, index = await _host_facts(session, ids)
    groups_of = {hid: [index.names.get(g, g) for g in sorted(x.get("group_ids") or [])] for hid, x in inv.items()}
    name_of = {hid: x.get("name") or "" for hid, x in inv.items()}
    blocked = caller.user_id in set(r.accountable_ids or [])
    return {**_rollout_out(r, (await _counts(session, [r.id], allowed))[r.id], allowed), "config": r.plan["config"],
            "effective_config": engine.config_of(r), "waves": _waves_out(r, hosts, groups_of),
            "drain_hook": (r.plan.get("drain_hook") or {}).get("name"), "undrain_hook": (r.plan.get("undrain_hook") or {}).get("name"),
            "pre_playbook": (r.plan.get("pre_playbook") or {}).get("name"),
            "post_playbook": (r.plan.get("post_playbook") or {}).get("name"),
            "can_approve": caller.is_admin and not caller.kiosk_host_id and r.status == "pending_approval" and not blocked
            and not (r.plan or {}).get("change_id"),
            "approve_blocked_reason": "you created this rollout or edited something it uses" if blocked else "",
            "host_rows": [{**_host_out(h), "production": plan_by[h.host_id]["production"],
                           "name": name_of.get(h.host_id) or h.hostname,
                           "fqdn": (prow[h.host_id].hostname if h.host_id in prow and prow[h.host_id].hostname else h.hostname),
                           "ip": (inv.get(h.host_id) or {}).get("ip") or "", "group_names": groups_of.get(h.host_id, []),
                           "packages": plan_by[h.host_id]["packages"], "findings": plan_by[h.host_id]["findings"],
                           "repos": [x["slug"] for x in plan_by[h.host_id]["repos"]]} for h in hosts],
            "events": [{"at": _iso(e.at), "event": e.event, "host_id": e.host_id,
                        "host_name": name_of.get(e.host_id, "") if e.host_id else "", "by": e.by, "detail": e.detail}
                       for e in events]}


class ApproveIn(BaseModel):
    plan_hash: str = Field(min_length=64, max_length=64)


class ReasonIn(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/patches/{rollout_id}/approve")
async def approve_rollout(rollout_id: str, payload: ApproveIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                          session: AsyncSession = Depends(get_session)):
    async with engine.lock(rollout_id):
        r = await _get(session, PatchRollout, rollout_id, "rollout")
        if r.status != "pending_approval":
            raise _bad(f"the rollout is {r.status}", 409)
        via_cr = (r.plan or {}).get("change_id")
        cr_module_on = await clients.module_enabled("changes")
        if via_cr and cr_module_on:
            raise _bad(f"this rollout is approved through change request #{via_cr}", 409)
        # With Change management switched off its change request can no longer be
        # approved, so the rollout falls back to the ordinary rule below: a
        # different admin reviews this exact plan. It never starts unapproved.
        # F-2: whoever asked for it, or edited the baseline, window or mirror it uses.
        if caller.user_id in {r.created_by, *(r.accountable_ids or [])}:
            raise _bad("a different admin must approve this: you created it or edited something it uses", 403)
        if payload.plan_hash != r.plan_hash or core.plan_hash(r.plan) != r.plan_hash:
            raise _bad("the plan is not the one you reviewed; reload and review it again", 409)
        await _audit_critical(request, caller, "posture.patch.approve", "patch_rollout", r.id,
                              {"plan_hash": r.plan_hash, "requested_by": r.created_by, "hosts": len(r.plan["hosts"])})
        r.status, r.approved_by, r.approved_by_name = "approved", caller.user_id, caller.username
        r.approved_at = engine.now()
        engine.add_event(session, r.id, "approved", by=caller.username,
                         detail=f"plan {r.plan_hash[:12]}" + (
                             f"; change request #{via_cr} could not be used: Change management is switched off"
                             if via_cr else ""))
        await session.commit()
        return _rollout_out(r)


async def _decide(rollout_id: str, request: Request, caller: Caller, session: AsyncSession, action: str,
                  allowed_from: tuple[str, ...], reason: str, new_status: str | None) -> dict:
    async with engine.lock(rollout_id):
        r = await _get(session, PatchRollout, rollout_id, "rollout")
        if r.status not in allowed_from:
            raise _bad(f"the rollout is {r.status}", 409)
        await _audit_critical(request, caller, f"posture.patch.{action}", "patch_rollout", r.id, {"reason": reason, "from": r.status})
        if new_status in ("rejected", "cancelled"):
            await engine.close_rollout(session, r, new_status, f"{caller.username}: {reason}")
        else:
            r.status, r.status_reason, r.waiting = new_status, f"{caller.username}: {reason}"[:2000], ""
            engine.add_event(session, r.id, action, by=caller.username, detail=reason)
            await session.commit()
        return _rollout_out(r)


@router.post("/patches/{rollout_id}/reject")
async def reject_rollout(rollout_id: str, payload: ReasonIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                         session: AsyncSession = Depends(get_session)):
    return await _decide(rollout_id, request, caller, session, "reject", ("pending_approval",), payload.reason, "rejected")


@router.post("/patches/{rollout_id}/pause")
async def pause_rollout(rollout_id: str, payload: ReasonIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    return await _decide(rollout_id, request, caller, session, "pause", ("approved", "running"), payload.reason, "paused")


@router.post("/patches/{rollout_id}/resume")
async def resume_rollout(rollout_id: str, payload: ReasonIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                         session: AsyncSession = Depends(get_session)):
    row = await _get(session, PatchRollout, rollout_id, "rollout")
    limit = row.plan["config"]["max_failures"]
    bad = [h for h in await _hosts(session, rollout_id) if h.status in ("failed", "rolled_back")]
    if len(bad) > limit:
        raise _bad(f"{len(bad)} host(s) are still failed (limit {limit}): retry or skip them first", 409)
    return await _decide(rollout_id, request, caller, session, "resume", ("paused", "halted"), payload.reason,
                         "running" if row.started_at else "approved")


@router.post("/patches/{rollout_id}/cancel")
async def cancel_rollout(rollout_id: str, payload: ReasonIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                         session: AsyncSession = Depends(get_session)):
    return await _decide(rollout_id, request, caller, session, "cancel",
                         ("pending_approval", "approved", "running", "paused", "halted"), payload.reason, "cancelled")


HOST_ACTIONS = {
    "retry": (("failed",), "run this host again from its pre-checks"),
    "skip": (("pending", "failed", "rolled_back"), "leave this host out"),
    "rollback": (("failed", "done"), "put the changed packages back"),
    "release": (("failed", "rolled_back", "skipped", "cancelled"), "undrain and end maintenance"),
    "force_release": (("failed", "rolled_back", "skipped", "cancelled"), "record that a person undrained it by hand"),
}


@router.post("/patches/{rollout_id}/hosts/{host_id}/{action}")
async def host_action(rollout_id: str, host_id: str, action: str, payload: ReasonIn, request: Request,
                      caller: Caller = Depends(require_admin), session: AsyncSession = Depends(get_session)):
    if action not in HOST_ACTIONS:
        raise _bad("unknown action", 404)
    async with engine.lock(rollout_id):
        r = await _get(session, PatchRollout, rollout_id, "rollout")
        allowed = await _visible_rollout(caller, r)
        rh = (await session.execute(select(RolloutHost).where(
            RolloutHost.rollout_id == rollout_id, RolloutHost.host_id == host_id))).scalar_one_or_none()
        if rh is None or (allowed is not None and host_id not in allowed):
            raise _bad("host is not in this rollout", 404)
        async with engine.lock(rh.id):
            await session.refresh(rh)
            if rh.status not in HOST_ACTIONS[action][0]:
                raise _bad(f"cannot {action} a host that is {rh.status}", 409)
            # Both change the host under the rollout's approval, which ends with the rollout.
            if action in ("retry", "rollback") and r.status not in ("running", "paused", "halted"):
                raise _bad(f"the rollout is {r.status}; its approval no longer covers changes to a host", 409)
            if action == "rollback" and not any(c["old"] and c["new"] for c in (rh.data or {}).get("changes") or []):
                raise _bad("there is no recorded package change to roll back", 409)
            if action in ("rollback", "release") and not r.started_at:
                raise _bad("the rollout never started", 409)
            await _audit_critical(request, caller, f"posture.patch.host_{action}", "patch_rollout", r.id,
                                  {"host_id": host_id, "reason": payload.reason, "from": rh.status})
            engine.add_event(session, r.id, f"host_{action}_requested", host_id=host_id, by=caller.username, detail=payload.reason)
            data, was = dict(rh.data or {}), rh.status
            if action == "force_release":
                rh.drained, rh.maintenance_id = False, None
                if was != "failed" or r.status not in engine.LIVE_ROLLOUT:
                    rh.active_host_id = None
            elif action == "skip":
                if rh.drained or rh.maintenance_id:
                    raise _bad("release this host first: it is still drained or in maintenance", 409)
                rh.status, rh.active_host_id, rh.finished_at = "skipped", None, engine.now()
            else:
                rh.active_host_id = host_id
                rh.attempt += 1
                failed_with = rh.error
                rh.status, rh.error, rh.finished_at = "running", "", None
                if action == "retry":
                    # Back in the queue, so the window, pause and concurrency apply. What an earlier
                    # attempt changed, and the state before it, stay: checks, reboot and rollback
                    # are still about the whole change.
                    prior = list(data.get("changes") or [])
                    keep = {"prior_changes": prior, "changes": prior, "maintenance_until": data.get("maintenance_until")}
                    if prior or (data.get("reboot") or {}).get("needed"):
                        keep["snapshot_first"] = data.get("snapshot_first") or data.get("snapshot_before")
                    rh.runs, rh.data = {}, keep
                    rh.status, rh.step, rh.wave = "pending", "", min(rh.wave, r.current_wave)
                elif action == "rollback":
                    data.pop("final_status", None)
                    data.pop("final_error", None)
                    rh.data = data
                    rh.runs = {k: v for k, v in (rh.runs or {}).items() if k != "rollback"}
                    engine.go(rh, "rollback")
                else:
                    data["final_status"] = was
                    data.setdefault("final_error", failed_with)
                    rh.data = data
                    rh.runs = {k: v for k, v in (rh.runs or {}).items() if k != "undrain"}
                    engine.go(rh, "undrain")
            await _commit_unique(session, "another live rollout for this host")
            return _host_out(rh)


@router.get("/patches/{rollout_id}/evidence")
async def evidence(rollout_id: str, format: str = Query(default="json", pattern="^(json|csv)$"),
                   caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    r = await _get(session, PatchRollout, rollout_id, "rollout")
    allowed = await _visible_rollout(caller, r)
    hosts = [h for h in await _hosts(session, r.id) if allowed is None or h.host_id in allowed]
    plan_by = {h["host_id"]: h for h in r.plan["hosts"]}
    ids = [f["id"] for h in hosts for f in plan_by[h.host_id]["findings"]]
    state: dict[str, PostureFinding] = {}
    for i in range(0, len(ids), 500):
        for f in (await session.execute(select(PostureFinding).where(PostureFinding.id.in_(ids[i:i + 500])))).scalars().all():
            state[f.id] = f
    rows = []
    for h in hosts:
        ch = {c["name"]: c for c in (h.data or {}).get("changes") or []}
        for p in plan_by[h.host_id]["packages"]:
            c = ch.get(p["name"])
            cves = [f for f in plan_by[h.host_id]["findings"] if f["package"] == p["name"]]
            for f in cves or [None]:
                cur = state.get(f["id"]) if f else None
                rows.append({"host": h.hostname, "host_status": h.status, "package": p["name"], "planned": p["target"],
                             "before": c["old"] if c else p["current"], "after": (c["old"] if h.status == "rolled_back" else c["new"]) if c else "",
                             "cve": f["cve"] if f else "", "finding_status": cur.status if cur else "",
                             "fixed_at": _iso(cur.fixed_at) if cur else None,
                             "patch_run": (h.runs or {}).get("patch", {}).get("run_id") or "",
                             "reboot_run": (h.runs or {}).get("reboot", {}).get("run_id") or ""})
    head = {"rollout": r.name, "rollout_id": r.id, "status": r.status, "plan_hash": r.plan_hash, "feed_version": r.feed_version,
            "requested_by": r.created_by_name, "approved_by": r.approved_by_name, "approved_at": _iso(r.approved_at),
            "approval": engine.approval_note(r), "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at)}
    if format == "csv":
        buf = io.StringIO()
        cols = ["rollout", "requested_by", "approved_by", "approved_at", "approval", "plan_hash", "feed_version",
                *(rows[0] if rows else [])]
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            # A leading = + - @ would run as a formula in a spreadsheet.
            w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t") else v)
                        for k, v in {**head, **row}.items()})
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="patch-evidence-{r.id[:8]}.csv"'})
    return {**head, "rows": rows, "hosts": [{"host": h.hostname, "status": h.status, "error": h.error,
                                             "checks": list(h.checks or []), "reboot": (h.data or {}).get("reboot"),
                                             "playbooks": {ph: (h.data or {}).get(f"{ph}_playbook_output")
                                                           for ph in ("pre", "post") if (h.data or {}).get(f"{ph}_playbook_output")}}
                                            for h in hosts]}
