"""GET/POST posture/hosts..., POST posture/collect, GET posture/summary."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import clients, collector, facts
from ..config import get_settings
from ..database import get_session
from ..deps import Caller, get_caller, require_admin
from ..models import (
    FeedSnapshot,
    PatchRollout,
    PatchWindow,
    PostureFinding,
    PostureHost,
    PostureInstalledPackage,
    PosturePendingUpdate,
    RolloutHost,
)

router = APIRouter(prefix="/posture", tags=["posture"])


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.isoformat()


def host_status(row: PostureHost | None, stale_hours: int, now: datetime | None = None) -> str:
    """ok | stale | failed | never — from the latest attempt and the data's age."""
    if row is None:
        return "never"
    if row.last_result == "failed":
        return "failed"
    if row.collected_at is None:
        return "never"
    collected = row.collected_at if row.collected_at.tzinfo else row.collected_at.replace(tzinfo=UTC)
    if (now or datetime.now(UTC)) - collected > timedelta(hours=stale_hours):
        return "stale"
    return "ok"


def host_out(inv: dict, row: PostureHost | None, stale_hours: int) -> dict:
    os_family = clients.os_family(inv.get("os_type"))
    r = row
    return {
        "host_id": inv["id"],
        "hostname": (r.hostname if r and r.hostname else inv.get("name") or ""),
        "os_family": os_family,
        "distro": r.distro if r else "",
        "distro_version": r.distro_version if r else "",
        "kernel": r.kernel if r else "",
        "arch": r.arch if r else "",
        "packages_installed": r.packages_installed if r else 0,
        "pending_updates": r.pending_updates if r else 0,
        "security_updates": r.security_updates if r else 0,
        "reboot_required": bool(r.reboot_required) if r else False,
        "collected_at": _iso(r.collected_at) if r else None,
        "status": host_status(r, stale_hours),
        "last_error": r.last_error if r else None,
        # Additive to the fixed contract.
        "name": inv.get("name") or "",
        "distro_id": r.distro_id if r else "",
        "distro_family": r.distro_family if r else "",
        "reboot_required_known": bool(r and r.reboot_required is not None),
        "reboot_method": r.reboot_method if r else "",
        "collect_state": r.collect_state if r else "idle",
        "last_job_run_id": r.last_job_run_id if r else None,
        "warnings": list(r.warnings or []) if r else [],
        # pending_updates stays a number for existing readers; false here means the last
        # scan could not list updates, so 0 is not "up to date".
        "pending_updates_known": bool(r and r.collected_at and facts.updates_known(r.warnings)),
    }


async def _rows(session: AsyncSession, host_ids: list[str]) -> dict[str, PostureHost]:
    if not host_ids:
        return {}
    res = await session.execute(select(PostureHost).where(PostureHost.host_id.in_(host_ids)))
    return {r.host_id: r for r in res.scalars().all()}


# ── host tree (group names and paths) ────────────────────────────────────────

PATH_SEP = " › "
SEVERITIES = ("critical", "high", "medium", "low")


class GroupIndex:
    """Inventory's group table, read once (clients.host_groups) and walked in memory."""

    def __init__(self, groups: list[dict]):
        self.names = {g["id"]: g.get("name") or g["id"] for g in groups}
        self.parents = {g["id"]: g.get("parent_id") for g in groups}

    def path(self, gid: str) -> str:
        chain, seen, g = [], set(), gid
        while g is not None and g in self.names and g not in seen:      # a cycle must not hang a request
            seen.add(g)
            chain.append(self.names[g])
            g = self.parents.get(g)
        return PATH_SEP.join(reversed(chain)) or gid

    def ref(self, gid: str) -> dict:
        return {"id": gid, "name": self.names.get(gid, gid), "path": self.path(gid)}

    def descendants(self, ids) -> set[str]:
        """The groups and every group nested under them (same expansion as inventory)."""
        children: dict[str | None, list[str]] = {}
        for g, p in self.parents.items():
            children.setdefault(p, []).append(g)
        out, todo = set(), [i for i in ids if i]
        while todo:
            g = todo.pop()
            if g in out:
                continue
            out.add(g)
            todo += children.get(g, [])
        return out


def window_members(windows: list[PatchWindow], index: GroupIndex) -> dict[str, set[str]]:
    """{window id: the group ids it covers, child groups included}."""
    return {w.id: index.descendants(w.group_ids or []) for w in windows}


def window_of(host_groups, members: dict[str, set[str]]) -> str | None:
    """The window a host with these groups belongs to. At most one by construction;
    the first by id if the data was ever made otherwise."""
    mine = set(host_groups or [])
    return next((wid for wid in sorted(members) if mine & members[wid]), None)


async def enrich(session: AsyncSession, hosts: list[dict]) -> dict[str, dict]:
    """The patching fields of the hosts list, for every host given, in a fixed number
    of queries and upstream calls (never one per host). ``hosts`` are inventory rows
    the caller may see; nothing about any other host is read into the answer."""
    ids = [h["id"] for h in hosts]
    index = GroupIndex(await clients.host_groups())
    out: dict[str, dict] = {}
    for h in hosts:
        gids = sorted(h.get("group_ids") or [])
        out[h["id"]] = {"ip": h.get("ip") or h.get("ip_address") or "", "group_ids": gids,
                        "groups": [index.ref(g) for g in gids],
                        "tags": dict(h.get("effective_tags") or h.get("tags") or {}),
                        "production": bool(h.get("is_production")),
                        "findings": dict.fromkeys(SEVERITIES, 0), "kev": False,
                        "last_patched": None, "rollout": None, "window": None}
    if not ids:
        return out
    chunks = [ids[i:i + 1000] for i in range(0, len(ids), 1000)]
    for part in chunks:
        q = (select(PostureFinding.host_id, PostureFinding.severity, func.count(),
                    func.max(case((PostureFinding.kev.is_(True), 1), else_=0)))
             .where(PostureFinding.status == "open", PostureFinding.host_id.in_(part))
             .group_by(PostureFinding.host_id, PostureFinding.severity))
        for hid, sev, n, kev in (await session.execute(q)).all():
            if sev in SEVERITIES:
                out[hid]["findings"][sev] += n
            if kev:
                out[hid]["kev"] = True
        # The newest rollout host per host that finished with changes.
        ranked = (select(RolloutHost.host_id, RolloutHost.rollout_id, RolloutHost.finished_at,
                         func.row_number().over(partition_by=RolloutHost.host_id,
                                                order_by=RolloutHost.finished_at.desc()).label("n"))
                  .where(RolloutHost.host_id.in_(part), RolloutHost.status == "done", RolloutHost.changed.is_(True))
                  .subquery())
        q = (select(ranked.c.host_id, ranked.c.rollout_id, ranked.c.finished_at, PatchRollout.name)
             .join(PatchRollout, PatchRollout.id == ranked.c.rollout_id).where(ranked.c.n == 1))
        for hid, rid, at, name in (await session.execute(q)).all():
            out[hid]["last_patched"] = {"rollout_id": rid, "name": name, "at": _iso(at)}
        # A rollout holding the host (its claim: working on it, or still drained / in maintenance).
        q = (select(RolloutHost.active_host_id, PatchRollout.id, PatchRollout.name, PatchRollout.status)
             .join(PatchRollout, PatchRollout.id == RolloutHost.rollout_id)
             .where(RolloutHost.active_host_id.in_(part)))
        for hid, rid, name, st in (await session.execute(q)).all():
            out[hid]["rollout"] = {"id": rid, "name": name, "status": st}
    windows = (await session.execute(select(PatchWindow))).scalars().all()
    members, names = window_members(windows, index), {w.id: w.name for w in windows}
    for h in hosts:
        wid = window_of(h.get("group_ids"), members)
        if wid:
            out[h["id"]]["window"] = {"id": wid, "name": names[wid]}
    return out


@router.get("/hosts")
async def list_hosts(request: Request, caller: Caller = Depends(get_caller),
                     session: AsyncSession = Depends(get_session)):
    hosts = await clients.visible_hosts(caller)
    rows = await _rows(session, [h["id"] for h in hosts])
    extra = await enrich(session, hosts)
    stale = get_settings().posture_stale_hours
    out = [{**host_out(h, rows.get(h["id"]), stale), **extra[h["id"]]} for h in hosts]
    request.state.audit["details"] = {"count": len(out)}
    return out


async def _visible_inventory_host(caller: Caller, host_id: str) -> dict:
    """404 both for an unknown host and for one the caller may not see — the
    response must not reveal that a host exists outside the caller's scope."""
    allowed = await clients.visible_host_ids(caller)
    if allowed is not None and host_id not in allowed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="host not found")
    inv = await clients.inventory_host(host_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="host not found")
    return inv


@router.get("/hosts/{host_id}")
async def get_host(host_id: str, caller: Caller = Depends(get_caller),
                   limit: int = Query(default=1000, ge=1, le=5000),
                   offset: int = Query(default=0, ge=0),
                   session: AsyncSession = Depends(get_session)):
    inv = await _visible_inventory_host(caller, host_id)
    row = await session.get(PostureHost, host_id)
    out = host_out(inv, row, get_settings().posture_stale_hours)
    # Group membership and effective tags are on inventory's full host record.
    full = {**inv, **(await clients.inventory_host_full(host_id) or {})}
    out.update((await enrich(session, [full]))[host_id])
    ips = [x for x in dict.fromkeys([full.get("ip"), *(full.get("ips") or [])]) if x]
    if len(ips) > 1:
        out["ips"] = ips
    pend = await session.execute(
        select(PosturePendingUpdate).where(PosturePendingUpdate.host_id == host_id)
        .order_by(PosturePendingUpdate.security.desc(), PosturePendingUpdate.name))
    out["packages_pending"] = [
        {"name": p.name, "current": p.current, "available": p.available, "security": bool(p.security),
         "arch": p.arch, "source": p.source}
        for p in pend.scalars().all()
    ]
    inst = await session.execute(
        select(PostureInstalledPackage).where(PostureInstalledPackage.host_id == host_id)
        .order_by(PostureInstalledPackage.name, PostureInstalledPackage.arch).limit(limit).offset(offset))
    out["packages_installed_list"] = [{"name": p.name, "version": p.version, "arch": p.arch}
                                      for p in inst.scalars().all()]
    out["packages_installed_limit"] = limit
    out["packages_installed_offset"] = offset
    return out


@router.get("/hosts/{host_id}/patch-history")
async def patch_history(host_id: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    """The rollouts this host was in, newest first (at most 50). Visible exactly when
    GET /posture/hosts/{host_id} is."""
    await _visible_inventory_host(caller, host_id)
    at = func.coalesce(RolloutHost.finished_at, RolloutHost.started_at, PatchRollout.created_at)
    rows = (await session.execute(
        select(RolloutHost, PatchRollout).join(PatchRollout, PatchRollout.id == RolloutHost.rollout_id)
        .where(RolloutHost.host_id == host_id).order_by(at.desc(), PatchRollout.id).limit(50))).all()
    out = []
    for rh, r in rows:
        changes = (rh.data or {}).get("changes") or []
        planned = next((h for h in (r.plan or {}).get("hosts") or [] if h["host_id"] == host_id), None)
        out.append({"rollout_id": r.id, "name": r.name, "status": r.status,
                    "at": _iso(rh.finished_at or rh.started_at or r.created_at),
                    "packages": len(changes) if rh.changed or changes else len((planned or {}).get("packages") or []),
                    "host_status": rh.status})
    return out


def _collectable(inv: dict) -> str | None:
    """Why this host cannot be collected, or None."""
    if clients.os_family(inv.get("os_type")) != "linux":
        return "Windows facts collection is not available yet"
    if inv.get("enabled") is False:
        return "host is disabled in inventory"
    return None


@router.post("/hosts/{host_id}/collect", status_code=status.HTTP_202_ACCEPTED)
async def collect_host(host_id: str, request: Request, caller: Caller = Depends(require_admin)):
    inv = await _visible_inventory_host(caller, host_id)
    reason = _collectable(inv)
    if reason:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reason)
    runs = await collector.request_collection([inv], caller.user_id)
    if not runs:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="automation-service returned no run")
    request.state.audit["details"] = {"job_run_id": runs[0]["run_id"], "job_status": runs[0].get("status")}
    return {"job_run_id": runs[0]["run_id"], "status": runs[0].get("status")}


@router.post("/collect", status_code=status.HTTP_202_ACCEPTED)
async def collect_all(request: Request, caller: Caller = Depends(require_admin)):
    hosts = await clients.visible_hosts(caller)
    targets, skipped = [], []
    for h in hosts:
        reason = _collectable(h)
        if reason:
            skipped.append({"host_id": h["id"], "reason": reason})
        else:
            targets.append(h)
    runs: list[dict] = []
    for i in range(0, len(targets), 500):
        runs += await collector.request_collection(targets[i:i + 500], caller.user_id)
    ids = [r["run_id"] for r in runs]
    request.state.audit["details"] = {"hosts": len(targets), "skipped": len(skipped), "job_run_ids": ids[:200]}
    return {"job_run_ids": ids, "skipped": skipped}


@router.get("/summary")
async def summary(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    hosts = await clients.visible_hosts(caller)
    rows = await _rows(session, [h["id"] for h in hosts])
    stale = get_settings().posture_stale_hours
    reporting = reboot = security = 0
    for h in hosts:
        r = rows.get(h["id"])
        if host_status(r, stale) == "ok":
            reporting += 1
        if r is not None and r.collected_at is not None:
            reboot += 1 if r.reboot_required else 0
            security += r.security_updates or 0
    active = (await session.execute(select(FeedSnapshot).where(FeedSnapshot.active.is_(True)).limit(1))).scalar_one_or_none()
    age = None
    if active is not None and active.generated_at is not None:
        gen = active.generated_at if active.generated_at.tzinfo else active.generated_at.replace(tzinfo=UTC)
        age = max(0, (datetime.now(UTC) - gen).days)
    open_q = [PostureFinding.status == "open"]
    if not caller.sees_all_hosts:
        open_q.append(PostureFinding.host_id.in_([h["id"] for h in hosts] or [""]))
    findings_open = (await session.execute(select(func.count()).select_from(PostureFinding).where(*open_q))).scalar_one()
    kev_open = (await session.execute(select(func.count()).select_from(PostureFinding)
                                      .where(*open_q, PostureFinding.kev.is_(True)))).scalar_one()
    return {
        "hosts_total": len(hosts),
        "hosts_reporting": reporting,
        "reboot_required": reboot,
        "security_updates": security,
        "active_feed_version": active.version if active else None,
        "feed_age_days": age,
        # Additive: how many feed snapshots exist at all.
        "feed_snapshots": (await session.execute(select(func.count()).select_from(FeedSnapshot))).scalar_one(),
        # M2
        "findings_open": findings_open,
        "kev_open": kev_open,
    }
