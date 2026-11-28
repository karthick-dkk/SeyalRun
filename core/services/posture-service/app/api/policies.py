"""M5 API: server policies, versions, assignments, compliance, check/apply/fix, approvals.

Reads: any caller the gateway let through for posture GET; host rows narrowed to
the hosts the caller may see. Writes: admin only, on the REAL role; anything that
covers more than one host needs a non-kiosk admin. Every create, edit, assignment,
check, apply, fix and decision writes a critical audit row first, so an
unrecordable change is refused (as patching does).

Versions: an edit of the content or the drift action creates a new, immutable
version. Assignments always follow the policy's current version; nothing changes
on a host until someone applies or fixes (or the policy is set to auto-fix).
"""

from __future__ import annotations

import difflib
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from libs import serverpolicy as sp
from libs.adminapproval import NOT_REQUIRED
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, clients, policy_engine as engine
from ..config import admin_approval_required, get_settings
from ..database import get_session
from ..deps import Caller, get_caller, require_admin, require_fleet_admin
from ..models import Policy, PolicyAssignment, PolicyEvent, PolicyHost, PolicyRequest, PolicyRun, PolicyVersion
from .hosts import _visible_inventory_host

router = APIRouter(prefix="/posture", tags=["posture-policy"])
DRIFT_ACTIONS = ("report", "auto_fix")


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).isoformat()


def _bad(detail: str, code: int = 400) -> HTTPException:
    return HTTPException(status_code=code, detail=detail)


async def _audit(request: Request, caller: Caller, action: str, rtype: str, rid: str, details: dict) -> None:
    try:
        await audit.log_action(user_id=caller.user_id, username=caller.username, action=action, resource_type=rtype,
                               resource_id=rid[:36], details=details, ip_address=caller.ip[:64], result="success",
                               critical=True)
    except audit.AuditWriteError as exc:
        raise _bad("the change could not be recorded in the audit log and was not made", 503) from exc
    request.state.audited = True


def _content(raw) -> dict:
    try:
        return sp.normalize(raw)
    except sp.PolicyError as exc:
        raise _bad(f"policy: {exc}") from exc


async def _policy(session: AsyncSession, policy_id: str) -> Policy:
    row = await session.get(Policy, policy_id)
    if row is None:
        raise _bad("policy not found", 404)
    return row


async def _current(session: AsyncSession, p: Policy) -> PolicyVersion:
    v = await engine.version_row(session, p.id, p.current_version)
    if v is None:
        raise _bad("the policy has no current version", 500)
    return v


def _diff(expected: str, actual: str, name: str) -> str:
    """Unified before (on the host) → after (the policy) diff for one item."""
    if "\n" not in expected and "\n" not in actual:
        return ""
    lines = difflib.unified_diff(actual.splitlines(keepends=True), expected.splitlines(keepends=True),
                                 fromfile=f"{name} (on the host)", tofile=f"{name} (policy)")
    return "".join(lines)[:20000]


def _item_out(i: dict) -> dict:
    return {**i, "diff": _diff(i.get("expected") or "", i.get("actual") or "", i.get("key") or "")}


def _counts(rows: list[PolicyHost], covered: set[str]) -> dict[str, int]:
    out = {"compliant": 0, "drift": 0, "error": 0, "unknown": 0}
    seen = set()
    for r in rows:
        if r.host_id in covered:
            out[r.status if r.status in out else "unknown"] += 1
            seen.add(r.host_id)
    out["unknown"] += len(covered - seen)
    return out


def _policy_out(p: Policy, v: PolicyVersion, *, assignments: list[PolicyAssignment], counts: dict | None = None,
                pending: int = 0) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "drift_action": p.drift_action,
            "current_version": p.current_version, "content_hash": v.content_hash,
            "sections": sp.managed_sections(v.content), "created_by_name": p.created_by_name,
            "updated_at": _iso(p.updated_at), "group_ids": [a.group_id for a in assignments],
            "assignments": [{"id": a.id, "group_id": a.group_id, "created_by_name": a.created_by_name,
                             "created_at": _iso(a.created_at)} for a in assignments],
            "counts": counts or {}, "pending_requests": pending}


async def _assignments(session: AsyncSession, pid: str) -> list[PolicyAssignment]:
    return list((await session.execute(select(PolicyAssignment).where(PolicyAssignment.policy_id == pid)
                                       .order_by(PolicyAssignment.created_at))).scalars().all())


async def _covered_visible(session: AsyncSession, caller: Caller, pid: str) -> tuple[set[str], dict[str, dict]]:
    """(covered host ids the caller may see, inventory by id)."""
    covered = (await engine.coverage(session, [pid])).get(pid, set())
    allowed = await clients.visible_host_ids(caller)
    if allowed is not None:
        covered &= allowed
    inventory = {h["id"]: h for h in await clients.inventory_hosts()} if covered else {}
    return covered, inventory


# ── schema, validation ───────────────────────────────────────────────────────

@router.get("/policies/schema")
async def policy_schema(caller: Caller = Depends(get_caller)):
    """What the editor offers: sections and the keys SeyalRun manages."""
    return {"sections": list(sp.SECTIONS),
            "sshd": {k: {"kind": v[0], **({"values": list(v[1])} if v[0] == "enum" else {}),
                         **({"min": v[1], "max": v[2]} if v[0] == "int" else {})} for k, v in sp.SSHD_KEYS.items()},
            "password": {part: {k: {"min": lo, "max": hi} for k, (lo, hi) in keys.items()}
                         for part, keys in sp.PASSWORD_FILES.items()},
            "file_roots": ["/etc", "/opt", "/srv", "/var/lib/<app>"], "sudoers_path": sp.SUDOERS_PATH,
            "sshd_dropin": sp.SSHD_DROPIN, "drift_actions": list(DRIFT_ACTIONS),
            "approval_required": admin_approval_required(),
            "nightly": {"time": get_settings().posture_policy_check_time,
                        "timezone": get_settings().posture_policy_check_timezone,
                        "stagger_seconds": get_settings().posture_policy_check_stagger_seconds}}


class ValidateIn(BaseModel):
    content: dict


@router.post("/policies/validate")
async def validate_policy(payload: ValidateIn, caller: Caller = Depends(require_admin)):
    """The canonical form, or 400 with what is wrong. Changes nothing."""
    c = _content(payload.content)
    return {"content": c, "content_hash": sp.content_hash(c), "sections": sp.managed_sections(c)}


# ── policies ─────────────────────────────────────────────────────────────────

class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    drift_action: str = Field(default="report", pattern="^(report|auto_fix)$")
    content: dict
    note: str = Field(default="", max_length=1000)


class PolicyEdit(PolicyIn):
    # The version the editor started from: a second editor must not silently overwrite the first.
    expect_version: int = Field(ge=1)


@router.get("/policies")
async def list_policies(caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    policies = (await session.execute(select(Policy).order_by(Policy.name))).scalars().all()
    cover = await engine.coverage(session, [p.id for p in policies]) if policies else {}
    allowed = await clients.visible_host_ids(caller)
    out = []
    for p in policies:
        v = await _current(session, p)
        covered = cover.get(p.id, set()) if allowed is None else cover.get(p.id, set()) & allowed
        rows = (await session.execute(select(PolicyHost).where(PolicyHost.policy_id == p.id))).scalars().all()
        pending = (await session.execute(select(func.count()).select_from(PolicyRequest).where(
            PolicyRequest.policy_id == p.id, PolicyRequest.status == "pending_approval"))).scalar_one()
        out.append(_policy_out(p, v, assignments=await _assignments(session, p.id), counts=_counts(list(rows), covered),
                               pending=pending))
    return {"items": out, "approval_required": admin_approval_required()}


@router.post("/policies", status_code=201)
async def create_policy(payload: PolicyIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    c = _content(payload.content)
    p = Policy(name=payload.name.strip(), description=payload.description, drift_action=payload.drift_action,
               current_version=1, created_by=caller.user_id, created_by_name=caller.username, editor_ids=[caller.user_id])
    session.add(p)
    await session.flush()
    v = PolicyVersion(policy_id=p.id, version=1, content=c, content_hash=sp.content_hash(c), drift_action=p.drift_action,
                      note=payload.note, created_by=caller.user_id, created_by_name=caller.username)
    await _audit(request, caller, "posture.policy.create", "server_policy", p.id,
                 {"name": p.name, "version": 1, "content_hash": v.content_hash, "drift_action": p.drift_action,
                  "sections": sp.managed_sections(c)})
    session.add(v)
    engine.add_event(session, p.id, "created", by=caller.username, detail=f"v1 {v.content_hash[:12]}")
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise _bad("a policy with this name already exists", 409) from exc
    return _policy_out(p, v, assignments=[])


@router.get("/policies/{policy_id}")
async def get_policy(policy_id: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    p = await _policy(session, policy_id)
    v = await _current(session, p)
    versions = (await session.execute(select(PolicyVersion).where(PolicyVersion.policy_id == p.id)
                                      .order_by(PolicyVersion.version.desc()).limit(200))).scalars().all()
    reqs = (await session.execute(select(PolicyRequest).where(PolicyRequest.policy_id == p.id)
                                  .order_by(PolicyRequest.created_at.desc()).limit(50))).scalars().all()
    allowed = await clients.visible_host_ids(caller)
    events = (await session.execute(select(PolicyEvent).where(PolicyEvent.policy_id == p.id)
                                    .order_by(PolicyEvent.id.desc()).limit(300))).scalars().all()
    return {**_policy_out(p, v, assignments=await _assignments(session, p.id)), "content": v.content,
            "note": v.note, "versions": [{"version": x.version, "content_hash": x.content_hash, "note": x.note,
                                          "drift_action": x.drift_action, "created_by_name": x.created_by_name,
                                          "created_at": _iso(x.created_at)} for x in versions],
            "requests": [_request_out(r, caller, allowed) for r in reqs
                         if allowed is None or set(r.host_ids or []) & allowed],
            "events": [{"at": _iso(e.at), "event": e.event, "host_id": e.host_id, "by": e.by, "detail": e.detail}
                       for e in events if allowed is None or e.host_id is None or e.host_id in allowed]}


@router.get("/policies/{policy_id}/versions/{version}")
async def get_version(policy_id: str, version: int, caller: Caller = Depends(get_caller),
                      session: AsyncSession = Depends(get_session)):
    await _policy(session, policy_id)
    v = await engine.version_row(session, policy_id, version)
    if v is None:
        raise _bad("version not found", 404)
    return {"version": v.version, "content": v.content, "content_hash": v.content_hash, "note": v.note,
            "drift_action": v.drift_action, "created_by_name": v.created_by_name, "created_at": _iso(v.created_at)}


@router.put("/policies/{policy_id}")
async def edit_policy(policy_id: str, payload: PolicyEdit, request: Request, caller: Caller = Depends(require_fleet_admin),
                      session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        if payload.expect_version != p.current_version:
            raise _bad(f"the policy is at version {p.current_version} now; reload it and edit again", 409)
        cur = await _current(session, p)
        c = _content(payload.content)
        h = sp.content_hash(c)
        new_version = h != cur.content_hash or payload.drift_action != p.drift_action
        await _audit(request, caller, "posture.policy.update", "server_policy", p.id,
                     {"name": payload.name, "from_version": p.current_version,
                      "version": p.current_version + 1 if new_version else p.current_version, "content_hash": h,
                      "drift_action": payload.drift_action, "note": payload.note[:300]})
        p.name, p.description = payload.name.strip(), payload.description
        if new_version:
            p.current_version += 1
            p.drift_action = payload.drift_action
            session.add(PolicyVersion(policy_id=p.id, version=p.current_version, content=c, content_hash=h,
                                      drift_action=p.drift_action, note=payload.note, created_by=caller.user_id,
                                      created_by_name=caller.username))
            engine.add_event(session, p.id, "edited", by=caller.username,
                             detail=f"v{p.current_version} {h[:12]}" + (f": {payload.note}" if payload.note else ""))
            # Requests for an older version no longer describe what would be applied.
            for r in (await session.execute(select(PolicyRequest).where(
                    PolicyRequest.policy_id == p.id, PolicyRequest.status == "pending_approval"))).scalars().all():
                r.status, r.decided_reason, r.finished_at = "cancelled", f"superseded by v{p.current_version}", engine.now()
        if caller.user_id not in (p.editor_ids or []):
            p.editor_ids = [*(p.editor_ids or []), caller.user_id]
        try:
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise _bad("a policy with this name already exists", 409) from exc
        v = await _current(session, p)
        return _policy_out(p, v, assignments=await _assignments(session, p.id))


@router.delete("/policies/{policy_id}", status_code=204)
async def delete_policy(policy_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                        session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        if await _assignments(session, p.id):
            raise _bad("remove the policy's group assignments first", 409)
        live = (await session.execute(select(func.count()).select_from(PolicyRun).where(
            PolicyRun.policy_id == p.id, PolicyRun.status.in_(engine.LIVE)))).scalar_one()
        if live:
            raise _bad("the policy still has runs in progress", 409)
        await _audit(request, caller, "posture.policy.delete", "server_policy", p.id,
                     {"name": p.name, "version": p.current_version})
        for m in (PolicyVersion, PolicyHost, PolicyRequest, PolicyRun, PolicyEvent):
            await session.execute(delete(m).where(m.policy_id == p.id))
        await session.delete(p)
        await session.commit()
        return Response(status_code=204)


# ── assignments ──────────────────────────────────────────────────────────────

class AssignIn(BaseModel):
    group_id: str = Field(min_length=1, max_length=36)


@router.post("/policies/{policy_id}/assignments", status_code=201)
async def assign(policy_id: str, payload: AssignIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                 session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        mine = await _current(session, p)
        added = await clients.hosts_in_groups({payload.group_id})
        cover = await engine.coverage(session)
        clashes = []
        for o in (await session.execute(select(Policy).where(Policy.id != p.id))).scalars().all():
            shared = added & cover.get(o.id, set())
            if not shared:
                continue
            both = sp.conflicts(mine.content, (await _current(session, o)).content)
            if both:
                clashes.append(f"{o.name!r} ({len(shared)} host(s)): {', '.join(both[:6])}")
        if clashes:
            raise _bad("hosts of this group already follow a policy that manages the same things: " + "; ".join(clashes), 409)
        a = PolicyAssignment(policy_id=p.id, group_id=payload.group_id, created_by=caller.user_id,
                             created_by_name=caller.username)
        await _audit(request, caller, "posture.policy.assign", "server_policy", p.id,
                     {"group_id": payload.group_id, "version": p.current_version, "hosts": len(added)})
        session.add(a)
        engine.add_event(session, p.id, "assigned", by=caller.username, detail=f"group {payload.group_id}")
        try:
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise _bad("the policy is already assigned to this group", 409) from exc
        return {"id": a.id, "group_id": a.group_id, "hosts": len(added)}


@router.delete("/policies/{policy_id}/assignments/{assignment_id}", status_code=204)
async def unassign(policy_id: str, assignment_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                   session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        a = await session.get(PolicyAssignment, assignment_id)
        if a is None or a.policy_id != p.id:
            raise _bad("assignment not found", 404)
        await _audit(request, caller, "posture.policy.unassign", "server_policy", p.id, {"group_id": a.group_id})
        await session.delete(a)
        await session.flush()
        # Hosts keep what was applied; SeyalRun just stops checking them for this policy.
        still = (await engine.coverage(session, [p.id])).get(p.id, set())
        for row in (await session.execute(select(PolicyHost).where(PolicyHost.policy_id == p.id))).scalars().all():
            if row.host_id not in still:
                await session.delete(row)
        engine.add_event(session, p.id, "unassigned", by=caller.username,
                         detail=f"group {a.group_id}; the hosts keep their current settings")
        await session.commit()
        return Response(status_code=204)


# ── compliance ───────────────────────────────────────────────────────────────

def _host_row(hid: str, inv: dict, row: PolicyHost | None, p: Policy, live: dict[str, list[str]]) -> dict:
    items = list(row.items or []) if row else []
    return {"host_id": hid, "hostname": inv.get("name") or (row.hostname if row else "") or hid,
            "status": row.status if row else "unknown", "version": row.version if row else None,
            "stale_version": bool(row and row.version is not None and row.version != p.current_version),
            "drift": sum(1 for i in items if i["status"] == "drift"),
            "errors": sum(1 for i in items if i["status"] == "error"),
            "warnings": sum(1 for i in items if i["status"] == "warn"), "error": row.error if row else "",
            "unmanaged": len(row.unmanaged or []) if row else 0, "checked_at": _iso(row.checked_at) if row else None,
            "applied_at": _iso(row.applied_at) if row else None, "running": live.get(hid, [])}


@router.get("/policies/{policy_id}/hosts")
async def policy_hosts(policy_id: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    p = await _policy(session, policy_id)
    covered, inventory = await _covered_visible(session, caller, p.id)
    rows = {r.host_id: r for r in (await session.execute(select(PolicyHost).where(PolicyHost.policy_id == p.id))).scalars().all()}
    live: dict[str, list[str]] = {}
    for r in (await session.execute(select(PolicyRun).where(PolicyRun.policy_id == p.id,
                                                            PolicyRun.status.in_(engine.LIVE)))).scalars().all():
        live.setdefault(r.host_id, []).append(f"{r.kind}:{r.status}")
    items = [_host_row(hid, inventory.get(hid, {}), rows.get(hid), p, live) for hid in covered]
    items.sort(key=lambda x: ({"error": 0, "drift": 1, "unknown": 2, "compliant": 3}.get(x["status"], 4), x["hostname"]))
    return {"items": items, "counts": _counts(list(rows.values()), covered)}


async def _visible_covered_host(session: AsyncSession, caller: Caller, p: Policy, host_id: str) -> dict:
    inv = await _visible_inventory_host(caller, host_id)
    if host_id not in (await engine.coverage(session, [p.id])).get(p.id, set()):
        raise _bad("this host is not covered by the policy (not an enabled Linux host in an assigned group)", 404)
    return inv


@router.get("/policies/{policy_id}/hosts/{host_id}")
async def policy_host(policy_id: str, host_id: str, caller: Caller = Depends(get_caller),
                      session: AsyncSession = Depends(get_session)):
    p = await _policy(session, policy_id)
    inv = await _visible_inventory_host(caller, host_id)
    row = (await session.execute(select(PolicyHost).where(PolicyHost.policy_id == p.id,
                                                          PolicyHost.host_id == host_id))).scalar_one_or_none()
    runs = (await session.execute(select(PolicyRun).where(PolicyRun.policy_id == p.id, PolicyRun.host_id == host_id)
                                  .order_by(PolicyRun.created_at.desc()).limit(30))).scalars().all()
    live = {host_id: [f"{r.kind}:{r.status}" for r in runs if r.status in engine.LIVE]}
    return {**_host_row(host_id, inv, row, p, live), "items": [_item_out(i) for i in (row.items if row else [])],
            "unmanaged_accounts": list(row.unmanaged or []) if row else [],
            "runs": [{"id": r.id, "kind": r.kind, "trigger": r.trigger, "status": r.status, "version": r.version,
                      "job_run_id": r.job_run_id, "requested_by_name": r.requested_by_name, "error": r.error,
                      "changes": (r.result or {}).get("changes") or [], "backup": (r.result or {}).get("backup") or "",
                      "created_at": _iso(r.created_at), "finished_at": _iso(r.finished_at)} for r in runs]}


@router.get("/hosts/{host_id}/policies")
async def host_policies(host_id: str, caller: Caller = Depends(get_caller), session: AsyncSession = Depends(get_session)):
    """Every policy covering one host, with its compliance (the posture host page)."""
    await _visible_inventory_host(caller, host_id)
    policies = (await session.execute(select(Policy).order_by(Policy.name))).scalars().all()
    cover = await engine.coverage(session, [p.id for p in policies]) if policies else {}
    out = []
    for p in policies:
        if host_id not in cover.get(p.id, set()):
            continue
        row = (await session.execute(select(PolicyHost).where(PolicyHost.policy_id == p.id,
                                                              PolicyHost.host_id == host_id))).scalar_one_or_none()
        out.append({"policy_id": p.id, "name": p.name, "current_version": p.current_version,
                    **{k: v for k, v in _host_row(host_id, {}, row, p, {}).items() if k not in ("hostname",)}})
    return {"items": out}


# ── check now ────────────────────────────────────────────────────────────────

class ReasonIn(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


class ApplyIn(ReasonIn):
    host_ids: list[str] = Field(default_factory=list, max_length=5000)   # empty = every covered host


@router.post("/policies/{policy_id}/check", status_code=202)
async def check_policy(policy_id: str, request: Request, caller: Caller = Depends(require_fleet_admin),
                       session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        covered, _ = await _covered_visible(session, caller, p.id)
        if not covered:
            raise _bad("no host is covered by this policy: assign it to a host group with Linux hosts", 409)
        await _audit(request, caller, "posture.policy.check", "server_policy", p.id,
                     {"hosts": len(covered), "version": p.current_version})
        n = 0
        for i, hid in enumerate(sorted(covered)):
            if await engine.enqueue_check(session, p, hid, trigger="manual", by_id=caller.user_id, by_name=caller.username,
                                          not_before=engine.now() + i * engine.MANUAL_STAGGER):
                n += 1
        engine.add_event(session, p.id, "check_requested", by=caller.username, detail=f"{n} host(s)")
        await session.commit()
        return {"scheduled": n, "hosts": len(covered)}


@router.post("/policies/{policy_id}/hosts/{host_id}/check", status_code=202)
async def check_host(policy_id: str, host_id: str, request: Request, caller: Caller = Depends(require_admin),
                     session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        await _visible_covered_host(session, caller, p, host_id)
        await _audit(request, caller, "posture.policy.check", "server_policy", p.id,
                     {"host_id": host_id, "version": p.current_version})
        run = await engine.enqueue_check(session, p, host_id, trigger="manual", by_id=caller.user_id,
                                         by_name=caller.username)
        await session.commit()
        return {"scheduled": 1 if run else 0, "run_id": run.id if run else None}


# ── apply / fix and their approval ───────────────────────────────────────────

def _request_out(r: PolicyRequest, caller: Caller, allowed: set[str] | None = None) -> dict:
    hosts = [h for h in r.host_ids or [] if allowed is None or h in allowed]
    blocked = caller.user_id in set(r.accountable_ids or [])
    return {"id": r.id, "policy_id": r.policy_id, "version": r.version, "content_hash": r.content_hash, "kind": r.kind,
            "host_ids": hosts, "status": r.status, "reason": r.reason, "requested_by": r.requested_by,
            "requested_by_name": r.requested_by_name, "approved_by_name": r.approved_by_name,
            "approved_at": _iso(r.approved_at), "decided_reason": r.decided_reason,
            "approval": NOT_REQUIRED if r.approved_by and r.approved_by == r.requested_by else (
                "approved by a second admin" if r.approved_by else ""),
            "can_approve": caller.is_admin and not caller.kiosk_host_id and r.status == "pending_approval" and not blocked,
            "approve_blocked_reason": "you asked for it, or created or edited this policy" if blocked else "",
            "created_at": _iso(r.created_at), "finished_at": _iso(r.finished_at)}


async def _request(session: AsyncSession, request: Request, caller: Caller, p: Policy, kind: str, host_ids: list[str],
                   reason: str) -> dict:
    v = await _current(session, p)
    open_ = (await session.execute(select(PolicyRequest).where(
        PolicyRequest.policy_id == p.id, PolicyRequest.status.in_(engine.OPEN_REQUEST)))).scalars().all()
    busy = sorted({h for r in open_ for h in r.host_ids or []} & set(host_ids))
    if busy:
        raise _bad(f"{len(busy)} of these host(s) already have an apply or fix waiting or in progress", 409)
    await _audit(request, caller, f"posture.policy.{kind}", "server_policy", p.id,
                 {"version": v.version, "content_hash": v.content_hash, "hosts": host_ids[:200], "reason": reason[:500],
                  "needs_approval": admin_approval_required(),
                  **({} if admin_approval_required() else {"approval": NOT_REQUIRED})})
    req = await engine.create_request(session, p, kind=kind, host_ids=host_ids, reason=reason, by_id=caller.user_id,
                                      by_name=caller.username, by_admin=caller.is_admin)
    await session.commit()
    if req.status == "pending_approval":
        await clients.notify(user_id=None, severity="medium", title="A server policy change is waiting for approval",
                             source_id=p.id)
    return _request_out(req, caller)


@router.post("/policies/{policy_id}/apply", status_code=202)
async def apply_policy(policy_id: str, payload: ApplyIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                       session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        covered, _ = await _covered_visible(session, caller, p.id)
        hosts = sorted(covered) if not payload.host_ids else list(dict.fromkeys(payload.host_ids))
        outside = [h for h in hosts if h not in covered]
        if outside:
            raise _bad(f"{len(outside)} host(s) are not covered by this policy", 404)
        if not hosts:
            raise _bad("no host is covered by this policy: assign it to a host group with Linux hosts", 409)
        return await _request(session, request, caller, p, "apply", hosts, payload.reason)


@router.post("/policies/{policy_id}/hosts/{host_id}/fix", status_code=202)
async def fix_host(policy_id: str, host_id: str, payload: ReasonIn, request: Request, caller: Caller = Depends(require_admin),
                   session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        p = await _policy(session, policy_id)
        await _visible_covered_host(session, caller, p, host_id)
        return await _request(session, request, caller, p, "fix", [host_id], payload.reason)


@router.get("/policy-requests")
async def list_requests(status_: str | None = Query(default=None, alias="status", max_length=24),
                        limit: int = Query(default=50, ge=1, le=200), caller: Caller = Depends(get_caller),
                        session: AsyncSession = Depends(get_session)):
    q = select(PolicyRequest).order_by(PolicyRequest.created_at.desc()).limit(limit)
    if status_:
        q = q.where(PolicyRequest.status == status_)
    allowed = await clients.visible_host_ids(caller)
    names = {p.id: p.name for p in (await session.execute(select(Policy))).scalars().all()}
    return {"items": [{**_request_out(r, caller, allowed), "policy_name": names.get(r.policy_id, "")}
                      for r in (await session.execute(q)).scalars().all()
                      if allowed is None or set(r.host_ids or []) & allowed]}


class ApproveIn(BaseModel):
    content_hash: str = Field(min_length=64, max_length=64)


@router.post("/policy-requests/{request_id}/approve")
async def approve_request(request_id: str, payload: ApproveIn, request: Request,
                          caller: Caller = Depends(require_fleet_admin), session: AsyncSession = Depends(get_session)):
    async with engine._lock:
        r = await session.get(PolicyRequest, request_id)
        if r is None:
            raise _bad("request not found", 404)
        if r.status != "pending_approval":
            raise _bad(f"the request is {r.status}", 409)
        p = await _policy(session, r.policy_id)
        # Recomputed now: an author or editor added after the request was made is barred too.
        barred = {r.requested_by, *(r.accountable_ids or []), *await engine.accountable(session, p, r.version, r.requested_by)}
        if caller.user_id in barred:
            raise _bad("a different admin must approve this: you asked for it, or created or edited this policy", 403)
        r.accountable_ids = sorted(barred)
        v = await engine.version_row(session, p.id, r.version)
        if payload.content_hash != r.content_hash or v is None or v.content_hash != r.content_hash \
                or sp.content_hash(v.content) != r.content_hash or p.current_version != r.version:
            raise _bad("the policy is not the version you reviewed; reload and review it again", 409)
        await _audit(request, caller, "posture.policy.approve", "server_policy", p.id,
                     {"request_id": r.id, "kind": r.kind, "version": r.version, "content_hash": r.content_hash,
                      "requested_by": r.requested_by, "hosts": len(r.host_ids or [])})
        r.status, r.approved_by, r.approved_by_name, r.approved_at = "approved", caller.user_id, caller.username, engine.now()
        engine.add_event(session, p.id, "approved", by=caller.username, detail=f"{r.kind} v{r.version}")
        await engine.start_request(session, r)
        await session.commit()
        return _request_out(r, caller)


async def _close(request_id: str, request: Request, caller: Caller, session: AsyncSession, action: str, reason: str) -> dict:
    async with engine._lock:
        r = await session.get(PolicyRequest, request_id)
        if r is None:
            raise _bad("request not found", 404)
        if r.status != "pending_approval":
            raise _bad(f"the request is {r.status}", 409)
        await _audit(request, caller, f"posture.policy.{action}", "server_policy", r.policy_id,
                     {"request_id": r.id, "reason": reason[:500]})
        r.status = "rejected" if action == "reject" else "cancelled"
        r.decided_reason, r.finished_at = f"{caller.username}: {reason}"[:2000], engine.now()
        engine.add_event(session, r.policy_id, f"request_{r.status}", by=caller.username, detail=reason)
        await session.commit()
        return _request_out(r, caller)


@router.post("/policy-requests/{request_id}/reject")
async def reject_request(request_id: str, payload: ReasonIn, request: Request, caller: Caller = Depends(require_fleet_admin),
                         session: AsyncSession = Depends(get_session)):
    return await _close(request_id, request, caller, session, "reject", payload.reason)


@router.post("/policy-requests/{request_id}/cancel")
async def cancel_request(request_id: str, payload: ReasonIn, request: Request, caller: Caller = Depends(require_admin),
                         session: AsyncSession = Depends(get_session)):
    r = await session.get(PolicyRequest, request_id)
    if r is not None and caller.kiosk_host_id and r.requested_by != caller.user_id:
        raise _bad("a kiosk session may cancel only its own requests", 403)
    return await _close(request_id, request, caller, session, "cancel", payload.reason)
