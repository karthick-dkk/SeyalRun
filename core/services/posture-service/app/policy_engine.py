"""Server policy runs (3.0 M5): checks, applies, the nightly sweep, auto-fix.

Everything is a PolicyRun row first, so a restart of this service resumes where it
was. A run is "scheduled" with a not_before time, dispatched to automation-service
(the server_policy executor) once due, then polled until it finishes; its report
becomes the host's compliance row (PolicyHost).

  check   read-only. Manual ("Check now"), nightly (staggered), and after every apply.
  apply   only through a PolicyRequest (Apply, Fix or auto-fix). An admin's request
          is approved at once (libs/adminapproval). Bound to one version's
          content hash: an approval never applies something else.

A host covered by two policies that both manage the same thing (libs/serverpolicy
.conflicts) gets neither: the run fails with the conflict and nothing is changed.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import httpx
from libs import serverpolicy as sp
from libs.adminapproval import NOT_REQUIRED
from sqlalchemy import func, select

from . import clients
from .config import get_settings
from .database import SessionLocal
from .models import Policy, PolicyAssignment, PolicyEvent, PolicyHost, PolicyRequest, PolicyRun, PolicyVersion

logger = logging.getLogger(__name__)

ACTION = "server_policy"
LIVE = ("scheduled", "queued", "awaiting_approval", "running")
OPEN_REQUEST = ("pending_approval", "approved")
_DONE = {"success", "failed", "error", "cancelled", "rejected", "timeout"}
_BUSY = {0, 409, 500, 502, 503, 504}
MAX_TRIES = 10
RELAUNCH_AFTER = timedelta(seconds=60)
BUSY_RETRY = timedelta(seconds=30)
MANUAL_STAGGER = timedelta(seconds=1)
_LABEL_BAD = re.compile(r"[^A-Za-z0-9 ._()-]")
_lock = asyncio.Lock()      # API writes (edit, assign, request, approve) one at a time
_tick_lock = asyncio.Lock()


def now() -> datetime:
    return datetime.now(UTC)


def aware(dt: datetime | None) -> datetime | None:
    return dt.replace(tzinfo=UTC) if dt is not None and dt.tzinfo is None else dt


def add_event(session, policy_id: str, event: str, *, host_id: str | None = None, by: str = "", detail: str = "") -> None:
    session.add(PolicyEvent(policy_id=policy_id, host_id=host_id, event=event, by=by[:200], detail=detail[:4000]))


def label(policy: Policy, version: int) -> str:
    """Goes into the managed files' header comment, so only safe characters."""
    name = _LABEL_BAD.sub("-", policy.name).strip(" .-()") or "policy"
    return f"{name[:100]} v{version}"


async def version_row(session, policy_id: str, version: int) -> PolicyVersion | None:
    return (await session.execute(select(PolicyVersion).where(
        PolicyVersion.policy_id == policy_id, PolicyVersion.version == version))).scalar_one_or_none()


# ── who is covered ───────────────────────────────────────────────────────────

def eligible(inv: dict) -> bool:
    return clients.os_family(inv.get("os_type")) == "linux" and inv.get("enabled") is not False


async def coverage(session, policy_ids: list[str] | None = None) -> dict[str, set[str]]:
    """policy id -> ids of the enabled Linux hosts its groups (and their child groups) hold."""
    q = select(PolicyAssignment)
    if policy_ids is not None:
        q = q.where(PolicyAssignment.policy_id.in_(policy_ids or [""]))
    groups: dict[str, set[str]] = {}
    for a in (await session.execute(q)).scalars().all():
        groups.setdefault(a.policy_id, set()).add(a.group_id)
    if not groups:
        return {pid: set() for pid in policy_ids or []}
    inventory = {h["id"]: h for h in await clients.inventory_hosts()}
    out = {pid: set() for pid in policy_ids or []}
    for pid, gids in groups.items():
        out[pid] = {hid for hid in await clients.hosts_in_groups(gids) if hid in inventory and eligible(inventory[hid])}
    return out


async def conflicts_on(session, policy: Policy, host_id: str, cover: dict[str, set[str]] | None = None) -> list[str]:
    """What this policy would share with another policy on this host."""
    others = (await session.execute(select(Policy).where(Policy.id != policy.id))).scalars().all()
    if not others:
        return []
    cover = cover if cover is not None else await coverage(session)
    mine = await version_row(session, policy.id, policy.current_version)
    out = []
    for o in others:
        if host_id not in cover.get(o.id, set()):
            continue
        theirs = await version_row(session, o.id, o.current_version)
        both = sp.conflicts(mine.content, theirs.content) if mine and theirs else []
        if both:
            out.append(f"policy {o.name!r} also manages {', '.join(both[:6])}")
    return out


# ── runs ─────────────────────────────────────────────────────────────────────

async def live_run(session, policy_id: str, host_id: str, kind: str) -> PolicyRun | None:
    return (await session.execute(select(PolicyRun).where(
        PolicyRun.policy_id == policy_id, PolicyRun.host_id == host_id, PolicyRun.kind == kind,
        PolicyRun.status.in_(LIVE)).limit(1))).scalar_one_or_none()


async def enqueue_check(session, policy: Policy, host_id: str, *, trigger: str, by_id: str, by_name: str,
                        not_before: datetime | None = None) -> PolicyRun | None:
    """A check of the policy's CURRENT version. None when one is already waiting or running."""
    if await live_run(session, policy.id, host_id, "check"):
        return None
    v = await version_row(session, policy.id, policy.current_version)
    run = PolicyRun(policy_id=policy.id, host_id=host_id, kind="check", trigger=trigger, version=v.version,
                    content_hash=v.content_hash, status="scheduled", not_before=not_before or now(),
                    requested_by=by_id, requested_by_name=by_name[:200], result={}, error="", tries=0)
    session.add(run)
    return run


async def accountable(session, policy: Policy, upto_version: int, requester: str) -> list[str]:
    """Everyone who may NOT approve applying this version (F-2): the requester, the
    policy's creator, every editor it ever had, and the author of every version up to
    and including this one (their changes are part of this content)."""
    authors = (await session.execute(select(PolicyVersion.created_by).where(
        PolicyVersion.policy_id == policy.id, PolicyVersion.version <= upto_version))).scalars().all()
    return sorted({requester, policy.created_by, *(policy.editor_ids or []), *authors} - {""})


def approval_of(req: PolicyRequest) -> dict | None:
    """A second admin's approval, as automation-service accepts it in place of its
    per-run production gate. None when the switch made one unnecessary."""
    if not req.approved_by or req.approved_by == req.requested_by:
        return None
    return {"reference": f"policy:{req.id}"[:80], "approved_by": req.approved_by,
            "accountable_user_ids": list(req.accountable_ids or [])}


async def start_request(session, req: PolicyRequest) -> list[PolicyRun]:
    """One apply run per host of an approved request."""
    runs = []
    for i, hid in enumerate(req.host_ids or []):
        run = PolicyRun(policy_id=req.policy_id, host_id=hid, request_id=req.id, kind="apply", trigger="apply",
                        version=req.version, content_hash=req.content_hash, status="scheduled",
                        not_before=now() + i * MANUAL_STAGGER, requested_by=req.requested_by,
                        requested_by_name=req.requested_by_name, result={}, error="", tries=0)
        session.add(run)
        runs.append(run)
    return runs


async def create_request(session, policy: Policy, *, kind: str, host_ids: list[str], reason: str, by_id: str,
                         by_name: str, by_admin: bool) -> PolicyRequest:
    """Apply/fix request for the policy's current version. Approved at once when the
    requester is an admin; otherwise it waits for one."""
    v = await version_row(session, policy.id, policy.current_version)
    waived = by_admin
    req = PolicyRequest(policy_id=policy.id, version=v.version, content_hash=v.content_hash, kind=kind,
                        host_ids=list(dict.fromkeys(host_ids)), status="approved" if waived else "pending_approval",
                        reason=reason[:2000], requested_by=by_id, requested_by_name=by_name[:200],
                        accountable_ids=await accountable(session, policy, v.version, by_id), decided_reason="")
    session.add(req)
    await session.flush()
    add_event(session, policy.id, f"{kind}_requested", by=by_name,
              detail=f"v{v.version} on {len(req.host_ids)} host(s): {reason}"[:4000])
    if waived:
        req.approved_by, req.approved_by_name, req.approved_at = by_id, by_name[:200], now()
        add_event(session, policy.id, "approved", by=by_name, detail=NOT_REQUIRED)
        await start_request(session, req)
    return req


async def _set_host(session, run: PolicyRun, *, status: str, items: list, unmanaged: list | None, error: str,
                    applied: bool) -> None:
    row = (await session.execute(select(PolicyHost).where(
        PolicyHost.policy_id == run.policy_id, PolicyHost.host_id == run.host_id))).scalar_one_or_none()
    if row is None:
        row = PolicyHost(policy_id=run.policy_id, host_id=run.host_id, hostname="", status="unknown", items=[],
                         unmanaged=[], error="", content_hash="")
        session.add(row)
    before = row.status
    row.status, row.items, row.error = status, items, error[:4000]
    if unmanaged is not None:
        row.unmanaged = unmanaged
    row.version, row.content_hash, row.checked_at = run.version, run.content_hash, now()
    if applied:
        row.applied_at = now()
    if before != status:
        add_event(session, run.policy_id, f"host_{status}", host_id=run.host_id, by=run.requested_by_name,
                  detail=f"{run.kind} ({run.trigger}) v{run.version}" + (f": {error[:300]}" if error else ""))


def _tail(run: dict | None) -> str:
    if not run:
        return "the job run no longer exists"
    lines = [str(x).split("] ", 1)[-1] for x in (run.get("output_lines") or [])]
    lines = [x for x in lines if x and not x.startswith("SEYALRUN-") and len(x) < 400 and " " in x
             and not re.fullmatch(r"[A-Za-z0-9+/=]+", x)]
    return " / ".join(lines[-3:])[:800] or f"exit code {run.get('exit_code')}"


async def _fail(session, run: PolicyRun, error: str) -> None:
    run.status, run.error, run.finished_at = "failed", error[:4000], now()
    await _set_host(session, run, status="error", items=[], unmanaged=None, error=error, applied=False)
    await _request_progress(session, run)


async def _request_progress(session, run: PolicyRun) -> None:
    if not run.request_id:
        return
    req = await session.get(PolicyRequest, run.request_id)
    if req is None or req.status != "approved":
        return
    left = (await session.execute(select(func.count()).select_from(PolicyRun).where(
        PolicyRun.request_id == req.id, PolicyRun.status.in_(LIVE), PolicyRun.id != run.id))).scalar_one()
    if not left:
        req.status, req.finished_at = "done", now()


async def dispatch(run_id: str, cover: dict[str, set[str]] | None = None) -> None:
    """Start one due run in automation-service."""
    async with SessionLocal() as session:
        run = await session.get(PolicyRun, run_id)
        if run is None or run.status != "scheduled":
            return
        policy = await session.get(Policy, run.policy_id)
        v = await version_row(session, run.policy_id, run.version) if policy else None
        if policy is None or v is None:
            run.status, run.error, run.finished_at = "cancelled", "the policy was deleted", now()
            await session.commit()
            return
        if run.kind == "check" and run.version != policy.current_version:
            # Edited since it was scheduled: check what the hosts should be now.
            cur = await version_row(session, policy.id, policy.current_version)
            run.version, run.content_hash, v = cur.version, cur.content_hash, cur
        if v.content_hash != run.content_hash or sp.content_hash(v.content) != v.content_hash:
            await _fail(session, run, "the policy version does not match its recorded hash; nothing was run")
            await session.commit()
            return
        try:
            # Re-check coverage at dispatch: the group may have been unassigned, or the host
            # moved out of it, since this run was scheduled or its request approved.
            covered = (cover if cover is not None else await coverage(session, [policy.id])).get(policy.id, set())
            clash = await conflicts_on(session, policy, run.host_id, cover) if run.host_id in covered else []
        except Exception as exc:        # inventory down: try again later
            run.not_before, run.error = now() + BUSY_RETRY, str(getattr(exc, "detail", exc))[:300]
            await session.commit()
            return
        if run.host_id not in covered:
            run.status, run.error, run.finished_at = "cancelled", "the host is no longer covered by this policy", now()
            await session.commit()
            return
        if clash:
            await _fail(session, run, "conflict: " + "; ".join(clash) + ". Nothing was changed.")
            await session.commit()
            return
        req = await session.get(PolicyRequest, run.request_id) if run.request_id else None
        if run.kind == "apply" and (req is None or req.status != "approved"):
            run.status, run.error, run.finished_at = "cancelled", "the request is no longer approved", now()
            await session.commit()
            return
        await session.commit()
        try:
            out = await clients.host_op_run(
                action=ACTION, op="policy_check" if run.kind == "check" else "policy_apply",
                args={"content": v.content, "label": label(policy, v.version)}, host_id=run.host_id,
                token=f"pol-{run.id}", requested_by=run.requested_by, approval=approval_of(req) if req else None,
                accountable=list(req.accountable_ids or []) if req else [run.requested_by])
        except clients.UpstreamError as exc:
            run = await session.get(PolicyRun, run_id, populate_existing=True)
            if exc.status in _BUSY and run.tries < MAX_TRIES:
                run.tries += 1
                run.not_before, run.error = now() + BUSY_RETRY, exc.detail[:300]
            else:
                await _fail(session, run, exc.detail)
            await session.commit()
            return
        run = await session.get(PolicyRun, run_id, populate_existing=True)
        run.job_run_id, run.tries, run.started_at, run.error = out["run_id"], run.tries + 1, now(), ""
        run.status = "awaiting_approval" if out.get("status") == "pending_approval" else "queued"
        await session.commit()


async def poll(run_id: str) -> None:
    async with SessionLocal() as session:
        run = await session.get(PolicyRun, run_id)
        if run is None or run.status not in ("queued", "awaiting_approval", "running") or not run.job_run_id:
            return
        await session.commit()
        try:
            job = await clients.job_run(run.job_run_id)
        except httpx.HTTPError:
            return
        status = (job or {}).get("status")
        started = aware(run.started_at) or aware(run.created_at) or now()
        orphaned = status in ("pending", "running") and not job.get("live") and now() - started > RELAUNCH_AFTER
        if job is not None and (orphaned or status in ("error", "timeout")) and run.tries < MAX_TRIES:
            # The follower died, not the operation: same token, the host re-attaches (apply)
            # or simply checks again (check).
            run.status, run.not_before, run.job_run_id = "scheduled", now(), None
            await session.commit()
            return
        timeout = timedelta(minutes=get_settings().posture_policy_run_timeout_minutes)
        if job is not None and status not in _DONE:
            if status != "pending_approval" and now() - started > timeout:
                await _fail(session, run, f"no result after {timeout}; check the run in automation")
            else:
                run.status = {"pending_approval": "awaiting_approval", "running": "running"}.get(status, "queued")
            await session.commit()
            return
        await _finish(session, run, job)
        await session.commit()
        follow = run.kind == "apply"
        drifted = run.kind == "check" and (run.result or {}).get("status") == "drift"
        policy_id, host_id = run.policy_id, run.host_id
    if follow:
        async with SessionLocal() as session:      # "right after every apply"
            policy = await session.get(Policy, policy_id)
            if policy is not None:
                await enqueue_check(session, policy, host_id, trigger="after_apply", by_id=run.requested_by,
                                    by_name=run.requested_by_name)
                await session.commit()
    elif drifted:
        await maybe_auto_fix(policy_id, host_id, run.content_hash)


async def _finish(session, run: PolicyRun, job: dict | None) -> None:
    run.finished_at = now()
    try:
        rep = sp.parse_report((job or {}).get("output_lines") or [])
    except sp.ReportError as exc:
        reason = _tail(job) if job else "the job run no longer exists"
        if job and job.get("status") == "success":
            reason = str(exc)
        if job and job.get("status") in ("rejected", "cancelled"):
            reason = f"the run was {job['status']} in automation"
        await _fail(session, run, reason)
        return
    status = sp.report_status(rep)
    items = [i for i in rep["items"] if i["status"] != "ok"]
    run.result = {"status": status, "changed": rep["changed"], "changes": rep["changes"][:500],
                  "backup": rep["backup"], "exit_code": (job or {}).get("exit_code"),
                  "items": items[:500]}
    run.status = "ok" if job.get("status") == "success" else "failed"
    run.error = "" if run.status == "ok" else (
        "refused: nothing was changed" if job.get("exit_code") == 65 else
        "applied, but the host still differs from the policy" if job.get("exit_code") == 3 else _tail(job))
    await _set_host(session, run, status=status, items=items[:500],
                    unmanaged=rep["unmanaged"][:500] if rep["unmanaged"] or run.kind == "check" else None,
                    error=run.error, applied=bool(rep["changed"]))
    if run.kind == "apply":
        add_event(session, run.policy_id, "applied" if run.status == "ok" else "apply_failed", host_id=run.host_id,
                  by=run.requested_by_name,
                  detail=f"v{run.version}: {rep['changed']} change(s)" + (f"; {run.error}" if run.error else "")
                  + (f"; backups in {rep['backup']}" if rep["backup"] else ""))
    await _request_progress(session, run)


async def maybe_auto_fix(policy_id: str, host_id: str, content_hash: str) -> None:
    """A check found drift on a policy set to auto-fix. Asks for the fix in the name of
    whoever wrote the version in force, so the switch decides: with approvals on it
    waits for a second admin like any other fix. At most once a day per host and version,
    so a fix that cannot hold does not loop."""
    async with SessionLocal() as session:
        policy = await session.get(Policy, policy_id)
        if policy is None or policy.drift_action != "auto_fix":
            return
        v = await version_row(session, policy.id, policy.current_version)
        if v is None or v.content_hash != content_hash:
            return
        recent = (await session.execute(select(PolicyRequest).where(
            PolicyRequest.policy_id == policy.id, PolicyRequest.content_hash == content_hash,
            PolicyRequest.created_at >= now() - timedelta(days=1)))).scalars().all()
        if any(host_id in (r.host_ids or []) and (r.status in OPEN_REQUEST or r.kind == "auto_fix") for r in recent):
            return
        if await live_run(session, policy.id, host_id, "apply"):
            return
        req = await create_request(session, policy, kind="auto_fix", host_ids=[host_id], by_id=v.created_by,
                                   by_name=v.created_by_name, reason="drift found by a check; the policy is set to auto-fix",
                                   by_admin=True)
        await session.commit()
        waiting = req.status == "pending_approval"
    if waiting:
        await clients.notify(user_id=None, severity="medium", title="A server policy fix is waiting for approval",
                             source_id=policy_id)


# ── nightly sweep ────────────────────────────────────────────────────────────

_nightly_done: datetime | None = None     # tonight's sweep is scheduled (also when it found no host)


def nightly_start(day_now: datetime) -> datetime | None:
    """Today's start time of the nightly check in the configured zone, or None when off."""
    s = get_settings()
    at = (s.posture_policy_check_time or "").strip().lower()
    if at in ("", "off"):
        return None
    try:
        hh, mm = (int(x) for x in at.split(":"))
        tz = ZoneInfo(s.posture_policy_check_timezone or "UTC")
    except (ValueError, KeyError) as exc:
        logger.error("POSTURE_POLICY_CHECK_TIME/TIMEZONE is invalid: %s", exc)
        return None
    local = day_now.astimezone(tz)
    return local.replace(hour=hh, minute=mm, second=0, microsecond=0)


async def schedule_nightly(at: datetime | None = None) -> int:
    """Once a day after the configured time: one check per covered host and policy,
    one host every POSTURE_POLICY_CHECK_STAGGER_SECONDS. Returns how many were scheduled."""
    global _nightly_done
    at = at or now()
    start = nightly_start(at)
    if start is None or at < start or _nightly_done == start:
        return 0
    async with SessionLocal() as session:
        done = (await session.execute(select(func.count()).select_from(PolicyRun).where(
            PolicyRun.trigger == "nightly", PolicyRun.created_at >= start.astimezone(UTC)))).scalar_one()
        if done:
            _nightly_done = start
            return 0
        policies = (await session.execute(select(Policy).order_by(Policy.name))).scalars().all()
        if not policies:
            _nightly_done = start
            return 0
        cover = await coverage(session, [p.id for p in policies])
        step = timedelta(seconds=max(0, get_settings().posture_policy_check_stagger_seconds))
        n = 0
        for p in policies:
            # Rows of hosts that left the policy's groups go; their history stays in events.
            for row in (await session.execute(select(PolicyHost).where(PolicyHost.policy_id == p.id))).scalars().all():
                if row.host_id not in cover.get(p.id, set()):
                    await session.delete(row)
            if not cover.get(p.id):
                continue
            by = (await session.execute(select(PolicyAssignment).where(PolicyAssignment.policy_id == p.id)
                                        .order_by(PolicyAssignment.created_at))).scalars().first()
            for hid in sorted(cover[p.id]):
                if await enqueue_check(session, p, hid, trigger="nightly", by_id=by.created_by,
                                       by_name=by.created_by_name, not_before=at + n * step):
                    n += 1
        await session.commit()
        _nightly_done = start
        logger.info("nightly policy check: %d run(s) scheduled", n)
        return n


# ── loop ─────────────────────────────────────────────────────────────────────

async def tick() -> None:
    # Module switched off (libs/modules): no nightly checks, no applies; results so far are kept.
    from . import clients as _module_clients

    if not await _module_clients.module_enabled("server_policy"):
        return
    async with _tick_lock:
        try:
            await schedule_nightly()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("nightly policy scheduling failed")
        async with SessionLocal() as session:
            due = (await session.execute(select(PolicyRun.id).where(
                PolicyRun.status == "scheduled", PolicyRun.not_before <= now())
                .order_by(PolicyRun.not_before).limit(50))).scalars().all()
            live = (await session.execute(select(PolicyRun.id).where(
                PolicyRun.status.in_(("queued", "awaiting_approval", "running"))))).scalars().all()
        cover = None
        if due:
            try:
                async with SessionLocal() as session:
                    cover = await coverage(session)
            except Exception:
                logger.warning("inventory unavailable; policy runs wait")
                return
        for rid in due:
            try:
                await dispatch(rid, cover)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("policy run %s could not be dispatched", rid)
        for rid in live:
            try:
                await poll(rid)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("policy run %s could not be polled", rid)


async def loop() -> None:
    interval = max(1, get_settings().posture_rollout_tick_seconds)
    while True:
        try:
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("policy tick failed")
        await asyncio.sleep(interval)
