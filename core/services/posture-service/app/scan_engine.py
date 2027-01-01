"""CIS scans that SeyalRun runs itself (4.3): on demand, and on a schedule.

A scan is a ComplianceScan row first, so a restart resumes where it was: "scheduled" with a
not_before time, started in automation-service (the benchmark_scan executor) when it is due,
polled until it ends. Its result is then stored like an imported file (compliance_engine.store).

Which scanner, content and profile are used is decided on the host by a fixed script, from
what is installed there. This service names the host and the level."""

from __future__ import annotations

import asyncio
import hashlib
import io
import logging
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

import httpx
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from . import audit, benchmarks, clients, compliance_engine, scan_result
from .config import get_settings
from .database import SessionLocal
from .models import ComplianceScan, ComplianceSchedule
from .policy_engine import BUSY_RETRY, MANUAL_STAGGER, MAX_TRIES, RELAUNCH_AFTER, _BUSY, _DONE, _tail, aware, eligible, now

logger = logging.getLogger(__name__)

ACTION, OP = "benchmark_scan", "cis_scan"
WAITING = ("queued", "awaiting_approval", "running")
LIVE = ("scheduled", *WAITING)
MAX_AT_ONCE = 5                         # a scan reads much of the host's disk, and its result is about 2 MB
KEEP_PER_HOST = 20                      # finished rows; the results themselves are BenchmarkRun rows
TIMEOUT = timedelta(hours=3)            # the script gives up after 90 minutes, or 10 more behind another scan
SCHEDULE_ID = "default"
_tick_lock = asyncio.Lock()


async def lock(session: AsyncSession) -> None:
    """Scans are requested by one caller at a time, so a host never gets two (PostgreSQL)."""
    if session.bind.dialect.name == "postgresql":
        await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": 7_430_003})


async def targets(host_ids: list[str], group_ids: list[str]) -> tuple[dict[str, str], list[str]]:
    """(host id -> name) of the enabled Linux hosts that were asked for, and the ids that are none.
    Neither hosts nor groups: every enabled Linux host."""
    linux = {h["id"]: str(h.get("name") or h["id"]) for h in await clients.inventory_hosts() if eligible(h)}
    if not host_ids and not group_ids:
        return dict(sorted(linux.items())), []
    wanted = set(host_ids)
    if group_ids:
        wanted |= set(await clients.hosts_in_groups(set(group_ids))) & linux.keys()
    return {h: linux[h] for h in sorted(wanted) if h in linux}, sorted(wanted - linux.keys())


async def enqueue(session: AsyncSession, hosts: dict[str, str], *, level: int, trigger: str, by_id: str, by_name: str,
                  step: timedelta) -> tuple[list[ComplianceScan], list[str]]:
    """One scan per host, and the ids of hosts that already wait for one. The caller holds the lock and commits."""
    busy = set((await session.execute(select(ComplianceScan.host_id).where(ComplianceScan.status.in_(LIVE)))).scalars())
    start, rows = now(), []
    for host_id, name in hosts.items():
        if host_id not in busy:
            rows.append(ComplianceScan(host_id=host_id, hostname=name[:255], level=level, trigger=trigger, status="scheduled",
                                       not_before=start + len(rows) * step, tries=0, error="", requested_by=by_id,
                                       requested_by_name=by_name[:200]))
            session.add(rows[-1])
    await session.flush()
    return rows, [h for h in hosts if h in busy]


# ── schedule ─────────────────────────────────────────────────────────────────

def _zone() -> ZoneInfo:
    try:
        return ZoneInfo(get_settings().posture_policy_check_timezone or "UTC")
    except (ValueError, KeyError, OSError):
        logger.error("POSTURE_POLICY_CHECK_TIMEZONE is invalid; the scan schedule uses UTC")
        return ZoneInfo("UTC")


def _at(day: date, hour: int, tz: ZoneInfo) -> datetime:
    return datetime(day.year, day.month, day.day, hour, tzinfo=tz).astimezone(UTC)


def next_run(after: datetime, hour: int, tz: ZoneInfo) -> datetime:
    """The next time the clock in `tz` shows that hour."""
    day = after.astimezone(tz).date()
    first = _at(day, hour, tz)
    return first if first > after else _at(day + timedelta(days=1), hour, tz)


def following(due: datetime, at: datetime, every_days: int, hour: int, tz: ZoneInfo) -> datetime:
    """After the run that was due: every_days later. Missed ones (this service was down) are not made up for."""
    later = _at(due.astimezone(tz).date() + timedelta(days=every_days), hour, tz)
    return later if later > at else next_run(at, hour, tz)


async def run_schedule(at: datetime | None = None) -> int:
    at = at or now()
    async with SessionLocal() as session:
        plan = await session.get(ComplianceSchedule, SCHEDULE_ID)
        if plan is None or not plan.enabled or plan.next_run_at is None or aware(plan.next_run_at) > at:
            return 0
        hosts, _ = await targets([], list(plan.group_ids or []))
        await lock(session)
        step = timedelta(seconds=max(0, get_settings().posture_policy_check_stagger_seconds))
        rows, _ = await enqueue(session, hosts, level=plan.level, trigger="schedule", by_id=plan.updated_by,
                                by_name=plan.updated_by_name, step=step)
        plan.next_run_at = following(aware(plan.next_run_at), at, plan.every_days, plan.hour, _zone())
        await session.commit()
        logger.info("compliance schedule: %d scan(s) requested", len(rows))
        return len(rows)


# ── one scan ─────────────────────────────────────────────────────────────────

async def _end(scan_id: str, status: str, error: str = "", run_id: str | None = None) -> None:
    async with SessionLocal() as session:
        scan = await session.get(ComplianceScan, scan_id)
        if scan is None:
            return
        scan.status, scan.error, scan.run_id, scan.finished_at = status, error[:4000], run_id, now()
        await session.flush()
        old = (await session.execute(select(ComplianceScan.id).where(
            ComplianceScan.host_id == scan.host_id, ComplianceScan.status.not_in(LIVE))
            .order_by(ComplianceScan.created_at.desc(), ComplianceScan.id.desc()).offset(KEEP_PER_HOST))).scalars().all()
        if old:
            await session.execute(delete(ComplianceScan).where(ComplianceScan.id.in_(old)))
        await session.commit()


async def dispatch(scan_id: str, linux: set[str]) -> None:
    """Start one due scan in automation-service. linux: the ids of the enabled Linux hosts.
    The row stays locked during the call: a cancel waits, so it never leaves a run behind that goes on."""
    ended = None
    async with SessionLocal() as session:
        scan = (await session.execute(select(ComplianceScan).where(ComplianceScan.id == scan_id).with_for_update())).scalar_one_or_none()
        if scan is None or scan.status != "scheduled":
            return
        if scan.host_id not in linux:
            ended = ("cancelled", "the host is no longer an enabled Linux host")
        else:
            try:
                out = await clients.host_op_run(action=ACTION, op=OP, args={"level": scan.level}, host_id=scan.host_id,
                                                token=f"scan-{scan.id}", requested_by=scan.requested_by, approval=None,
                                                accountable=[scan.requested_by])
                scan.tries += 1
                scan.job_run_id, scan.started_at, scan.error = out["run_id"], now(), ""
                scan.status = "awaiting_approval" if out.get("status") == "pending_approval" else "queued"
            except clients.UpstreamError as exc:
                if exc.status not in _BUSY or scan.tries >= MAX_TRIES:
                    ended = ("failed", exc.detail)
                else:
                    scan.tries += 1
                    scan.not_before, scan.error = now() + BUSY_RETRY, exc.detail[:300]
        await session.commit()
    if ended:
        await _end(scan_id, *ended)


async def poll(scan_id: str) -> None:
    async with SessionLocal() as session:
        scan = await session.get(ComplianceScan, scan_id)
    if scan is None or scan.status not in WAITING or not scan.job_run_id:
        return
    try:
        job = await clients.job_run(scan.job_run_id)
    except httpx.HTTPError:
        return
    status = (job or {}).get("status")
    started = aware(scan.started_at) or aware(scan.created_at) or now()
    orphaned = status in ("pending", "running") and not job.get("live") and now() - started > RELAUNCH_AFTER
    change = None
    if job is not None and (orphaned or status in ("error", "timeout")) and scan.tries < MAX_TRIES:
        # The follower ended, not the scan: with the same token the next run picks it up on the host.
        change = {"status": "scheduled", "not_before": now(), "job_run_id": None}
    elif job is not None and status not in _DONE:
        if status != "pending_approval" and now() - started > TIMEOUT:
            await _end(scan_id, "failed", f"no result after {TIMEOUT}; check the run in automation")
            return
        change = {"status": {"pending_approval": "awaiting_approval", "running": "running"}.get(status, "queued")}
    if change is None:
        await finish(scan, job)
        return
    async with SessionLocal() as session:
        row = await session.get(ComplianceScan, scan_id)
        if row is not None and row.status in WAITING:
            for k, v in change.items():
                setattr(row, k, v)
            await session.commit()


async def finish(scan: ComplianceScan, job: dict | None) -> None:
    status, lines = (job or {}).get("status"), (job or {}).get("output_lines") or []
    if status != "success":
        reason = f"the run was {status} in automation" if status in ("rejected", "cancelled") else scan_result.error_of(lines) or _tail(job)
        await _end(scan.id, "failed", reason)
        return
    try:
        raw = await asyncio.to_thread(scan_result.read, lines)
        rep = await asyncio.to_thread(benchmarks.parse, io.BytesIO(raw))
        if rep.level != scan.level:
            raise scan_result.ScanResultError(f"the result is not one of a CIS Level {scan.level} profile")
        if all(r.result == "notapplicable" for r in rep.rules):
            # What content for a related distribution answers, with exit code 0.
            raise scan_result.ScanResultError("every rule was reported as not applicable: the scan content is not made for this host")
    except (scan_result.ScanResultError, benchmarks.BenchmarkError) as exc:
        await _end(scan.id, "failed", str(exc))
        return
    except Exception:
        logger.exception("the result of scan %s could not be read", scan.id)
        await _end(scan.id, "failed", "the scan result could not be read")
        return
    sha = hashlib.sha256(raw).hexdigest()
    async with SessionLocal() as session:
        run = await compliance_engine.store(session, rep, {"id": scan.host_id, "name": scan.hostname}, sha, scan.requested_by,
                                            scan.requested_by_name)
        run_id = run.id
        await session.commit()
        kept = await compliance_engine.find_run(session, scan.host_id, sha) is not None
    if kept:
        await _end(scan.id, "done", run_id=run_id)
    else:
        await _end(scan.id, "failed", "five newer scans of this profile are stored: is the clock of the host right?")
    await audit.log_action(user_id=scan.requested_by, username=scan.requested_by_name, action="posture.compliance.scan_stored",
                           resource_type="host", resource_id=scan.host_id,
                           details={"scan_id": scan.id, "trigger": scan.trigger, "hostname": scan.hostname, "sha256": sha,
                                    "profile": rep.profile_id[:200], "counts": rep.counts},
                           result="success" if kept else "failure")
    try:
        await clients.host_op_collected(scan.job_run_id)
    except clients.UpstreamError as exc:
        logger.warning("the output of job run %s was not cleared: %s", scan.job_run_id, exc.detail)


async def forget_host(session: AsyncSession, host_id: str) -> None:
    await session.execute(delete(ComplianceScan).where(ComplianceScan.host_id == host_id))


# ── loop ─────────────────────────────────────────────────────────────────────

async def _ids(*where, order=ComplianceScan.created_at, limit: int | None = None) -> list[str]:
    async with SessionLocal() as session:
        return list((await session.execute(select(ComplianceScan.id).where(*where).order_by(order, ComplianceScan.id).limit(limit))).scalars())


async def tick() -> None:
    if not await clients.module_enabled("compliance"):      # switched off: nothing is started; results stay
        return
    async with _tick_lock:
        try:
            await run_schedule()
        except Exception:
            logger.exception("the compliance schedule failed")
        for sid in await _ids(ComplianceScan.status.in_(WAITING)):
            try:
                await poll(sid)
            except Exception:
                logger.exception("scan %s could not be polled", sid)
        async with SessionLocal() as session:
            busy = (await session.execute(select(func.count()).select_from(ComplianceScan).where(
                ComplianceScan.status.in_(("queued", "running"))))).scalar_one()
        if busy >= MAX_AT_ONCE:
            return
        due = await _ids(ComplianceScan.status == "scheduled", ComplianceScan.not_before <= now(),
                         order=ComplianceScan.not_before, limit=MAX_AT_ONCE - busy)
        if not due:
            return
        try:
            linux = {h["id"] for h in await clients.inventory_hosts() if eligible(h)}
        except Exception:
            logger.warning("inventory unavailable; compliance scans wait")
            return
        for sid in due:
            try:
                await dispatch(sid, linux)
            except Exception:
                logger.exception("scan %s could not be started", sid)


async def loop() -> None:
    interval = max(1, get_settings().posture_rollout_tick_seconds)
    while True:
        try:
            await tick()
        except Exception:
            logger.exception("compliance scan tick failed")
        await asyncio.sleep(interval)
