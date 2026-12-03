"""Timed change-request work, once a minute: the 30-minute reminder to the raiser,
an L3 review nobody answered (counts as no objection), and following a linked
patch rollout (rollout running → CR started; finished → CR completed or failed)."""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

from sqlalchemy import select

from . import apptime, clients
from . import changes_core as core
from .database import SessionLocal
from .models import ChangeRequest, PatchRollout, RolloutHost

logger = logging.getLogger(__name__)

TICK_SECONDS = 60
REMIND_BEFORE = timedelta(minutes=30)


async def refresh_zone() -> None:
    if apptime.stale():
        apptime.set_zone((await clients.platform_settings()).get("default_timezone"))


async def remind(session, cr: ChangeRequest) -> None:
    cr.reminded_at = core.now()
    start = apptime.fmt(cr.planned_start, "%H:%M")
    base = await core.app_url()
    links = [("Open CR", f"{base}/#/changes/{cr.id}", "primary"),
             ("Postpone", f"{base}/#/changes/{cr.id}?postpone=1", "plain")] if base else []
    await core.add_event(session, cr, "reminder_sent", by="SeyalRun", detail=f"30 min before start ({start})")
    await core.send(session, cr, "reminder", base=base, links=links,
                    status_line=f"Reminder: your change starts in 30 min ({start}).",
                    footer="Need to move it? Use Postpone on the CR; the approvers are asked again for the new time.")


async def _rollout_rows(session, rollout_id: str) -> list[dict]:
    hosts = (await session.execute(select(RolloutHost).where(RolloutHost.rollout_id == rollout_id)
                                   .order_by(RolloutHost.wave, RolloutHost.hostname))).scalars().all()
    return [{"host": h.hostname or h.host_id, "status": h.status, "detail": (h.error or "")[:300]} for h in hosts]


async def follow_rollout(session, cr: ChangeRequest) -> None:
    r = await session.get(PatchRollout, cr.linked_rollout_id)
    if r is None:
        return
    if cr.status == "scheduled" and r.status in ("running", "paused", "halted", "completed"):
        await core.start(session, cr, "SeyalRun")
    if cr.status != "in_progress":
        return
    if r.status == "completed":
        rows = await _rollout_rows(session, r.id)
        await core.complete(session, cr, "SeyalRun", "success", r.status_reason, rows)
    elif r.status in ("cancelled", "rejected"):
        rows = await _rollout_rows(session, r.id)
        await core.complete(session, cr, "SeyalRun", "failed", f"rollout {r.status}: {r.status_reason}", rows)
    elif r.status == "halted" and not (cr.result or {}).get("halt_noted"):
        cr.result = {**(cr.result or {}), "halt_noted": True}
        await core.post_update(session, cr, "SeyalRun", "bad", f"Rollout halted: {r.status_reason}", [])


async def tick() -> None:
    # Module switched off (libs/modules): no reminders, no expiry, nothing starts on schedule.
    from . import clients as _module_clients

    if not await _module_clients.module_enabled("changes"):
        return
    await refresh_zone()
    at = core.now()
    async with SessionLocal() as session:
        ids = (await session.execute(select(ChangeRequest.id).where(ChangeRequest.status.in_(core.LIVE)))).scalars().all()
    for cid in ids:
        try:
            async with SessionLocal() as session:
                cr = await session.get(ChangeRequest, cid, with_for_update=True)
                if cr is None or cr.status not in core.LIVE:
                    continue
                start = core.aware(cr.planned_start)
                if cr.status == "scheduled" and start and cr.reminded_at is None and start - REMIND_BEFORE <= at < start:
                    await remind(session, cr)
                if cr.status == "review" and cr.review_until and core.aware(cr.review_until) <= at:
                    await core.burn_links(session, cr, step=core.CONSULT_STEP)
                    await core.add_event(session, cr, "no_objection", by="SeyalRun",
                                         detail="no L3 answer in time: counts as no objection")
                    await core.ask_step(session, cr, 0)
                if cr.linked_rollout_id:
                    await follow_rollout(session, cr)
                await session.commit()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("change request %s tick failed", cid)


async def loop() -> None:
    while True:
        try:
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("change request tick failed")
        await asyncio.sleep(TICK_SECONDS)
