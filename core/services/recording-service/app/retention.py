"""Retention: purge recordings older than RECORDING_RETENTION_DAYS.

Recordings tiered to S3 keep their bytes there, so the objects are deleted first
and only rows whose object is really gone lose their pointer. The pointer, not
the format, selects those rows: a row already marked purged whose delete failed
(S3 down) is retried on every run until the object is gone. Reads of a purged
row return no frames whatever the pointer says (see api/recordings.py).
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import storage
from .models import ZARecording

logger = logging.getLogger(__name__)


async def purge_expired(db: AsyncSession, settings: Any) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.recording_retention_days)
    tiered = (await db.execute(
        select(ZARecording.id, ZARecording.storage_key).where(
            ZARecording.created_at < cutoff,
            ZARecording.storage_location == "s3",
            ZARecording.storage_key != "",
        )
    )).all()
    if tiered:
        target = await storage.resolve_recording_s3(settings)
        if target is None:
            logger.error(
                "retention: %d tiered recording(s) past retention but S3 is not reachable; "
                "objects remain, reads are blocked", len(tiered))
        else:
            for rec_id, key in tiered:
                try:
                    await storage.delete_from_s3(key, target)
                except Exception as e:  # noqa: BLE001 - retried next run
                    logger.error("retention: could not delete S3 object for %s: %s", rec_id, type(e).__name__)
                    continue
                await db.execute(
                    update(ZARecording).where(ZARecording.id == rec_id)
                    .values(storage_location="local", storage_key="")
                )
                await db.commit()
    result = await db.execute(
        update(ZARecording)
        .where(ZARecording.created_at < cutoff, ZARecording.format != "purged")
        .values(frames=[], format="purged", size_bytes=0)
    )
    await db.commit()
    return result.rowcount or 0


# Rows whose session terminal-service no longer knows stay empty for good, so the
# backfill walks the table with a cursor (newest first) instead of re-reading the
# same unresolvable rows every hour; it starts over once it reaches the oldest.
_backfill_before: datetime | None = None


async def backfill_owners(db: AsyncSession, settings: Any, limit: int = 500) -> int:
    """Fill owner/host on rows written before 4.1 (or by a writer that omits them).
    Rows whose session terminal-service no longer knows stay empty and keep
    failing closed for non-admins."""
    global _backfill_before
    from .api.recordings import session_info_for

    stmt = select(ZARecording).where(ZARecording.owner_user_id.is_(None))
    if _backfill_before is not None:
        stmt = stmt.where(ZARecording.created_at < _backfill_before)
    rows = (await db.execute(stmt.order_by(ZARecording.created_at.desc()).limit(limit))).scalars().all()
    _backfill_before = rows[-1].created_at if len(rows) == limit else None
    filled = 0
    for row in rows:
        if await session_info_for(row, settings, db) and row.owner_user_id:
            filled += 1
    return filled
