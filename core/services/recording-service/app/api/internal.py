"""Internal API — called by terminal-service to write recordings after session close."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..database import get_session
from ..deps import require_service_token, signed_caller
from ..models import ZARecording
from ..retention import purge_expired
from .. import storage

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal", tags=["internal"], dependencies=[Depends(require_service_token)])


def _canonical_frames(frames: list[dict]) -> str:
    """Stable JSON for hashing — same convention as libs/audithash.canonical.

    Sorted keys and no incidental whitespace, so a hash computed at ingest still
    matches after the value has round-tripped through the database's JSON type.
    """
    return json.dumps(frames, sort_keys=True, separators=(",", ":"), default=str)


@router.get("/recordings/{session_id}/verify")
async def verify_recording(session_id: str, db: AsyncSession = Depends(get_session)):
    """Re-hash the stored frames and compare against the digest taken at ingest."""
    result = await db.execute(select(ZARecording).where(ZARecording.session_id == session_id))
    rec = result.scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="recording not found")

    if not rec.frames_sha256:
        # Predates the column, or the frames were purged by retention.
        return {"ok": False, "reason": "no digest recorded", "session_id": session_id}

    actual = hashlib.sha256(_canonical_frames(rec.frames or []).encode("utf-8")).hexdigest()
    ok = hmac.compare_digest(actual, rec.frames_sha256)
    if not ok:
        logger.error("recording integrity check FAILED", extra={"session_id": session_id})
    return {
        "ok": ok,
        "session_id": session_id,
        "expected": rec.frames_sha256,
        "actual": actual,
    }


class SessionMeta(BaseModel):
    id: str
    user_id: str
    username: str | None = None
    host_id: str
    host_name: str | None = None
    status: str | None = None
    started_at: str | None = None
    ended_at: str | None = None


class RecordingWrite(BaseModel):
    session_id: str
    frames: list[dict]
    duration_seconds: float
    # 4.1 terminal-service; older writers omit it. Not validated here: a bad block
    # must not cost the recording (terminal-service does not read the answer), so
    # it is checked below and ignored when it does not fit.
    session: dict | None = None


@router.post("/recordings", status_code=status.HTTP_201_CREATED, dependencies=[Depends(signed_caller("terminal-service"))])
async def write_recording(payload: RecordingWrite, db: AsyncSession = Depends(get_session)):
    """Upsert recording for a session (terminal-service posts this on session close)."""
    result = await db.execute(select(ZARecording).where(ZARecording.session_id == payload.session_id))
    existing = result.scalar_one_or_none()

    frames_json = payload.frames
    canonical = _canonical_frames(frames_json)
    size_bytes = len(canonical)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    meta = None
    if payload.session is not None:
        try:
            m = SessionMeta.model_validate(payload.session)
            if m.id == payload.session_id:
                meta = m.model_dump()
        except ValidationError:
            logger.warning("recording %s: session block ignored (malformed)", payload.session_id)
    owner = {"owner_user_id": meta["user_id"], "host_id": meta["host_id"], "session_meta": meta} if meta else {}

    if existing:
        for k, v in owner.items():
            setattr(existing, k, v)
        existing.frames = frames_json
        existing.duration_seconds = payload.duration_seconds
        existing.size_bytes = size_bytes
        existing.format = "frames_v1"
        existing.frames_sha256 = digest
        await db.commit()
        return {"id": existing.id, "created": False}
    else:
        rec = ZARecording(
            id=str(uuid.uuid4()),
            session_id=payload.session_id,
            frames=frames_json,
            duration_seconds=payload.duration_seconds,
            size_bytes=size_bytes,
            frames_sha256=digest,
            **owner,
        )
        db.add(rec)
        await db.commit()
        return {"id": rec.id, "created": True}


@router.post("/housekeeping/purge", dependencies=[Depends(signed_caller("automation-service"))])
async def housekeeping_purge(db: AsyncSession = Depends(get_session)):
    """Purge recordings older than RECORDING_RETENTION_DAYS (keeps the audit row; deletes tiered S3 objects)."""
    return {"purged": await purge_expired(db, get_settings())}


@router.post("/housekeeping/tier", dependencies=[Depends(signed_caller("automation-service"))])
async def housekeeping_tier(db: AsyncSession = Depends(get_session)):
    """Move local recordings older than RECORDING_TIER_AFTER_DAYS to S3 (no-op if S3 unconfigured)."""
    settings = get_settings()
    s3_target = await storage.resolve_recording_s3(settings)
    if s3_target is None:
        return {"tiered": 0, "skipped": "recordings not routed to s3"}
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.recording_tier_after_days)
    result = await db.execute(
        select(ZARecording).where(
            ZARecording.created_at < cutoff,
            ZARecording.storage_location == "local",
            ZARecording.format == "frames_v1",
        )
    )
    tiered = 0
    for rec in result.scalars().all():
        if not rec.frames:
            continue
        key = await storage.write_to_s3(rec.id, rec.frames, s3_target)
        rec.storage_location = "s3"
        rec.storage_key = key
        rec.tiered_at = datetime.now(timezone.utc)
        rec.frames = []
        tiered += 1
    await db.commit()
    return {"tiered": tiered}
