"""In-UI notifications: list/read/dismiss + per-user severity preferences.

Every authenticated caller manages only their own notifications/preferences
(scoped by X-User-Id, forwarded by api-gateway) — no role gate beyond auth,
same self-service tier as /auth (see api-gateway rbac.py's _ALWAYS).

A broadcast (user_id NULL) is one row shown to everybody, so nobody's click may
change it for the others: "read" and "dismissed" are kept per user, as marker
rows in this same table (user_id = the user, source_type = one of the two
markers below, source_id = the broadcast's id). Only an admin's dismiss deletes
the broadcast itself. Marker rows are never listed or returned.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, HTTPException, WebSocket, status
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..database import get_session, SessionLocal
from ..deps import get_user_id, get_user_real_role, require_service_token
from ..models import ZANotificationPreference

router = APIRouter(prefix="/notifications", tags=["notifications"], dependencies=[Depends(require_service_token)])

# A failure notification must always reach the user — never mutable via preferences.
_MUTABLE_SEVERITIES = ("info", "medium")

READ_MARK = "_bcast_read"
DISMISSED_MARK = "_bcast_dismissed"

_COLS = "n.id, n.user_id, n.severity, n.title, n.message, n.source_type, n.source_id, n.read_at, n.created_at"


def _marked(kind: str) -> str:
    return ("EXISTS (SELECT 1 FROM za_notifications m WHERE m.user_id = :u "
            f"AND m.source_type = '{kind}' AND m.source_id = n.id)")


# The caller's own rows, plus every broadcast they have not dismissed — a run with
# no resolvable triggering user notifies everyone rather than notifying no one.
_MINE = (f"((n.user_id = :u AND n.source_type NOT IN ('{READ_MARK}', '{DISMISSED_MARK}')) "
         f"OR (n.user_id IS NULL AND NOT {_marked(DISMISSED_MARK)}))")
_IS_READ = f"(n.read_at IS NOT NULL OR (n.user_id IS NULL AND {_marked(READ_MARK)}))"
_ADD_MARK = ("INSERT INTO za_notifications (id, user_id, severity, title, message, source_type, source_id, read_at, created_at) "
             "VALUES (:id, :u, 'info', '', '', :kind, :nid, :now, :now)")


def _out(n, read: bool) -> dict:
    return {
        "id": n.id, "severity": n.severity, "title": n.title, "message": n.message,
        "source_type": n.source_type, "source_id": n.source_id,
        "read": bool(read),
        "created_at": n.created_at.isoformat() if n.created_at else None,
    }


@router.get("")
async def list_notifications(
    unread_only: bool = False,
    limit: int = 50,
    user_id: str = Depends(get_user_id),
    session: AsyncSession = Depends(get_session),
):
    sql = f"SELECT {_COLS}, {_IS_READ} AS is_read FROM za_notifications n WHERE {_MINE}"
    if unread_only:
        sql += f" AND NOT {_IS_READ}"
    # Unread first (regardless of age), newest-first within each group — otherwise
    # an old unread notification can be pushed out of this capped list by newer
    # already-read ones while still counting toward unread_count below, showing a
    # badge the caller can never actually click through to (confirmed live: badge
    # read 9 while the list — sorted purely by recency — showed only 1 item).
    sql += f" ORDER BY (NOT {_IS_READ}) DESC, n.created_at DESC LIMIT :lim"
    rows = (await session.execute(text(sql), {"u": user_id, "lim": min(limit, 200)})).all()
    items = [_out(n, n.is_read) for n in rows]

    unread_count = (await session.execute(
        text(f"SELECT count(*) FROM za_notifications n WHERE {_MINE} AND NOT {_IS_READ}"), {"u": user_id},
    )).scalar_one()
    return {"items": items, "unread_count": unread_count}


async def _own_notification(session: AsyncSession, notif_id: str, user_id: str):
    """The caller's own row or a broadcast they still see; 404 for anything else
    (another user's row, a marker row, a broadcast they dismissed)."""
    n = (await session.execute(
        text(f"SELECT {_COLS}, {_IS_READ} AS is_read FROM za_notifications n WHERE n.id = :id AND {_MINE}"),
        {"id": notif_id, "u": user_id},
    )).first()
    if n is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return n


async def _mark(session: AsyncSession, kind: str, notif_id: str, user_id: str) -> None:
    await session.execute(text(_ADD_MARK), {"id": str(uuid.uuid4()), "u": user_id, "kind": kind,
                                            "nid": notif_id, "now": datetime.now(timezone.utc)})


@router.post("/{notif_id}/read")
async def mark_read(notif_id: str, user_id: str = Depends(get_user_id), session: AsyncSession = Depends(get_session)):
    n = await _own_notification(session, notif_id, user_id)
    if n.user_id is None:
        if not n.is_read:       # read by this user only: the shared row stays as it is
            await _mark(session, READ_MARK, notif_id, user_id)
    else:
        await session.execute(text("UPDATE za_notifications SET read_at = :now WHERE id = :id"),
                              {"id": notif_id, "now": datetime.now(timezone.utc)})
    await session.commit()
    return _out(n, True)


@router.post("/read-all")
async def mark_all_read(user_id: str = Depends(get_user_id), session: AsyncSession = Depends(get_session)):
    now = datetime.now(timezone.utc)
    await session.execute(
        text("UPDATE za_notifications SET read_at = :now WHERE user_id = :u AND read_at IS NULL "
             f"AND source_type NOT IN ('{READ_MARK}', '{DISMISSED_MARK}')"), {"u": user_id, "now": now})
    unread = (await session.execute(
        text(f"SELECT n.id FROM za_notifications n WHERE n.user_id IS NULL AND NOT {_marked(DISMISSED_MARK)} "
             f"AND NOT {_IS_READ} ORDER BY n.created_at, n.id"), {"u": user_id})).all()
    for (notif_id,) in unread:
        await session.execute(text(_ADD_MARK), {"id": str(uuid.uuid4()), "u": user_id, "kind": READ_MARK,
                                                "nid": notif_id, "now": now})
    await session.commit()
    return {"ok": True}


@router.delete("/{notif_id}", status_code=status.HTTP_204_NO_CONTENT)
async def dismiss(
    notif_id: str,
    user_id: str = Depends(get_user_id),
    role: str = Depends(get_user_real_role),
    session: AsyncSession = Depends(get_session),
):
    n = await _own_notification(session, notif_id, user_id)
    if n.user_id is not None:
        await session.execute(text("DELETE FROM za_notifications WHERE id = :id"), {"id": notif_id})
    elif role in ("admin", "superadmin"):
        # Only an admin removes a broadcast for everybody (its markers go with it).
        await session.execute(
            text("DELETE FROM za_notifications WHERE id = :id OR (source_id = :id "
                 f"AND source_type IN ('{READ_MARK}', '{DISMISSED_MARK}'))"), {"id": notif_id})
    else:
        await _mark(session, DISMISSED_MARK, notif_id, user_id)
    await session.commit()


class PreferencesUpdate(BaseModel):
    muted_severities: list[str] = []


@router.get("/preferences")
async def get_preferences(user_id: str = Depends(get_user_id), session: AsyncSession = Depends(get_session)):
    pref = await session.get(ZANotificationPreference, user_id)
    return {"muted_severities": list(pref.muted_severities) if pref else []}


@router.put("/preferences")
async def set_preferences(
    payload: PreferencesUpdate,
    user_id: str = Depends(get_user_id),
    session: AsyncSession = Depends(get_session),
):
    muted = [s for s in payload.muted_severities if s in _MUTABLE_SEVERITIES]
    pref = await session.get(ZANotificationPreference, user_id)
    if pref is None:
        pref = ZANotificationPreference(user_id=user_id, muted_severities=muted)
        session.add(pref)
    else:
        pref.muted_severities = muted
    await session.commit()
    return {"muted_severities": muted}


async def ws_notifications(websocket: WebSocket) -> None:
    """Live delivery — api-gateway's ws_proxy resolves the caller's JWT and forwards
    X-User-Id on the upstream WS handshake (same pattern as the terminal/job-log
    proxies), so identity here is a header read, not a second auth check."""
    user_id = websocket.headers.get("x-user-id", "")
    await websocket.accept()

    async with SessionLocal() as session:
        pref = await session.get(ZANotificationPreference, user_id) if user_id else None
    muted = set(pref.muted_severities) if pref else set()

    settings = get_settings()
    async with aioredis.from_url(settings.redis_url, decode_responses=True) as sub_client:
        async with sub_client.pubsub() as pubsub:
            channels = [f"notifications:{user_id}", "notifications:broadcast"] if user_id else ["notifications:broadcast"]
            await pubsub.subscribe(*channels)
            try:
                while True:
                    msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=25)
                    if msg is None:
                        await websocket.send_text(json.dumps({"type": "ping"}))
                        continue
                    payload = json.loads(msg["data"])
                    # "critical" is never mutable (see PreferencesUpdate above) — this
                    # filter only ever drops info/medium.
                    if payload.get("severity") in muted:
                        continue
                    await websocket.send_text(json.dumps({"type": "notification", **payload}))
            except Exception:
                pass
