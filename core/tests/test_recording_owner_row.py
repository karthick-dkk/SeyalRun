"""Recording owner and host on the row (4.1): ingest stores them, reads use them
without calling terminal-service, rows written without them fall back to one
lookup that fills the row, and an unknown owner still hides the recording from
non-admins. Real handlers on in-memory SQLite; skipped without the service deps.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

for _mod in ("aiosqlite", "fastapi", "sqlalchemy"):
    pytest.importorskip(_mod)


SVC = Path(__file__).resolve().parent.parent / "services/recording-service"


@pytest.fixture()
def recsvc(monkeypatch):
    """Import recording-service's `app` package without leaking it to other tests."""
    for k, v in {"DB_ENGINE": "postgres", "DB_PASSWORD": "x", "SERVICE_JWT_SECRET": "x" * 40,
                 "LOG_PATH": "/dev/null"}.items():
        monkeypatch.setenv(k, v)
    saved = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in saved:
        del sys.modules[k]
    sys.path.insert(0, str(SVC))
    try:
        import app.models as models
        import app.retention as retention
        import app.storage as storage
        import app.api.recordings as recordings
        import app.api.internal as internal
        yield SimpleNamespace(models=models, retention=retention, storage=storage, recordings=recordings, internal=internal)
    finally:
        from libs.dbcore import Base
        if "za_recordings" in Base.metadata.tables:
            Base.metadata.remove(Base.metadata.tables["za_recordings"])
        sys.path.remove(str(SVC))
        for k in [k for k in sys.modules if k == "app" or k.startswith("app.")]:
            del sys.modules[k]
        sys.modules.update(saved)


def _settings():
    return SimpleNamespace(
        recording_retention_days=30,
    )


async def _db(models):
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from libs.dbcore import Base

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all, tables=[models.ZARecording.__table__])
    return engine, async_sessionmaker(engine, expire_on_commit=False)


def test_owner_on_row_replaces_per_row_lookups(recsvc, monkeypatch):
    settings = _settings()
    R = recsvc.models.ZARecording
    calls: list[str] = []
    known = {"old": {"id": "old", "user_id": "u1", "username": "alice", "host_id": "h1", "host_name": "web1",
                     "status": "closed", "started_at": None, "ended_at": None}}

    async def terminal(sid, _s):
        calls.append(sid)
        return known.get(sid)

    async def authz(uid, _s):
        return ["h1"] if uid == "u1" else []
    monkeypatch.setattr(recsvc.recordings, "_get_session_info", terminal)
    monkeypatch.setattr(recsvc.recordings, "_get_authorized_host_ids", authz)
    monkeypatch.setattr(recsvc.recordings, "get_settings", lambda: settings)
    W = recsvc.internal.RecordingWrite

    async def run():
        engine, Session = await _db(recsvc.models)
        async with Session() as db:
            # 4.1 writer: owner and host arrive with the frames.
            meta = {"id": "new", "user_id": "u1", "username": "alice", "host_id": "h1", "host_name": "web1",
                    "status": "closed", "started_at": None, "ended_at": None}
            await recsvc.internal.write_recording(
                W(session_id="new", frames=[{"t": 0, "d": "x"}], duration_seconds=1, session=meta), db=db)
            # A session block for another session id is ignored, not trusted.
            await recsvc.internal.write_recording(
                W(session_id="mismatch", frames=[{"t": 0}], duration_seconds=1, session={**meta, "id": "other"}), db=db)
            # A malformed block (null host) keeps the recording and is ignored.
            r = await recsvc.internal.write_recording(
                W(session_id="badblock", frames=[{"t": 0}], duration_seconds=1,
                  session={**meta, "id": "badblock", "host_id": None}), db=db)
            assert r["created"] is True
            # Pre-4.1 writers (old terminal-service, the Rust port) send no owner.
            await recsvc.internal.write_recording(W(session_id="old", frames=[{"t": 0}], duration_seconds=1), db=db)
            await recsvc.internal.write_recording(W(session_id="gone", frames=[{"t": 0}], duration_seconds=1), db=db)

        from sqlalchemy import select
        async with Session() as db:
            rows = {r.session_id: r for r in (await db.execute(select(R))).scalars()}
        assert (rows["new"].owner_user_id, rows["new"].host_id) == ("u1", "h1")
        assert rows["new"].session_meta["host_name"] == "web1"
        assert rows["mismatch"].owner_user_id is None
        assert rows["badblock"].owner_user_id is None and rows["badblock"].frames == [{"t": 0}]
        assert rows["old"].owner_user_id is None

        # Admin list: only the rows without an owner are looked up.
        async with Session() as db:
            out = await recsvc.recordings.list_recordings(user_id="admin", role="admin", db=db)
        assert sorted(calls) == ["badblock", "gone", "mismatch", "old"]
        assert {r.session_id: (r.session_info or {}).get("username") for r in out}["new"] == "alice"

        # The lookup filled "old"; a second list asks terminal-service only for the unknown ones.
        calls.clear()
        async with Session() as db:
            await recsvc.recordings.list_recordings(user_id="admin", role="admin", db=db)
        assert sorted(calls) == ["badblock", "gone", "mismatch"]
        async with Session() as db:
            old = (await db.execute(select(R).where(R.session_id == "old"))).scalar_one()
            assert (old.owner_user_id, old.host_id) == ("u1", "h1")

        # Non-admin: sees own rows; an owner nobody can prove stays hidden (fail closed).
        async with Session() as db:
            mine = await recsvc.recordings.list_recordings(user_id="u1", role="user", db=db)
        assert sorted(r.session_id for r in mine) == ["new", "old"]
        async with Session() as db:
            gone = (await db.execute(select(R).where(R.session_id == "gone"))).scalar_one()
            with pytest.raises(Exception) as e:
                await recsvc.recordings.get_recording_frames(gone.id, user_id="u1", role="user", db=db)
            assert getattr(e.value, "status_code", None) == 403
            newrow = (await db.execute(select(R).where(R.session_id == "new"))).scalar_one()
            with pytest.raises(Exception) as e:
                await recsvc.recordings.get_recording(newrow.id, user_id="u2", role="user", db=db)
            assert e.value.status_code == 403  # stored owner is u1, u2 has no grant on h1

        # Hourly backfill fills what terminal-service still knows.
        known["mismatch"] = {**known["old"], "id": "mismatch"}
        recsvc.retention._backfill_before = None
        # limit=1, newest first: "gone" and "badblock" stay unknown; the cursor moves
        # past them instead of retrying them, so the third run reaches "mismatch".
        got = []
        for _ in range(3):
            async with Session() as db:
                got.append(await recsvc.retention.backfill_owners(db, settings, limit=1))
        assert got == [0, 0, 1], got
        await engine.dispose()

    asyncio.run(run())
