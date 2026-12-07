"""Retention reaches recordings tiered to S3 (bug in 4.0.0: the S3 object stayed
and /frames kept serving it after the row was marked purged).

Runs the real purge and the real frames handler against an in-memory SQLite DB
and a moto S3 bucket. Opt-in by dependency: skipped when moto/aiosqlite/boto3
or the service deps are missing (CI installs only the minimal set).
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

for _mod in ("moto", "aiosqlite", "boto3", "fastapi", "sqlalchemy"):
    pytest.importorskip(_mod)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

SVC = Path(__file__).resolve().parent.parent / "services/recording-service"
BUCKET = "rec-test"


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
        yield SimpleNamespace(models=models, retention=retention, storage=storage, recordings=recordings)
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
        recording_retention_days=30, s3_bucket=BUCKET, s3_region="us-east-1",
        s3_access_key_id="testing", s3_secret_access_key="testing", s3_endpoint_url="",
    )


async def _db(models):
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from libs.dbcore import Base

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all, tables=[models.ZARecording.__table__])
    return engine, async_sessionmaker(engine, expire_on_commit=False)


def _put(s3, key):
    s3.put_object(Bucket=BUCKET, Key=key, Body=gzip.compress(json.dumps([[0.1, "o", "secret"]]).encode()))


def _keys(s3):
    return sorted(o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET).get("Contents", []))


@mock_aws
def test_purge_deletes_tiered_objects_and_frames_stop_serving(recsvc, monkeypatch):
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket=BUCKET)
    settings = _settings()
    old = datetime.now(timezone.utc) - timedelta(days=90)
    new = datetime.now(timezone.utc) - timedelta(days=1)
    R = recsvc.models.ZARecording

    async def resolve(_s):
        return settings
    monkeypatch.setattr(recsvc.storage, "resolve_recording_s3", resolve)

    async def run():
        engine, Session = await _db(recsvc.models)
        async with Session() as db:
            db.add_all([
                R(id="old-s3", session_id="s1", frames=[], storage_location="s3",
                  storage_key="recordings/old-s3.json.gz", created_at=old),
                R(id="old-local", session_id="s2", frames=[[0.1, "o", "x"]], created_at=old),
                R(id="new-s3", session_id="s3", frames=[], storage_location="s3",
                  storage_key="recordings/new-s3.json.gz", created_at=new),
            ])
            await db.commit()
        _put(s3, "recordings/old-s3.json.gz")
        _put(s3, "recordings/new-s3.json.gz")

        # 1. S3 down: the row is still marked purged, the object survives, the pointer stays.
        async def boom(*_a, **_k):
            raise RuntimeError("s3 down")
        monkeypatch.setattr(recsvc.storage, "delete_from_s3", boom)
        async with Session() as db:
            assert await recsvc.retention.purge_expired(db, settings) == 2
        assert _keys(s3) == ["recordings/new-s3.json.gz", "recordings/old-s3.json.gz"]
        async with Session() as db:
            row = await db.get(R, "old-s3")
            assert (row.format, row.storage_location) == ("purged", "s3")

        # 2. A purged row with its pointer still set serves no frames.
        async def sess(_sid, _s):
            return {"user_id": "u1", "host_id": "h1"}
        monkeypatch.setattr(recsvc.recordings, "_get_session_info", sess)
        monkeypatch.setattr(recsvc.recordings, "get_settings", lambda: settings)
        async with Session() as db:
            out = await recsvc.recordings.get_recording_frames("old-s3", user_id="u1", role="admin", db=db)
        assert out["frames"] == []

        # 3. S3 back: the next run deletes the object and clears the pointer; nothing newly purged.
        monkeypatch.undo()
        monkeypatch.setattr(recsvc.storage, "resolve_recording_s3", resolve)
        async with Session() as db:
            assert await recsvc.retention.purge_expired(db, settings) == 0
        assert _keys(s3) == ["recordings/new-s3.json.gz"]
        async with Session() as db:
            row = await db.get(R, "old-s3")
            assert (row.storage_location, row.storage_key) == ("local", "")
            fresh = await db.get(R, "new-s3")
            assert (fresh.format, fresh.storage_location) == ("frames_v1", "s3")
            local = await db.get(R, "old-local")
            assert (local.format, local.frames, local.size_bytes) == ("purged", [], 0)
        await engine.dispose()

    asyncio.run(run())
