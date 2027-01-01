"""A session ends and its recording is sent, also when the browser has stopped reading, and a
stopping terminal-service waits for it."""

from __future__ import annotations

import asyncio
import importlib
import sys
from pathlib import Path

import pytest

for _mod in ("fastapi", "sqlalchemy", "asyncssh", "redis", "httpx", "pydantic_settings"):
    pytest.importorskip(_mod)

SVC = Path(__file__).resolve().parent.parent / "services/terminal-service"


@pytest.fixture()
def main(monkeypatch):
    for k, v in {"DB_PASSWORD": "x", "SERVICE_JWT_SECRET": "x" * 40, "LOG_PATH": "/dev/null"}.items():
        monkeypatch.setenv(k, v)
    saved = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in saved:
        del sys.modules[k]
    monkeypatch.syspath_prepend(str(SVC))
    from libs.dbcore import Base
    before = set(Base.metadata.tables)
    try:
        yield importlib.import_module("app.main")
    finally:
        for name in set(Base.metadata.tables) - before:
            Base.metadata.remove(Base.metadata.tables[name])
        for k in [k for k in sys.modules if k == "app" or k.startswith("app.")]:
            del sys.modules[k]
        sys.modules.update(saved)


def test_the_service_waits_for_recordings_when_it_stops(main, monkeypatch):
    terminal = sys.modules["app.ws.terminal"]
    sent = []

    async def slow(session_id, *_):
        await asyncio.sleep(0.2)
        sent.append(session_id)

    async def idle():
        await asyncio.sleep(3600)
    monkeypatch.setattr(terminal, "_post_recording", slow)
    monkeypatch.setattr(main, "_reap_pending_loop", idle)

    async def run():
        async with main.lifespan(main.app):
            terminal._send_recording("s1", [], 1.0, None, None)
            assert sent == []
        assert sent == ["s1"]
        terminal._send_recording("s2", [], 1.0, None, None)
        assert await terminal.drain_recordings(timeout=0.01) == 1       # bounded, and says so
    asyncio.run(run())


class _Browser:
    """Reads the first `reads` frames, then no more: every further send hangs."""
    query_params = {}

    def __init__(self, reads, typed=()):
        self.headers = {"x-service-token": "t", "x-user-id": "u1", "x-user-name": "ann"}
        self.reads, self.typed = reads, list(typed)

    async def accept(self):
        pass

    async def send_text(self, _):
        if self.reads <= 0:
            await asyncio.Event().wait()
        self.reads -= 1

    async def receive_text(self):
        if self.typed:
            return self.typed.pop(0)
        await asyncio.Event().wait()

    async def close(self, code=1000):
        if self.reads <= 0:
            await asyncio.Event().wait()


class _Shell:
    """A remote shell that prints one line and then waits."""
    def __init__(self):
        self.stdout = self.stdin = self
        self.said, self.closed = False, False

    async def read(self, _):
        if not self.said:
            self.said = True
            return b"hello"
        await asyncio.Event().wait()

    def write(self, _):
        pass

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    async def create_process(self, **_):
        return self


@pytest.mark.parametrize("how, status", [("terminated", "terminated"), ("stuck", "closed"), ("expired", "expired")])
def test_a_browser_that_stops_reading_cannot_keep_the_session(main, monkeypatch, how, status):
    import json
    from datetime import datetime, timedelta, timezone

    pytest.importorskip("aiosqlite")
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import StaticPool

    terminal = sys.modules["app.ws.terminal"]
    models = sys.modules["app.models"]
    shell, sent = _Shell(), []

    async def inventory(path, *_a, **_k):
        return {"ip": "10.0.0.1"} if path.startswith("/hosts/") else {
            "username": "root", "secret_type": "password", "secret": {"password": "x"}}

    async def identity(path, *_a, **_k):
        return {"filters": [], "default_deny": False}

    async def yes(*_a, **_k):
        return True

    async def connect(**_):
        return shell

    async def record(session_id, frames, *_):
        sent.append((session_id, [f["d"] for f in frames]))

    async def nothing(*_a, **_k):
        pass

    monkeypatch.setattr(terminal, "verify", lambda *a, **k: {})
    monkeypatch.setattr(terminal, "_inventory_get", inventory)
    monkeypatch.setattr(terminal, "_identity_get", identity)
    monkeypatch.setattr(terminal, "_user_is_active", yes)
    monkeypatch.setattr(terminal.asyncssh, "connect", connect)
    monkeypatch.setattr(terminal, "_post_recording", record)
    monkeypatch.setattr(terminal.audit, "log_action", nothing)
    monkeypatch.setattr(terminal, "_TEARDOWN_STEP_SECONDS", 0.1)
    monkeypatch.setattr(terminal, "_LOOP_STUCK_SECONDS", 0.5 if how == "stuck" else 60)
    until = datetime.now(timezone.utc) - timedelta(seconds=1) if how == "expired" else None
    monkeypatch.setattr(terminal._expiry, "answer_from_resolve", lambda *_: until)

    async def run():
        engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
        maker = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with engine.begin() as c:
                await c.run_sync(models.ZASSHSession.__table__.create)
            async with maker() as db:
                db.add(models.ZASSHSession(id="s1", user_id="u1", host_id="h", credential_id="c"))
                await db.commit()
            monkeypatch.setattr(terminal, "SessionLocal", maker)
            # one output frame is read; the answer to the ping is not
            events, browser = {}, _Browser(1, [json.dumps({"type": "ping"})])
            task = asyncio.create_task(terminal.handle_terminal(browser, "s1", events))
            await asyncio.sleep(0.3)
            if how == "terminated":
                assert not task.done()
                events["s1"].set()
            await asyncio.wait_for(task, 20)
            assert await terminal.drain_recordings(1) == 0
            async with maker() as db:
                return (await db.get(models.ZASSHSession, "s1")).status
        finally:
            await engine.dispose()

    assert asyncio.run(run()) == status
    assert sent == [("s1", ["hello"])] and shell.closed


def test_a_frame_is_never_counted_smaller_than_it_is_sent(main):
    import httpx
    terminal = sys.modules["app.ws.terminal"]
    for data in ("x" * 4096, "\ufffd" * 4096, "\u00e9" * 4096, "\x1b" * 4096, "\U0001f600" * 4096):
        sent = httpx.Request("POST", "http://x", json=[{"t": 12345.678, "d": data}]).content
        assert terminal._frame_size(data) >= len(sent)
