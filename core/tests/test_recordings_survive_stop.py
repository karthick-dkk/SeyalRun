"""A stopping terminal-service waits for the recordings of the sessions it just ended."""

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
