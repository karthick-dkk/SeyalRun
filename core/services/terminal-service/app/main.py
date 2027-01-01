from __future__ import annotations

import logging
import asyncio
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, WebSocket
from sqlalchemy import text

from libs.obsmetrics import ServiceMetrics
from libs.pluginbase import CommandFilterMatcher, SessionBroker, describe_plugins, discover_plugins
from libs.securelog import configure_logging

from .config import get_settings
from .deps import require_service_token
from .database import engine
from .api.sessions import router as sessions_router
from .api.internal import router as internal_router
from .api.sftp import router as sftp_router
from .ws.terminal import drain_recordings

_settings = get_settings()
configure_logging("terminal-service", _settings.log_level, _settings.log_path)
logger = logging.getLogger(__name__)

# Terminate-event registry: session_id → asyncio.Event
# The DELETE /ssh/sessions/{id} endpoint sets the event;
# the WS handler awaits it.
_terminate_events: dict[str, asyncio.Event] = {}

# Live session viewer (PCI DSS Phase D): session_id → list of spectator
# WebSockets, tee'd a copy of the primary session's output (see
# ws/terminal.py::TeeWebSocket). In-process only — horizontal scaling of this
# service would need Redis pub/sub instead, since a spectator connecting to a
# different instance than the primary session wouldn't see this dict.
_spectators: dict[str, list[WebSocket]] = {}


async def _reap_pending_loop() -> None:
    """Mark sessions that were created but never had a WS connect (stuck 'pending')
    as 'closed' after pending_reap_seconds, so abandoned/test sessions don't pile up."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import update
    from .database import SessionLocal
    from .models import ZASSHSession

    settings = get_settings()
    while True:
        try:
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=settings.pending_reap_seconds)
            async with SessionLocal() as s:
                await s.execute(
                    update(ZASSHSession)
                    .where(ZASSHSession.status == "pending", ZASSHSession.started_at < cutoff)
                    .values(status="closed", ended_at=datetime.now(timezone.utc),
                            error_message="abandoned — never connected")
                )
                await s.commit()
        except Exception:
            logger.exception("pending-session reaper error")
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    app.state.filter_matchers: dict[str, Any] = discover_plugins(
        "app.plugins.command_filters", CommandFilterMatcher
    )
    logger.info("command filter matchers loaded", extra={"matchers": list(app.state.filter_matchers.keys())})
    # Empty in a default deployment: no broker plugin means terminal-service
    # connects natively. Discovered anyway so the Integration page can show the
    # axis exists rather than silently omitting an extension point.
    app.state.session_brokers: dict[str, Any] = discover_plugins("app.plugins.brokers", SessionBroker)
    reaper = asyncio.create_task(_reap_pending_loop())
    yield
    # uvicorn has closed the sockets by now, which ended the sessions.
    await drain_recordings()
    reaper.cancel()
    try:
        await reaper
    except asyncio.CancelledError:
        pass
    await engine.dispose()


app = FastAPI(title="terminal-service", version="2.0.0", lifespan=lifespan)
_metrics = ServiceMetrics()
app.middleware("http")(_metrics.middleware)

app.include_router(sessions_router, prefix="/api/v1")
app.include_router(internal_router, prefix="/api/v1")
app.include_router(sftp_router, prefix="/api/v1")


@app.websocket("/ws/ssh/{session_id}")
async def ws_ssh_terminal(websocket: WebSocket, session_id: str):
    from .ws.terminal import handle_terminal, TeeWebSocket
    tee = TeeWebSocket(websocket, session_id, _spectators)
    await handle_terminal(tee, session_id, _terminate_events)


@app.websocket("/ws/ssh/{session_id}/spectate")
async def ws_ssh_spectate(websocket: WebSocket, session_id: str):
    from .ws.spectate import handle_spectate
    await handle_spectate(websocket, session_id, _spectators, _terminate_events)


@app.get("/health")
async def health():
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    status = "ok" if db_ok else "degraded"
    return {"status": status, "db": db_ok}


@app.get("/metrics")
async def metrics():
    return _metrics.snapshot()


# ── Integration page: what plugins did this service actually load? ───────────
# Reports the live discovery registry rather than a hand-kept list, so a plugin
# that failed to import cannot show up here as present. api-gateway fans this
# out across services for GET /api/v1/integrations/plugins.
@app.get("/api/v1/internal/plugins", dependencies=[Depends(require_service_token)])
async def internal_plugins():
    out = []
    out += describe_plugins("command_filters", getattr(app.state, "filter_matchers", {}) or {}, "terminal-service")
    out += describe_plugins("brokers", getattr(app.state, "session_brokers", {}) or {}, "terminal-service")

    return {"service": "terminal-service", "plugins": out}


# X-User-* headers are trusted only when api-gateway signed them
# (libs/servicetoken/gateway.py). Added last, so it is the outermost middleware
# and every other one sees the rebuilt headers.
from libs.servicetoken.gateway import GatewayIdentity  # noqa: E402

app.add_middleware(GatewayIdentity, service="terminal-service", public_key=lambda: get_settings().gateway_signing_pub)
