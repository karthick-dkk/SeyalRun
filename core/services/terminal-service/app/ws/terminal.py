"""WebSocket SSH terminal handler — adapted from v1 services/zabbix-automation/app/ws/ssh_terminal.py.

Message protocol (JSON over text WebSocket frames):
  client → server: {"type": "input",   "data": "<text>"}
                   {"type": "resize",  "rows": N, "cols": N}
                   {"type": "ping"}
                   {"type": "confirm", "allow": true|false}   (response to confirm_required)
  server → client: {"type": "output",          "data": "<text>"}
                   {"type": "pong"}
                   {"type": "confirm_required", "command": "<cmd>", "filter": "<name>", "filter_id": "<id>"}
                   {"type": "error",            "message": "<text>"}
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any

import asyncssh
import httpx
from fastapi import WebSocket, WebSocketDisconnect
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from libs.servicetoken import ServiceTokenError, mint, verify

from .. import audit
from .. import sftp_registry, supervision
from . import _expiry, _zmodem
from ..config import get_settings
from ..database import SessionLocal
from ..api.internal import session_info
from ..models import ZASSHSession, ZASessionCommand
from ._lineguard import clear_remote_line as _clear_remote_line

logger = logging.getLogger(__name__)

_warned_no_hostkey = False


class TeeWebSocket:
    """Wraps the primary session WebSocket so every send_text call also fans out
    to any connected spectators (PCI DSS Phase D: live session viewer) — no
    changes needed to this file's many existing output-send call sites, main.py
    just passes this wrapper into handle_terminal() instead of the raw socket.
    Only "output" frames are teed; pings/errors/confirm-prompts are this
    session's own control channel, not something a spectator should see."""

    def __init__(self, primary, session_id: str, spectators: dict[str, list]):
        self._primary = primary
        self._session_id = session_id
        self._spectators = spectators

    async def send_text(self, data: str) -> None:
        await self._primary.send_text(data)
        subs = self._spectators.get(self._session_id)
        if not subs:
            return
        try:
            frame = json.loads(data)
        except (TypeError, ValueError):
            return
        if not (isinstance(frame, dict) and frame.get("type") == "output"):
            return

        async def _send(ws) -> None:
            try:
                await ws.send_text(data)
            except Exception:
                pass

        # Concurrent, not sequential — a slow/stalled spectator's send must not
        # delay delivery to every other spectator watching the same session.
        await asyncio.gather(*(_send(spectator) for spectator in list(subs)))

    def __getattr__(self, name):
        return getattr(self._primary, name)


def _known_hosts():
    """known_hosts path (strict verification) if SSH_KNOWN_HOSTS_PATH is set, else
    None (accept any key) with a one-time warning. See automation _ssh_exec._known_hosts."""
    global _warned_no_hostkey
    path = (get_settings().ssh_known_hosts_path or "").strip()
    if path:
        return path
    if not _warned_no_hostkey:
        logger.warning("SSH host-key verification disabled (SSH_KNOWN_HOSTS_PATH unset) — MITM risk")
        _warned_no_hostkey = True
    return None

# Strip ANSI escape sequences when extracting submitted commands for filter matching
_ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def _strip_control(text: str) -> str:
    text = _ANSI_RE.sub("", text)
    return "".join(c for c in text if c.isprintable() or c in ("\t",))


async def _identity_get(path: str, settings, **params) -> Any:
    token = mint("terminal-service", "identity-service", settings.service_jwt_secret)
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(
            f"{settings.identity_service_url}/api/v1{path}",
            headers={"X-Service-Token": token},
            params=params,
        )
    resp.raise_for_status()
    return resp.json()


async def _inventory_get(path: str, settings, subject: str | None = None) -> Any:
    """`subject` is the end user this call is made for. It travels inside the
    signed token so inventory-service can attribute the credential fetch without
    trusting an unsigned header."""
    token = mint("terminal-service", "inventory-service", settings.service_jwt_secret, subject=subject)
    headers = {"X-Service-Token": token}
    if path.startswith("/internal/credentials/") and path.endswith("/secret") and settings.terminal_signing_key:
        # inventory also wants proof that THIS service is calling, signed with
        # terminal-service's own key (libs/servicetoken/signed.py). No key: no
        # header, and inventory refuses the fetch with 403.
        from libs.servicetoken.signed import CREDENTIAL_AUDIENCE, HEADER, mint_signed
        headers[HEADER] = mint_signed("terminal-service", CREDENTIAL_AUDIENCE,
                                      settings.terminal_signing_key, subject=subject)
    if path.startswith("/hosts/") and settings.terminal_signing_key:
        # inventory serves hosts only to a signed-in user or a service proving itself.
        from libs.servicetoken.reader import read_header
        headers.update(read_header("terminal-service", "inventory-service", settings.terminal_signing_key, subject))
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(
            f"{settings.inventory_service_url}/api/v1{path}",
            headers=headers,
        )
    resp.raise_for_status()
    return resp.json()


# The longest one step of ending a session may wait for the browser.
_TEARDOWN_STEP_SECONDS = 2
# The session loop turns at least every 15 s; its longest turn is the 30 s confirm wait and a few
# identity requests. A longer one is stuck.
_LOOP_STUCK_SECONDS = 90

# The most one recording may take on its way to recording-service (the Rust one accepts 96 MiB).
_RECORDING_MAX_BYTES = 64 * 1024 * 1024


def _frame_size(data: str) -> int:
    return len(json.dumps(data)) + 40     # ASCII escapes, the longest form httpx sends


# Recordings on their way to recording-service. The loop keeps only weak references to tasks,
# and a stopping service must wait for them (main.lifespan).
_recordings: set[asyncio.Task] = set()


def _send_recording(*args) -> None:
    task = asyncio.create_task(_post_recording(*args))
    _recordings.add(task)
    task.add_done_callback(_recordings.discard)


async def drain_recordings(timeout: float = 20.0) -> int:
    """Wait for the recordings being sent; how many were not in time."""
    if not _recordings:
        return 0
    _, late = await asyncio.wait(set(_recordings), timeout=timeout)
    if late:
        logger.error("stopping with recordings not saved", extra={"count": len(late)})
    return len(late)


async def _post_recording(session_id: str, frames: list[dict], duration: float, settings,
                          session: dict | None = None) -> None:
    """`session` (owner, host, times) is stored on the recording row so reads can
    authorize without asking terminal-service again."""
    from libs.servicetoken.reader import read_header

    token = mint("terminal-service", "recording-service", settings.service_jwt_secret)
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                f"{settings.recording_service_url}/api/v1/internal/recordings",
                json={"session_id": session_id, "frames": frames, "duration_seconds": round(duration, 2),
                      "session": session},
                headers={"X-Service-Token": token,
                         **read_header("terminal-service", "recording-service", settings.terminal_signing_key)},
            )
        if resp.status_code >= 400:
            logger.error("recording was refused", extra={"session_id": session_id, "status": resp.status_code})
    except httpx.HTTPError as exc:
        logger.warning("recording post failed", extra={"session_id": session_id, "error": str(exc)})


_command_log = logging.getLogger("seyalrun.command")  # logger name = routing category


async def _audit_command(session_id: str, command: str, filter_id: str | None, action: str) -> None:
    """Fire-and-forget command audit write — never called in the hot input path."""
    try:
        async with SessionLocal() as db:
            db.add(ZASessionCommand(
                session_id=session_id,
                command_text=command,
                matched_filter_id=filter_id,
                action=action,
            ))
            await db.commit()
    except Exception:
        pass
    # Emit a categorized log line so the shipper can route command logs (e.g. to ES).
    _command_log.info(
        "%s", command,
        extra={"category": "command", "session_id": session_id,
               "command": command, "action": action, "filter_id": filter_id},
    )


async def _audit_zmodem(session_id: str, user_id: str, username: str, host_id: str) -> None:
    """Record a blocked ZMODEM attempt.

    Worth keeping even though the transfer never happens: someone reaching for
    rz/sz is trying to move files outside the audited path, and that is a thing
    an assessor asks about. Fire-and-forget off the hot output path — the block
    already happened synchronously, so the control does not depend on this row.
    """
    from ..audit import log_action
    try:
        await log_action(
            user_id=user_id, username=username, action="terminal.zmodem_blocked",
            resource_type="host", resource_id=host_id, session_id=session_id,
            details={"channel": "zmodem", "reason": "blocked — use the Files panel (SFTP)"},
            result="failure",
        )
    except Exception:
        pass


_SAFE_ID_RE = re.compile(r"[A-Za-z0-9._:@~-]{1,256}")


async def _user_is_active(user_id: str, settings) -> bool:
    """Is this account active RIGHT NOW, asked of identity-service (which owns it).
    Only an explicit yes counts: an unknown user, a disabled one, an id that is not an
    id, an answer in any other shape and an identity-service that does not answer are
    all "no". Asked just before the shell starts: a deactivation that landed while the
    SSH connection was being made found no live session to terminate."""
    if not _SAFE_ID_RE.fullmatch(user_id) or user_id in (".", ".."):
        return False
    try:
        r = await _identity_get(f"/internal/users/{user_id}/roles", settings)
    except Exception:
        return False
    return isinstance(r, dict) and r.get("is_active") is True and r.get("known") is True


# session id -> how many handlers hold its terminate event. A second connection to the
# same session shares the first one's event rather than replacing it (a replaced event
# is one the kill no longer reaches), and the event leaves the registry with its last
# holder.
_event_holders: dict[str, int] = {}

# session id -> the user whose session it is, for as long as a handler of that session
# is alive. terminate-by-user goes by THIS, not by the row's status: a row can say
# "closed" (or anything else) while a socket of that session is still open, and a kill
# that selected by status would walk past it.
_event_owners: dict[str, str] = {}


def _claim_terminate_event(terminate_events: dict[str, asyncio.Event], session_id: str) -> asyncio.Event:
    event = terminate_events.get(session_id)
    if event is None:
        event = terminate_events[session_id] = asyncio.Event()
    _event_holders[session_id] = _event_holders.get(session_id, 0) + 1
    return event


def _release_terminate_event(terminate_events: dict[str, asyncio.Event], session_id: str, event: asyncio.Event) -> bool:
    """Give the hold back. True when this was the LAST holder: only that handler may
    write the session's end ("closed", ended_at) to the row — while another socket of
    the session is open, the session has not ended."""
    left = _event_holders.get(session_id, 0) - 1
    if left > 0:
        _event_holders[session_id] = left
        return False
    _event_holders.pop(session_id, None)
    _event_owners.pop(session_id, None)
    if terminate_events.get(session_id) is event:
        terminate_events.pop(session_id, None)
    return True


def live_sessions_of(user_id: str) -> list[str]:
    """Ids of the sessions of this user that have a handler alive right now."""
    return [sid for sid, owner in _event_owners.items() if owner == user_id]


async def handle_terminal(websocket: WebSocket, session_id: str, terminate_events: dict[str, asyncio.Event]) -> None:
    """Main entry point — called from main.py's /ws/ssh/{session_id} route.

    The terminate event is registered HERE, before the session row is even read: a
    terminate (DELETE, terminate-by-user on deactivation) that lands at any point of the
    connect — fetching the credential, dialling the gateways, authenticating — finds an
    event to set. Registered only once the shell was about to start, such a kill found
    nothing, and the handler then wrote status back to "active" over it."""
    terminate_event = _claim_terminate_event(terminate_events, session_id)
    left = False

    def leave() -> bool:
        """Give the hold back, once. True for the last holder of the session (the one
        that writes its end to the row); the handler calls it at the point it would
        write, so "am I the last" and "I am gone" are one step."""
        nonlocal left
        if left:
            return False
        left = True
        return _release_terminate_event(terminate_events, session_id, terminate_event)

    try:
        await _handle_terminal(websocket, session_id, terminate_event, leave)
    finally:
        leave()


async def _handle_terminal(websocket: WebSocket, session_id: str, terminate_event: asyncio.Event, leave) -> None:
    settings = get_settings()

    # Verify service token from WS upgrade headers (api-gateway sets these)
    svc_token = websocket.headers.get("x-service-token", "")
    try:
        verify(svc_token, "terminal-service", settings.service_jwt_secret)
    except (ServiceTokenError, Exception):
        await websocket.close(code=4401)
        return

    user_id = websocket.headers.get("x-user-id", "")
    username = websocket.headers.get("x-user-name", "")
    if not user_id:
        await websocket.close(code=4401)
        return

    await websocket.accept()

    async with SessionLocal() as db:
        result = await db.execute(select(ZASSHSession).where(ZASSHSession.id == session_id))
        sess = result.scalar_one_or_none()
        if sess is None or sess.user_id != user_id:
            await websocket.send_text(json.dumps({"type": "error", "message": "session not found"}))
            await websocket.close(code=4404)
            return
        if sess.status not in ("pending", "active"):
            await websocket.send_text(json.dumps({"type": "error", "message": f"session is {sess.status}"}))
            await websocket.close(code=4400)
            return
        # The session is this user's: its terminate event now answers to their name.
        _event_owners[session_id] = user_id

        # Fetch host + credential details
        try:
            host = await _inventory_get(f"/hosts/{sess.host_id}", settings)
            cred_secret = await _inventory_get(f"/internal/credentials/{sess.credential_id}/secret", settings, subject=user_id)
        except Exception as exc:
            await websocket.send_text(json.dumps({"type": "error", "message": "failed to fetch host/credential"}))
            await websocket.close(code=4500)
            logger.exception("credential fetch failed", extra={"session_id": session_id})
            return

        # Resolve the ProxyJump chain, if this host's zone (or any of its ancestor
        # zones) has a gateway. Each ancestor zone contributes at most one hop, root
        # first, ending with the target host's own zone — "ssh -J gw1,gw2,...".
        tunnel_conn = None
        zone_id = host.get("zone_id")
        if zone_id:
            try:
                chain_data = await _inventory_get(f"/internal/zones/{zone_id}/gateway-chain", settings)
            except Exception:
                chain_data = {"chain": []}
            # Drop a hop that IS the target. A gateway whose address equals the
            # host being connected to makes ssh -J jump through the machine it is
            # already trying to reach: the connection stalls rather than failing,
            # so it presents as a hang with no error. Inventory already dedupes
            # repeated gateways within a chain; this is the one case it cannot see,
            # because it does not know which host the chain is being built for.
            _target = ((host.get("ip") or "").strip().lower(), int(host.get("port") or 22))
            _hops = []
            for hop in chain_data.get("chain", []):
                if ((hop.get("host") or "").strip().lower(), int(hop.get("port") or 22)) == _target:
                    logger.warning(
                        "gateway hop skipped — it is the target host itself",
                        extra={"session": session_id[:8], "host": hop.get("host"),
                               "zone": hop.get("zone_name")},
                    )
                    continue
                _hops.append(hop)

            for hop in _hops:
                try:
                    gw_cred_id = hop.get("credential_id")
                    if gw_cred_id:
                        gw_cred_data = await _inventory_get(f"/internal/credentials/{gw_cred_id}/secret", settings, subject=user_id)
                        gw_username = gw_cred_data["username"]
                        gw_password = gw_cred_data["secret"].get("password") if gw_cred_data["secret_type"] == "password" else None
                        gw_keys = (
                            [asyncssh.import_private_key(gw_cred_data["secret"]["private_key"])]
                            if gw_cred_data["secret_type"] == "ssh_key"
                            else []
                        )
                    else:
                        gw_username = hop.get("username", "")
                        gw_password = None
                        gw_keys = []
                    tunnel_conn = await asyncssh.connect(
                        hop["host"],
                        port=int(hop.get("port", 22)),
                        username=gw_username,
                        password=gw_password,
                        client_keys=gw_keys,
                        known_hosts=_known_hosts(),
                        tunnel=tunnel_conn,
                    )
                except Exception as exc:
                    await websocket.send_text(json.dumps({"type": "error", "message": f"gateway '{hop.get('zone_name', hop.get('host'))}' connection failed: {exc}"}))
                    await websocket.close(code=4502)
                    return

        # Fetch initial command filters (cached per session, refreshed later).
        # IMPORTANT: always set filters_fetched_at to now(), even on failure.
        # Leaving it at 0.0 means every Enter keypress retries a 5-second
        # network call, making the terminal feel frozen after the first command.
        filters: list[dict] = []
        default_deny: bool = False
        try:
            _fr = await _identity_get("/internal/command-filters", settings, user_id=user_id, host_id=sess.host_id)
            if isinstance(_fr, dict):
                filters = _fr.get("filters", [])
                default_deny = _fr.get("default_deny", False)
            elif isinstance(_fr, list):
                filters = _fr  # backward compat if endpoint ever returns plain list
        except Exception:
            pass
        filters_fetched_at = time.monotonic()

        # When a time-boxed grant ends the session ends too (ws/_expiry.py). A
        # JIT-elevated session is not backed by a rule, so there is nothing to watch.
        async def _access_answer() -> Any:
            try:
                r = await _identity_get("/internal/authz/resolve", settings, user_id=user_id,
                                        host_id=sess.host_id, credential_id=sess.credential_id)
            except Exception:
                return _expiry.UNKNOWN
            return _expiry.answer_from_resolve(r if isinstance(r, dict) else {}, sess.credential_id)

        deadline: _expiry.AccessDeadline | None = None
        deadline_tried_at = 0.0

        async def _load_deadline() -> None:
            nonlocal deadline, deadline_tried_at
            deadline_tried_at = time.monotonic()
            if sess.elevation_used:
                deadline = _expiry.AccessDeadline(None)
                return
            first = await _access_answer()
            if first is _expiry.UNKNOWN:
                return  # retried from the session loop
            if first is _expiry.GONE:
                # Granted when the session was created, gone now (e.g. reopening an
                # old session after its request ran out): due at once, so the first
                # loop pass re-asks and closes it.
                first = datetime.now(timezone.utc)
            deadline = _expiry.AccessDeadline(first if isinstance(first, datetime) else None)

        await _load_deadline()

        # Command-filter matchers are process-wide and immutable after startup — grab them
        # ONCE here instead of re-importing app on every filter check in the hot input path.
        from ..main import app as _app
        filter_matchers = getattr(getattr(_app, "state", None), "filter_matchers", {}) or {}

        # Connect via asyncssh
        connect_kwargs: dict[str, Any] = {
            "host": host["ip"],
            "port": int(host.get("port") or 22),
            "username": cred_secret["username"],
            "known_hosts": _known_hosts(),
            "login_timeout": 20,
            "connect_timeout": 15,
            # SSH-level keepalives — prevent the server from dropping idle sessions.
            "keepalive_interval": 30,
            "keepalive_count_max": 5,
        }
        if tunnel_conn:
            connect_kwargs["tunnel"] = tunnel_conn
        secret_type = cred_secret.get("secret_type", "password")
        secret_data = cred_secret.get("secret", {})
        if secret_type == "password":
            connect_kwargs["password"] = secret_data.get("password", "")
        elif secret_type == "ssh_key":
            private_key_str = secret_data.get("private_key", "")
            passphrase = secret_data.get("passphrase") or None
            connect_kwargs["client_keys"] = [asyncssh.import_private_key(private_key_str, passphrase)]

        try:
            ssh_conn = await asyncssh.connect(**connect_kwargs)
        except Exception as exc:
            # Some asyncssh exceptions stringify to "" — fall back to the class name so the
            # reason is never blank, and include the connection context for the UI dialog.
            detail = str(exc).strip() or f"{type(exc).__name__} (no further detail from the SSH server)"
            _addr = host["ip"]
            _port = int(host.get("port") or 22)
            _user = connect_kwargs.get("username", "")
            await websocket.send_text(json.dumps({
                "type": "error",
                "message": f"SSH connection failed: {detail}",
                "detail": detail,
                "user": _user,
                "host": host.get("name") or _addr,
                "address": _addr,
                "port": _port,
            }))
            await websocket.close(code=4502)
            # Only when no other socket of this session is open: a second socket that
            # failed to connect must not end the row under the first one.
            if leave():
                sess.status = "error"
                sess.ended_at = datetime.now(timezone.utc)
                sess.error_message = detail
                await db.commit()
            if tunnel_conn:
                tunnel_conn.close()
            return

        # Clear plaintext credentials from local scope
        del connect_kwargs, secret_data, cred_secret

        # Publish the connection so api/sftp.py can open an SFTP channel on it
        # rather than authenticating a second time. Registered only after the
        # connection is known-good, and removed in the finally below — a file
        # operation must never outlive the session it is attributed to.
        sftp_registry.register(session_id, ssh_conn)

        async def _supervisor_write(data: str) -> bool:
            """Input from a supervisor who has taken over.

            Goes through process.stdin exactly as an operator keystroke does, so
            it is subject to the same PTY and the same downstream recording. It
            deliberately does NOT bypass anything: a takeover that could run
            commands the session's own filters would refuse would be a privilege
            escalation dressed as a supervision feature.
            """
            try:
                process.stdin.write(data.encode("utf-8"))
                await process.stdin.drain()
                return True
            except Exception:
                return False

        async def _notify_operator(text: str) -> None:
            """Write a line into the operator's own terminal.

            Takeover is announced to the person whose session it is. Silent
            control would put their name on commands they did not type, which is
            precisely the attribution the audit chain exists to get right.
            """
            try:
                await websocket.send_text(json.dumps({"type": "output", "data": text}))
            except Exception:
                pass

        supervision.register(session_id, supervision.SessionControl(
            write=_supervisor_write, notify=_notify_operator,
            owner_id=user_id, owner_name=username,
        ))

        frames: list[dict] = []
        recorded_bytes = 0
        t0 = time.monotonic()
        cmd_buf = ""
        pending_confirm: asyncio.Future[bool] | None = None
        _ws_send_failed = False  # tracks whether the WS (not SSH) is the dead side

        # Read initial terminal dimensions from WS query params (set by the client
        # AFTER fitAddon.fit() so the PTY is created at the correct size from the
        # start — avoids the 80×24 default → SIGWINCH → zsh-redraw cascade that
        # puts the cursor on the wrong row).
        initial_cols = max(20, int(websocket.query_params.get("cols", 80)))
        initial_rows = max(5,  int(websocket.query_params.get("rows", 24)))
        logger.info("pty_create", extra={"session": session_id[:8], "cols": initial_cols, "rows": initial_rows})
        # Track current PTY size so we only call change_terminal_size when dims
        # actually change — identical resize triggers SIGWINCH which causes zsh
        # to redraw the prompt and leave the cursor on the wrong row.
        pty_cols = initial_cols
        pty_rows = initial_rows

        # Pre-initialise so the finally block is safe even if create_process() fails
        # before these are assigned.
        process = None
        ssh_reader_task = None
        terminate_task = None

        try:
            # pending -> active, but only from a state a session may start in. The row is
            # written with a conditional UPDATE, never from the copy read at the top: a
            # terminate that landed during the connect has made it "terminated", and that
            # must stand. No row matched, or the terminate event already set: no shell.
            activated = await db.execute(
                update(ZASSHSession)
                .where(ZASSHSession.id == session_id, ZASSHSession.status.in_(("pending", "active")))
                .values(status="active")
                .execution_options(synchronize_session=False)
            )
            await db.commit()
            if activated.rowcount == 1:
                set_committed_value(sess, "status", "active")
            else:
                await db.refresh(sess)
            if activated.rowcount != 1 or terminate_event.is_set():
                state = "terminated" if terminate_event.is_set() else sess.status
                try:
                    await websocket.send_text(json.dumps({"type": "error", "message": f"session is {state}"}))
                    await websocket.close(code=4400)
                except Exception:
                    pass
                return  # finally block still runs for cleanup
            # ... and only for an account that is active now (see _user_is_active).
            if not await _user_is_active(user_id, settings):
                terminate_event.set()
                try:
                    await websocket.send_text(json.dumps({"type": "error", "message": "account is disabled"}))
                    await websocket.close(code=4403)
                except Exception:
                    pass
                return  # finally block still runs for cleanup
            if terminate_event.is_set():       # a terminate that landed while identity was asked
                try:
                    await websocket.send_text(json.dumps({"type": "error", "message": "session is terminated"}))
                    await websocket.close(code=4400)
                except Exception:
                    pass
                return

            logger.info("create_process starting", extra={"session": session_id[:8],
                        "host": host["ip"], "cols": initial_cols, "rows": initial_rows})
            try:
                process = await asyncio.wait_for(
                    ssh_conn.create_process(
                        term_type="xterm-256color",
                        term_size=(initial_cols, initial_rows),
                        encoding=None,  # bytes mode: avoids line-buffering that hides the shell prompt
                    ),
                    timeout=settings.ssh_shell_timeout,
                )
            except asyncio.TimeoutError:
                logger.error("create_process timed out — SSH server did not reply to shell request",
                             extra={"session": session_id[:8], "host": host["ip"],
                                    "timeout": settings.ssh_shell_timeout})
                sess.status = "error"
                sess.error_message = (
                    f"SSH shell did not start within {settings.ssh_shell_timeout}s "
                    "(server did not reply to PTY/shell request)"
                )
                sess.ended_at = datetime.now(timezone.utc)
                try:
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "message": f"SSH shell did not start within {int(settings.ssh_shell_timeout)}s — "
                                   "the server may be busy or require PTY allocation. Try reconnecting.",
                    }))
                except Exception:
                    pass
                return  # finally block still runs for cleanup

            async def from_ssh() -> None:
                nonlocal _ws_send_failed, recorded_bytes
                logger.info("from_ssh started", extra={"session": session_id[:8]})
                try:
                    while True:
                        try:
                            chunk = await asyncio.wait_for(process.stdout.read(4096), timeout=0.5)
                        except asyncio.TimeoutError:
                            continue
                        if not chunk:
                            break
                        data = chunk.decode("utf-8", errors="replace")
                        # zsh (Oh My Zsh async plugins) sends SIGWINCH-triggered prompt
                        # redraws during startup.  Each interrupted redraw ends with
                        # \x1b[?2004h\x1b[?2004l\r\r\n — enable then immediately disable
                        # bracketed paste + newline — moving the cursor DOWN so the next
                        # redraw stacks below.  Replacing the trailing \r\n with just \r
                        # keeps the cursor on the same line so every redraw overwrites the
                        # previous one, leaving exactly one visible prompt.
                        data = data.replace(
                            "\x1b[?2004h\x1b[?2004l\r\r\n",
                            "\x1b[?2004h\x1b[?2004l\r",
                        )
                        # ZMODEM gate — see ws/_zmodem.py. Always blocked: SFTP is
                        # the only transfer path, and rz/sz would walk around its
                        # /tmp confinement and its per-file audit record.
                        if _zmodem.detect(data):
                            asyncio.create_task(_audit_zmodem(
                                session_id, user_id, username, sess.host_id))
                            try:
                                process.stdin.write(_zmodem.ZMODEM_CANCEL)
                            except Exception:
                                pass
                            data = _zmodem.notice()

                        frames.append({"t": round(time.monotonic() - t0, 3), "d": data})
                        recorded_bytes += _frame_size(data)
                        # Past either limit the oldest output goes.
                        while frames and (len(frames) > settings.terminal_recording_max_frames
                                          or recorded_bytes > _RECORDING_MAX_BYTES):
                            recorded_bytes -= _frame_size(frames.pop(0)["d"])
                        try:
                            await websocket.send_text(json.dumps({"type": "output", "data": data}))
                        except Exception as send_exc:
                            logger.error(
                                "from_ssh: WS send failed — browser connection likely dropped",
                                extra={"session": session_id[:8], "error": type(send_exc).__name__,
                                       "detail": str(send_exc)[:200]},
                            )
                            _ws_send_failed = True
                            return
                except Exception as exc:
                    logger.info(
                        "from_ssh: SSH stream ended",
                        extra={"session": session_id[:8], "exc_type": type(exc).__name__,
                               "detail": str(exc)[:200]},
                    )
                    reason = getattr(exc, "reason", None) or str(exc)
                    if isinstance(exc, (asyncssh.DisconnectError, asyncssh.ConnectionLost)):
                        try:
                            await websocket.send_text(json.dumps({
                                "type": "error",
                                "message": f"SSH disconnected: {reason}",
                            }))
                        except Exception:
                            pass
                logger.info("from_ssh exited", extra={"session": session_id[:8], "ws_send_failed": _ws_send_failed})

            ssh_reader_task = asyncio.create_task(from_ssh())

            async def check_filters() -> tuple[list[dict], bool]:
                nonlocal filters, default_deny, filters_fetched_at
                now = time.monotonic()
                if now - filters_fetched_at > settings.terminal_policy_refresh_seconds:
                    try:
                        resp = await _identity_get(
                            "/internal/command-filters", settings, user_id=user_id, host_id=sess.host_id
                        )
                        if isinstance(resp, dict):
                            filters = resp.get("filters", [])
                            default_deny = resp.get("default_deny", False)
                        elif isinstance(resp, list):
                            filters = resp
                        filters_fetched_at = now
                    except Exception:
                        pass
                return filters, default_deny

            terminate_task = asyncio.create_task(terminate_event.wait())
            last_input = time.monotonic()
            idle_limit = settings.idle_timeout_seconds

            # A browser or host that stopped reading holds the loop wherever it is, and a stuck loop
            # sees neither a termination nor the end of access: it is then left from outside.
            try:
                async with asyncio.timeout(_LOOP_STUCK_SECONDS) as guard:
                    def _terminated(task, guard=guard) -> None:
                        if not task.cancelled():
                            with contextlib.suppress(RuntimeError):     # the loop has ended already
                                guard.reschedule(asyncio.get_running_loop().time() + _TEARDOWN_STEP_SECONDS)
                    terminate_task.add_done_callback(_terminated)
                    while True:
                        if not terminate_event.is_set():
                            guard.reschedule(asyncio.get_running_loop().time() + _LOOP_STUCK_SECONDS)
                        ws_recv_task = asyncio.create_task(websocket.receive_text())
                        done, pending = await asyncio.wait(
                            [ws_recv_task, ssh_reader_task, terminate_task],
                            return_when=asyncio.FIRST_COMPLETED,
                            timeout=15,
                        )

                        if deadline is None and time.monotonic() - deadline_tried_at > 60:
                            await _load_deadline()
                        if deadline is not None and deadline.active:
                            verdict = await deadline.step(datetime.now(timezone.utc), _access_answer)
                            if verdict == "warn" and deadline.until is not None:
                                left = max(1, round((deadline.until - datetime.now(timezone.utc)).total_seconds() / 60))
                                try:
                                    await websocket.send_text(json.dumps({"type": "output", "data":
                                        f"\r\n\x1b[33m── Your access to this host ends at "
                                        f"{deadline.until.strftime('%H:%M')} UTC (in {left} min). "
                                        f"Save your work: the session will close then. ──\x1b[0m\r\n"}))
                                except Exception:
                                    pass
                                logger.info("session access ending soon",
                                            extra={"session": session_id[:8], "until": deadline.until.isoformat()})
                            elif verdict == "expire":
                                try:
                                    await asyncio.wait_for(websocket.send_text(json.dumps({"type": "output", "data":
                                        "\r\n\x1b[33m── Your access to this host has ended. Session closed. ──\x1b[0m\r\n"})), _TEARDOWN_STEP_SECONDS)
                                except Exception:
                                    pass
                                logger.info("session access expired", extra={"session": session_id[:8]})
                                sess.status = "expired"
                                for t in (*pending, *done):
                                    t.cancel()
                                break

                        # Idle timeout — close the session after idle_limit seconds with no client input.
                        if not done:
                            if idle_limit and (time.monotonic() - last_input) > idle_limit:
                                try:
                                    await asyncio.wait_for(websocket.send_text(json.dumps({"type": "output",
                                        "data": f"\r\n\x1b[33m── Disconnected after {idle_limit // 60} min of inactivity ──\x1b[0m\r\n"})), _TEARDOWN_STEP_SECONDS)
                                except Exception:
                                    pass
                                logger.info("session idle-timeout", extra={"session": session_id[:8], "idle_s": idle_limit})
                                for t in pending:
                                    t.cancel()
                                break
                            ws_recv_task.cancel()
                            continue

                        if terminate_task in done or terminate_event.is_set():
                            for t in pending:
                                t.cancel()
                            break

                        if ssh_reader_task in done:
                            # SSH stream ended (either the remote shell exited, or the WS send
                            # failed and we marked _ws_send_failed).  Either way, the session
                            # is over — break out and let the finally block clean up.
                            for t in pending:
                                t.cancel()
                            break

                        if ws_recv_task not in done:
                            for t in pending:
                                t.cancel()
                            break

                        try:
                            raw = ws_recv_task.result()
                        except Exception:
                            break

                        try:
                            msg = json.loads(raw)
                        except json.JSONDecodeError:
                            continue

                        msg_type = msg.get("type")

                        if msg_type == "ping":
                            await websocket.send_text(json.dumps({"type": "pong"}))

                        elif msg_type == "resize":
                            new_rows = int(msg.get("rows", 24))
                            new_cols = int(msg.get("cols", 80))
                            changed = new_cols != pty_cols or new_rows != pty_rows
                            logger.info(
                                "resize",
                                extra={"session": session_id[:8], "new": f"{new_cols}x{new_rows}",
                                       "pty": f"{pty_cols}x{pty_rows}", "changed": changed},
                            )
                            if changed:
                                try:
                                    process.change_terminal_size(new_cols, new_rows)
                                    pty_cols = new_cols
                                    pty_rows = new_rows
                                except Exception:
                                    pass

                        elif msg_type == "confirm":
                            if pending_confirm and not pending_confirm.done():
                                pending_confirm.set_result(bool(msg.get("allow", False)))

                        elif msg_type == "input":
                            data: str = msg.get("data", "")
                            if not data:
                                continue
                            last_input = time.monotonic()   # reset idle timer on real client input

                            # Accumulate into command buffer; flush + filter-check on newline
                            cmd_buf += data
                            if "\r" in data or "\n" in data:
                                command = _strip_control(cmd_buf).strip()
                                cmd_buf = ""

                                matched_filter: dict | None = None
                                current_filters, current_default_deny = await check_filters()
                                for f in current_filters:
                                    match_type = f.get("match_type", "regex")
                                    patterns: list[str] = f.get("patterns", [])
                                    matcher = filter_matchers.get(match_type)  # grabbed once at session start
                                    if matcher and matcher.matches(command, patterns):
                                        matched_filter = f
                                        break

                                if matched_filter:
                                    # Default to "deny" when action is missing — never silently allow.
                                    action = matched_filter.get("action", "deny")
                                    filter_name = matched_filter.get("name", "")
                                    filter_id = matched_filter.get("id", "")

                                    # Audit non-blocking — never stall the input path for a DB commit
                                    asyncio.create_task(_audit_command(
                                        session_id, command, filter_id or None, action
                                    ))

                                    if action == "deny":
                                        await _clear_remote_line(process)
                                        await websocket.send_text(json.dumps({
                                            "type": "output",
                                            "data": f"\r\n[blocked by policy: {filter_name}]\r\n",
                                        }))
                                        continue

                                    if action == "confirm":
                                        pending_confirm = asyncio.get_running_loop().create_future()
                                        await websocket.send_text(json.dumps({
                                            "type": "confirm_required",
                                            "command": command,
                                            "filter": filter_name,
                                            "filter_id": filter_id,
                                        }))
                                        try:
                                            allowed = await asyncio.wait_for(pending_confirm, timeout=30.0)
                                        except asyncio.TimeoutError:
                                            allowed = False
                                        pending_confirm = None
                                        if not allowed:
                                            await _clear_remote_line(process)
                                            await websocket.send_text(json.dumps({
                                                "type": "output",
                                                "data": "\r\n[blocked by user decision]\r\n",
                                            }))
                                            continue
                                else:
                                    if command:
                                        if current_default_deny:
                                            # No filter matched but default-deny policy is active — block.
                                            await _clear_remote_line(process)
                                            asyncio.create_task(_audit_command(session_id, command, None, "denied_by_default"))
                                            await websocket.send_text(json.dumps({
                                                "type": "output",
                                                "data": "\r\n[blocked by default policy]\r\n",
                                            }))
                                            continue
                                        asyncio.create_task(_audit_command(session_id, command, None, "logged"))

                                # Forward input to SSH (bytes mode — encode and drain so
                                # each keystroke is flushed immediately without buffering)
                                try:
                                    process.stdin.write(data.encode("utf-8"))
                                    await process.stdin.drain()
                                except Exception:
                                    break

                            else:
                                # Not a newline — forward immediately (character-by-character navigation)
                                try:
                                    process.stdin.write(data.encode("utf-8"))
                                    await process.stdin.drain()
                                except Exception:
                                    break
            except TimeoutError:
                if not guard.expired():
                    raise
                ws_recv_task.cancel()
                if not terminate_event.is_set():
                    logger.warning("session ended: the browser or the host stopped reading",
                                   extra={"session": session_id[:8]})

        except WebSocketDisconnect:
            pass
        except Exception as exc:
            logger.exception("terminal handler error", extra={"session_id": session_id})
        finally:
            # First thing in teardown: once the session is ending, no new SFTP
            # operation may borrow this connection.
            sftp_registry.unregister(session_id)
            supervision.unregister(session_id)
            if ssh_reader_task is not None:
                ssh_reader_task.cancel()
            if terminate_task is not None:
                terminate_task.cancel()
            if process is not None:
                try:
                    process.close()
                except Exception:
                    pass
            ssh_conn.close()
            if tunnel_conn:
                tunnel_conn.close()
            # Explicitly close the WS so the client receives a proper close frame
            # and can display "Disconnected" + a reconnect prompt immediately.
            # Bounded: a browser that stopped reading must not hold back the recording below.
            try:
                await asyncio.wait_for(websocket.close(code=1000), _TEARDOWN_STEP_SECONDS)
            except Exception:
                pass

            duration = time.monotonic() - t0
            # The row is ended by the LAST socket of the session only. A second socket
            # shares the terminate event; when one of the two left and wrote "closed",
            # the row said closed while the other was still a live shell.
            last = leave()
            if not last:
                # nothing this handler holds about the row is written
                db.expunge(sess)
            # Preserve "error" status set by earlier handlers (e.g. shell timeout).
            if sess.status not in ("error", "terminated", "expired"):
                sess.status = "closed" if not terminate_event.is_set() else "terminated"
            if not sess.ended_at:
                sess.ended_at = datetime.now(timezone.utc)
            if last:
                await db.commit()

            # Post recording to recording-service (best-effort)
            if frames:
                _send_recording(session_id, frames, duration, settings, session_info(sess))

            # Guarded: this is inside `finally`, so anything escaping here would
            # mask whatever actually ended the session. log_action already swallows
            # httpx errors; this catches the rest (including cancellation during
            # shutdown) so teardown always completes.
            # Only session.create and explicit API termination were audited, so a
            # session that ended by disconnect or idle timeout left no record and
            # the duration of privileged access was never in the chain (R-3/R-2).
            try:
                await audit.log_action(
                    user_id=user_id,
                    username=username,
                    action="session.end",
                    resource_type="ssh_session",
                    resource_id=session_id,
                    details={
                        "reason": "terminated" if terminate_event.is_set() else sess.status,
                        "access_until": deadline.until.isoformat() if sess.status == "expired" and deadline and deadline.until else None,
                        "duration_seconds": round(duration, 3),
                        "host_id": sess.host_id,
                        "recorded_frames": len(frames) if frames else 0,
                    },
                    session_id=session_id,
                    result=sess.status,
                )
            except asyncio.CancelledError:
                # Re-raised, never swallowed: suppressing cancellation stalls
                # shutdown. Safe to propagate now because the recording upload is
                # already scheduled above, so nothing is lost by unwinding here.
                logger.error("audit: session.end cancelled", extra={"session": session_id})
                raise
            except Exception as exc:  # noqa: BLE001 - deliberate: see below
                # Intentionally broad. This runs inside `finally` during teardown,
                # where anything escaping would mask the error that actually ended
                # the session and skip the rest of cleanup. Cancellation is handled
                # separately above and re-raised; everything else is recorded with
                # full context and swallowed so teardown always completes.
                logger.error(
                    "audit: session.end write failed",
                    extra={"session": session_id, "error": str(exc)},
                )
