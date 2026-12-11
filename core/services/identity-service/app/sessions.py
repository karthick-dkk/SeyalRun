"""Server-side session store (Redis-backed). Replaces the old self-contained
JWT: the browser holds only an opaque, unguessable id — every claim (roles,
kiosk binding, must-change-password) lives here, looked up per request by
api-gateway (see api-gateway/app/security.py::lookup_session), never decoded
client-side. Revocation is `DEL session:<id>` — first-class, not a bolt-on.
"""

from __future__ import annotations

import json
import secrets
import time

import redis.asyncio as redis

SESSION_PREFIX = "session:"
# Single-session-per-user (v1.3, opt-in per user/group — see grouppolicy.py) —
# one pointer per user to their current session id, maintained ONLY while
# enforcement is active for them. Same Redis instance/key convention as
# SESSION_PREFIX; api-gateway's logout handler (main.py) clears this too, so
# the two must agree on the exact string.
USER_SESSION_PREFIX = "user_session:"
# PCI DSS Phase A — time-boxed admin/superadmin JIT elevation (Azure-PIM/sudo-timeout
# style). Per-USER, not per-session: an admin re-proving MFA via /auth/elevate/verify
# unlocks SSH-connect/credential-reveal (for actions with no explicit ZAAuthorization
# grant) across every open tab for that account, for a bounded window. api-gateway
# reads this key directly (security.py) and forwards it downstream as X-Elevated-Until.
ELEVATED_PREFIX = "elevated:"
# Per-user "everything minted at or before this second is void" marker, written by
# revoke_user BEFORE it walks the sessions. api-gateway's lookup_session reads it
# (security.py REVOKED_BEFORE_PREFIX, same string) and refuses any session whose
# created_at is <= the stored unix second, so a session the walk missed, or one an
# in-flight request re-created, is dead anyway. Value: the unix second as a decimal string.
REVOKED_BEFORE_PREFIX = "revoked_before:"
# Lives as long as the longest absolute session lifetime an admin can configure
# (session_absolute_hours is clamped to 168 in api/settings.py): once it lapses, no
# session minted before it can still be inside its own absolute window.
REVOKED_BEFORE_TTL_SECONDS = 168 * 3600
# Per-user revocation generation: a counter revoke_user INCRements, never a clock. Every
# session carries the value it was minted under ("gen" in the blob) and api-gateway's
# lookup_session (security.py REVOKED_GEN_PREFIX, same string) refuses a session whose gen
# is not the current one. Unlike the second-resolution marker above it cannot be wrong
# inside one second: a session minted just before a revocation is refused, one minted just
# after it (the account re-enabled) is not. The marker stays for sessions minted before
# "gen" existed. NO expiry: were the counter to lapse and restart, an old session's gen
# could come to equal it again.
REVOKED_GEN_PREFIX = "revoked_gen:"


class SessionRefused(Exception):
    """create_session minted nothing: the account was disabled or deleted by the time the
    session key was written."""


def _key(session_id: str) -> str:
    return f"{SESSION_PREFIX}{session_id}"


def _user_key(user_id: str) -> str:
    return f"{USER_SESSION_PREFIX}{user_id}"


def _elevated_key(user_id: str) -> str:
    return f"{ELEVATED_PREFIX}{user_id}"


def _revoked_before_key(user_id: str) -> str:
    return f"{REVOKED_BEFORE_PREFIX}{user_id}"


def _revoked_gen_key(user_id: str) -> str:
    return f"{REVOKED_GEN_PREFIX}{user_id}"


async def elevate(client: redis.Redis, user_id: str, minutes: int, reason: str = "") -> int:
    """Grant this user a time-boxed elevated window; returns the unix expiry."""
    until = int(time.time()) + minutes * 60
    await client.set(_elevated_key(user_id), json.dumps({"until": until, "reason": reason}), ex=minutes * 60)
    return until


async def create_session(
    client: redis.Redis,
    *,
    user_id: str,
    username: str,
    role: str,
    roles: list[str],
    idle_minutes: int,
    kiosk_host_id: str | None = None,
    pwc: bool = False,
    mfa_pending: bool = False,
    mfa_setup_required: bool = False,
    single_session_enabled: bool = False,
    still_active,
) -> str:
    """Mint a new session, seeded with a fresh created_at/last_seen_at. Initial
    TTL is the idle window — api-gateway slides it forward on every request,
    capped at session_absolute_hours from created_at (see lookup_session).

    Fails closed against a concurrent deactivation. `still_active` is an async callable
    that asks the DATABASE, freshly, whether the account is active right now; it is
    awaited AFTER the session key is written, and a "no" deletes the key and raises
    SessionRefused. The caller's own is_active check came first and can be stale: a
    login that passed it could otherwise mint after revoke_user's walk. Order on the
    two sides: mint reads gen, writes the key, re-reads is_active; a deactivation
    commits is_active=false, then revoke_user bumps gen and walks. So either the
    re-read sees the account disabled, or the key was written before the bump: the
    walk finds it and its gen is stale at the gateway."""
    session_id = secrets.token_urlsafe(32)
    now = int(time.time())
    # A counter that cannot be read as a number raises: no session is minted.
    gen = int(await client.get(_revoked_gen_key(user_id)) or 0)
    blob = {
        "user_id": user_id,
        "username": username,
        "role": role,
        "roles": roles,
        "kiosk": bool(kiosk_host_id),
        "kiosk_host_id": kiosk_host_id,
        "pwc": pwc,
        "mfa_pending": mfa_pending,
        "mfa_setup_required": mfa_setup_required,
        "created_at": now,
        "last_seen_at": now,
        "gen": gen,
    }

    ttl = idle_minutes * 60
    if single_session_enabled:
        # Kick out whatever session this user had open elsewhere before minting
        # the new one, so there's never a window with two simultaneously-valid
        # sessions for the same user. Applies uniformly to every caller
        # (password/SSO login, and the pwc/mfa re-mints) — a re-mint replacing
        # the user's own prior-state session is exactly the intended behavior,
        # not a false positive kick-out of a competing device. Opt-in (v1.3):
        # skipped entirely, no pointer written, for users/groups without it on.
        prior_session_id = await client.get(_user_key(user_id))
        if prior_session_id:
            await client.delete(_key(prior_session_id))
        await client.set(_user_key(user_id), session_id, ex=ttl)

    await client.set(_key(session_id), json.dumps(blob), ex=ttl)
    try:
        active = bool(await still_active())
    except BaseException:
        await client.delete(_key(session_id))       # could not be checked: no session
        raise
    if not active:
        await client.delete(_key(session_id))
        if single_session_enabled:
            await client.delete(_user_key(user_id))
        raise SessionRefused(user_id)
    return session_id


async def revoke_user(client: redis.Redis, user_id: str) -> int:
    """End everything this user holds in Redis: every session (api-gateway's
    lookup_session reads only the blob — it does not ask whether the account is still
    active, so a deactivated user's open sessions would otherwise live on until they idle
    out), the single-session pointer, and any elevation window. Returns the number of
    sessions dropped. Called when an account is deactivated, deprovisioned or deleted.

    Sessions are keyed by their own id, so this walks session:* (SCAN, not KEYS).

    The revoked-before marker goes in FIRST: the walk is not atomic, and api-gateway
    slides a session's expiry with a write of its own. The gateway's write is
    key-must-exist (SET ... XX), and it refuses a session created at or before the
    marker, so neither a request in flight during the walk nor a key the walk never
    saw leaves the account a working session."""
    await client.set(_revoked_before_key(user_id), str(int(time.time())), ex=REVOKED_BEFORE_TTL_SECONDS)
    # ... and the generation every session of this user was minted under stops being current.
    await client.incr(_revoked_gen_key(user_id))
    dropped = 0
    async for key in client.scan_iter(match=f"{SESSION_PREFIX}*", count=500):
        raw = await client.get(key)
        try:
            blob = json.loads(raw) if raw else None
        except (TypeError, ValueError):
            continue
        if isinstance(blob, dict) and blob.get("user_id") == user_id:
            dropped += int(await client.delete(key))
    await client.delete(_user_key(user_id), _elevated_key(user_id))
    return dropped
