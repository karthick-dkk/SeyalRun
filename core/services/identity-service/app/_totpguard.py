"""TOTP brute-force and replay guard (Redis).

pyotp only says whether a code matches; nothing stopped a caller from trying all
10^6 codes, or from replaying a code seen over a shoulder within its 90 seconds.
Per user:

  totp_fail:<uid>         failures inside the counting window (expires with it)
  totp_lock:<uid>         present while locked; its TTL is the time left
  totp_used:<uid>:<step>  a time step whose code was already accepted

The thresholds are the login lockout's (login_max_failures, login_lockout_seconds,
login_attempt_window_seconds). The Rust identity-service shares this Redis: key
names, values and TTLs are the same there.

Pure/dependency-free (the Redis client is passed in) so tests/ can load it by path,
like _lockout.
"""

from __future__ import annotations

FAIL_PREFIX = "totp_fail:"
LOCK_PREFIX = "totp_lock:"
USED_PREFIX = "totp_used:"

# A step's code is accepted for up to 90s (valid_window=1); remember it for longer.
USED_TTL = 120


def fail_key(user_id: str) -> str:
    return f"{FAIL_PREFIX}{user_id}"


def lock_key(user_id: str) -> str:
    return f"{LOCK_PREFIX}{user_id}"


def used_key(user_id: str, step: int) -> str:
    return f"{USED_PREFIX}{user_id}:{step}"


def locked_detail(seconds: int) -> str:
    """Same wording as the password-login lockout."""
    return f"too many failed attempts; try again in {seconds}s"


async def locked_for(redis, user_id: str) -> int | None:
    """Remaining lock seconds, or None when not locked."""
    ttl = await redis.ttl(lock_key(user_id))
    return int(ttl) if ttl and int(ttl) > 0 else None


async def record_failure(redis, user_id: str, *, max_failures: int, lockout_seconds: int,
                         window_seconds: int) -> bool:
    """Count one failure; lock the user once the threshold is reached. True = now locked."""
    key = fail_key(user_id)
    # One transaction, so a counter can never be left behind without an expiry.
    pipe = redis.pipeline(transaction=True)
    pipe.set(key, 0, ex=window_seconds, nx=True)
    pipe.incr(key)
    count = int((await pipe.execute())[-1])
    if count >= max_failures:
        await redis.set(lock_key(user_id), "1", ex=lockout_seconds)
        await redis.delete(key)
        return True
    return False


async def claim_step(redis, user_id: str, step: int) -> bool:
    """Mark a time step as spent. False = its code was already accepted once."""
    return bool(await redis.set(used_key(user_id, step), "1", ex=USED_TTL, nx=True))


async def clear_failures(redis, user_id: str) -> None:
    await redis.delete(fail_key(user_id))
