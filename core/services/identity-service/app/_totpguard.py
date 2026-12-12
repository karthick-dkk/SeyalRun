"""TOTP brute-force and replay guard (Redis).

pyotp only says whether a code matches; nothing stopped a caller from trying all
10^6 codes, or from replaying a code seen over a shoulder within its 90 seconds.
Per user:

  totp_fail:<uid>         attempts inside the counting window that did not succeed, each
                          counted BEFORE its code is compared (expires with the window)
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


# One attempt is reserved, atomically, BEFORE its code is looked at. Check-then-count as two
# steps let N concurrent guesses all pass the lock check before any of them was counted.
#   KEYS: fail counter, lock        ARGV: max failures, lockout seconds, window seconds
#   -> {0, seconds left}  locked: the code must not be looked at
#   -> {n, 0}             this is attempt n of the window
#   -> {n, 1}             attempt n is the last one: the lock is set NOW, the counter dropped
RESERVE_LUA = """
local left = redis.call('TTL', KEYS[2])
if left > 0 then return {0, left} end
if left == -1 then redis.call('EXPIRE', KEYS[2], ARGV[2]); return {0, tonumber(ARGV[2])} end
local n = redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[3]) end
if n >= tonumber(ARGV[1]) then
  redis.call('SET', KEYS[2], '1', 'EX', ARGV[2])
  redis.call('DEL', KEYS[1])
  return {n, 1}
end
return {n, 0}
"""


async def reserve_attempt(redis, user_id: str, *, max_failures: int, lockout_seconds: int,
                          window_seconds: int) -> tuple[int | None, bool]:
    """Take one of the user's attempts, in ONE Redis step (a Lua script), before the code
    is compared. Returns (locked_seconds, locks):

    - (seconds, False): locked — refuse without looking at the code.
    - (None, False): an attempt is reserved; a wrong code needs nothing more.
    - (None, True): the LAST attempt is reserved and the lock is already set, so nothing
      arriving meanwhile gets a further one. A wrong code leaves it; a right code lifts it
      (clear_failures(unlock=True)).

    An attempt counts until a success clears it, so no interleaving of concurrent guesses
    gets more than max_failures codes compared per window.
    """
    n, flag = await redis.eval(RESERVE_LUA, 2, fail_key(user_id), lock_key(user_id),
                               max_failures, lockout_seconds, window_seconds)
    if int(n) == 0:
        return int(flag), False
    return None, bool(int(flag))


async def claim_step(redis, user_id: str, step: int) -> bool:
    """Mark a time step as spent. False = its code was already accepted once."""
    return bool(await redis.set(used_key(user_id, step), "1", ex=USED_TTL, nx=True))


async def clear_failures(redis, user_id: str, *, unlock: bool = False) -> None:
    """A correct code: forget the failures. ``unlock`` when this attempt's own reservation
    set the lock (reserve_attempt returned locks=True)."""
    if unlock:
        await redis.delete(fail_key(user_id), lock_key(user_id))
    else:
        await redis.delete(fail_key(user_id))


async def admin_clear(redis, user_id: str) -> None:
    """Admin Unlock: lift the TOTP lock and forget the failures (the login lockout's Unlock
    calls this). The spent time steps (totp_used) stay: a code that was already accepted is
    still refused after an unlock."""
    await redis.delete(fail_key(user_id), lock_key(user_id))
