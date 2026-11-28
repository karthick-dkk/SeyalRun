"""When a time-boxed grant ends, the open terminal session ends with it.

An approved access request (or any rule with an end date) stops NEW logins when
it runs out, but a session opened before that stayed connected for as long as
the user kept it open. The terminal now asks identity, at connect, until when
SSH with this account stays granted (``access_until`` from authz/resolve), then:

  * ``WARN_SECONDS`` before that moment it re-asks — a renewed or replaced grant
    moves the deadline and nothing is shown — and otherwise warns the user;
  * at that moment it re-asks once more and, unless the grant was extended or
    made permanent, closes the session (status ``expired``, audited by
    session.end).

If identity cannot be reached at the deadline the session is closed anyway: the
end time is a fact identity already gave, and an outage must not extend access.
A session with no end (a permanent rule, or a JIT-elevated admin whose access
is not a rule) gets no watch.

Pure logic, no I/O: ``AccessDeadline.step`` takes the current time and a way to
re-ask, and returns what the session loop should do.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Awaitable, Callable, Union

WARN_SECONDS = 300


class _Mark:
    def __init__(self, name: str):
        self.name = name

    def __repr__(self) -> str:
        return self.name


UNKNOWN = _Mark("UNKNOWN")   # identity could not answer
GONE = _Mark("GONE")         # the session's account is no longer granted ssh on this host
FOREVER = _Mark("FOREVER")   # still granted, by a rule with no end

Answer = Union[datetime, _Mark]
Refresh = Callable[[], Awaitable[Answer]]


def parse_until(value) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def answer_from_resolve(resolve: dict, credential_id: str) -> Answer:
    """Read authz/resolve the way session creation does: the account must be one
    the grant names, and ssh must be allowed (empty actions = no per-action limit)."""
    creds = resolve.get("credential_ids") or ([resolve["credential_id"]] if resolve.get("credential_id") else [])
    actions = resolve.get("actions") or []
    if credential_id not in creds or (actions and "ssh" not in actions):
        return GONE
    return parse_until(resolve.get("access_until")) or FOREVER


class AccessDeadline:
    def __init__(self, until: datetime | None):
        self.until = until
        self.warned = False

    @property
    def active(self) -> bool:
        return self.until is not None

    async def step(self, now: datetime, refresh: Refresh) -> str | None:
        """"warn", "expire" or None. Re-asks identity only at the two moments
        that matter, so a quiet session costs nothing in between."""
        if self.until is None:
            return None
        if now >= self.until:
            fresh = await refresh()
            if fresh is FOREVER:
                self.until = None
                return None
            if isinstance(fresh, datetime) and fresh > now:
                return self._move(fresh, now)
            return "expire"          # GONE, UNKNOWN, or an end that has passed
        if self.warned or (self.until - now).total_seconds() > WARN_SECONDS:
            return None
        fresh = await refresh()
        if fresh is FOREVER:
            self.until = None
            return None
        if isinstance(fresh, datetime):
            if fresh <= now:
                self.until = fresh
                return "expire"
            return self._move(fresh, now)
        # UNKNOWN or GONE: keep the known end, tell the user; the deadline decides.
        self.warned = True
        return "warn"

    def _move(self, fresh: datetime, now: datetime) -> str | None:
        self.until = fresh
        self.warned = (fresh - now).total_seconds() <= WARN_SECONDS
        return "warn" if self.warned else None
