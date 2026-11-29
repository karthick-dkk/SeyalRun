"""How SeyalRun shows a time: in the platform's default time zone (IST unless an
admin changed it). Times are stored and compared in UTC; only text for people —
mail, waiting messages, audit details — goes through here."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_ZONE = "Asia/Kolkata"
_cache: dict = {"zone": DEFAULT_ZONE, "at": 0.0}


def set_zone(name: str | None) -> None:
    try:
        ZoneInfo(name or DEFAULT_ZONE)
        _cache["zone"] = name or DEFAULT_ZONE
    except (ZoneInfoNotFoundError, ValueError):
        _cache["zone"] = DEFAULT_ZONE
    _cache["at"] = time.monotonic()


def zone_name() -> str:
    return _cache["zone"]


def stale(max_age: float = 300.0) -> bool:
    return time.monotonic() - _cache["at"] > max_age


def zone() -> ZoneInfo:
    return ZoneInfo(_cache["zone"])


def local(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(zone())


def abbr(dt: datetime | None = None) -> str:
    """'IST' for Asia/Kolkata; the zone's own abbreviation elsewhere."""
    name = local(dt or datetime.now(UTC)).tzname() or ""
    return name if name and not name.startswith(("+", "-")) else _cache["zone"]


def fmt(dt: datetime | None, pattern: str = "%a %d %b %Y, %H:%M") -> str:
    if dt is None:
        return ""
    d = local(dt)
    return f"{d.strftime(pattern)} {abbr(d)}"


def fmt_range(start: datetime | None, end: datetime | None) -> str:
    if start is None:
        return ""
    if end is None:
        return fmt(start)
    s, e = local(start), local(end)
    if s.date() == e.date():
        return f"{s:%a %d %b %Y, %H:%M}–{e:%H:%M} {abbr(s)}"
    return f"{fmt(start)} – {fmt(end)}"
