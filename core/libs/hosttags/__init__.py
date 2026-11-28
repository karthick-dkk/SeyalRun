"""Host tags — key=value labels on hosts and host groups, and tag selectors.

Shared by inventory-service (which stores tags and answers "which hosts match")
and identity-service (which stores selectors on access rules and viewer rows and
must refuse a malformed one before it is saved). Stdlib only, so both images and
the test suite import the same rules.

Format
------
* key   ``^[a-z0-9][a-z0-9_.-]{0,62}$``     lower case, so ``Env`` and ``env``
  can never be two different keys an admin confuses on a grant.
* value ``^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$``  case is kept (``eu-West-1``,
  ``team/dba``); ``,`` ``=`` and whitespace are not allowed, which is what makes
  the selector string below unambiguous.
* a host or group carries at most one value per key.

Selector
--------
``env=prod,app=payments`` — one or more pairs, ANDed. The canonical form sorts
the pairs by key, so the same selector always has the same spelling (stored on a
rule, used as a cache key, compared for duplicates). A key may appear only once
in a selector: ``env=prod,env=dev`` can never match a host (one value per key)
and is refused rather than stored as a rule that silently grants nothing. A rule
holds a list of selectors, ORed — the same shape as host_group_ids.

Inheritance (effective tags)
----------------------------
A host's effective tags are its own tags, plus those of every group it is in,
plus those of all their ancestors. When two levels set the same key with
different values, the NEAREST wins:

1. the host's own tag;
2. otherwise the group at the smallest distance — 1 for a group the host is
   directly in, 2 for that group's parent, and so on (a group reachable along
   several paths counts at its shortest distance);
3. a tie at the same distance (the host is in two groups that disagree) is
   broken by group NAME, ascending (names are unique), then id. Deterministic
   and visible to an admin in the UI, which marks where each tag came from.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

# fullmatch, not match: "$" alone would accept a trailing newline.
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")

MAX_TAGS = 50            # per host / per group
MAX_SELECTOR_PAIRS = 10  # pairs ANDed in one selector
MAX_SELECTORS = 50       # selectors ORed on one rule


class TagError(ValueError):
    """A tag or selector that does not meet the format above."""


def check_pair(key: str, value: str) -> tuple[str, str]:
    if not isinstance(key, str) or not KEY_RE.fullmatch(key):
        raise TagError(f"invalid tag key {key!r}: lower-case letters, digits, '_', '.', '-'; "
                       "starts with a letter or digit; at most 63 characters")
    if not isinstance(value, str) or not VALUE_RE.fullmatch(value):
        raise TagError(f"invalid value for tag {key!r}: letters, digits, '_', '.', ':', '/', '-'; "
                       "starts with a letter or digit; at most 128 characters")
    return key, value


def validate_tags(tags: Mapping[str, str] | None) -> dict[str, str]:
    """A host's or group's own tags, checked; keys sorted. A dict already holds
    at most one value per key."""
    if tags is None:
        return {}
    if not isinstance(tags, Mapping):
        raise TagError("tags must be an object of key: value")
    if len(tags) > MAX_TAGS:
        raise TagError(f"at most {MAX_TAGS} tags")
    return dict(sorted(check_pair(k, v) for k, v in tags.items()))


def parse_selector(text: str) -> dict[str, str]:
    """``"env=prod,app=payments"`` -> ``{"app": "payments", "env": "prod"}``."""
    if not isinstance(text, str):
        raise TagError("a tag selector must be a string like env=prod,app=payments")
    parts = [p.strip() for p in text.split(",")]
    if not text.strip() or any(not p for p in parts):
        raise TagError("a tag selector needs at least one key=value pair, separated by commas")
    if len(parts) > MAX_SELECTOR_PAIRS:
        raise TagError(f"a tag selector may AND at most {MAX_SELECTOR_PAIRS} pairs")
    out: dict[str, str] = {}
    for part in parts:
        key, sep, value = part.partition("=")
        if not sep:
            raise TagError(f"{part!r} is not key=value")
        key, value = check_pair(key.strip(), value.strip())
        if key in out:
            raise TagError(f"key {key!r} appears twice in one selector — a host has one value per key")
        out[key] = value
    return dict(sorted(out.items()))


def format_selector(sel: Mapping[str, str]) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(sel.items()))


def canonical_selector(text: str) -> str:
    return format_selector(parse_selector(text))


def canonical_selectors(items: Iterable[str] | None) -> list[str]:
    """A rule's selector list: each canonical, duplicates dropped, order kept."""
    out: list[str] = []
    for item in items or []:
        c = canonical_selector(item)
        if c not in out:
            out.append(c)
    if len(out) > MAX_SELECTORS:
        raise TagError(f"at most {MAX_SELECTORS} tag selectors on one rule")
    return out


def matches(selector: Mapping[str, str], tags: Mapping[str, str]) -> bool:
    """Every pair of the selector is among the tags. An empty selector matches
    nothing — it must never be read as "every host"."""
    return bool(selector) and all(tags.get(k) == v for k, v in selector.items())


def group_distances(parent_of: Mapping[str, str | None], direct_groups: Iterable[str]) -> dict[str, int]:
    """{group: shortest distance} over the host's groups and their ancestors;
    1 for a group the host is directly in. Cycle-safe: a group is expanded only
    when a strictly shorter distance to it is found."""
    dist: dict[str, int] = {}
    frontier = [(g, 1) for g in direct_groups if g]
    while frontier:
        nxt = []
        for gid, d in frontier:
            if gid in dist and dist[gid] <= d:
                continue
            dist[gid] = d
            parent = parent_of.get(gid)
            if parent:
                nxt.append((parent, d + 1))
        frontier = nxt
    return dist


def effective_tags(
    own: Mapping[str, str],
    direct_groups: Iterable[str],
    parent_of: Mapping[str, str | None],
    group_tags: Mapping[str, Mapping[str, str]],
    group_names: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, str | None]]:
    """(tags, source) for one host. ``source[key]`` is None for the host's own
    tag, else the id of the group that supplied the winning value. Rule in the
    module docstring."""
    names = group_names or {}
    tags: dict[str, str] = dict(own)
    source: dict[str, str | None] = {k: None for k in own}
    dist = group_distances(parent_of, direct_groups)
    for gid in sorted(dist, key=lambda g: (dist[g], names.get(g, ""), g)):
        for key, value in (group_tags.get(gid) or {}).items():
            if key not in tags:
                tags[key] = value
                source[key] = gid
    return dict(sorted(tags.items())), dict(sorted(source.items()))
