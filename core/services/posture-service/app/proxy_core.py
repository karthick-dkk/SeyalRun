"""Package proxies (patching redesign): validation, which proxy a host uses by
default, the proxy a rollout uses, and the summary the plan preview shows.

Pure functions first; the async helpers at the end import the database models and
the sibling-service client lazily, so the validation and resolution rules can be
tested without either.

A proxy carries no secret. Its login is a username/password credential in the
SeyalRun vault (inventory-service), named here only by ``credential_id``;
automation-service resolves it while it builds the job and hands it to the host
on the job's stdin. Nothing in this module, the plan, events or evidence ever
holds the password.
"""

from __future__ import annotations

import ipaddress
import re

from libs.hosttags import TagError, canonical_selector

FAMILIES = ("apt", "dnf", "zypper")
MODES = ("keep", "rollout")
DIRECT = "direct"
MAX_NO_PROXY = 50
MAX_SELECTORS = 20
MAX_GROUPS = 200

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")
_ID = re.compile(r"[A-Za-z0-9-]{1,36}\Z")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\Z")
# scheme://host[:port] and nothing else: no user, no password, no path, no query.
_URL = re.compile(r"(https?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?/?\Z")


class ProxyError(ValueError):
    """A proxy definition that is refused (the API answers 400 with the message)."""


# ── validation ───────────────────────────────────────────────────────────────

def check_name(name: object) -> str:
    if not isinstance(name, str) or not NAME.match(name):
        raise ProxyError("name: lower-case letters, digits and hyphens, at most 40, starting with a letter or digit")
    return name


def _host_ok(host: str) -> bool:
    if host.startswith("["):
        try:
            return ipaddress.ip_address(host[1:-1]).version == 6
        except ValueError:
            return False
    if re.fullmatch(r"[0-9.]+", host):
        try:
            ipaddress.IPv4Address(host)
            return True
        except ValueError:
            return False
    return len(host) <= 253 and bool(_HOSTNAME.match(host))


def check_url(url: object) -> str:
    """``http(s)://host[:port]``, returned without a trailing slash. The login never
    goes in the URL: it comes only from the vault credential."""
    if not isinstance(url, str) or len(url) > 300:
        raise ProxyError("url must be http(s)://host[:port]")
    if "@" in url:
        raise ProxyError("url must not contain a user or password; choose a vault credential for the login")
    m = _URL.match(url)
    if not m or not _host_ok(m.group(2)):
        raise ProxyError("url must be http(s)://host[:port] with no path")
    if m.group(3) is not None and not 1 <= int(m.group(3)) <= 65535:
        raise ProxyError("url: the port must be 1-65535")
    return url.rstrip("/")


def url_parts(url: str) -> tuple[str, str, int | None]:
    m = _URL.match(url)
    if not m:
        raise ProxyError("url must be http(s)://host[:port]")
    return m.group(1), m.group(2), int(m.group(3)) if m.group(3) else None


def check_families(fams: object) -> list[str]:
    if not isinstance(fams, list) or not fams or not all(isinstance(f, str) and f in FAMILIES for f in fams):
        raise ProxyError("families must list at least one of apt, dnf, zypper")
    return [f for f in FAMILIES if f in fams]


def check_no_proxy_entry(entry: object) -> str:
    """A hostname, a domain (``example.com`` or ``.example.com``), an IP address or
    a CIDR. Nothing else, so the value is safe in every file it is written to."""
    if not isinstance(entry, str) or not entry or len(entry) > 253:
        raise ProxyError("no_proxy: each entry is a hostname, domain, IP address or CIDR")
    e = entry.strip().lower()
    if "/" in e or ":" in e or re.fullmatch(r"[0-9.]+", e):
        try:
            net = ipaddress.ip_network(e, strict=False) if "/" in e else ipaddress.ip_address(e)
        except ValueError as exc:
            raise ProxyError(f"no_proxy: {entry[:60]!r} is not a valid IP address or CIDR") from exc
        return str(net)
    if not _HOSTNAME.match(e[1:] if e.startswith(".") else e):
        raise ProxyError(f"no_proxy: {entry[:60]!r} is not a hostname, domain, IP address or CIDR")
    return e


def check_no_proxy(entries: object) -> list[str]:
    if entries is None:
        return []
    if not isinstance(entries, list) or len(entries) > MAX_NO_PROXY:
        raise ProxyError(f"no_proxy must be a list of at most {MAX_NO_PROXY} entries")
    return list(dict.fromkeys(check_no_proxy_entry(e) for e in entries))


def check_mode(mode: object) -> str:
    if mode not in MODES:
        raise ProxyError("mode must be keep or rollout")
    return mode  # type: ignore[return-value]


def check_selectors(items: object) -> list[str]:
    if items is None:
        return []
    if not isinstance(items, list) or len(items) > MAX_SELECTORS:
        raise ProxyError(f"tag_selectors must be a list of at most {MAX_SELECTORS}")
    try:
        return list(dict.fromkeys(canonical_selector(s) for s in items))
    except TagError as exc:
        raise ProxyError(f"tag_selectors: {exc}") from exc


def check_ids(items: object, what: str, limit: int = MAX_GROUPS) -> list[str]:
    if items is None:
        return []
    if not isinstance(items, list) or len(items) > limit or not all(isinstance(i, str) and _ID.match(i) for i in items):
        raise ProxyError(f"{what} must be a list of ids")
    return list(dict.fromkeys(items))


def validate(body: dict) -> dict:
    """The stored form of a proxy, or ProxyError."""
    cred = body.get("credential_id")
    if cred is not None and not (isinstance(cred, str) and _ID.match(cred)):
        raise ProxyError("credential_id is invalid")
    if not isinstance(body.get("enabled", True), bool):
        raise ProxyError("enabled must be true or false")
    return {"name": check_name(body.get("name")), "url": check_url(body.get("url")),
            "families": check_families(body.get("families", list(FAMILIES))),
            "no_proxy": check_no_proxy(body.get("no_proxy")), "credential_id": cred or None,
            "mode": check_mode(body.get("mode", "keep")), "group_ids": check_ids(body.get("group_ids"), "group_ids"),
            "tag_selectors": check_selectors(body.get("tag_selectors")), "enabled": body.get("enabled", True)}


# ── which proxy a host uses ──────────────────────────────────────────────────

def as_dict(p) -> dict:
    """A PatchProxy row (or a dict with the same keys) as a plain dict."""
    if isinstance(p, dict):
        return p
    return {k: getattr(p, k) for k in ("id", "name", "url", "families", "no_proxy", "credential_id", "mode",
                                       "group_ids", "tag_selectors", "enabled")}


def resolve_defaults(proxies: list, members: dict[str, set[str]]) -> tuple[dict[str, dict], dict[str, list[str]]]:
    """(host id -> the proxy it uses by default, host id -> names of every proxy that
    matched, only for hosts matched by more than one). ``members`` maps a proxy id to
    the hosts its groups (child groups included) or tag selectors cover. Disabled
    proxies are nobody's default. Of several, the alphabetically first name wins."""
    by_host: dict[str, list[dict]] = {}
    for p in sorted((as_dict(x) for x in proxies), key=lambda d: d["name"]):
        if not p.get("enabled", True):
            continue
        for hid in members.get(p["id"]) or ():
            by_host.setdefault(hid, []).append(p)
    chosen = {hid: ps[0] for hid, ps in by_host.items()}
    conflicts = {hid: [p["name"] for p in ps] for hid, ps in by_host.items() if len(ps) > 1}
    return chosen, conflicts


def removes_at_release(proxy: dict | None, cfg: dict) -> bool:
    """A proxy written for the rollout only: its mode says so, or the rollout does."""
    return bool(proxy) and (proxy.get("mode") == "rollout" or bool(cfg.get("proxy_remove_after")))


def frozen(p, cfg: dict) -> dict | None:
    """The per-host proxy choice as the plan keeps it: what the host needs, never the
    secret. Families are narrowed by the rollout's ``proxy_families``; none left = no proxy."""
    d = as_dict(p)
    fams = [f for f in d.get("families") or [] if f in (cfg.get("proxy_families") or FAMILIES)]
    if not fams:
        return None
    out = {"id": d["id"], "name": d["name"], "url": d["url"], "families": fams, "no_proxy": list(d.get("no_proxy") or []),
           "credential_id": d.get("credential_id"), "mode": d.get("mode") or "keep"}
    # What the host records: a proxy removed at release is written for the rollout.
    out["scope"] = "rollout" if removes_at_release(out, cfg) else "keep"
    return out


def choose(cfg: dict, proxies: list, defaults: dict[str, dict], host_ids: list[str]) -> dict[str, dict | None]:
    """The effective proxy for each host of a rollout. Config ``proxy``: "host" = each
    host's default, "none" = direct, else the id of one proxy for every host."""
    want = cfg.get("proxy", "host")
    if want == "none":
        return {h: None for h in host_ids}
    if want == "host":
        return {h: frozen(defaults[h], cfg) if h in defaults else None for h in host_ids}
    one = next((as_dict(p) for p in proxies if as_dict(p)["id"] == want), None)
    if one is None:
        raise ProxyError("the rollout's package proxy does not exist")
    if not one.get("enabled", True):
        raise ProxyError(f"the package proxy {one['name']!r} is disabled")
    f = frozen(one, cfg)
    return {h: f for h in host_ids}


def proxy_summary(choices: dict[str, dict | None], conflicts: dict[str, list[str]] | None = None,
                  names: dict[str, str] | None = None) -> dict:
    """For the plan preview: ``{"host_setting": {proxy name or "direct": count},
    "conflicts": [{host_id, hostname, proxies, chosen}]}``. Conflicts are listed only
    for hosts in ``choices`` that use their own default (config proxy "host")."""
    setting: dict[str, int] = {}
    for p in choices.values():
        key = p["name"] if p else DIRECT
        setting[key] = setting.get(key, 0) + 1
    out = []
    for hid, ps in sorted((conflicts or {}).items()):
        c = choices.get(hid)
        if hid in choices and c is not None and c["name"] == ps[0]:
            out.append({"host_id": hid, "hostname": (names or {}).get(hid, hid), "proxies": ps, "chosen": ps[0]})
    return {"host_setting": dict(sorted(setting.items())), "conflicts": out}


def repo_proxy(p) -> dict | None:
    """What a mirror "reached through" this proxy needs on the host."""
    if p is None:
        return None
    d = as_dict(p)
    if not d.get("enabled", True):
        return None
    return {"url": d["url"], "credential_id": d.get("credential_id")}


# ── database and inventory ───────────────────────────────────────────────────

async def tag_members(selectors: list[str]) -> set[str]:
    """Hosts whose EFFECTIVE tags match any selector (inventory decides; it is the
    only place tags are matched). Raises 502 when inventory cannot answer."""
    if not selectors:
        return set()
    import httpx

    from . import clients
    from .config import get_settings

    s = get_settings()
    try:
        r = await clients.client().get(f"{s.inventory_service_url}/api/v1/internal/host-tag-members",
                                       params=[("selectors", x) for x in selectors],
                                       headers=clients._token("inventory-service"))
        r.raise_for_status()
        return set(r.json().get("host_ids") or [])
    except httpx.HTTPError as exc:
        raise clients._upstream_error("inventory-service", exc) from exc


async def members_of(proxies: list) -> dict[str, set[str]]:
    from . import clients

    out: dict[str, set[str]] = {}
    for p in (as_dict(x) for x in proxies):
        if not p.get("enabled", True):
            continue
        hosts = await clients.hosts_in_groups(set(p.get("group_ids") or []))
        hosts |= await tag_members(list(p.get("tag_selectors") or []))
        out[p["id"]] = hosts
    return out


async def all_proxies(session) -> list:
    from sqlalchemy import select

    from .models import PatchProxy

    return list((await session.execute(select(PatchProxy).order_by(PatchProxy.name))).scalars().all())


async def defaults(session, proxies: list | None = None) -> tuple[dict[str, dict], dict[str, list[str]]]:
    proxies = await all_proxies(session) if proxies is None else proxies
    return resolve_defaults(proxies, await members_of(proxies))


async def rollout_proxies(session, cfg: dict, host_ids: list[str]) -> tuple[dict[str, dict | None], dict[str, list[str]], list[str]]:
    """(host id -> frozen proxy or None, conflicts, ids of everyone who edited a proxy
    in use). Raises ProxyError for a missing or disabled proxy id."""
    proxies = await all_proxies(session)
    if cfg.get("proxy", "host") == "host":
        dflt, conflicts = await defaults(session, proxies)
    else:
        dflt, conflicts = {}, {}
    chosen = choose(cfg, proxies, dflt, host_ids)
    used = {p["id"] for p in chosen.values() if p}
    editors = sorted({e for p in proxies if p.id in used for e in p.editor_ids or []})
    return chosen, conflicts, editors


async def rollout_proxy_summary(session, cfg: dict, host_ids: list[str], names: dict[str, str] | None = None) -> dict:
    """What the preview endpoint shows under ``proxy``."""
    chosen, conflicts, _ = await rollout_proxies(session, cfg, host_ids)
    return proxy_summary(chosen, conflicts, names)
