"""Modules: the parts of SeyalRun a site can switch off.

One definition, used by every service that has to honour a switch: which modules
exist and which API paths belong to each. Pure (no
imports beyond the standard library) so the unit suite runs it as it is and no
service can drift from another's idea of what "Patching" covers.

What a switch means
    Off: the module leaves the menu, its API answers 404 ``module_disabled`` at
    the gateway, its background work stops, its AI-agent tools are hidden. Its
    data stays, so switching it back on restores everything.

What has no switch
    Hosts, access rules, sessions, the vault and privileged accounts, automation
    jobs and the audit log are SeyalRun itself. They are not listed here, so no
    path of theirs can ever map to a module.

State
    ``{"disabled": {<key>: {"by": <username>, "at": <ISO time>, "reason": <text>}}}``
    stored by identity-service, which is the only writer. A key that is absent is
    enabled: a new module is on by default and a damaged record fails open to
    "enabled", never to an outage.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Module:
    key: str
    label: str
    description: str
    kind: str  # "module" | "integration"


MODULES: tuple[Module, ...] = (
    Module("patching", "Patching",
           "Patch rollouts in waves, maintenance windows, baselines, package mirrors and proxies, "
           "reboots with pre- and post-checks.", "module"),
    Module("posture", "Security posture",
           "Vulnerability findings from scanners and feeds, risk per host, exceptions.",
           "module"),
    Module("compliance", "Compliance",
           "CIS benchmark results, and where the hosts stand against PCI DSS, ISO 27001 and SOC 2.", "module"),
    Module("changes", "Change management",
           "Change requests with approval policies, approval by mailed link, and their own audit trail.",
           "module"),
    Module("server_policy", "Server policy",
           "Policies for local accounts, sudoers, sshd, password and lockout rules and file permissions, "
           "with drift checks and Fix.", "module"),
    Module("zabbix", "Zabbix integration",
           "Host import from Zabbix, the Zabbix frontend module and Terminal links, alert webhooks, "
           "maintenance during patching.", "module"),
    Module("mcp", "MCP server", "Lets AI agents use SeyalRun with a personal access token.", "integration"),
    Module("log_shipping", "Log shipping", "Sends logs and recordings to Elasticsearch or S3.", "integration"),
    Module("jumpserver", "JumpServer sign-in", "Lets users sign in with a JumpServer access token.", "integration"),
)
BY_KEY: dict[str, Module] = {m.key: m for m in MODULES}

# /api/v1/posture/<first segment>/... : who owns it. Anything not listed (hosts,
# collect, summary: the host facts every posture feature shares) has no owner and
# stays reachable while any of them is on.
_POSTURE_OWNER = {
    "patches": "patching", "patch-baselines": "patching", "patch-repos": "patching",
    "patch-windows": "patching", "patch-proxies": "patching", "package-ops": "patching",
    "policies": "server_policy", "policy-requests": "server_policy",
    "compliance": "compliance",
    "feeds": "posture", "findings": "posture", "scanners": "posture", "scans": "posture", "unmatched": "posture",
}
# /api/v1/posture/hosts/<id>/<action>
_POSTURE_HOST_ACTION = {
    "patch-history": "patching", "packages": "patching", "reboot": "patching", "policies": "server_policy",
}
_SEGMENT_OWNER = {"changes": "changes", "trigger-bindings": "zabbix", "triggers": "zabbix"}
# Single endpoints that belong to a module although their segment is core.
_EXACT_OWNER = {
    "hosts/sync-from-zabbix": "zabbix", "users/sync-from-zabbix": "zabbix",
    "auth/sso-exchange": "zabbix", "auth/zbx-sso-init": "zabbix",  # sign-in from the Zabbix frontend module
}


def module_for(path: str) -> str | None:
    """The module that owns an API path (the part after /api/v1/), or None.

    None means "no switch applies": the path is core, or shared between modules.
    """
    parts = [p for p in (path or "").split("?", 1)[0].strip("/").split("/") if p]
    if not parts:
        return None
    if "/".join(parts) in _EXACT_OWNER:
        return _EXACT_OWNER["/".join(parts)]
    if parts[0] in _SEGMENT_OWNER:
        return _SEGMENT_OWNER[parts[0]]
    if parts[0] == "posture" and len(parts) > 1:
        if parts[1] == "hosts" and len(parts) > 3:
            return _POSTURE_HOST_ACTION.get(parts[3])
        return _POSTURE_OWNER.get(parts[1])
    return None


def disabled_keys(state: dict | None) -> frozenset[str]:
    """Keys switched off, from a stored state. Unknown keys are ignored."""
    raw = (state or {}).get("disabled")
    if isinstance(raw, dict):
        return frozenset(k for k in raw if k in BY_KEY)
    if isinstance(raw, (list, tuple, set, frozenset)):
        return frozenset(k for k in raw if isinstance(k, str) and k in BY_KEY)
    return frozenset()


def is_enabled(state: dict | None, key: str) -> bool:
    return key not in disabled_keys(state)


def refusal(state: dict | None, path: str) -> dict | None:
    """The 404 body for a call into a module that is off, or None when it may pass."""
    key = module_for(path)
    if key is None or is_enabled(state, key):
        return None
    return {"detail": f"{BY_KEY[key].label} is switched off.", "code": "module_disabled", "module": key}


def nav_flags(state: dict | None) -> dict[str, bool]:
    """``module.<key>: bool`` for every module, merged into the gateway's menu
    answer. The UI hides a module's menu entries and pages from these; the areas a
    role may open are a separate question (RBAC), answered by the other keys."""
    off = disabled_keys(state)
    return {f"module.{m.key}": m.key not in off for m in MODULES}


def set_enabled(state: dict | None, key: str, enabled: bool, *, by: str, at: str, reason: str) -> dict:
    """The new state after one switch. Pure and idempotent; other keys are untouched."""
    if key not in BY_KEY:
        raise KeyError(key)
    disabled = {k: dict(v) for k, v in ((state or {}).get("disabled") or {}).items()
                if k in BY_KEY and isinstance(v, dict)}
    last = {k: dict(v) for k, v in ((state or {}).get("last_change") or {}).items()
            if k in BY_KEY and isinstance(v, dict)}
    change = {"by": by, "at": at, "reason": reason, "enabled": enabled}
    if enabled:
        disabled.pop(key, None)
    else:
        disabled[key] = {"by": by, "at": at, "reason": reason}
    last[key] = change
    return {"disabled": disabled, "last_change": last}


def describe(state: dict | None) -> list[dict]:
    """Every module with its state, in display order, for the admin page."""
    off = (state or {}).get("disabled") or {}
    last = (state or {}).get("last_change") or {}
    out = []
    for m in MODULES:
        info = off.get(m.key) if isinstance(off, dict) else None
        out.append({
            "key": m.key, "label": m.label, "description": m.description, "kind": m.kind,
            "enabled": m.key not in disabled_keys(state),
            "changed_by": (info or last.get(m.key) or {}).get("by", ""),
            "changed_at": (info or last.get(m.key) or {}).get("at", ""),
            "reason": (info or {}).get("reason", ""),
        })
    return out
