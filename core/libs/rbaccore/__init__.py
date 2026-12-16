"""Shared RBAC core — the single source of truth for role semantics.

Both api-gateway (enforcement) and identity-service (seed) import this, so the
built-in role permission docs and the merge/check logic exist in exactly ONE
place. Stdlib-only and pure (except nothing) so tests load it directly.

Permission document shape (per role, v2):
    {
      "all": bool,                         # superadmin-style: allow everything
      "flags": ["reveal", ...],            # capability flags (credential reveal, ...)
      "perms": {"<segment>": ["GET","POST","PUT","PATCH","DELETE"] | ["*"], ...}
    }

Roles answer CAPABILITY (which feature/verb). Resource access (which host, which
credential) is a SEPARATE mandatory gate in za_authorizations — see bypasses_authz.

v3 (4-role rewrite): exactly 4 roles — superadmin, admin, support, user — each
mapped to real backend segments (services/api-gateway/app/proxy.py SERVICE_ROUTES
is the authoritative segment list; every real segment appears in a group below,
nothing silently falls through to default-deny by omission). "playbook-run" is a
pseudo-segment: not a real routed segment, only meaningful via the special-case
check in services/api-gateway/app/rbac.py::is_authorized() that separates
"run an existing playbook" from "create/edit a playbook template" — both are
POST on the same real `job-templates` segment, so segment+method alone can't
tell them apart.
"""

from __future__ import annotations

ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]

# Highest privilege first — primary role + display precedence.
PRECEDENCE = ["superadmin", "admin", "support", "user"]

# Roles that BYPASS the mandatory za_authorization resource gate (break-glass).
# support/user are default-deny on resource actions (ssh connect, credential
# reveal, run-job) and need an explicit grant, even though support has broad
# CRUD capability over the underlying inventory/credential/playbook records.
_AUTHZ_BYPASS = frozenset({"superadmin", "admin"})

# Segment groups (upstream path first segment) — every real segment from
# proxy.SERVICE_ROUTES appears in exactly one group below.
_INVENTORY = ["hosts", "host-groups", "credentials", "credential-templates"]
# Zone/gateway management (ProxyJump chain topology) is admin-only — a support
# user can be authorized against hosts inside a zone without being able to
# reshape the zone's routing, same tier as _SYSTEM segments.
_ZONES = ["zones"]
_AUTOMATION = ["projects", "job-templates", "schedules", "job-runs",
               "secret-management-jobs", "trigger-bindings", "triggers"]
_SYSTEM = ["log-backend", "settings", "integrations", "command-filters",
           "command-groups", "login-acls", "housekeeping"]  # excluded from admin + support
# A Personal Access Token is the caller's OWN credential: every handler in
# identity-service/app/api/tokens.py scopes by current_user_id, so a token can
# only ever list, create or revoke rows belonging to the person asking, and it
# authenticates as them with exactly their existing permissions. Granting this
# escalates nothing — it is an alternative authentication factor for an identity
# the user already has. It sat in _SYSTEM (superadmin-only), so the API was
# written as self-service while the gateway refused everyone but superadmin.
# "notifications" is the WebSocket feed of the caller's OWN notifications, gated
# on the WS upgrade by api-gateway/app/ws_proxy.py. It was in SERVICE_ROUTES as a
# real upstream but in no role's permissions, so is_authorized() refused it for
# every role except superadmin (which passes on all=True) and the socket was
# closed with 4403 on connect. Self-scoped like the rest of _SELF.
_SELF = ["ssh", "sftp", "recordings", "metrics", "api-tokens", "notifications"]  # "auth" is always-allowed, not listed here
# SeyalRun 3.0 posture-service: host facts + vulnerability-feed snapshots. Admin
# gets every method (collect, feed import/activate — posture-service re-checks the
# REAL role for those, so a vouched custom-role write is still refused); support
# reads, host-scoped downstream exactly like the host list. "user" has no access.
_POSTURE = ["posture"]
# Change requests (3.0). Operators (admin, support) raise and run CRs; everyone
# signed in may read them (approvers are often plain users). Approve / reject is
# by signed mail link only, never through this segment. posture-service narrows
# writes further (policy "who may raise", owner-only start/complete).
_CHANGES = ["changes"]


def _grant(segments, methods=ALL_METHODS):
    return {s: list(methods) for s in segments}


# ── Built-in role permission docs — the ONE definition (seed + gateway fallback) ──
BUILTIN_ROLE_PERMS: dict[str, dict] = {
    "superadmin": {"all": True, "flags": ["reveal"], "perms": {}},

    "admin": {
        "flags": ["reveal", "mfa"],
        "perms": {
            **_grant(_INVENTORY + _ZONES + _AUTOMATION + _SELF + _POSTURE + _CHANGES),
            "authorizations": list(ALL_METHODS),
            "access-reviews": list(ALL_METHODS),  # PCI DSS Phase C — can revoke access, admin-only (not support)
            "audit": ["GET"],
            "users": ["GET", "PUT"],   # edit existing users; cannot create (POST)
            "roles": ["GET"],          # view only; cannot create/edit role definitions
        },
    },

    "support": {
        "flags": [],
        "perms": {
            **_grant(_INVENTORY + _AUTOMATION),
            "authorizations": list(ALL_METHODS),
            "ssh": ["GET", "POST", "DELETE"],
            # File management rides an SSH session the caller already holds; the
            # per-host sftp/upload/download grants are what actually gate it (see
            # terminal-service/app/api/sftp.py), exactly as they gate ssh itself.
            "sftp": list(ALL_METHODS),
            "recordings": ["GET"],
            "metrics": ["GET"],
            "posture": ["GET"],                # read-only posture; host-scoped downstream
            "changes": list(ALL_METHODS),      # raise and run change requests
            "api-tokens": list(ALL_METHODS),   # own tokens only — see _SYSTEM note
            "notifications": ["GET"],          # own notification feed (WS upgrade)
            "users": ["GET", "PUT"],   # same restricted scope as admin
            "roles": ["GET"],
        },
    },

    "user": {
        "flags": [],
        "perms": {
            "hosts": ["GET"],
            "ssh": ["GET", "POST", "DELETE"],
            "sftp": list(ALL_METHODS),   # gated per-host by the sftp/upload/download grants
            "job-runs": ["GET"],
            "job-templates": ["GET"],
            "api-tokens": list(ALL_METHODS),   # own tokens only — see _SYSTEM note
            "notifications": ["GET"],          # own notification feed (WS upgrade)
            "playbook-run": ["POST"],   # pseudo-segment: only .../job-templates/{id}/run
            "changes": ["GET"],         # read change requests (approvers decide by mail link)
            "recordings": ["GET"],
        },
    },
}

BUILTIN_ROLE_NAMES = frozenset(BUILTIN_ROLE_PERMS)


# ── Pure helpers (unit-tested directly, no DB) ────────────────────────────────
def merge_roles(direct: list[str], group_roles: list[str]) -> list[str]:
    """Effective role set = direct ∪ group-granted, deduped, ordered by precedence
    (unknown roles appended in first-seen order). This is THE union — every auth
    path (JWT mint, live-refresh, SSO) must route through it."""
    seen: dict[str, None] = {}
    for r in list(direct or []) + list(group_roles or []):
        if r and r not in seen:
            seen[r] = None
    names = list(seen)
    ranked = [r for r in PRECEDENCE if r in seen]
    tail = [r for r in names if r not in PRECEDENCE]
    return ranked + tail


def primary_role(roles: list[str]) -> str:
    for r in PRECEDENCE:
        if r in roles:
            return r
    return roles[0] if roles else "user"


_WRITE_METHODS = [m for m in ALL_METHODS if m != "GET"]
_ADMIN_RANK = PRECEDENCE.index("admin")
_SUPPORT_RANK = PRECEDENCE.index("support")
_USER_RANK = len(PRECEDENCE) - 1


def _has(container, needle: str) -> bool:
    """`needle in container`, as role_allows / doc_can_reveal apply it to a stored
    document (a list holds it, a str contains it, a dict has the key); anything else
    holds nothing here (those checks would raise on it, so it grants nothing)."""
    return isinstance(container, (list, str, dict)) and needle in container


def _allows(doc, method: str, seg: str) -> bool:
    """role_allows that answers False for a document it cannot read."""
    try:
        return role_allows(doc, method, seg)
    except (TypeError, AttributeError):
        return False


def _write_methods(methods) -> list[str]:
    """The write methods a segment's entry grants ("*" = all of them)."""
    return [m for m in _WRITE_METHODS if _has(methods, m) or _has(methods, "*")]


def role_rank(name: str, doc: dict | None) -> int:
    """Where ONE role sits in PRECEDENCE: 0 = superadmin ... len-1 = user (lower = more
    privilege). A built-in role ranks by its name. A custom role ranks by what its
    stored permission document GRANTS, never by its name:
      * superadmin when it is all-access ("all" truthy) or carries the "*" wildcard
        segment;
      * admin when it carries the reveal or mfa flag, or a write the built-in support
        role does not have;
      * support when it has a write the built-in user role does not have;
      * user otherwise (read-only, or only the writes every user has).
    Pure, and total: a document the gateway could not read grants nothing."""
    if name in PRECEDENCE:
        return PRECEDENCE.index(name)
    if not isinstance(doc, dict):
        return _USER_RANK
    perms = doc.get("perms")
    perms = perms if isinstance(perms, dict) else {}
    if doc.get("all") or perms.get("*"):
        return 0
    flags = doc.get("flags")
    if _has(flags, "reveal") or _has(flags, "mfa"):
        return _ADMIN_RANK
    user, support = BUILTIN_ROLE_PERMS["user"], BUILTIN_ROLE_PERMS["support"]
    rank = _USER_RANK
    for seg, methods in perms.items():
        for m in _write_methods(methods):
            if _allows(user, m, seg):
                continue
            if not _allows(support, m, seg):
                return _ADMIN_RANK
            rank = _SUPPORT_RANK
    return rank


def doc_within(doc: dict | None, holder_docs: object) -> bool:
    """Does every capability `doc` grants exist in at least one of `holder_docs` (the
    documents of the roles somebody holds)? all-access needs an all-access holder; the
    "*" segment needs a holder with that wildcard; each method of each segment and each
    flag needs a holder that has it. Used so nobody defines a role that grants more
    than they hold themselves. Pure, and total."""
    if not isinstance(doc, dict):
        return True
    holders = [h for h in holder_docs if isinstance(h, dict)] if isinstance(holder_docs, list) else []
    if any(h.get("all") for h in holders):
        return True
    if doc.get("all"):
        return False
    flags = doc.get("flags")
    names = [f for f in flags if isinstance(f, str)] if isinstance(flags, list) else []
    for flag in dict.fromkeys(names + [f for f in ("reveal", "mfa") if _has(flags, f)]):
        if not any(_has(h.get("flags"), flag) for h in holders):
            return False
    perms = doc.get("perms")
    for seg, methods in (perms if isinstance(perms, dict) else {}).items():
        named = [m for m in methods if isinstance(m, str) and m != "*"] if isinstance(methods, list) else []
        wanted = named + [m for m in ALL_METHODS if _has(methods, m) or _has(methods, "*")]
        for m in dict.fromkeys(wanted):
            if not any(_allows(h, m, seg) for h in holders):
                return False
    return True


def highest_rank(ranks: list[int]) -> int:
    """The rank of an account (or a group) from the ranks of its roles: the most
    privileged one. No role at all ranks as 'user'."""
    return min(list(ranks or []) + [len(PRECEDENCE) - 1])


def outranks(actor_rank: int, actor_is_superadmin: bool, other_rank: int) -> bool:
    """May the actor grant a role of rank `other_rank`, or change an account or group
    whose highest role has that rank? Only what is strictly BELOW the actor's own
    highest role; a real superadmin (the built-in role, not a custom all-access one)
    keeps full rights."""
    return bool(actor_is_superadmin) or other_rank > actor_rank


def role_allows(doc: dict | None, method: str, seg: str) -> bool:
    """Does ONE role's permission doc permit method on segment? Pure."""
    if not doc:
        return False
    if doc.get("all"):
        return True
    methods = (doc.get("perms") or {}).get(seg) or (doc.get("perms") or {}).get("*")
    if not methods:
        return False
    return method in methods or "*" in methods


def doc_can_reveal(doc: dict | None) -> bool:
    if not doc:
        return False
    return bool(doc.get("all")) or "reveal" in (doc.get("flags") or [])


def doc_can_mfa(doc: dict | None) -> bool:
    if not doc:
        return False
    return bool(doc.get("all")) or "mfa" in (doc.get("flags") or [])


def bypasses_authz(roles: list[str]) -> bool:
    """True if the caller skips the mandatory za_authorization resource gate.
    ONLY superadmin/admin (break-glass). support/user are default-deny on
    resource actions even when their role grants the capability."""
    return any(r in _AUTHZ_BYPASS for r in (roles or []))


def authz_bypass_role_names() -> frozenset[str]:
    """The role-name set bypasses_authz checks against, for callers that need
    to filter/query by role name directly (e.g. a bulk DB query resolving
    which users hold a bypass role) rather than evaluate one user's roles at a
    time — keeps the single definition of "bypass role" in this module."""
    return _AUTHZ_BYPASS
