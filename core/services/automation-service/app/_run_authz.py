"""May this person run a template on these hosts, with these credentials?

A template run reaches hosts with a credential, exactly like a terminal session, so it is
held to the same rule as terminal-service's session creation (4.2 security review H-2):

  * every target host must be in identity-service's STRICT authorized host ids for the
    caller (``/internal/authz/host-ids?strict=true``: real authorization records, never
    role alone);
  * a credential the CALLER chose (``credential_mode`` "all" or "per_host") must be among
    the credentials granted for that host (``/internal/authz/resolve``). The template's
    own pinned credential is the template author's choice and is not checked here.

A caller whose REAL role (X-User-Real-Role, never the write-vouched X-User-Role) is admin
or superadmin keeps what they had before: no check. Applied wherever a person's request
creates a run: run_template and rerun (a re-run replays the targets and credentials
somebody else may have chosen). Schedules take neither targets nor credentials from their
author, so there is nothing of the caller's to check there.

If identity-service cannot be asked, the run is refused (503): never "could not check,
so allowed".

Module top is stdlib only, so the decision is unit-tested without the service's
dependencies; httpx and the settings are imported where the calls are made.
"""

from __future__ import annotations

UNCHECKED = "host authorization could not be checked"
ADMIN_ROLES = ("admin", "superadmin")


class RunRefused(Exception):
    """The run may not be created: ``status`` and ``detail`` of the answer."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def is_admin(real_role: str | None) -> bool:
    return real_role in ADMIN_ROLES


def caller_pairs(target_host_ids: list, mode: str | None, credential_id: object,
                 host_credentials: object) -> list[tuple[str, str]]:
    """(host id, credential id) for every credential the CALLER chose."""
    if mode == "all":
        if not credential_id:
            return []
        return [(str(h), str(credential_id)) for h in target_host_ids or []]
    if mode == "per_host" and isinstance(host_credentials, dict):
        # Sorted by host: which refusal comes first must not depend on JSON key order.
        return sorted((str(h), str(c)) for h, c in host_credentials.items() if c)
    return []


def host_refusal(target_host_ids: list, allowed_host_ids) -> str | None:
    """The first target the caller holds no grant for, as terminal-service words it."""
    allowed = set(allowed_host_ids or [])
    for h in target_host_ids or []:
        if str(h) not in allowed:
            return f"not authorized for host {h}"
    return None


def granted_credentials(resolve: object) -> list[str]:
    """The credentials a resolve answer grants: credential_ids, else the single one."""
    if not isinstance(resolve, dict):
        raise ValueError("resolve answer is not an object")
    ids = resolve.get("credential_ids")
    if ids:
        if not isinstance(ids, list):
            raise ValueError("credential_ids is not a list")
        return [str(c) for c in ids]
    one = resolve.get("credential_id")
    return [str(one)] if one else []


def credential_refusal(host_id: str, credential_id: str, granted: list[str]) -> str | None:
    if credential_id not in granted:
        return f"credential not authorized for host {host_id}"
    return None


async def authorize_run(real_role: str | None, user_id: str, target_host_ids: list, mode: str | None,
                        credential_id: object, host_credentials: object,
                        transport=None, base_url: str | None = None, token: str | None = None) -> None:
    """Raises RunRefused (403 not authorized, 503 could not be checked); returns when
    the run may be created. ``transport``, ``base_url`` and ``token`` are for tests."""
    if is_admin(real_role):
        return
    targets = [str(h) for h in target_host_ids or []]
    pairs = caller_pairs(targets, mode, credential_id, host_credentials)
    if not targets and not pairs:
        return

    import httpx

    if base_url is None:
        from libs.servicetoken import mint

        from app.config import get_settings

        settings = get_settings()
        base_url = settings.identity_service_url
        token = mint("automation-service", "identity-service", settings.service_jwt_secret)
    headers = {"X-Service-Token": token or ""}

    async def ask(client, path: str, params: dict) -> dict:
        r = await client.get(path, params=params, headers=headers)
        if r.status_code != 200:
            raise ValueError(f"identity-service answered {r.status_code}")
        body = r.json()
        if not isinstance(body, dict):
            raise ValueError("identity-service answered something that is not an object")
        return body

    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=10, transport=transport) as client:
            if targets:
                body = await ask(client, "/api/v1/internal/authz/host-ids", {"user_id": user_id, "strict": "true"})
                host_ids = body.get("host_ids") or []
                if not isinstance(host_ids, list):
                    raise ValueError("host_ids is not a list")
                refused = host_refusal(targets, [str(h) for h in host_ids])
                if refused:
                    raise RunRefused(403, refused)
            granted: dict[str, list[str]] = {}
            for host_id, cred in pairs:
                if host_id not in granted:
                    granted[host_id] = granted_credentials(await ask(
                        client, "/api/v1/internal/authz/resolve", {"user_id": user_id, "host_id": host_id}))
                refused = credential_refusal(host_id, cred, granted[host_id])
                if refused:
                    raise RunRefused(403, refused)
    except (httpx.HTTPError, ValueError) as exc:
        raise RunRefused(503, UNCHECKED) from exc
