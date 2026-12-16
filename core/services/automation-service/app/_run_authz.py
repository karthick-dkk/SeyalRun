"""May this person run a template on these hosts, with these credentials?

A template run reaches hosts with a credential, exactly like a terminal session, so it is
held to the same rule as terminal-service's session creation (4.2 security review H-2):

  * every target host must be in identity-service's STRICT authorized host ids for the
    caller (``/internal/authz/host-ids?strict=true``: real authorization records, never
    role alone);
  * every credential the run will use on a host must be among the credentials granted
    for that host (``/internal/authz/resolve``): the one the caller chose
    (``credential_mode`` "all" or "per_host"), the template's pinned credential when the
    mode is "default", and the ones its params name (``sudo_credential_id``,
    ``subject_credential_id``). Not covered: a host's own linked credential, which the
    executor falls back to when nothing else is given.

A person whose REAL role (X-User-Real-Role, never the write-vouched X-User-Role) is admin
or superadmin keeps what they had before: no check. Applied wherever a person's request
creates a run or decides what a later run does:

  * run_template and rerun (a re-run replays the targets and credentials somebody else
    may have chosen); for a chain, every step template's own hosts and credentials too,
    and the chain executor asks again before each step;
  * a schedule: its author when it is created or changed, and everyone on record for it
    (created_by, editor_ids) each time it fires (``authorize_people``: their roles are
    read from identity-service, and an unknown or disabled person is refused).

If identity-service cannot be asked, the run is refused (503): never "could not check,
so allowed".

Module top is stdlib only, so the decision is unit-tested without the service's
dependencies; httpx and the settings are imported where the calls are made.
"""

from __future__ import annotations

UNCHECKED = "host authorization could not be checked"
NOBODY = "nobody is on record for this run, so its host authorization cannot be checked"
ADMIN_ROLES = ("admin", "superadmin")
# Params that name a credential the run uses besides its login: the sudo password, and
# the account an account operation acts on.
CREDENTIAL_PARAMS = ("sudo_credential_id", "subject_credential_id", "subject_cred_id")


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


def param_credentials(params: object) -> list[str]:
    """The credentials a run's params name (CREDENTIAL_PARAMS), each once, in that order."""
    if not isinstance(params, dict):
        return []
    return list(dict.fromkeys(str(params[k]) for k in CREDENTIAL_PARAMS if params.get(k)))


def run_pairs(target_host_ids: list, mode: str | None, credential_id: object, host_credentials: object,
              pinned_credential_id: object = None, params: object = None) -> list[tuple[str, str]]:
    """(host id, credential id) for every credential the run will use that is known
    before it starts: the caller's choice, else (mode "default") the pinned credential,
    and on every target the credentials its params name. Each pair once."""
    targets = [str(h) for h in target_host_ids or []]
    pairs = caller_pairs(targets, mode, credential_id, host_credentials)
    if mode not in ("all", "per_host") and pinned_credential_id:
        pairs += [(h, str(pinned_credential_id)) for h in targets]
    for cred in param_credentials(params):
        pairs += [(h, cred) for h in targets]
    return list(dict.fromkeys(pairs))


def chain_legs(step_templates: list) -> list[dict]:
    """What each step of a chain will touch, as the chain executor runs it: the step
    template's own hosts, its pinned credential and its default params."""
    return [{"target_host_ids": list(t.target_host_ids or []), "pinned_credential_id": t.credential_id,
             "params": t.default_params or {}} for t in step_templates if t is not None]


async def step_templates(session, chain_steps: object) -> list:
    """Each step's template of a chain, in order; a step without one (deleted, or not a
    step) is left out: the chain executor reports it when the chain runs."""
    from app.models import ZAJobTemplate

    out = []
    for step in chain_steps if isinstance(chain_steps, list) else []:
        template_id = step.get("template_id") if isinstance(step, dict) else None
        tmpl = await session.get(ZAJobTemplate, template_id) if isinstance(template_id, str) and template_id else None
        if tmpl is not None:
            out.append(tmpl)
    return out


def real_role_of(roles: object) -> str | None:
    """The role authorize_run is asked with, from a person's effective roles
    (_approval.fetch_roles): None for an unknown or disabled person."""
    if not isinstance(roles, list):
        return None
    return next((r for r in ("superadmin", "admin") if r in roles), "user")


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


def run_checks(target_host_ids: list, mode: str | None, credential_id: object, host_credentials: object,
               pinned_credential_id: object = None, params: object = None,
               legs: list | None = None) -> list[tuple[list[str], list[tuple[str, str]]]]:
    """(targets, pairs) of the run and of each leg; one with neither is left out."""
    checks = []
    for leg in [{"target_host_ids": target_host_ids, "mode": mode, "credential_id": credential_id,
                 "host_credentials": host_credentials, "pinned_credential_id": pinned_credential_id,
                 "params": params}, *(legs or [])]:
        targets = [str(h) for h in leg.get("target_host_ids") or []]
        pairs = run_pairs(targets, leg.get("mode"), leg.get("credential_id"), leg.get("host_credentials"),
                          leg.get("pinned_credential_id"), leg.get("params"))
        if targets or pairs:
            checks.append((targets, pairs))
    return checks


async def authorize_run(real_role: str | None, user_id: str, target_host_ids: list, mode: str | None,
                        credential_id: object, host_credentials: object,
                        transport=None, base_url: str | None = None, token: str | None = None, *,
                        pinned_credential_id: object = None, params: object = None, legs: list | None = None) -> None:
    """Raises RunRefused (403 not authorized, 503 could not be checked); returns when
    the run may be created. ``legs`` are further host sets the same run reaches (a
    chain's steps, see chain_legs), each checked like the run itself. ``transport``,
    ``base_url`` and ``token`` are for tests."""
    if is_admin(real_role):
        return
    checks = run_checks(target_host_ids, mode, credential_id, host_credentials, pinned_credential_id, params, legs)
    if not checks:
        return

    import httpx

    if base_url is None:
        from libs.servicetoken import mint

        from app.config import get_settings

        settings = get_settings()
        base_url = settings.identity_service_url
        token = mint("automation-service", "identity-service", settings.service_jwt_secret)
    headers = {"X-Service-Token": token or ""}

    async def ask(client, path: str, query: dict) -> dict:
        r = await client.get(path, params=query, headers=headers)
        if r.status_code != 200:
            raise ValueError(f"identity-service answered {r.status_code}")
        body = r.json()
        if not isinstance(body, dict):
            raise ValueError("identity-service answered something that is not an object")
        return body

    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=10, transport=transport) as client:
            allowed: list[str] | None = None
            granted: dict[str, list[str]] = {}
            for targets, pairs in checks:
                if targets:
                    if allowed is None:
                        body = await ask(client, "/api/v1/internal/authz/host-ids", {"user_id": user_id, "strict": "true"})
                        host_ids = body.get("host_ids") or []
                        if not isinstance(host_ids, list):
                            raise ValueError("host_ids is not a list")
                        allowed = [str(h) for h in host_ids]
                    refused = host_refusal(targets, allowed)
                    if refused:
                        raise RunRefused(403, refused)
                for host_id, cred in pairs:
                    if host_id not in granted:
                        granted[host_id] = granted_credentials(await ask(
                            client, "/api/v1/internal/authz/resolve", {"user_id": user_id, "host_id": host_id}))
                    refused = credential_refusal(host_id, cred, granted[host_id])
                    if refused:
                        raise RunRefused(403, refused)
    except (httpx.HTTPError, ValueError) as exc:
        raise RunRefused(503, UNCHECKED) from exc


async def authorize_people(user_ids: list, target_host_ids: list, mode: str | None, credential_id: object,
                           host_credentials: object, *, fetch=None, **kw) -> None:
    """authorize_run for people who are not the caller: a schedule's author and editors
    when it fires, the person behind a chain before each step. Their roles are read from
    identity-service (``fetch``: _approval.fetch_roles); everyone must pass. Nobody on
    record, or an unknown or disabled person, is a refusal."""
    if not run_checks(target_host_ids, mode, credential_id, host_credentials, kw.get("pinned_credential_id"),
                      kw.get("params"), kw.get("legs")):
        return      # the run reaches no host and uses no credential: nothing to hold anyone to
    ids = list(dict.fromkeys(u for u in user_ids or [] if isinstance(u, str) and u))
    if not ids:
        raise RunRefused(403, NOBODY)

    import httpx

    if fetch is None:
        from app._approval import fetch_roles as fetch
    try:
        roles = await fetch(ids)
    except (httpx.HTTPError, ValueError) as exc:
        raise RunRefused(503, UNCHECKED) from exc
    for uid in ids:
        role = real_role_of(roles.get(uid))
        if role is None:
            raise RunRefused(403, f"user {uid} is unknown or disabled")
        await authorize_run(role, uid, target_host_ids, mode, credential_id, host_credentials, **kw)
