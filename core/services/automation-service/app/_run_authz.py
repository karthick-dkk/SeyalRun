"""May this person run a template on these hosts, with these credentials?

A template run reaches hosts with a credential, exactly like a terminal session, so it is
held to the same rule as terminal-service's session creation (4.2 security review H-2):

  * every target host must be in identity-service's STRICT authorized host ids for the
    caller (``/internal/authz/host-ids?strict=true``: real authorization records, never
    role alone);
  * every credential the run will use on a host must be among the credentials granted
    for that host (``/internal/authz/resolve``): the one the caller chose
    (``credential_mode`` "all" or "per_host"), the template's pinned credential when the
    mode is "default", the ones its params name (``sudo_credential_id``,
    ``subject_credential_id``), and, on a host none of those gives a login for, the
    host's own linked credential the executor falls back to (``linked_hosts`` /
    ``linked_credential``: read from inventory-service).

A person whose REAL role (X-User-Real-Role, never the write-vouched X-User-Role) is admin
or superadmin keeps what they had before: no check. Applied wherever a person's request
creates a run or decides what a later run does:

  * run_template and rerun (a re-run replays the targets and credentials somebody else
    may have chosen); for a chain, every step template's own hosts and credentials too,
    and the chain executor asks again before each step;
  * a schedule: its author when it is created or changed, and everyone on record for it
    (created_by, editor_ids) each time it fires (``authorize_people``: their roles are
    read from identity-service, and an unknown or disabled person is refused);
  * a template: whoever saves one (create, or an update that changes what it runs or
    where: ``template_changed``) is held to its hosts and credentials, and its author and
    editors are asked again each time a schedule fires it and before each chain step
    (``template_people``), so an admin or a schedule never executes what somebody
    pointed at hosts they hold no grant for;
  * a run another service asks for (api/internal.py): the person named in
    ``triggered_by``, else the people on record for the trigger (``trigger_people``).

If identity-service (or, for a linked credential, inventory-service) cannot be asked,
the run is refused (503): never "could not check, so allowed".

Reading follows the same line (4.2 security review M-2, ``visible_runs``): a run's
record and its output (list, detail, the live log) are shown to a non-admin only when
they started it, or when it has target hosts and they hold a strict grant on every one.
Anything else is answered as if it did not exist.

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
# Executors that log in with the host's push account, then a sudo-capable credential, then
# the first linked one (_account_ops.host_admin_cred_id); every other takes the first.
ACCOUNT_ACTIONS = ("account_push", "rotate_secret", "disable_account", "remove_account")
# What a template edit must change for its editor to be asked again (template_changed).
TEMPLATE_RUN_FIELDS = ("action_type", "target_host_ids", "credential_id", "subject_credential_id",
                       "script_content", "playbook_path", "default_params", "chain_steps",
                       "survey_schema", "allowed_param_keys", "requires_approval", "approver_role")
# The approval gate of a template is an admin's to change (approval_changed).
TEMPLATE_APPROVAL_FIELDS = ("requires_approval", "approver_role")
APPROVAL_ADMIN_ONLY = "only an admin may change a template's approval settings"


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


def linked_hosts(target_host_ids: list, mode: str | None, credential_id: object, host_credentials: object,
                 pinned_credential_id: object = None, action_type: object = None) -> list[str]:
    """The targets the run logs in to with the host's OWN linked credential: those neither
    the caller's choice nor the pinned credential gives a login for. A chain logs in
    nowhere itself (its steps do, as legs of their own)."""
    if action_type == "chain":
        return []
    targets = list(dict.fromkeys(str(h) for h in target_host_ids or []))
    if mode == "all":
        return [] if credential_id else targets
    if mode == "per_host":
        chosen = host_credentials if isinstance(host_credentials, dict) else {}
        return [h for h in targets if not chosen.get(h)]
    return [] if pinned_credential_id else targets


def linked_credential(creds: object, action_type: object = None) -> str | None:
    """Which of a host's linked credentials (inventory's list) the executor falls back to:
    for an account operation the push account, then a sudo-capable one, then the first;
    for anything else the first. None when the host has none (the executor then has no
    login and skips the host). Raises ValueError for an answer that is not such a list."""
    if not isinstance(creds, list) or not all(isinstance(c, dict) for c in creds):
        raise ValueError("linked credentials are not a list of objects")
    if not creds:
        return None
    pick = creds[0]
    if action_type in ACCOUNT_ACTIONS:
        pick = next((c for c in creds if c.get("is_push_account")), None) \
            or next((c for c in creds if c.get("is_sudo")), None) or creds[0]
    return str(pick["id"]) if pick.get("id") else None


def people(*user_ids: object) -> list[str]:
    """Non-empty string ids, each once, in order."""
    return list(dict.fromkeys(u for u in user_ids if isinstance(u, str) and u))


def template_people(tmpl: object) -> list[str]:
    """Everyone who wrote or edited a template: creator first, each id once."""
    if tmpl is None:
        return []
    editors = getattr(tmpl, "editor_ids", None)
    return people(getattr(tmpl, "created_by", None), *(editors if isinstance(editors, list) else []))


def without(user_ids: list, already: list) -> list[str]:
    """``user_ids`` minus those already asked."""
    return [u for u in user_ids if u not in already]


def trigger_people(triggered_by: object, accountable: object) -> list[str]:
    """Who answers for a run another service asks for: the person its ``triggered_by``
    names (``user:<id>``, ``manual_trigger:<binding>:<id>``, a bare id); else the people
    on record for the machine trigger (a Zabbix binding's author and editors). Empty
    for a machine trigger with nobody on record."""
    person = None
    if isinstance(triggered_by, str) and triggered_by:
        kind, sep, rest = triggered_by.partition(":")
        if not sep:
            person = triggered_by
        elif kind == "user":
            person = rest
        elif kind == "manual_trigger":
            person = rest.partition(":")[2]
        else:
            return people(*(accountable if isinstance(accountable, list) else []))
        # A person-carrying form with the person missing is nobody's run: it is asked
        # for under an id nobody has, and refused.
        return [person or "?"]
    return people(*(accountable if isinstance(accountable, list) else []))


def template_changed(before: dict, after: dict) -> bool:
    """Did an edit change what the template runs or where (TEMPLATE_RUN_FIELDS)?"""
    return any(before.get(k) != after.get(k) for k in TEMPLATE_RUN_FIELDS)


def template_leg(tmpl: object) -> dict:
    """What a run of the template on its own hosts touches (as a schedule, a trigger or
    a chain step runs it): its hosts, its pinned credential, its default params and,
    for an account operation, its subject credential."""
    params = dict(getattr(tmpl, "default_params", None) or {})
    subject = getattr(tmpl, "subject_credential_id", None)
    if subject and tmpl.action_type in ACCOUNT_ACTIONS and not params.get("subject_credential_id"):
        params["subject_credential_id"] = subject
    return {"target_host_ids": list(tmpl.target_host_ids or []), "pinned_credential_id": tmpl.credential_id,
            "params": params, "action_type": tmpl.action_type}


def chain_legs(step_templates: list) -> list[dict]:
    """What each step of a chain will touch, as the chain executor runs it: the step
    template's own hosts, its pinned credential and its default params."""
    return [{"target_host_ids": list(t.target_host_ids or []), "pinned_credential_id": t.credential_id,
             "params": t.default_params or {}, "action_type": getattr(t, "action_type", None)}
            for t in step_templates if t is not None]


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
               legs: list | None = None, action_type: object = None) -> list[tuple]:
    """(targets, pairs, linked hosts, action type) of the run and of each leg; one with
    neither targets nor pairs is left out."""
    checks = []
    for leg in [{"target_host_ids": target_host_ids, "mode": mode, "credential_id": credential_id,
                 "host_credentials": host_credentials, "pinned_credential_id": pinned_credential_id,
                 "params": params, "action_type": action_type}, *(legs or [])]:
        targets = [str(h) for h in leg.get("target_host_ids") or []]
        pairs = run_pairs(targets, leg.get("mode"), leg.get("credential_id"), leg.get("host_credentials"),
                          leg.get("pinned_credential_id"), leg.get("params"))
        if targets or pairs:
            checks.append((targets, pairs,
                           linked_hosts(targets, leg.get("mode"), leg.get("credential_id"), leg.get("host_credentials"),
                                        leg.get("pinned_credential_id"), leg.get("action_type")),
                           leg.get("action_type")))
    return checks


async def inventory_linked(host_id: str) -> object:
    """inventory-service's list of the credentials linked to a host, as the executors
    read it. Raises httpx.HTTPError / ValueError when it cannot be read."""
    import httpx
    from libs.servicetoken import mint

    from app.config import get_settings
    from app.credcaller import caller_headers

    settings = get_settings()
    token = mint("automation-service", "inventory-service", settings.service_jwt_secret)
    async with httpx.AsyncClient(base_url=settings.inventory_service_url, timeout=10) as client:
        r = await client.get("/api/v1/credentials", params={"host_id": host_id},
                             headers={"X-Service-Token": token, **caller_headers()})
    if r.status_code != 200:
        raise ValueError(f"inventory-service answered {r.status_code}")
    return r.json()


async def authorize_run(real_role: str | None, user_id: str, target_host_ids: list, mode: str | None,
                        credential_id: object, host_credentials: object,
                        transport=None, base_url: str | None = None, token: str | None = None, *,
                        pinned_credential_id: object = None, params: object = None, legs: list | None = None,
                        action_type: object = None, linked=None) -> None:
    """Raises RunRefused (403 not authorized, 503 could not be checked); returns when
    the run may be created. ``legs`` are further host sets the same run reaches (a
    chain's steps, see chain_legs), each checked like the run itself. ``action_type``
    decides which linked credential a host falls back to. ``transport``, ``base_url``,
    ``token`` and ``linked`` (inventory_linked) are for tests."""
    if is_admin(real_role):
        return
    checks = run_checks(target_host_ids, mode, credential_id, host_credentials, pinned_credential_id, params, legs,
                        action_type)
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
            linked_of: dict[str, object] = {}

            async def need(host_id: str, cred: str) -> None:
                if host_id not in granted:
                    granted[host_id] = granted_credentials(await ask(
                        client, "/api/v1/internal/authz/resolve", {"user_id": user_id, "host_id": host_id}))
                refused = credential_refusal(host_id, cred, granted[host_id])
                if refused:
                    raise RunRefused(403, refused)

            for targets, pairs, fallback, action in checks:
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
                    await need(host_id, cred)
                # The host's own linked credential, where nothing above gives a login.
                for host_id in fallback:
                    if host_id not in linked_of:
                        linked_of[host_id] = await (linked or inventory_linked)(host_id)
                    cred = linked_credential(linked_of[host_id], action)
                    if cred:
                        await need(host_id, cred)
    except (httpx.HTTPError, ValueError) as exc:
        raise RunRefused(503, UNCHECKED) from exc


def started_by(triggered_by: object) -> str | None:
    """The person a run's ``triggered_by`` names (_attribution.actor_user_id), or None."""
    if not isinstance(triggered_by, str) or not triggered_by:
        return None
    kind, sep, rest = triggered_by.partition(":")
    if not sep:
        return triggered_by
    if kind == "user":
        return rest or None
    if kind == "manual_trigger":
        return rest.partition(":")[2] or None
    return None


def run_targets(params: object, template_host_ids: object = None) -> list[str]:
    """The hosts a run is shown for: only the ones recorded with it. The template's current
    targets are never used: they can be edited after the run, so they say nothing about
    where it ran. A run with none recorded is its starter's and the admins' to see."""
    hosts = params.get("_target_host_ids") if isinstance(params, dict) else None
    return [str(h) for h in hosts] if isinstance(hosts, list) else []


def approval_changed(before: dict, after: dict) -> bool:
    """Did an edit change the template's approval gate (TEMPLATE_APPROVAL_FIELDS)?"""
    return any(before.get(k) != after.get(k) for k in TEMPLATE_APPROVAL_FIELDS)


def may_see_run(user_id: str, triggered_by: object, targets: list, allowed_host_ids) -> bool:
    """A non-admin sees a run they started, or one whose targets (at least one) are all
    hosts they hold a grant for. ``allowed_host_ids`` None = not asked: own runs only."""
    if user_id and started_by(triggered_by) == user_id:
        return True
    if allowed_host_ids is None or not targets:
        return False
    allowed = set(allowed_host_ids)
    return all(str(h) in allowed for h in targets)


async def visible_runs(real_role: str | None, user_id: str, runs: list,
                       transport=None, base_url: str | None = None, token: str | None = None) -> list[bool]:
    """For each (triggered_by, targets) in ``runs``: may this person see it? Admins see
    everything. identity-service is asked (once) only when a run is not the caller's
    own; RunRefused(503) when it cannot be."""
    if is_admin(real_role):
        return [True] * len(runs)
    if all(may_see_run(user_id, tb, targets, None) for tb, targets in runs):
        return [True] * len(runs)

    import httpx

    if base_url is None:
        from libs.servicetoken import mint

        from app.config import get_settings

        settings = get_settings()
        base_url = settings.identity_service_url
        token = mint("automation-service", "identity-service", settings.service_jwt_secret)
    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=10, transport=transport) as client:
            r = await client.get("/api/v1/internal/authz/host-ids", params={"user_id": user_id, "strict": "true"},
                                 headers={"X-Service-Token": token or ""})
            if r.status_code != 200:
                raise ValueError(f"identity-service answered {r.status_code}")
            body = r.json()
            host_ids = body.get("host_ids") or [] if isinstance(body, dict) else None
            if not isinstance(host_ids, list):
                raise ValueError("host_ids is not a list")
    except (httpx.HTTPError, ValueError) as exc:
        raise RunRefused(503, UNCHECKED) from exc
    allowed = [str(h) for h in host_ids]
    return [may_see_run(user_id, tb, targets, allowed) for tb, targets in runs]


async def authorize_people(user_ids: list, target_host_ids: list, mode: str | None, credential_id: object,
                           host_credentials: object, *, fetch=None, **kw) -> None:
    """authorize_run for people who are not the caller: a schedule's author and editors
    when it fires, the person behind a chain before each step. Their roles are read from
    identity-service (``fetch``: _approval.fetch_roles); everyone must pass. Nobody on
    record, or an unknown or disabled person, is a refusal."""
    if not run_checks(target_host_ids, mode, credential_id, host_credentials, kw.get("pinned_credential_id"),
                      kw.get("params"), kw.get("legs"), kw.get("action_type")):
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
