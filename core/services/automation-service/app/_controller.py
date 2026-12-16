"""Does a template run code on the SeyalRun server itself, and may this person save it?

Two template shapes execute inside automation-service (its container, or its host on a
bare-metal install) instead of on a target host (4.2 security review H-3):

  * ``default_params.run_local`` truthy: bash_script runs the script right here;
  * an Ansible playbook whose text names the controller: a play on ``hosts: localhost``,
    ``connection: local`` / ``ansible_connection: local``, ``delegate_to: localhost`` or
    ``local_action``.

Only a caller whose REAL role is superadmin may create or update such a template. A
template saved before this rule keeps running; each run logs a warning when the people
who wrote or edited it are not all superadmins (runner.py).

The playbook test is a text match on the obvious forms. It is a speed bump, not a
boundary: a playbook can still read controller files through lookups or ``copy``'s
src. What keeps the service's secrets from such code is the cleared child environment
(_child_env.py) and the service marking itself non-dumpable.

Stdlib only: unit-tested without the service's dependencies.
"""

from __future__ import annotations

import re

SUPERADMIN_ONLY = ("only a superadmin may save a template that runs on the SeyalRun server "
                   "(run_local, or an Ansible play on localhost)")

_LOCAL_PLAY = re.compile(
    r"(?i)\b(?:hosts\s*:\s*['\"]?(?:localhost|127\.0\.0\.1)\b"
    r"|(?:ansible_connection|connection)\s*[:=]\s*['\"]?local\b"
    r"|delegate_to\s*:\s*['\"]?(?:localhost|127\.0\.0\.1)\b"
    r"|local_action\b)"
)


def runs_on_controller(action_type: object, default_params: object, script_content: object) -> bool:
    if isinstance(default_params, dict) and default_params.get("run_local"):
        return True
    return (action_type == "ansible_playbook" and isinstance(script_content, str)
            and _LOCAL_PLAY.search(script_content) is not None)


def may_save(real_role: str | None, action_type: object, default_params: object, script_content: object) -> bool:
    """False = refuse with 403 SUPERADMIN_ONLY."""
    return real_role == "superadmin" or not runs_on_controller(action_type, default_params, script_content)


def authors(created_by: object, editor_ids: object) -> list[str]:
    """Everyone who wrote or edited the template: creator first, each id once."""
    ids = [created_by] + (list(editor_ids) if isinstance(editor_ids, list) else [])
    return list(dict.fromkeys(i for i in ids if isinstance(i, str) and i))


def not_all_superadmin(author_ids: list[str], roles: dict) -> bool:
    """True when the warning is due: nobody is on record, or somebody on record is not
    (shown to be) a superadmin. ``roles`` is _approval.fetch_roles' answer."""
    return not author_ids or any("superadmin" not in (roles.get(a) or []) for a in author_ids)
