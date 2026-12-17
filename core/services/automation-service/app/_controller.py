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

The playbook is read as YAML and judged on its structure (``local_play``): any
``hosts`` or ``delegate_to`` naming localhost / 127.0.0.1 / ::1 (a string, a pattern
list such as ``web,localhost``, or a YAML list; a subscript such as ``localhost[0]`` or
``127.0.0.1[0:1]`` is read without it), any ``connection`` or ``ansible_connection``
whose last dotted part is ``local`` (``local``, ``ansible.builtin.local``), any
``local_action``, at any depth (plays, blocks, tasks, vars). A value written as a Jinja expression cannot be shown not to be local and
counts as local. A playbook that does not parse as one YAML document (unknown tags
such as ``!vault`` included) cannot be judged and counts as running on the server:
refused for everyone but a superadmin. The older text match on the obvious forms still
applies as well, so nothing it caught is let through.

It is a speed bump, not a boundary: a playbook can still read controller files through
lookups or ``copy``'s src. What keeps the service's secrets from such code is the
cleared child environment (_child_env.py) and the service marking itself non-dumpable.

Stdlib plus PyYAML (which Ansible itself needs); without PyYAML only the text match
runs, so the module still loads in a bare interpreter.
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


_LOCAL_HOSTS = ("localhost", "127.0.0.1")
_HOST_SEPARATORS = re.compile(r"[,:;\s]+")
_SUBSCRIPT = re.compile(r"\[[^\[\]]*\]")     # localhost[0], 127.0.0.1[0:1], web[1:]
_HOST_KEYS = ("hosts", "delegate_to")
_CONNECTION_KEYS = ("connection", "ansible_connection")


def _templated(value: str) -> bool:
    return "{{" in value or "{%" in value


def _names_localhost(value: object) -> bool:
    """A ``hosts`` / ``delegate_to`` value that is, contains or may be the controller."""
    if isinstance(value, str):
        if _templated(value):
            return True
        text = value.strip().lower()
        # Read as written and with every [subscript] taken off: "127.0.0.1[0:1]" must not
        # hide behind the ":" inside its own subscript.
        return text == "::1" or any(part.lstrip("&") in _LOCAL_HOSTS
                                    for form in (text, _SUBSCRIPT.sub("", text))
                                    for part in _HOST_SEPARATORS.split(form))
    if isinstance(value, list):
        return any(_names_localhost(v) for v in value)
    return False


def _is_local_connection(value: object) -> bool:
    # The plugin's short name or any collection-qualified one: ansible.builtin.local.
    return isinstance(value, str) and (_templated(value) or value.strip().lower().rsplit(".", 1)[-1].strip() == "local")


def _walk_local(node: object, seen: set) -> bool:
    """Any mapping, at any depth, with a key that puts work on the controller. ``seen``
    (ids) keeps an aliased or self-referencing node from being walked twice."""
    if not isinstance(node, (dict, list)) or id(node) in seen:
        return False
    seen.add(id(node))
    if isinstance(node, list):
        return any(_walk_local(v, seen) for v in node)
    for key, value in node.items():
        if key == "local_action":
            return True
        if key in _HOST_KEYS and _names_localhost(value):
            return True
        if key in _CONNECTION_KEYS and _is_local_connection(value):
            return True
        if _walk_local(value, seen):
            return True
    return False


def local_play(script_content: str) -> bool:
    """The structural test. True as well for text that is not one readable YAML
    document: what cannot be judged is not let through."""
    try:
        import yaml
    except ImportError:     # a bare interpreter (never the service image): text match only
        return False
    try:
        doc = yaml.safe_load(script_content)
    except (yaml.YAMLError, RecursionError, ValueError):
        return True
    return _walk_local(doc, set())


def runs_on_controller(action_type: object, default_params: object, script_content: object) -> bool:
    if isinstance(default_params, dict) and default_params.get("run_local"):
        return True
    if action_type != "ansible_playbook" or not isinstance(script_content, str):
        return False
    return _LOCAL_PLAY.search(script_content) is not None or local_play(script_content)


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
