"""Caller-param allowlisting for job runs (T5 / closes the T11 injection path).

Job runs can be triggered from three caller-controlled places: the UI
(`/job-templates/{id}/run`), a Zabbix webhook (`/internal/job-runs`, the
*untrusted* path — the event payload is attacker-influenceable), and reruns.
A valid HMAC authenticates the *sender* of a webhook, not the *safety of its
content*, so caller-supplied params must never be able to choose the code that
runs on a host.

Two rules enforced here:

  1. Reserved keys (script_content, playbook_path, and bash_script's run_local /
     inline_script) are TEMPLATE-ONLY. A caller
     may never supply them — they are always taken from the job template. This
     is the rule that closes the command-injection path: previously
     ``tmpl.script_content or params.get("script_content", "")`` let a caller
     inject the bash to run when a template had no script of its own.

  2. Every other caller key must be in the template's allowlist
     (``allowed_param_keys`` ∪ ``default_params`` keys ∪ declared survey
     fields). Unknown keys are rejected, not silently dropped, so a misconfigured
     trigger fails loudly instead of running with unexpected input.

Internal control keys (``_``-prefixed, e.g. ``_credential_id``) are set by the
trusted backend, never accepted from a caller here.
"""

from __future__ import annotations

# Template-controlled keys a caller may never set. These select the actual
# code/playbook executed on target hosts — and, for bash_script, WHERE it runs:
# run_local executes the script inside this service's own container, and
# inline_script is the script itself when the template has no script_content.
RESERVED_PARAM_KEYS = frozenset({"script_content", "playbook_path", "run_local", "inline_script"})

# What Jinja2 starts an expression, a statement or a comment with. Ansible
# templates extra vars on the controller, so a caller-supplied "{{ ... }}" is code.
TEMPLATE_MARKERS = ("{{", "{%", "{#")


def _has_markup(value: object) -> bool:
    if isinstance(value, str):
        return any(m in value for m in TEMPLATE_MARKERS)
    if isinstance(value, dict):
        return any(_has_markup(k) or _has_markup(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_markup(v) for v in value)
    return False


def markup_keys(params: dict | None) -> list[str]:
    """Top-level names whose key or value (at any depth, dict keys included) holds
    template markup; sorted, at most five, each cut to 40 characters."""
    bad = sorted(str(k) for k, v in (params or {}).items() if _has_markup(k) or _has_markup(v))
    return [k[:40] for k in bad[:5]]


MARKUP_REFUSED = "template markup ({{, {% or {#) is not allowed in: "

# Params intrinsic to a flow rather than supplied by a caller, keyed by the
# template's action_type. subject_credential_id names WHICH credential a
# rotation targets — the rotate_secret flow is meaningless without it, and it
# arrives from inventory-service over a signed X-Service-Token, not from a
# webhook body.
#
# This is deliberately scoped per action_type and NOT a global exemption. The
# allowlist exists because webhook payloads are attacker-influenceable; opening
# a key for every template would hand that back. A webhook-driven template still
# rejects subject_credential_id unless its own allowlist declares it.
#
# Reserved keys still win: FLOW_PARAMS is unioned before the RESERVED_PARAM_KEYS
# subtraction below, so nothing here can ever re-open script_content or
# playbook_path, which is the injection path this module closes.
FLOW_PARAMS: dict[str, frozenset[str]] = {
    "rotate_secret": frozenset({"subject_credential_id"}),
}


class ParamNotAllowedError(ValueError):
    """Raised when caller params contain reserved or non-allowlisted keys."""


def _survey_field_names(survey_schema: object) -> set[str]:
    """Best-effort extraction of declared survey field names.

    Survey schemas are free-form JSON; we look for the common shapes
    (a list under ``fields`` or ``spec``, each item naming a ``name`` or
    ``variable``). Anything we cannot parse simply contributes no keys.
    """
    names: set[str] = set()
    if not isinstance(survey_schema, dict):
        return names
    for container in ("fields", "spec", "questions"):
        items = survey_schema.get(container)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    key = item.get("name") or item.get("variable")
                    if isinstance(key, str) and key:
                        names.add(key)
    return names


def allowed_param_keys_for(tmpl) -> set[str]:
    """The set of param keys a caller may supply for this template."""
    allowed: set[str] = set(tmpl.allowed_param_keys or [])
    allowed |= set((tmpl.default_params or {}).keys())
    allowed |= _survey_field_names(tmpl.survey_schema)
    allowed |= FLOW_PARAMS.get(getattr(tmpl, "action_type", "") or "", frozenset())
    allowed -= RESERVED_PARAM_KEYS  # reserved keys are never caller-allowable
    return allowed


def filter_caller_params(tmpl, supplied: dict | None) -> dict:
    """Return caller params restricted to the template allowlist.

    Raises :class:`ParamNotAllowedError` if any reserved key, internal control
    key, or non-allowlisted key is present.
    """
    supplied = supplied or {}

    reserved = sorted(k for k in supplied if k in RESERVED_PARAM_KEYS)
    if reserved:
        raise ParamNotAllowedError(
            "params may not set template-controlled key(s): " + ", ".join(reserved)
        )

    control = sorted(k for k in supplied if k.startswith("_"))
    if control:
        raise ParamNotAllowedError(
            "params may not set internal control key(s): " + ", ".join(control)
        )

    allowed = allowed_param_keys_for(tmpl)
    unknown = sorted(k for k in supplied if k not in allowed)
    if unknown:
        raise ParamNotAllowedError(
            "params not in template allowlist: " + ", ".join(unknown)
        )

    # Extra vars are data. The executor refuses them again (it also sees stored and
    # scheduled params); refusing here tells the caller before a run exists.
    if (getattr(tmpl, "action_type", "") or "") == "ansible_playbook":
        markup = markup_keys(supplied)
        if markup:
            raise ParamNotAllowedError("params: " + MARKUP_REFUSED + ", ".join(markup))

    return dict(supplied)


def template_code_params(tmpl) -> dict:
    """The template-controlled execution params (always template-sourced).

    For a bash_script template run_local and inline_script are always present, so
    merging this over stored or replayed params replaces whatever those carried."""
    code: dict = {}
    if tmpl.script_content:
        code["script_content"] = tmpl.script_content
    if tmpl.playbook_path:
        code["playbook_path"] = tmpl.playbook_path
    if (getattr(tmpl, "action_type", "") or "") == "bash_script":
        defaults = getattr(tmpl, "default_params", None) or {}
        code["run_local"] = defaults.get("run_local", False)
        code["inline_script"] = defaults.get("inline_script", "")
    return code
