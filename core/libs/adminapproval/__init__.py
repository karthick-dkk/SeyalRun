"""An admin's own request never waits for a second admin.

Patch rollouts, package/reboot operations, policy applies, job runs, schedules and
Zabbix triggers configured by admins, and access rules an admin creates or edits
start at once. A non-admin's request is unchanged: a gated job run still waits for
an admin, and a user's access request is still decided by an admin.

(Access requests have their own rule, not this module's: only a superadmin's own
request is approved on creation; an admin's waits for someone else —
identity-service app/accessrequest.py.)

(Until 3.0.0-alpha.10 this was the SEYALRUN_ADMIN_APPROVAL switch; "on" is gone.)

Whatever skipped an approval because the requester is an admin records
NOT_REQUIRED in its audit details, so the evidence never reads as if a second
person had signed off.
"""

from __future__ import annotations

NOT_REQUIRED = "not required (requested by an admin)"
ADMIN_ROLES = frozenset({"superadmin", "admin"})


def is_admin_role(role: str | None) -> bool:
    return (role or "") in ADMIN_ROLES


def waiver(skipped: list[str] | tuple[str, ...]) -> dict:
    """What a run or record carries when it skipped an approval because admins
    alone decided it, and what goes into its audit details. ``skipped`` names the
    gates that would have applied (e.g. "production host", "template requires
    approval")."""
    return {"approval": NOT_REQUIRED, "skipped": list(dict.fromkeys(skipped))}
