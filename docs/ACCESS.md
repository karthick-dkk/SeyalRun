# Host tree, view access and access requests (3.0.0-alpha.6, alpha.7)

## Host tree

Admin → Host Tree. Host groups can be nested (up to 8 levels). An access rule, a viewer, a
command filter or a patch rollout aimed at a group also covers the hosts of every group below it
(command filters and rollouts since alpha.7). A group that still has child groups cannot be deleted;
move or delete the children first.

## Viewers: see, not log in

Add users or user groups as **viewers** of a group in the Host Tree. Viewers see the hosts under
that group (Hosts, Posture) but cannot open a terminal, use SFTP or reveal a credential. Logging
in still needs an access rule with an account.

## Requesting access

On Hosts, a user who can see a host but not log in to it clicks **Request access**, picks the
account, a duration (1 hour, 8 hours, 1 day or 7 days) and gives a reason. The request appears
in Approvals → Access rules for the admins. The time starts when an admin approves it, and the
access ends by itself when it runs out. The user sees their requests under "My access requests"
and can cancel a pending one. Nobody can approve a request for themselves.

Admin-created access rules are active at once while `SEYALRUN_ADMIN_APPROVAL=off` (the
default); see [PATCHING.md](PATCHING.md#second-admin-approval-switch).

## When access ends during a session (alpha.7)

When the rule behind an open terminal session runs out (an approved request, or any rule with an
end date), the session ends with it:

- 5 minutes before the end the terminal shows "Your access to this host ends at HH:MM UTC".
- At the end the session is closed with "Your access to this host has ended". Sessions shows it
  as **Access ended**, and the audit log's `session.end` has reason `expired` and the end time.
- If the access was renewed or replaced before then (another approved request, a longer rule),
  the session stays open and warns again before the new end.
- If SeyalRun cannot check at that moment, the session is closed anyway.
- A JIT-elevated admin session is not tied to a rule and is not closed this way.

New logins and SFTP calls already stopped at the end.

## Command filters on a group

A command filter on a host group applies to the hosts of that group and of every group below it,
and to no other host. Before alpha.7 the group was ignored and such a filter applied to every
host. If the group membership cannot be checked, deny, confirm and default-deny filters on a group
still apply; allow filters on a group do not.

## Notes

- SFTP refuses a session when no access rule matches it at all (before alpha.6, it was treated as
  unrestricted).
- Mirrors and cluster groups in patching still use a group's own hosts only.
