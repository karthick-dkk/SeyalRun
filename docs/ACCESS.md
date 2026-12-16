# Host tree, tags, view access and access requests (3.0.0-alpha.6, alpha.7, M5)

## Host tree

Admin → Host Tree. Host groups can be nested (up to 8 levels). An access rule, a viewer, a
command filter or a patch rollout aimed at a group also covers the hosts of every group below it
(command filters and rollouts since alpha.7). A group that still has child groups cannot be deleted;
move or delete the children first.

## Viewers: see, not log in

Add users or user groups as **viewers** of a group in the Host Tree. Viewers see the hosts under
that group (Hosts, Posture) but cannot open a terminal, use SFTP or reveal a credential. Logging
in still needs an access rule with an account.

What a user can see is the same everywhere: the host list, one host's details
(`GET /hosts/{id}`) and the reachability test (`POST /hosts/{id}/test`). Asking for a host you
cannot see answers 404, the same as a host that does not exist. Admins and support see every host;
a kiosk login sees only its own host.

## Requesting access

On Hosts, a user who can see a host but not log in to it clicks **Request access**, picks the
account, a duration (1 hour, 8 hours, 1 day or 7 days) and gives a reason. The request appears
in Approvals → Access rules for the admins. The time starts when an admin approves it, and the
access ends by itself when it runs out. The user sees their requests under "My access requests"
and can cancel a pending one. Nobody can approve a pending request for themselves.

**No approval for a superadmin (4.2).** A user with the superadmin role (directly or through a
user group) does not wait: their own request is approved when they make it. It is the same grant
as an approved request (that host, that account, login only, for the duration picked, ending by
itself), it never appears in Approvals, and no approval mail is sent. The audit log has one
`access_request.create` row with `auto_approved: true`, `basis: superadmin` and `approved_by` set
to the requester, and the rule shows the requester as its approver. The role is read from the
database when the request is made, not from the session. Everyone else is unchanged, including
admin, support and custom roles that can open Access rules: pending, no access, decided by
another person. A disabled account is refused either way.

Access rules an admin creates or edits are active at once; one written by support waits for an
admin. See [PATCHING.md](PATCHING.md#no-second-admin).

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

## Tags

Hosts and host groups can carry **tags**: `key=value` labels such as `env=prod`, `app=payments`,
`team=dba`. Edit them on a host (Assets or Hosts → Edit) or on a group (Admin → Host Tree).

- **Format.** Key: lower-case letters, digits, `_` `.` `-`, starting with a letter or digit, at most
  63 characters. Value: letters, digits, `_` `.` `:` `/` `-`, starting with a letter or digit, at most
  128 characters; case is kept (`eu-West-1`). Keys are lower case so `Env` and `env` can never be two
  keys an admin confuses on a grant. `,` `=` and spaces are not allowed anywhere, which is what keeps
  a selector unambiguous. A host or group has at most one value per key (50 tags at most).
- **Inheritance.** A group's tags apply to its hosts and to every group below it. A host's
  **effective tags** are its own, plus those of every group it is in, plus all their ancestors'.
  When two levels set the same key, the nearest wins:
  1. the host's own tag;
  2. else the group at the shortest distance (1 = a group the host is directly in, 2 = its parent, …);
  3. a tie at the same distance (the host is in two groups that disagree) goes to the group whose
     **name** sorts first.
  Hosts and Assets show effective tags; inherited ones are dashed and their tooltip names the group.
- **Selectors.** `env=prod,app=payments` — every pair must match (AND), on effective tags. A list of
  selectors (one per line in the rule editor) matches a host if any one matches (OR). A selector
  that names the same key twice is refused: it could never match.
- **Filter.** Hosts has a tag filter box; Assets' search accepts a selector too.

### Access by tag

- **Access rule.** In Admin → Authorizations pick target **Tags** and enter selectors. The rule
  grants login exactly like a rule on a host group: same accounts, same actions, same approval
  (active at once when an admin writes it), same end date. Ranking is the group ranking: a direct
  user + host rule still overrides a tag rule for that host; a tag rule and a group rule on the
  same host are peers and their actions combine.
- **Viewers by tag.** In Admin → Host Tree → *Viewers by tag*, add users or user groups with a
  selector. They see the matching hosts and can request access to them; they cannot log in.
- **Changes apply at once.** What a tag grant covers is worked out when it is used. Removing a tag
  from a group (or setting the same key differently on a nearer level) removes access to the hosts
  below at once for new logins, SFTP calls and credential reveal. As with a change to group
  membership, an already open terminal session is re-checked at its rule's end time (see above),
  not at the moment the tag changes.
- **Inventory unreachable.** If identity cannot ask inventory which hosts match, tag grants cover
  nothing — login and view alike — the same as group grants.
- Only admins (by their real role) change tags, a host's groups, where a group sits in the tree,
  tag rules and tag viewers — these decide what a grant covers. Support and custom roles with
  inventory write can still edit other host fields, and re-sending a host's current groups and tags
  (the edit form, the CSV import) is allowed. Every change is in the audit log:
  `host.tags_update` / `host_group.tags_update` (old and new tags; written before the change is
  saved — if it cannot be written, the change is refused), `authorization.create` / `.update`
  (the selectors), `host_group_viewer.add` / `.remove` (the selector).
- Downgrading identity below migration 025 removes viewers-by-tag and the selectors on rules
  (a rule that granted only by tag then covers nothing).

## Notes

- SFTP refuses a session when no access rule matches it at all (before alpha.6, it was treated as
  unrestricted).
- Mirrors and cluster groups in patching still use a group's own hosts only.

## Who may change accounts, groups and roles (4.2)

What a person may change in user management is decided from the roles they really hold
(directly or through a group), read from the database on every request. Rank, highest first:
superadmin, admin, support, user. A custom role ranks by what it permits, never by its name:
with superadmin (without being one) when its permissions are "all" or include the `*`
section; with admin when it can reveal secrets, manage MFA, or write anything the built-in
support role cannot; with support when it can write something the built-in user role cannot;
as user otherwise.

- You cannot give anyone, or bind to a group, a role at or above your own.
- You cannot change the roles, password, email, active flag, single-session setting,
  service-account flag or IP settings of an account whose highest role is at or above your
  own, nor disable it with a deprovision token, nor lift its login lockout. Changing your own
  password stays in your profile (`/auth/change-password`).
- You cannot change the roles or members of a group that carries a role at or above your
  own, nor move an account at or above your own into or out of any group, nor change the IP
  restriction of a group that has such a member.
- You cannot create a role, or edit one, so that it permits something you are not permitted
  yourself or ranks at or above your own; you cannot edit a role you hold; you cannot edit or
  delete a role that ranks at or above your own.
- A superadmin can do all of it. Deleting an account or a group, resetting MFA, group MFA
  enforcement and defining an all-access, `*` or reveal role stay superadmin-only.

A refused change answers 403 and says which rule applied. Sending an account back unchanged
(the edit form does) is not a change. An admin therefore can no longer create or edit other
admins: a superadmin does that.

## Running a template needs access to its hosts (4.2)

Running or re-running a job template follows the rule for opening a terminal. Unless you are
an admin or superadmin, every target host must be one you are authorized for (an approved
access rule; view-only access does not count), and every credential the run uses on a host
must be one that rule grants there: the one you pick, the template's own credential when you
pick none, and the sudo and subject credentials the template names. Otherwise the run is
refused with 403 (`not authorized for host <id>`, `credential not authorized for host <id>`);
if the check itself cannot be made the answer is 503 and nothing runs. Not checked: the
credential linked to a host itself, used when neither you nor the template name one.

- A chain is checked on the hosts and credentials of every step, when it is started and again
  before each step runs (a step that fails the check stops the chain).
- A schedule is checked for whoever creates or edits it, and again each time it fires for
  everyone who created or edited it. If one of them has lost access, is disabled, or nobody
  is on record, the fire is refused: a failed run that says why, and an audit entry
  (`job.refused`). Editors are never removed from a schedule, so re-create it to drop one.
- Runs started by triggers, webhooks and host operations are not checked this way.

Ansible's own variables (any name starting `ansible_`, such as `ansible_connection`,
`ansible_host`, `ansible_python_interpreter`, `ansible_ssh_common_args`) decide where and how
a play runs. Only a superadmin may put one in a template's defaults, allowed parameters or
survey, pass one to a run or re-run, or store one in a schedule; triggers and webhooks can
never set one. The check is repeated when the run starts: a run carrying such a variable is
refused unless everyone who wrote or edited the template (for the template's own values), or
everyone behind the run (for other values), is a superadmin.

A template that runs on the SeyalRun server itself (`run_local`, or an Ansible play on
`localhost` / `connection: local` / `delegate_to: localhost` / `local_action`) can be created
or edited by a superadmin only. The playbook is read as YAML for this, so host lists, patterns
such as `web,localhost` and values written as `{{ ... }}` count; a playbook that cannot be
read as a single YAML document (custom tags such as `!vault` included) is treated the same. Templates saved earlier keep running; each run writes a
warning to the automation-service log when someone other than a superadmin wrote or edited
it, so they can be reviewed and saved again by a superadmin.
