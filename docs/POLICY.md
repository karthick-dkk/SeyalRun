# Server policy (SeyalRun 3.0, M5)

A server policy is the desired state of a set of Linux hosts. SeyalRun checks the hosts
against it, shows any drift as a before/after diff, and fixes it, either when an admin
clicks Fix or automatically.

A policy can manage six sections. A section that is left out of a policy is not managed.

| Section | What SeyalRun manages | Where |
|---|---|---|
| `users` | Only the local accounts the policy lists: UID, shell, home, locked, exact groups (optional), SSH authorized keys | `useradd`/`usermod`/`chage`, `~/.ssh/authorized_keys` |
| `groups` | Groups the policy lists: GID, and that the listed policy users are members | `groupadd`/`groupmod`/`gpasswd` |
| `sudoers` | One drop-in, as a whole | `/etc/sudoers.d/90-seyalrun` (0440 root:root) |
| `sshd` | Listed keywords from an allowlist | `/etc/ssh/sshd_config.d/00-seyalrun.conf`, or a managed block at the top of `sshd_config` |
| `password` | `login.defs` ageing, `pwquality.conf`, `faillock.conf` values | those files |
| `files` | Owner, group and mode of single paths under `/etc`, `/opt`, `/srv`, `/var/lib/<app>` | `chown`/`chgrp`/`chmod`, never `-R` |

Page: **Compliance → Server policy** (`/server-policy`). The API is under `/api/v1/posture/policies`,
served by posture-service. The host work is done by the `server_policy` executor in
automation-service.

## Controls and new policies (4.3.2)

**Controls** lists the CIS rules of each supported distribution (Level 1 or 2) and every PCI DSS, ISO 27001 and
SOC 2 control, before anything was scanned. Each row says whether a policy setting supports it, whether only a scan can
check it, or whether it needs a person. Where a scan exists, its status is shown. Select rows to make a policy from
their settings.

- A policy can keep about 30 CIS rules in place: sshd options, password and lockout values, and the owner and mode of a
  few files. The values are the CIS values for that distribution. Ciphers, MACs and key exchange are left out on
  purpose: a wrong list locks clients out. Set them by hand in the editor.
- A setting supports a PCI DSS, ISO or SOC 2 control. It does not prove it. Status and evidence stay under
  **Compliance → Frameworks**.
- The list is `frontend/src/data/controls.json`, built by `ops/gen-control-list.py` from SCAP Security Guide 0.1.83. Titles
  are the guide's, not the text of the standards. Its Debian 13 profile has no CIS section numbers.

**New policy** takes any mix of sections: CIS values for SSH, passwords and files, sudo commands typed in the form, and
local accounts. A new policy reports drift and touches no host before it is assigned and applied.

A policy never runs a command of your own on a host. The commands in `sudoers` are what a user *may* run. Scripts belong
in Automation, with its approvals and job history.

## Policy format

The API takes JSON. The editor also shows YAML, which it converts to JSON before saving.

```yaml
users:
  - name: deploy
    uid: 2001                 # optional; 1000..59999
    shell: /bin/bash          # must be listed in /etc/shells on the host
    home: /home/deploy        # optional
    locked: false
    groups: [ops]             # optional; when present, the exact supplementary groups
    ssh_authorized_keys: ["ssh-ed25519 AAAA... deploy@laptop"]
groups:
  - name: ops
    gid: 3001                 # optional
    members: [deploy]         # policy users that must be in the group
sudoers:
  rules:
    - who: "%ops"             # a user, or %group
      runas: ALL              # ALL, a user, or user:group
      nopasswd: false
      commands: ["/usr/bin/systemctl restart nginx"]   # ALL, or absolute paths with plain arguments
sshd:
  settings: {PermitRootLogin: prohibit-password, MaxAuthTries: 4, AllowUsers: [srlogin, deploy]}
password:
  login_defs: {PASS_MAX_DAYS: 90, PASS_MIN_DAYS: 1, PASS_WARN_AGE: 14}
  pwquality: {minlen: 14}
  faillock: {deny: 5, unlock_time: 900}
files:
  - {path: /etc/myapp/app.conf, owner: root, group: root, mode: "0640"}
```

A managed section that is empty means "none". For example, `sudoers: {rules: []}` removes
the drop-in, and `ssh_authorized_keys: []` empties the key file.
`GET /posture/policies/schema` lists every allowed key and its range. `POST /posture/policies/validate`
returns the canonical form of a policy, or the reason it is refused.

### What is refused

The policy is checked by `libs/serverpolicy` (`normalize`). Both services run this check:
posture-service before it saves a version, and automation-service again before anything is
sent to a host. The worker script then checks the same rules a third time with its own
regexes.

**Accounts**
- `root` and other reserved or system names.
- UIDs below 1000.
- Any password field. A plaintext password is never stored. New accounts are password-locked
  (`usermod -L`) and log in with SSH keys.
- On the host itself, the worker also refuses an account whose UID is below `UID_MIN` or 60000
  and above. System accounts are never touched.

**Names, paths and keys**
- Names outside `[a-z_][a-z0-9_-]{0,31}`.
- Shells and homes that are not plain absolute paths.
- SSH keys with options, such as `command="..."`.

**sudoers**
- Wildcards, aliases, `Defaults`, `!` negations, and commands that are not absolute paths.
- `ALL` for everyone.
- Rules for `root` or for system accounts.

**sshd**
- Keywords outside the allowlist, for example `Port`, `Match` or `Include`.
- Values outside the allowed range.

**files**
- Paths outside the allowed roots.
- `..` segments and hidden names.
- Paths that decide who can log in or that run code as root, matched as a prefix, so the directory itself is covered too:
  sudo and sudoers, `/etc/ssh`, PAM, `/etc/security`, `passwd`, `shadow`, `group`, `gshadow`, `nsswitch.conf`, `login.defs`,
  cron (`/etc/cron*`, `/etc/anacrontab`), `/etc/systemd`, `/etc/profile*`, `/etc/environment`, `/etc/ld.so*`, `/etc/rc.d`,
  `/etc/init.d`, and SeyalRun's own `/var/lib/seyalrun`. The worker refuses the same list again on the host.
- setuid, setgid and sticky bits.
- Recursive changes.

### What is "not managed"

Every check also lists the local accounts with a UID of 1000 or more that the policy does not
name. They are shown as *not managed* and are never changed. Groups follow the same rule:
`gpasswd -d` only removes a policy user from a group, and only when that user's `groups` list
is exact.

## How it runs on a host

The data is sent as one base64 argument: a spec of tab-separated records, rendered from the
canonical policy (`render_spec`). The worker (`server_policy.sh`) never evaluates it. Every
field is matched against a strict regex before it is used, and is always quoted. sudoers and
sshd content arrives base64-encoded and is written to files, never placed on a command line.
The worker has no `eval` and no `source`.

**Check (`policy_check`)** is read-only. It runs over the normal SSH session and prints a
report: one item per managed thing, with its expected value, actual value and status. The
status is `ok`, `drift`, `error` or `warn`. The report is gzip+base64 between
`SEYALRUN-POLICY-BEGIN v1 gz` and `SEYALRUN-POLICY-END`, because output lines are capped at
500 characters.

**Apply (`policy_apply`)** runs detached through the host-op launcher, using a run-once token
and the host lock shared with package and reboot operations. It works in these steps:

1. **Check everything first.** If any item is `error`, the worker exits with code 65 and
   changes nothing on that host. Errors include a failed validation, `visudo -cf` rejecting the
   candidate sudoers, `sshd -t` rejecting the candidate config, a missing group, a symlinked
   path, and a lock-out.
2. Nothing drifted: exit 0 with no changes. This is why applying twice is a no-op.
3. **Back up** every file before it is changed, into
   `/var/lib/seyalrun/policy-backups/<UTC timestamp>-<pid>/` using `cp -a --parents`. The
   previous owner, group and mode of each path in the `files` section are saved to
   `permissions-before.tsv`. The 30 newest backups are kept. The backup path is shown on the
   run in the UI and in the policy's activity.
4. **Fix** the sections in this order: groups, users, group members, sudoers, sshd, password,
   files.
   - **sudoers**: write a temp file in `/etc/sudoers.d`, run `visudo -cf`, move it into place
     atomically (`mv`), set mode 0440, then run `visudo -c` on the whole config. If that fails,
     the old file is restored.
   - **sshd**: write the file, run `sshd -t`, and restore the old file if it fails. Then
     reload sshd (`systemctl reload` if the unit is active, otherwise SIGHUP to the pid in the
     pid file). sshd is never restarted, and existing sessions and the listener stay up.
5. **Check again.** Exit 0 means compliant, 1 means a change failed, and 3 means it still
   drifts.

**No root writes where a user can interfere.** The worker runs as root. It never follows a
path that someone else can change between a check and a write.

- **SSH keys** are read and written *as the account*. The worker runs a fixed script through
  `runuser -u <name> -- /bin/sh -c`, or `su -s /bin/sh` where `runuser` is missing. The home
  directory is passed in the environment, and the keys arrive on stdin. The script refuses a
  symlinked `~/.ssh` or `authorized_keys`, writes to a `mktemp` name in `~/.ssh`, and then
  renames it into place. Links, hard links or races planted by the user can therefore only
  reach what the user could reach anyway. Nothing from such a link reaches the report: a hard
  link to `/etc/shadow` reads as empty. The previous keys are backed up into the root-only
  backup directory.
- **Root-owned files** (sudoers drop-in, sshd drop-in or `sshd_config`, `login.defs`,
  `pwquality`, `faillock`) are written only into a directory that passes `root_dir_ok`: that
  directory and every parent must be a real directory owned by root and not writable by group
  or others. The worker writes through a `mktemp` name in that directory, runs `chown -h` and
  `chmod` on the temp file, checks again that the target is not a symlink, and then renames.
- **File permissions** (`files`) are refused, at check time and therefore with nothing
  changed, when the path's parent is not a root-only directory. Just before each change, the
  worker checks again that the path is not a symlink, that `readlink -f` resolves to the path
  itself, and that the parent is still root-only. It then uses `chown -h` and `chgrp -h`. For
  example, `/srv/app/app.conf` is refused when `/srv/app` belongs to `appuser`.

**Lock-out rail.** An apply that would stop SeyalRun's own login is refused twice:

- **In the executor**, by `lockout_problems`, against the session's login name and auth
  method. The executor refuses:
  - a policy that lists the login account itself;
  - `PermitRootLogin` changes that would block a root login;
  - turning off the auth method SeyalRun uses;
  - `AllowUsers`, `AllowGroups`, `DenyUsers` or `DenyGroups` values that exclude the login.
- **On the host**, by the worker, using
  `sshd -T -C user=<login>,host=localhost,addr=127.0.0.1` against the candidate config. This
  also catches group membership that only the host knows about.

**sshd drop-in name (deviation).** The drop-in is `00-seyalrun.conf`, not `90-...`. sshd uses
the first value it reads for most keywords, and drop-ins are read in name order before the
rest of `sshd_config`. A `90-` file would lose to distribution files such as
`50-redhat.conf` or `50-cloud-init.conf`. Drift is checked on the effective value
(`sshd -T`), so a later file that wins anyway still shows as drift. When `sshd_config` does
not include `sshd_config.d`, the worker keeps one managed block at the top of `sshd_config`
instead, between `# BEGIN SeyalRun managed block (do not edit)` and
`# END SeyalRun managed block`.

**Password rules.** The worker writes `pwquality.conf` and `faillock.conf`. These settings only
take effect when the PAM module is enabled. If the module is missing or not enabled, the check
shows a `warn` item. SeyalRun does not edit PAM stacks.

## Versions: follow-latest

Each save that changes the content or the drift action creates a new, immutable version. A
version stores its canonical JSON and a SHA-256 content hash. Saving the same content creates
no new version. An editor must send the version they started from (`expect_version`). If
someone else saved in the meantime, the save gets a 409 and does not overwrite.

**Hosts follow the latest version.** There is no per-assignment pinning. Every check, fix and
apply uses the current version, and the worker writes its label (`<name> v<N>`) into the files
it manages. Saving a new version cancels any requests still waiting for approval. A request
names the version and content hash it was made for. It cannot be approved or started once a
newer version exists, and the engine checks the hash again just before it starts each host.
Rows checked against an older version are flagged as `checked against vN` until the next
check.

Follow-latest was chosen because a policy is a statement of how hosts should be now. Pinning
would let two groups quietly run different "current" policies, and drift would then mean
"different from an old version". To roll back, save the old content again. That creates a new
version with the old content, and it goes through review like any other change.

## Assignments and conflicts

A policy is assigned to host groups. The hosts in a group's child groups are included, using
inventory's `/internal/host-group-members`. Only enabled Linux hosts are covered.

Two policies cannot share a host if both manage the same thing:
- the same user, group or file path;
- either of them manages sudoers or sshd as a whole;
- the same password key.

An assignment that would create such a clash is refused with a 409 that names the clash. The
engine checks again before each run, in case group membership changed.

## Drift handling and approval

Each policy has a drift action.

**`report` (the default):** a check that finds drift marks the host *Drift* and shows the
diff. An admin clicks **Fix**.

**`auto_fix`:** a check that finds drift asks for a fix by itself. The request is made in the
name of the author of the version in force. An auto-fix is created at most once a day per host
and content hash, so a change that cannot hold does not loop.

**Approval.** There is no second admin (`libs/adminapproval`). An admin's apply, fix or
auto-fix runs at once and is recorded as `not required (requested by an admin)`. Production hosts pass
automation-service's own per-run gate, which waives approval for admins. A request left
waiting from before 3.0.0-alpha.10 stays in the *Requests & activity* tab (or **Apply
requests** on the list page) until an admin approves or rejects it.

**Separation of duties.** The approver must not be any of these people:
- the requester;
- the policy's creator;
- anyone who ever edited the policy;
- the author of any version up to and including the one being applied.

This list is computed when the request is made, and computed again when the approval is
decided. An author added later is therefore still barred. The approval is refused when the
content hash no longer matches the version. The approval goes to automation-service as
`{reference, approved_by, accountable_user_ids}`, and the production gate checks it again
there.

**Who can act**
- **Non-admins** never apply, fix or edit. Users with posture access can read policies and
  compliance, narrowed to the hosts they can see.
- **Writes** require an admin on the real role. These include create, edit, assign, apply,
  check-all and approve.
- **Kiosk sessions** cannot do fleet-wide actions. On their own host they can check, fix, and
  cancel their own requests.

**Audit.** Every create, edit, delete, assign, unassign, check, apply, fix, approve, reject and
cancel is written to the audit log as a critical entry (`posture.policy.*`). Each policy also
keeps its own event history: drift found, applied (with the backup path), request decisions,
and failures.

## Checks

Checks run in three ways:

- **Nightly**, at `POSTURE_POLICY_CHECK_TIME` (default `02:00`, or `off`) in
  `POSTURE_POLICY_CHECK_TIMEZONE` (default `UTC`). Hosts are staggered by
  `POSTURE_POLICY_CHECK_STAGGER_SECONDS` (default 10 s per host). Rows for hosts that are no
  longer covered are pruned.
- **Right after every apply.**
- **"Check now"**, for one host or for the whole policy.

A check that is already queued or running for a host is not queued again.
`POSTURE_POLICY_RUN_TIMEOUT_MINUTES` (default 30) fails a run that never reports. If the
follower dies, the run is launched again with the same token (an apply re-attaches on the
host), up to 10 tries in total.

Checks are read-only (`READ_ONLY_OPS`). They never take the host lock from a package, reboot
or policy apply. On production hosts, they are subject to the same per-run gate as posture
facts collection.

## API

| Method | Path | Who |
|---|---|---|
| GET | `/posture/policies/schema` | posture viewers |
| POST | `/posture/policies/validate` | admin |
| GET/POST | `/posture/policies` | viewers / fleet admin |
| GET/PUT/DELETE | `/posture/policies/{id}` | viewers / fleet admin / fleet admin (only when unassigned and idle) |
| GET | `/posture/policies/{id}/versions/{n}` | viewers |
| POST/DELETE | `/posture/policies/{id}/assignments[/{aid}]` | fleet admin |
| GET | `/posture/policies/{id}/hosts[/{host_id}]` | viewers (host-scoped); the host view carries item diffs |
| GET | `/posture/hosts/{host_id}/policies` | viewers |
| POST | `/posture/policies/{id}/check` | fleet admin |
| POST | `/posture/policies/{id}/hosts/{host_id}/check` | admin (host visible) |
| POST | `/posture/policies/{id}/apply` | fleet admin, reason, optional `host_ids` |
| POST | `/posture/policies/{id}/hosts/{host_id}/fix` | admin, reason |
| GET | `/posture/policy-requests` | viewers (host-scoped) |
| POST | `/posture/policy-requests/{id}/approve` | fleet admin; not barred; `content_hash` |
| POST | `/posture/policy-requests/{id}/reject` | fleet admin, reason |
| POST | `/posture/policy-requests/{id}/cancel` | admin, reason |

## Storage

Migration `posture_004` creates the following tables. They are portable between Postgres and
MySQL.

| Table | Contents |
|---|---|
| `posture_policies` | The policy |
| `posture_policy_versions` | Immutable versions with content hashes |
| `posture_policy_assignments` | Host-group assignments |
| `posture_policy_hosts` | Last result per host |
| `posture_policy_requests` | Applies and fixes, and their approval |
| `posture_policy_runs` | Every check and apply |
| `posture_policy_events` | History |

## Tests

- `core/tests/test_server_policy.py`: schema refusals, the spec renderer, the lock-out rail,
  conflicts, the report parser, automation-side validation, executor refusals, and worker
  static checks.
- `core/tests/test_posture_m5_db.py`: real Postgres. Covers the migration up, down and up;
  check, drift, Fix, and the manual sudoers edit that is reverted; nightly stagger; after-apply
  checks; an auto-fix approved at once; no author of the content being able to
  approve it; RBAC, versions and conflicts.
- `core/tests/test_automation_host_ops_db.py::test_server_policy_*`: automation-side validation
  and the host lock.
- `core/tests/test_server_policy_containers.py`: the real worker on Rocky 9, Debian 12 and
  openSUSE Leap 15.6. Opt in with `SEYALRUN_POLICY_CONTAINERS=1`; choose distros with
  `SEYALRUN_POLICY_DISTROS`. Covers:
  - a manual sudoers edit detected as drift and reverted by Fix;
  - invalid sudoers refused with nothing changed;
  - unlisted accounts left untouched;
  - apply twice is a no-op;
  - an `sshd -t` failure changes nothing;
  - reload without restart;
  - the managed block when there are no drop-ins;
  - lock-out refusals;
  - system accounts and protected paths;
  - password rules.
