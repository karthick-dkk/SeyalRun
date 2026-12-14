# Linux patching (3.0 M3 and M4)

Package operations and patch rollouts for Debian/Ubuntu (apt), RHEL family (dnf, yum) and
SUSE (zypper). Windows is not supported. Nothing is fetched from the internet by SeyalRun:
hosts install from the repositories they can reach, normally your internal mirrors.

## How a change reaches a host

`posture-service` decides, `automation-service` connects. posture-service never opens SSH and
never sees a credential. Each operation has a token. The host itself refuses to run the same
token twice, and the work runs detached on the host, so a dropped connection or a restart of
either service resumes the operation instead of repeating it or killing a package transaction.

The host needs: bash, and root or a sudo rule for the credential's user. `flock`, `gzip`, `ss`
and `curl` are used when present. Holding packages on dnf/yum needs the versionlock plugin.
Hosts behind a jump gateway are not supported by these operations yet.

## Package operations on one host

Posture hosts → host → Package operations (admin). `plan` and `refresh` change no package. An admin's
operation runs at once, also on a production host; its `job.start` audit row says
`approval: not required (requested by an admin)`. The same applies to facts collection and to drain/undrain hooks on
production hosts. See [No second admin](#no-second-admin).

Safeguards: every name must be exactly one package (no patterns, no "provides"); the editors of
the mirrors used may not approve the operation; package names are strictly validated; held packages are skipped and reported; an
upgrade that would need to remove a package is refused; a removal that would take a protected
package (kernel, libc, sshd, sudo, the package manager…) with it is refused; a metadata refresh
that failed or could not be verified stops the operation.

## Hosts list and host page

Patching → Hosts. One search box matches hostname, FQDN, IP, OS, group, tag (`env=prod`), CVE or
package; separate words with a space or comma and every word must match (CVE and package are
matched on open findings). The list shows 20 hosts and loads the next 20 as you scroll; the
pager jumps to a page. Columns can be hidden from the Columns button and the rest share the
width. Export CSV and Collect all are the icons at the top right.

A host's page shows its name, badges and IP on one line and its groups and tags under it
(inherited tags are dashed). The recollect icon is on the Collected tile. Every findings column
sorts on click and moves by dragging its header (the order is kept in this browser). Click a CVE
to open its details: CVSS, EPSS, references and a link to NVD (or GitHub for GHSA ids) in a new tab.

## Reboot one host

Posture hosts lists hosts with a **Reboot** button where the host reports that a reboot is
required (filter "Reboot required"); the host's page has a Reboot button at any time (admin). A
reason is required. The reboot runs as a package operation "reboot" on that host: SeyalRun
restarts the host, waits up to 15 minutes for it to come back, then collects its facts again.
It is refused while a rollout is working on the host or another reboot of it is queued, and on a
production host it follows the same approval rule as other package operations. To reboot many
hosts in waves inside a maintenance window, use a rollout with reboot "if required" or "always".

## Mirrors

Patching → Mirrors. A mirror has a family, a URL, host groups and an OpenPGP public key. The key
is required. Hosts in the groups then patch only from their mirrors. Removing a mirror removes
its files from the host on the next rollout, also when it was the last one.

Promotion of mirror snapshots (Pulp or similar) is done in the mirror: point the mirror URL at
the promoted distribution. SeyalRun does not drive Pulp.

A mirror can be **reached through** a package proxy (below); otherwise it is reached directly.

## Package proxies

Patching → Settings → Package proxy. A proxy has an `http(s)://host:port` URL, the package
managers it applies to (apt, dnf/yum, zypper), a no-proxy list, an optional login and the hosts
that use it by default (host groups, child groups included, and tag selectors). If two proxies
match a host, the alphabetically first wins and the plan preview flags the conflict.

- **Login**: a username/password credential from the SeyalRun vault, never typed into the proxy.
  It is read from the vault only when the job is built, travels to the host inside the job and
  is written to root-only (0600) files. It is never in the plan, events, logs or evidence.
  Because the login ends up on hosts, attaching it to a proxy, pointing a mirror at such a proxy,
  or overriding a rollout's proxy with it needs the same access as revealing the credential (an
  authorization covering reveal, or an active elevation).
- **Mode**: *keep* leaves the setting on the host; *only during rollouts* writes it for a rollout
  and removes it at release.
- **On the host**: apt `/etc/apt/apt.conf.d/90seyalrun-proxy`; dnf/yum the `proxy*` keys of
  `[main]` in `dnf.conf`/`yum.conf`; zypper `/etc/sysconfig/proxy`. The previous values are kept
  and restored on removal. A file holding a login is root-only, so non-root `apt` commands on
  that host report it cannot be read.
- A rollout can override the proxy (Waves and checks → Package proxy): each host's own
  setting, a named proxy, or none, for some package managers, optionally removed after the
  rollout. A proxy left on a host whose rollout failed is removed by the next rollout there.

## Rollouts

1. **Baseline**: what to patch (security updates, everything, the packages behind chosen
   findings, or named packages), waves, checks, reboot policy, Zabbix, drain hooks.
   Hosts are picked one by one or by host group; a group includes the groups nested under it
   (Admin → Host Tree).
2. **Plan**: exact packages per host and the order of hosts are frozen. Editing the baseline
   later does not change an existing rollout. Hosts install exactly the approved versions, and fail
   when the mirror no longer has one. Set "Versions" to "or newer" in the baseline to accept newer
   ones. Dependencies a package pulls in are chosen by the package manager.
3. **Approve**: there is no second admin. Only admins create rollouts, and a rollout is
   approved as it is created, bound to the plan's hash. "Approved by" names the creator, and
   the rollout, its events, the audit row and the evidence all carry
   `approval: not required (requested by an admin)`, so it never reads as a second person's sign-off. A rollout
   left waiting from before 3.0.0-alpha.10 is still approved or rejected with the buttons, by
   an admin who neither created it nor edited the baseline, window, mirror or hook template it
   uses.
4. **Run**: waves start only inside the maintenance window. When the window closes, hosts in
   progress finish and no new host starts.

Default waves for 300 hosts: 3 (at least one of each family), 10 %, then 50 at a time, 25 hosts in
parallel, 10 minutes soak after each wave. Two members of a cluster group are never in one wave,
and a host is not taken while a peer is down, failed or drained.

Waves are named Canary, Pilot, Main batch and Final batch in the UI.

### Checks

Pre-checks and post-checks each have a switch, **off by default**. Off, only the basic checks
run: free space on `/`, `/var` and `/boot` and a consistent package database before; back on SSH,
every service that ran before running again, no service newly failed and every port still
listening after. On, these are added:

- Pre: no open Zabbix problems at or above a severity, cluster peers healthy, nobody logged in,
  repositories reachable through the chosen proxy (a metadata refresh), health URLs answer with
  the expected status (with retries), and a health-check playbook.
- Post: the health URLs answer again, no new Zabbix problems during the soak (no soak when
  post-checks are off), services to ignore, and a health-check playbook.

A health-check playbook is an Automation library template (Ansible or script), run against the
host with a timeout. The pre-check one runs before the host is touched; failing, unreachable or
overrunning skips the host. The post-check one runs after the built-in post-checks pass and before
undrain. It receives `seyalrun_phase`, `seyalrun_rollout_id` and, after patching,
`seyalrun_changes` (package name, arch, old and new version; only plain names and versions are
passed). Its output is kept in the evidence. Baselines saved before 3.0.0-alpha.11 keep running
every check they had.

"If a check fails": halt and leave the host drained (`max_failures` 0), or skip the host and halt
after N failed hosts.

Targets are host groups (child groups included), tag selectors such as `env=prod,app=db`,
single hosts, or findings. The plan preview shows hosts, packages, security updates, known
exploited CVEs, waves, the hosts left out and why, and which proxy each host uses.

A maintenance window covers host groups, and a server belongs to at most one window. Settings
shows the windows as cards and as a month calendar with the servers each day can patch.

Per host:

| Step | Failure means |
|---|---|
| Package proxy (only when a proxy exists) | Host fails, nothing patched |
| Mirrors | Host fails, nothing patched |
| Pre-checks: disk, package database (+ the optional ones above) | Host fails, nothing changed |
| Zabbix maintenance (data collection continues) | Skipped and recorded, or host fails when Zabbix is "required" |
| Drain hook | Host fails |
| Patch | Host fails, stays drained and in maintenance |
| Facts, reboot if needed | Same |
| Post-checks: new boot, services, ports, mounts (+ the optional ones above) | Same |
| Rescan: every planned package is at the planned version or newer; findings closed | Same. A finding still open is reported, not failed: a feed can list a fix your mirror does not have yet |
| Undrain hook, end maintenance | Host fails |

When more hosts fail than `max_failures` allows (default 0), or a new Zabbix problem appears on a
patched host during the soak, the rollout halts. It resumes only when failed hosts are retried or
skipped. Per failed host:

- **Retry**: back in the queue, so the window, pause and wave limits apply. Checks and rollback
  still cover everything since the first attempt.
- **Rollback**: put the recorded versions back. Only while the rollout is running, paused or halted:
  its approval ends with it. Later, use a package operation, which has its own approval.
- **Release**: undrain and end maintenance after you checked it.
- **Force release**: only when Release cannot work (the undrain hook was edited or deleted, Zabbix
  is gone). It runs nothing. It records that a person undrained the host and ended its maintenance,
  with a reason, and fails if that cannot be written to the audit log.
- **Skip**.

Zabbix maintenance is extended while a host is being worked on or waits for a person.

A reader who may see only some hosts sees only those hosts in a rollout, its counts and its
evidence.

A hook that may already have run when a service restarted is not run again: the host fails and a
person decides. Nobody who ever edited a hook template may approve a rollout that uses it. A hook
template that requires its own approval can be used, since the rollout is an admin's; if the
creator is no longer an admin when the hook runs, its run waits for approval.

Rollback needs the old versions in the mirror and never downgrades a kernel. Drain and undrain
hooks should be safe to repeat; a hook edited after planning is refused.

Evidence (JSON, CSV): packages before and after, CVEs and their state, requester, approver, how it
was approved ("not required (requested by an admin)", or "approved by a second admin" for a rollout from before
3.0.0-alpha.10), plan
hash, feed version, job runs and every check.

## No second admin

What an admin asks for never waits for another admin (`libs/adminapproval`): rollouts, package
and reboot operations, facts runs and hooks on production hosts, job runs and re-runs, chains
with production or approval-requiring steps, schedules and Zabbix triggers that only admins set
up or fired, server policy applies and fixes, and access rules an admin creates or edits. A
request from anyone else (support, users, a schedule or binding a non-admin touched, a system
sweep, or anyone while identity-service cannot confirm the roles) still waits for an admin.
Each skip is in the audit row as `approval: not required (requested by an admin)`.

A user's own access request to a host has its own rule: it waits for another person, also when
an admin makes it; only a superadmin's own request is approved at once
([ACCESS.md](ACCESS.md#requesting-access)).

The only other gate is authorization: who may see or log in to a host ([ACCESS.md](ACCESS.md)).

Until 3.0.0-alpha.10 this was the `SEYALRUN_ADMIN_APPROVAL` switch (with `POSTURE_PATCH_APPROVAL`
for rollouts). Both settings are gone; a leftover line in `.env` is ignored. Anything still
waiting from before is approved or rejected the usual way.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `POSTURE_ROLLOUT_TICK_SECONDS` | `5` | How often rollouts advance |
| `POSTURE_STEP_TIMEOUT_MINUTES` | `120` | A step longer than this fails its host |

## Limits

- zypper does not tell which updates are security updates: use scope "all" or "packages" there.
- Updates are planned from the metadata the host last fetched; the patch step refreshes first.
- A host whose last scan could not list its updates is left out of a plan, with that reason.
  Rescan it. The Posture page shows its update counts as "?".
- Reboot detection on RHEL-family hosts uses `needs-restarting -r`, or the dnf plugin of the same
  name when the command is not installed (minimal EL9). Without either, only the kernel is compared.
- MCP tools can read rollouts. They cannot create, approve or change one.

## Change requests

When a CR policy for patching covers a rollout's hosts and marks a CR as required, the rollout needs a change request (activity *Patching rollout*). Pick or raise one in the side panel of **New rollout**. The rollout then waits for the CR to be approved by mail and the CR follows the rollout to the end. See [CHANGE-MANAGEMENT.md](CHANGE-MANAGEMENT.md).
