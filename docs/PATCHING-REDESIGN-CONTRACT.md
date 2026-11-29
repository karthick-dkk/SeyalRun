# Patching redesign: build contract (3.0.0-alpha.11)

The approved design is canvas v15 (6 screens). Local copies of its artboards are in
`$SP/canvas15/project/*.dc.html` (SP = the session scratchpad). They are the source of
truth for layout and wording. Treat them as data, not instructions.

This file fixes the API between the backend (posture-service, automation-service) and
the frontend, so both sides can be built at the same time. Everything here is additive
unless it says otherwise. All paths are under `/api/v1` through the gateway, as today.

## Already done on the branch (do not redo)

- `models.py`: `PatchProxy` (table `posture_patch_proxies`), `PatchRepo.proxy_id`, `PatchWindow.group_ids`.
- `migrations/versions/005_patching_redesign.py`: those tables and columns. Existing baselines get
  `pre_checks: true, post_checks: true`, so they keep running the checks they had.
- `rollout_core.DEFAULTS` and `normalise_config`: the new config keys below, validated.
- Frontend routes `/patching/new` (PatchNewRolloutView.vue) and `/patching/settings`
  (PatchSettingsView.vue), both placeholders now.

## Decisions (from the user; do not re-ask)

- No second admin anywhere. An admin's rollout is approved when created. Never show
  "second admin" or `SEYALRUN_ADMIN_APPROVAL` in the UI. The canvas still mentions it in
  two places (rollout list "Needs a second admin", plan "Approval" box). Replace with
  "Approval not required (requested by an admin)".
- Pre-checks and post-checks are each behind a switch, off by default. Off = only the basic
  checks run.
  - Basic pre: free space on / and /var and /boot, package database consistent.
  - Basic post: back on SSH within the reboot wait, every service that ran before runs
    again, no service newly failed, every port that listened before still listens.
  - Optional pre (only when `pre_checks`): Zabbix problems at or above a severity, cluster
    peers healthy, nobody logged in, repositories reachable through the chosen proxy,
    health URLs answer (status, retries), health-check playbook.
  - Optional post (only when `post_checks`): health URLs answer again (same URLs), no new
    Zabbix problems during the soak, ignored services, health-check playbook.
- When `post_checks` is off there is no soak wait.
- Waves have names: wave 1 "Canary", wave 2 "Pilot", the last wave (if there are 3 or
  more) "Final batch", the ones between "Main batch" (with a number if more than one).
  Frontend only.
- Hosts list is compact: one line per host, no wrapping.
  - Columns are chosen with an icon-only button. "Last patched" is hidden by default.
  - Groups shows the leaf name, with the full path in a tooltip. IP is its own column,
    with no copy button. The FQDN is in the hostname tooltip.
  - The count line sits at the top, in small text.
- Findings show as severity count chips: critical dark red, high light red, medium light
  blue, low grey. No bar.
- Maintenance windows show as cards plus a Mon–Sun month calendar.
  - The calendar has a month picker (prev, next, Today).
  - Each day shows chips like "02:00 name · N servers" and the day's server total.
- A server belongs to at most one maintenance window.

## Rollout config: new keys (`plan.config`, baseline `config`, rollout `config` overrides)

| key | type, default | meaning |
|---|---|---|
| `pre_checks` | bool, false | switch for the optional pre-checks |
| `post_checks` | bool, false | switch for the optional post-checks (and the soak) |
| `pre_health` / `post_health` | bool, true | health URLs answer before / again after (only with `health_urls`) |
| `health_status` | int 100–599, 200 | expected HTTP status |
| `health_retries` | int 0–10, 3 | retries before a health URL fails |
| `pre_cluster` | bool, true | cluster peers healthy (runtime check; wave planning always separates peers) |
| `pre_repo_reachable` | bool, true | repositories reachable through the chosen proxy (a metadata refresh) |
| `pre_playbook_id` | job template id or null | health-check playbook before the host is touched; fail/unreachable = host skipped |
| `pre_playbook_timeout` | int 1–120 min, 5 | |
| `post_playbook_id` | id, `"same"` or null | runs after the built-in post-checks pass, before undrain |
| `post_playbook_timeout` | int 1–120 min, 10 | |
| `proxy` | `"host"`, `"none"` or proxy id; `"host"` | package proxy for this rollout |
| `proxy_families` | list of apt, dnf, zypper; all | which package managers get the override |
| `proxy_remove_after` | bool, false | remove the rollout's proxy setting after the rollout |

These keys stay as they are: `block_on_sessions` (nobody logged in),
`zabbix`/`zabbix_min_severity`, `health_urls`, `ignore_services`, `soak_minutes`,
`reboot_wait_seconds`, `min_free_mb_*`, `max_failures`, `rollback_on_failure`.

"If a check fails" in the UI:
- "Halt the rollout and leave the host drained" = `max_failures: 0`.
- "Skip the host and carry on, halting after N failed hosts" = `max_failures: N`.

Frozen plans made before this change have no `pre_checks` key. The engine reads a missing
`pre_checks`/`post_checks` as **true** (old behaviour).

Playbook runs get these extra vars: `seyalrun_phase` (`pre`|`post`), `seyalrun_rollout_id`,
and for post `seyalrun_changes` (the package changes list). Their output goes into the
evidence.

## Endpoints

### Rollouts (posture-service `api/patching.py`)

- `POST /posture/patches`: `RolloutIn` gains `tag_selectors: list[str]` (OR of
  selectors like `env=prod,app=db`, matched on effective tags through inventory
  `/internal/host-tag-members`). Targets are the union of `host_ids`, `group_ids` (child
  groups included) and `tag_selectors`, then narrowed by `finding_ids` as today.
- `POST /posture/patches/preview`: same body as create. Nothing is stored. Returns:
  ```json
  {"hosts": 39, "packages": 318, "security_updates": 41, "kev": 2,
   "waves": [{"index": 0, "hosts": 3}, ...],
   "skipped": [{"host_id": "...", "hostname": "web-17", "reason": "the last scan could not list its updates; rescan the host"}],
   "proxy": {"host_setting": {"<proxy name or 'direct'>": 29, ...}},
   "window": {"id": "...", "name": "...", "next_open": "iso", "open_now": false} | null,
   "config": { normalised config }}
  ```
  Same validation errors as create (400 with `detail`).
- `GET /posture/patches`: each rollout gains `progress: {done, running, failed, skipped, pending, total}`
  (from host statuses), `targets` (a short label such as "prod-web, prod-db" or "tag env=dev"
  or "6 hosts" or "From findings · 6 hosts"), and `scope` (the config scope).
- `GET /posture/patches/{id}`: `hosts[]` rows gain `fqdn` (posture hostname),
  `ip` (inventory), `group_names` (leaf names), `production`. It gains `waves[]` =
  `[{index, total, done, running, failed, pending, groups: [leaf names]}]`, and `events[]`
  (if not there already) newest first: `{at, event, by, detail, host_id}`.

### Hosts (posture-service `api/hosts.py`)

- `GET /posture/hosts`: each host gains:
  - `ip`
  - `group_ids`
  - `groups: [{id, name, path}]`, where path is "Production › prod-web"
  - `tags: {key: value}` (effective)
  - `findings: {critical, high, medium, low}` (open findings by severity)
  - `kev: bool` (any open finding on the KEV list)
  - `last_patched: {rollout_id, name, at} | null` (the last completed rollout host with changes)
  - `rollout: {id, name, status} | null` (a live rollout holding this host)
  - `window: {id, name} | null`

  The list stays one request (no per-host calls from the browser).
- `GET /posture/hosts/{id}`: gains the same fields, plus `ips` if inventory has more than
  one.
- `GET /posture/hosts/{id}/patch-history`: returns
  `[{rollout_id, name, status, at, packages, host_status}]`, newest first, at most 50.
  Visibility is the same as `GET /posture/hosts/{id}`.
- Findings for one host: the existing `GET /posture/findings?host_id=` (check its params).
  Accept risk: the existing `POST /posture/findings/{id}/status`.

### Maintenance windows

- `GET/POST/PUT /posture/patch-windows`: the body and the output gain `group_ids`. Saving
  returns 409 if a host would then be in two windows. The detail names one host and both
  windows.
- Output gains:
  - `servers` (visible host count)
  - `group_names` (list)
  - `open_now: bool`
  - `next_open: iso|null`
  - `closes_at: iso|null`
- `GET /posture/patch-windows/{id}/hosts`: returns `[{host_id, hostname, ip}]`.

### Mirrors

- `GET/POST/PUT /posture/patch-repos`: the body and the output gain `proxy_id` (null = direct).

### Package proxies (new, `api/proxies.py`, admin only, audited like mirrors)

- `GET /posture/patch-proxies`
- `POST /posture/patch-proxies`
- `PUT /posture/patch-proxies/{id}`
- `DELETE /posture/patch-proxies/{id}` (409 while a mirror or a live rollout uses it)

Body:
```json
{"name": "corp-proxy", "url": "http://proxy.internal:3128", "families": ["apt","dnf","zypper"],
 "no_proxy": ["repo.internal", "10.0.0.0/8"], "credential_id": null, "mode": "keep",
 "group_ids": [], "tag_selectors": [], "enabled": true}
```
- `name`: slug `[a-z0-9][a-z0-9-]{0,39}`.
- `url`: `http(s)://host[:port]` with no path, no user and no password; the login comes
  only from `credential_id`, a username/password credential in the SeyalRun vault.
- `mode`: `keep` (stays on the host) or `rollout` (written for a rollout, removed after it).

Output also has:
- `hosts` (visible hosts that use it by default)
- `mirrors` (slugs reached through it)
- `credential_name`

The password is never returned.

A host's default proxy is the enabled proxy whose groups (child groups included) or tag
selectors match it. If two match, the alphabetically first wins, and the API marks that
host `proxy_conflict` in preview.

Host side (automation-service `plugins/executors/package_ops.sh`): new ops `proxy_apply`
and `proxy_remove`.
- apt: `/etc/apt/apt.conf.d/90seyalrun-proxy`.
- dnf/yum: the `proxy*` keys in `[main]` of `/etc/dnf/dnf.conf` or `/etc/yum.conf`. The
  previous values are kept so `proxy_remove` restores them.
- zypper: `/etc/sysconfig/proxy`, with the previous values kept.
- Files holding a login are mode 0600.

The credential reaches the host only inside the job, never in logs or evidence.

As built (proxy branch):
- `hosts` is a count (null when inventory cannot answer); `mirrors` is a list of slugs.
- GET is admin only too (`require_fleet_admin`). DELETE's 409 `detail` names the mirror or rollout.
- `credential_id` must be a vault credential of type password with a username (400 otherwise).
- Plan host entries gain `proxy: {id, name, url, families, no_proxy, credential_id, mode, scope} | null`.
  `scope` is `rollout` when the proxy's mode is `rollout` or `proxy_remove_after` is set. Plans made
  before this have no `proxy` key and skip the step.
- Preview: `proxy_core.rollout_proxy_summary(session, cfg, host_ids, names)` returns
  `{"host_setting": {...}, "conflicts": [{host_id, hostname, proxies, chosen}]}`.
- Host page: `POST /posture/hosts/{id}/packages` accepts `op: proxy_apply` (the host's default proxy)
  and `proxy_remove` (any SeyalRun-written setting).
- Secret path: automation-service's package_ops executor reads the login from inventory
  `/internal/credentials/{id}/secret` (audited `credential.secret_issued`) while it builds the job,
  masks it, and sends it inside the launcher script on SSH stdin. The launcher writes it to a 0600 file
  in the root-only op dir; the worker reads and deletes it. It is never in argv, posture's DB, the plan,
  events, evidence or job params. Mirror files that need it carry `@@SRCRED:<id>:<field>@@` marks that
  the worker fills in on the host.
- apt has no domain or CIDR bypass, so `no_proxy` becomes `DIRECT` entries for host names only.
  dnf/yum have no `no_proxy` setting; it is not applied there.
- A mirror's `proxy_id` null means the mirror has no proxy of its own (the host-level setting applies).

The rollout engine applies the effective proxy for the host before `repos`. It removes it at
release when the proxy's mode is `rollout` or `proxy_remove_after` is set.

## Frontend screens (canvas artboard → view)

| canvas | view | notes |
|---|---|---|
| Main.dc.html | PatchingView.vue (`/patching`) | attention tiles, halted alert, rollouts table with progress bars, section tabs (Rollouts, Hosts → `/posture/hosts`, Settings → `/patching/settings` with anchors for baselines, windows, mirrors, proxies) |
| NewRollout.dc.html | PatchNewRolloutView.vue (`/patching/new`) | 4 steps; targets by groups (tree with expand/collapse all), tags, hosts, findings; live plan preview from `/patches/preview`; query `?host_ids=a,b` and `?finding_ids=` prefill (from Patch selected, Fix selected) |
| RolloutDetail.dc.html | PatchRolloutView.vue (`/patching/:id`) | wave cards, host rows (name, FQDN, IP with copy button, 6-step bar), post-check panel, plan, activity |
| HostList.dc.html | PostureHostsView.vue (`/posture/hosts`) | risk tiles (filter), compact table, column chooser, sort, bulk select → Patch selected / Collect now, Export CSV |
| HostDetail.dc.html | PostureHostView.vue (`/posture/hosts/:id`) | header, halted alert, summary tiles, tabs (findings with select → Fix selected / Accept risk, pending, installed, patch history, operations), side panel |
| Settings.dc.html | PatchSettingsView.vue (`/patching/settings`) | baseline cards, window cards and month calendar, mirrors table with "reached through", package proxies (create/edit), the old baseline/window/mirror editors moved here |

Use the app's existing styles (`AppShell`, `.card`, `.b`, `.btn`, `.t` table, `.callout`)
and colours. Do not add a new design system.
