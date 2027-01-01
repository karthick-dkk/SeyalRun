# Rust services

Since 4.2.0 every SeyalRun backend service is a Rust binary. This file describes the
state of 4.3.0. The Rust services keep the routes, headers, JSON shapes and database of the
Python ones they replaced, which stay in `core/services` as the reference for the parity suites.

- **Docker:** `docker-compose.yml`, `docker-compose.prod.yml` and the published images run Rust.
  `docker-compose.python.yml` brings the Python services back from source.
- **.deb / .rpm packages:** still ship the Python services.
- **PostgreSQL only:** the Rust services refuse to start with `DB_ENGINE=mysql`, and since 4.2.1
  `install.sh` stops before it touches a MySQL install. The packages still support MySQL.
- **Schema:** Alembic owns it. Migrations run from the Python `migrate` image.

| Crate | Replaces | Status |
|---|---|---|
| `sr-pyjson` | Python-identical canonical JSON (moved out of recording-service) | done |
| `sr-audithash` | `core/libs/audithash` | gate passes (459 recorded cases, 1 known diff) |
| `sr-adminapproval` | `core/libs/adminapproval` | gate passes |
| `sr-elevation` | `core/libs/elevation` | gate passes (Unicode `isdigit`/`int` rules from Python's tables) |
| `sr-keyshares` | `core/libs/keyshares` | gate passes; `split` is random, so Rust checks it by round trip |
| `sr-hosttags` | `core/libs/hosttags` | gate passes (832 cases, 1 known diff) |
| `sr-rbaccore` | `core/libs/rbaccore` | gate passes (4,434 cases, 1 known diff) |
| `sr-mcpsettings` | `core/libs/mcpsettings` | gate passes (658 cases) |
| `sr-apiscopes` | `core/libs/apiscopes` | gate passes (4,313 cases) |
| `sr-modules` | `core/libs/modules` (pure logic; async client stays Python) | gate passes (2,469 cases) |
| `sr-compliance` | `core/libs/compliance` | unit tests, and the compliance phase of the posture suite; `catalog.json` is a copy, checked by a test |
| `sr-secrets` | `core/libs/dbcore/crypto.py` + `libs/secrets` scope map | AES-GCM/scrypt text format; cross-checked with Python both ways (`parity/vault_cross.py`); tool loop not usable here |
| `sr-vaultkeys` | `core/libs/vaultkeys` (kp1 envelope, HKDF, sealed vault, rewrap rules) | cross-checked both ways; Vault Transit HTTP client and the unseal API live in `inventory-service/src/vault.rs` |
| `sr-servicetoken` | `core/libs/servicetoken` | HS256, Ed25519 signed callers, gateway identity, `user_or_caller`; 210 cross-checks (`parity/servicetoken_cross.py`) |

Services. "Last parity run" names the release whose binary was compared with the Python service. A service
without a run on 4.3.0 has no source changes since the release named.

| Crate | Port | Last parity run | Notes |
|---|---|---|---|
| `api-gateway` | 8000 | 4.2.2-rc.1, 0 failures | 7 known differences, mostly Rust being stricter; docs/openapi routes and `rediss://` not ported |
| `metrics-service` | 8107 | 4.2.0: 0 failures (`run_metrics_parity.sh`) | |
| `mcp-server` | 8110 | **4.2.1: 587 checks, 0 failures** | deep-nesting DoS found and fixed |
| `zabbix-integration-service` | 8106 | 4.2.2-rc.1: 0 failures (`run_zabbix_parity.sh`) | 5 documented differences; plugin discovery is a static (empty) registry |
| `recording-service` | 8104 | 4.2.0: 0 failures (`run_recording_parity.sh`) | incl. S3 tiering, retention, owner on the row and the JSONL file log |
| `identity-service` | 8101 | 4.2.2-rc.1, 0 failures | 124 routes; documented differences: Graph mail untested, no SMTP CRAM-MD5, JSON nesting >900 and NaN/Infinity edge cases |
| `inventory-service` | 8102 | 4.2.2-rc.1: 0 failures (`run_inventory_parity.sh`) | 69 routes incl. Vault Transit client and unseal API; signed S3 verified |
| `terminal-service` | 8103 | 4.2.0: 0 failures (`run_terminal_parity.sh`) | 18 HTTP + 2 WebSocket routes; 5 documented differences; run it on a quiet machine, some cases are timing-dependent |
| `posture-service` | 8108 | **4.3.0: 2,311 checks, 0 failures**, all phases in one run | route table identical; 1 known difference (rollout `waiting`, masked). The rollout-engine divergence reported during the port no longer occurs |
| `automation-service` | 8105 | **4.3.0: 0 failures**, see below | the executors (ansible-playbook, salt-ssh, ssh, bash) drive the same toolchain as Python |

### automation-service on 4.3.0 (2027-01-01)
| Suite | Covers | Result |
|---|---|---|
| `run_automation_routes.sh` | route table | 46 of 46 routes |
| `run_automation_a1.sh` | user-facing routes, runner, chains | 319 cases, 0 differences |
| `run_automation_c1.sh` | `/internal/*`, `/test-connection` | 331 cases, 4 known differences |
| `run_automation_c2.sh` | notifications, WebSockets, scheduler, housekeeping | 140 passes, 1 known difference |
| `run_automation_exec_b1.sh` | SSH, bash, account and host executors | 59 of 60 identical, 1 known difference; live SSH replay 49 of 51, 2 timing-dependent |
| `run_automation_exec_b2.sh` | ansible and salt-ssh executors | 34 of 34 identical |

All ran binaries built from the release source, not the published image. The known differences are deliberate: Rust percent-encodes ids in
upstream paths where Python resolves `..`, and it sends log keepalives every 15 s.

## Parity gate (Docker only)
CI does not run the parity suites: run them before a release. They need the local stack's Python images
with the current `core/` source and `rust/parity/gwbind.py`, and a service binary in a volume or a directory
of the Docker host (`*_VOL`, `*_BIN`, `TARGET_VOL`, `RS_BIN`).

`parity/run_recording_parity.sh` runs the Python and the Rust recording-service side by side on one
Postgres (the local stack) with gateway-signed identities: 41 checks incl. unsigned/forged identity.
`parity/servicetoken_cross.py` and `parity/vault_cross.py` cross-check the shared libraries.
The older S3 scripts below still assume a Mac-hosted Postgres/S3 stand-in and were not re-run.

`parity/recording_diff.py` runs the Python and Rust service against one
Postgres and checks: identical digest/size on write, cross-verification of each
other's rows, tamper detection, error bodies, and response key sets.
`parity/recording_s3_diff.py` does the same for S3 tiering with a local S3 stand-in: each service tiers, the other reads. Both need the Python service on 8104 and the Rust one on 8204. `parity/recording_retention.py` checks the S3 purge (`TARGET=http://127.0.0.1:8104` runs it against Python).

## Images
Nine of the ten images are distroless (`cc-debian12:nonroot`), 11 to 15 MB compressed. automation-service is
about 110 MB because it carries Python, Ansible and salt-ssh for its executors. `docker-publish` builds
amd64 and arm64 on native runners. Build one from source with
`docker compose up -d --build <service>`.

## Known gaps (recording-service)
- S3 request signing is not verified by the test stand-in (moto does not check signatures); try it once against real S3 or MinIO before relying on it.
- Logs: stdout and `LOG_PATH` (default `/var/log/seyalrun/recording-service.jsonl`) in libs/securelog's shape. Unlike Python it starts without the file if it cannot open it, and it does not run securelog's redaction filter.
- Canonical JSON matches Python for floats, ASCII escapes and key order.
- Non-admin reads fail closed (403, or row hidden in lists) when the owner is unknown, in both services.
- `list_recordings` calls terminal-service only for rows written before 4.1 (and fills them); same as Python.

## Porting loop (all in Docker, nothing on the host)
`docker build -t seyalrun-rust-dev -f rust/dev/Dockerfile rust/dev`, then per unit:
`[KEEP='fn: reason'] [COUNT=0] [PIN=1] rust/dev/port-unit.sh <unit id> <name> <sr crate> [pytest file]`
(e.g. `rust/dev/port-unit.sh libs/audithash/ audithash sr-audithash tests/test_audit_chain.py`).
It bridges the Python unit with rust-anything 5.2.0 on a copy of `core/`, records what Python does
(plus `rust/parity/units/<name>/gen_inputs.py` and the repo's own tests), points the generated crate at
`rust/crates/<sr crate>` through `rust/parity/units/<name>/port.rs`, and runs `gate`. The recording is
saved to `rust/parity/units/<name>/cases.jsonl`, the gate output to `gate.txt`.
`COUNT=0` drops the tool's generated junk-type inputs (they only test Python's TypeError text);
time-based units skip `--from-tests` because test values are relative to "now".

## Security findings
Fixed in both Python and Rust (4.2): disabled accounts are refused on SSO/JumpServer login; TOTP failures are counted and lock for 15 min, and a reused time step is rejected; SMTP STARTTLS verifies the certificate by default (`smtp_tls_verify` setting, migration 028, opt-out for private CAs); accounts created by the Zabbix sync get a random password returned once in `new_accounts[].default_password`.
Automation, fixed in both languages: Jinja markup refused in extra_vars; strict host keys when `ssh_known_hosts_path` is set; account keys installed as the target user (symlinks refused, no recursive chown); `run_local`/`inline_script` reserved; approval gate on `requires_approval` or production, with the effective targets recorded and approve refusing a run without them; sudo password never shares stdin with the script (sentinel reader, `-k`); user required on cancel/re-run/run-template; broadcast notifications dismissed by admins only.

Revocation, fixed in both languages: deactivate/delete/deprovision revoke Redis sessions (generation counter plus revoked-before marker, conditional gateway refresh) and end SSH sessions, run both halves even if one fails, and return 500 so a retry finishes; terminal-service closes the owner's sockets and spectator/controller sockets and re-checks the user before the shell, takeover and input.

Also fixed in both languages: admin Unlock clears the TOTP lock and failure counter (not the spent-step record, so a used code stays refused), never for your own account and never on a superadmin account by a non-superadmin (that unlock is refused with 403 as a whole, like every other change to a superadmin account; say if the login part should still go through), and `/auth/link-token` refuses a disabled account.

Access requests, changed in both languages (4.2, replaces "always pending, no exempt role"): a requester whose effective roles (direct or through a group, read from the database, never from a header) include `superadmin` has their own `POST /auth/access-requests` approved on creation: same host, account, `ssh` action and duration, `status: active`, `enabled`, `approved_by` = requester, `approved_at` set, no approval mail, and the `access_request.create` audit row carries `auto_approved: true`, `basis: "superadmin"`, `approved_by`. Everyone else is still pending and inert, including admin, support and any custom role that grants `authorizations` (the gateway's `admin.authorizations`); a pending request is still never decided by its requester or beneficiary, and a disabled or unknown user is still refused with 401.

4.2 security review (alpha.10), fixed in both languages: **C-1** `/auth/sso-init` is removed (nothing in the repo called it; it trusted the peer address, which the gateway itself satisfies on a bare-metal install) and both gateways answer 404 for `auth/sso-init` as for `internal/`. **H-1** identity decides every user/group/role write from the caller's real roles in the database (`sr-rbaccore` `role_rank`/`highest_rank`/`outranks`), never from `X-User-Role`: no granting or binding a role at or above your own, no change to the roles, password, active flag or IP settings of an account at or above your own, no change to the roles or members of a group carrying such a role; delete user/group, MFA reset and the all-access/reveal role guard need a real superadmin. **H-2** `POST /job-templates/{id}/run` and `POST /job-runs/{id}/rerun` hold a non-admin (real role) to the terminal rule through identity's `/internal/authz/host-ids?strict=true` and `/internal/authz/resolve`: 403 `not authorized for host <id>` / `credential not authorized for host <id>`, 503 `host authorization could not be checked`. **H-3** every child process (ansible-playbook, ansible-vault, ssh-agent, ssh-add, salt-ssh, run_local bash) starts from an allowlisted environment (`AUTOMATION_EXEC_ENV_PASSTHROUGH` adds non-secret names), the service marks itself non-dumpable, only a real superadmin may save a template that runs on the controller (403), runs of older such templates log a warning, and credential secrets are masked in playbook output.

Known limits of those fixes: the gateway still sends `X-User-Role: admin` for every write it allows (`downstream_role`), so other services that read that header for privilege are unchanged (follow-up); custom roles rank as `user` (or with superadmin when `all`), so a custom "user admin" role can no longer change passwords, roles or IP settings of anyone, and a non-superadmin can still hand out an existing custom role whatever it permits (ranking a custom role by the lowest built-in role that covers its permissions would be tighter); defining roles has no rank guard beyond the all-access/reveal one; the controller test for playbooks is a text match (a playbook can still read controller files through lookups or `copy`), and on a bare-metal install such code runs as the user of the other services, whose `/proc/<pid>/environ` and unit environment files it may read; `subject_credential_id` (the account an account operation acts on) and schedules are not covered by the H-2 check; H-2 is not checked for runs started by the scheduler, triggers or host operations; masking covers secret values of at least 6 characters as they appear verbatim in output.

4.2 security review, second round, fixed in both languages. **Rank from capability**: `sr-rbaccore` `role_rank` ranks a custom role by its document (all or `perms["*"]` = superadmin rank; reveal/mfa flag or a write the built-in support role lacks = admin; a write the built-in user role lacks = support; else user), and `doc_within` tests that a document grants nothing its holders lack. **Identity**: `update_user` rank-guards email, `single_session_enabled` and `is_service_account` too; role create/update refuse a document the caller does not hold or that reaches the caller's rank (403 `you may not define a role that grants permissions you do not hold yourself`), update refuses a role the caller holds, update/delete refuse a role at or above the caller's rank, `perms["*"]` counts as all-access; lockout unlock applies the rank guard to every matched account other than the caller before anything is cleared. **Automation**: `run_authz` checks every credential a run will use (chosen, template-pinned in `default` mode, `sudo_credential_id`, `subject_credential_id`/`subject_cred_id`); a chain is authorized on every step's hosts and credentials at run/rerun and again in the chain executor before each step (user- and schedule-started chains); schedule create/update authorize the author (real role) and the scheduler re-checks author and editors at every fire, refusing with a failed run, `[refused] ...` and audit `job.refused`; `ansible_*` names are reserved to a real superadmin in template defaults/allowed keys/survey (403), run and rerun params (400), schedule overrides (403) and internal/webhook runs (400), `runner` decides again at launch (template values: all authors superadmin; other values: everyone behind the run superadmin) and the Ansible executor accepts only the names the runner passed (`_reserved_vars_ok`); the controller test parses the playbook (PyYAML / serde_yaml) and treats an unparsable one as local.

Known limits of the second round: a custom role whose only writes are ones the built-in user role has (ssh, sftp, api-tokens, playbook-run) ranks as user; `display_name` is not rank-guarded; a host's own linked credential (the executor's fallback when neither caller nor template names one) is not authorized; trigger, webhook and host-operation runs are not H-2 checked, and a chain they start is not re-checked per step; a schedule with no recorded author, or with a disabled or deleted author or editor, no longer fires (editors never shrink: re-create it); a template saved earlier with `ansible_*` defaults is refused at launch unless all its authors are superadmins; Rust is stricter than Python where the YAML parsers differ (any tagged value, duplicate keys, nesting past serde_yaml's limit count as unparsable) and where JSON equality differs (`1` vs `1.0`/`true` as a template default counts as caller-chosen).

Known limits: the gateway role cache can pass a disabled user for up to 30 s on its secondary check (the session itself is refused at once); a terminal-service outage makes deactivate/delete return 500 and a failed delete leaves the account disabled; a second socket on one session replaces the first's supervision/SFTP registration; the scheduler gates approval on production hosts only; `sudo -k` does not help under NOPASSWD and bash_script's own `sudo -S` is unchanged; Python salt_ssh has no host-key options; `rotate_secret` without `key_type` fails on both sides; terminal-service, open review findings (Python and Rust): when a non-last socket leaves, the row's end state is written only by the last holder, so an early return path in the last holder can skip it, and a terminate honoured by a supervisor is not written to the row at once; sockets that fail the ownership check still count as holders; a spectator socket is registered in `spectators` before the active check and the `session.join` audit have passed (the forwarder can send output in that window); takeover/input re-check the controller after an await rather than atomically (Rust: not under one lock); the login-race test is probabilistic; MySQL was not exercised; Rust identity/terminal unit tests for revocation are source-order checks and parity carries the behaviour.

4.2 security review, third round (alpha.12), fixed in both languages. **Internal runs**: `POST /internal/job-runs` (and the hook and host-operation callers that share it) asks `authorize_people` for the person `triggered_by` names (`user:<id>`, `manual_trigger:<binding>:<id>`, a bare id; `run_authz::trigger_people`) before the row is inserted, with the resolved targets, the template's pinned credential, the merged params and the chain legs: 403, or 503 when identity or inventory cannot be asked. A machine trigger is checked for `accountable_user_ids` when the caller sends any and runs unchecked when it sends none. **Template authors**: `create_template`/`update_template` run `authorize_run` for a non-admin (real role) when the targets, credential, script, playbook, action, chain steps or default params change (`template_changed`); the scheduler and the chain executor add `template_people` (created_by and editor_ids, of the template and of each step) to `authorize_people`. **Host's own credential**: `inventory_linked` reads `/credentials?host_id=` with the caller's headers and the first credential joins the pairs checked in default mode (`linked_credential`; a non-list answer is 503). **Controller check**: a connection whose last dotted component is `local` is local, and a trailing `[...]` subscript is stripped from a host pattern before it is compared (`tests/controller_cases.json`, 64 cases). **Identity**: `display_name` is rank-guarded like email. **M-2**: list, detail and the job-log WebSocket of job runs go through `visible_runs` (own runs, or every target host granted; 404 otherwise; 503 when identity cannot be asked). **L-1** edge logs `/ws/` without the query. **L-2** `PAT_MAX_LIFETIME_DAYS` (default 90; default expiry and upper bound), `non_expiring` in token output, `tokens/verify` takes `client_ip` and applies `ip_login_allowed`. **L-3** `clientip.rs`/`clientip.py`: rate key from `X-Real-IP` only for peers in `RATE_LIMIT_TRUSTED_PROXIES` (`tests/client_ip_cases.json`). **L-4** `downstream_role` returns the real role for `auth`/`notifications`. **L-5** a changed `zabbix_api_url` without a token clears the token. **L-6** `sr-servicetoken::gateway`: claims `m` (upper-case method) and `p` (percent-decoded path) are signed and compared by every service (`bound_to`); a token without them is refused.

Known limits of the third round: a run started directly (`/run`, `/rerun`, an internal trigger) is checked for whoever starts it, not again for the template's authors (they were checked at save; a template saved before alpha.12 was not, until its next schedule fire or chain step); a template with a disabled or deleted author or editor no longer runs from a schedule or as a chain step; template detail is not filtered by M-2, and cancel/approve/rerun keep their role rules only; a machine trigger with nobody on record runs unchecked (bindings are superadmin-only); the L-6 token has no nonce, so the same request can be replayed for its 60 s life by someone who can read internal traffic (internal TLS closes that); nginx's error log can still carry a `/ws/` query string when the upstream fails; PAT creation does not ask for MFA again; gateway and services must be upgraded together for L-6; the parity scenarios mint identity tokens per request through `rust/parity/gwbind.py`.

## Changes after alpha.12
In both languages unless noted.
- **Run visibility:** a non-admin sees a run only for the hosts recorded with it. A run with none recorded is visible to its starter and admins. Only an admin may change a template's approval settings.
- **Sessions:** changing your own password ends your other web sessions; an admin reset ends the account's web and SSH sessions. A session that needs a password change and MFA is taken through them in that order.
- **Groups and sync:** renaming a group or changing its policies or alert recipients needs a rank above its roles and members. Only a real superadmin runs the Zabbix user sync.
- **Feed uploads (4.2.0-rc.3):** the Rust service accepts full-size bundles (256 MiB) and scan files (64 MiB), and checks the caller before it reads more than 32 MiB. The per-advisory cap is 100,000 rows.
- **Deleted hosts (4.2.1):** posture-service drops the facts and findings of hosts the inventory no longer has, every ten minutes and with an audit entry. An unreachable or empty inventory removes nothing.
- **Zabbix API token (4.2.2):** identity's `GET /internal/settings/integration` answers only api-gateway, inventory-service and zabbix-integration-service, each signing with its own key (`X-Caller-Token`). The shared service token alone gets 403.
- **Galaxy API key (4.2.2):** the field is gone. Nothing used the key; identity no longer stores or returns it, and migration 029 deletes a stored one for good.

## Documented differences kept on purpose
`/docs`, `/redoc`, `/openapi.json` for identity, terminal and posture are frozen copies of the Python output (`rust/parity/refresh_docs.sh` regenerates them); change-request parity masks mailed tokens, event hashes and timestamps and compares rows per change request after the loop; posture patching masks the rollout `waiting` field.
