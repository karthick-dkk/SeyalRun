# Rust migration (spike)

Strangler migration: Rust services replace Python ones behind the existing
gateway, one at a time. Same routes, headers, JSON shapes and database;
Alembic keeps owning the schema until the last Python service is gone.

| Crate | Replaces | Status |
|---|---|---|
| `sr-servicetoken` | `core/libs/servicetoken` | done; verifies Python-minted tokens |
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
| `sr-secrets` | `core/libs/dbcore/crypto.py` + `libs/secrets` scope map | AES-GCM/scrypt text format; cross-checked with Python both ways (`parity/vault_cross.py`); tool loop not usable here |
| `sr-vaultkeys` | `core/libs/vaultkeys` (kp1 envelope, HKDF, sealed vault, rewrap rules) | cross-checked both ways; Vault Transit HTTP client and the unseal API live in `inventory-service/src/vault.rs` |
| `sr-servicetoken` | `core/libs/servicetoken` | HS256, Ed25519 signed callers, gateway identity, `user_or_caller`; 210 cross-checks (`parity/servicetoken_cross.py`) |
| `api-gateway` | `core/services/api-gateway` (port 8000) | drop-in; Python-vs-Rust parity `run_gateway_parity.sh` 1,841 checks + 16 (Redis outage), 0 fail; docs/openapi routes and `rediss://` not ported |
| `metrics-service` | `core/services/metrics-service` (8107) | drop-in; parity `run_metrics_parity.sh` 88 checks, 0 fail |
| `mcp-server` | `core/services/mcp-server` (8110) | drop-in; parity `run_mcp_parity.sh` 587 checks, 0 fail; deep-nesting DoS found and fixed |
| `zabbix-integration-service` | `core/services/zabbix-integration-service` (8106) | drop-in; parity `run_zabbix_parity.sh` 362 entries, 0 fail, 5 documented differences; plugin discovery is a static (empty) registry |
| `recording-service` | `core/services/recording-service` | ported incl. S3 tiering, retention, owner on the row (4.1) and the JSONL file log; Dockerfile and `docker-compose.rust.yml` (opt-in) |
| `identity-service` | `core/services/identity-service` (8101) | ported, 124/124 routes; parity (agent-run) 1,526 checks, 0 fail, 8 documented differences (docs/openapi, Graph mail untested, no SMTP CRAM-MD5, JSON nesting >900 and NaN/Infinity edge cases); security findings below |
| `inventory-service` | `core/services/inventory-service` (8102) | ported, 69/69 routes incl. Vault Transit client and unseal API; parity (agent-run) 1,000 checks, 0 fail, signed S3 verified |
| `terminal-service` | `core/services/terminal-service` (8103) | ported, 18 HTTP + 2 WS routes; parity (agent-run) 336 checks, 0 fail, 5 documented differences |
| `posture-service` | `core/services/posture-service` (8108) | ported, 94/94 routes; slice phases pass (policies 180, feeds/findings/scan 258, change requests 218, patching 403, proxies 78, rollout 6); the full all-phase run still had 1 open rollout-engine divergence at last report |
| `automation-service` | `core/services/automation-service` (8105) | executors (ansible-playbook, salt-ssh, ssh, bash) are Rust wrappers around the same toolchain; final parity report pending |

## Parity gate (Docker only)
`parity/run_recording_parity.sh` runs the Python and the Rust recording-service side by side on one
Postgres (the local stack) with gateway-signed identities: 41 checks incl. unsigned/forged identity.
`parity/servicetoken_cross.py` and `parity/vault_cross.py` cross-check the shared libraries.
The older S3 scripts below still assume a Mac-hosted Postgres/S3 stand-in and were not re-run.

`parity/recording_diff.py` runs the Python and Rust service against one
Postgres and checks: identical digest/size on write, cross-verification of each
other's rows, tamper detection, error bodies, and response key sets.
`parity/recording_s3_diff.py` does the same for S3 tiering with a local S3 stand-in: each service tiers, the other reads. Both need the Python service on 8104 and the Rust one on 8204. `parity/recording_retention.py` checks the S3 purge (`TARGET=http://127.0.0.1:8104` runs it against Python).

Run the Rust one in Docker: `docker compose -f docker-compose.yml -f docker-compose.rust.yml up -d --build recording-service`. The image is 56 MB (distroless, non-root, read-only root filesystem).

## Spike measurements (debug build, Mac, 500 sequential verify calls)
Python p50 10.7 ms / p99 46.6 ms / 23 MB RSS; Rust p50 1.9 ms / p99 3.7 ms / 13 MB RSS.

## Known gaps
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

Known: clippy (new toolchain) flags three `map_or` in the spike's recording-service; not fixed here.

## Status of the five big services
"agent-run" parity means a Rust-vs-Python parity script run by the porting agent and not yet re-run by the lead; earlier harness runs of posture compared two 401s (no signing keys) and used stale binaries, so only results marked above on rebuilt binaries count.
The Rust services are the default in `docker-compose.yml`, `docker-compose.prod.yml` and the `docker-publish` workflow (same image names and tags, so installs upgrade by pulling); `docker-compose.python.yml` brings the Python services back, and earlier tagged Python images stay on Docker Hub. All five big-service images (identity, inventory, terminal, posture, automation) were built and start (they refuse to run without their secrets). The multi-arch publish builds arm64 under QEMU: untested, may be slow. Lead re-runs on the final automation code: identity 1654 checks, a1 236, c1 272, c2 136, b1 59/60, b2 33/33, routes 45/45, 0 failures; later identity/gateway/terminal rounds are agent-run.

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

## Documented differences kept on purpose
`/docs`, `/redoc`, `/openapi.json` for identity, terminal and posture are frozen copies of the Python output (`rust/parity/refresh_docs.sh` regenerates them); change-request parity masks mailed tokens, event hashes and timestamps and compares rows per change request after the loop; posture patching masks the rollout `waiting` field.
