# [SeyalRun](https://seyalrun.com/)

<img width="2834" height="1630" alt="image" src="https://github.com/user-attachments/assets/68872c8c-c21c-4da1-a950-c42e9ea68190" />

Privileged access management (PAM) and automation for a Linux server fleet,
in one self-hosted platform. Operators reach servers through a recorded,
policy-checked browser terminal. Admins grant time-boxed access, run Ansible
and shell automation, patch hosts in waves and keep servers on policy. Every
action lands in a tamper-evident audit log. It runs on its own, and can sit
inside Zabbix as a frontend module.

## Highlights

**Privileged access**
- Browser SSH terminal with full session recording and playback, plus live
  watch and takeover of running sessions
- Time-boxed host access requests with approval. A superadmin's own request is
  approved on the spot and audited as such
- Per-host authorizations covering the account, credential, SFTP, upload and
  download, each enforced per operation
- Command filters that block a command or ask the operator to confirm it
- Zones and gateway hops for hosts behind jump servers
- Host groups and `key=value` tags, with tag-based access

**Credential vault**
- Passwords and SSH keys encrypted with AES-256-GCM. The master key comes from
  one of three providers: environment, sealed, or HashiCorp Vault Transit
- Account push, secret rotation, disable and remove as built-in jobs
- Secrets are never returned by the API, and they're masked in job output

**Automation**
- Job templates for Ansible playbooks and shell scripts, with surveys,
  parameter allowlists, dry runs (`--check`/`--diff`) and approval gates
- Schedules, multi-step chains and re-runs
- Zabbix trigger bindings and signed webhooks to start runs from events

**Compliance and patching**
- Vulnerability findings per host from signed feeds, and security-update counts
- Patch rollouts in waves inside maintenance windows, with pre- and
  post-checks, mirrors and package proxies
- Server policy for local accounts, sudoers and sshd, with drift reports and
  optional fixing
- Change requests with approval by mail
- **New in 4.3:** compliance. CIS Level 1 and 2 scans that SeyalRun runs itself, and what
  they say about PCI DSS, ISO 27001 and SOC 2, with owners, exceptions and snapshots

**Platform**
- AI agents and MCP: an MCP server whose tools act with a scoped personal
  token, so an agent never gets more than the person who issued it
- Modules to switch whole areas off, and a Zabbix frontend module that embeds
  SeyalRun in the Zabbix UI
- Agentless self-monitoring with ready-made Zabbix 7.0 and 8.0 templates
- Every backend service rewritten in Rust (since 4.2) and
  shipped as a small distroless image. Behaviour is checked against the
  previous implementation by parity suites

## Security features

- **One way in.** Only the edge proxy (nginx, TLS) is published. Every other
  service is internal and accepts a request only with a short-lived service
  token. The gateway signs the caller's identity, bound to the request's
  method and path, and services drop identity headers that aren't signed.
- **Least privilege that holds.** Built-in roles rank superadmin, admin,
  support, user, and custom roles are ranked by what they grant. Nobody can
  grant a role at or above their own, or change the password, email, roles or
  MFA of an account at or above their own. Decisions use the caller's roles
  from the database, never a forwarded header.
- **Host access is checked everywhere.** Terminal sessions, template runs,
  re-runs, chain steps, schedules and person-started triggers all require a
  grant on every target host and on the credential used. Template authors and
  editors are checked too.
- **Automation can't reach the platform.** Executors start from an
  allowlisted environment with no keys or database passwords. Anything that
  would run on the SeyalRun server itself (local connections, `localhost`
  plays, `ansible_*` connection variables) is reserved for superadmins.
- **Strong sign-in.** TOTP MFA with replay protection and a failure lockout;
  per-user and per-IP login lockout with admin unlock; login ACLs by IP;
  optional single session.
- **Scoped API tokens.** Personal access tokens carry per-domain scopes,
  expire after at most 90 days by default (`PAT_MAX_LIFETIME_DAYS`), and pass
  the same IP and ACL checks as a login. They can never read secrets or
  administer access.
- **Separation of duties.** Job and change-request approvals can't be given
  by the requester, and only an admin can change a template's approval settings.
- **Tamper-evident audit.** The audit log is a SHA-256 hash chain, and the
  database refuses UPDATE and DELETE on it. The UI verifies the chain when
  you open it.
- **Hardened runtime.** Images run as non-root with no Linux capabilities.
  Redis requires a password, rate limits are keyed on the real client IP,
  SMTP certificates are verified and logs redact secrets. CI scans every change
  with Semgrep and Trivy.

## Installation

### Docker (recommended)

You need Linux (amd64 or arm64). If Docker or the Compose plugin is missing, the
installer adds it from your distribution's packages. Run it as root, or as a
user with sudo who can use Docker (in the `docker` group). If the installer has
just installed Docker for a non-root user, it stops and asks you to join that
group: run `sudo usermod -aG docker $USER`, log out and back in, and run the
same command again.

The installer pulls prebuilt images from Docker Hub
(`docker.io/karthickdk02/seyalrun-*`), so no build is needed:

```sh
curl -fsSL https://raw.githubusercontent.com/karthick-dkk/SeyalRun/main/install.sh | bash
```

It installs into `/opt/seyalrun` (set `SEYALRUN_DIR` to change that), generates a `.env` with random secrets and a
self-signed TLS certificate, and starts Postgres. It then runs every migration,
creates the first administrator and starts the stack. The first run takes a
few minutes for image pulls. It's safe to re-run: an existing `.env`,
certificate and database are kept.

When it finishes, open `https://<host>:8443/` and sign in with the username
and password the installer prints.

**Pin the version for anything you care about.** The default `latest`
follows the newest stable release:

```sh
curl -fsSL https://raw.githubusercontent.com/karthick-dkk/SeyalRun/main/install.sh | SEYALRUN_VERSION=4.3.1 bash
```

Current stable release: **v4.3.1**.
Images are published for `linux/amd64` and `linux/arm64`.

### Your own database

Set `SEYALRUN_DB_HOST` (plus user and password) and the installer uses your
PostgreSQL instead of starting one. It creates the databases and
imports the schema there. See [Installer options](#installer-options) below.

### Bare metal (.deb / .rpm)

The packages install every service as a systemd unit behind the
distribution's nginx. You provide PostgreSQL (or MySQL) and Redis.
The packages run the Python services; the Rust ones are in the Docker images, which
need PostgreSQL.

```sh
sudo apt install ./seyalrun_4.3.1_amd64.deb      # Debian / Ubuntu
sudo dnf install ./seyalrun-4.3.1-1.x86_64.rpm   # RHEL / Rocky / AlmaLinux
sudo seyalrunctl setup
```

See [docs/BAREMETAL.md](docs/BAREMETAL.md) for requirements, unattended setup
and upgrades.

### Upgrade

Back up first: run `seyalrunctl backup` (from 4.2.1 on; before that, dump the five
databases yourself) and keep a copy of `.env` somewhere else. Then
re-run the installer in the same directory with the new version:

```sh
curl -fsSL https://raw.githubusercontent.com/karthick-dkk/SeyalRun/main/install.sh |
  SEYALRUN_DIR=/opt/seyalrun SEYALRUN_VERSION=4.3.1 bash
```

Upgrading to 4.3 deletes a stored Ansible Galaxy API key for good: nothing used it, and the field is gone.

An existing `.env` means upgrade. The installer:
- fetches the new release's compose files, keeping each old one as `<file>.prev`;
- keeps your `.env`, TLS certificate and data;
- creates any database the new release adds;
- runs every migration and restarts the stack.

Accounts and passwords stay as they are. `seyalrunctl update` only pulls new
images for the same compose files, so use the installer for a release that adds
services.

### From source

For development, or to change the code, follow [Quickstart](#quickstart)
below, which builds the images from this checkout.

<img width="2842" height="1622" alt="SeyalRun screenshot" src="https://github.com/user-attachments/assets/1ca5e5cf-fad5-4964-8224-0ac56c62bff8" />

## Repository layout

SeyalRun is a standalone SSH PAM + Automation platform. Integrations with other
systems are optional modules, not part of the product's core.

```
core/         the platform — libs, services, schema, tests, monitoring
modules/      optional integrations
  zabbix/     Zabbix frontend module (embeds SeyalRun's UI inside Zabbix)
  jumpserver-legacy/   quarantined; NOT wired into the stack. See its MIGRATION.md
ops/          deploy, backup, rotation and verification scripts
security/     scanning rules enforced by CI
```

`core/` runs on its own with no module enabled. Extensibility goes through
`core/libs/pluginbase`: each axis is a small ABC, and implementations are
discovered from `app/plugins/<axis>/` at startup — so a deployment that does not
use an integration never even imports its code.

## Documentation

Full documentation is at [seyalrun.com](https://seyalrun.com/), and topic guides are in [docs/](docs/).

## Installer options

Every choice has a default and can be overridden by exporting a variable
before running the installer:

| Variable | Default | Purpose |
|---|---|---|
| `SEYALRUN_DIR` | `/opt/seyalrun` | Where to install |
| `SEYALRUN_HOST` | auto-detected | Hostname/IP for the TLS cert + `FRONTEND_ORIGIN` |
| `SEYALRUN_VERSION` | `latest` | Image tag to install. Pin it for anything you need to be reproducible |
| `FRAME_ANCESTORS` | *(none)* | Set to your Zabbix origin to allow iframe embedding |
| `SEYALRUN_DB_ENGINE` | `postgres` | `postgres` only since 4.2; the installer stops on `mysql` without changing anything |
| `SEYALRUN_DB_HOST` | *(unset — uses Dockerized DB)* | Point at an **existing** PostgreSQL instead — see below |

**Using your own (local/bare-metal) database instead of the Dockerized
one** — set `SEYALRUN_DB_HOST` (plus user/password); the installer creates
the five required databases (`seyalrun_identity`, `seyalrun_inventory`,
`seyalrun_terminal`, `seyalrun_automation`, `seyalrun_posture`) and imports the schema on your
instance instead of starting a database container:

```sh
curl -fsSL https://raw.githubusercontent.com/karthick-dkk/SeyalRun/main/install.sh |
  SEYALRUN_DB_HOST=192.168.64.8 \
  SEYALRUN_DB_USER=seyalrun \
  SEYALRUN_DB_PASSWORD='<your-db-password>' \
  SEYALRUN_DB_ENGINE=postgres \
  bash
```

`SEYALRUN_DB_USER` must be able to create databases on that instance.
`SEYALRUN_DB_PORT` defaults to `5432`;
`SEYALRUN_DB_SSLMODE` defaults to `require`.

Building from source instead (for development, or to modify the code) —
see [Quickstart](#quickstart) below, which uses `docker compose ... --build`
against this checkout. The same local-DB setup (`ops/init-db.sh`) is shared
by both paths.

## Architecture notes

- **edge-proxy** is the *only* service published to the host (HTTP redirect
  on `EDGE_HTTP_PORT`, TLS on `EDGE_HTTPS_PORT`).
- **Every other service** is internal-only. Every call from api-gateway carries a short-lived `X-Service-Token` (HS256,
  `SERVICE_JWT_SECRET`) that they verify before doing any work.
- **redis** holds sessions, elevation flags, rate limits and lockout counters, and
  requires a password (`REDIS_PASSWORD`, generated by `install.sh`).
- **Self-monitoring is agentless**: Zabbix polls one aggregate HTTP endpoint
  (`/webhook/zabbix/monitor`, served by zabbix-integration-service through
  edge-proxy) that fans out to every service's `/health` and `/metrics` —
  no sidecar container and no Docker-socket exposure.

## Quickstart

1. **Configure `.env`**

   ```sh
   cp .env.example .env
   chmod 600 .env
   ```

   Fill in every blank value — see comments in `.env.example`. Generate
   secrets with e.g. `openssl rand -hex 32` (`JWT_SECRET`,
   `SERVICE_JWT_SECRET`, `API_TOKEN_PEPPER`, `ZA_VAULT_PASSWORD`,
   `ZABBIX_WEBHOOK_HMAC_SECRET`) and `openssl rand -hex 16` for
   `ZA_VAULT_SALT`. Set `TLS_CERT_PATH`/`TLS_KEY_PATH` to a cert/key pair
   (self-signed is fine for staging).

2. **Database** — choose one:

   - **Existing PostgreSQL (recommended)**: set `DB_ENGINE`,
     `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_SSLMODE` to point
     at your existing instance, then:

     ```sh
     ops/init-db.sh
     ```

     This creates all five databases (`seyalrun_identity`,
     `seyalrun_inventory`, `seyalrun_terminal`, `seyalrun_automation`,
     `seyalrun_posture`) and
     imports `core/schema/<engine>/schema.sql` into identity/inventory
     (idempotent, safe to re-run) — `terminal`/`automation` have no static
     schema, their tables come entirely from step 4's Alembic migrations.

   - **Dockerized PostgreSQL** (no existing server available): set
     `DB_HOST=postgres`, then bring up the matching overlay
     profile — its `docker-entrypoint-initdb.d` scripts create all five
     databases automatically:

     ```sh
     docker compose -f docker-compose.yml -f docker-compose.db.yml --profile postgres-db up -d postgres
     # then run ops/init-db.sh against DB_HOST=postgres to import the schema
     ```

3. **Build and start the stack**

   ```sh
   docker compose up -d --build
   # (Dockerized DB): add -f docker-compose.db.yml --profile postgres-db
   ```

4. **Run Alembic migrations** for every service (idempotent, safe to re-run
   — `ops/init-db.sh` only creates the databases and imports the identity/
   inventory schema; every service's tables come from its own migrations):

   The service images are Rust binaries with no Python, so migrations run
   from the one-shot `migrate` image (`core/services/migrate`), which holds
   every service's migrations. It sits behind a compose profile, so `up`
   neither builds nor starts it:

   ```sh
   docker compose build migrate      # rebuild after pulling new migrations
   for svc in identity-service inventory-service terminal-service automation-service \
              recording-service zabbix-integration-service metrics-service posture-service; do
     docker compose run --rm --no-deps -T migrate "$svc"
   done
   ```

5. **Seed the superadmin user**:

   ```sh
   docker compose run --rm --no-deps --entrypoint /identity-service identity-service --seed
   ```

   If `SEED_ADMIN_PASSWORD` is unset in `.env`, a random password is
   generated and printed **once** — save it immediately.

6. Open `https://<host>:${EDGE_HTTPS_PORT:-8443}/` and log in.

## Verifying a deployment

Two checks.

```sh
ops/verify-staging.sh <host>          # edge, health, port exposure, container health and
                                      # privileges, Redis auth, every service at Alembic head
ops/rebaseline-identity-db.sh --check # runs the real verify_chain() over the audit log (read-only)
```

With `SEYALRUN_ADMIN_PASSWORD` set, `verify-staging.sh` also logs in and runs
API checks plus `ops/e2e-staging.py` (separation of duties on job approval,
audit attribution, MCP). These create test objects and delete them afterwards;
`VERIFY_E2E=0` skips the end-to-end part. `REMOTE_DIR` (default
`/opt/seyalrun-v2`) and `SSH_USER` pick where and as whom it looks on the host.

The second one matters more than it looks. The audit log is a SHA-256 hash
chain: each row stores `seq`, `prev_hash` and `entry_hash`, so editing or
deleting any historical row breaks every hash after it, and the database
rejects UPDATE and DELETE on the table outright. Audit Logs in the UI verifies
the chain on load and says so.

**Do not present an audit log as evidence until `verify_chain()` has actually
returned `ok`.** Counting rows, or counting rows that have a hash, is not a
verification — see R-9 in [docs/compliance/risk-register.md](docs/compliance/risk-register.md)
for what that mistake cost here. A chain of zero rows also passes vacuously;
generate real activity first.

Deployments carrying rows written before v2.0.0's audit fix cannot verify and
must be re-baselined (same script, without `--check`) before their log is used
as evidence.

## AI agents & MCP

SeyalRun is consumable by AI agents and MCP clients, under the *same* permission
and audit boundary as a human operator.

- **Fine-grained API tokens.** A Personal Access Token (Admin → Security) carries
  per-domain scopes — `inventory:read`, `automation:run`, `sessions:open`,
  `notifications:ack`, etc. The api-gateway enforces `scopes ∩ role ∩ authorization`
  on every request, so a token can only ever do a subset of what the human who issued
  it can. `credentials:*` and `admin:*` are never grantable, and a token must be
  issued with at least one scope — a token can never read a secret or administer
  access. Tokens issued before 2.0.2 with the coarse `read`/`write` scopes still
  work but are flagged *legacy — reissue*; new ones cannot be created.

- **MCP server.** The `mcp-server` service exposes SeyalRun as Model Context Protocol
  tools + resources over `POST /mcp` (streamable-HTTP). An agent authenticates with its
  scoped PAT; every tool/resource forwards that token to the api-gateway, so there is
  one security path and every agent action lands in the tamper-evident audit chain.
  Tools cover reads (hosts, zones, automation, audit, metrics, notifications), the
  agent's own capabilities (`whoami`), and pre-approved actions (`run_automation`,
  `create_host`, `ack_notification`). Interactive shell is intentionally **not** an
  agent tool — the safe "act on a host" primitive is an allowlisted, recorded playbook.

  → **[core/services/mcp-server/README.md](core/services/mcp-server/README.md)** for the
  endpoint, scopes, tool/resource catalog, and examples.

- **Delegated identity (optional).** With `jumpserver_api_url` set, a deployment that
  fronts JumpServer can accept its users via `/auth/jumpserver-login`, and Zabbix users
  via the existing SSO — both auto-provisioned onto SeyalRun's RBAC roles.

## Compliance posture

**Your servers.** Compliance → Frameworks shows CIS Level 1 and Level 2 results from OpenSCAP
scans, and what they say about PCI DSS, ISO 27001 and SOC 2. See [docs/COMPLIANCE.md](docs/COMPLIANCE.md).

**SeyalRun itself.** `docs/compliance/` ships with the code, because evidence is only credible
versioned alongside what it describes:

- [control-mapping.md](docs/compliance/control-mapping.md) — controls to the
  code that implements them, with commands an assessor can run
- [risk-register.md](docs/compliance/risk-register.md) — open and closed gaps,
  each with the code that causes it. Accepted, documented risk is defensible;
  the same risk found undocumented is a finding about the process
- [staging-validation.md](docs/compliance/staging-validation.md) — controls
  exercised against a running stack, not just unit tests

`sftp`/`upload`/`download` grants on an authorization are enforced per
operation by terminal-service (R-11, closed), each audited with a result.

## `.env` reference

Every variable is documented in [.env.example](.env.example). Highlights:

| Variable | Purpose |
|---|---|
| `DB_ENGINE`, `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_SSLMODE` | Single engine for both `seyalrun_identity` and `seyalrun_inventory` |
| `JWT_SECRET` | Client session JWT (identity-service issues, api-gateway verifies) |
| `SERVICE_JWT_SECRET` | Service-to-service `X-Service-Token` (api-gateway -> identity/inventory) |
| `REDIS_PASSWORD` / `REDIS_URL` | Bundled Redis password (required — compose will not start without it) and the URL services use. An upgraded install gets one from `ops/ensure-redis-password.sh` |
| `API_TOKEN_PEPPER` | Extra pepper hashed into Personal Access Tokens |
| `ZA_VAULT_PASSWORD` / `ZA_VAULT_SALT` | AES-256-GCM credential encryption key material (scrypt-derived) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | edge-proxy TLS cert/key (host paths, bind-mounted) |
| `FRONTEND_ORIGIN` | CORS allow-origin for api-gateway — must match the URL you browse to |
| `SEED_ADMIN_USERNAME` / `SEED_ADMIN_PASSWORD` | Initial superadmin (leave password blank to auto-generate) |
| `SEYALRUN_VERSION` | Image tag to run, and the version shown in the UI sidebar. Pin it; `latest` moves with each stable release |
| `ZABBIX_MODULE_SECRET` | Optional — only if using [modules/zabbix/seyalrun/](modules/zabbix/README.md); HMAC-signs the module's SSO handshake |

No secret has a default value — services fail fast at startup if a required
var is missing. `.env` is git-ignored; never commit real values or hardcode
them in source (`core/libs/securelog` redacts `password`/`secret`/`token`/`vault`/
`authorization` fields from all structured logs regardless).

## Self-monitoring (Zabbix)

Every Phase-1 service exposes `GET /health` and `GET /metrics` — both JSON.
`/metrics` is a flat `core/libs/obsmetrics` snapshot (`requests_total`,
`errors_total`, `uptime_seconds`, plus optional service extras) built for
Zabbix HTTP polling + JSONPath preprocessing. Monitoring is agentless: zabbix-integration-service
serves `GET /webhook/zabbix/monitor` (through edge-proxy, authenticated by
the `X-Monitor-Token` header carrying `ZABBIX_WEBHOOK_HMAC_SECRET`), which
concurrently aggregates every service's health + metrics into one JSON
payload. The template polls it with a single HTTP-agent master item; all
discovery and per-service items are dependent JSONPath slices of that
payload — one HTTP request per interval, regardless of service count.

**Import steps:**

1. In Zabbix, import the template matching your server version:
   - Zabbix 7.0: `core/monitoring/zabbix-templates/7.0/seyalrun-platform.yaml`
   - Zabbix 8.0: `core/monitoring/zabbix-templates/8.0/seyalrun-platform.yaml`
2. Create (or pick) a host for the SeyalRun stack and link the imported
   **SeyalRun Platform** template (no agent interface needed).
3. Set the template macros on that host:
   - `{$SEYALRUN.MONITOR.URL}` = `https://<edge-host>:<EDGE_HTTPS_PORT>/webhook/zabbix/monitor`
   - `{$SEYALRUN.MONITOR.TOKEN}` = the stack's `ZABBIX_WEBHOOK_HMAC_SECRET`
     (secret-text macro)
4. Within a minute the master item polls the endpoint; discovery then
   populates health, request-rate, error-rate, and uptime items for every
   service. Error-log tailing (an agent-only capability) was retired with
   the sidecar — 5xx rates from `/metrics` cover the alerting need.

## SeyalRun inside Zabbix (frontend module)

Separately from monitoring, `modules/zabbix/seyalrun/` is a Zabbix **frontend
module** that embeds SeyalRun directly into the Zabbix UI: a SeyalRun menu
right after Monitoring (Dashboard, Assets, SSH Hosts, Sessions, Jobs,
Automation, Trigger Bindings), a permission-aware SSH-Hosts page with a
one-click terminal icon on hosts you can write to, and a SeyalRun Settings
page under Administration. See **[modules/zabbix/README.md](modules/zabbix/README.md)**
for install steps, the `ZABBIX_MODULE_SECRET` trust setup, and troubleshooting.

