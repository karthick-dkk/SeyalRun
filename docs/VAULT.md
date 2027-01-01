# The vault master key

SeyalRun encrypts every stored secret: host credentials, credential history and
templates, MFA (TOTP) seeds, the mail password and Graph client secret, and the
log backend's Elasticsearch and S3 secrets. Each secret has its own data key, and
a **key provider** wraps those data keys. `KMS_PROVIDER` in `.env` picks the
provider.

| Provider | Where the master key is | After a restart |
|---|---|---|
| `env` (default) | `ZA_VAULT_PASSWORD` / `ZA_VAULT_SALT` in `.env` | Nothing to do |
| `sealed` | Nowhere. It is split into recovery shares that people hold | `seyalrunctl unseal` |
| `vault_transit` | In your HashiCorp Vault (Transit engine) | Nothing to do, if Vault is reachable |

A `KMS_PROVIDER` value that is not a provider stops `inventory-service` from
starting. It never falls back to `env`.

## Which one to choose

With `env`, anyone who copies the server's disk or its backups has the database
and the key together, and can read every password.

With `sealed`, the disk holds no key. The price is real and you should accept it
knowingly:

- After every restart of `inventory-service` (a reboot, an update, a crash) the
  vault is sealed. **Nobody can sign in** until it is unsealed, because the MFA
  seeds are inside it. Sessions, rotations and log shipping to Elasticsearch/S3
  wait as well.
- Unsealing needs people. If fewer share holders than the threshold can be
  reached, the system stays down.
- If the shares are lost, every stored secret is lost. Nobody can recover them.
- A person with root on the server while the vault is unsealed can still read
  secrets from memory. No software vault prevents that.

With `vault_transit`, the key lives in a HashiCorp Vault you already run.
SeyalRun restarts without anyone entering shares, and Vault's audit log records
every use of the key. In exchange, Vault is needed for every stored secret: when
it is down, sign-in with MFA, sessions and rotations wait, and SeyalRun answers
"Key service is unreachable".

## Vault Transit: setup

In Vault (once):

```
vault secrets enable transit
vault write -f transit/keys/seyalrun
vault policy write seyalrun - <<'POLICY'
path "transit/encrypt/seyalrun" { capabilities = ["update"] }
path "transit/decrypt/seyalrun" { capabilities = ["update"] }
POLICY
vault auth enable approle
vault write auth/approle/role/seyalrun token_policies=seyalrun token_ttl=1h token_max_ttl=4h
vault read  auth/approle/role/seyalrun/role-id
vault write -f auth/approle/role/seyalrun/secret-id
```

In SeyalRun's `.env`: `KMS_PROVIDER=vault_transit`, `VAULT_ADDR`, `VAULT_ROLE_ID`
and `VAULT_SECRET_ID` (and `VAULT_CACERT` if Vault uses a private CA). Then
restart and move the existing secrets as described under "Moving an existing
install", using `vault_transit` in place of `sealed`; there is no init or unseal
step.

- Give the policy **only** encrypt and decrypt on that one key. SeyalRun needs
  nothing else.
- With AppRole, an expired token is replaced automatically. A static
  `VAULT_TOKEN` works too, but when it expires SeyalRun reports the key service
  as denied until you replace it and restart.
- Missing settings stop `inventory-service` from starting, with the reason. A
  Vault that is merely down does not: the service starts and reports
  `"vault": "unavailable"` on `/health` until Vault answers.
- **Never delete or disable the Transit key**, and take care when restoring
  Vault from a backup older than the key: without that key every stored secret
  is lost. Rotating the key in Vault is safe (old versions stay readable).
- Unwrapped data keys are reused from memory for `VAULT_TRANSIT_CACHE_SECONDS`
  (default 60). Revoking SeyalRun's access in Vault therefore takes up to that
  long to take effect; set it to 0 to ask Vault every time.
- `.env` now holds the AppRole secret. It opens nothing by itself, but together
  with network access to Vault it can unwrap keys, so protect it as before.

## Sealed vault: first use

On a fresh install, answer `y` to "Use a sealed vault?" (or set
`SEYALRUN_VAULT=sealed`). At the end of the install:

```
seyalrunctl vault init --shares=5 --threshold=3
```

This prints the recovery shares **once**, then asks for a threshold's worth of
them to open the vault. That proves they were written down correctly while the
vault is still empty. Give each share to a different person. Do not store them
together, and do not store them on this server.

## Unsealing

```
seyalrunctl unseal          # prompts for shares, input hidden
seyalrunctl vault status    # exit status 0 = open, 3 = sealed
```

- This works only on the server itself. There is no unseal in the web UI or API.
- Shares are typed at a prompt or piped on stdin, one per line. Never pass one as
  a command argument.
- Share holders do not need to be present together. Shares already entered are
  kept for 15 minutes.
- A mistyped share is refused immediately. A complete set that belongs to a
  different vault is refused with "These shares do not open this vault", and
  the shares entered so far are discarded.
- `seyalrunctl vault seal` closes the vault at once.

Monitor `GET /health` on `inventory-service`: `"vault": "sealed"` means action is
needed.

## Moving an existing install to a sealed vault

1. Back up the identity and inventory databases, and keep a copy of `.env`.
2. Set `KMS_PROVIDER=sealed` in `.env`, then `seyalrunctl restart`.
3. `seyalrunctl vault init` and enter the shares it asks for. Existing secrets
   still open at this point: every stored secret records which provider wrapped
   it.
4. `seyalrunctl vault rewrap --dry-run`, then
   `seyalrunctl vault rewrap --confirm-backup`.
5. Wait for `[OK] every stored secret is under 'sealed' and was read back.`
   Anything else means it is not finished. Keep the backup and run it again; it
   continues where it stopped.

After step 5 the key in `.env` opens nothing. **SeyalRun 3.0 cannot read these
secrets**, so going back to 3.0 means moving back to `env` first (below) or
restoring the backup from step 1.

## Moving back to `env`

1. Back up both databases.
2. Set `KMS_PROVIDER=env`, restart, and `seyalrunctl unseal` (the sealed vault
   must be open to hand its secrets over).
3. `seyalrunctl vault rewrap --confirm-backup` and wait for `[OK]`.
4. Optional: `seyalrunctl vault forget` retires the sealed key so that a new one
   can be made later. It refuses while any secret is still under it.

## What is stored where

- `za_vault_meta` (inventory database): a key check value and the share counts.
  It identifies the right key and reveals nothing about it.
- The master key: only in the memory of `inventory-service`, and only while
  unsealed.
- `identity-service` never holds the master key. It asks `inventory-service` to
  seal and open its secrets.
  Those secrets are in their own key domain: the request that opens an MFA seed
  cannot open a host credential.
- The unseal, seal and re-wrap controls answer only a caller on the container's
  own loopback interface that also presents a token kept in a private file
  inside the container. `seyalrunctl` does this for you.
- The seal and open requests carry a second token, signed with
  `VAULT_FIELD_SECRET`. Only `identity-service` and `inventory-service` receive
  that key (4.1). Every service holds `SERVICE_JWT_SECRET`, so a service token
  alone could claim to be `identity-service`. If the key is missing, the
  requests are refused. `install.sh`, `ops/ensure-vault-field-secret.sh` and
  `seyalrunctl setup|upgrade` generate it.

## Which service gets which secret

Since 4.1, each secret goes only to the services that use it. The map is in
`core/libs/secrets/scope.py`.

- In Docker, the compose files set every other secret to empty for each
  service. Run `ops/gen-secret-scope.py` after you change the map.
- On bare metal, the systemd units unset them.
- `core/tests/test_secret_scope.py` fails when a new secret is not in the map.

On bare metal, services that run as the same `seyalrun` user can still read
each other's `/proc/<pid>/environ`. There, unsetting the variables keeps
secrets out of the wrong environments, but it does not stop a determined
process.

## Who may fetch a credential

`GET /internal/credentials/{id}/secret` hands a host login to whoever calls it.
Every service holds `SERVICE_JWT_SECRET`, so that service token only proves "some
SeyalRun service". Since 4.1 the route also wants an `X-Caller-Token` signed with
the caller's own Ed25519 key (`core/libs/servicetoken/signed.py`):

| Caller | May | Key it holds |
|---|---|---|
| automation-service | read and write (`GET`, `PUT`) | `AUTOMATION_SIGNING_KEY` |
| terminal-service | read (`GET`) | `TERMINAL_SIGNING_KEY` |
| anyone else | nothing | none |

inventory-service holds only the public halves, `AUTOMATION_SIGNING_PUB` and
`TERMINAL_SIGNING_PUB`. If those are missing the route answers 503 rather than
falling back to the shared secret. A missing or forged caller token gets 403.

`install.sh`, `seyalrunctl setup` / `upgrade` and `ops/ensure-signing-keys.sh`
create the keys. They derive each public half from its private key every time, so
the two cannot drift apart. To replace a key, delete its `*_SIGNING_KEY` line and
run one of them again, then restart the stack.

### Who may start a job

automation-service's `/internal` endpoints start jobs that run with stored
credentials, so they use the same scheme with audience
`automation-service/internal`:

| Endpoint | Callers |
|---|---|
| `POST /internal/job-runs` | inventory (rotation), zabbix-integration (triggers, webhooks) |
| `GET /internal/job-runs/{id}` | posture, zabbix-integration |
| `POST /internal/notifications` | identity, inventory, posture |
| `/internal/posture/*` | posture |

Each of those services holds its own `<NAME>_SIGNING_KEY` (`IDENTITY`,
`INVENTORY`, `ZABBIX`, `POSTURE`), and automation holds the `*_SIGNING_PUB`
halves. The list of signers is `SIGNERS` in `core/libs/servicetoken/signed.py`.

### Who may read the Zabbix API token

identity-service's `GET /internal/settings/integration` returns the Zabbix API
token saved in the UI. Since 4.2.2 it uses the same scheme, audience
`identity-service/read`, and answers only api-gateway, inventory-service and
zabbix-integration-service. Without a valid caller token it answers 403, also
for a signed-in superadmin; with no public key configured, 503.

### Who may act as a user

Services authorize people from `X-User-*` headers (id, role, scopes,
elevation). api-gateway now also sends `X-Gateway-Identity`: those values in a
60-second token signed with `GATEWAY_SIGNING_KEY`, which only the gateway holds.
Every service runs the `GatewayIdentity` middleware
(`core/libs/servicetoken/gateway.py`), outermost, for HTTP and WebSocket:

- inbound `X-User-*`, `X-Elevated-Until` and `X-Kiosk-Host-Id` are always removed;
- they are put back only from a verified gateway token for that service;
- a gateway token that does not verify gets 403; no `GATEWAY_SIGNING_PUB` gets 503.

So a service holding `SERVICE_JWT_SECRET` can no longer call another one with
`X-User-Role: superadmin`: the header is dropped and admin routes refuse it.
Routes that need no user at all are unchanged and still accept the shared
service token alone.

This does not limit which credential automation or terminal can read: each
still reaches every credential, because jobs and sessions need them. The same
`/proc` caveat as above applies on bare metal.

## Rotating the `.env` key

`ops/rotate-vault-key.sh` moves every secret under `ZA_VAULT_PASSWORD` /
`ZA_VAULT_SALT` to a new value of both. That covers:

- credentials, their history and templates
- MFA seeds
- mail secrets
- log-backend keys

It uses the same list of columns as `seyalrunctl vault rewrap`. Secrets under
the sealed vault or Vault Transit do not use this key and are left alone.

An interrupted run can simply be repeated: values that are already under the
new key are skipped.
