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
