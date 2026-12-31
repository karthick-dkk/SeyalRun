# Bare-metal install (.deb / .rpm)

SeyalRun without Docker: one package that installs every SeyalRun service as a
systemd unit behind the distribution's nginx. The package brings its own Python
runtime, so the system's Python version does not matter.

| | |
|---|---|
| Packages | `seyalrun_<version>_<arch>.deb`, `seyalrun-<version>-1.<arch>.rpm` (amd64/x86_64 and arm64/aarch64) |
| Size | about 350 MB each |
| Tested on | Ubuntu 24.04, Debian 12, Rocky Linux 9, AlmaLinux 8 (in containers running systemd) |
| Also expected to work | Ubuntu 22.04, RHEL 8/9, AlmaLinux 9 (same package, not part of the test run) |
| Needs | systemd, nginx (installed as a dependency), about 1 GB of disk. The ten services used about 0.9 GB of memory when idle in testing; allow 2 GB or more |
| Not included | PostgreSQL (or MySQL) and Redis: you provide them |

## Before you start

1. A PostgreSQL 13+ (or MySQL 8+) server SeyalRun can reach, with a user for it.
   Either let that user create databases (`ALTER ROLE seyalrun CREATEDB`), or
   create these yourself, owned by that user: `seyalrun_identity`,
   `seyalrun_inventory`, `seyalrun_terminal`, `seyalrun_automation`,
   `seyalrun_posture`.
2. A Redis 6+ server with a password.
3. On RHEL-family systems, `sshpass` (used for password logins by automation
   jobs) is in EPEL; the package only recommends it.

## Install

```
# Debian / Ubuntu
sudo apt install ./seyalrun_4.2.1_amd64.deb

# RHEL / Rocky / AlmaLinux
sudo dnf install ./seyalrun-4.2.1-1.x86_64.rpm

sudo seyalrunctl setup
```

`seyalrunctl setup` asks for the name users will open in the browser, the HTTPS
and HTTP ports, and the database and Redis connection details. It then:

- writes `/etc/seyalrun/seyalrun.env` with freshly generated secrets;
- checks the database and Redis, and creates missing databases;
- applies migrations and creates the first administrator;
- creates a self-signed certificate if you have not supplied one;
- writes `/etc/nginx/conf.d/seyalrun.conf`, checks it with `nginx -t`, and
  reloads nginx (if nginx rejects it, the previous state is restored);
- enables and starts the services.

Sign in as `Admin` / `seyalrun`; the first sign-in forces a new password.

Without a terminal (automation), give the answers as environment variables:

```
sudo env SEYALRUN_HOST=seyalrun.example.com DB_HOST=db.internal DB_USER=seyalrun \
  DB_PASSWORD='...' DB_SSLMODE=require REDIS_URL='redis://:password@redis.internal:6379/0' \
  seyalrunctl setup
```

`setup` can be run again at any time to change the connection settings. It never
replaces existing secrets.

## Back up and restore

```
sudo seyalrunctl backup [DIR]            # default /var/backups/seyalrun
sudo seyalrunctl restore DIR             # checks a backup, changes nothing
sudo seyalrunctl restore DIR --yes       # puts it back
```

Both need the database's client tools (`postgresql-client`, at least as new as the
server). A backup holds all five databases but not `/etc/seyalrun/seyalrun.env`,
which has the vault key: keep a copy of that file somewhere else, or the stored
passwords in the backup cannot be opened. On PostgreSQL the replaced databases are
kept as `<name>_before_<time>` until you drop them.

## Where things are

| Path | What |
|---|---|
| `/opt/seyalrun` | Program files (read-only): Python runtime, services, dependencies |
| `/usr/share/seyalrun/frontend` | The web UI, served by nginx |
| `/etc/seyalrun/seyalrun.env` | All settings and secrets, including the vault key (`root:root`, 0600; systemd reads it and gives each service only its own secrets) |
| `/etc/seyalrun/tls/` | Certificate and key nginx serves |
| `/var/log/seyalrun/` | Service logs (JSON lines); also in the journal |
| `/var/lib/seyalrun/` | Data the services keep on disk (posture feeds and uploads) |
| `/etc/nginx/conf.d/seyalrun.conf` | Generated; change settings and run `seyalrunctl nginx` instead of editing |

To use your own certificate, replace `cert.pem` and `key.pem` in
`/etc/seyalrun/tls/` (or point `TLS_CERT_PATH` / `TLS_KEY_PATH` elsewhere) and
run `sudo seyalrunctl nginx`.

## Operating it

```
seyalrunctl status                  # every service, and the vault state
seyalrunctl restart [service]
seyalrunctl logs [service]          # follows the journal
seyalrunctl migrate
seyalrunctl nginx                   # re-render the nginx config from the settings
seyalrunctl unseal                  # sealed vault: after every restart
seyalrunctl vault status|init|seal|rewrap|forget
```

Services are `seyalrun-<name>.service`, grouped under `seyalrun.target`. They
listen on 127.0.0.1 only; nginx is the only part reachable from the network.

The vault works as described in [VAULT.md](VAULT.md). Read `seyalrunctl` there as
this one; settings go in `/etc/seyalrun/seyalrun.env`, followed by
`seyalrunctl restart`.

## Upgrade and removal

Install the newer package the same way. If SeyalRun is already configured, the
package applies migrations and restarts the services by itself. With a sealed
vault, run `seyalrunctl unseal` afterwards. Back up the databases and
`/etc/seyalrun` first.

Removing the package stops the services and removes its nginx configuration. It
**keeps** `/etc/seyalrun`, `/var/lib/seyalrun` and `/var/log/seyalrun`, on purge
too: deleting the vault key would make every stored password unreadable.

## Security notes

- Each service runs without privileges, with a read-only view of the system
  apart from its log and data directories.
- The service that holds the vault key (`inventory-service`) runs as its own
  user, `seyalrun-vault`. The other services run as `seyalrun` and cannot read
  its memory or the token that authorises `seyalrunctl unseal`.
- Unlike the container install, every service shares this machine's loopback
  interface. Do not run untrusted software on the same host.
- Playbooks and scripts started by `automation-service` get a small fixed environment
  (`PATH`, `HOME`, locale, `TMPDIR`, `PYTHONPATH`, CA bundle paths) and none of the
  service's settings or secrets. If a controller-side task needs another variable (a
  proxy, say), name it in `AUTOMATION_EXEC_ENV_PASSTHROUGH` (comma separated) in the
  service's environment; names that look like secrets are ignored there. The service
  also marks itself non-dumpable so such a process cannot read its environment through
  `/proc`. This covers `automation-service` only: a template that runs on this machine
  still runs as `seyalrun`, the user of the other services, which is why only a
  superadmin may save one.
- SELinux: `setup` turns on `httpd_can_network_connect` so that nginx may reach
  the local services. This path was not exercised by the automated tests, which
  run in containers where SELinux is off; check it on your first RHEL install.
- The firewall is not changed. Open the HTTPS port (and the HTTP port if you want
  the redirect).
- If the distribution's default nginx site also listens on port 80, requests to
  the bare IP address on port 80 reach that site rather than SeyalRun's redirect.
  Remove the default site if you want the redirect for every name.

## Building the packages

```
packaging/build.sh 4.2.1            # needs Docker; output in dist/
packaging/test-install.sh           # installs them on four distributions
```

A build produces packages for the architecture of the machine it runs on.
