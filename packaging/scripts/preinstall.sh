#!/bin/sh
# Accounts the services run as. `seyalrun-vault` runs only the service that holds
# the vault master key, so no other SeyalRun service can read that key from its
# memory; both share the `seyalrun` group for the log directory.
set -e
getent group seyalrun >/dev/null || groupadd --system seyalrun
for u in seyalrun seyalrun-vault; do
  getent passwd "$u" >/dev/null || useradd --system --gid seyalrun --home-dir /var/lib/seyalrun \
    --no-create-home --shell /usr/sbin/nologin --comment "SeyalRun service" "$u"
done
