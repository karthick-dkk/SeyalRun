#!/bin/sh
# Accounts the services run as. `seyalrun-vault` runs only the service that holds
# the vault master key, so no other SeyalRun service can read that key from its
# memory; both share the `seyalrun` group for the log directory.
set -e
getent group seyalrun >/dev/null || groupadd --system seyalrun
# No home directory, on purpose. A home that both accounts could write to (the
# shared data directory, as it once was) lets one of them leave Python start-up
# files for the other's interpreter to load, which would undo the separation.
for u in seyalrun seyalrun-vault; do
  if getent passwd "$u" >/dev/null; then
    [ "$(getent passwd "$u" | cut -d: -f6)" = /nonexistent ] || usermod --home /nonexistent "$u" 2>/dev/null || true
  else
    useradd --system --gid seyalrun --home-dir /nonexistent --no-create-home \
      --shell /usr/sbin/nologin --comment "SeyalRun service" "$u"
  fi
done
