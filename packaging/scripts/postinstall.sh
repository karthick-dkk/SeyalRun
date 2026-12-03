#!/bin/sh
set -e
# Config and keys: root writes, the services read. Logs and data: the services
# write, through the shared group (setgid so files keep the group).
install -d -m 0750 -o root -g seyalrun /etc/seyalrun /etc/seyalrun/tls
#
# Only these top-level directories are touched here, and their parents (/etc,
# /var/log, /var/lib) are root-owned. Root must never create, chown or chmod
# anything INSIDE a directory a service account can write to: that account could
# put a symlink there first and have root re-own whatever it points at. The
# services create their own subdirectories (see the units' ExecStartPre).
#   /var/log/seyalrun  both accounts write logs; the vault service ships them
#   /var/lib/seyalrun  the `seyalrun` account only; the vault account has no use for it
install -d -m 2770 -o seyalrun -g seyalrun /var/log/seyalrun
install -d -m 0750 -o seyalrun -g seyalrun /var/lib/seyalrun

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi

if [ -f /etc/seyalrun/seyalrun.env ]; then
  # An upgrade of a configured install: apply migrations and restart. A failure
  # here must not leave the package half-installed, so it is reported, not fatal.
  echo "SeyalRun: upgrading the configured install (migrations, restart)..."
  /usr/bin/seyalrunctl upgrade || echo "SeyalRun: upgrade step failed. Fix the cause, then run: seyalrunctl upgrade" >&2
else
  cat <<'MSG'

  SeyalRun is installed but not configured. You need a PostgreSQL (or MySQL)
  server and a Redis server it can reach. Then run, as root:

      seyalrunctl setup

MSG
fi
