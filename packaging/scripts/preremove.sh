#!/bin/sh
# deb passes "remove"/"upgrade"/..., rpm passes the number of versions left (0 on
# removal). Stop the services only on a real removal, not during an upgrade.
set -e
case "${1:-}" in
  remove|purge|0)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl disable --now seyalrun.target >/dev/null 2>&1 || true
      systemctl stop 'seyalrun-*.service' >/dev/null 2>&1 || true
    fi ;;
esac
