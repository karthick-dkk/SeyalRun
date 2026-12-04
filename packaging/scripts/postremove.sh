#!/bin/sh
# /etc/seyalrun (settings, including the vault key), /var/lib/seyalrun and
# /var/log/seyalrun are deliberately left in place, on purge too: deleting the
# vault key would make every stored password unreadable. Remove them by hand.
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
case "${1:-}" in
  remove|purge|0)
    rm -f /etc/nginx/conf.d/seyalrun.conf
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl reload nginx >/dev/null 2>&1 || true
    fi ;;
esac
