#!/bin/bash
# Gives an existing .env a VAULT_FIELD_SECRET (4.1). Idempotent.
#
#   ops/ensure-vault-field-secret.sh [path/to/.env]     (default: ./.env)
#
# identity-service signs its calls to inventory's vault field API (MFA seeds,
# mail and log-backend secrets under the master key) with this key; without it
# those calls are refused. Only identity- and inventory-service receive it
# (core/libs/secrets/scope.py). install.sh carries the same logic inline.
set -euo pipefail

ENV_FILE="${1:-.env}"
[[ -f "$ENV_FILE" ]] || { echo "[!] $ENV_FILE not found - nothing to do" >&2; exit 0; }
if grep -qE '^VAULT_FIELD_SECRET=.+' "$ENV_FILE"; then
  exit 0
fi
if grep -q '^VAULT_FIELD_SECRET=' "$ENV_FILE"; then
  sed -i.bak "s|^VAULT_FIELD_SECRET=.*|VAULT_FIELD_SECRET=$(openssl rand -hex 32)|" "$ENV_FILE" && rm -f "$ENV_FILE.bak"
else
  printf 'VAULT_FIELD_SECRET=%s\n' "$(openssl rand -hex 32)" >> "$ENV_FILE"
fi
echo "[OK] generated VAULT_FIELD_SECRET in $ENV_FILE"
