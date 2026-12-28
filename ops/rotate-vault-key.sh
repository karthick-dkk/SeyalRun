#!/bin/bash
# Moves every secret under the .env vault key (credentials, their history and
# templates, identity's MFA seeds and mail secrets, the log-backend keys) to a
# new ZA_VAULT_PASSWORD/ZA_VAULT_SALT, decrypting with the OLD key supplied via
# environment variables. Secrets under the sealed vault or Vault Transit are not
# touched (they do not use this key). Safe to run again after an interruption.
#
# Usage:
#   1. Edit .env: set ZA_VAULT_PASSWORD/ZA_VAULT_SALT to their NEW values.
#   2. Run, passing the OLD values being rotated away from:
#        OLD_ZA_VAULT_PASSWORD='...' OLD_ZA_VAULT_SALT='...' ops/rotate-vault-key.sh
#
# Runs `inventory-service rotate-vault-key` in the inventory-service image: the
# image is distroless, so the tool is a subcommand of the service binary (a port
# of ops/rotate_vault_key.py, with the service's own crypto and secret list).

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

: "${OLD_ZA_VAULT_PASSWORD:?Set OLD_ZA_VAULT_PASSWORD to the vault password being rotated away from}"
: "${OLD_ZA_VAULT_SALT:?Set OLD_ZA_VAULT_SALT to the vault salt being rotated away from}"

[[ -f .env ]] || { echo ".env not found — copy .env.example to .env first" >&2; exit 1; }

# The deployment's own compose files and profile (written by the installer and the
# staging bootstrap); without them compose would read ./docker-compose.yml alone
# and try to build the image from source instead of using the one that is running.
COMPOSE_FLAGS=()
if [[ -f .compose-flags ]]; then
  while IFS= read -r flag; do [[ -n "$flag" ]] && COMPOSE_FLAGS+=("$flag"); done < .compose-flags
fi
export INTERNAL_TLS_DIR="${INTERNAL_TLS_DIR:-$(pwd)/tls/internal}"

echo "[*] Moving every .env-key secret to the new ZA_VAULT_PASSWORD/ZA_VAULT_SALT in .env..."
docker compose ${COMPOSE_FLAGS[@]+"${COMPOSE_FLAGS[@]}"} run --rm \
  -e OLD_ZA_VAULT_PASSWORD="$OLD_ZA_VAULT_PASSWORD" \
  -e OLD_ZA_VAULT_SALT="$OLD_ZA_VAULT_SALT" \
  -e DRY_RUN="${DRY_RUN:-}" \
  --entrypoint /inventory-service \
  inventory-service rotate-vault-key

echo "[OK] Done. Restart services so they use the new vault key for new writes:"
echo "    docker compose ${COMPOSE_FLAGS[*]:-} up -d --force-recreate identity-service inventory-service"
