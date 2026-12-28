#!/bin/bash
# Gives an .env the per-service Ed25519 keys (4.1) for inventory's credential
# secret route and automation-service's /internal endpoints. Idempotent; install.sh, seyalrunctl and the staging scripts call it.
#
#   ops/ensure-signing-keys.sh [path/to/.env]     (default: ./.env)
#
# For each signer (libs/servicetoken/signed.py SIGNERS): <SVC>_SIGNING_KEY is the private key,
# held only by that service (core/libs/secrets/scope.py); <SVC>_SIGNING_PUB is
# its public half, read by inventory-service. The public half is always derived
# again from the private key, so the two can never drift apart. Values are
# base64 DER on one line (PKCS#8 / SubjectPublicKeyInfo).
set -euo pipefail

ENV_FILE="${1:-.env}"
[[ -f "$ENV_FILE" ]] || { echo "[!] $ENV_FILE not found - nothing to do" >&2; exit 0; }
command -v openssl >/dev/null || { echo "[!] openssl is required" >&2; exit 1; }

b64() { base64 | tr -d '\n'; }
unb64() { base64 -d 2>/dev/null || base64 -D; }

set_var() {  # set_var NAME VALUE
  local tmp
  if grep -q "^$1=" "$ENV_FILE"; then
    tmp=$(mktemp)
    awk -v k="$1" -v v="$2" 'BEGIN{FS=OFS="="} $1==k {print k "=" v; next} {print}' "$ENV_FILE" > "$tmp"
    cat "$tmp" > "$ENV_FILE"; rm -f "$tmp"
  else
    printf '%s=%s\n' "$1" "$2" >> "$ENV_FILE"
  fi
}

for svc in AUTOMATION TERMINAL IDENTITY INVENTORY ZABBIX POSTURE GATEWAY; do
  priv=$(grep -E "^${svc}_SIGNING_KEY=" "$ENV_FILE" | head -1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//' || true)
  if [[ -z "$priv" ]] || ! printf '%s' "$priv" | unb64 | openssl pkey -inform DER -noout 2>/dev/null; then
    priv=$(openssl genpkey -algorithm ed25519 -outform DER | b64)
    set_var "${svc}_SIGNING_KEY" "$priv"
    echo "[OK] generated ${svc}_SIGNING_KEY in $ENV_FILE"
  fi
  pub=$(printf '%s' "$priv" | unb64 | openssl pkey -inform DER -pubout -outform DER | b64)
  cur=$(grep -E "^${svc}_SIGNING_PUB=" "$ENV_FILE" | head -1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//' || true)
  [[ "$cur" == "$pub" ]] || set_var "${svc}_SIGNING_PUB" "$pub"
done
