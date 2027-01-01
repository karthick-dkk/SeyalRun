#!/usr/bin/env bash
# SeyalRun — one-line installer (fresh install or in-place upgrade).
#
#   curl -fsSL https://raw.githubusercontent.com/karthick-dkk/SeyalRun/main/install.sh | bash
#
# Pulls prebuilt images from Docker Hub (docker.io/karthickdk02/seyalrun-*) —
# no source code, no local build. Fully non-interactive: every choice has a
# sane default and can be overridden by exporting a variable before running,
# e.g.:
#
#   curl -fsSL https://raw.githubusercontent.com/karthick-dkk/SeyalRun/main/install.sh |
#     SEYALRUN_HOST=seyalrun.example.com \
#     SEYALRUN_VERSION=4.3.1 \
#     SEYALRUN_HTTP_PORT=8081 SEYALRUN_HTTPS_PORT=8443 \
#     FRAME_ANCESTORS=https://zabbix.example.com \
#     bash
#
# The variables go before `bash`, not before `curl`: bash is what reads them.
# Set the two ports only if 8080/8443 are taken.
#
# Air-gapped host (no Docker Hub / GitHub): stage the compose files and an image
# archive, then:
#   SEYALRUN_IMAGE_ARCHIVE=/tmp/seyalrun-images.tar.gz \
#     bash install.sh
#
# Safe to re-run: an existing .env / TLS cert / database is reused, not
# regenerated or overwritten.

set -euo pipefail

# Deploy files come from the release being installed: a pinned SEYALRUN_VERSION
# reads its tag, so the compose file always matches the images it names.
if [[ -n "${SEYALRUN_VERSION:-}" && "${SEYALRUN_VERSION}" != "latest" ]]; then
  REPO_RAW_BASE="${SEYALRUN_REPO_RAW_BASE:-https://raw.githubusercontent.com/karthick-dkk/SeyalRun/v${SEYALRUN_VERSION}}"
else
  REPO_RAW_BASE="${SEYALRUN_REPO_RAW_BASE:-https://raw.githubusercontent.com/karthick-dkk/SeyalRun/main}"
fi
INSTALL_DIR="${SEYALRUN_DIR:-/opt/seyalrun}"

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
info() { echo -e "${CYAN}[->]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
fail() { echo -e "${RED}[X]${NC} $*"; exit 1; }

echo ""
echo "======================================================"
echo "  SeyalRun — Installer"
echo "======================================================"

# ── Step 0: platform detection and prerequisites ──────────────────────────────
info "[0/8] Detecting platform..."

# Architecture. Images are published for linux/amd64 and linux/arm64 only, so a
# machine that is neither must be told now rather than after eight steps of
# setup — docker pull would otherwise fail with a manifest error that reads like
# a network problem.
case "$(uname -m)" in
  x86_64|amd64)          ARCH="amd64" ;;
  aarch64|arm64)         ARCH="arm64" ;;
  *) fail "unsupported architecture '$(uname -m)'. SeyalRun publishes linux/amd64 and linux/arm64." ;;
esac

# Distribution family. ID_LIKE is checked as well as ID because derivatives
# (Rocky, Alma, Oracle, Pop!_OS) name themselves but declare the family they
# behave like, and matching only on ID means every new derivative is unsupported
# until someone adds it by hand.
OS_ID="linux"; OS_NAME="unknown"; PKG=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-linux}"; OS_NAME="${PRETTY_NAME:-$OS_ID}"
  case " ${ID:-} ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*)                      PKG="apt" ;;
    *" rhel "*|*" fedora "*|*" centos "*)           PKG="dnf" ;;
    *" amzn "*)                                     PKG="dnf" ;;
    *" suse "*|*" opensuse "*)                      PKG="zypper" ;;
  esac
  # Amazon Linux 2 predates dnf; RHEL/CentOS 7 likewise.
  [ "$PKG" = "dnf" ] && ! command -v dnf >/dev/null 2>&1 && PKG="yum"
fi
ok "platform: ${OS_NAME} (${ARCH})"

SUDO=""
[ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"

# Run a command with privilege, non-interactively. Uses SUDO_PASSWORD when the
# environment supplies it (unattended installs on a host whose sudo needs a
# password), plain sudo otherwise (NOPASSWD or a live terminal). A no-op when
# already root.
priv() {
  if [ "$(id -u)" -eq 0 ]; then "$@"
  elif [ -n "${SUDO_PASSWORD:-}" ]; then echo "$SUDO_PASSWORD" | sudo -S "$@"
  else sudo "$@"; fi
}

pkg_install() {
  case "$PKG" in
    apt)    $SUDO apt-get update -qq && $SUDO apt-get install -y -qq "$@" ;;
    dnf)    $SUDO dnf install -y -q "$@" ;;
    yum)    $SUDO yum install -y -q "$@" ;;
    zypper) $SUDO zypper --non-interactive install "$@" ;;
    *)      return 1 ;;
  esac
}

info "[0/8] Checking prerequisites..."

# openssl first: it is in every base repo, so needing it is never a reason to
# reach for Docker's installer.
if ! command -v openssl >/dev/null 2>&1; then
  info "openssl missing — installing from the distribution repository..."
  pkg_install openssl || fail "could not install openssl automatically. Install it and re-run."
fi

# Docker. Installed automatically from the DISTRIBUTION's packages, not by
# piping get.docker.com into a shell: the convenience script adds Docker's own
# apt/yum repository and runs unreviewed remote code as root, which is a large
# thing to do silently inside another installer. Set SEYALRUN_NO_INSTALL=1 to
# skip all of this and be told what to install instead.
if ! command -v docker >/dev/null 2>&1; then
  if [ -n "${SEYALRUN_NO_INSTALL:-}" ] || [ -z "$PKG" ]; then
    fail "docker not found. Install Docker: https://docs.docker.com/engine/install/"
  fi
  info "docker missing — installing from ${OS_NAME} packages..."
  case "$PKG" in
    apt)         pkg_install docker.io docker-compose-v2 || pkg_install docker.io ;;
    dnf|yum)     pkg_install docker docker-compose-plugin || pkg_install docker ;;
    zypper)      pkg_install docker docker-compose ;;
  esac
  command -v docker >/dev/null 2>&1 ||     fail "automatic Docker install did not succeed. Install it: https://docs.docker.com/engine/install/"
  # Package installs leave the service down on RHEL-family and Amazon Linux.
  $SUDO systemctl enable --now docker >/dev/null 2>&1 || true
fi

# Compose v2 is a plugin and may be absent even where docker is present.
if ! docker compose version >/dev/null 2>&1; then
  if [ -n "${SEYALRUN_NO_INSTALL:-}" ] || [ -z "$PKG" ]; then
    fail "docker compose (v2 plugin) not found. Install it: https://docs.docker.com/compose/install/"
  fi
  info "docker compose v2 missing — installing..."
  case "$PKG" in
    apt)     pkg_install docker-compose-v2 || true ;;
    dnf|yum) pkg_install docker-compose-plugin || true ;;
    zypper)  pkg_install docker-compose ;;
  esac
  docker compose version >/dev/null 2>&1 ||     fail "docker compose v2 still unavailable. Install it: https://docs.docker.com/compose/install/"
fi

# Reachable, not merely installed: a stopped daemon or a user outside the docker
# group both look exactly like a working install until the first pull fails.
if ! docker info >/dev/null 2>&1; then
  $SUDO systemctl start docker >/dev/null 2>&1 || true
  docker info >/dev/null 2>&1 || fail \
    "docker is installed but not reachable. Start it ('systemctl start docker'), and if you are not root add yourself to the docker group ('usermod -aG docker $USER') then log out and back in."
fi

ok "docker, docker compose, openssl all present (${OS_NAME}, ${ARCH})"

# ── Step 1: install directory ─────────────────────────────────────────────────
info "[1/8] Setting up ${INSTALL_DIR}..."
# /opt is root-owned, so create it with privilege and hand ownership to the
# current user — every later write (.env, TLS, compose) then needs no sudo,
# and the control script can be run by the same operator.
if [[ ! -d "${INSTALL_DIR}" ]]; then
  if mkdir -p "${INSTALL_DIR}" 2>/dev/null; then :; else
    priv mkdir -p "${INSTALL_DIR}" || fail "could not create ${INSTALL_DIR} (need sudo; set SUDO_PASSWORD for an unattended run)"
  fi
fi
[[ -w "${INSTALL_DIR}" ]] || priv chown -R "$(id -un):$(id -gn)" "${INSTALL_DIR}" || fail "could not take ownership of ${INSTALL_DIR}"
cd "${INSTALL_DIR}"
ok "using ${INSTALL_DIR}"

# The container images are PostgreSQL-only since 4.2 (the services were rewritten
# in Rust). Stop here, before a file is replaced or a migration runs: past this
# point a MySQL install would be upgraded into services that cannot start.
_engine="${SEYALRUN_DB_ENGINE:-$(grep -E '^DB_ENGINE=' .env 2>/dev/null | tail -1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//' || true)}"
if [[ "$_engine" == mysql ]]; then
  fail "this version does not support MySQL with Docker: it needs PostgreSQL. Nothing was changed.
    An existing MySQL install can stay on 4.0.0:
      curl -fsSL https://raw.githubusercontent.com/karthick-dkk/SeyalRun/v4.0.0/install.sh | SEYALRUN_VERSION=4.0.0 bash
    The .deb/.rpm packages still support MySQL (docs/BAREMETAL.md)."
fi

# ── Step 2: download compose files ────────────────────────────────────────────
# Fresh install: a file already present is used as-is and not re-fetched, so an
# operator can stage everything (scp/rsync) and run this offline — the same
# hosts that cannot reach Docker Hub usually cannot reach GitHub either.
# Upgrade (an .env is already here): the deploy files are fetched again so the
# compose file matches the new release (2.0 -> 3.0 added services); each old
# file is kept as <file>.prev. When the fetch fails (offline), the file already
# here is kept — stage the new release's files first for an offline upgrade.
UPGRADE=""
[[ -f .env ]] && UPGRADE=1
if [[ -n "$UPGRADE" ]]; then
  info "[2/8] Existing install found — upgrading. Fetching deploy files from ${REPO_RAW_BASE}..."
else
  info "[2/8] Fetching deploy files from ${REPO_RAW_BASE} (staged files are kept)..."
fi
fetch() {
  if [[ -f "$2" && -z "$UPGRADE" ]]; then echo "  using staged $2"; return 0; fi
  if [[ -f "$2" ]]; then
    if curl -fsSL "${REPO_RAW_BASE}/$1" -o "$2.new" 2>/dev/null; then
      if [[ "$(cat "$2")" == "$(cat "$2.new")" ]]; then rm -f "$2.new"
      else cp -p "$2" "$2.prev"; mv "$2.new" "$2"; echo "  updated $2 (old copy: $2.prev)"; fi
    else
      rm -f "$2.new"; warn "could not fetch $1 — keeping the $2 already here"
    fi
    return 0
  fi
  curl -fsSL "${REPO_RAW_BASE}/$1" -o "$2"
}
fetch "docker-compose.prod.yml" "docker-compose.yml"
fetch "docker-compose.db.yml"   "docker-compose.db.yml"
fetch ".env.example"            ".env.example"
# The DB compose mounts ./core/docker-init/<engine> — the init script must land
# there, not at a bare docker-init/, or the per-service databases are never
# created and every migration then fails against a database that does not exist.
mkdir -p core/docker-init/postgres core/docker-init/mysql ops core/schema/postgres
fetch "core/docker-init/postgres/init-dbs.sh" "core/docker-init/postgres/init-dbs.sh"
fetch "core/docker-init/mysql/init-dbs.sh"    "core/docker-init/mysql/init-dbs.sh"
chmod +x core/docker-init/postgres/init-dbs.sh core/docker-init/mysql/init-dbs.sh 2>/dev/null || true
# seyalrunctl backup / restore
for f in _db-lib.sh backup-db.sh restore-db.sh; do fetch "ops/$f" "ops/$f"; done
chmod +x ops/backup-db.sh ops/restore-db.sh
if [[ -n "${SEYALRUN_DB_HOST:-}" ]]; then
  # External/bare-metal DB mode — need the same DB-bootstrap script and
  # schema files the source-tree Quickstart uses (see ops/init-db.sh).
  fetch "ops/init-db.sh"              "ops/init-db.sh"
  fetch "core/schema/postgres/schema.sql" "core/schema/postgres/schema.sql"
  chmod +x ops/init-db.sh
fi
ok "deploy files ready"

# ── Step 3: generate .env ─────────────────────────────────────────────────────
info "[3/8] Generating .env..."
if [[ -f .env ]]; then
  warn ".env already exists — reusing (delete it for a truly fresh install)"
else
  (umask 077; cp .env.example .env)
  rand_hex() { openssl rand -hex 32; }
  sed -i.bak "s|^JWT_SECRET=.*|JWT_SECRET=$(rand_hex)|" .env
  sed -i.bak "s|^SERVICE_JWT_SECRET=.*|SERVICE_JWT_SECRET=$(rand_hex)|" .env
  sed -i.bak "s|^API_TOKEN_PEPPER=.*|API_TOKEN_PEPPER=$(rand_hex)|" .env
  sed -i.bak "s|^ZA_VAULT_PASSWORD=.*|ZA_VAULT_PASSWORD=$(rand_hex)|" .env
  sed -i.bak "s|^ZA_VAULT_SALT=.*|ZA_VAULT_SALT=$(openssl rand -hex 16)|" .env
  sed -i.bak "s|^ZABBIX_WEBHOOK_HMAC_SECRET=.*|ZABBIX_WEBHOOK_HMAC_SECRET=$(rand_hex)|" .env
  sed -i.bak "s|^DB_PASSWORD=.*|DB_PASSWORD=$(openssl rand -hex 16)|" .env
  rm -f .env.bak
  ok ".env generated with random secrets"

  # Vault master key. Fresh installs only: an upgrade never changes the key
  # provider, because existing secrets are wrapped under the one it already has
  # (moving them is `seyalrunctl vault rewrap`, a deliberate step with a backup).
  # SEYALRUN_VAULT=sealed|env answers this without a prompt; with no terminal to
  # ask on, the default stands.
  VAULT_CHOICE="${SEYALRUN_VAULT:-}"
  if [[ -z "$VAULT_CHOICE" ]] && { : </dev/tty; } 2>/dev/null; then
    echo ""
    echo "    Stored passwords are encrypted. By default the key that opens them is kept"
    echo "    in ${INSTALL_DIR}/.env, so a copy of this server's disk opens the vault."
    echo "    A sealed vault keeps the key nowhere: it is split into recovery shares held"
    echo "    by people, who enter them after every restart (seyalrunctl unseal). Until"
    echo "    they do, nobody can sign in."
    printf "    Use a sealed vault? [y/N] "
    read -r _ans </dev/tty || _ans=""
    case "$_ans" in y|Y|yes|YES) VAULT_CHOICE="sealed" ;; *) VAULT_CHOICE="env" ;; esac
  fi
  case "${VAULT_CHOICE:-env}" in
    sealed) sed -i.bak "s|^KMS_PROVIDER=.*|KMS_PROVIDER=sealed|" .env; rm -f .env.bak
            INIT_SEALED_VAULT=1; ok "vault: sealed (recovery shares are created at the end of the install)" ;;
    env)    ok "vault: key in .env (default)" ;;
    *)      fail "SEYALRUN_VAULT must be 'sealed' or 'env' (got '${VAULT_CHOICE}')" ;;
  esac
fi

# .env holds the vault key, signing keys and database password: owner only. Runs for a
# reused .env too, so an upgrade tightens one an older installer left readable. Before
# the steps below add more secrets to it.
chmod 600 .env

# Vault field credential (4.1). Fresh AND reused .env: identity-service needs it
# to open MFA seeds and mail secrets under the master key. Same logic as
# ops/ensure-vault-field-secret.sh.
if ! grep -qE '^VAULT_FIELD_SECRET=.+' .env; then
  if grep -q '^VAULT_FIELD_SECRET=' .env; then
    sed -i.bak "s|^VAULT_FIELD_SECRET=.*|VAULT_FIELD_SECRET=$(openssl rand -hex 32)|" .env && rm -f .env.bak
  else
    printf 'VAULT_FIELD_SECRET=%s\n' "$(openssl rand -hex 32)" >> .env
  fi
  ok "generated VAULT_FIELD_SECRET"
fi

# Per-service Ed25519 keys for inventory's credential secret route (4.1): each
# private key goes only to its own service, so a token signed with it proves
# which service is calling. The public half is always derived from the private
# one. Same logic as ops/ensure-signing-keys.sh (inline: this script runs standalone).
_sk_b64() { base64 | tr -d '\n'; }
_sk_set() {
  if grep -q "^$1=" .env; then
    (umask 077; awk -v k="$1" -v v="$2" 'BEGIN{FS=OFS="="} $1==k {print k "=" v; next} {print}' .env > .env.sk) && cat .env.sk > .env && rm -f .env.sk
  else printf '%s=%s\n' "$1" "$2" >> .env; fi
}
for _svc in AUTOMATION TERMINAL IDENTITY INVENTORY ZABBIX POSTURE GATEWAY; do
  _priv=$(grep -E "^${_svc}_SIGNING_KEY=" .env | head -1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//' || true)
  if [[ -z "$_priv" ]] || ! printf '%s' "$_priv" | base64 -d | openssl pkey -inform DER -noout 2>/dev/null; then
    _priv=$(openssl genpkey -algorithm ed25519 -outform DER | _sk_b64)
    _sk_set "${_svc}_SIGNING_KEY" "$_priv"
    ok "generated ${_svc}_SIGNING_KEY"
  fi
  _pub=$(printf '%s' "$_priv" | base64 -d | openssl pkey -inform DER -pubout -outform DER | _sk_b64)
  _cur=$(grep -E "^${_svc}_SIGNING_PUB=" .env | head -1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//' || true)
  [[ "$_cur" == "$_pub" ]] || _sk_set "${_svc}_SIGNING_PUB" "$_pub"
done

# Redis auth (F-4). Runs for a fresh AND a reused .env, so an in-place upgrade
# gains a password too; compose refuses to start Redis without one. Same logic
# as ops/ensure-redis-password.sh (inline because this script runs standalone).
_set_env() {
  if grep -q "^$1=" .env; then sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak
  else printf '%s=%s\n' "$1" "$2" >> .env; fi
}
if ! grep -qE '^REDIS_PASSWORD=.+' .env; then
  _set_env REDIS_PASSWORD "$(openssl rand -hex 32)"
  ok "generated REDIS_PASSWORD"
fi
REDIS_PW="$(grep -E '^REDIS_PASSWORD=' .env | tail -1 | cut -d= -f2-)"
CUR_REDIS_URL="$(grep -E '^REDIS_URL=' .env | tail -1 | cut -d= -f2- | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//')"
case "$CUR_REDIS_URL" in
  ""|"redis://redis:6379/0"|"redis://:"*"@redis:6379/0")
    [[ "$CUR_REDIS_URL" == "redis://:${REDIS_PW}@redis:6379/0" ]] || _set_env REDIS_URL "redis://:${REDIS_PW}@redis:6379/0" ;;
  *) warn "REDIS_URL is custom — left unchanged; make sure it carries that Redis's password" ;;
esac

# ── Step 4: TLS certificate ───────────────────────────────────────────────────
info "[4/8] Setting up TLS certificate..."
SEYALRUN_HOST="${SEYALRUN_HOST:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
SEYALRUN_HOST="${SEYALRUN_HOST:-$(hostname -f 2>/dev/null)}"
SEYALRUN_HOST="${SEYALRUN_HOST:-localhost}"
mkdir -p tls
# The key file stays 644 because nginx reads it in its container as an unprivileged user;
# the directory is what keeps other accounts on this host away from it.
chmod 700 tls
if [[ ! -f tls/cert.pem || ! -f tls/key.pem ]]; then
  openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
    -keyout tls/key.pem -out tls/cert.pem \
    -subj "/CN=${SEYALRUN_HOST}" >/dev/null 2>&1
  ok "self-signed TLS cert generated for ${SEYALRUN_HOST}"
  warn "self-signed — browsers will warn on first visit. Bring your own cert via TLS_CERT_PATH/TLS_KEY_PATH in .env for production use."
else
  warn "TLS cert already exists — reusing"
fi
chmod 644 tls/key.pem tls/cert.pem
sed -i.bak "s|^TLS_CERT_PATH=.*|TLS_CERT_PATH=$(pwd)/tls/cert.pem|" .env
sed -i.bak "s|^TLS_KEY_PATH=.*|TLS_KEY_PATH=$(pwd)/tls/key.pem|" .env
rm -f .env.bak

# ── Step 5: DB + CORS + Zabbix-embed config ───────────────────────────────────
info "[5/8] Configuring database and origins..."

# Edge port overrides. A host often already runs something on 8080/8443 (its own
# nginx, another app), and the edge-proxy is the LAST container to start — so
# without this a port clash surfaces as a cryptic "bind: address already in use"
# at the very end, after the whole stack is up. Override with
# SEYALRUN_HTTP_PORT / SEYALRUN_HTTPS_PORT.
[[ -n "${SEYALRUN_HTTP_PORT:-}" ]]  && sed -i.bak "s|^EDGE_HTTP_PORT=.*|EDGE_HTTP_PORT=${SEYALRUN_HTTP_PORT}|"   .env
[[ -n "${SEYALRUN_HTTPS_PORT:-}" ]] && sed -i.bak "s|^EDGE_HTTPS_PORT=.*|EDGE_HTTPS_PORT=${SEYALRUN_HTTPS_PORT}|" .env
rm -f .env.bak

EDGE_HTTP_PORT="$(grep '^EDGE_HTTP_PORT=' .env | cut -d= -f2)"
EDGE_HTTP_PORT="${EDGE_HTTP_PORT:-8080}"
EDGE_HTTPS_PORT="$(grep '^EDGE_HTTPS_PORT=' .env | cut -d= -f2)"
EDGE_HTTPS_PORT="${EDGE_HTTPS_PORT:-8443}"

# Fail NOW, not after the stack is up, if a chosen port is already taken — and
# name the override so the fix is obvious. Listing listening ports needs no sudo;
# a host with neither ss nor lsof simply skips the check rather than blocking.
port_taken() {
  if command -v ss >/dev/null 2>&1; then ss -ltn 2>/dev/null | grep ":$1 " >/dev/null
  elif command -v lsof >/dev/null 2>&1; then lsof -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
  else return 1; fi
}
# On an upgrade the port is normally held by this install's own edge-proxy,
# which is replaced in step 8 — that is not a clash.
own_port() {
  docker ps --filter "publish=$1" --format '{{.Names}}' 2>/dev/null | grep 'edge-proxy' >/dev/null
}
for pair in "HTTP:${EDGE_HTTP_PORT}:SEYALRUN_HTTP_PORT" "HTTPS:${EDGE_HTTPS_PORT}:SEYALRUN_HTTPS_PORT"; do
  name="${pair%%:*}"; rest="${pair#*:}"; port="${rest%%:*}"; var="${rest#*:}"
  if port_taken "$port" && ! { [[ -n "$UPGRADE" ]] && own_port "$port"; }; then
    fail "edge ${name} port ${port} is already in use on this host. Re-run with ${var}=<free port>, e.g. ${var}=$((port+1))."
  fi
done
ok "edge ports free: HTTP ${EDGE_HTTP_PORT}, HTTPS ${EDGE_HTTPS_PORT}"

sed -i.bak "s|^FRONTEND_ORIGIN=.*|FRONTEND_ORIGIN=https://${SEYALRUN_HOST}:${EDGE_HTTPS_PORT}|" .env
# Pin the image tag when asked. Without this the compose default (:latest)
# wins and a reinstall silently moves to whatever the newest stable release
# is — which is exactly what an operator pinning a version is trying to avoid,
# and what makes "what was running on this date" unanswerable.
if [[ -n "${SEYALRUN_VERSION:-}" ]]; then
  if grep -q '^SEYALRUN_VERSION=' .env; then
    sed -i.bak "s|^SEYALRUN_VERSION=.*|SEYALRUN_VERSION=${SEYALRUN_VERSION}|" .env
  else
    echo "SEYALRUN_VERSION=${SEYALRUN_VERSION}" >> .env
  fi
  ok "pinned image tag: ${SEYALRUN_VERSION}"
fi
if [[ -n "${FRAME_ANCESTORS:-}" ]]; then
  sed -i.bak "s|^FRAME_ANCESTORS=.*|FRAME_ANCESTORS=${FRAME_ANCESTORS}|" .env
fi

if [[ -n "${SEYALRUN_DB_HOST:-}" ]]; then
  # ── External / bare-metal database (existing Postgres or MySQL you already run) ──
  : "${SEYALRUN_DB_USER:?SEYALRUN_DB_USER must be set when SEYALRUN_DB_HOST is used}"
  : "${SEYALRUN_DB_PASSWORD:?SEYALRUN_DB_PASSWORD must be set when SEYALRUN_DB_HOST is used}"
  DB_ENGINE_VAL="${SEYALRUN_DB_ENGINE:-postgres}"
  DB_PORT_VAL="${SEYALRUN_DB_PORT:-$([[ "$DB_ENGINE_VAL" == mysql ]] && echo 3306 || echo 5432)}"
  sed -i.bak "s|^DB_ENGINE=.*|DB_ENGINE=${DB_ENGINE_VAL}|" .env
  sed -i.bak "s|^DB_HOST=.*|DB_HOST=${SEYALRUN_DB_HOST}|" .env
  sed -i.bak "s|^DB_PORT=.*|DB_PORT=${DB_PORT_VAL}|" .env
  sed -i.bak "s|^DB_USER=.*|DB_USER=${SEYALRUN_DB_USER}|" .env
  sed -i.bak "s|^DB_PASSWORD=.*|DB_PASSWORD=${SEYALRUN_DB_PASSWORD}|" .env
  sed -i.bak "s|^DB_SSLMODE=.*|DB_SSLMODE=${SEYALRUN_DB_SSLMODE:-require}|" .env
  rm -f .env.bak
  COMPOSE=(docker compose -f docker-compose.yml)
  ok "database: external ${DB_ENGINE_VAL} at ${SEYALRUN_DB_HOST}:${DB_PORT_VAL}"

  info "Creating databases + importing schema on ${SEYALRUN_DB_HOST}..."
  ops/init-db.sh
  ok "external database ready"
else
  # ── Dockerized database (default — no bare-metal DB needed) ──
  sed -i.bak "s|^DB_ENGINE=.*|DB_ENGINE=${SEYALRUN_DB_ENGINE:-postgres}|" .env
  sed -i.bak "s|^DB_HOST=.*|DB_HOST=${SEYALRUN_DB_ENGINE:-postgres}|" .env
  sed -i.bak "s|^DB_SSLMODE=.*|DB_SSLMODE=disable|" .env
  rm -f .env.bak
  DB_PROFILE="${SEYALRUN_DB_ENGINE:-postgres}-db"
  COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.db.yml --profile "${DB_PROFILE}")
  ok "database engine: ${SEYALRUN_DB_ENGINE:-postgres} (Dockerized)"
fi

# ── Step 6: load or pull images ───────────────────────────────────────────────
# Air-gapped / restricted hosts cannot reach Docker Hub. Point
# SEYALRUN_IMAGE_ARCHIVE at a `docker save | gzip` tarball produced on a machine
# that CAN pull (same architecture as this host), and the images are loaded from
# it instead of pulled. This is the path a locked-down staging box needs — the
# host only has to reach the file, not the registry.
if [[ -n "${SEYALRUN_IMAGE_ARCHIVE:-}" ]]; then
  [[ -f "$SEYALRUN_IMAGE_ARCHIVE" ]] || fail "SEYALRUN_IMAGE_ARCHIVE=$SEYALRUN_IMAGE_ARCHIVE not found"
  info "[6/8] Loading images from ${SEYALRUN_IMAGE_ARCHIVE} (offline)..."
  if [[ "$SEYALRUN_IMAGE_ARCHIVE" == *.gz ]]; then
    gunzip -c "$SEYALRUN_IMAGE_ARCHIVE" | docker load
  else
    docker load -i "$SEYALRUN_IMAGE_ARCHIVE"
  fi
  ok "images loaded from archive"
else
  info "[6/8] Pulling images (this takes a few minutes on first run)..."
  # Registry pulls drop on flaky links (connection reset, TLS timeout); layers
  # already fetched are kept, so a retry only fetches what is missing.
  pulled=""
  for i in 1 2 3; do
    # --profile migrate: the one-shot migrate image sits behind a profile (so `up`
    # never starts it), and a plain `pull` skips profiled services.
    if "${COMPOSE[@]}" --profile migrate pull; then pulled=1; break; fi
    warn "image pull attempt ${i} failed — retrying in 10s"
    sleep 10
  done
  [[ -n "$pulled" ]] || fail "could not pull the images — check this host can reach Docker Hub, or use SEYALRUN_IMAGE_ARCHIVE"
  ok "images pulled"
fi

if [[ -n "${SEYALRUN_DB_HOST:-}" ]]; then
  info "Starting redis..."
  "${COMPOSE[@]}" up -d redis
else
  info "Starting database + redis..."
  "${COMPOSE[@]}" up -d redis "${SEYALRUN_DB_ENGINE:-postgres}"
  info "Waiting for database to be healthy..."
  for i in $(seq 1 30); do
    status=$("${COMPOSE[@]}" ps "${SEYALRUN_DB_ENGINE:-postgres}" --format '{{.Health}}' 2>/dev/null || true)
    [[ "$status" == "healthy" ]] && break
    sleep 2
  done
  [[ "$status" == "healthy" ]] || fail "database did not become healthy — check: ${COMPOSE[*]} logs ${SEYALRUN_DB_ENGINE:-postgres}"
  ok "database healthy"
  # The image runs docker-entrypoint-initdb.d only on a FRESH volume, so an
  # upgrade (e.g. 2.0.x -> 3.0, which added the posture database) would never
  # get databases added since that volume was created. The script is
  # idempotent (CREATE ... IF NOT EXISTS), so run it on every install.
  info "Ensuring every SeyalRun database exists..."
  init_ok=""
  for i in $(seq 1 10); do
    if "${COMPOSE[@]}" exec -T "${SEYALRUN_DB_ENGINE:-postgres}" sh /docker-entrypoint-initdb.d/init-dbs.sh </dev/null >/dev/null 2>&1; then
      init_ok=1; break
    fi
    sleep 3
  done
  [[ -n "$init_ok" ]] || fail "could not create the SeyalRun databases — run: ${COMPOSE[*]} exec ${SEYALRUN_DB_ENGINE:-postgres} sh /docker-entrypoint-initdb.d/init-dbs.sh"
  ok "databases ready"
fi

# ── Step 7: migrations + seed ─────────────────────────────────────────────────
info "[7/8] Running migrations..."
# `compose run` attaches stdin, and under `curl ... | bash` stdin IS the rest of
# this script: the container swallows it, bash hits EOF and exits 0 after the
# migrations, silently skipping the seed and step 8. Every `compose run` here
# reads from /dev/null for that reason.
# Migrations run from the seyalrun-migrate image: the service images are
# distroless Rust binaries with no Python (and so no Alembic) in them.
run_migration() {
  local svc="$1"
  for i in $(seq 1 10); do
    if "${COMPOSE[@]}" run --rm --no-deps -T migrate "$svc" </dev/null 2>&1 | tail -2; then
      return 0
    fi
    echo "    ${svc} migration attempt ${i} failed — retrying in 3s"
    sleep 3
  done
  fail "${svc} migration failed after 10 attempts"
}
for svc in identity-service inventory-service terminal-service recording-service \
           automation-service zabbix-integration-service metrics-service posture-service; do
  echo "    migrating ${svc}..."
  run_migration "$svc"
done
ok "all migrations applied"

info "Seeding superadmin account..."
# The service images are distroless (no Python, no shell): the seed, like every
# console tool below, is a subcommand of the service's own binary.
"${COMPOSE[@]}" run --rm --no-deps -T --entrypoint /identity-service identity-service --seed </dev/null
ok "superadmin ready"

# ── Step 8: bring the full stack up ───────────────────────────────────────────
info "[8/8] Starting all services..."
# On an upgrade, live sessions end here, before recording-service is replaced. From 4.3.1 on
# terminal-service saves their recordings when it stops; an older one cannot.
if "${COMPOSE[@]}" ps --status running --services 2>/dev/null | grep -qx terminal-service; then
  warn "Open terminal sessions end now. When upgrading from 4.3.0 or older, their recordings are not saved."
  "${COMPOSE[@]}" stop terminal-service || warn "terminal-service did not stop cleanly; recordings of open sessions may be lost"
fi
"${COMPOSE[@]}" up -d
info "Waiting for all services to be healthy..."
for i in $(seq 1 30); do
  unhealthy=$("${COMPOSE[@]}" ps --format "{{.Service}} {{.Health}}" 2>/dev/null \
    | awk '$2!="" && $2!="healthy" {print $1": "$2}')
  [[ -z "$unhealthy" ]] && break
  sleep 2
done

# ── Control script ────────────────────────────────────────────────────────────
# A single entry point for the lifecycle, so an operator does not have to
# remember the compose -f flags and profile. The exact COMPOSE invocation this
# install computed is embedded, so the control script always matches how the
# stack was actually brought up (dockerized vs external DB, chosen ports).
CTL="${INSTALL_DIR}/seyalrunctl"
cat > "$CTL" <<CTLSCRIPT
#!/bin/bash
# SeyalRun lifecycle control. Generated by install.sh — do not hand-edit the
# compose flags; re-run the installer to regenerate.
set -euo pipefail
# Absolute install dir, embedded at generation time. Deriving it from
# BASH_SOURCE breaks when this is called through the /usr/local/bin symlink —
# dirname then resolves to /usr/local/bin, which has no compose files.
cd "${INSTALL_DIR}"
COMPOSE=(${COMPOSE[@]})
# compose exec wants a terminal unless told otherwise; shares piped in have none.
TTY=""; [[ -t 0 ]] || TTY="-T"
# The service images are distroless: the console tools are subcommands of the
# service binaries (/inventory-service vaultctl|vault-rewrap, /identity-service modulesctl).
vaultctl() { "\${COMPOSE[@]}" exec \$TTY inventory-service /inventory-service vaultctl "\$@"; }
cmd="\${1:-}"
case "\$cmd" in
  start)   "\${COMPOSE[@]}" up -d ;;
  stop)    "\${COMPOSE[@]}" stop ;;
  restart) "\${COMPOSE[@]}" restart ;;
  status|ps) "\${COMPOSE[@]}" ps
             echo ""
             # vaultctl exits 3 for "sealed": a state it has already printed, not a failure.
             rc=0; "\${COMPOSE[@]}" exec -T inventory-service /inventory-service vaultctl status 2>/dev/null || rc=\$?
             [[ \$rc -eq 0 || \$rc -eq 3 ]] || echo "vault: state unknown (inventory-service is not running)" ;;
  # Recovery shares are typed at a hidden prompt (or piped on stdin, one per
  # line). They are never taken as arguments: those show in ps and shell history.
  unseal)  vaultctl unseal ;;
  vault)   shift
           case "\${1:-}" in
             status|init|unseal|seal) vaultctl "\$@" ;;
             rewrap) shift; "\${COMPOSE[@]}" exec \$TTY inventory-service /inventory-service vault-rewrap "\$@" ;;
             forget) "\${COMPOSE[@]}" exec \$TTY inventory-service /inventory-service vault-rewrap --forget-sealed-key ;;
             *) echo "usage: \$0 vault {status|init [--shares=N --threshold=K]|unseal|seal|rewrap [--dry-run|--verify-only|--confirm-backup]|forget}"; exit 1 ;;
           esac ;;
  # Module switches (Admin > Modules): list | on <module> --reason "..." | off <module> --reason "..."
  modules) shift; "\${COMPOSE[@]}" exec -T identity-service /identity-service modulesctl "\$@" ;;
  logs)    shift; "\${COMPOSE[@]}" logs -f --tail=100 "\$@" ;;
  down)    "\${COMPOSE[@]}" down ;;
  # terminal-service first, so sessions that end are stored by the recorder of the same version.
  update)  "\${COMPOSE[@]}" pull && "\${COMPOSE[@]}" stop terminal-service && "\${COMPOSE[@]}" up -d ;;
  backup)  shift; exec bash ops/backup-db.sh "\$@" ;;
  # Without --yes this only checks the backup. The services are stopped for the
  # restore and started again whatever its outcome.
  restore) shift
           [[ "\${2:-}" == --yes ]] || exec bash ops/restore-db.sh "\$@"
           apps=\$("\${COMPOSE[@]}" ps --services | grep -vxE 'postgres|mysql|redis' || true)
           trap '"\${COMPOSE[@]}" up -d' EXIT
           [[ -z "\$apps" ]] || "\${COMPOSE[@]}" stop \$apps
           bash ops/restore-db.sh "\$@" ;;
  *) echo "usage: \$0 {start|stop|restart|status|logs|down|update|backup [DIR]|restore DIR [--yes]|unseal|vault ...|modules ...}"; exit 1 ;;
esac
CTLSCRIPT
chmod +x "$CTL"
# Best-effort symlink onto PATH so it can be called as 'seyalrunctl' from
# anywhere; the /opt path keeps working regardless if this cannot be created.
priv ln -sf "$CTL" /usr/local/bin/seyalrunctl 2>/dev/null || true

# ── Sealed vault: make the master key and hand out the shares ────────────────
# Last, once the stack is up, and on the terminal: the shares are shown once and
# the operator then enters some of them, which both opens the vault and proves
# they were written down correctly. Without a terminal the vault is left
# uninitialised and the command to run is printed.
if [[ -n "${INIT_SEALED_VAULT:-}" ]]; then
  echo ""
  info "Creating the vault master key..."
  if { : </dev/tty; } 2>/dev/null; then
    "$CTL" vault init </dev/tty || warn "vault not opened yet — run: seyalrunctl unseal"
  else
    warn "no terminal to show the recovery shares on — run: seyalrunctl vault init"
  fi
fi

echo ""
echo "======================================================"
echo "  SeyalRun — Install Complete"
echo "======================================================"
ok "Directory: ${INSTALL_DIR}"
ok "URL:       https://${SEYALRUN_HOST}:${EDGE_HTTPS_PORT}"
if [[ -n "$UPGRADE" ]]; then
ok "Upgraded:  sign in with your existing accounts and passwords"
ok "Version:   $(grep -E '^SEYALRUN_VERSION=' .env | tail -1 | cut -d= -f2- || echo latest)"
else
ok "Username:  Admin"
ok "Password:  seyalrun   <-- default; first login FORCES a password change"
fi
echo ""
echo "  Manage it:"
echo "    ${INSTALL_DIR}/seyalrunctl start | stop | restart | status | logs | update | backup | restore"
echo "    seyalrunctl status        # if /usr/local/bin is on your PATH"
if grep -q '^KMS_PROVIDER=sealed' .env 2>/dev/null; then
echo "    seyalrunctl unseal        # after EVERY restart or reboot: enter the recovery shares"
else
echo ""
echo "  Vault: the key that opens stored passwords is in ${INSTALL_DIR}/.env."
echo "         Protect that file and its backups. To keep the key off this server,"
echo "         see docs/VAULT.md (sealed vault)."
fi
echo "======================================================"
