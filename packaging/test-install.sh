#!/bin/bash
# Install the built package on real distributions and prove it works.
#
#   packaging/test-install.sh [distro ...]     default: ubuntu24 debian12 rocky9 alma8
#
# Each distribution runs as a container with systemd as PID 1, so the real
# package manager, the real maintainer scripts and the real units are exercised.
# PostgreSQL and Redis run as separate containers: the package treats them as
# external servers, which is exactly what they are here.
#
# What a container cannot show: SELinux enforcement (it is off inside
# containers) and a real boot. Check those once on a VM per RHEL release.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DISTROS=("$@"); [[ ${#DISTROS[@]} -gt 0 ]] || DISTROS=(ubuntu24 debian12 rocky9 alma8)
NET=sr-pkgtest; PG=sr-pkgtest-pg; RD=sr-pkgtest-redis
DBPW="pkgtest-db-$(openssl rand -hex 6)"; RDPW="pkgtest-redis-$(openssl rand -hex 6)"
FAILS=0
pass() { echo "    ok: $*"; }
fail() {
  echo "    FAIL: $*"; FAILS=$((FAILS + 1))
  # On GitHub Actions, also as an annotation: those can be read without the log.
  [[ -z "${GITHUB_ACTIONS:-}" ]] || echo "::error title=install test (${distro:-setup})::$*"
}
# Every service answering on its port. Ten services starting together take a
# minute or two, longer on a busy runner; a check made before that is a check of
# the test's patience, not of the package. `seyalrunctl status` is 0 only when
# all ten answer (a sealed vault still counts: it is a state, not a failure).
wait_services() { for _ in $(seq 1 150); do $X seyalrunctl status >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }

cleanup() {
  # shellcheck disable=SC2046  # container ids: word splitting is wanted
  docker rm -f "$PG" "$RD" $(docker ps -aq --filter "name=sr-pkgtest-os-") >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup
docker network create "$NET" >/dev/null
docker run -d --name "$RD" --network "$NET" redis:7-alpine redis-server --requirepass "$RDPW" >/dev/null

base_image() {  # distro -> "image|package-format|setup commands for a systemd-booting image"
  case "$1" in
    ubuntu24) echo "ubuntu:24.04|deb|apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv curl ca-certificates >/dev/null" ;;
    ubuntu22) echo "ubuntu:22.04|deb|apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv curl ca-certificates >/dev/null" ;;
    debian12) echo "debian:12|deb|apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv curl ca-certificates >/dev/null" ;;
    rocky9)   echo "rockylinux:9|rpm|dnf install -y -q systemd util-linux procps-ng >/dev/null" ;;
    alma9)    echo "almalinux:9|rpm|dnf install -y -q systemd util-linux procps-ng >/dev/null" ;;
    alma8)    echo "almalinux:8|rpm|dnf install -y -q systemd util-linux procps-ng >/dev/null" ;;
    *) echo "unknown distro: $1" >&2; exit 2 ;;
  esac
}

for distro in "${DISTROS[@]}"; do
  IFS='|' read -r image fmt prep <<<"$(base_image "$distro")"
  pkg=$(ls "$ROOT"/dist/seyalrun*."$fmt" 2>/dev/null | head -1)
  [[ -n "$pkg" ]] || { echo "no .$fmt in dist/ - run packaging/build.sh first" >&2; exit 2; }
  C="sr-pkgtest-os-$distro"; X="docker exec $C"
  echo "=== $distro ($image, $(basename "$pkg"))"
  # A fresh database server per distribution: every install starts from nothing.
  docker rm -f "$PG" >/dev/null 2>&1
  docker run -d --name "$PG" --network "$NET" -e POSTGRES_USER=seyalrun -e POSTGRES_PASSWORD="$DBPW" postgres:16-alpine >/dev/null
  docker build -q -t "sr-pkgtest-img-$distro" - >/dev/null <<DOCKERFILE || { fail "systemd base image"; continue; }
FROM $image
RUN $prep
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE
  docker run -d --name "$C" --network "$NET" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "sr-pkgtest-img-$distro" >/dev/null || { fail "start container"; continue; }
  for _ in $(seq 1 30); do $X systemctl is-system-running 2>/dev/null | grep -qE "running|degraded" && break; sleep 1; done
  for _ in $(seq 1 30); do docker exec "$PG" pg_isready -U seyalrun >/dev/null 2>&1 && break; sleep 1; done
  docker cp "$pkg" "$C:/root/" >/dev/null

  # ── install ────────────────────────────────────────────────────────────────
  if [[ $fmt == deb ]]; then
    $X sh -c "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /root/$(basename "$pkg")" >/tmp/sr-pkgtest-install.log 2>&1
  else
    $X sh -c "dnf install -y -q /root/$(basename "$pkg")" >/tmp/sr-pkgtest-install.log 2>&1
  fi
  if [[ $? -eq 0 ]]; then pass "package installs with the distribution's own tools"; else fail "package install"; tail -15 /tmp/sr-pkgtest-install.log; continue; fi
  check "unconfigured install does not start anything" sh -c "! $X systemctl is-active --quiet seyalrun-api-gateway.service"
  check "users exist" $X sh -c "id seyalrun && id seyalrun-vault"
  check "settings directory is not world-readable" $X sh -c '[ "$(stat -c %a /etc/seyalrun)" = 750 ]'

  # ── setup (no terminal: everything comes from the environment) ─────────────
  $X env DB_HOST="$PG" DB_PASSWORD="$DBPW" DB_SSLMODE=disable REDIS_URL="redis://:$RDPW@$RD:6379/0" \
     SEYALRUN_HOST=localhost EDGE_HTTPS_PORT=8443 EDGE_HTTP_PORT=8080 seyalrunctl setup >/tmp/sr-pkgtest-setup.log 2>&1
  if [[ $? -eq 0 ]]; then pass "seyalrunctl setup"; else fail "seyalrunctl setup"; tail -25 /tmp/sr-pkgtest-setup.log; $X journalctl -u 'seyalrun-*' -n 30 --no-pager 2>/dev/null | tail -30; continue; fi
  check "seyalrunctl status: every service active and healthy" $X seyalrunctl status
  check "settings file is root:root 0600" $X sh -c '[ "$(stat -c %U:%G:%a /etc/seyalrun/seyalrun.env)" = root:root:600 ]'
  check "service users cannot read the settings file" $X sh -c '! runuser -u seyalrun -- cat /etc/seyalrun/seyalrun.env && ! runuser -u seyalrun-vault -- cat /etc/seyalrun/seyalrun.env'
  check "VAULT_FIELD_SECRET generated" $X sh -c 'grep -qE "^VAULT_FIELD_SECRET=[0-9a-f]{64}$" /etc/seyalrun/seyalrun.env'
  check "terminal-service does not hold the vault key or the field secret" $X sh -c 'p=$(systemctl show -p MainPID --value seyalrun-terminal-service); ! tr "\\0" "\\n" < /proc/$p/environ | grep -qE "^(ZA_VAULT_PASSWORD|VAULT_FIELD_SECRET)="'
  check "identity-service holds the field secret" $X sh -c 'p=$(systemctl show -p MainPID --value seyalrun-identity-service); tr "\\0" "\\n" < /proc/$p/environ | grep -qE "^VAULT_FIELD_SECRET=."'
  check "credential signing keys generated" $X sh -c 'grep -qE "^AUTOMATION_SIGNING_KEY=.{20,}" /etc/seyalrun/seyalrun.env && grep -qE "^TERMINAL_SIGNING_PUB=.{20,}" /etc/seyalrun/seyalrun.env'
  check "automation-service holds only its own signing key" $X sh -c 'p=$(systemctl show -p MainPID --value seyalrun-automation-service); e=$(tr "\\0" "\\n" < /proc/$p/environ); echo "$e" | grep -qE "^AUTOMATION_SIGNING_KEY=." && ! echo "$e" | grep -qE "^TERMINAL_SIGNING_KEY="'
  check "metrics-service holds no signing key" $X sh -c 'p=$(systemctl show -p MainPID --value seyalrun-metrics-service); ! tr "\\0" "\\n" < /proc/$p/environ | grep -qE "^[A-Z]+_SIGNING_KEY="'
  check "posture-service holds only its own signing key" $X sh -c 'p=$(systemctl show -p MainPID --value seyalrun-posture-service); e=$(tr "\\0" "\\n" < /proc/$p/environ); [ "$(echo "$e" | grep -E "^[A-Z]+_SIGNING_KEY=." | cut -d= -f1)" = POSTURE_SIGNING_KEY ]'
  check "no secret is left empty" $X sh -c '! grep -E "^(JWT_SECRET|SERVICE_JWT_SECRET|API_TOKEN_PEPPER|ZA_VAULT_PASSWORD|ZA_VAULT_SALT)=$" /etc/seyalrun/seyalrun.env'
  check "services listen on loopback only" $X sh -c '! (ss -ltnH 2>/dev/null || netstat -ltn) | grep -E ":(8000|810[1-8]|8110)\b" | grep -vE "127\.0\.0\.1|\[::1\]"'

  # ── through nginx, as a browser would ──────────────────────────────────────
  check "UI is served over HTTPS" $X sh -c 'curl -skf https://localhost:8443/ | grep -qi "<div id=\"app\""'
  check "UI responses carry the security headers" $X sh -c 'curl -skI https://localhost:8443/ | grep -qi "^content-security-policy:" && curl -skI https://localhost:8443/ | grep -qi "^strict-transport-security:"'
  check "a deep link returns the app (SPA fallback)" $X sh -c 'curl -skf https://localhost:8443/hosts/abc | grep -qi "<div id=\"app\""'
  check "HTTP redirects to HTTPS on the chosen port" $X sh -c 'curl -sI http://localhost:8080/x | grep -qi "^location: https://localhost:8443/x"'
  LOGIN=$($X curl -sk -X POST https://localhost:8443/api/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"Admin","password":"seyalrun"}')
  if echo "$LOGIN" | grep -q '"access_token"'; then pass "the seeded administrator can sign in through nginx"; else fail "sign-in: ${LOGIN:0:200}"; fi
  check "a wrong password is refused" $X sh -c 'curl -sk -o /dev/null -w "%{http_code}" -X POST https://localhost:8443/api/v1/auth/login -H "Content-Type: application/json" -d "{\"username\":\"Admin\",\"password\":\"nope\"}" | grep -q 401'

  # ── the vault, and the separation between the two service users ───────────
  check "vault status" $X seyalrunctl vault status
  check "the other service user cannot read the vault control token" $X sh -c '! runuser -u seyalrun -- cat /run/seyalrun-vault/local.token'
  check "the vault service runs as its own user" $X sh -c '[ "$(systemctl show -p User --value seyalrun-inventory-service)" = seyalrun-vault ] && [ "$(awk "/^Uid:/{print \$2}" /proc/$(systemctl show -p MainPID --value seyalrun-inventory-service)/status)" = "$(id -u seyalrun-vault)" ]'
  check "service accounts have no home to plant files in" $X sh -c '[ "$(getent passwd seyalrun | cut -d: -f6)" = /nonexistent ] && [ "$(getent passwd seyalrun-vault | cut -d: -f6)" = /nonexistent ]'
  check "the services' Python ignores per-user code" $X sh -c 'runuser -u seyalrun-vault -- /opt/seyalrun/bin/seyalrun-run inventory-service -c "import site,sys; sys.exit(0 if site.ENABLE_USER_SITE is False else 1)"'
  check "the vault account cannot write the other account's data directory" $X sh -c '! runuser -u seyalrun-vault -- touch /var/lib/seyalrun/x'
  check "root left nothing for a symlink to redirect: posture data is made by its service" $X sh -c '[ "$(stat -c %U /var/lib/seyalrun/posture)" = seyalrun ] && [ ! -L /var/lib/seyalrun/posture ]'
  check "the service user cannot read the vault service's memory" $X sh -c '! runuser -u seyalrun -- cat /proc/$(systemctl show -p MainPID --value seyalrun-inventory-service)/environ'
  $X sh -c "sed -i 's/^KMS_PROVIDER=.*/KMS_PROVIDER=sealed/' /etc/seyalrun/seyalrun.env && seyalrunctl restart" >/dev/null 2>&1
  wait_services || fail "services did not come back after switching to the sealed vault"
  $X sh -c 'seyalrunctl vault init --shares=3 --threshold=2 </dev/null' >/tmp/sr-pkgtest-shares.log 2>&1
  SH=(); while read -r l; do SH+=("$l"); done < <(grep -o 'srk1-[a-z0-9-]*' /tmp/sr-pkgtest-shares.log)
  if [[ ${#SH[@]} -eq 3 ]]; then pass "sealed vault initialised (3 shares)"; else fail "vault init: $(grep -v srk1- /tmp/sr-pkgtest-shares.log | tail -2 | tr '\n' ' ')"; fi
  check "sign-in is refused while sealed" $X sh -c 'curl -sk -X POST https://localhost:8443/api/v1/auth/login -H "Content-Type: application/json" -d "{\"username\":\"Admin\",\"password\":\"seyalrun\"}" | grep -q vault_sealed'
  if OUT=$(printf '%s\n%s\n' "${SH[0]:-}" "${SH[2]:-}" | docker exec -i "$C" seyalrunctl unseal 2>&1); then pass "seyalrunctl unseal (shares on stdin)"; else fail "unseal: $(echo "$OUT" | tail -1 | sed 's/srk1-[a-z0-9-]*/<share>/g')"; fi
  check "sign-in works again after unseal" $X sh -c 'curl -sk -X POST https://localhost:8443/api/v1/auth/login -H "Content-Type: application/json" -d "{\"username\":\"Admin\",\"password\":\"seyalrun\"}" | grep -q access_token'
  rm -f /tmp/sr-pkgtest-shares.log
  $X sh -c "sed -i 's/^KMS_PROVIDER=.*/KMS_PROVIDER=env/' /etc/seyalrun/seyalrun.env && seyalrunctl restart" >/dev/null 2>&1
  wait_services || fail "services did not come back after switching back to env"

  # ── reinstall (the upgrade path), then removal ─────────────────────────────
  # A 4.0 install: field secret missing, file root:seyalrun 0640. The upgrade fixes both.
  $X sh -c "sed -i '/^VAULT_FIELD_SECRET=/d; /_SIGNING_KEY=/d; /_SIGNING_PUB=/d' /etc/seyalrun/seyalrun.env && chgrp seyalrun /etc/seyalrun/seyalrun.env && chmod 640 /etc/seyalrun/seyalrun.env"
  SECRET_BEFORE=$($X sh -c 'grep ^ZA_VAULT_PASSWORD= /etc/seyalrun/seyalrun.env | sha256sum')
  if [[ $fmt == deb ]]; then $X sh -c "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --reinstall /root/$(basename "$pkg")" >/tmp/sr-pkgtest-up.log 2>&1
  else $X sh -c "dnf reinstall -y -q /root/$(basename "$pkg")" >/tmp/sr-pkgtest-up.log 2>&1; fi
  [[ $? -eq 0 ]] && pass "reinstall over a configured install" || { fail "reinstall"; tail -10 /tmp/sr-pkgtest-up.log; }
  wait_services || true   # reported by the next check
  check "services are back after the reinstall" $X seyalrunctl status
  [[ "$($X sh -c 'grep ^ZA_VAULT_PASSWORD= /etc/seyalrun/seyalrun.env | sha256sum')" == "$SECRET_BEFORE" ]] && pass "the vault key was not regenerated" || fail "vault key changed on reinstall"
  check "upgrade added VAULT_FIELD_SECRET" $X sh -c 'grep -qE "^VAULT_FIELD_SECRET=[0-9a-f]{64}$" /etc/seyalrun/seyalrun.env'
  check "upgrade added the credential signing keys" $X sh -c 'for p in AUTOMATION TERMINAL IDENTITY INVENTORY ZABBIX POSTURE; do grep -qE "^${p}_SIGNING_KEY=.{20,}" /etc/seyalrun/seyalrun.env && grep -qE "^${p}_SIGNING_PUB=.{20,}" /etc/seyalrun/seyalrun.env || exit 1; done'
  check "upgrade made the settings file root:root 0600" $X sh -c '[ "$(stat -c %U:%G:%a /etc/seyalrun/seyalrun.env)" = root:root:600 ]'
  if [[ $fmt == deb ]]; then $X sh -c "DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq seyalrun" >/dev/null 2>&1; else $X dnf remove -y -q seyalrun >/dev/null 2>&1; fi
  check "removal stops the services" sh -c "! $X systemctl is-active --quiet seyalrun-api-gateway.service"
  check "removal keeps the settings and the vault key" $X test -s /etc/seyalrun/seyalrun.env
  check "removal takes its nginx configuration with it" sh -c "! $X test -e /etc/nginx/conf.d/seyalrun.conf"
  docker rm -f "$C" >/dev/null 2>&1
done
echo
if [[ $FAILS -eq 0 ]]; then echo "ALL PASSED (${DISTROS[*]})"; else echo "$FAILS CHECK(S) FAILED"; fi
exit $((FAILS > 0))
