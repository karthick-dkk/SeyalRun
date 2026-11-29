# SeyalRun package worker (fixed in the image; arguments validated by _host_ops.py).
# Run by host_op_launcher.sh as: bash run.sh DIR — see there for the contract.
dir="$1"; base="$(dirname "$dir")"
mkdir "$dir/started" 2>/dev/null || exit 0      # another launch of this token won
echo "$$" > "$dir/pid"
printf '%s.%s' "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" "$(sed 's/.*) //' /proc/1/stat 2>/dev/null | cut -d' ' -f20)" > "$dir/marker"
exec >>"$dir/log" 2>&1 </dev/null
finish() { echo "$1" > "$dir/rc.tmp"; mv -f "$dir/rc.tmp" "$dir/rc"; exit "$1"; }
trap 'rc=$?; [ -f "$dir/rc" ] || { echo "${rc:-70}" > "$dir/rc"; }' EXIT

# LC_MESSAGES only: LC_ALL=C breaks yum 3 (Python 2) on non-ASCII metadata.
export LC_MESSAGES=C DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=l ZYPP_LOCK_TIMEOUT=300
unset LC_ALL
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mapfile -t A < "$dir/args"
op="${A[0]}"; mode="${A[1]}"; items=("${A[@]:2}")
# Vault logins handed over on stdin by host_op_launcher.sh: read once, deleted, never printed.
SECRETS=""
if [ -f "$dir/secrets" ]; then SECRETS="$(cat "$dir/secrets")"; rm -f "$dir/secrets"; fi
find "$base" -mindepth 1 -maxdepth 1 -type d -mtime +30 -exec rm -rf {} + 2>/dev/null

if command -v flock >/dev/null 2>&1; then
  exec 9>"$base/.lock"
  flock -w 600 9 || { echo "another SeyalRun operation is still running on this host"; finish 73; }
fi

if command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then pm=apt
elif command -v zypper >/dev/null 2>&1; then pm=zypper
elif command -v dnf >/dev/null 2>&1; then pm=dnf
elif command -v yum >/dev/null 2>&1; then pm=yum
else echo "no supported package manager (apt, dnf, yum, zypper)"; finish 69; fi
if [ "$op" != plan ] && command -v transactional-update >/dev/null 2>&1 && ! [ -w /usr ]; then
  echo "transactional (read-only) hosts are not supported"; finish 69
fi
# A guard that cannot run is not a guard: without these the checks below would pass
# on empty output.
for t in awk grep sed sort comm head tail base64 find sha256sum; do
  command -v "$t" >/dev/null 2>&1 || { echo "required tool missing on this host: $t"; finish 69; }
done
echo "op=$op package-manager=$pm repos=$mode items=${#items[@]}"

# ── package manager options ──────────────────────────────────────────────────
APT=(apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o APT::Color=0 -o Dpkg::Use-Pty=0)
RPMBASE=("$pm" --setopt=clean_requirements_on_remove=0)
REPOOPT=()
ZYP=(zypper --non-interactive --no-color)
ZREPO=()
if [ "$mode" = managed ]; then
  # Only the mirrors SeyalRun wrote are visible to this operation. The host's own
  # repo files are left exactly as they are.
  case "$pm" in
    apt)
      mkdir -p "$dir/sources"
      cp /etc/apt/sources.list.d/seyalrun-*.sources "$dir/sources/" 2>/dev/null || { echo "no managed repo on this host; apply repos first"; finish 66; }
      APT+=(-o Dir::Etc::sourcelist=/dev/null -o "Dir::Etc::sourceparts=$dir/sources") ;;
    dnf|yum)
      ls /etc/yum.repos.d/seyalrun-*.repo >/dev/null 2>&1 || { echo "no managed repo on this host; apply repos first"; finish 66; }
      REPOOPT=('--disablerepo=*' '--enablerepo=seyalrun-*') ;;
    zypper)
      for f in /etc/zypp/repos.d/seyalrun-*.repo; do [ -e "$f" ] && ZREPO+=(--repo "$(basename "$f" .repo)"); done
      [ "${#ZREPO[@]}" -gt 0 ] || { echo "no managed repo on this host; apply repos first"; finish 66; } ;;
  esac
fi

RPM=("${RPMBASE[@]}" "${REPOOPT[@]}" -y)             # applies
RPMDRY=("${RPMBASE[@]}" "${REPOOPT[@]}" --assumeno)  # never applies
snap() {
  if [ "$pm" = apt ]; then dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Architecture}\t${Version}\n' 2>/dev/null | awk -F'\t' '$1 ~ /^.i/ {print $2"\t"$3"\t"$4}'
  else rpm -qa --qf '%{NAME}\t%{ARCH}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' 2>/dev/null; fi | sort
}
payload() {
  # Changes as gzip+base64: run output keeps only its last few hundred lines.
  { printf 'V\t1\nM\t%s\n' "$pm"
    [ -f "$dir/skipped" ] && sed 's/^/H\t/' "$dir/skipped"
    if [ -f "$dir/before" ] && [ -f "$dir/after" ]; then
      comm -23 "$dir/before" "$dir/after" | sed 's/^/-\t/'
      comm -13 "$dir/before" "$dir/after" | sed 's/^/+\t/'
    fi
    [ -f "$dir/plan" ] && head -n 4000 "$dir/plan" | sed 's/^/P\t/'
    printf 'Z\tend\n'
  } > "$dir/payload"
  if command -v gzip >/dev/null 2>&1; then
    echo "SEYALRUN-PKG-BEGIN v1 gz"; gzip -c "$dir/payload" | base64 -w 4000
  else
    echo "SEYALRUN-PKG-BEGIN v1 raw"; base64 -w 4000 < "$dir/payload"
  fi
  echo "SEYALRUN-PKG-END"
}
refresh() {
  case "$pm" in
    apt)
      # apt-get update exits 0 when an index could not be fetched or its signature is
      # wrong and quietly keeps the old one. Its message is the only reliable signal
      # on every apt version this supports.
      "${APT[@]}" -qq update > "$dir/refresh" 2>&1; r=$?
      cat "$dir/refresh"
      if [ "$r" = 0 ] && grep -qE '^[WE]: .*(signature|[Ff]ailed to fetch|NO_PUBKEY|not signed|index files)|^Err:' "$dir/refresh"; then r=100; fi
      return "$r" ;;
    dnf|yum) "${RPM[@]}" -q makecache ;;            # -y: a repo key prompt would hang
    # No --gpg-auto-import-keys: trusting whatever key a repo offers is not this job's call.
    zypper) "${ZYP[@]}" refresh "${ZREPO[@]/--repo/-r}"; return $? ;;   # 106 = a repo was skipped: stale
  esac
}

# Items are name[:arch][=version]; turn them into what each manager expects.
spec() {
  local i="$1" v="" a=""
  case "$i" in *=*) v="${i#*=}"; i="${i%%=*}" ;; esac
  case "$i" in *:*) a="${i#*:}"; i="${i%%:*}" ;; esac
  case "$pm" in
    apt) printf '%s' "$i${a:+:$a}${v:+=$v}" ;;
    dnf|yum) printf '%s' "$i${v:+-$v}${a:+.$a}" ;;
    zypper) printf '%s' "$i${a:+.$a}${v:+=$v}" ;;
  esac
}
bare() { local i="${1%%=*}"; printf '%s' "${i%%:*}"; }
holds() {
  case "$pm" in
    apt) apt-mark showhold 2>/dev/null | sed 's/:.*//' ;;
    dnf|yum) "$pm" -q versionlock list 2>/dev/null | grep -v '^#' | sed -E 's/^[0-9]+://; s/-[0-9]+:.*//; s/-[^-]*-[^-]*$//' ;;
    zypper) zypper --non-interactive --no-color locks 2>/dev/null | awk -F'|' 'NR>2 {gsub(/ /,"",$2); if ($2 != "") print $2}' ;;
  esac
}
S=(); for i in "${items[@]}"; do case "$op" in repo_apply|proxy_apply|proxy_remove) ;; *) S+=("$(spec "$i")") ;; esac; done

# Upgrades and plans leave held packages alone, by name, instead of failing or lying.
if [ "$op" = upgrade ] || [ "$op" = plan ] || [ "$op" = rollback ]; then
  holds | sort -u > "$dir/holds"
  if [ -s "$dir/holds" ] && [ "$op" != rollback ]; then
    keep=()
    for i in "${items[@]}"; do
      if grep -qxF -- "$(bare "$i")" "$dir/holds"; then echo "held, skipped: $(bare "$i")"; bare "$i" >> "$dir/skipped"; echo >> "$dir/skipped"
      else keep+=("$(spec "$i")"); fi
    done
    [ -f "$dir/skipped" ] && sed -i '/^$/d' "$dir/skipped"
    S=("${keep[@]}")
    if [ "${#S[@]}" -eq 0 ]; then echo "every requested package is held"; payload; finish 65; fi
  fi
fi

# Every name must be exactly one package. apt-get turns an unknown name containing a dot
# into a regular expression and a trailing + or - into the opposite action; dnf and zypper
# fall back to globs and "provides". All of them would act on more than was asked for.
installed_names() { if [ "$pm" = apt ]; then dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 2>/dev/null | awk '$1 ~ /^.i/ {print $2}'; else rpm -qa --qf '%{NAME}\n' 2>/dev/null; fi | sort -u; }
available() {
  case "$pm" in
    apt) apt-cache "${APT[@]:1}" pkgnames "$1" 2>/dev/null ;;
    dnf|yum) "$pm" "${REPOOPT[@]}" -q list "$1" 2>/dev/null | awk '{print $1}' | sed 's/\.[^.]*$//' ;;
    zypper) zypper --non-interactive --no-color --no-refresh search --match-exact -t package "$1" 2>/dev/null | awk -F'|' '{gsub(/ /,"",$2); print $2}' ;;
  esac | grep -qxF -- "$1"
}
exact() {       # exact installed|available
  local i n; installed_names > "$dir/installed"
  [ -s "$dir/installed" ] || { echo "the installed package list could not be read"; return 1; }
  for i in "${items[@]}"; do
    n="$(bare "$i")"
    grep -qxF -- "$n" "$dir/installed" && continue
    [ "$1" = available ] && available "$n" && continue
    echo "no package is named exactly '$n'"; return 1
  done
}
case "$op" in plan|upgrade|remove|purge|hold|unhold|rollback) exact installed || finish 66 ;; esac

zyp_rc() {
  # 102 reboot needed, 106 a repo was skipped: done. 103: zypper updated itself, go again.
  # 107: an RPM scriptlet failed — packages are on disk but the host may be broken.
  case "$1" in
    0|102|106) return 0 ;;
    7) echo "zypper is locked (PackageKit is the usual cause)"; return 73 ;;
    104) echo "a package was not found in the enabled repos"; return 66 ;;
    107) echo "an RPM script failed; run 'zypper verify' on this host"; return 1 ;;
    *) return "$1" ;;
  esac
}
zyp() {
  local pass=1 r
  while :; do
    "${ZYP[@]}" "$@"; r=$?
    if [ "$r" = 103 ] && [ "$pass" -lt 3 ]; then pass=$((pass + 1)); echo "zypper updated itself, running again ($pass/3)"; continue; fi
    zyp_rc "$r"; return $?
  done
}
PROTECTED_RX='apt|bash|coreutils|coreutils-single|dbus|dnf|dpkg|filesystem|glibc|grep|grub2-common|init|kernel|kernel-core|kernel-default|libc6|libzypp|login|microdnf|openssh|openssh-server|pam|passwd|rpm|shadow|shadow-utils|sudo|systemd|systemd-sysv|util-linux|yum|zypper'
guard_removal() {
  # Refuse when the solver would ALSO take a protected package with it. Every word of
  # the dry run is compared: zypper lists removals wrapped, several to a line. A false
  # match only refuses, which is the safe direction.
  local out hit r
  out="$("$@" 2>&1 </dev/null)"; r=$?
  case "$pm:$r" in
    apt:0|zypper:0|zypper:102|zypper:106|dnf:0|dnf:1|yum:0|yum:1) ;;
    *) printf '%s\n' "$out" | tail -n 15; echo "refused: the dry run failed (exit $r)"; return 1 ;;
  esac
  if [ "$pm" = dnf ] || [ "$pm" = yum ]; then
    if printf '%s\n' "$out" | grep -qE '^No [Mm]atch for argument|^Error'; then
      printf '%s\n' "$out" | tail -n 15; echo "refused: not installed, or the dry run reported an error"; return 1
    fi
  fi
  hit="$(printf '%s\n' "$out" | tr -s ' \t' '\n\n' | sed 's/:.*//' | sort -u | grep -xE "$PROTECTED_RX" | head -n 3 | tr '\n' ' ')"
  [ -z "$hit" ] || { echo "refused: this would also remove protected package(s): $hit"; return 1; }
  if printf '%s\n' "$out" | grep -qF -- "linux-image-$(uname -r)"; then echo "refused: this would remove the running kernel"; return 1; fi
}

# apt scopes a key to its mirror (Signed-By). rpm has one key list for every repo, so a
# mirror's key must leave it together with the mirror. Only keys imported here are ever
# removed: one the host already trusted is not recorded.
# What an import adds is found by comparing the key list, so the list before it is kept on
# disk until the result is recorded: an interrupted import is accounted for next time.
rpm_keys() {
  # rpm prints nothing and exits 0 for a database it cannot read. An empty list would make
  # every key the host trusts look imported here, so the list must show bash, which runs this.
  local o; o="$(rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}\n' 2>/dev/null)" && printf '%s\n' "$o" | grep -q '^bash-[0-9]' ||
    { echo "the rpm database could not be read"; return 1; }
  # sort's status: a list cut short by a full disk must never be compared with a whole one.
  printf '%s\n' "$o" | grep '^gpg-pubkey-' | sort > "$1.tmp" && mv -f "$1.tmp" "$1" ||
    { echo "the rpm key list could not be written"; return 1; }
}
sync_rpm_keys() {       # STATE_DIR WANTED_FILES
  local state="$1" f s k r now wanted=""
  mkdir -p "$state" && chmod 700 "$state" || return 1
  while IFS= read -r f; do
    case "$f" in *.asc) s="$(sha256sum < "$f" | cut -d' ' -f1)"; [ -n "$s" ] || return 1; wanted="$wanted $s" ;; esac
  done < "$2"
  # Recorded first, forgotten last: a failure in between only records a key twice.
  record() { rpm_keys "$state/.after" && comm -13 "$state/.before.$1" "$state/.after" >> "$state/$1" && rm -f "$state/.before.$1" "$state/.after"; }
  for f in "$state"/.before.*; do
    [ -f "$f" ] && { record "${f##*/.before.}" || return 1; }
  done
  for f in "$state"/*; do
    [ -f "$f" ] || continue
    case " $wanted " in *" $(basename "$f") "*) continue ;; esac
    while IFS= read -r k; do
      case "$k" in gpg-pubkey-*) ;; *) continue ;; esac
      rpm_keys "$state/.now" || return 1
      now="$(cat "$state/.now")" || return 1
      case $'\n'"$now"$'\n' in *$'\n'"$k"$'\n'*) ;; *) continue ;; esac
      echo "no longer trusting $k"
      rpm -e --allmatches "$k" || { echo "could not remove the signing key $k of a removed mirror"; return 1; }
    done < "$f"
    rm -f -- "$f"
  done
  # After the removals: a key still used by another mirror comes back here.
  while IFS= read -r f; do
    case "$f" in *.asc) ;; *) continue ;; esac
    s="$(sha256sum < "$f" | cut -d' ' -f1)"
    rpm_keys "$state/.now" && mv -f "$state/.now" "$state/.before.$s" || { echo "the key record could not be written"; return 1; }
    rpm --import "$f"; r=$?
    record "$s" || return 1
    [ "$r" = 0 ] || { echo "the signing key $(basename "$f") could not be imported"; return 1; }
  done < "$2"
  rm -f "$state/.now"
}

# ── package proxy ────────────────────────────────────────────────────────────
# The proxy SeyalRun sets for the package manager. The host's own values are kept
# under PX_STATE before the first change and put back exactly by proxy_remove.
# "scope" records whether the setting was written for a rollout only (removed after
# it, and by any later rollout that has no proxy) or is kept. The login comes only
# from SECRETS; it is written with printf (a builtin: never in a process list) into
# files that are 0600 before it reaches them, and it is never printed.
PX_STATE="$(dirname "$base")/proxy"
PX_APT=/etc/apt/apt.conf.d/90seyalrun-proxy
PX_ZYP=/etc/sysconfig/proxy
PX_DNF_RX='^[ \t]*(proxy|proxy_username|proxy_password)[ \t]*='
PX_ZYP_RX='^[ \t]*(PROXY_ENABLED|HTTP_PROXY|HTTPS_PROXY|NO_PROXY)[ \t]*='
T=$'\t'; NL=$'\n'
cred_field() {  # ID u|p|eu|ep: one part of a vault login from the job's stdin
  local rest="$NL$SECRETS$NL" line u p eu
  case "$1" in ''|*[!A-Za-z0-9-]*) return 1 ;; esac
  case "$rest" in *"$NL$1$T"*) ;; *) return 1 ;; esac
  line="${rest#*"$NL$1$T"}"; line="${line%%"$NL"*}"
  u="${line%%"$T"*}"; line="${line#*"$T"}"
  p="${line%%"$T"*}"; line="${line#*"$T"}"
  eu="${line%%"$T"*}"
  case "$2" in
    u) printf '%s' "$u" | base64 -d ;;
    p) printf '%s' "$p" | base64 -d ;;
    eu) printf '%s' "$eu" ;;
    ep) printf '%s' "${line#*"$T"}" ;;
    *) return 1 ;;
  esac
}
fill_creds() {  # FILE: the vault logins in place of their @@SRCRED:id:field@@ marks. 2 = none in it
  local f="$1" s out="" mark id v
  s="$(cat "$f"; printf x)"; s="${s%x}"
  case "$s" in *@@SRCRED:*) ;; *) return 2 ;; esac
  chmod 600 "$f" || return 1
  while :; do
    case "$s" in *@@SRCRED:*) ;; *) break ;; esac
    out="$out${s%%@@SRCRED:*}"; s="${s#*@@SRCRED:}"
    mark="${s%%@@*}"; s="${s#*@@}"; id="${mark%%:*}"
    v="$(cred_field "$id" "${mark#*:}")" || { echo "the login of proxy credential $id was not handed over"; return 1; }
    out="$out$v"
  done
  printf '%s' "$out$s" > "$f"
}
fmode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null || echo 644; }
kv_edit() {     # FILE SECTION KEY_RX NEW OLD MODE
  # In SECTION of FILE ("" = the whole file) the lines matching KEY_RX go to OLD and
  # the lines of NEW take their place, right under the section header. Written to a
  # 0600 file next to FILE, given MODE and moved over it. MODE "" = only fill OLD.
  local f="$1" src="$1" tmp
  tmp="$(dirname "$f")/.$(basename "$f").seyalrun"
  [ -e "$f" ] || src=/dev/null
  # Created 0600 (umask), never chmod'ed after: a reader who opened a 0644 file keeps it.
  rm -f "$tmp" && (umask 077 && : > "$tmp") && chmod 600 "$tmp" || return 1
  awk -v sec="$2" -v rx="$3" -v new="$4" -v old="$5" '
    function ins(  l) { while ((getline l < new) > 0) print l; close(new); done = 1 }
    BEGIN { insec = (sec == ""); printf "" > old }
    /^[ \t]*\[/ { insec = (sec != "" && $0 ~ ("^[ \t]*\\[" sec "\\][ \t]*$")); print; if (insec && !done) ins(); next }
    insec && $0 ~ rx { print > old; next }
    { print }
    END { if (!done) { if (sec != "") print "[" sec "]"; ins() } close(old) }
  ' "$src" > "$tmp" || { rm -f "$tmp"; return 1; }
  if [ -z "$6" ]; then rm -f "$tmp"; return 0; fi
  chmod "$6" "$tmp" && mv -f "$tmp" "$f" || { rm -f "$tmp"; return 1; }
  if command -v restorecon >/dev/null 2>&1; then restorecon "$f" 2>/dev/null; fi
  return 0
}
px_set() {      # NAME FILE SECTION KEY_RX NEW LOGIN(0|1)
  local st="$PX_STATE" m
  if [ ! -f "$st/$1.orig" ]; then
    # The host's own values, kept before anything changes (an interrupted run keeps them too).
    if [ -e "$2" ]; then fmode "$2" > "$st/$1.mode.tmp"; else echo absent > "$st/$1.mode.tmp"; fi
    kv_edit "$2" "$3" "$4" /dev/null "$st/.$1.orig" "" && mv -f "$st/$1.mode.tmp" "$st/$1.mode" &&
      mv -f "$st/.$1.orig" "$st/$1.orig" || return 1
  fi
  m="$(cat "$st/$1.mode")"
  case "$m" in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) m=644 ;; esac
  [ "$6" = 1 ] && m=600
  kv_edit "$2" "$3" "$4" "$5" "$st/.$1.discard" "$m" || return 1
  rm -f "$st/.$1.discard"
}
px_unset() {    # NAME FILE SECTION KEY_RX
  local st="$PX_STATE" m was
  [ -f "$st/$1.orig" ] || return 0
  was="$(cat "$st/$1.mode" 2>/dev/null)"; m="$was"
  case "$m" in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) m=644 ;; esac
  kv_edit "$2" "$3" "$4" "$st/$1.orig" "$st/.$1.discard" "$m" || return 1
  # A file that only SeyalRun created goes again once nothing else is in it.
  if [ "$was" = absent ] && ! grep -qvE '^[[:space:]]*(\[main\])?[[:space:]]*$' "$2"; then rm -f -- "$2"; fi
  rm -f "$st/$1.orig" "$st/$1.mode" "$st/.$1.discard"
}
px_family() { case "$pm" in apt) echo apt ;; dnf|yum) echo dnf ;; zypper) echo zypper ;; esac; }
px_dnf_conf() {
  if [ -n "${PX_DNF:-}" ]; then printf '%s' "$PX_DNF"; return 0; fi
  local f=/etc/yum.conf
  [ "$pm" = dnf ] && [ -e /etc/dnf/dnf.conf ] && f=/etc/dnf/dnf.conf
  readlink -f "$f" 2>/dev/null || printf '%s' "$f"      # yum.conf is often a link to dnf.conf
}
px_remove() {   # rollout|any
  local sc
  case "$1" in rollout|any) ;; *) echo "refused: bad argument"; return 64 ;; esac
  [ -d "$PX_STATE" ] || { echo "no package proxy set by SeyalRun on this host"; return 0; }
  sc="$(cat "$PX_STATE/scope" 2>/dev/null)"
  if [ "$1" = rollout ] && [ "$sc" != rollout ]; then
    echo "no package proxy written for a rollout on this host${sc:+ (the kept setting stays)}"; return 0
  fi
  rm -f -- "$PX_APT" "$(dirname "$PX_APT")/.$(basename "$PX_APT").seyalrun" || return 73
  px_unset dnf "$(px_dnf_conf)" main "$PX_DNF_RX" || { echo "the dnf/yum proxy setting could not be restored"; return 73; }
  px_unset zyp "$PX_ZYP" "" "$PX_ZYP_RX" || { echo "the zypper proxy setting could not be restored"; return 73; }
  rm -f "$PX_STATE/scope"
  echo "package proxy removed; the host's own setting is back"
}
px_apply() {    # URL FAMILIES NO_PROXY|- SCOPE CREDENTIAL_ID|-
  local url="$1" fams="$2" np="$3" scope="$4" cred="$5" fam login=0 eu ep u p sch hp full new h m r=0
  case "$url" in http://?*|https://?*) ;; *) echo "refused: bad proxy URL"; return 64 ;; esac
  case "$url" in *[!]A-Za-z0-9.:/[-]*) echo "refused: bad proxy URL"; return 64 ;; esac
  case "${url#*://}" in */*) echo "refused: bad proxy URL"; return 64 ;; esac
  case "$fams" in ''|*[!a-z,]*) echo "refused: bad families"; return 64 ;; esac
  case "$np" in ''|*[!A-Za-z0-9.,:/-]*) echo "refused: bad no_proxy"; return 64 ;; esac
  case "$scope" in keep|rollout) ;; *) echo "refused: bad scope"; return 64 ;; esac
  case "$cred" in -) ;; ''|*[!A-Za-z0-9-]*) echo "refused: bad credential id"; return 64 ;; *) login=1 ;; esac
  fam="$(px_family)"
  case ",$fams," in *",$fam,"*) ;; *) echo "the proxy does not cover $fam"; px_remove rollout; return $? ;; esac
  mkdir -p "$PX_STATE" && chmod 700 "$PX_STATE" || { echo "cannot create $PX_STATE"; return 73; }
  sch="${url%%://*}"; hp="${url#*://}"; full="$url"
  if [ "$login" = 1 ]; then
    eu="$(cred_field "$cred" eu)" && ep="$(cred_field "$cred" ep)" ||
      { echo "the proxy login was not handed over to this operation"; return 65; }
    full="$sch://$eu:$ep@$hp"
  fi
  [ "$np" = - ] && np=""
  new="$PX_STATE/.new"; rm -f "$new"; (umask 077 && : > "$new") && chmod 600 "$new" || return 73
  case "$fam" in
    apt)
      { echo "// SeyalRun package proxy: written and removed by SeyalRun, do not edit."
        printf 'Acquire::http::Proxy "%s/";\nAcquire::https::Proxy "%s/";\n' "$full" "$full"
        set -f; IFS=,
        for h in $np; do
          # apt matches one host name exactly: no domains, no networks.
          case "$h" in */*|*:*) echo "note: apt cannot bypass the proxy for $h" >&2; continue ;; esac
          printf 'Acquire::http::Proxy::%s "DIRECT";\nAcquire::https::Proxy::%s "DIRECT";\n' "${h#.}" "${h#.}"
        done
        unset IFS; set +f
      } >> "$new" || r=73
      m=644; [ "$login" = 1 ] && m=600
      h="$(dirname "$PX_APT")/.$(basename "$PX_APT").seyalrun"
      [ "$r" = 0 ] && cp "$new" "$h" && chmod "$m" "$h" && mv -f "$h" "$PX_APT" || r=73 ;;
    dnf)
      printf 'proxy=%s\n' "$url" >> "$new" || r=73
      if [ "$login" = 1 ]; then
        u="$(cred_field "$cred" u)" && p="$(cred_field "$cred" p)" || { rm -f "$new"; echo "the proxy login was not handed over"; return 65; }
        printf 'proxy_username=%s\nproxy_password=%s\n' "$u" "$p" >> "$new" || r=73
        u=; p=
      fi
      [ -z "$np" ] || echo "note: dnf and yum have no no_proxy setting; it is not applied on this host"
      [ "$r" = 0 ] && { px_set dnf "$(px_dnf_conf)" main "$PX_DNF_RX" "$new" "$login" || r=73; } ;;
    zypper)
      h="localhost, 127.0.0.1${np:+, }${np//,/, }"
      printf 'PROXY_ENABLED="yes"\nHTTP_PROXY="%s"\nHTTPS_PROXY="%s"\nNO_PROXY="%s"\n' "$full" "$full" "$h" >> "$new" || r=73
      [ "$r" = 0 ] && { px_set zyp "$PX_ZYP" "" "$PX_ZYP_RX" "$new" "$login" || r=73; } ;;
  esac
  rm -f "$new"; full=; eu=; ep=
  [ "$r" = 0 ] || { echo "the proxy setting could not be written"; return "$r"; }
  printf '%s\n' "$scope" > "$PX_STATE/scope" || return 73
  echo "package proxy for $fam: $sch://$hp (login: $([ "$login" = 1 ] && echo vault credential || echo none); $scope)"
}

snap > "$dir/before"
rc=0
case "$op" in
  refresh) refresh; rc=$? ;;

  plan)
    refresh || echo "warning: metadata refresh failed; planning from cached metadata"
    case "$pm" in
      apt) "${APT[@]}" -s install --only-upgrade --no-remove "${S[@]}" > "$dir/plan" 2>&1; rc=$? ;;
      dnf|yum)
        "${RPMDRY[@]}" upgrade "${S[@]}" > "$dir/plan" 2>&1; rc=$?
        # --assumeno declines its own transaction with exit 1; only a real error is one.
        if [ "$rc" = 1 ] && ! grep -qE '^(Error:|Error: )|^No match for argument|nothing provides|Failed to download metadata' "$dir/plan"; then rc=0; fi ;;
      zypper) "${ZYP[@]}" update --dry-run --auto-agree-with-licenses "${ZREPO[@]}" "${S[@]}" > "$dir/plan" 2>&1; zyp_rc $?; rc=$? ;;
    esac
    tail -n 60 "$dir/plan" ;;

  upgrade)
    if ! refresh; then
      echo "metadata refresh failed; not patching from stale metadata"; payload; finish 74
    fi
    case "$pm" in
      # --no-remove: an upgrade that needs to remove something is a decision for a person.
      apt) "${APT[@]}" -y install --only-upgrade --no-remove "${S[@]}"; rc=$? ;;
      dnf|yum) "${RPM[@]}" upgrade "${S[@]}"; rc=$? ;;
      zypper)
        # "update" ignores a version; a pinned name=version needs "install". Both by plain name.
        P=(); U=(); for i in "${S[@]}"; do case "$i" in *=*) P+=("$i") ;; *) U+=("$i") ;; esac; done
        [ "${#P[@]}" -eq 0 ] || { zyp install --name --auto-agree-with-licenses "${ZREPO[@]}" "${P[@]}"; rc=$?; }
        [ "$rc" != 0 ] || [ "${#U[@]}" -eq 0 ] || { zyp update --auto-agree-with-licenses "${ZREPO[@]}" "${U[@]}"; rc=$?; } ;;
    esac ;;

  install|pin)
    refresh || { echo "metadata refresh failed"; payload; finish 74; }
    exact available || finish 66
    case "$pm" in
      apt) x=(); [ "$op" = pin ] && x=(--allow-downgrades); "${APT[@]}" -y install --no-remove "${x[@]}" "${S[@]}"; rc=$? ;;
      dnf|yum)
        "${RPM[@]}" install "${S[@]}"; rc=$?
        if [ "$op" = pin ] && [ "$rc" = 0 ]; then
          for i in "${items[@]}"; do v="${i#*=}"; rpm -q --qf '%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' "$(bare "$i")" | grep -qxF -- "$v" || { "${RPM[@]}" downgrade "$(spec "$i")" || rc=$?; }; done
        fi ;;
      zypper) x=(); [ "$op" = pin ] && x=(--oldpackage); zyp install --name --auto-agree-with-licenses "${x[@]}" "${ZREPO[@]}" "${S[@]}"; rc=$? ;;
    esac
    if [ "$op" = pin ] && [ "$rc" = 0 ]; then
      B=(); for i in "${items[@]}"; do B+=("$(bare "$i")"); done
      case "$pm" in
        apt) apt-mark hold "${B[@]}" || rc=$? ;;
        dnf|yum) "$pm" -y versionlock add "${B[@]}" || { echo "the versionlock plugin is not installed"; rc=69; } ;;
        zypper) "${ZYP[@]}" addlock "${B[@]}" || rc=$? ;;
      esac
    fi ;;

  remove|purge)
    case "$pm" in
      apt) guard_removal "${APT[@]}" -s "$op" "${S[@]}" || finish 65
           "${APT[@]}" -y "$op" "${S[@]}"; rc=$? ;;
      dnf|yum) guard_removal "${RPMDRY[@]}" remove "${S[@]}" || finish 65
           "${RPM[@]}" remove "${S[@]}"; rc=$? ;;
      zypper) guard_removal "${ZYP[@]}" remove --dry-run "${S[@]}" || finish 65
           zyp remove "${S[@]}"; rc=$? ;;
    esac ;;

  hold|unhold)
    case "$pm:$op" in
      apt:*) apt-mark "$op" "${S[@]}"; rc=$? ;;
      dnf:hold|yum:hold) "$pm" -y versionlock add "${S[@]}"; rc=$? ;;
      dnf:unhold|yum:unhold) "$pm" -y versionlock delete "${S[@]}"; rc=$? ;;
      zypper:hold) "${ZYP[@]}" addlock "${S[@]}"; rc=$? ;;
      zypper:unhold) "${ZYP[@]}" removelock "${S[@]}"; rc=$? ;;
    esac
    case "$pm" in dnf|yum) [ "$rc" = 0 ] || { echo "holding needs the dnf/yum versionlock plugin"; rc=69; } ;; esac ;;

  rollback)
    # Back to the recorded versions. Kernels install side by side: never downgraded here.
    K=(); for i in "${items[@]}"; do case "$(bare "$i")" in kernel|kernel-*|linux-image-*|linux-modules-*|linux-headers-*) echo "kernel left in place: $(bare "$i")"; bare "$i" >> "$dir/skipped"; echo >> "$dir/skipped" ;; *) K+=("$(spec "$i")") ;; esac; done
    [ -f "$dir/skipped" ] && sed -i '/^$/d' "$dir/skipped"
    if [ "${#K[@]}" -gt 0 ]; then
      refresh || echo "warning: metadata refresh failed"
      case "$pm" in
        apt) "${APT[@]}" -y install --allow-downgrades --no-remove "${K[@]}"; rc=$? ;;
        dnf|yum) "${RPM[@]}" downgrade "${K[@]}"; rc=$? ;;
        zypper) zyp install --name --oldpackage "${ZREPO[@]}" "${K[@]}"; rc=$? ;;
      esac
    fi ;;

  proxy_apply) px_apply "${items[@]}"; rc=$? ;;
  proxy_remove) px_remove "${items[0]}"; rc=$? ;;

  repo_apply)
    want="$dir/want"; : > "$want"
    case "$pm" in
      apt) rdir=/etc/apt/sources.list.d; kdir=/etc/apt/keyrings; fam=deb; pat='seyalrun-*.sources' ;;
      dnf|yum) rdir=/etc/yum.repos.d; kdir=/etc/pki/rpm-gpg; fam=rpm; pat='seyalrun-*.repo' ;;
      zypper) rdir=/etc/zypp/repos.d; kdir=/etc/zypp/seyalrun-keys; fam=zypp; pat='seyalrun-*.repo' ;;
    esac
    xconf=; [ "$pm" = apt ] && xconf='/etc/apt/apt.conf.d/seyalrun-*.conf'
    mkdir -p "$rdir" "$kdir"
    for i in "${items[@]}"; do
      t="${i%%:*}"; rest="${i#*:}"; f="${rest%%:*}"; b="${rest#*:}"
      case "$f" in seyalrun-*) ;; *) echo "bad file name"; finish 64 ;; esac
      case "$f" in */*) echo "bad file name"; finish 64 ;; esac
      if [ "$t" = key ]; then d="$kdir"; elif [ "$t" = "$fam" ]; then d="$rdir"
      elif [ "$t" = aptconf ] && [ "$pm" = apt ]; then d=/etc/apt/apt.conf.d       # a mirror's own proxy
      else echo "repo family $t does not fit this host ($fam)"; finish 65; fi
      # 0600 from creation: a mirror file may get a proxy login filled in below, and a
      # reader who opened it while it was 0644 would keep that file open.
      rm -f "$d/.$f.tmp"; (umask 077 && printf '%s' "$b" | base64 -d > "$d/.$f.tmp") || finish 73
      # A mirror reached through a proxy with a login: 0600, filled in from the job's stdin.
      fill_creds "$d/.$f.tmp"; r=$?
      case "$r" in 0) ;; 2) chmod 644 "$d/.$f.tmp" || finish 73 ;; *) rm -f "$d/.$f.tmp"; finish 65 ;; esac
      mv -f "$d/.$f.tmp" "$d/$f" || finish 73
      echo "$d/$f" >> "$want"
    done
    chmod 755 "$kdir"
    for f in "$rdir"/$pat "$kdir"/seyalrun-*.asc $xconf; do
      [ -e "$f" ] && ! grep -qxF -- "$f" "$want" && { echo "removing $f"; rm -f -- "$f"; }
    done
    # After the files: a key that cannot be removed must not keep its mirror in use.
    if [ "$pm" != apt ]; then sync_rpm_keys "$(dirname "$base")/rpm-keys" "$want" || finish 65; fi
    if [ "${#items[@]}" -gt 0 ]; then
      mode=managed
      case "$pm" in
        apt) mkdir -p "$dir/sources"; cp "$rdir"/seyalrun-*.sources "$dir/sources/"; APT+=(-o Dir::Etc::sourcelist=/dev/null -o "Dir::Etc::sourceparts=$dir/sources") ;;
        dnf|yum) RPM+=('--disablerepo=*' '--enablerepo=seyalrun-*') ;;
        zypper) for f in "$rdir"/seyalrun-*.repo; do ZREPO+=(--repo "$(basename "$f" .repo)"); done ;;
      esac
      refresh || { echo "the repos were written but could not be read"; rc=74; }
    fi ;;
  *) echo "unknown op"; finish 64 ;;
esac

snap > "$dir/after"
if [ "$pm" = apt ] && [ "$op" != plan ]; then
  a="$(dpkg --audit 2>/dev/null | head -5)"
  [ -z "$a" ] || { echo "dpkg reports unfinished packages:"; echo "$a"; [ "$rc" = 0 ] && rc=1; }
fi
payload
echo "exit=$rc"
finish "$rc"
