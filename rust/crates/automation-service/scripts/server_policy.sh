# SeyalRun server-policy worker (3.0 M5). Fixed in the image; the spec it reads is
# rendered and validated by libs/serverpolicy, and validated AGAIN here.
#
#   bash -s -- --direct OP LOGIN AUTH SPEC     policy_check: read-only, report on stdout
#   bash run.sh DIR                           policy_apply: detached by host_op_launcher.sh,
#                                             arguments in DIR/args (OP LOGIN AUTH SPEC)
#
# SPEC is base64 of tab-separated records. No field is ever pasted into a command
# string: names match strict patterns, file contents stay base64 until written to a
# file, and every expansion is quoted.
#
# Apply = check, refuse if anything is in error (nothing changed), back up and fix
# only what drifted, check again. A second apply finds nothing to fix.
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077

if [ "$1" = "--direct" ]; then
  shift
  A=("$@")
  [ "$(id -u)" = 0 ] || { echo "root is required (connected as $(id -un), sudo did not give root)"; exit 77; }
  mkdir -p /var/lib/seyalrun/policy-check && chmod 700 /var/lib/seyalrun /var/lib/seyalrun/policy-check || exit 73
  W="$(mktemp -d /var/lib/seyalrun/policy-check/run.XXXXXXXX)" || exit 73
  finish() { rm -rf -- "$W"; exit "$1"; }
else
  dir="$1"
  mkdir "$dir/started" 2>/dev/null || exit 0      # another launch of this token won
  echo "$$" > "$dir/pid"
  printf '%s.%s' "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" "$(sed 's/.*) //' /proc/1/stat 2>/dev/null | cut -d' ' -f20)" > "$dir/marker"
  exec >>"$dir/log" 2>&1 </dev/null
  finish() { echo "$1" > "$dir/rc.tmp"; mv -f "$dir/rc.tmp" "$dir/rc"; exit "$1"; }
  trap 'rc=$?; [ -f "$dir/rc" ] || { echo "${rc:-70}" > "$dir/rc"; }' EXIT
  mapfile -t A < "$dir/args"
  W="$dir/w"; rm -rf -- "$W"; mkdir -p "$W" || finish 73
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$(dirname "$dir")/.lock"
    flock -w 600 9 || { echo "another SeyalRun operation is still running on this host"; finish 73; }
  fi
fi

op="${A[0]}"; login="${A[1]}"; auth="${A[2]}"; spec="${A[3]}"
NAME_RE='^[a-z_][a-z0-9_-]{0,31}$'
LIST_RE='^[a-z_][a-z0-9_-]{0,31}(,[a-z_][a-z0-9_-]{0,31})*$'
B64_RE='^[A-Za-z0-9+/]+=*$'
SHELL_RE='^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$'
HOME_RE='^/(home|srv|opt|var/lib)/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$'
FILE_RE='^/(etc|opt|srv|var/lib/[A-Za-z0-9_][A-Za-z0-9_.-]*)(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+$'
PROTECTED_RE='^(/etc/sudo|/etc/ssh|/etc/pam\.d|/etc/security|/etc/shadow|/etc/gshadow|/etc/passwd|/etc/group|/etc/nsswitch\.conf|/etc/login\.defs|/etc/cron|/etc/anacrontab|/etc/systemd|/etc/profile|/etc/environment|/etc/ld\.so|/etc/rc\.d|/etc/init\.d|/var/lib/seyalrun)'
SUDOERS=/etc/sudoers.d/90-seyalrun
DROPIN=/etc/ssh/sshd_config.d/00-seyalrun.conf
SSHD_MAIN=/etc/ssh/sshd_config
BEGIN_MARK="# BEGIN SeyalRun managed block (do not edit)"
END_MARK="# END SeyalRun managed block"

refuse() { echo "refused: $1"; finish 65; }
case "$op" in policy_check|policy_apply) ;; *) refuse "unknown operation" ;; esac
[[ "$login" =~ $NAME_RE ]] || refuse "invalid login name"
case "$auth" in publickey|password) ;; *) refuse "invalid auth method" ;; esac
[[ "$spec" =~ $B64_RE ]] || refuse "the policy spec is not base64"
for t in awk base64 sha256sum getent grep gzip mktemp paste sed sort stat useradd usermod groupadd groupmod gpasswd chage readlink; do
  command -v "$t" >/dev/null 2>&1 || refuse "required tool missing on this host: $t"
done

# Byte-for-byte comparison without cmp(1): diffutils is absent from minimal EL9 images,
# coreutils is not. Both files must exist; the hash covers every byte.
same_file() {
  [ -f "$1" ] && [ -f "$2" ] || return 1
  [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]
}
printf '%s' "$spec" | base64 -d > "$W/spec" 2>/dev/null || refuse "the policy spec is not base64"

enc() { printf '%s' "$1" | base64 -w0; }
encf() { if [ -f "$1" ]; then head -c 16384 -- "$1" | base64 -w0; fi; }
REPORT="$W/report"; : > "$REPORT"
ERRORS=0; DRIFTS=0; CHANGED=0; FAILED=0
# item SECTION KEY STATUS EXPECTED ACTUAL NOTE        (strings)
item() {
  printf 'I\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(enc "$4")" "$(enc "$5")" "$(enc "$6")" >> "$REPORT"
  case "$3" in error) ERRORS=$((ERRORS + 1)); echo "error: $1 $2: $6" ;; drift) DRIFTS=$((DRIFTS + 1)) ;; esac
}
# itemf SECTION KEY STATUS EXPECTED_FILE ACTUAL_FILE NOTE   (file contents, either may be absent)
itemf() {
  printf 'I\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(encf "$4")" "$(encf "$5")" "$(enc "$6")" >> "$REPORT"
  case "$3" in error) ERRORS=$((ERRORS + 1)); echo "error: $1 $2: $6" ;; drift) DRIFTS=$((DRIFTS + 1)) ;; esac
}
changed() { printf 'X\t%s\t%s\t%s\n' "$1" "$2" "$(enc "$3")" >> "$REPORT"; CHANGED=$((CHANGED + 1)); echo "changed $1 $2: $3"; }
failed() { printf 'X\t%s\t%s\t%s\n' "$1" "$2" "$(enc "FAILED: $3")" >> "$REPORT"; FAILED=$((FAILED + 1)); echo "FAILED $1 $2: $3"; }

# ── the spec ─────────────────────────────────────────────────────────────────
U_NAME=(); U_UID=(); U_SHELL=(); U_HOME=(); U_LOCK=(); U_GROUPS=(); U_KEYS=()
G_NAME=(); G_GID=(); G_MEM=()
E_KEY=(); E_VAL=(); P_PART=(); P_KEY=(); P_VAL=(); F_PATH=(); F_OWN=(); F_GRP=(); F_MODE=()
M_USERS=0; S_SET=0; S_VAL=""; D_SET=0; D_VAL=""
pkey_ok() {
  case "$1:$2" in
    login_defs:PASS_MAX_DAYS|login_defs:PASS_MIN_DAYS|login_defs:PASS_WARN_AGE) return 0 ;;
    pwquality:minlen|pwquality:dcredit|pwquality:ucredit|pwquality:lcredit|pwquality:ocredit|pwquality:minclass) return 0 ;;
    pwquality:maxrepeat|pwquality:maxclassrepeat|pwquality:difok|pwquality:retry) return 0 ;;
    faillock:deny|faillock:unlock_time|faillock:fail_interval) return 0 ;;
  esac
  return 1
}
n=0
while IFS=$'\t' read -r t f1 f2 f3 f4 f5 f6 f7 extra; do
  n=$((n + 1))
  [ -z "$extra" ] || refuse "spec line $n has too many fields"
  case "$t" in
    V) [ "$f1" = 1 ] || refuse "unsupported spec version" ;;
    M) [ "$f1" = users ] || refuse "spec line $n: bad section marker"; M_USERS=1 ;;
    U)
      [[ "$f1" =~ $NAME_RE ]] || refuse "spec line $n: bad user name"
      [ "$f2" = - ] || [[ "$f2" =~ ^[0-9]{4,5}$ ]] || refuse "spec line $n: bad uid"
      [ "$f3" = - ] || { [[ "$f3" =~ $SHELL_RE ]] && [[ "$f3" != *..* ]]; } || refuse "spec line $n: bad shell"
      [ "$f4" = - ] || { [[ "$f4" =~ $HOME_RE ]] && [[ "$f4" != */.* ]]; } || refuse "spec line $n: bad home"
      case "$f5" in 0|1) ;; *) refuse "spec line $n: bad locked flag" ;; esac
      [ "$f6" = - ] || [ "$f6" = '!' ] || [[ "$f6" =~ $LIST_RE ]] || refuse "spec line $n: bad group list"
      [ "$f7" = - ] || [ "$f7" = '!' ] || [[ "$f7" =~ $B64_RE ]] || refuse "spec line $n: bad key list"
      U_NAME+=("$f1"); U_UID+=("$f2"); U_SHELL+=("$f3"); U_HOME+=("$f4"); U_LOCK+=("$f5"); U_GROUPS+=("$f6"); U_KEYS+=("$f7") ;;
    G)
      [[ "$f1" =~ $NAME_RE ]] || refuse "spec line $n: bad group name"
      [ "$f2" = - ] || [[ "$f2" =~ ^[0-9]{4,5}$ ]] || refuse "spec line $n: bad gid"
      [ "$f3" = '!' ] || [[ "$f3" =~ $LIST_RE ]] || refuse "spec line $n: bad member list"
      G_NAME+=("$f1"); G_GID+=("$f2"); G_MEM+=("$f3") ;;
    S) { [ "$f1" = '!' ] || [[ "$f1" =~ $B64_RE ]]; } || refuse "spec line $n: bad sudoers content"; S_SET=1; S_VAL="$f1" ;;
    D) { [ "$f1" = '!' ] || [[ "$f1" =~ $B64_RE ]]; } || refuse "spec line $n: bad sshd content"; D_SET=1; D_VAL="$f1" ;;
    E)
      [[ "$f1" =~ ^[a-z][a-z0-9]{2,40}$ ]] && [[ "$f2" =~ $B64_RE ]] || refuse "spec line $n: bad sshd keyword"
      E_KEY+=("$f1"); E_VAL+=("$(printf '%s' "$f2" | base64 -d)") ;;
    P)
      pkey_ok "$f1" "$f2" && [[ "$f3" =~ ^-?[0-9]{1,6}$ ]] || refuse "spec line $n: bad password setting"
      P_PART+=("$f1"); P_KEY+=("$f2"); P_VAL+=("$f3") ;;
    F)
      [[ "$f1" =~ $FILE_RE ]] && [[ "$f1" != */.* ]] || refuse "spec line $n: path outside the allowed directories"
      [[ "$f1" =~ $PROTECTED_RE ]] && refuse "spec line $n: $f1 is not managed through files"
      { [ "$f2" = - ] || [ "$f2" = root ] || [[ "$f2" =~ $NAME_RE ]]; } || refuse "spec line $n: bad owner"
      { [ "$f3" = - ] || [ "$f3" = root ] || [[ "$f3" =~ $NAME_RE ]]; } || refuse "spec line $n: bad group"
      { [ "$f4" = - ] || [[ "$f4" =~ ^0[0-7]{3}$ ]]; } || refuse "spec line $n: bad mode"
      F_PATH+=("$f1"); F_OWN+=("$f2"); F_GRP+=("$f3"); F_MODE+=("$f4") ;;
    *) refuse "spec line $n: unknown record" ;;
  esac
done < "$W/spec"

UID_MIN="$(awk '$1=="UID_MIN"{v=$2} END{print v}' /etc/login.defs 2>/dev/null)"
[[ "$UID_MIN" =~ ^[0-9]+$ ]] && [ "$UID_MIN" -ge 500 ] || UID_MIN=1000
GID_MIN="$(awk '$1=="GID_MIN"{v=$2} END{print v}' /etc/login.defs 2>/dev/null)"
[[ "$GID_MIN" =~ ^[0-9]+$ ]] && [ "$GID_MIN" -ge 500 ] || GID_MIN=1000
TODAY=$(( $(date +%s) / 86400 ))

in_list() { case ",$2," in *",$1,"*) return 0 ;; esac; return 1; }
listed_user() { local u; for u in "${U_NAME[@]}"; do [ "$u" = "$1" ] && return 0; done; return 1; }
policy_group() { local g; for g in "${G_NAME[@]}"; do [ "$g" = "$1" ] && return 0; done; return 1; }

BK=""
ensure_bk() {
  [ -n "$BK" ] && return 0
  BK="/var/lib/seyalrun/policy-backups/$(date -u +%Y%m%dT%H%M%SZ)-$$"
  mkdir -p "$BK" && chmod 700 /var/lib/seyalrun/policy-backups "$BK" || return 1
  printf 'B\t%s\n' "$BK" >> "$REPORT"
}
backup() {     # every file is copied once per run, before its first change
  local f="$1"
  ensure_bk || return 1
  [ -e "$f" ] || { printf '%s\n' "$f" >> "$BK/absent-before"; return 0; }
  [ -e "$BK$f" ] && return 0
  cp -a --parents -- "$f" "$BK/"
}
prune_backups() {
  local d i=0
  for d in $(ls -1dt /var/lib/seyalrun/policy-backups/*/ 2>/dev/null); do
    i=$((i + 1)); [ "$i" -gt 30 ] && rm -rf -- "$d"
  done
}
# Root only ever writes into directories nobody else can change: DIR and every parent are
# real directories owned by root and not writable by group or others. Otherwise a user who
# can write there could swap a name for a symlink between a check and the write, and root
# would follow it (cat >, chown and chmod all do). Paths inside home directories are
# written as their owner instead (user_sh).
root_dir_ok() {
  local d="$1" st perms
  [ "$(readlink -f -- "$d")" = "$d" ] || return 1
  while :; do
    [ -L "$d" ] && return 1
    st="$(stat -c '%u %A' -- "$d" 2>/dev/null)" || return 1
    perms="${st#* }"
    [ "${st%% *}" = 0 ] && [ "${perms:0:1}" = d ] && [ "${perms:5:1}" != w ] && [ "${perms:8:1}" != w ] || return 1
    [ "$d" = / ] && return 0
    d="$(dirname -- "$d")"
  done
}
# write_file TARGET SOURCE MODE OWNER GROUP — atomic: a fresh mktemp name in the same
# root-only directory, owner and mode set on it, then renamed over the target.
write_file() {
  local target="$1" src="$2" dir tmp
  dir="$(dirname -- "$target")"
  root_dir_ok "$dir" || { echo "refused to write $target: $dir or a parent is not a root-only directory" >&2; return 1; }
  [ -L "$target" ] && { echo "refused to write $target: it is a symbolic link" >&2; return 1; }
  tmp="$(mktemp -- "$dir/.seyalrun.XXXXXX")" || return 1
  if cat -- "$src" > "$tmp" && chown -h "$4:$5" -- "$tmp" && chmod "$3" -- "$tmp" && [ ! -L "$target" ] \
     && mv -f -- "$tmp" "$target"; then
    return 0
  fi
  rm -f -- "$tmp"; return 1
}
restore() {    # put a file back as it was before this run
  local f="$1"
  if [ -n "$BK" ] && [ -e "$BK$f" ]; then cp -a -- "$BK$f" "$f"
  elif [ -n "$BK" ] && grep -qxF -- "$f" "$BK/absent-before" 2>/dev/null; then rm -f -- "$f"; fi
}

# ── users ────────────────────────────────────────────────────────────────────
supp_groups() {   # a user's supplementary groups from the group database, sorted, comma-separated
  getent group | awk -F: -v u="$1" '{ n = split($4, m, ","); for (i = 1; i <= n; i++) if (m[i] == u) { print $1; break } }' | sort -u | paste -sd, -
}
shell_ok() {
  case "$1" in /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) [ -x "$1" ]; return ;; esac
  [ -x "$1" ] && grep -qxF -- "$1" /etc/shells 2>/dev/null
}
# Problems that make a user record impossible to apply here. Prints them; empty = fine.
user_problems() {
  local i="$1" name="${U_NAME[$i]}" g other
  [ "$name" = "$login" ] && echo "SeyalRun logs in to this host as $name; a policy cannot manage that account"
  if [ "${U_SHELL[$i]}" != - ] && ! shell_ok "${U_SHELL[$i]}"; then echo "shell ${U_SHELL[$i]} is not installed or not listed in /etc/shells"; fi
  if [ "${U_UID[$i]}" != - ]; then
    other="$(getent passwd "${U_UID[$i]}" | cut -d: -f1)"
    [ -n "$other" ] && [ "$other" != "$name" ] && echo "uid ${U_UID[$i]} already belongs to $other"
  fi
  if [ "${U_GROUPS[$i]}" != - ] && [ "${U_GROUPS[$i]}" != '!' ]; then
    for g in ${U_GROUPS[$i]//,/ }; do
      getent group "$g" >/dev/null || policy_group "$g" || echo "group $g does not exist on this host and is not in the policy"
    done
  fi
  if ! getent passwd "$name" >/dev/null && [ "${U_HOME[$i]}" != - ] && [ ! -d "$(dirname "${U_HOME[$i]}")" ]; then
    echo "the parent of home ${U_HOME[$i]} does not exist"
  fi
}
user_locked() {   # 1 when the account is expired (no login of any kind), else 0
  local exp
  exp="$(getent shadow "$1" | cut -d: -f8)"
  if [[ "$exp" =~ ^[0-9]+$ ]] && [ "$exp" -le "$TODAY" ]; then echo 1; else echo 0; fi
}
# user_sh NAME HOME SCRIPT — runs a fixed SCRIPT with /bin/sh AS the account, never as root,
# with SR_HOME in the environment and stdin passed through. Whatever the user does to
# their own home (symlinks, races), the script can only reach what they could anyway.
user_sh() {
  local u="$1" h="$2" script="$3"
  if command -v runuser >/dev/null 2>&1; then SR_HOME="$h" runuser -u "$u" -- /bin/sh -c "$script"
  else SR_HOME="$h" su -s /bin/sh -c "$script" "$u"; fi
}
# Read as the user. Prints one line: "absent", "present OWNER MODE", or a problem.
KEYS_STATE='cd -- "$SR_HOME" 2>/dev/null || { echo "home directory $SR_HOME is missing"; exit 0; }
[ -L .ssh ] && { echo "$SR_HOME/.ssh is a symbolic link; refused"; exit 0; }
[ -L .ssh/authorized_keys ] && { echo "$SR_HOME/.ssh/authorized_keys is a symbolic link; refused"; exit 0; }
[ -e .ssh/authorized_keys ] || { echo absent; exit 0; }
[ -f .ssh/authorized_keys ] || { echo "$SR_HOME/.ssh/authorized_keys is not a regular file; refused"; exit 0; }
echo "present $(stat -c "%U %a" .ssh/authorized_keys)"'
KEYS_READ='cd -- "$SR_HOME" && [ ! -L .ssh ] && [ ! -L .ssh/authorized_keys ] && cat .ssh/authorized_keys'
KEYS_WRITE='umask 077; cd -- "$SR_HOME" || exit 1
[ -L .ssh ] && { echo ".ssh is a symbolic link; refused" >&2; exit 1; }
mkdir -p .ssh && chmod 700 .ssh || exit 1
t="$(mktemp .ssh/.ak.XXXXXX)" || exit 1
if cat > "$t" && chmod 600 "$t" && mv -f "$t" .ssh/authorized_keys; then exit 0; fi
rm -f "$t"; exit 1'
keys_file_state() {   # NAME HOME — prints the problem with ~/.ssh, or nothing
  [ -d "$2" ] && [ ! -L "$2" ] || { echo "home directory $2 is missing"; return; }
  case "$(user_sh "$1" "$2" "$KEYS_STATE" 2>&1)" in
    absent|present\ *) ;;
    *) user_sh "$1" "$2" "$KEYS_STATE" 2>&1 | head -n 1 ;;
  esac
}
user_one() {
  local mode="$1" i="$2" name="${U_NAME[$i]}" ent uid gid home shell p want have args
  p="$(user_problems "$i")"
  ent="$(getent passwd "$name")"
  if [ -n "$ent" ]; then
    uid="$(printf '%s' "$ent" | cut -d: -f3)"
    if ! [[ "$uid" =~ ^[0-9]+$ ]] || [ "$uid" -lt "$UID_MIN" ] || [ "$uid" -ge 60000 ]; then
      item users "$name" error "a managed account" "uid $uid" "system account; system accounts are never managed"; return
    fi
  fi
  if [ -n "$p" ]; then item users "$name" error "" "" "$p"; return; fi
  if [ -z "$ent" ]; then
    if [ "$mode" = check ]; then
      item users "$name" drift "present (password-locked)" "absent" "will be created"; return
    fi
    args=(-m)
    [ "${U_UID[$i]}" != - ] && args+=(-u "${U_UID[$i]}")
    [ "${U_SHELL[$i]}" != - ] && args+=(-s "${U_SHELL[$i]}")
    [ "${U_HOME[$i]}" != - ] && args+=(-d "${U_HOME[$i]}")
    if useradd "${args[@]}" -- "$name" && usermod -L -- "$name"; then
      changed users "$name" "created, password locked"
    else
      failed users "$name" "useradd failed"; return
    fi
    ent="$(getent passwd "$name")"
  fi
  IFS=: read -r _ _ uid gid _ home shell <<< "$ent"
  if [ "${U_UID[$i]}" != - ] && [ "$uid" != "${U_UID[$i]}" ]; then
    if [ "$mode" = check ]; then item users "$name/uid" drift "${U_UID[$i]}" "$uid" ""
    else backup /etc/passwd; usermod -u "${U_UID[$i]}" -- "$name" && changed users "$name/uid" "$uid -> ${U_UID[$i]}" || failed users "$name/uid" "usermod -u failed"; fi
  fi
  if [ "${U_SHELL[$i]}" != - ] && [ "$shell" != "${U_SHELL[$i]}" ]; then
    if [ "$mode" = check ]; then item users "$name/shell" drift "${U_SHELL[$i]}" "$shell" ""
    else backup /etc/passwd; usermod -s "${U_SHELL[$i]}" -- "$name" && changed users "$name/shell" "$shell -> ${U_SHELL[$i]}" || failed users "$name/shell" "usermod -s failed"; fi
  fi
  if [ "${U_HOME[$i]}" != - ] && [ "$home" != "${U_HOME[$i]}" ]; then
    if [ "$mode" = check ]; then item users "$name/home" drift "${U_HOME[$i]}" "$home" "the directory is not moved"
    else backup /etc/passwd; usermod -d "${U_HOME[$i]}" -- "$name" && changed users "$name/home" "$home -> ${U_HOME[$i]}" || failed users "$name/home" "usermod -d failed"; fi
    home="${U_HOME[$i]}"
  fi
  have="$(user_locked "$name")"
  if [ "$have" != "${U_LOCK[$i]}" ]; then
    want=$([ "${U_LOCK[$i]}" = 1 ] && echo locked || echo unlocked)
    if [ "$mode" = check ]; then item users "$name/locked" drift "$want" "$([ "$have" = 1 ] && echo locked || echo unlocked)" ""
    else
      backup /etc/shadow
      if [ "${U_LOCK[$i]}" = 1 ]; then usermod -L -e 1 -- "$name" && changed users "$name/locked" "account locked" || failed users "$name/locked" "usermod -L failed"
      else chage -E -1 -- "$name" && changed users "$name/locked" "account unlocked (password stays locked)" || failed users "$name/locked" "chage -E -1 failed"; fi
    fi
  fi
  if [ "${U_GROUPS[$i]}" != - ]; then
    want="${U_GROUPS[$i]}"; [ "$want" = '!' ] && want=""
    have="$(supp_groups "$name")"
    if [ "$have" != "$want" ]; then
      if [ "$mode" = check ]; then item users "$name/groups" drift "$want" "$have" ""
      else backup /etc/group; backup /etc/gshadow; usermod -G "$want" -- "$name" && changed users "$name/groups" "${have:-none} -> ${want:-none}" || failed users "$name/groups" "usermod -G failed"; fi
    fi
  fi
  if [ "${U_KEYS[$i]}" != - ]; then
    p="$(keys_file_state "$name" "$home")"
    if [ -n "$p" ]; then
      if [ "$mode" = check ]; then item users "$name/ssh_authorized_keys" error "" "" "$p"; else failed users "$name/ssh_authorized_keys" "$p"; fi
      return
    fi
    : > "$W/keys.want"; [ "${U_KEYS[$i]}" != '!' ] && printf '%s' "${U_KEYS[$i]}" | base64 -d > "$W/keys.want"
    # Read and written as the user: root never opens a path inside a home directory.
    local kf="$home/.ssh/authorized_keys" st="" present=0
    st="$(user_sh "$name" "$home" "$KEYS_STATE" 2>/dev/null)"
    : > "$W/keys.have"
    if [ "${st%% *}" = present ]; then
      present=1; st="${st#present }"
      user_sh "$name" "$home" "$KEYS_READ" 2>/dev/null | head -c 1048576 > "$W/keys.have"
    fi
    if { [ "$present" = 0 ] && [ -s "$W/keys.want" ]; } || { [ "$present" = 1 ] && { ! same_file "$W/keys.have" "$W/keys.want" || [ "$st" != "$name 600" ]; }; }; then
      if [ "$mode" = check ]; then itemf users "$name/ssh_authorized_keys" drift "$W/keys.want" "$W/keys.have" "$([ "$present" = 1 ] && [ "$st" != "$name 600" ] && echo "owner/mode is $st, expected $name 600")"
      else
        if [ "$present" = 1 ] && ensure_bk; then
          mkdir -p "$BK/authorized_keys" && cp -- "$W/keys.have" "$BK/authorized_keys/$name"
        fi
        if user_sh "$name" "$home" "$KEYS_WRITE" < "$W/keys.want" 2>>"$W/keys.err"; then
          changed users "$name/ssh_authorized_keys" "$(grep -c . "$W/keys.want") key(s)"
        else failed users "$name/ssh_authorized_keys" "could not write $kf as $name: $(tail -n 1 "$W/keys.err" 2>/dev/null)"; fi
      fi
    fi
  fi
}
unmanaged_accounts() {
  local name uid
  while IFS=: read -r name _ uid _; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    [ "$uid" -ge "$UID_MIN" ] && [ "$uid" -lt 60000 ] || continue
    listed_user "$name" && continue
    printf 'N\t%s\t%s\n' "$name" "$uid" >> "$REPORT"
  done < /etc/passwd
}

# ── groups ───────────────────────────────────────────────────────────────────
group_exists_phase() {
  local mode="$1" i name ent gid other
  for i in "${!G_NAME[@]}"; do
    name="${G_NAME[$i]}"; ent="$(getent group "$name")"
    if [ -z "$ent" ]; then
      if [ "${G_GID[$i]}" != - ]; then
        other="$(getent group "${G_GID[$i]}" | cut -d: -f1)"
        [ -n "$other" ] && { item groups "$name" error "gid ${G_GID[$i]}" "" "gid ${G_GID[$i]} already belongs to $other"; continue; }
      fi
      if [ "$mode" = check ]; then item groups "$name" drift "present" "absent" "will be created"
      else
        backup /etc/group; backup /etc/gshadow
        if [ "${G_GID[$i]}" != - ]; then groupadd -g "${G_GID[$i]}" -- "$name"; else groupadd -- "$name"; fi \
          && changed groups "$name" "created" || failed groups "$name" "groupadd failed"
      fi
      continue
    fi
    gid="$(printf '%s' "$ent" | cut -d: -f3)"
    if [ "${G_GID[$i]}" != - ] && [ "$gid" != "${G_GID[$i]}" ]; then
      if [ "$gid" -lt "$GID_MIN" ]; then item groups "$name/gid" error "${G_GID[$i]}" "$gid" "system group; its gid is never changed"; continue; fi
      other="$(getent group "${G_GID[$i]}" | cut -d: -f1)"
      [ -n "$other" ] && { item groups "$name/gid" error "${G_GID[$i]}" "$gid" "gid ${G_GID[$i]} already belongs to $other"; continue; }
      if [ "$mode" = check ]; then item groups "$name/gid" drift "${G_GID[$i]}" "$gid" ""
      else backup /etc/group; groupmod -g "${G_GID[$i]}" -- "$name" && changed groups "$name/gid" "$gid -> ${G_GID[$i]}" || failed groups "$name/gid" "groupmod failed"; fi
    fi
  done
}
group_member_phase() {   # membership of the LISTED users only; anyone else in the group is left alone
  local mode="$1" i name members u want have wl hl
  for i in "${!G_NAME[@]}"; do
    name="${G_NAME[$i]}"; members="${G_MEM[$i]}"; [ "$members" = '!' ] && members=""
    have="$(getent group "$name" | cut -d: -f4)"
    wl=""; hl=""
    for u in "${U_NAME[@]}"; do
      [ "$u" = "$login" ] && continue
      in_list "$u" "$members" && wl="$wl,$u"
      in_list "$u" "$have" && hl="$hl,$u"
    done
    wl="${wl#,}"; hl="${hl#,}"
    [ "$wl" = "$hl" ] && continue
    if [ "$mode" = check ]; then item groups "$name/members" drift "$wl" "$hl" "only accounts listed in the policy are compared"; continue; fi
    getent group "$name" >/dev/null || continue     # creation failed; already reported
    backup /etc/group; backup /etc/gshadow
    for u in "${U_NAME[@]}"; do
      [ "$u" = "$login" ] && continue
      getent passwd "$u" >/dev/null || continue
      want=0; have=0
      in_list "$u" "$members" && want=1
      in_list "$u" "$(getent group "$name" | cut -d: -f4)" && have=1
      if [ "$want" = 1 ] && [ "$have" = 0 ]; then gpasswd -a "$u" "$name" >/dev/null && changed groups "$name/members" "added $u" || failed groups "$name/members" "gpasswd -a $u failed"; fi
      if [ "$want" = 0 ] && [ "$have" = 1 ]; then gpasswd -d "$u" "$name" >/dev/null && changed groups "$name/members" "removed $u" || failed groups "$name/members" "gpasswd -d $u failed"; fi
    done
  done
}

# ── sudoers ──────────────────────────────────────────────────────────────────
sec_sudoers() {
  local mode="$1" st out
  [ "$S_SET" = 1 ] || return 0
  command -v visudo >/dev/null 2>&1 || { item sudoers "$SUDOERS" error "" "" "visudo is not installed; sudo rules are never written unvalidated"; return; }
  if ! grep -Eq '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers\.d/?[[:space:]]*$' /etc/sudoers 2>/dev/null || [ ! -d /etc/sudoers.d ]; then
    item sudoers "$SUDOERS" error "" "" "/etc/sudoers does not include /etc/sudoers.d"; return
  fi
  [ -L "$SUDOERS" ] && { item sudoers "$SUDOERS" error "" "" "$SUDOERS is a symbolic link; refused"; return; }
  if [ "$S_VAL" = '!' ]; then
    [ -e "$SUDOERS" ] || return 0
    if [ "$mode" = check ]; then itemf sudoers "$SUDOERS" drift "" "$SUDOERS" "the policy has no sudo rules; the file will be removed"; return; fi
    backup "$SUDOERS" && rm -f -- "$SUDOERS" && changed sudoers "$SUDOERS" "removed" || failed sudoers "$SUDOERS" "could not remove"
    return
  fi
  printf '%s' "$S_VAL" | base64 -d > "$W/sudoers.new"; chmod 0440 "$W/sudoers.new"
  if ! out="$(visudo -cf "$W/sudoers.new" 2>&1)"; then
    itemf sudoers "$SUDOERS" error "$W/sudoers.new" "$SUDOERS" "visudo refused the policy's rules: $(printf '%s' "$out" | head -n 3 | tr '\n' ' ')"
    return
  fi
  st=""; [ -f "$SUDOERS" ] && st="$(stat -c '%a %U %G' -- "$SUDOERS")"
  if [ -f "$SUDOERS" ] && same_file "$SUDOERS" "$W/sudoers.new" && [ "$st" = "440 root root" ]; then return 0; fi
  if [ "$mode" = check ]; then
    itemf sudoers "$SUDOERS" drift "$W/sudoers.new" "$SUDOERS" "$([ -n "$st" ] && [ "$st" != "440 root root" ] && echo "mode/owner is $st, expected 440 root root")"
    return
  fi
  backup "$SUDOERS" || { failed sudoers "$SUDOERS" "could not back up"; return; }
  local tmp
  if ! root_dir_ok /etc/sudoers.d || [ -L "$SUDOERS" ]; then
    failed sudoers "$SUDOERS" "/etc/sudoers.d is not a root-only directory, or the file is a symbolic link; refused"; return
  fi
  tmp="$(mktemp /etc/sudoers.d/.seyalrun.XXXXXX)" || { failed sudoers "$SUDOERS" "could not create a temporary file"; return; }   # a name with a dot: sudo never reads it
  if cat -- "$W/sudoers.new" > "$tmp" && chown -h root:root -- "$tmp" && chmod 0440 -- "$tmp" && visudo -cf "$tmp" >/dev/null 2>&1 \
     && [ ! -L "$SUDOERS" ] && mv -f -- "$tmp" "$SUDOERS"; then
    if out="$(visudo -c 2>&1)"; then changed sudoers "$SUDOERS" "written and validated with visudo"
    else restore "$SUDOERS"; failed sudoers "$SUDOERS" "the whole sudo configuration did not validate; restored the previous file. visudo says: $(printf '%s\n' "$out" | grep -v 'parsed OK' | head -n 3 | cut -c1-200 | tr '\n' ' ')"; fi
  else
    rm -f -- "$tmp"; failed sudoers "$SUDOERS" "could not write or validate"
  fi
}

# ── sshd ─────────────────────────────────────────────────────────────────────
SSHD="$(command -v sshd 2>/dev/null || { [ -x /usr/sbin/sshd ] && echo /usr/sbin/sshd; })"
ssh_dropin_mode() {
  [ -d /etc/ssh/sshd_config.d ] && grep -Eiq '^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?sshd_config\.d/\*\.conf' "$SSHD_MAIN"
}
strip_block() { awk -v b="$BEGIN_MARK" -v e="$END_MARK" '$0 == b {skip = 1; next} $0 == e {skip = 0; next} !skip' "$1"; }
current_block() { awk -v b="$BEGIN_MARK" -v e="$END_MARK" '$0 == e {on = 0} on {print} $0 == b {on = 1}' "$1"; }
# Builds the config sshd WOULD read after the change, under $W/sshtest, without touching /etc/ssh.
ssh_candidate() {
  local td="$W/sshtest"
  rm -rf -- "$td"; mkdir -p "$td/d"
  if ssh_dropin_mode; then
    cp -p /etc/ssh/sshd_config.d/*.conf "$td/d/" 2>/dev/null
    rm -f -- "$td/d/00-seyalrun.conf"
    [ "$D_VAL" != '!' ] && cp -- "$W/sshd.new" "$td/d/00-seyalrun.conf"
    sed -E "s#^([[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]+)(/etc/ssh/)?sshd_config\.d/#\1$td/d/#" "$SSHD_MAIN" > "$td/sshd_config"
    strip_block "$td/sshd_config" > "$td/x" && mv -f "$td/x" "$td/sshd_config"
  else
    { if [ "$D_VAL" != '!' ]; then echo "$BEGIN_MARK"; cat -- "$W/sshd.new"; echo "$END_MARK"; fi
      strip_block "$SSHD_MAIN"; } > "$td/main.new"
    cp -- "$td/main.new" "$td/sshd_config"
  fi
}
eff_value() {   # KEY FILE -> sshd -T value: lower-case tokens, sorted, space-separated
  awk -v k="$1" 'tolower($1) == k { $1 = ""; print }' "$2" | tr ' ' '\n' | sed '/^$/d' | tr 'A-Z' 'a-z' \
    | sed 's/^prohibit-password$/without-password/' | sort | paste -sd' ' -
}
matches_any() {   # NAME "patterns" -> 0 when NAME matches one of the sshd patterns (user@host: user part)
  local p
  for p in $2; do p="${p%%@*}"; case "$1" in $p) return 0 ;; esac; done
  return 1
}
ssh_lockout() {   # FILE (sshd -T output for the login user) -> prints the problems
  local f="$1" prl groups g hit
  prl="$(eff_value permitrootlogin "$f")"
  if [ "$login" = root ]; then
    case "$prl" in no|forced-commands-only) echo "PermitRootLogin $prl would refuse SeyalRun's root login" ;; esac
    [ "$prl" = without-password ] && [ "$auth" = password ] && echo "PermitRootLogin prohibit-password would refuse SeyalRun's root password login"
  fi
  [ "$auth" = publickey ] && [ "$(eff_value pubkeyauthentication "$f")" = no ] && echo "PubkeyAuthentication no would refuse SeyalRun's key login"
  if [ "$auth" = password ] && [ "$(eff_value passwordauthentication "$f")" = no ] && [ "$(eff_value kbdinteractiveauthentication "$f")" != yes ]; then
    echo "PasswordAuthentication no would refuse SeyalRun's password login"
  fi
  local au du ag dg
  au="$(eff_value allowusers "$f")"; du="$(eff_value denyusers "$f")"
  ag="$(eff_value allowgroups "$f")"; dg="$(eff_value denygroups "$f")"
  [ -n "$au" ] && ! matches_any "$login" "$au" && echo "AllowUsers does not include $login, the account SeyalRun logs in with"
  [ -n "$du" ] && matches_any "$login" "$du" && echo "DenyUsers matches $login, the account SeyalRun logs in with"
  groups="$(id -Gn -- "$login" 2>/dev/null)"
  if [ -n "$ag" ]; then
    hit=0; for g in $groups; do matches_any "$g" "$ag" && hit=1; done
    [ "$hit" = 1 ] || echo "AllowGroups does not include a group of $login, the account SeyalRun logs in with"
  fi
  if [ -n "$dg" ]; then for g in $groups; do matches_any "$g" "$dg" && { echo "DenyGroups matches group $g of $login"; break; }; done; fi
}
reload_sshd() {
  local u pf p
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    for u in sshd ssh; do
      if systemctl is-active --quiet "$u.service" 2>/dev/null; then systemctl reload "$u.service"; return; fi
    done
    echo "sshd is not running under systemd; the settings apply when it starts"; return 0
  fi
  for pf in /run/sshd.pid /var/run/sshd.pid; do
    p="$(cat "$pf" 2>/dev/null)"
    [[ "$p" =~ ^[0-9]+$ ]] && kill -0 "$p" 2>/dev/null && { kill -HUP "$p"; return; }
  done
  echo "sshd is not running; the settings apply when it starts"; return 0
}
sec_sshd() {
  local mode="$1" out target i want have lock same=1
  [ "$D_SET" = 1 ] || return 0
  [ -n "$SSHD" ] || { item sshd "sshd_config" error "" "" "sshd is not installed"; return; }
  [ -f "$SSHD_MAIN" ] || { item sshd "sshd_config" error "" "" "$SSHD_MAIN is missing"; return; }
  [ -L "$DROPIN" ] || [ -L "$SSHD_MAIN" ] && { item sshd "sshd_config" error "" "" "the sshd configuration is a symbolic link; refused"; return; }
  : > "$W/sshd.new"; [ "$D_VAL" != '!' ] && printf '%s' "$D_VAL" | base64 -d > "$W/sshd.new"
  ssh_candidate
  if ! out="$("$SSHD" -t -f "$W/sshtest/sshd_config" 2>&1)"; then
    itemf sshd "sshd_config" error "$W/sshd.new" "" "sshd -t refused the policy's settings: $(printf '%s' "$out" | head -n 3 | tr '\n' ' ')"
    return
  fi
  "$SSHD" -T -f "$W/sshtest/sshd_config" -C "user=$login,host=localhost,addr=127.0.0.1" > "$W/sshd.cand.T" 2>/dev/null
  lock="$(ssh_lockout "$W/sshd.cand.T")"
  if [ -n "$lock" ]; then item sshd "login" error "" "" "the policy would lock SeyalRun out: $(printf '%s' "$lock" | tr '\n' ' ')"; return; fi
  if ssh_dropin_mode; then
    target="$DROPIN"
    if [ "$D_VAL" = '!' ]; then [ -e "$DROPIN" ] && same=0
    elif ! { [ -f "$DROPIN" ] && same_file "$DROPIN" "$W/sshd.new"; }; then same=0; fi
    grep -qxF -- "$BEGIN_MARK" "$SSHD_MAIN" && same=0     # a block left from before Include was added
  else
    target="$SSHD_MAIN"
    current_block "$SSHD_MAIN" > "$W/sshd.cur"
    if [ "$D_VAL" = '!' ]; then grep -qxF -- "$BEGIN_MARK" "$SSHD_MAIN" && same=0
    elif ! { same_file "$W/sshd.cur" "$W/sshd.new" && [ "$(head -n 1 "$SSHD_MAIN")" = "$BEGIN_MARK" ]; }; then same=0; fi
  fi
  if [ "$same" = 0 ]; then
    if [ "$mode" = check ]; then
      if [ "$target" = "$DROPIN" ]; then itemf sshd "$DROPIN" drift "$W/sshd.new" "$DROPIN" ""
      else itemf sshd "$SSHD_MAIN (managed block)" drift "$W/sshd.new" "$W/sshd.cur" "no sshd_config.d on this host: a block at the top of sshd_config"; fi
    else
      backup "$SSHD_MAIN"; backup "$DROPIN"
      local ok=1
      if ssh_dropin_mode; then
        if [ "$D_VAL" = '!' ]; then rm -f -- "$DROPIN" || ok=0; else write_file "$DROPIN" "$W/sshd.new" 600 root root || ok=0; fi
        if grep -qxF -- "$BEGIN_MARK" "$SSHD_MAIN"; then strip_block "$SSHD_MAIN" > "$W/main.stripped" \
          && write_file "$SSHD_MAIN" "$W/main.stripped" "$(stat -c %a "$SSHD_MAIN")" root root || ok=0; fi
      else
        write_file "$SSHD_MAIN" "$W/sshtest/main.new" "$(stat -c %a "$SSHD_MAIN")" root root || ok=0
      fi
      if [ "$ok" = 1 ] && out="$("$SSHD" -t 2>&1)"; then
        if out="$(reload_sshd 2>&1)"; then changed sshd "$target" "written, sshd -t passed, sshd reloaded${out:+ ($out)}"
        else failed sshd "$target" "written and validated, but the reload failed: $out"; fi
      else
        restore "$DROPIN"; restore "$SSHD_MAIN"
        failed sshd "$target" "sshd -t failed after writing; restored the previous configuration: $(printf '%s' "$out" | head -n 2 | tr '\n' ' ')"
      fi
    fi
  fi
  # What sshd actually uses. A value another file sets first wins over ours: that is drift.
  [ "$mode" = check ] || return 0
  "$SSHD" -T > "$W/sshd.T" 2>/dev/null || { item sshd "effective" error "" "" "sshd -T failed on the installed configuration"; return; }
  for i in "${!E_KEY[@]}"; do
    want="$(printf '%s' "${E_VAL[$i]}" | tr ' ' '\n' | sort | paste -sd' ' -)"
    have="$(eff_value "${E_KEY[$i]}" "$W/sshd.T")"
    if [ -z "$have" ] && ! grep -qi "^${E_KEY[$i]} " "$W/sshd.T"; then
      item sshd "effective/${E_KEY[$i]}" warn "$want" "" "sshd -T on this host does not report ${E_KEY[$i]}"
    elif [ "$have" != "$want" ]; then
      item sshd "effective/${E_KEY[$i]}" drift "$want" "$have" "$([ "$same" = 1 ] && echo "the managed file is in place, but another sshd configuration sets this first")"
    fi
  done
}

# ── password and lockout rules ───────────────────────────────────────────────
pam_module() {
  local f
  for f in /lib*/security/"$1".so /usr/lib*/security/"$1".so /lib/*/security/"$1".so /usr/lib/*/security/"$1".so; do
    [ -e "$f" ] && return 0
  done
  return 1
}
pfile() { case "$1" in login_defs) echo /etc/login.defs ;; pwquality) echo /etc/security/pwquality.conf ;; faillock) echo /etc/security/faillock.conf ;; esac; }
pval() {   # PART FILE KEY
  if [ "$1" = login_defs ]; then awk -v k="$3" '$1 == k {v = $2} END {print v}' "$2" 2>/dev/null
  else awk -v k="$3" '{ l = $0; sub(/#.*/, "", l); n = index(l, "="); if (!n) next; kk = substr(l, 1, n - 1); vv = substr(l, n + 1)
                         gsub(/[ \t]/, "", kk); gsub(/[ \t]/, "", vv); if (kk == k) v = vv } END {print v}' "$2" 2>/dev/null; fi
}
pset() {   # PART FILE KEY VALUE -> new content on stdout: the first line for KEY replaced, later ones dropped, else appended
  if [ "$1" = login_defs ]; then
    awk -v k="$3" -v val="$4" '$1 == k { if (!d) print k "\t" val; d = 1; next } { print } END { if (!d) print k "\t" val }' "$2"
  else
    awk -v k="$3" -v val="$4" '{ l = $0; sub(/#.*/, "", l); n = index(l, "="); kk = n ? substr(l, 1, n - 1) : ""; gsub(/[ \t]/, "", kk)
                                 if (kk == k) { if (!d) print k " = " val; d = 1; next } print } END { if (!d) print k " = " val }' "$2"
  fi
}
sec_password() {
  local mode="$1" i part f key want have warned=","
  for i in "${!P_KEY[@]}"; do
    part="${P_PART[$i]}"; key="${P_KEY[$i]}"; want="${P_VAL[$i]}"; f="$(pfile "$part")"
    [ -L "$f" ] && { item password "$part/$key" error "$want" "" "$f is a symbolic link; refused"; continue; }
    if [ ! -f "$f" ]; then
      case "$part" in
        login_defs) item password "$part/$key" error "$want" "" "$f is missing"; continue ;;
        pwquality) pam_module pam_pwquality || { item password "$part/$key" warn "$want" "" "pam_pwquality is not installed on this host"; continue; } ;;
        faillock) pam_module pam_faillock || { item password "$part/$key" warn "$want" "" "pam_faillock is not available on this host"; continue; } ;;
      esac
    fi
    if [ "$part" != login_defs ] && ! in_list "$part" "$warned" && ! grep -rqs "pam_$part" /etc/pam.d/; then
      item password "$part" warn "" "" "pam_$part is not enabled in /etc/pam.d; the values are set but not enforced"
      warned="$warned$part,"
    fi
    have="$(pval "$part" "$f" "$key")"
    [ "$have" = "$want" ] && continue
    if [ "$mode" = check ]; then item password "$part/$key" drift "$want" "$have" "$f"; continue; fi
    backup "$f"
    [ -f "$f" ] || { : > "$W/empty"; mkdir -p "$(dirname "$f")"; write_file "$f" "$W/empty" 644 root root; }
    if pset "$part" "$f" "$key" "$want" > "$W/pw.new" && write_file "$f" "$W/pw.new" "$(stat -c %a "$f")" root root; then
      changed password "$part/$key" "${have:-unset} -> $want"
    else failed password "$part/$key" "could not write $f"; fi
  done
}

# ── file permissions ─────────────────────────────────────────────────────────
sec_files() {
  local mode="$1" i p o g m real have want ho hg hm
  for i in "${!F_PATH[@]}"; do
    p="${F_PATH[$i]}"; o="${F_OWN[$i]}"; g="${F_GRP[$i]}"; m="${F_MODE[$i]}"
    [ -L "$p" ] && { item files "$p" error "" "" "is a symbolic link; refused"; continue; }
    [ -e "$p" ] || { item files "$p" error "" "" "does not exist"; continue; }
    real="$(readlink -f -- "$p")"
    [ "$real" = "$p" ] || { item files "$p" error "" "$real" "a parent directory is a symbolic link; refused"; continue; }
    root_dir_ok "$(dirname -- "$p")" || { item files "$p" error "" "" "a parent directory is not owned by root or is writable by others; refused"; continue; }
    [ "$o" = - ] || getent passwd "$o" >/dev/null || { item files "$p" error "" "" "owner $o does not exist"; continue; }
    [ "$g" = - ] || getent group "$g" >/dev/null || { item files "$p" error "" "" "group $g does not exist"; continue; }
    read -r ho hg hm <<< "$(stat -c '%U %G %a' -- "$p")"
    while [ "${#hm}" -lt 4 ]; do hm="0$hm"; done
    want="${o/#-/$ho}:${g/#-/$hg} ${m/#-/$hm}"; have="$ho:$hg $hm"
    [ "$want" = "$have" ] && continue
    if [ "$mode" = check ]; then item files "$p" drift "$want" "$have" "owner:group mode"; continue; fi
    ensure_bk || { failed files "$p" "could not create the backup directory"; continue; }
    printf '%s\t%s\t%s\t%s\n' "$p" "$ho" "$hg" "$hm" >> "$BK/permissions-before.tsv"
    if [ -L "$p" ] || [ "$(readlink -f -- "$p")" != "$p" ] || ! root_dir_ok "$(dirname -- "$p")"; then
      failed files "$p" "changed while being applied (symbolic link or parent directory); refused"; continue
    fi
    { [ "$o" = - ] || [ "$o" = "$ho" ] || chown -h -- "$o" "$p"; } && { [ "$g" = - ] || [ "$g" = "$hg" ] || chgrp -h -- "$g" "$p"; } \
      && { [ "$m" = - ] || chmod -- "$m" "$p"; } && changed files "$p" "$have -> $want" || failed files "$p" "chown/chgrp/chmod failed"
  done
}

# ── run ──────────────────────────────────────────────────────────────────────
check_all() {
  : > "$REPORT.items"; local keep="$REPORT"; REPORT="$REPORT.items"; ERRORS=0; DRIFTS=0
  local i; for i in "${!U_NAME[@]}"; do user_one check "$i"; done
  [ "$M_USERS" = 1 ] && unmanaged_accounts
  group_exists_phase check; group_member_phase check
  sec_sudoers check; sec_sshd check; sec_password check; sec_files check
  REPORT="$keep"
}
emit() {
  { printf 'V\t1\nO\t%s\nC\t%s\n' "$op" "$CHANGED"; cat "$REPORT" "$REPORT.items" 2>/dev/null; printf 'Z\tend\n'; } > "$W/payload"
  echo "SEYALRUN-POLICY-BEGIN v1 gz"; gzip -c "$W/payload" | base64 -w 3000; echo "SEYALRUN-POLICY-END"
}

echo "op=$op login=$login users=${#U_NAME[@]} groups=${#G_NAME[@]} sudoers=$S_SET sshd=$D_SET password=${#P_KEY[@]} files=${#F_PATH[@]}"
check_all
if [ "$op" = policy_check ]; then
  echo "drift=$DRIFTS errors=$ERRORS"
  emit; finish 0
fi
if [ "$ERRORS" -gt 0 ]; then
  echo "refused: $ERRORS item(s) cannot be applied on this host; nothing was changed"
  emit; finish 65
fi
if [ "$DRIFTS" -eq 0 ]; then
  echo "compliant; nothing to change"
  emit; finish 0
fi
echo "applying $DRIFTS change(s)"
i=0
group_exists_phase fix
for i in "${!U_NAME[@]}"; do user_one fix "$i"; done
group_member_phase fix
sec_sudoers fix; sec_sshd fix; sec_password fix; sec_files fix
[ -n "$BK" ] && echo "backups: $BK"
prune_backups
check_all
echo "changed=$CHANGED failed=$FAILED drift-after=$DRIFTS errors-after=$ERRORS"
emit
if [ "$FAILED" -gt 0 ]; then finish 1; fi
if [ "$DRIFTS" -gt 0 ] || [ "$ERRORS" -gt 0 ]; then finish 3; fi
finish 0
