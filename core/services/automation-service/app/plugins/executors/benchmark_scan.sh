# SeyalRun CIS benchmark scan (4.3), fixed in the image. Run by host_op_launcher.sh as
# bash run.sh DIR, arguments in DIR/args: cis_scan LEVEL. Read-only for the host: oscap
# evaluates and never remediates or fetches anything; some of the guide's checks are small
# shell scripts that it runs. The scanner is the host's. So is the
# SCAP Security Guide content, unless it lacks the profile and SeyalRun ships a file for
# exactly this distribution: benchmark_scan.py then put that file at the end of this script.
#
# Output: SEYALRUN-SCAN-BEGIN v1 gz SHA256 SIZE / base64 lines / SEYALRUN-SCAN-END, or
# SEYALRUN-SCAN-ERROR CODE TEXT. Read by posture-service (app/scan_result.py).
dir="$1"; base="$(dirname "$dir")"
mkdir "$dir/started" 2>/dev/null || exit 0      # another launch of this token won
echo "$$" > "$dir/pid"
printf '%s.%s' "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" "$(sed 's/.*) //' /proc/1/stat 2>/dev/null | cut -d' ' -f20)" > "$dir/marker"
exec >>"$dir/log" 2>&1 </dev/null
W="$dir/w"
finish() { rm -rf -- "$W" "$dir/run.sh"; echo "$1" > "$dir/rc.tmp"; mv -f "$dir/rc.tmp" "$dir/rc"; exit "$1"; }
trap 'rc=$?; rm -rf -- "$W" "$dir/run.sh"; [ -f "$dir/rc" ] || { echo "${rc:-70}" > "$dir/rc"; }' EXIT
fail() { echo "SEYALRUN-SCAN-ERROR $1 $2"; finish 69; }
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077
mapfile -t A < "$dir/args"
op="${A[0]}"; level="${A[1]}"
case "$op:$level" in cis_scan:1|cis_scan:2) ;; *) fail internal "unknown scan" ;; esac
LIMIT=5400; MAX_RAW=67108864; MAX_GZ=8388608
CONTENT=/usr/share/xml/scap/ssg/content
SHIPPED='@@SHIPPED@@'       # NAME SHA256 VERSION
case "$SHIPPED" in @@*) SHIPPED="" ;; esac
shipped() {
  base64 -d <<'SEYALRUN_CONTENT_EOF'
@@CONTENT@@
SEYALRUN_CONTENT_EOF
}

# The log of an earlier scan holds its whole result, and posture-service has it by now.
find "$base" -mindepth 1 -maxdepth 1 -type d -name 'scan-*' ! -path "$dir" -mmin +180 -exec rm -rf {} + 2>/dev/null
for t in base64 cut grep gzip nice readlink sha256sum stat tail timeout wc; do
  command -v "$t" >/dev/null 2>&1 || fail no_tool "$t is missing on this host"
done
if command -v flock >/dev/null 2>&1; then
  exec 9>"$base/.scan.lock"; flock -w 600 9 || fail busy "another scan is still running on this host"
fi

# ── the content made for exactly this distribution ───────────────────────────
# Content for a related one is no substitute: on Rocky 9 the RHEL 9 file reports every
# rule as "not applicable" and exits 0.
ID=""; VERSION_ID=""; PRETTY_NAME=""
[ -r /etc/os-release ] && . /etc/os-release
major="${VERSION_ID%%.*}"
case "$ID" in
  ubuntu) name="ubuntu${VERSION_ID//./}" ;;
  debian) name="debian$major" ;;
  rhel) name="rhel$major" ;;
  rocky) name="rl$major" ;;
  almalinux) name="almalinux$major" ;;
  centos) if [ "${major:-0}" -ge 8 ] 2>/dev/null; then name="cs$major"; else name="centos$major"; fi ;;
  ol) name="ol$major" ;;
  amzn) name="al$major" ;;
  sles|sled) name="sle$major" ;;
  *) name="" ;;
esac
[[ "$name" =~ ^[a-z]+[0-9]+$ ]] || fail unsupported "no CIS content is known for ${PRETTY_NAME:-this distribution}"
case "$ID" in
  ubuntu|debian) scanner=openscap-scanner; guide="SeyalRun has none for this release" ;;
  sles|sled) scanner=openscap-utils; guide="install scap-security-guide" ;;
  *) scanner=openscap-scanner; guide="install scap-security-guide" ;;
esac
[ "$name" = ubuntu2204 ] && scanner=libopenscap8
command -v oscap >/dev/null 2>&1 || fail no_scanner "oscap is not installed: install the package $scanner"
file="$CONTENT/ssg-$name-ds.xml"
profile=""
if [ "$level" = 1 ]; then want="cis_level1_server cis_server_l1"; else want="cis_level2_server cis"; fi
find_profile() {
  local x
  for x in $want; do
    if grep -qF "Profile id=\"xccdf_org.ssgproject.content_profile_$x\"" "$1"; then profile="xccdf_org.ssgproject.content_profile_$x"; return 0; fi
  done
  return 1
}
mkdir -p "$W" || fail internal "cannot create $W"
free="$(df -Pk "$W" 2>/dev/null | tail -1 | while read -r _ _ _ a _; do echo "$a"; done)"
[ "${free:-999999}" -ge 204800 ] 2>/dev/null || fail no_space "less than 200 MB free in $base"

read -r s_name s_sha s_version <<<"$SHIPPED"
if [ -f "$file" ] && find_profile "$file"; then
  from="$(readlink -f "$file")"
elif [ -n "$s_name" ] && [ "$s_name" = "$name" ]; then
  # $W is below a folder that only root can enter.
  file="$W/ssg-$name-ds.xml"; from="SCAP Security Guide $s_version, sent by SeyalRun"
  shipped | gzip -dc > "$file" 2>/dev/null
  [ "$(sha256sum < "$file" | cut -d' ' -f1)" = "$s_sha" ] || fail internal "the scan content arrived damaged"
  find_profile "$file"
elif [ ! -f "$file" ]; then
  fail no_content "ssg-$name-ds.xml is not in $CONTENT: $guide"
fi

# The content decides what root runs: nobody but root may be able to change it.
real="$(readlink -f "$file")"; p="$real"
while :; do
  own="$(stat -c %u "$p" 2>/dev/null)"; mode="$(stat -c %a "$p" 2>/dev/null)"
  [ "$own" = 0 ] && [ -n "$mode" ] && [ $(( 0$mode & 022 )) -eq 0 ] || fail unsafe_content "$p can be changed by a user other than root"
  [ "$p" = / ] && break
  p="$(dirname "$p")"
done

[ -n "$profile" ] || fail no_profile "ssg-$name-ds.xml on this host has no CIS Level $level server profile: a newer SCAP Security Guide may have one"

# ── scan ─────────────────────────────────────────────────────────────────────
echo "scanner: $(oscap --version 2>/dev/null | grep -m1 -i 'command line tool')"
echo "content: $from"
echo "profile: $profile"
run=(nice -n 19); command -v ionice >/dev/null 2>&1 && ionice -c3 true 2>/dev/null && run+=(ionice -c3)
"${run[@]}" timeout -k 30 "$LIMIT" oscap xccdf eval --profile "$profile" --results "$W/results.xml" "$real" >"$W/out" 2>"$W/err" 9>&-
rc=$?
# 0: every rule passed. 2: some did not. Anything else is no result.
case "$rc" in
  0|2) ;;
  124|137) fail timeout "the scan did not finish within $((LIMIT / 60)) minutes" ;;
  *) fail failed "oscap ended with exit code $rc: $(tail -n 3 "$W/err" | tr -cd '[:print:]\n' | tr '\n' ' ' | cut -c1-300)" ;;
esac
size="$(wc -c < "$W/results.xml" 2>/dev/null || echo 0)"; size=$((size + 0))
[ "$size" -gt 0 ] || fail failed "oscap wrote no result"
[ "$size" -le "$MAX_RAW" ] || fail too_large "the result is larger than 64 MB"
sha="$(sha256sum < "$W/results.xml" | cut -d' ' -f1)"
gzip -c "$W/results.xml" > "$W/results.gz" || fail failed "the result could not be packed"
[ "$(wc -c < "$W/results.gz")" -le "$MAX_GZ" ] || fail too_large "the packed result is larger than 8 MB"
# Few, long lines: the job keeps only its last few hundred.
echo "SEYALRUN-SCAN-BEGIN v1 gz $sha $size"
base64 -w 60000 "$W/results.gz"
echo "SEYALRUN-SCAN-END"
finish 0
