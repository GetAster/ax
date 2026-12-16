# Bootstrap removal intentionally does not execute the installed binary.
set -eu
umask 077
marker=__MARKER__
system=__SYSTEM__
plan=__PLAN__
purge=__PURGE__
stop_services=__STOP_SERVICES__
systemd=__SYSTEMD__
launchd=__LAUNCHD__
: "${HOME:?SSH account must have a home directory}"
uid=$(id -u)
if [ "$system" = true ]; then
  [ "$uid" = 0 ] || { echo '--system requires root' >&2; exit 1; }
  base=/usr/local/share/ax
  bin=/usr/local/bin
  units=/etc/systemd/system
else
  base="$HOME/.local/share/ax"
  bin="$HOME/.local/bin"
  units="$HOME/.config/systemd/user"
fi
if [ "$launchd" = true ]; then units="$HOME/Library/LaunchAgents"; fi
releases=0
services=0
launcher=false
data_paths=0
blocked=false
reasons=''
changed=false
removed=false
locked=false
created_base=false
reason() {
  blocked=true
  if [ -n "$reasons" ]; then reasons="$reasons,"; fi
  # All reason arguments are fixed literals, never remote paths or command output.
  reasons="$reasons\"$1\""
}
report() {
  printf '%s{"protocol":1,"plan":%s,"purge":%s,"stop_services":%s,"removed":%s,"changed":%s,"blocked":%s,"reasons":[%s],"releases":%s,"services":%s,"launcher":%s,"data_paths":%s}\n' "$marker" "$plan" "$purge" "$stop_services" "$removed" "$changed" "$blocked" "$reasons" "$releases" "$services" "$launcher" "$data_paths"
}
owner() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1"; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
safe_dir() {
  if [ -L "$1" ]; then echo "Refusing symlink directory: $1" >&2; exit 1; fi
  if [ -e "$1" ]; then
    if [ ! -d "$1" ] || [ "$(owner "$1")" != "${2:-$uid}" ]; then
      echo "Directory is not owned by the installation account: $1" >&2; exit 1
    fi
    permissions=$(mode "$1")
    case "$permissions" in *[0-7][2367]) echo "Directory is writable by others: $1" >&2; exit 1;; esac
    # A user-owned bin directory may be group-writable (the installer permits
    # this). We only unlink the verified launcher there, never traverse/delete
    # other entries. The shared .local/state parent is likewise not deleted;
    # the private ax state directory retains the stricter check.
    if [ "$system" = true ] || { [ "$1" != "$bin" ] && [ "$1" != "$HOME/.local/state" ]; }; then
      case "$permissions" in *[2367][0-7]) echo "Directory is writable by group: $1" >&2; exit 1;; esac
    fi
  fi
}
if [ "$system" = true ]; then
  for path in /usr /usr/local /usr/local/share /usr/local/bin /usr/local/libexec /etc /etc/systemd /etc/systemd/system /var /var/lib /run; do safe_dir "$path"; done
else
  for path in "$HOME" "$HOME/.local" "$HOME/.local/share" "$HOME/.local/bin" "$HOME/.config" "$HOME/.config/systemd" "$units"; do safe_dir "$path"; done
fi
if [ "$launchd" = true ]; then safe_dir "$HOME/Library"; safe_dir "$units"; fi
safe_dir "$base"
safe_dir "$base/versions"
cleanup() {
  if [ "$locked" = true ]; then
    rmdir "$base/.deploy-lock"
    if [ "$removed" = true ]; then rmdir "$base/versions" 2>/dev/null || :; fi
    if [ "$removed" = true ] || [ "$created_base" = true ]; then rmdir "$base" 2>/dev/null || :; fi
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ "$plan" = true ]; then
  if [ -e "$base/.deploy-lock" ] || [ -L "$base/.deploy-lock" ]; then reason 'Another deployment or removal holds the install lock'; fi
else
  # Use the same lock as installation, including when reconciling a partial removal.
  if [ ! -d "$base" ]; then mkdir -p "$base"; created_base=true; fi
  if ! mkdir "$base/.deploy-lock"; then echo 'Another deployment or removal holds the install lock' >&2; exit 1; fi
  locked=true
fi
checksum() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 < "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 < "$1" | awk '{print $NF}'
  else echo 'Host needs sha256sum, shasum or openssl' >&2; return 1; fi
}
valid_digest() {
  [ "${#1}" = 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1;; esac
}
for release in "$base/versions/"* "$base/versions/".[!.]* "$base/versions/"..?*; do
  [ -e "$release" ] || [ -L "$release" ] || continue
  digest=${release##*/}
  if ! valid_digest "$digest"; then reason 'Unmanaged entries exist in the releases directory'; continue; fi
  safe_dir "$release"
  if [ -L "$release/ax" ] || [ ! -f "$release/ax" ] || [ "$(owner "$release/ax")" != "$uid" ]; then
    reason 'A release executable is missing or is not a regular owned file'; continue
  fi
  if [ "$(checksum "$release/ax")" != "$digest" ]; then reason 'A release executable failed its directory checksum'; continue; fi
  for entry in "$release/"* "$release/".[!.]* "$release/"..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    if [ "$entry" != "$release/ax" ]; then reason 'Unmanaged files exist in a release directory'; fi
  done
  releases=$((releases + 1))
done
if [ -L "$bin/ax" ]; then
  target=$(readlink "$bin/ax")
  case "$target" in "$base/versions/"*/ax)
    digest=${target#"$base/versions/"}; digest=${digest%/ax}
    if valid_digest "$digest"; then launcher=true; else reason 'Launcher does not reference a managed release'; fi;;
    *) reason 'An unmanaged ax launcher exists';;
  esac
elif [ -e "$bin/ax" ]; then reason 'An unmanaged ax launcher exists'; fi
unit_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/%/%%/g; s/\$/$$/g'; }
# Deploy writes the launcher, which resolves to the installed release. Releases
# before the launcher form named a release executable under versions/ instead.
managed_exec() {
  line=$(grep '^ExecStart=' "$1") || return 1
  prefix="ExecStart=\"$(unit_escape "$base")/versions/"
  if [ "$2" = ax-helper.service ]; then
    suffix='/ax" internal helper /etc/ax/helper.json'
  else
    if [ "$system" = true ]; then config=/etc/ax/server.json; else config="$HOME/.config/ax/server.json"; fi
    suffix="/ax\" serve --config \"$(unit_escape "$config")\""
  fi
  [ "$line" = "ExecStart=\"$(unit_escape "$bin")$suffix" ] && return 0
  case "$line" in "$prefix"*"$suffix")
    digest=${line#"$prefix"}; digest=${digest%"$suffix"}
    valid_digest "$digest";;
    *) return 1;;
  esac
}
plist_arguments() {
  plist_program=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$1") || return 1
  plist_mode=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:1' "$1") || return 1
  if /usr/libexec/PlistBuddy -c 'Print :Program' "$1" >/dev/null 2>&1; then return 1; fi
  if [ "$plist_mode" = serve ]; then
    [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:2' "$1")" = --config ] || return 1
    [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:3' "$1")" = "$HOME/.config/ax/server.json" ] || return 1
    ! /usr/libexec/PlistBuddy -c 'Print :ProgramArguments:4' "$1" >/dev/null 2>&1 || return 1
    printf '%s\nserve\n--config\n%s' "$plist_program" "$HOME/.config/ax/server.json"
  elif [ "$plist_mode" = internal ]; then
    [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:2' "$1")" = managed-host ] || return 1
    [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:3' "$1")" = --config ] || return 1
    [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:4' "$1")" = "$HOME/.config/ax/server.json" ] || return 1
    ! /usr/libexec/PlistBuddy -c 'Print :ProgramArguments:5' "$1" >/dev/null 2>&1 || return 1
    printf '%s\ninternal\nmanaged-host\n--config\n%s' "$plist_program" "$HOME/.config/ax/server.json"
  else return 1; fi
}
managed_plist() {
  [ "$(sed -n '2p' "$1")" = '<!-- Managed by ax deploy v1 -->' ] || return 1
  [ "$(/usr/libexec/PlistBuddy -c 'Print :Label' "$1")" = dev.getaster.ax.host ] || return 1
  plist_arguments "$1" >/dev/null || return 1
  [ "$plist_program" = "$bin/ax" ] && return 0
  case "$plist_program" in "$base/versions/"*/ax)
    digest=${plist_program#"$base/versions/"}; digest=${digest%/ax}; valid_digest "$digest";;
    *) return 1;;
  esac
}
service_names=''
unit_names='ax.service ax-helper.service'
if [ "$launchd" = true ]; then unit_names=dev.getaster.ax.host.plist; fi
for name in $unit_names; do
  if [ "$system" = false ] && [ "$name" = ax-helper.service ]; then continue; fi
  file="$units/$name"
  if [ -e "$file" ] || [ -L "$file" ]; then
    if [ -L "$file" ] || [ ! -f "$file" ] || [ "$(owner "$file")" != "$uid" ]; then
      reason 'An unmanaged or modified service file exists'; continue
    fi
    if [ "$launchd" = true ]; then
      if ! managed_plist "$file"; then reason 'An unmanaged or modified service file exists'; continue; fi
    elif [ "$(head -n 1 "$file")" != '# Managed by ax deploy v1' ] || ! managed_exec "$file" "$name"; then
      reason 'An unmanaged or modified service file exists'; continue
    fi
    services=$((services + 1))
    service_names="$service_names $name"
  fi
done
wrapper=false
if [ "$system" = true ]; then wrapper_path=/usr/local/libexec/ax-supervisor; wrapper_role=supervisor
else wrapper_path="$base/supervisor"; wrapper_role=user-supervisor; fi
shell_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
# Deploy writes exactly this launcher wrapper; earlier releases named a release
# executable under versions/ instead.
managed_wrapper() {
  printf '#!/bin/sh\n# Managed by ax deploy v1\nexec %s internal %s "$@"\n' "$(shell_quote "$bin/ax")" "$wrapper_role" |
    cmp -s - "$1" && return 0
  [ "$(sed -n '2p' "$1")" = '# Managed by ax deploy v1' ] && grep -F "$base/versions/" "$1" >/dev/null
}
if [ -e "$wrapper_path" ] || [ -L "$wrapper_path" ]; then
  file="$wrapper_path"
  if [ -L "$file" ] || [ ! -f "$file" ] || [ "$(owner "$file")" != "$uid" ] || ! managed_wrapper "$file"; then
    reason 'An unmanaged supervisor launcher exists'
  else wrapper=true; fi
fi
ctl() {
  if [ "$system" = true ]; then systemctl --no-pager "$@"
  else XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user --no-pager "$@"; fi
}
jobs_clear() {
  # Jobs use the same manager scope as the selected installation.
  if ! jobs=$(ctl --no-legend --plain list-units --all --state=active,activating,reloading,deactivating 'ax-job-*.service'); then
    reason 'Cannot establish whether ax jobs are active'
  elif [ -n "$jobs" ]; then reason 'Active ax jobs exist; wait for or cancel them through the Exec API first'; fi
}
# 113 is launchctl's definite missing-service result. Other failures are unknown.
launch_observe() {
  if launch_output=$(LC_ALL=C /bin/launchctl print "$1" 2>/dev/null); then return 0; else launch_status=$?; fi
  [ "$launch_status" = 113 ] && return 113
  return 1
}
# The Rust launchd parser and this standalone implementation share the fixture
# corpus. Removal must also work when the installed executable cannot run.
launch_extract() {
  printf '%s\n' "$1" | awk -v requested="$2" '
    function invalid() {bad=1}
    function unsigned(value,maximum) {
      if(value !~ /^[0-9]+$/) return 0
      sub(/^0+/, "", value); if(value=="") value="0"
      return length(value)<length(maximum) || (length(value)==length(maximum) && "x" value <= "x" maximum)
    }
    function signed(value) {
      if(substr(value,1,1)=="-") return unsigned(substr(value,2),"2147483648")
      return unsigned(value,"2147483647")
    }
    function terminating_signal(value,separator,description) {
      separator=index(value,": ")
      if(separator) {
        description=substr(value,1,separator-1)
        if(description !~ /[^[:space:]]/) return 0
        value=substr(value,separator+2)
      }
      return unsigned(value,"2147483647") && value+0>0
    }
    {
      raw=$0; trimmed=$0; sub(/^[[:space:]]*/, "", trimmed); sub(/[[:space:]]*$/, "", trimmed)
      if(args) {
        if(trimmed=="}") {args=0; ended=1; next}
        if(index(raw,argprefix)!=1 && argprefix!="") invalid()
        argument=substr(raw,length(argprefix)+1)
        if(trimmed=="{" || argument ~ / = [{]$/) invalid()
        argv=argv (argc++ ? "\n" : "") argument; next
      }
      if(trimmed=="") next
      sub(/^[[:space:]]*/, "")
      if(!started++) {if(index(trimmed,"/") && trimmed ~ / = [{]$/) {rooted=1; next}}
      if(closed) {invalid(); next}
      if(trimmed=="}") {
        if(depth) {depth--; next}
        if(rooted) {closed=1; next}
        invalid(); next
      }
      if(depth) {if($0 ~ / = [{]$/) depth++; next}
      separator=index($0," = "); if(!separator) next
      key=substr($0,1,separator-1); value=substr($0,separator+3)
      if(key=="path" || key=="program" || key=="arguments" || key=="pid" || key=="state" || key=="runs" || key=="last exit code" || key=="last terminating signal") {
        if(seen[key]++ || value=="") invalid()
        values[key]=value
        if(key=="arguments") {if(value!="{") invalid(); args=1; argprefix=raw; sub(/arguments = [{]$/, "", argprefix); if(argprefix!="") argprefix=argprefix "\t"}
        if(key=="pid" && !unsigned(value,"4294967295")) invalid()
        if(key=="runs" && !unsigned(value,"18446744073709551615")) invalid()
        if(key=="last exit code" && value!="(never exited)" && !signed(value)) invalid()
        if(key=="last terminating signal" && !terminating_signal(value)) invalid()
      } else if(value=="{") depth++
    }
    END {
      if(bad || args || depth || (rooted && !closed) || !seen["path"] || !seen["program"] || !seen["arguments"] || !ended || !argc) exit 1
      if(requested=="arguments") print argv
      else if(seen[requested]) print values[requested]
      else exit 1
    }'
}
launch_field() { launch_extract "$1" "$2"; }
launch_arguments() { launch_extract "$1" arguments; }
canonical_file() {
  (cd "$(dirname "$1")" && printf '%s/%s' "$(pwd -P)" "$(basename "$1")")
}
launch_owned_host() {
  [ -n "$service_names" ] || return 1
  loaded_path=$(launch_field "$1" path) || return 1
  loaded_program=$(launch_field "$1" program) || return 1
  loaded_arguments=$(launch_arguments "$1") || return 1
  expected_program=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$units/dev.getaster.ax.host.plist") || return 1
  expected_arguments=$(plist_arguments "$units/dev.getaster.ax.host.plist") || return 1
  [ "$(canonical_file "$loaded_path")" = "$(canonical_file "$units/dev.getaster.ax.host.plist")" ] &&
    [ "$loaded_program" = "$expected_program" ] && [ "$loaded_arguments" = "$expected_arguments" ]
}
launch_owned_job() {
  job_label=$1; job_description=$2
  job_compact=${job_label##*.}
  [ "${#job_compact}" = 32 ] || return 1
  case "$job_compact" in *[!0-9a-f]*) return 1;; esac
  job_id=$(printf '%s' "$job_compact" | sed 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-\3-\4-\5/')
  job_prefix=${job_label#dev.getaster.ax.job.}; job_prefix=${job_prefix%.*}
  [ "${#job_prefix}" = 16 ] || return 1
  case "$job_prefix" in *[!0-9a-f]*) return 1;; esac
  job_root="$HOME/.local/state/ax/jobs"
  job_directory="$job_root/$job_id"
  for job_path in "$HOME/.local/state" "$HOME/.local/state/ax" "$job_root" "$job_directory"; do safe_dir "$job_path"; done
  for job_path in "$job_directory/job.plist" "$job_directory/spec.json"; do
    [ ! -L "$job_path" ] && [ -f "$job_path" ] && [ "$(owner "$job_path")" = "$uid" ] || return 1
  done
  [ "$wrapper" = true ] || return 1
  [ "$(/usr/libexec/PlistBuddy -c 'Print :Label' "$job_directory/job.plist")" = "$job_label" ] || return 1
  job_program=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$job_directory/job.plist") || return 1
  job_spec=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:1' "$job_directory/job.plist") || return 1
  ! /usr/libexec/PlistBuddy -c 'Print :ProgramArguments:2' "$job_directory/job.plist" >/dev/null 2>&1 || return 1
  ! /usr/libexec/PlistBuddy -c 'Print :Program' "$job_directory/job.plist" >/dev/null 2>&1 || return 1
  [ "$(canonical_file "$job_program")" = "$(canonical_file "$wrapper_path")" ] || return 1
  [ "$(canonical_file "$job_spec")" = "$(canonical_file "$job_directory/spec.json")" ] || return 1
  [ "$(canonical_file "$(launch_field "$job_description" path)")" = "$(canonical_file "$job_directory/job.plist")" ] || return 1
  [ "$(launch_field "$job_description" program)" = "$job_program" ] || return 1
  [ "$(launch_arguments "$job_description")" = "$(printf '%s\n%s' "$job_program" "$job_spec")" ]
}
launch_jobs_clear() {
  launch_remove=${1:-false}; retained_jobs=''
  if ! domain=$(LC_ALL=C /bin/launchctl print "user/$uid"); then reason 'Cannot inspect the macOS user service manager'; return; fi
  labels=$(printf '%s\n' "$domain" | awk '$NF ~ /^dev[.]getaster[.]ax[.]job[.][a-zA-Z0-9.-]+$/ {print $NF}')
  for label in $labels; do
    if launch_observe "user/$uid/$label"; then job=$launch_output
    else launch_result=$?; if [ "$launch_result" != 113 ]; then reason 'Cannot inspect an ax job service'; fi; continue; fi
    if ! launch_owned_job "$label" "$job"; then reason 'An ax job service has an unverified definition'; continue; fi
    pid=$(launch_field "$job" pid || :)
    case "$pid" in
      ''|0)
        job_state=$(launch_field "$job" state || :)
        case "$job_state" in 'not running'|'spawn scheduled'|waiting|starting) ;; *) reason 'Cannot establish whether an ax job is inactive'; continue;; esac
        if [ "$purge" = true ]; then retained_jobs="$retained_jobs $label"
        else reason 'Retained ax job services exist; preserve them or use --purge to remove their definitions'; fi;;
      *[!0-9]*) reason 'Cannot inspect an ax job process';;
      *) reason 'Active ax jobs exist; wait for or cancel them through the Exec API first';;
    esac
  done
  [ "$launch_remove" = true ] && [ "$blocked" = false ] || return 0
  for label in $retained_jobs; do
    # Recheck after admission has stopped, immediately before removing a definition.
    if launch_observe "user/$uid/$label"; then job=$launch_output
    else launch_result=$?; if [ "$launch_result" != 113 ]; then reason 'Cannot inspect an ax job service'; fi; continue; fi
    if ! launch_owned_job "$label" "$job"; then reason 'An ax job service has an unverified definition'; continue; fi
    pid=$(launch_field "$job" pid || :)
    case "$pid" in ''|0) ;; *) reason 'An ax job started during removal; cancel it through the Exec API first'; continue;; esac
    /bin/launchctl bootout "user/$uid/$label" || { reason 'Cannot unload a retained ax job service'; continue; }
    changed=true
    if launch_observe "user/$uid/$label"; then reason 'A retained ax job service is still registered'
    else launch_result=$?; if [ "$launch_result" != 113 ]; then reason 'Cannot verify ax job service removal'; fi; fi
  done
}
managed_pids=''
launch_loaded=false
if [ "$launchd" = true ]; then
  launch_jobs_clear false
  if launch_observe "user/$uid/dev.getaster.ax.host"; then
    host=$launch_output
    if ! launch_owned_host "$host"; then reason 'A different service is using the ax launchd name'
    else
      launch_loaded=true
      pid=$(launch_field "$host" pid || :)
      state=$(launch_field "$host" state || :)
      last_exit=$(launch_field "$host" 'last exit code' || :)
      if [ -z "$pid" ] && [ "$state" = 'not running' ] && [ "$last_exit" = 0 ]; then :
      elif [ "$stop_services" = false ]; then reason 'A managed service is running; use --stop-services to permit stopping it'
      else case "$pid" in ''|0) ;; *[!0-9]*) reason 'Cannot inspect a managed service process';; *) managed_pids="$pid";; esac; fi
    fi
  else launch_result=$?; if [ "$launch_result" != 113 ]; then reason 'Cannot inspect the macOS host service'; fi; fi
fi
if [ "$systemd" = true ]; then
  jobs_clear
  for name in $service_names; do
    if ! state=$(ctl show "$name" --property=ActiveState --value); then reason 'Cannot inspect a managed service'; continue; fi
    case "$state" in
      inactive|failed) ;;
      active|activating|reloading|deactivating)
        if [ "$stop_services" = false ]; then reason 'A managed service is running; use --stop-services to permit stopping it'
        elif pid=$(ctl show "$name" --property=MainPID --value); then
          case "$pid" in ''|*[!0-9]*) reason 'Cannot inspect a managed service process';; *) managed_pids="$managed_pids $pid";; esac
        else reason 'Cannot inspect a managed service process'; fi;;
      *) reason 'A managed service has an unknown state';;
    esac
  done
elif [ "$launchd" = false ] && [ -n "$service_names" ]; then reason 'Service files exist but the systemd manager is unavailable'; fi
# Installed processes run a release executable directly or through the launcher.
check_clients() {
  if ! processes=$(ps -axww -o pid= -o command=); then reason 'Cannot inspect running ax processes'; return; fi
  if printf '%s\n' "$processes" | AX_REMOVE_PREFIX="$base/versions/" AX_REMOVE_LAUNCHER="$bin/ax" AX_REMOVE_ALLOWED="$1" awk '
    BEGIN {prefix=ENVIRON["AX_REMOVE_PREFIX"]; launcher=ENVIRON["AX_REMOVE_LAUNCHER"]; allowed=ENVIRON["AX_REMOVE_ALLOWED"]}
    {pid=$1; line=$0; sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", line)}
    (index(line,prefix)==1 || line==launcher || index(line,launcher" ")==1) && !index(" "allowed" "," "pid" ") {found=1}
    END {exit !found}'; then
    reason 'An installed ax process is running; stop clients and host processes before removal'
  fi
}
launch_host_stopped() {
  launch_wait=0
  while [ "$launch_wait" -lt 50 ]; do
    launch_absent=false
    if launch_observe "user/$uid/dev.getaster.ax.host"; then
      if ! launch_owned_host "$launch_output"; then reason 'The macOS host service changed during removal'; return; fi
    else launch_result=$?; if [ "$launch_result" = 113 ]; then launch_absent=true
      else reason 'Cannot verify macOS host service removal'; return; fi
    fi
    if ! processes=$(ps -axww -o pid= -o command=); then reason 'Cannot inspect running ax processes'; return; fi
    if [ "$launch_absent" = true ] && ! printf '%s\n' "$processes" | AX_REMOVE_PREFIX="$base/versions/" AX_REMOVE_LAUNCHER="$bin/ax" AX_REMOVE_ALLOWED="$managed_pids" awk '
      BEGIN {prefix=ENVIRON["AX_REMOVE_PREFIX"]; launcher=ENVIRON["AX_REMOVE_LAUNCHER"]; allowed=ENVIRON["AX_REMOVE_ALLOWED"]}
      {pid=$1; line=$0; sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", line)}
      (index(line,prefix)==1 || line==launcher || index(line,launcher" ")==1) && index(" "allowed" "," "pid" ") {found=1}
      END {exit !found}'; then return; fi
    launch_wait=$((launch_wait + 1)); sleep 0.2
  done
  reason 'The macOS host is still stopping; retry removal after it exits'
}
# Only the selected services main processes may be stopped by this operation.
check_clients "$managed_pids"
if [ "$system" = true ]; then
  data_roots='/etc/ax /var/lib/ax /var/lib/ax-helper /run/ax'
  for path in $data_roots; do
    if [ "$path" = /var/lib/ax ] && [ -d "$path" ]; then
      state_uid=$(id -u ax-service-user) || { echo 'Managed service account is missing' >&2; exit 1; }
      safe_dir "$path" "$state_uid"
    else safe_dir "$path"; fi
  done
else
  safe_dir "$HOME/.ax"
  safe_dir "$HOME/.config/ax"
  safe_dir "$HOME/.local/state"
  safe_dir "$HOME/.local/state/ax"
  # A socket may be stale: require explicit inspection rather than guessing.
  if [ -d "$HOME/.ax/exec-runtime" ]; then
    if ! sockets=$(find -P "$HOME/.ax/exec-runtime" -name client.sock -type s -print); then reason 'Cannot inspect client broker sockets'
    elif [ -n "$sockets" ]; then reason 'A client broker socket exists; stop the matching profile daemon before removal'; fi
  fi
fi
safe_purge() {
  [ -d "$1" ] || return 0
  device=$(stat -c %d "$1" 2>/dev/null || stat -f %d "$1")
  parent_device=$(stat -c %d "$1/.." 2>/dev/null || stat -f %d "$1/..")
  if [ "$device" != "$parent_device" ]; then reason 'A purge root is a mount point; unmount it before removal'; fi
  if [ -f /proc/self/mountinfo ]; then
    # Also catch same-device bind mounts. Mountinfo escapes whitespace/backslashes.
    mounted=$(AX_PURGE_ROOT="$1" awk '
      {path=$5; gsub(/\\040/," ",path); gsub(/\\011/,"\t",path); gsub(/\\012/,"\n",path); gsub(/\\134/,"\\",path);
       root=ENVIRON["AX_PURGE_ROOT"]; if(path==root || index(path,root"/")==1) print "mounted"}
    ' /proc/self/mountinfo)
    if [ -n "$mounted" ]; then reason 'A purge tree contains a mount point; unmount it before removal'; fi
  fi
}
count_data() {
  if [ -d "$1" ]; then data_paths=$((data_paths + 1)); safe_purge "$1"; fi
}
purge_tree() {
  [ -d "$1" ] || return 0
  # Keep deletion inside find's directory traversal. Passing absolute paths to
  # a child shell would resolve mutable ancestors again. A mounted directory
  # cannot be removed; failure leaves the outcome unverified.
  find -P "$1" -xdev -depth -delete
}
if [ "$purge" = true ]; then
  if [ "$system" = true ]; then for path in $data_roots; do count_data "$path"; done
  else count_data "$HOME/.ax"; count_data "$HOME/.config/ax"; count_data "$HOME/.local/state/ax"; fi
fi
if [ "$plan" = true ] || [ "$blocked" = true ]; then report; exit 0; fi
# Finish all validation before service/file changes. Check jobs again after
# stopping admission, since jobs deliberately outlive API/helper processes.
if [ "$systemd" = true ] && [ -n "$service_names" ]; then
  if [ "$stop_services" = true ]; then
    for name in $service_names; do ctl stop "$name"; changed=true; done
  fi
  jobs_clear
  check_clients ''
  if [ "$blocked" = true ]; then report; exit 0; fi
  for name in $service_names; do ctl disable "$name"; done
fi
if [ "$launchd" = true ]; then
  if [ "$launch_loaded" = true ]; then
    /bin/launchctl bootout "user/$uid/dev.getaster.ax.host"
    changed=true
    launch_host_stopped
    if [ "$blocked" = true ]; then report; exit 0; fi
  fi
  launch_jobs_clear true
  check_clients ''
  if [ "$blocked" = true ]; then report; exit 0; fi
fi
if [ "$launcher" = true ]; then rm "$bin/ax"; changed=true; fi
for name in $service_names; do rm "$units/$name"; changed=true; done
if [ "$wrapper" = true ]; then rm "$wrapper_path"; changed=true; fi
if [ "$systemd" = true ] && [ -n "$service_names" ]; then ctl daemon-reload; fi
for release in "$base/versions/"*; do
  [ -d "$release" ] || continue
  rm "$release/ax"
  rmdir "$release"
  changed=true
done
if [ "$purge" = true ]; then
  if [ "$system" = true ]; then
    for path in $data_roots; do if [ -d "$path" ]; then purge_tree "$path"; changed=true; fi; done
  else
    for path in "$HOME/.ax" "$HOME/.config/ax" "$HOME/.local/state/ax"; do if [ -d "$path" ]; then purge_tree "$path"; changed=true; fi; done
  fi
fi
removed=true
report
