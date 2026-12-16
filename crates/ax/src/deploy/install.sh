# Values below are substituted with validated hex/digits or shell-quoted text.
set -eu
umask 077
digest=__DIGEST__
size=__SIZE__
version=__VERSION__
replace=__REPLACE__
marker=__MARKER__
nonce=__NONCE__
system=__SYSTEM__
configure=__CONFIGURE__
launchd=__LAUNCHD__
: "${HOME:?SSH account must have a home directory}"
if [ "$system" = true ]; then
  if [ "$(id -u)" != 0 ]; then echo '--system requires root' >&2; exit 1; fi
  base=/usr/local/share/ax
  bin=/usr/local/bin
else
  base="$HOME/.local/share/ax"
  bin="$HOME/.local/bin"
fi
# Validate existing user paths before creating or normalizing any directory.
# Managed base/versions permissions are normalized below; shared ancestors are not.
owner() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1"; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
user_dir() {
  if [ -L "$1" ]; then echo "Installation requires a real directory, not a symlink: $1" >&2; exit 1; fi
  if [ -e "$1" ]; then
    if [ ! -d "$1" ] || [ "$(owner "$1")" != "$uid" ]; then
      echo "Installation requires a directory owned by account UID $uid: $1" >&2; exit 1
    fi
    if [ "$2" != normalize ]; then
      permissions=$(mode "$1")
      case "$permissions" in *[0-7][2367]) echo "Installation requires removing write permission for others: $1" >&2; exit 1;; esac
      if [ "$1" != "$bin" ]; then
        case "$permissions" in *[2367][0-7]) echo "Installation requires removing write permission for group: $1" >&2; exit 1;; esac
      fi
    fi
  fi
}
if [ "$system" != true ]; then
  uid=$(id -u)
  for path in "$HOME" "$HOME/.local" "$HOME/.local/share" "$bin" "$HOME/.config" "$HOME/.config/systemd"; do user_dir "$path" strict; done
  if [ "$launchd" = true ]; then
    for path in "$HOME/Library" "$HOME/Library/LaunchAgents"; do user_dir "$path" strict; done
  else user_dir "$HOME/.config/systemd/user" strict; fi
  user_dir "$base" normalize
  user_dir "$base/versions" normalize
fi
if [ "$system" = true ]; then
  for path in /usr /usr/local /usr/local/share /usr/local/bin /usr/local/libexec; do
    if [ -L "$path" ]; then echo 'System installation ancestors must not be symlinks' >&2; exit 1; fi
    if [ -e "$path" ]; then
      if [ "$(stat -c %u "$path")" != 0 ]; then echo 'System install ancestors must be root-owned' >&2; exit 1; fi
      mode=$(stat -c %a "$path")
      case "$mode" in *[2367][0-7]|*[0-7][2367]) echo 'System install ancestors must not be writable by group/others' >&2; exit 1;; esac
    else mkdir -m 755 "$path"; fi
  done
else
  for path in "$HOME/.local" "$HOME/.local/share"; do
    if [ -L "$path" ]; then echo 'User installation ancestors must not be symlinks' >&2; exit 1; fi
    mkdir -p "$path"
  done
fi
for path in "$base" "$base/versions" "$bin"; do
  if [ -L "$path" ]; then echo 'Managed install directories must not be symlinks' >&2; exit 1; fi
  mkdir -p "$path"
  if [ "$system" = true ]; then
    if [ "$(stat -c %u "$path")" != 0 ]; then echo 'System installation directories must be root-owned' >&2; exit 1; fi
    mode=$(stat -c %a "$path")
    case "$mode" in *[2367][0-7]|*[0-7][2367]) echo 'System installation directories must not be writable by group/others' >&2; exit 1;; esac
  fi
done
if [ "$system" = true ]; then chmod 755 "$base" "$base/versions"; else chmod 700 "$base" "$base/versions"; fi
if ! mkdir "$base/.deploy-lock"; then
  echo 'Another deployment holds ~/.local/share/ax/.deploy-lock; inspect it before retrying' >&2
  exit 1
fi
stage=''
link="$bin/.ax-$nonce"
cleanup() {
  if [ -n "$stage" ]; then rm -rf "$stage"; fi
  rm -f "$link"
  rmdir "$base/.deploy-lock"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
stage=$(mktemp -d "$base/.stage.XXXXXXXX")
cat > "$stage/ax"
actual_size=$(wc -c < "$stage/ax" | tr -d ' ')
if [ "$actual_size" != "$size" ]; then echo 'Transferred artifact size mismatch' >&2; exit 1; fi
checksum() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | awk '{print $NF}'
  else echo 'Host needs sha256sum, shasum or openssl' >&2; return 1; fi
}
if [ "$(checksum "$stage/ax")" != "$digest" ]; then echo 'Transferred artifact checksum mismatch' >&2; exit 1; fi
chmod 755 "$stage/ax"
if [ "$("$stage/ax" --version)" != "ax $version" ]; then echo 'Staged ax failed version/loader compatibility check' >&2; exit 1; fi
"$stage/ax" deploy installed-report --check-only --marker "$marker" --launcher "$bin/ax" --binary "$stage/ax" --sha256 "$digest" --changed false >/dev/null
release="$base/versions/$digest"
if [ -L "$release" ]; then echo 'Release directory must not be a symlink' >&2; exit 1; fi
if [ -e "$release" ]; then
  if [ -L "$release/ax" ] || [ ! -f "$release/ax" ] || [ "$(checksum "$release/ax")" != "$digest" ]; then
    echo 'Existing immutable release failed verification' >&2; exit 1
  fi
else
  mv "$stage" "$release"
  stage=''
  if [ "$system" = true ]; then chmod 755 "$release"; fi
fi
if [ "$system" = true ]; then
  for path in "$release" "$release/ax"; do
    if [ "$(stat -c %u "$path")" != 0 ]; then echo 'System release must be root-owned' >&2; exit 1; fi
    mode=$(stat -c %a "$path")
    case "$mode" in *[2367][0-7]|*[0-7][2367]) echo 'System release must not be writable by group/others' >&2; exit 1;; esac
  done
fi
# Before the launcher switch, prove the incoming release can start with this
# node's deployed configuration; system deployments run the check as the
# service account, exactly as the host does. Deploy mode accepts exactly one
# refused shape — the deployment-owned policy read ticket, which the deploy's
# own Configure phase migrates after the switch — and is passed only when
# that Configure phase will follow: with --install-only nothing migrates the
# ticket afterwards, so no refusal is accepted. Every other refusal aborts
# here: a shape Configure cannot migrate would otherwise strand the node on
# the new binary with the old configuration. The pre-v1 messaging section is
# one such refusal, and its guidance names the kept release. A refusal leaves
# the launcher untouched and the release kept under versions/.
preflight() {
  echo 'The new ax version cannot run with the configuration deployed on this node; the deployment was aborted.' >&2
  echo "$check_output" >&2
  case "$check_output" in
    *"ax messaging reset"*)
      echo "The release is kept at $release/ax. Complete the transition on the node with '$release/ax messaging reset', then redeploy." >&2 ;;
    *)
      echo "The release is kept at $release/ax." >&2 ;;
  esac
  exit 1
}
if [ "$system" = true ]; then config=/etc/ax/server.json; else config="$HOME/.config/ax/server.json"; fi
if [ -f "$config" ]; then
  check_status=0
  set --
  if [ "$system" = true ]; then set -- runuser -u ax-service-user -- ; fi
  set -- "$@" "$release/ax" internal config-check --config "$config"
  if [ "$configure" = true ]; then set -- "$@" --deploy; fi
  check_output=$("$@" 2>&1) || check_status=$?
  if [ "$check_status" -ne 0 ]; then preflight; fi
fi
changed=true
if [ -L "$bin/ax" ]; then
  if [ -d "$bin/ax" ]; then echo 'An ax launcher must not point to a directory' >&2; exit 1; fi
  previous=$(readlink "$bin/ax")
  if [ "$previous" = "$release/ax" ]; then changed=false
  else case "$previous" in "$base/versions/"*/ax) ;; *)
    if [ "$replace" != true ]; then echo 'An unmanaged ax launcher exists; use --replace to back it up and replace it' >&2; exit 1; fi;;
  esac; fi
elif [ -e "$bin/ax" ]; then
  if [ ! -f "$bin/ax" ] || [ "$replace" != true ]; then echo 'An unmanaged ax path exists; use --replace for a regular executable' >&2; exit 1; fi
fi
backup=''
if [ "$changed" = true ]; then
  if [ -e "$bin/ax" ] || [ -L "$bin/ax" ]; then
    backup="$base/previous-$nonce"
    cp -P "$bin/ax" "$backup"
  fi
  ln -s "$release/ax" "$link"
  mv -f "$link" "$bin/ax"
  # Bounded retention: keep the release now selected and the one just replaced.
  # Pruning is best-effort so a cleanup failure never fails a successful install.
  keep=''
  if [ -n "$backup" ] && [ -L "$backup" ]; then
    target=$(readlink "$backup" 2>/dev/null || :)
    case "$target" in
      "$base/versions/"*/ax) keep="${target%/ax}" ;;
    esac
  fi
  for path in "$base"/previous-*; do
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then continue; fi
    if [ -n "$backup" ] && [ "$path" = "$backup" ]; then continue; fi
    rm -rf "$path" 2>/dev/null || :
  done
  for path in "$base"/versions/*; do
    if [ ! -d "$path" ]; then continue; fi
    name=${path##*/}
    case "$name" in *[!0-9a-f]*|'') continue ;; esac
    if [ "${#name}" -ne 64 ]; then continue; fi
    if [ "$path" = "$release" ]; then continue; fi
    if [ -n "$keep" ] && [ "$path" = "$keep" ]; then continue; fi
    rm -rf "$path" 2>/dev/null || :
  done
fi
# Paths are encoded by ax itself, avoiding hand-built JSON for home directories.
set -- deploy installed-report --marker "$marker" --launcher "$bin/ax" --binary "$release/ax" --sha256 "$digest" --changed "$changed" --backup "$backup"
if [ "$system" = true ]; then set -- "$@" --system; fi
if [ "$replace" = true ]; then set -- "$@" --replace; fi
"$release/ax" "$@"
