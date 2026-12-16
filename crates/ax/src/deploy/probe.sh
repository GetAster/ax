set -eu
kernel=$(uname -s)
machine=$(uname -m)
case "$kernel" in
  Linux) os=linux;;
  Darwin) os=macos
    if [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then machine=arm64; fi;;
  *) exit 42;;
esac
case "$machine" in
  x86_64|amd64|AMD64) arch=x86_64;;
  aarch64|arm64|ARM64) arch=aarch64;;
  *) arch=unsupported;;
esac
libc=none
if [ "$os" = linux ]; then
  libc=unknown
  if getconf GNU_LIBC_VERSION >/dev/null 2>&1; then libc=gnu
  elif ldd --version 2>&1 | grep -qi musl; then libc=musl; fi
fi
systemd=false
cgroup=false
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then systemd=true; fi
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then cgroup=true; fi
printf '%s{"os":"%s","arch":"%s","libc":"%s","systemd":%s,"cgroup_v2":%s,"localappdata":""}\n' '__MARKER__' "$os" "$arch" "$libc" "$systemd" "$cgroup"
