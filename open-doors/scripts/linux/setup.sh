#!/bin/sh
# Open Doors: one-time Linux setup so live scans need no terminal and no password each time.
#
#   setup.sh install   install nmap if missing, then the root-owned scan helper and its polkit rule
#   setup.sh remove    remove the helper and the polkit rule (nmap stays installed)
#
# Run as root. The web UI starts it through pkexec, the desktop's own password window:
#   pkexec /bin/sh /path/to/open-doors/scripts/linux/setup.sh install
# From a terminal: sudo sh scripts/linux/setup.sh install
#
# OPEN_DOORS_DESTDIR (tests only) installs under another root and skips nmap and chown;
# pkexec clears the environment, so it can never be set on the real path.
set -eu

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
DEST="${OPEN_DOORS_DESTDIR:-}"
HELPER="$DEST/usr/local/libexec/open-doors-nmap"
POLICY="$DEST/usr/share/polkit-1/actions/ro.opendoors.scan.policy"

say() { printf '%s\n' "setup: $*"; }
die() { printf '%s\n' "setup: error: $*" >&2; exit 1; }

if [ -z "$DEST" ] && [ "$(id -u)" != 0 ]; then
  die "run as root (pkexec or sudo)"
fi

install_nmap() {
  if [ -n "$DEST" ]; then say "test mode: nmap not touched"; return 0; fi
  for p in /usr/bin/nmap /usr/local/bin/nmap /bin/nmap; do
    if [ -x "$p" ]; then say "nmap already installed: $p"; return 0; fi
  done
  say "installing nmap"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y nmap || { apt-get update && apt-get install -y nmap; }
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y nmap
  elif command -v yum >/dev/null 2>&1; then
    yum install -y nmap
  elif command -v pacman >/dev/null 2>&1; then
    pacman -S --noconfirm --needed nmap
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install nmap
  else
    die "no known package manager (apt, dnf, yum, pacman, zypper): install nmap yourself"
  fi
  [ -x /usr/bin/nmap ] || [ -x /usr/local/bin/nmap ] || [ -x /bin/nmap ] || die "nmap is still missing after the install"
}

# copy SRC to DST with MODE, owned by root, replacing DST in one step
place() {
  src=$1 dst=$2 mode=$3
  mkdir -p "$(dirname -- "$dst")"
  tmp="$dst.new.$$"
  cp -- "$src" "$tmp"
  chmod "$mode" "$tmp"
  if [ -z "$DEST" ]; then chown root:root "$tmp"; fi
  mv -f -- "$tmp" "$dst"
}

case "${1:-}" in
  install)
    [ -f "$HERE/open-doors-nmap" ] && [ -f "$HERE/ro.opendoors.scan.policy" ] || die "helper files are missing next to setup.sh"
    [ -n "$DEST" ] || [ -x /usr/bin/python3 ] || die "/usr/bin/python3 is needed for the helper"
    install_nmap
    place "$HERE/open-doors-nmap" "$HELPER" 0755
    place "$HERE/ro.opendoors.scan.policy" "$POLICY" 0644
    say "installed $HELPER"
    say "installed $POLICY"
    say "done: live scans now run without a password (only Open Doors scans of private networks)"
    ;;
  remove)
    rm -f -- "$HELPER" "$POLICY"
    say "removed the helper and the polkit rule (nmap stays installed)"
    ;;
  *)
    die "usage: setup.sh install|remove"
    ;;
esac
