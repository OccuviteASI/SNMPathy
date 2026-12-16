#!/usr/bin/env bash
# Build an Ubuntu 26.04 LTS Server ISO that installs SNMPathy (server or collector), for Proxmox.
#
# On the Proxmox host (or any Debian / Ubuntu machine), as root:
#   curl -fsSL https://raw.githubusercontent.com/OccuviteASI/SNMPathy/main/scripts/iso/build-iso.sh | bash
#
# It downloads the newest Ubuntu 26.04 LTS live-server ISO (checked against Ubuntu's SHA256SUMS; an
# identical copy already in the output folder is reused) and the latest SNMPathy release, adds
# SNMPathy and a boot menu, and writes snmpathy-ubuntu-26.04.x-<version>.iso into Proxmox's ISO
# storage (/var/lib/vz/template/iso) or, elsewhere, the current folder.
#
# Options: --out DIR      where to write the ISO
#          --series 26.04 Ubuntu release (an LTS: 26.04, or 24.04)
#
# The boot menu waits for a choice (nothing is erased without one):
#   Install SNMPathy server (erases this disk) / Install SNMPathy collector (erases this disk)
#   / Ubuntu Server (normal install). The installer asks for the network, hostname, user and
#   password; the rest is automatic. Installed SNMPathy updates itself from GitHub, so this ISO
#   is only needed again to set up a new machine.
set -euo pipefail

REPO="OccuviteASI/SNMPathy"
SERIES="26.04"
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --series) SERIES="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$OUT" ]; then
  if [ -d /var/lib/vz/template/iso ]; then OUT=/var/lib/vz/template/iso; else OUT="$PWD"; fi
fi
mkdir -p "$OUT"
say() { printf '\n==> %s\n' "$*"; }

for tool in curl sha256sum xorriso; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    if [ "$tool" = xorriso ] && [ "$(id -u)" -eq 0 ] && command -v apt-get >/dev/null 2>&1; then
      say "Installing xorriso"
      # A Proxmox host without a subscription fails to refresh its enterprise repository: carry on.
      apt-get update -qq || echo "(some package sources could not be refreshed; installing anyway)"
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xorriso
    else
      echo "needs $tool (apt-get install $tool)" >&2; exit 2
    fi
  fi
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/snmpathy-iso.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# --- Ubuntu ------------------------------------------------------------------------------
BASE="https://releases.ubuntu.com/$SERIES"
curl -fsSL "$BASE/SHA256SUMS" -o "$WORK/SHA256SUMS"
UBUNTU="$(grep -o "ubuntu-${SERIES}[0-9.]*-live-server-amd64\.iso" "$WORK/SHA256SUMS" | sort -V | tail -1)"
[ -n "$UBUNTU" ] || { echo "no live-server ISO listed at $BASE" >&2; exit 1; }
WANT="$(grep " \*\?$UBUNTU\$" "$WORK/SHA256SUMS" | cut -d' ' -f1)"
SRC="$OUT/$UBUNTU"
if [ -f "$SRC" ] && [ "$(sha256sum "$SRC" | cut -d' ' -f1)" = "$WANT" ]; then
  say "Using $SRC (already downloaded)"
else
  say "Downloading $UBUNTU (about 3 GB)"
  curl -fL --retry 3 -o "$SRC.part" "$BASE/$UBUNTU"
  [ "$(sha256sum "$SRC.part" | cut -d' ' -f1)" = "$WANT" ] || { rm -f "$SRC.part"; echo "checksum mismatch: download again" >&2; exit 1; }
  mv -f "$SRC.part" "$SRC"
fi

# --- SNMPathy ----------------------------------------------------------------------------
say "Downloading the latest SNMPathy release"
mkdir -p "$WORK/snmpathy"
AUTH=()  # GitHub Actions passes its token: shared runners often exceed the anonymous API limit
[ -n "${GITHUB_TOKEN:-}" ] && AUTH=(-H "Authorization: Bearer $GITHUB_TOKEN")
VERSION="$(curl -fsSL "${AUTH[@]}" "https://api.github.com/repos/$REPO/releases/latest" | grep -o '"tag_name": *"v[^"]*"' | grep -o 'v[0-9.]*' | head -1)"
[ -n "$VERSION" ] || { echo "could not find the latest SNMPathy release" >&2; exit 1; }
for f in SNMPathy-linux SNMPathy-Collector-linux; do
  curl -fsSL --retry 3 -o "$WORK/snmpathy/$f" "https://github.com/$REPO/releases/download/$VERSION/$f"
  chmod 0755 "$WORK/snmpathy/$f"
done
HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
for f in install-snmpathy.sh user-data-server.yaml user-data-collector.yaml; do
  if [ -n "$HERE" ] && [ -f "$HERE/$f" ]; then
    cp "$HERE/$f" "$WORK/snmpathy/$f"  # run from a checkout: its own files
  else
    curl -fsSL --retry 3 -o "$WORK/snmpathy/$f" "https://raw.githubusercontent.com/$REPO/$VERSION/scripts/iso/$f"
  fi
done
chmod 0755 "$WORK/snmpathy/install-snmpathy.sh"
for role in server collector; do  # autoinstall reads user-data and meta-data from a folder
  mkdir -p "$WORK/snmpathy/$role"
  mv "$WORK/snmpathy/user-data-$role.yaml" "$WORK/snmpathy/$role/user-data"
  : > "$WORK/snmpathy/$role/meta-data"
done

# --- Boot menu ---------------------------------------------------------------------------
say "Adding SNMPathy $VERSION and the boot menu"
xorriso -osirrox on -indev "$SRC" -extract /boot/grub/grub.cfg "$WORK/grub.orig.cfg" >/dev/null 2>&1
chmod u+w "$WORK/grub.orig.cfg"
KERNEL="$(grep -m1 -E '^\s*linux\s' "$WORK/grub.orig.cfg" | awk '{print $2}')"
INITRD="$(grep -m1 -E '^\s*initrd\s' "$WORK/grub.orig.cfg" | awk '{print $2}')"
[ -n "$KERNEL" ] && [ -n "$INITRD" ] || { echo "unexpected boot menu in $UBUNTU" >&2; exit 1; }
{
  # Ubuntu's settings (font, colours) first, then the SNMPathy entries, then Ubuntu's own entries.
  awk '/^[[:space:]]*menuentry /{exit} {print}' "$WORK/grub.orig.cfg" | grep -v -E '^\s*set (timeout|default)='
  echo "# SNMPathy: wait for a choice (the SNMPathy entries erase the disk)."
  echo "set timeout=-1"
  echo "set default=0"
  for role in server collector; do
    echo "menuentry \"Install SNMPathy $role (erases this disk)\" {"
    echo "    set gfxpayload=keep"
    echo "    linux   $KERNEL autoinstall ds=nocloud\\;s=/cdrom/snmpathy/$role/ ---"
    echo "    initrd  $INITRD"
    echo "}"
  done
  awk 'found || /^[[:space:]]*menuentry /{found=1; print}' "$WORK/grub.orig.cfg" | grep -v -E '^\s*set (timeout|default)=' \
    | sed 's/menuentry "Try or Install Ubuntu Server"/menuentry "Ubuntu Server (normal install)"/'
} > "$WORK/grub.cfg"

NAME="snmpathy-ubuntu-${UBUNTU#ubuntu-}"
NAME="${NAME%-live-server-amd64.iso}-${VERSION}.iso"
say "Writing $OUT/$NAME"
rm -f "$OUT/$NAME"
xorriso -indev "$SRC" -outdev "$OUT/$NAME" \
  -map "$WORK/grub.cfg" /boot/grub/grub.cfg \
  -map "$WORK/snmpathy" /snmpathy \
  -boot_image any replay >/dev/null 2>"$WORK/xorriso.log" || { cat "$WORK/xorriso.log" >&2; exit 1; }

say "Done: $OUT/$NAME ($(du -h "$OUT/$NAME" | cut -f1))"
cat <<EOF

In Proxmox: Create VM > OS: use this ISO (it is in the "local" ISO storage when built on the
host) > 2 CPU cores, 2-4 GB memory, 32 GB disk or more > start it and pick an SNMPathy entry.
After the install: log in (the console and SSH show SNMPathy's address and next steps).
EOF
