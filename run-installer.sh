#!/bin/sh
# Build and boot the enewaldOS installer, or boot the disk it installed.
#
#   ./run-installer.sh            build what changed, then boot the installer
#   ./run-installer.sh --disk     boot the installed disk
#   ./run-installer.sh --reset    delete the disk first (a blank disk)
#   ./run-installer.sh --arch x86_64 --build-only
#
# The installer is machines/enewaldos/install.lua with this tree's enewald:
# built for the guest, published to the private cache and pinned in a copy
# of machines/enewaldos. BUILD_SYSTEM selects the Nix build platform
# (default aarch64-linux). Use x86_64-linux with an x86_64 Linux builder
# to support same-CPU Linux builds in an x86_64 FreeBSD guest.
#
# For another QEMU host, copy the contents of result-install-x86_64/
# (the ISO and bin/run-enewald-vm, preserving their relative paths).
# Run MEM=8G DISK_SIZE=16G ENEWALD_DISK=./enewald-installer-x86_64.img bin/run-enewald-vm.
# Use ENEWALD_BOOT=disk with the same disk to boot it after installation.
# On hosts with separately packaged OVMF, set QEMU_EFI and QEMU_EFI_VARS
# to matching non-Secure Boot CODE and VARS firmware files.
# For a configured install, select a cache reachable from the guest.
# The template default is the builder's harmonia at http://10.0.2.2:31180.
#
# Environment: MEM (default 8G: evaluating nixpkgs takes ~4.5 GB), SMP (4),
# DISK_SIZE (16G), SSH_PORT (2222), SSH_KEY (default ~/.ssh/id_ed25519.pub:
# root on the ISO and the installer's default key).
set -eu
cd "$(dirname "$0")"
repo=$PWD

usage() { echo "usage: $0 [--arch aarch64|x86_64] [--build-only | --disk | --reset]"; }
mode=iso
arch=aarch64
while [ "$#" -gt 0 ]; do
  case "$1" in
    --arch)
      [ "$#" -ge 2 ] || { usage >&2; exit 2; }
      arch=$2
      shift
      ;;
    --build-only|--disk|--reset)
      [ "$mode" = iso ] || { usage >&2; exit 2; }
      mode=${1#--}
      ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
case "$arch" in
  aarch64) suffix= ;;
  x86_64) suffix=-x86_64 ;;
  *) usage >&2; exit 2 ;;
esac

target=$arch-freebsd
build_system=${BUILD_SYSTEM:-aarch64-linux}
case "$build_system" in
  *[!a-zA-Z0-9_-]*) echo "invalid BUILD_SYSTEM: $build_system" >&2; exit 2 ;;
esac
result=$repo/result-install$suffix
export ENEWALD_DISK=$repo/enewald-installer$suffix.img
export MEM=${MEM:-8G} SMP=${SMP:-4} DISK_SIZE=${DISK_SIZE:-16G}
runner=$result/bin/run-enewald-vm

if [ "$mode" = disk ]; then
  [ -s "$ENEWALD_DISK" ] || { echo "no installed disk ($ENEWALD_DISK): run $0 --arch $arch first" >&2; exit 1; }
  [ -x "$runner" ] || { echo "no installer build ($runner): run $0 --arch $arch first" >&2; exit 1; }
  ENEWALD_BOOT=disk exec "$runner"
fi
[ "$mode" = reset ] && rm -f "$ENEWALD_DISK"

say() { printf '\033[1m%s\033[0m\n' "$*" >&2; }
W=${XDG_CACHE_HOME:-$HOME/.cache}/enewald/installer$suffix
mkdir -p "$W"
log() { echo "$W/$1.log"; }
fail() { echo "failed; the log: $1" >&2; tail -20 "$1" >&2; exit 1; }

say "building enewald (host)"
nix-shell --run 'cargo build --bin enewald' >"$(log cargo)" 2>&1 || fail "$(log cargo)"
E=$repo/target/debug/enewald

say "building enewald for $target on $build_system and publishing it"
"$E" build enewald.lua --system "$build_system" --target "$target" -o "$W/enewald-freebsd" \
  >"$(log enewald-freebsd)" 2>&1 || fail "$(log enewald-freebsd)"
bin=$(readlink "$W/enewald-freebsd")
"$E" publish --name enewald-seed "$bin" >"$(log publish)" 2>&1 || fail "$(log publish)"

say "pinning it in a copy of machines/enewaldos"
M=$W/machine
rm -rf "$M"; mkdir -p "$M"
for f in $(git ls-files machines/enewaldos); do
  r=${f#machines/enewaldos/}; mkdir -p "$M/$(dirname "$r")"; cp "$f" "$M/$r"
done
cp enewald.lock "$M/"
# Both the installer and the config it writes import base.lua.
if [ "$build_system:$target" != aarch64-linux:aarch64-freebsd ]; then
  # Put the platform in the template so the guest can evaluate it directly.
  sed -e '/^  -- Built on the .* builder, cross-compiled to .* FreeBSD\.$/d' \
    -e "s/^  platform = .*/  platform = { system = \"$build_system\", cross = \"$target\" },/" \
    "$M/base.lua" >"$M/base.tmp"
  if ! grep -Fxq "  platform = { system = \"$build_system\", cross = \"$target\" }," "$M/base.tmp"; then
    echo "could not set the installer platform in $M/base.lua" >&2
    exit 1
  fi
  mv "$M/base.tmp" "$M/base.lua"
fi
"$E" pin-seed "$bin" --system "$target" --dir "$M" >"$(log pin)" 2>&1 || fail "$(log pin)"
git -C "$M" init -q
git -C "$M" add -A
git -C "$M" -c user.name=enewald -c user.email=enewald@localhost -c commit.gpgsign=false commit -qm machine

say "building the installer ISO"
key=${SSH_KEY:-$HOME/.ssh/id_ed25519.pub}
set --
[ -f "$key" ] && set -- --set "ssh_key=$(cat "$key")"
"$E" build "$M/install.lua" "$@" -o "$result" >"$(log iso)" 2>&1 || fail "$(log iso)"
if [ "$mode" = build-only ]; then
  printf '%s/%s\n' "$result" "$(cat "$result/iso-name")"
  exit 0
fi

# The serial console tells the guest no size: pass this terminal's.
size=$(stty size 2>/dev/null || echo "24 80")
say "booting the installer: log in as root (no password), then run:"
echo "    stty rows ${size% *} cols ${size#* }; enewald install" >&2
echo "  The disk is $ENEWALD_DISK (vtbd0). When it's done: power off, then $0 --arch $arch --disk" >&2
echo "  (Leave QEMU with Ctrl-A x.)" >&2
ENEWALD_BOOT=iso exec "$runner"
