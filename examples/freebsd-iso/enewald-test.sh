#!/bin/sh
# enewaldOS with enewald on it and no Nix (machines/enewaldos):
#   1. the host builds this tree's enewald for aarch64-freebsd and publishes
#      it; it pins it in a copy of machines/enewaldos (its own git tree, with
#      a copy of the repo's lock), so the machine gets that binary from the
#      cache (image.enewald = "locked") and the repo's lock is left alone;
#      then it builds the disk image (generation 1) and the web variant, and
#      publishes both systems, so the machine can substitute them;
#   2. the machine boots; no nix, nix-store or nix-daemon in it; enewald and
#      enewald-eval run, and are the pinned binary; every path in /nix/store
#      has a native store record;
#   3. the machine has its own config (image.config): a git checkout at
#      /etc/enewald/config, made at first boot, holding only the config and
#      its enewald.lock; `enewald switch` with no config rebuilds it with the
#      recorded --set values and keeps the system it runs (same store path,
#      nothing built);
#   4. `enewald switch --set web=true` (no config, no --host): the web
#      variant, substituted from the builder's harmonia, activated, lighttpd
#      answers, generation 2; the --set value is recorded for the next switch;
#   5. `enewald gc` keeps both generations and the running system;
#      enewald-rollback goes back to generation 1.
# Usage (repo root): examples/freebsd-iso/enewald-test.sh <enewald>
# Needs the builder running (harmonia on 127.0.0.1:31180). The VM gets MEM
# (default 8G): evaluating the config takes enewald-eval several GB on
# FreeBSD, and the machine has no swap. KEEP=1 keeps the VM and the work
# directory.
set -u
E=${1:?usage: enewald-test.sh <enewald>}
mode=${2:-switch}
key=${ENEWALD_TEST_KEY:-$HOME/.local/share/enewald/enewaldos/ssh_ed25519}
[ -e "$key" ] || ssh-keygen -q -t ed25519 -N "" -C enewaldos-test -f "$key"
pub=$(cat "$key.pub")
port=${SSH_PORT:-2232}
W=$(mktemp -d -t enewaldos-enewald.XXXXXX)
pid=""
ok=1
pass() { echo "  ok    $1"; }
failed() { echo "  FAIL  $1"; ok=0; }
cleanup() {
  if [ -n "${KEEP:-}" ]; then echo "kept: VM pid $pid, dir $W"; return; fi
  [ -n "$pid" ] && kill $pid 2>/dev/null
  rm -f "$W/disk.img"
  [ $ok = 1 ] && rm -rf "$W"
}
trap cleanup EXIT

echo "building this tree's enewald for aarch64-freebsd"
"$E" build enewald.lua --system aarch64-linux --target aarch64-freebsd -o "$W/enewald" >"$W/build-enewald.log" 2>&1 \
  || { tail -30 "$W/build-enewald.log"; exit 1; }
bin=$(readlink "$W/enewald")
# The build test boots an image containing the locally built seed. Only the
# switch test exercises publication and substitution of test artifacts.
if [ "$mode" = switch ]; then
  "$E" publish --name enewald-seed "$bin" >"$W/publish-enewald.log" 2>&1 \
    || { tail -30 "$W/publish-enewald.log"; exit 1; }
fi
M="$W/machine"
for f in $(git ls-files machines/enewaldos); do
  r=${f#machines/enewaldos/}; mkdir -p "$M/$(dirname "$r")" && cp "$f" "$M/$r" || exit 1
done
cp enewald.lock "$M/"
"$E" pin-seed "$bin" --system aarch64-freebsd --dir "$M" >"$W/pin.log" 2>&1 || { cat "$W/pin.log"; exit 1; }
git -C "$M" init -q && git -C "$M" add -A && git -C "$M" -c user.name=t -c user.email=t@localhost -c commit.gpgsign=false commit -qm machine \
  || { echo "git in $M failed"; exit 1; }

# Publish the systems, not the disk image: the machine substitutes systems,
# and makefs/mkimg images aren't bit-reproducible (timestamps, GPT GUIDs).
system_of() { nix-store -q --references "$1" | grep -- '-system-' ; }
echo "building machines/enewaldos"
"$E" build "$M/config.lua" --set "ssh_key=$pub" -o "$W/image" >"$W/build.log" 2>&1 \
  || { tail -30 "$W/build.log"; exit 1; }
if [ "$mode" = switch ]; then
  "$E" build "$M/config.lua" --set "ssh_key=$pub" --set web=true -o "$W/image-web" >"$W/build-web.log" 2>&1 \
    || { tail -30 "$W/build-web.log"; exit 1; }
  "$E" publish --name enewaldos $(system_of "$W/image") $(system_of "$W/image-web") >"$W/publish.log" 2>&1 \
    || { tail -30 "$W/publish.log"; exit 1; }
fi

tail -f /dev/null | env ENEWALD_DISK="$W/disk.img" ENEWALD_BOOT=disk DISK_SIZE=16G MEM=${MEM:-8G} SMP=4 SSH_PORT=$port \
  ENEWALD_HOSTFWD="tcp:127.0.0.1:${WEB_PORT:-8092}-:80" "$W/image/bin/run-enewald-vm" >"$W/console.log" 2>&1 &
pid=$!
R() { ssh -p "$port" -i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
  -o ConnectTimeout=5 -o BatchMode=yes root@127.0.0.1 "$@"; }
t=0
until R true 2>/dev/null; do
  t=$((t + 3)); [ $t -gt 300 ] && { tail -30 "$W/console.log"; failed "ssh to the machine"; exit 1; }
  sleep 3
done
pass "the disk image boots and answers ssh"
if [ "$mode" = build ]; then
  ok=0
  . examples/freebsd-iso/build-test.sh
  ok=1
  exit 0
fi

# 2. No Nix; enewald runs; the store has records.
if R 'command -v nix-store || command -v nix || command -v nix-daemon || ls /nix/store | grep -E -- "-nix-[0-9]"' >/dev/null 2>&1; then
  failed "Nix is in the machine"
else
  pass "no nix, nix-store or nix-daemon"
fi
R 'enewald --version && test -x "$(command -v enewald-eval)" && uname -sm' >"$W/version" 2>&1 \
  && pass "enewald runs: $(tr '\n' ' ' <"$W/version")" || failed "enewald does not run: $(cat "$W/version")"
R 'readlink -f "$(command -v enewald)"' 2>/dev/null | grep -q "^$bin/" \
  && pass "it is the pinned binary $(basename "$bin")" || failed "enewald is not the pinned $bin"
n_store=$(R 'ls /nix/store | grep -vc "\.drv$"'); n_db=$(R 'ls /nix/var/enewald/db | wc -l | tr -d " "')
[ "$n_store" = "$n_db" ] && pass "$n_db store paths, each with a record" || failed "$n_store store paths but $n_db records"

# 3. The machine's own config, and a switch to it.
R 'cd /etc/enewald/config && test -e config.lua && git log --oneline && test -z "$(git status --porcelain)"' >"$W/config.log" 2>&1 \
  && pass "its own config is checked out at /etc/enewald/config: $(head -1 "$W/config.log")" \
  || { cat "$W/config.log"; failed "no config checkout on the machine"; }
files=$(R 'cd /etc/enewald/config && git ls-files | tr "\n" " "')
# the machine's tracked files (config.lua, base.lua, modules/...) and the lock
want_files=$( (git ls-files machines/enewaldos | sed 's|^machines/enewaldos/||'; echo enewald.lock) | LC_ALL=C sort -u | tr "\n" " ")
[ "$files" = "$want_files" ] && pass "the checkout holds the machine's files and its lock: $files" \
  || failed "the checkout holds: $files (expected $want_files)"
R 'grep -q aarch64-freebsd /etc/enewald/config/enewald.lock' && pass "its enewald.lock pins the aarch64-freebsd enewald" \
  || failed "the checkout's enewald.lock has no aarch64-freebsd pin"
cur() { R 'cd /system/current && pwd -P'; }
sys1=$(cur)
t0=$(date +%s)
if R "enewald switch" >"$W/same.log" 2>&1; then
  [ "$(cur)" = "$sys1" ] && pass "enewald switch to its own config keeps $sys1 ($(( $(date +%s) - t0 )) s)" \
    || failed "switching to its own config changed the system to $(cur)"
  grep -q "^building " "$W/same.log" && failed "switching to its own config built something"
else
  tail -20 "$W/same.log"; failed "enewald switch (same config) on the machine"
fi

# 4. Switch to the web variant, on the machine.
t0=$(date +%s)
if R "enewald switch --set web=true" >"$W/switch.log" 2>&1; then
  sys2=$(cur)
  [ "$sys2" != "$sys1" ] && pass "enewald switch: now $sys2 ($(( $(date +%s) - t0 )) s)" || failed "the system did not change"
else
  tail -20 "$W/switch.log"; failed "enewald switch on the machine"
fi
R 'rc-service lighttpd status' >/dev/null 2>&1 && pass "lighttpd runs after the switch" || failed "lighttpd is not running"
curl -fsS "http://127.0.0.1:${WEB_PORT:-8092}/" >/dev/null 2>&1 && pass "the page is served through the forward" || failed "no page on port ${WEB_PORT:-8092}"
R 'cat /etc/enewald/config.json' | grep -q '"web":true' && pass "the system records web=true for the next switch" \
  || failed "config.json lacks web=true"
R 'enewald-generations' >"$W/gens" 2>&1; grep -q 2 "$W/gens" && pass "generation 2 exists" || failed "no generation 2: $(cat "$W/gens")"

# 5. GC keeps the generations; rollback.
R 'enewald gc' >"$W/gc.log" 2>&1 && R "test -x $sys1/bin/enewald-activate && test -x ${sys2:-/nonexistent}/bin/enewald-activate && enewald --version" >/dev/null 2>&1 \
  && pass "enewald gc keeps both generations: $(grep -o 'deleted [0-9]* store paths[^)]*' "$W/gc.log" | tail -1)" \
  || { tail -5 "$W/gc.log"; failed "enewald gc broke a generation"; }
R 'enewald-rollback' >"$W/rollback.log" 2>&1 && [ "$(cur)" = "$sys1" ] \
  && pass "enewald-rollback: generation 1 again" || { tail -5 "$W/rollback.log"; failed "rollback"; }

[ $ok = 1 ] && echo "ALL PASSED" || echo "SOME FAILED (logs in $W)"
[ $ok = 1 ]
