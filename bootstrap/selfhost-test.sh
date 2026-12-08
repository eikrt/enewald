#!/usr/bin/env bash
# selfhost-test.sh <enewald> (self-hosting.md, Phase 5): boot the Nix-free VM
# (selfhost.lua) and close the loop inside it:
#   1. no Nix in the machine;
#   2. enewald_0 (the static seed) builds enewald.lua -> enewald_1;
#   3. enewald_1, in a fresh store, builds enewald.lua -> enewald_2:
#      the same output path and the same NAR hash (the fixpoint);
#   4. GC in enewald_2's store keeps its closure and frees the rest;
#   5. multi-user: enewald_1 runs `enewald daemon` as builder (the store's
#      owner); alice, who can't write /nix/store, builds a package through it,
#      and a GC (dry run) through the daemon keeps alice's result.
# Runs from the repo root. KEEP_VM=1 leaves the VM running; the work
# directory is ENEWALD_SELFHOST_DIR (default: a temporary one).
set -euo pipefail
E=${1:?usage: selfhost-test.sh <enewald>}
PORT=${SSH_PORT:-31139}
W=${ENEWALD_SELFHOST_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/enewald-selfhost.XXXXXX")}
mkdir -p "$W"
export ENEWALD_SELFHOST_DIR=$W
fail=0
pass() { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; fail=1; }

"$E" build selfhost.lua --set ssh_port=$PORT -o "$W/image" >"$W/build.log" 2>&1 || { tail -30 "$W/build.log"; exit 1; }
"$W/image/bin/run-enewald-vm" >"$W/console.log" 2>&1 </dev/null &
VM=$!
cleanup() {
  if [ "${KEEP_VM:-0}" = 1 ]; then echo "VM left running (pid $VM), dir $W"; return; fi
  kill $VM 2>/dev/null || true
}
trap cleanup EXIT
SSH=(ssh -p "$PORT" -i "$W/ssh/builder_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR -o ConnectTimeout=5 builder@127.0.0.1)
for i in $(seq 1 90); do
  "${SSH[@]}" true 2>/dev/null && break
  [ "$i" = 90 ] && { tail -40 "$W/console.log"; echo "FAIL: no ssh"; exit 1; }
  sleep 2
done
pass "the VM boots and answers ssh"

# 1. No Nix.
if "${SSH[@]}" 'command -v nix-store || command -v nix || command -v nix-daemon || ls /nix/store | grep -E -- "-nix-[0-9]"' >/dev/null 2>&1; then
  bad "Nix is in the machine"
else
  pass "no nix, nix-store or nix-daemon in the machine"
fi

# The repo, as a git working tree (std.source lists tracked files).
git ls-files -z | tar --null -T - -czf - | "${SSH[@]}" 'rm -rf ~/enewald && mkdir ~/enewald && tar -xzf - -C ~/enewald && cd ~/enewald && git init -q && git add -A'

# 2. The seed builds enewald.
t=$(date +%s)
if "${SSH[@]}" 'cd ~/enewald && enewald build enewald.lua -o ~/e1' >"$W/e1.log" 2>&1; then
  pass "enewald_0 (seed) built enewald_1 in $(( $(date +%s) - t )) s"
else
  tail -40 "$W/e1.log"; bad "enewald_0 could not build enewald"; exit 1
fi
e1=$("${SSH[@]}" 'readlink ~/e1')

# 3. enewald_1 builds enewald again, from an empty store.
t=$(date +%s)
if "${SSH[@]}" 'cd ~/enewald && ENEWALD_STORE_ROOT=$HOME/r2 ~/e1/bin/enewald build enewald.lua -o ~/e2' >"$W/e2.log" 2>&1; then
  pass "enewald_1 built enewald_2 in a fresh store in $(( $(date +%s) - t )) s"
else
  tail -40 "$W/e2.log"; bad "enewald_1 could not build enewald"; exit 1
fi
e2=$("${SSH[@]}" 'readlink ~/e2')
p1=${e1#*nix/store/}; p2=${e2#*nix/store/}
[ "$p1" = "$p2" ] && pass "same output path: $p1" || bad "output paths differ: $p1 vs $p2"
h1=$("${SSH[@]}" "grep -o '\"narHash\":\"[^\"]*\"' /nix/var/enewald/db/${p1%%-*}.json")
h2=$("${SSH[@]}" "grep -o '\"narHash\":\"[^\"]*\"' ~/r2/nix/var/enewald/db/${p2%%-*}.json")
[ "$h1" = "$h2" ] && pass "same NAR hash: $h1" || bad "NAR hashes differ: $h1 vs $h2"
"${SSH[@]}" '~/e2/bin/enewald --version' >/dev/null 2>&1 && pass "enewald_2 runs" || bad "enewald_2 does not run"

# 4. GC in enewald_2's store.
if "${SSH[@]}" 'ENEWALD_STORE_ROOT=$HOME/r2 ~/e2/bin/enewald gc' >"$W/gc.log" 2>&1 \
   && "${SSH[@]}" '~/e2/bin/enewald --version' >/dev/null 2>&1 \
   && "${SSH[@]}" "test -f ~/r2/nix/var/enewald/db/${p2%%-*}.json"; then
  sum=$(grep -o 'deleted [0-9]* store paths, [0-9.]* MiB' "$W/gc.log" | tail -1)
  n=$(echo "$sum" | cut -d' ' -f2)
  [ "${n:-0}" -gt 0 ] && pass "gc $sum; enewald_2 still runs" || bad "gc deleted nothing: $(tail -3 "$W/gc.log")"
else
  tail -20 "$W/gc.log"; bad "gc broke enewald_2's store"
fi

# 5. Multi-user, through enewald_1's daemon.
ALICE=("${SSH[@]:0:${#SSH[@]}-1}" alice@127.0.0.1)
"${SSH[@]}" "setsid $e1/bin/enewald daemon >~/daemon.log 2>&1 </dev/null & sleep 2; test -S /nix/var/enewald/daemon.sock" \
  && pass "enewald daemon serves /nix/var/enewald/daemon.sock" || bad "the daemon did not start"
if "${ALICE[@]}" 'touch /nix/store/planted' 2>/dev/null; then bad "alice can write /nix/store"; else pass "alice can't write /nix/store"; fi
"${ALICE[@]}" 'mkdir -p ~/t && cat > ~/t/enewald.lock' <enewald.lock
echo 'return std.system { options = {}, packages = function() return { hello = nixpkgs.hello:overrideAttrs{ doCheck = false } } end }' \
  | "${ALICE[@]}" 'cat > ~/t/hello.lua'
t=$(date +%s)
if "${ALICE[@]}" "cd ~/t && $e1/bin/enewald build hello.lua -o ~/hello" >"$W/alice.log" 2>&1 \
   && [ "$("${ALICE[@]}" '~/hello/bin/hello')" = "Hello, world!" ]; then
  pass "alice built hello through the daemon in $(( $(date +%s) - t )) s, and it runs"
else
  tail -30 "$W/alice.log"; bad "alice could not build through the daemon"
fi
"${SSH[@]}" 'grep -q "uid 1001 realise" ~/daemon.log' && pass "the daemon built for uid 1001" || bad "no realise from uid 1001 in the daemon's log"
hello=$("${ALICE[@]}" 'readlink ~/hello' || true)
if "${SSH[@]}" "$e1/bin/enewald gc -n" >"$W/gc-main.log" 2>&1 && "${SSH[@]}" 'grep -q "uid 1000 gc" ~/daemon.log'; then
  if grep -qx "$hello" "$W/gc-main.log"; then bad "gc would delete alice's rooted $hello"; else pass "gc (through the daemon) keeps alice's result: $(grep -o 'would delete [0-9]* store paths, [0-9.]* MiB' "$W/gc-main.log")"; fi
else
  tail -10 "$W/gc-main.log"; bad "gc through the daemon failed"
fi

[ $fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
exit $fail
