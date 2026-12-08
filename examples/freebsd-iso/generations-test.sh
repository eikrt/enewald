#!/bin/sh
# Generations and rollback, end to end, in a throwaway profile:
#   1. build generation 1 (demo user "enewald") and generation 2 (user "alice");
#      the image boots generation 2 by default: alice can log in;
#   2. the same image, "Kernel" set to gen-1 at the loader menu: generation 1
#      boots, and enewald can log in;
#   3. --rollback: generation 1 becomes the default; no new generation;
#   4. building generation 2's config again adds nothing (unchanged system).
# Usage: generations-test.sh <enewald binary>   (needs qemu on PATH)
set -eu
enewald=${1:?usage: generations-test.sh <enewald binary>}
here=$(cd "$(dirname "$0")" && pwd)
cfg=$here/config.lua
state=$(mktemp -d -t enewald-gen-test.XXXXXX)
export XDG_STATE_HOME=$state
p=gen-test
fail=0
step() { echo "== $*"; }
image() { readlink "$state/enewald/profiles/$p/image"; }

step "generation 1 (user enewald)"
"$enewald" build "$cfg" --profile $p >/dev/null
step "generation 2 (user alice)"
"$enewald" build "$cfg" --profile $p --set user=alice >/dev/null
"$enewald" generations --profile $p
n=$("$enewald" generations --profile $p --json | grep -o '"default":[0-9]*' | cut -d: -f2)
[ "$n" = 2 ] || { echo "FAIL default is '$n', expected 2"; fail=1; }

step "boot the default (generation 2): alice logs in"
GENERATION=2 "$here/login-test.sh" "$(image)" alice enewald 300 || fail=1

step "same image, loader menu Kernel -> gen-1: enewald logs in"
BOOT_KEYS=k GENERATION=1 "$here/login-test.sh" "$(image)" enewald enewald 300 || fail=1

step "rollback: generation 1 becomes the default"
"$enewald" build "$cfg" --profile $p --rollback >/dev/null
GENERATION=1 "$here/login-test.sh" "$(image)" enewald enewald 300 || fail=1

step "generation 2's config again: no new generation"
"$enewald" build "$cfg" --profile $p --set user=alice >/dev/null
count=$("$enewald" generations --profile $p --json | grep -o '"n":' | wc -l | tr -d ' ')
[ "$count" = 2 ] || { echo "FAIL $count generations, expected 2"; fail=1; }
"$enewald" generations --profile $p

rm -rf "$state"
[ $fail = 0 ] && { echo "generations work"; exit 0; }
echo "generations test FAILED (see the FAIL lines above)"
exit 1
