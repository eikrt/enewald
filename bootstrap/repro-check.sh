#!/usr/bin/env bash
# Is a config's package reproducible? Build it, then build a twin that differs
# only by an unused variable (`--set repro=<salt>`), so the builder really
# builds it again, and compare the two outputs byte for byte with their own
# store paths masked. Works on remote builders, where `nix-store --check`
# doesn't. Exits 0 when identical, 1 when not (and lists the differing files).
#   bootstrap/repro-check.sh <enewald> <config.lua> <package> [enewald build args...]
set -euo pipefail
enewald=$1 config=$2 pkg=$3; shift 3
out() {
  "$enewald" build "$config" --json "$@" |
    python3 -Ic 'import json,sys; print(json.load(sys.stdin)["packages"][sys.argv[1]]["outPath"])' "$pkg"
}
a=$(out "$@")
b=$(out --set "repro=$(date +%s)-$$" "$@")
echo "first:  $a"
echo "second: $b"
python3 -I - "$a" "$b" <<'PY'
import hashlib, os, subprocess, sys
a, b = sys.argv[1], sys.argv[2]
ha, hb = os.path.basename(a)[:32].encode(), os.path.basename(b)[:32].encode()
dump = lambda p: subprocess.run(["nix-store", "--dump", p], check=True, capture_output=True).stdout
na, nb = dump(a), dump(b).replace(hb, ha)
if na == nb:
    print(f"reproducible: {hashlib.sha256(na).hexdigest()} ({len(na)} bytes, self-references masked)")
    sys.exit(0)
print("NOT reproducible; differing files:")
for root, _, files in os.walk(a):
    for f in files:
        pa = os.path.join(root, f)
        pb = os.path.join(b, os.path.relpath(pa, a))
        try:
            da, db = open(pa, "rb").read(), open(pb, "rb").read().replace(hb, ha)
        except OSError:
            print("  (missing)", os.path.relpath(pa, a)); continue
        if da != db:
            n = sum(x != y for x, y in zip(da, db)) + abs(len(da) - len(db))
            print(f"  {os.path.relpath(pa, a)}: {n} bytes differ")
sys.exit(1)
PY
