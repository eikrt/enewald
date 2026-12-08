#!/bin/sh
# Build and boot the enewaldOS test image, then exercise the jail executor.
# Run from the repository root with the builder and its Harmonia cache running.
if [ "${mode:-}" != build ]; then
  exec examples/freebsd-iso/enewald-test.sh "${1:?usage: build-test.sh <enewald>}" build
fi

set -e
nonce="$(date +%s)-$$"
nixpkgs=$(nix eval --impure --raw --expr '(builtins.fromJSON (builtins.readFile ./enewald.lock)).nixpkgs.path')
curl -fsS http://127.0.0.1:31180/nix-cache-info >"$W/fetch.expected"
hash=$(nix hash file "$W/fetch.expected")
cat >"$W/builds.nix" <<'NIX'
{ nixpkgs, nonce, hash, test, result ? "drv" }:
let
  pkgs = import (/. + nixpkgs) { localSystem.system = "aarch64-linux"; };
  drv = {
    trivial = pkgs.runCommand "enewald-jail-trivial-${nonce}" { } ''
      test "$(id -u)" = 1000
      test "$(id -g)" = 100
      test "$TMPDIR" = /build
      test -c /dev/null
      test -r /proc/self/status
      test -d /sys
      test "$(cat <(echo ok))" = ok
      /bin/sh -c 'echo ok > /dev/shm/check'
      test "$(cat /dev/shm/check)" = ok
      if (echo > /dev/tcp/10.0.2.2/31180) 2>/dev/null; then exit 1; fi
      echo ok > "$out"
    '';
    hello = pkgs.hello.overrideAttrs { pname = "enewald-jail-hello-${nonce}"; };
    fetch = pkgs.fetchurl {
      url = "http://10.0.2.2:31180/nix-cache-info";
      name = "enewald-jail-fetch-${nonce}";
      inherit hash;
    };
    hold = pkgs.runCommand "enewald-jail-hold-${nonce}" { } ''
      touch ready
      sleep 300
    '';
  }.${test};
in if result == "paths" then "${drv.drvPath} ${drv.outPath}" else drv
NIX
# Resolve the guest's nixpkgs pin through enewald before calling the evaluator
# directly. A newly booted image may not contain the source tree yet.
R 'cd /etc/enewald/config && enewald eval config.lua' >"$W/prepare.log" 2>&1 ||
  { tail -30 "$W/prepare.log"; exit 1; }
R 'cat > /tmp/enewald-builds.nix' <"$W/builds.nix"

guest_paths() {
  R "enewald-eval /tmp/enewald-builds.nix --store-root / --argstr nixpkgs '$nixpkgs' \
    --argstr nonce '$nonce' --argstr hash '$hash' --argstr test '$1' --argstr result paths" >"$W/paths"
  read -r drv out <"$W/paths"
  drv=${drv#\"}
  out=${out%\"}
}

clean_guest() {
  R 'set -e
    mounts=$(mount -p)
    jails=$(jls -n name)
    test -z "$(printf "%s\n" "$mounts" | grep /nix/var/enewald/builds/)"
    test -z "$(printf "%s\n" "$jails" | grep enewald-build-)"'
}

for test_case in trivial hello fetch; do
  guest_paths "$test_case"
  R "cd /etc/enewald/config && ENEWALD_BUILD_CORES=2 enewald native realise '$drv'" >"$W/$test_case.log" 2>&1 ||
    { tail -30 "$W/$test_case.log"; exit 1; }
  case "$test_case" in
    trivial) R "test \"\$(cat '$out')\" = ok && test \"\$(stat -c %u:%g '$out')\" = 0:0" ;;
    hello)
      reference_drv=$(nix-instantiate "$W/builds.nix" --argstr nixpkgs "$nixpkgs" \
        --argstr nonce "$nonce" --argstr hash "$hash" --argstr test hello)
      test "$reference_drv" = "$drv"
      reference_out=$(nix-store --realise "$reference_drv" 2>"$W/hello-reference.log") ||
        { tail -30 "$W/hello-reference.log"; exit 1; }
      expected=$(nix hash path --base32 "$reference_out")
      R "'$out/bin/hello' && enewald native path-info '$out'" | grep -F "$expected"
      ;;
    fetch)
      R "cat '$out'" >"$W/fetch.actual"
      cmp "$W/fetch.expected" "$W/fetch.actual"
      ;;
  esac
  clean_guest
  pass "$test_case builds in a jail and leaves no jail or mounts"
done

guest_paths hold
R "cd /etc/enewald/config && enewald native realise '$drv'" >"$W/hold.log" 2>&1 &
hold_ssh=$!
R sh -s -- "${drv##*/}" <<'GUEST'
set -eu
hash=${1%%-*}
cd /nix/var/enewald/builds
for i in $(seq 1 120); do
  set -- "$hash"-*/root/build/ready
  if [ -f "$1" ]; then
    work=${1%/root/build/ready}
    helper=$(ps axww -o pid= -o command= |
      while read -r pid executable subcommand spec rest; do
        case "$executable:$subcommand:$spec" in
          */enewald:__sandbox:*/"$work/spec.json") printf '%s\n' "$pid" ;;
        esac
      done)
    test -n "$helper"
    kill -KILL "$helper"
    exit 0
  fi
  sleep 1
done
exit 1
GUEST
if wait "$hold_ssh"; then
  failed "the killed sandbox helper reported a successful build"
  exit 1
fi
clean_guest
pass "the caller cleans up after a killed sandbox helper"

if [ "${COWSAY:-0}" = 1 ]; then
  # This can build the FreeBSD cross toolchain when the cache is cold.
  R 'set -e
    cd /etc/enewald/config
    while IFS= read -r line; do
      printf "%s\n" "$line"
      case "$line" in
        "    return {") printf "%s\n" "      cowsay = nixpkgs.cowsay," ;;
      esac
    done <base.lua >base.lua.new
    mv base.lua.new base.lua
    ENEWALD_BUILD_CORES=2 enewald switch
    /system/current/bin/cowsay enewald' >"$W/cowsay.log" 2>&1 ||
    { tail -30 "$W/cowsay.log"; exit 1; }
  clean_guest
  pass "enewald switch installs FreeBSD cowsay"
fi
