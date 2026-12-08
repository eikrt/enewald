#!/bin/sh
# Boot an enewaldOS image built from examples/freebsd-iso/jellyfin.lua
# and check Jellyfin (aarch64-linux nixpkgs, a .NET program) in the Linux
# jail `media`:
#   the jail runs on 10.0.2.22 and its jellyfin service starts; from this
#   machine, through a port forward: /health says Healthy, the public system
#   info names the server, the web UI loads; inside the jail, jellyfin-ffmpeg
#   encodes a test video in software (libx264).
# Usage: jellyfin-test.sh <image out path> [timeout seconds]
# Needs qemu and curl on PATH. The example's root has no password on the console.
set -u
img=${1:?usage: jellyfin-test.sh <image out path> [timeout]}
limit=${2:-300}
dir=$(mktemp -d -t enewaldos-jellyfin.XXXXXX)
port=${JF_PORT:-8096}
export ENEWALD_DATA=$dir/data.img
export MEM=${MEM:-4G}
export SMP=${SMP:-4}
export ENEWALD_HOSTFWD="tcp:127.0.0.1:$port-10.0.2.22:8096"
export SSH_PORT=${SSH_PORT:-2252}   # not 2222: another VM may hold it
pid=""
ok=1
cleanup() {
  [ -n "$pid" ] && kill $pid 2>/dev/null
  rm -f "$dir/data.img"
  [ "$ok" = 1 ] && rm -rf "$dir"
}
trap cleanup EXIT
trap '' PIPE

log=$dir/console.log
rm -f "$dir/in"; mkfifo "$dir/in"
"$img/bin/run-enewald-vm" <"$dir/in" >"$log" 2>&1 &
pid=$!
exec 3>"$dir/in"
mark=0
wait_for() { # <extended regex> [seconds]: until it appears after $mark
  t=0
  while [ $t -lt "${2:-$limit}" ]; do
    if tail -c +$((mark + 1)) "$log" | grep -aEq "$1"; then mark=$(wc -c <"$log"); return 0; fi
    kill -0 $pid 2>/dev/null || return 1
    sleep 1; t=$((t + 1))
  done
  return 1
}
send() { printf '%s\r' "$1" >&3; }
check() { # label, regex, [seconds]
  if wait_for "$2" "${3:-60}"; then echo "  ok    $1"; else echo "  FAIL  $1"; ok=0; fi
}
http() { curl -s --max-time 20 "http://127.0.0.1:$port$1" || true; }
http_check() { # label, path, regex, [seconds]: poll this machine's forward
  t=0
  while [ $t -lt "${4:-60}" ]; do
    if http "$2" | grep -aEq "$3"; then echo "  ok    $1"; return 0; fi
    kill -0 $pid 2>/dev/null || break
    sleep 5; t=$((t + 5))
  done
  echo "  FAIL  $1"; ok=0; return 1
}

if ! wait_for "login:" "$limit"; then
  echo "  FAIL  login prompt"; ok=0
  echo "--- last lines of the console ---"; tail -30 "$log"; exit 1
fi
echo "  ok    login prompt"
send root
check "root shell" "enewaldOS on FreeBSD"
sleep 1

# Every command prints a marker built at run time ("X:$(...)"), so the echoed
# command line never matches its own expected output.
send 'set -- $(df -kP /var | tail -1); echo DF:$(($4 / 1048576))'
check "the data disk has the image's data_size (8G)" "DF:[5-9]"
send 'echo JS:$(jls -j media ip4.addr)'
check "Linux jail media runs on its address" "JS:10\\.0\\.2\\.22"
send 'echo SV:$(jexec media rc-service jellyfin status | tr -d " *")'
check "jellyfin service started in the jail" "SV:status:started"

# The first start creates the database and runs migrations: give it time.
http_check "/health says Healthy" /health "Healthy" 600
http_check "public system info names the server" /System/Info/Public '"ProductName":"Jellyfin Server"' 60
http_check "the web UI loads" /web/ "<title>Jellyfin</title>|jellyfin" 60

# The supervisor restarts a jellyfin that dies: its child must stay the same.
send 'sp=$(pgrep -j media -f "^supervise-daemon jellyfin"); a=$(pgrep -P $sp); sleep 60; b=$(pgrep -P $sp); echo ST:$([ -n "$a" ] && [ "$a" = "$b" ] && echo same || echo "$a/$b")'
check "jellyfin stays up (no restarts in 60 s)" "ST:same" 120
# compat.linux.debug=0: the Linuxulator's warnings stay off the console
if grep -aq "^linux: jid" "$log"; then echo "  FAIL  no Linuxulator warnings on the console"; ok=0
else echo "  ok    no Linuxulator warnings on the console"; fi

# Software transcoding with the jellyfin-ffmpeg jellyfin itself uses.
send 'f=$(ls -d /nix/store/*-jellyfin-ffmpeg-*/bin/ffmpeg | head -1); jexec media $f -v error -f lavfi -i testsrc=duration=2:size=320x240:rate=10 -c:v libx264 -y /tmp/t.mp4; echo TX:$? $(jexec media ls -s /tmp/t.mp4 2>&1 | tr -s " ")'
check "jellyfin-ffmpeg encodes H.264 in the jail" "TX:0 [1-9]" 180

if [ "$ok" != 1 ]; then # diagnostics
  send 'tail -30 /var/jail/media/root/var/log/jellyfin.log; ls /var/jail/media/root/var/home/jellyfin/log; echo DIAG:done'
  wait_for "DIAG:done" 60 || true
fi

send poweroff
t=0; while kill -0 $pid 2>/dev/null && [ $t -lt 90 ]; do sleep 1; t=$((t + 1)); done
exec 3>&-
kill $pid 2>/dev/null; sleep 1; kill -9 $pid 2>/dev/null
pid=""

if [ "$ok" = 1 ]; then echo "Jellyfin runs on enewaldOS"; exit 0; fi
echo "console log: $log"
echo "--- last lines of the console ---"; tail -40 "$log" | grep -v linux_ioctl_fallback
exit 1
