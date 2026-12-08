#!/bin/sh
# Boot an enewaldOS image built with --set redis=true (or linux=true and
# REDIS=0) and check, from the root
# console, that the FreeBSD kernel runs Linux programs from the shared
# /nix/store (plain aarch64-linux nixpkgs, under the Linuxulator):
#   the linux service loaded the modules and mounted the Linux /proc, /sys and
#   /dev; hello (dynamic glibc) and jq run; a Linux process sees itself in the
#   Linux /proc; a FreeBSD pipeline feeds a Linux program; with REDIS (the
#   default), Linux nixpkgs' redis runs as a supervised service and answers.
# Usage: linux-test.sh <image out path> [timeout seconds]
# Needs qemu on PATH. The example's root has no password on the console.
set -u
img=${1:?usage: linux-test.sh <image out path> [timeout]}
limit=${2:-300}
dir=$(mktemp -d -t enewaldos-linux.XXXXXX)
export SSH_PORT=${SSH_PORT:-2242}   # not 2222: another VM may hold it
pid=""
ok=1
cleanup() {
  [ -n "$pid" ] && kill $pid 2>/dev/null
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

if ! wait_for "login:" "$limit"; then
  echo "  FAIL  login prompt"; ok=0
  echo "--- last lines of the console ---"; tail -30 "$log"; exit 1
fi
echo "  ok    login prompt"
send root
check "root shell" "enewaldOS on FreeBSD"
sleep 1

L=/linux/bin
# Every command prints a marker built at run time ("X:$(...)"), so the echoed
# command line never matches its own expected output.
send 'echo SVC:$(rc-service linux status | tr -d " *")'
check "linux service started" "SVC:status:started"
if [ "$ok" != 1 ]; then # diagnostics: start it by hand
  send 'ls /system/current/kernel; rc-service linux start; echo DIAG:done'
  wait_for "DIAG:done" 60 || true
fi
send 'echo KLD:$(kldstat -q -n linux64.ko && echo yes)'
check "linux64 module loaded" "KLD:yes"
send 'echo MNT:$(mount -p | grep -c "[[:space:]]/compat/linux")'
check "Linux /proc, /sys, /dev mounted" "MNT:[4-5]"
send 'echo H:$('$L'/hello)'
check "hello (aarch64-linux glibc) runs" "H:Hello, world!"
send 'echo J:$(echo "{\"os\":\"enewaldOS\"}" | '$L'/jq -r .os)'
check "jq reads a FreeBSD pipe" "J:enewaldOS"
send 'echo P:$('$L'/jq -nr --rawfile s /proc/self/stat "\$s | split(\" \")[1]")'
check "a Linux process sees itself in the Linux /proc" "P:\\(jq\\)"
send 'echo U:$('$L'/jq -nr --rawfile s /proc/version "\$s | split(\" \")[0]")'
check "the Linux /proc says Linux" "U:Linux"

if [ "${REDIS:-1}" = 1 ]; then
  send 'echo RS:$(rc-service redis status | tr -d " *")'
  check "redis service started (needs linux)" "RS:status:started"
  send 'sleep 2; echo RP:$('$L'/redis-cli -h 127.0.0.1 ping)'
  check "redis answers PING" "RP:PONG"
  send ''$L'/redis-cli -h 127.0.0.1 set enewald "on FreeBSD" >/dev/null; echo RG:$('$L'/redis-cli -h 127.0.0.1 get enewald)'
  check "redis SET/GET" "RG:on FreeBSD"
  # a Linux PR_SET_NAME renames the whole process under the Linuxulator
  # (redis-server shows as jemalloc_bg_thd): count the supervisor's children
  send 'sp=$(pgrep -j none -f "^supervise-daemon redis"); echo RO:$(pgrep -P $sp | wc -l | tr -d " ")'
  check "redis-server is one supervised process" "RO:1"
fi
if [ "${JAIL:-1}" = 1 ]; then
  # the Linux jail kv (--set linux_jail=true): redis on its own address
  send 'echo JS:$(jls -j kv ip4.addr)'
  check "Linux jail kv runs on its address" "JS:10\\.0\\.2\\.21"
  send 'sleep 2; echo JP:$(jexec kv /linux/bin/redis-cli -h 10.0.2.21 ping)'
  check "redis inside the Linux jail answers" "JP:PONG"
  send 'echo JV:$(jexec kv cat /compat/linux/proc/version | cut -d" " -f1)'
  check "the jail has the Linux /proc" "JV:Linux"
  send 'sp=$(pgrep -j kv -f "^supervise-daemon redis"); echo JX:$(pgrep -P $sp | wc -l | tr -d " ")'
  check "redis runs inside the jail (a jailed process)" "JX:1"
fi

send poweroff
t=0; while kill -0 $pid 2>/dev/null && [ $t -lt 90 ]; do sleep 1; t=$((t + 1)); done
exec 3>&-
kill $pid 2>/dev/null; sleep 1; kill -9 $pid 2>/dev/null
pid=""

if [ "$ok" = 1 ]; then echo "Linux programs run on enewaldOS"; exit 0; fi
echo "console log: $log"
echo "--- last lines of the console ---"; tail -40 "$log"
exit 1
