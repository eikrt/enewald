#!/bin/sh
# Boot an enewaldOS image built with the example's jails (--set jails=true
# --set persist=true) and check them from the root console:
#   both jails run (tick after web: depends), web has its own address and
#   hostname, serves the host's /var/www read-only (fetched from this machine
#   through a port forward to the jail's address), has its rctl limits; the
#   tick daemon runs inside its jail; OpenRC restarts and stops a jail and
#   its mounts go away; after a reboot, tick's /var (persist) kept its
#   files and web's (in memory) did not.
# Usage: jail-test.sh <image out path> [timeout seconds]
# Needs qemu and curl on PATH. The example's root has no password on the console.
set -u
img=${1:?usage: jail-test.sh <image out path> [timeout]}
limit=${2:-300}
dir=$(mktemp -d -t enewaldos-jails.XXXXXX)
web_port=${WEB_PORT:-8081}
export ENEWALD_DATA=$dir/data.img
export ENEWALD_HOSTFWD="tcp:127.0.0.1:$web_port-10.0.2.20:80"
export SSH_PORT=${SSH_PORT:-2232}   # not 2222: another VM may hold it
pid=""
ok=1
cleanup() {
  [ -n "$pid" ] && kill $pid 2>/dev/null
  rm -f "$dir/data.img"
  [ "$ok" = 1 ] && rm -rf "$dir"
}
trap cleanup EXIT
trap '' PIPE

boot() { # <log>
  log=$1
  rm -f "$dir/in"; mkfifo "$dir/in"
  "$img/bin/run-enewald-vm" <"$dir/in" >"$log" 2>&1 &
  pid=$!
  exec 3>"$dir/in"
  mark=0
}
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
login_root() {
  if ! wait_for "login:" "$limit"; then
    echo "  FAIL  login prompt"; ok=0
    echo "--- last lines of the console ---"; tail -30 "$log"; exit 1
  fi
  echo "  ok    login prompt"
  send root
  check "root shell" "enewaldOS on FreeBSD"
  sleep 1
}
poweroff() {
  send "poweroff"
  t=0; while kill -0 $pid 2>/dev/null && [ $t -lt 90 ]; do sleep 1; t=$((t + 1)); done
  exec 3>&-
  kill $pid 2>/dev/null; sleep 1; kill -9 $pid 2>/dev/null
  pid=""
}
fetch() { curl -s --max-time 20 "http://127.0.0.1:$web_port/" || true; }

# Every command prints a marker built at run time ("X:$(...)"), so the echoed
# command line never matches its own expected output.
echo "boot 1"
boot "$dir/console-1.log"
login_root
send 'echo JLS:$(jls name | tr "\n" " ")'
check "both jails run, tick after web (depends)" "JLS:web tick"
send 'echo HN:$(jexec web hostname) IP:$(jls -j web ip4.addr)'
check "web: own hostname and address" "HN:web IP:10\\.0\\.2\\.20"
send 'echo hello-from-the-host > /var/www/index.html; echo W:$(jexec web cat /srv/www/index.html)'
check "web sees the host's /var/www" "W:hello-from-the-host"
send 'echo RO:$(jexec web touch /srv/www/x 2>/dev/null && echo writable || echo read-only)'
check "the mount is read-only in the jail" "RO:read-only"
sleep 3
body=$(fetch)
if [ "$body" = "hello-from-the-host" ]; then echo "  ok    lighttpd in web answers on 10.0.2.20:80"
else echo "  FAIL  lighttpd in web: got '$body'"; ok=0; fi
send 'echo RCTL:$(rctl | grep jail:web: | tr "\n" " ")'
check "rctl rules for web" "RCTL:.*jail:web:maxproc:deny=64"
send 'echo USE:$(rctl -u jail:web | grep maxproc)'
check "racct counts web's processes" "USE:maxproc=[1-9]"
send 'sleep 6; echo TICK:$(jexec tick ps -ax -o user= -o command= | grep -c "^nobody.*while") $(wc -l < /var/jail/tick/root/var/tmp/tick)'
check "the tick daemon runs in its jail, as nobody" "TICK:1 +[1-9]"
send 'echo NET:$(jls -n -j tick ip4)'
check "tick has no IPv4 (network none)" "NET:ip4=disable"
send 'jexec tick sh -c "echo kept > /var/marker"; jexec web sh -c "echo lost > /var/marker"; echo MARK:done'
check "markers written" "MARK:done"
send 'rc-service jail.web restart >/dev/null 2>&1; echo JLS2:$(jls name | tr "\n" " ")'
check "rc-service jail.web restart" "JLS2:.*web" 120
sleep 3
body=$(fetch)
if [ "$body" = "hello-from-the-host" ]; then echo "  ok    web answers after the restart"
else echo "  FAIL  web after the restart: got '$body'"; ok=0; fi
send 'rc-service jail.tick stop >/dev/null 2>&1; echo STOP:$(jls name | tr "\n" " ")M:$(mount -p | grep -c /var/jail/tick/)'
check "rc-service jail.tick stop: gone, unmounted" "STOP:web M:0" 120
poweroff

echo "boot 2"
boot "$dir/console-2.log"
login_root
send 'echo M1:$(jexec tick cat /var/marker 2>&1) M2:$(jexec web cat /var/marker 2>/dev/null || echo none)'
check "tick's /var persisted, web's did not" "M1:kept M2:none"
poweroff

echo "console logs: $dir"
[ $ok = 1 ] && { echo "jails work"; exit 0; }
echo "--- last lines of the console ---"; tail -30 "$log"
exit 1
