#!/bin/sh
# Boot an enewaldOS image built with a vnet jail (--set vnet_jail=true
# --set jails=true) and check it from the root console:
#   edge has its own network stack: only lo0 and its epair end, its own
#   address and default route; bridge0 joins the uplink and the host's end;
#   edge reaches the host's address and web's (an ip4 jail on the host's
#   stack); this machine fetches edge's page through a port forward to its
#   address; a restart gives a fresh epair, and stopping it leaves no epair
#   behind. probe (a second vnet jail) gets its address by DHCP, and the
#   host's dhcpcd leaves the bridge and epairs alone. edge's firewall (pf on
#   the host, anchor jail/edge on its bridge port) lets http in but not
#   probe's pings, while edge's own pings to probe are answered; stopping
#   edge empties the anchor.
# Usage: vnet-test.sh <image out path> [timeout seconds]
# Needs qemu and curl on PATH. The example's root has no password on the console.
set -u
img=${1:?usage: vnet-test.sh <image out path> [timeout]}
limit=${2:-300}
dir=$(mktemp -d -t enewaldos-vnet.XXXXXX)
port=${EDGE_PORT:-8083}
export ENEWALD_DATA=$dir/data.img
export ENEWALD_HOSTFWD="tcp:127.0.0.1:$port-10.0.2.23:80"
export SSH_PORT=${SSH_PORT:-2233}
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
fetch() { curl -s --max-time 20 "http://127.0.0.1:$port/" || true; }

if ! wait_for "login:" "$limit"; then
  echo "  FAIL  login prompt"; echo "--- last lines of the console ---"; tail -30 "$log"; ok=0; exit 1
fi
echo "  ok    login prompt"
send root
check "root shell" "enewaldOS on FreeBSD"
sleep 1
# Every command prints a marker built at run time ("X:$(...)"), so the echoed
# command line never matches its own expected output.
send 'echo IFS:$(jexec edge ifconfig -l)'
check "edge sees only lo0 and its epair end" "IFS:lo0 ej0j"
send 'echo ADDR:$(jexec edge ifconfig ej0j | grep -o "inet [0-9.]*")'
check "edge's own address" "ADDR:inet 10\\.0\\.2\\.23"
send 'echo RT:$(jexec edge netstat -rn -f inet | grep -c "^default *10\.0\.2\.2 ")'
check "edge's default route via 10.0.2.2" "RT:1"
send 'echo HOSTIF:$(ifconfig -l | tr " " "\n" | grep -c ej0j)'
check "the jail's end isn't on the host" "HOSTIF:0"
send 'echo BR:$(ifconfig bridge0 | grep -o "member: [a-z0-9]*" | sort | tr "\n" " ")'
check "bridge0 joins both epairs' host ends and vtnet0" "BR:member: ej0h member: ej1h member: vtnet0"
send 'echo DH:$(jexec probe ifconfig ej1j | grep -o "inet 10\.0\.2\.[0-9]*")'
check "probe got an address by DHCP" "DH:inet 10\\.0\\.2\\.(1[5-9]|[2-9][0-9])" 60
send 'echo HN:$(ifconfig bridge0 | grep -c "inet ") $(ifconfig ej0h | grep -c "inet ") $(ifconfig ej1h | grep -c "inet ")'
check "the host's dhcpcd leaves the bridge and epairs alone" "HN:0 0 0"
send 'echo PF:$(pfctl -a jail/edge -sr 2>/dev/null | grep -c "block drop out on ej0h")'
check "edge's firewall rules in anchor jail/edge" "PF:1"
send 'echo PB:$(jexec probe ping -c1 -t3 10.0.2.23 >/dev/null 2>&1 && echo through || echo blocked)'
check "edge's firewall drops probe's ping" "PB:blocked" 30
send 'a=$(jexec probe ifconfig ej1j | grep -o "inet [0-9.]*" | cut -d" " -f2); echo PE:$(jexec edge ping -c1 -t5 $a >/dev/null 2>&1 && echo yes || echo no)'
check "edge's own ping to probe is answered (state)" "PE:yes" 30
send 'h=$(ifconfig vtnet0 | grep "inet 10.0.2.1[5-9]" | head -1 | cut -d" " -f2); echo PH:$(jexec edge ping -c1 -t5 $h >/dev/null 2>&1 && echo yes || echo no)'
check "edge reaches the host over the bridge" "PH:yes" 30
send 'echo PW:$(jexec edge ping -c1 -t5 10.0.2.20 >/dev/null 2>&1 && echo yes || echo no)'
check "edge reaches web (an ip4 jail on the host's stack)" "PW:yes" 30
send 'echo served-to-edge > /var/www/index.html; echo W:written'
check "page written" "W:written"
sleep 3
body=$(fetch)
if [ "$body" = "served-to-edge" ]; then echo "  ok    lighttpd in edge answers on 10.0.2.23:80"
else echo "  FAIL  lighttpd in edge: got '$body'"; ok=0; fi
send 'rc-service jail.edge restart >/dev/null 2>&1; echo RS:$(jls name | grep -c edge) $(ifconfig -l | tr " " "\n" | grep -c "^ej")'
check "rc-service jail.edge restart: one fresh epair (and probe's)" "RS:1 2" 120
sleep 3
body=$(fetch)
if [ "$body" = "served-to-edge" ]; then echo "  ok    edge answers after the restart"
else echo "  FAIL  edge after the restart: got '$body'"; ok=0; fi
send 'rc-service jail.edge stop >/dev/null 2>&1; echo ST:$(jls name | grep -c edge) $(ifconfig -l | tr " " "\n" | grep -c "^ej0") $(pfctl -a jail/edge -sr 2>/dev/null | grep -c .)'
check "rc-service jail.edge stop: no epair left, anchor empty" "ST:0 0 0" 120
send 'poweroff'
t=0; while kill -0 $pid 2>/dev/null && [ $t -lt 90 ]; do sleep 1; t=$((t + 1)); done
exec 3>&-

echo "console log: $log"
[ $ok = 1 ] && { echo "vnet jails work"; exit 0; }
echo "--- last lines of the console ---"; tail -30 "$log"
exit 1
