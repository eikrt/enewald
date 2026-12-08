#!/bin/sh
# Install enewaldOS onto a disk and switch generations on the running system:
#   1. boot the ISO with a blank disk, log in as root, enewald-install -y vtbd0;
#   2. boot the disk (no ISO): generation 1 runs, state on the disk persists;
#   3. with ENEWALD=<enewald binary> and switch arguments after `--`:
#      `enewald switch <args>` from the host over ssh (as SWITCH_AS, default
#      root; another user goes through doas): a new generation runs at once,
#      with the services it adds (WEB=1: lighttpd answers on a forwarded
#      port; HEARTBEAT=1: the supervised demo daemon writes; JAILS=1 with
#      --set jails=true: no jail starts before the reboot, since generation
#      1's kernel has no nullfs (jail.web says so; tick needs web), and
#      racct is set for the next boot; after the reboot both run, and the
#      rollback stops both and unmounts their roots);
#      run-time passwords: root sets one, the user changes their own;
#      reboot: the new generation boots by default and the password stayed;
#      enewald-rollback: generation 1 again, and it stays the default across
#      a reboot; enewald-gc drops generation 2 and its store paths, and the
#      system still boots.
# A disk image (image.type = "disk") skips step 1 and checks that the root
# grows to the disk's size.
# Usage: install-test.sh <image out path> <ssh private key whose .pub is in the image>
#          [-- <config> --set ... ]   (SWITCH_USER=<name>: check uid 1000 is that user)
# Needs qemu on PATH. The example's root has no password on the console.
set -u
img=${1:?usage: install-test.sh <image> <ssh key>}
key=${2:?usage: install-test.sh <image> <ssh key>}
shift 2
[ "${1:-}" = "--" ] && shift
export ENEWALD_SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
pid=""
dir=$(mktemp -d -t enewaldos-install.XXXXXX)
# The disk grows to gigabytes: always delete it; keep the logs only when
# something failed (KEEP_DISK=1 keeps the disk too, for debugging).
cleanup() {
  [ -n "$pid" ] && kill $pid 2>/dev/null
  [ -n "${KEEP_DISK:-}" ] || rm -f "$dir/disk.img"
  [ "${ok:-0}" = 1 ] && [ -z "${KEEP_DISK:-}" ] && rm -rf "$dir"
}
trap cleanup EXIT
trap '' PIPE   # a VM that died must not kill the test through its console FIFO
export ENEWALD_DISK=$dir/disk.img
port=${SSH_PORT:-2222}
web_port=${WEB_PORT:-8080}
export ENEWALD_HOSTFWD="tcp:127.0.0.1:$web_port-:80"
ok=1
pass() { echo "  ok    $1"; }
failed() { echo "  FAIL  $1"; ok=0; }

# boot <log> [env...]: start the VM with its console on a FIFO
boot() {
  log=$1; shift
  rm -f "$dir/in"; mkfifo "$dir/in"
  env "$@" "$img/bin/run-enewald-vm" <"$dir/in" >"$log" 2>&1 &
  pid=$!
  exec 3>"$dir/in"
  mark=0
}
wait_for() { # <regex> [seconds]
  t=0
  while [ $t -lt "${2:-300}" ]; do
    # on a match, continue right after it: the next expected line may have
    # come in the same chunk
    hit=$(tail -c +$((mark + 1)) "$log" | grep -aEbo "$1" | head -1)
    if [ -n "$hit" ]; then m=${hit#*:}; mark=$((mark + ${hit%%:*} + ${#m})); return 0; fi
    kill -0 $pid 2>/dev/null || return 1
    sleep 1; t=$((t + 1))
  done
  return 1
}
send() { printf '%s\r' "$1" >&3; }
check() { if wait_for "$2" "${3:-120}"; then pass "$1"; else failed "$1"; fi; }
login_root() {
  # The prompt may have come in the same chunk as the previous match: if it
  # doesn't show up, an empty line makes getty print it again.
  if wait_for "login:" 240 || { send ""; wait_for "login:" 30; }; then pass "login prompt ($1)"; else failed "login prompt ($1)"; fi
  send root
  check "root shell ($1)" "root@[a-z]+:.*# " 60
}
halt() {
  # Wait for QEMU to exit by itself: killing it early (e.g. at syslog's
  # "halted by root") loses whatever the disk hasn't flushed yet.
  send "poweroff"
  t=0; while kill -0 $pid 2>/dev/null && [ $t -lt 120 ]; do sleep 1; t=$((t + 1)); done
  kill $pid 2>/dev/null; sleep 1; kill -9 $pid 2>/dev/null
  exec 3>&-
}
remote_as() { as=$1; shift; ssh -i "$key" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o BatchMode=yes -o ConnectTimeout=20 "$as@127.0.0.1" "$@" 2>/dev/null; }
remote() { remote_as root "$@"; }
# (stage 1 runs before the console is open: ask the booted system)
booted() { send "cat /system/generation"; check "boots generation $1" "^$1[[:space:]]*\$" 60; }

if [ -e "$img/iso-name" ]; then
  echo "== install from the live ISO"
  boot "$dir/1-install.log"
  login_root live
  before=$(cksum < "$ENEWALD_DISK") || exit 1
  send "enewald-install vtbd0"
  wait_for 'Type "yes" to continue:' || { failed "erase confirmation"; exit 1; }
  send "no"
  wait_for "root@[a-z]+:.*# " || { failed "return to shell after declining"; exit 1; }
  after=$(cksum < "$ENEWALD_DISK") || exit 1
  [ "$before" = "$after" ] || { failed "declining changed the disk"; exit 1; }
  pass "declining leaves the disk untouched"
  send "enewald-install -y vtbd0"
  check "enewald-install finishes" "enewald-install: done" 600
  halt
else
  echo "== a disk image: no install (the runner copies it to $ENEWALD_DISK)"
fi

echo "== boot the installed disk"
boot "$dir/2-disk.log" ENEWALD_BOOT=disk
check "installed root is writable" "installed system; the root is writable" 300
[ -e "$img/disk-name" ] && check "the root grows to fill the disk" "grew the root to fill" 300
login_root disk
send "cat /system/generation; echo kept > /var/root/note; enewald-generations"
check "generation 1 runs" "1  /nix/store/.*\\(running\\) \\(boot default\\)"

if [ -n "${ENEWALD:-}" ] && [ $# -gt 0 ]; then
  echo "== enewald switch from the host"
  if "$ENEWALD" switch "$@" --host "${SWITCH_AS:-root}@127.0.0.1" --port "$port" --identity "$key" >"$dir/switch.log" 2>&1; then
    pass "enewald switch (as ${SWITCH_AS:-root})"
  else
    failed "enewald switch (see $dir/switch.log)"; tail -5 "$dir/switch.log"
  fi
  out=$(remote 'cat /system/generation; id -un 1000')
  [ "$(echo "$out" | head -1)" = 2 ] && pass "generation 2 runs after the switch" || failed "generation after switch: $out"
  [ -n "${SWITCH_USER:-}" ] && { [ "$(echo "$out" | tail -1)" = "$SWITCH_USER" ] && pass "user $SWITCH_USER exists at once" || failed "user 1000 is '$(echo "$out" | tail -1)'"; }
  if [ -n "${WEB:-}" ]; then
    body=$(curl -s --max-time 20 "http://127.0.0.1:$web_port/" || true)
    case $body in *lighttpd*) pass "lighttpd started by the switch answers" ;; *) failed "lighttpd: '$body'" ;; esac
  fi
  if [ -n "${HEARTBEAT:-}" ]; then
    sleep 6
    n=$(remote 'wc -l < /var/tmp/heartbeat' | tr -d ' ')
    [ "${n:-0}" -ge 1 ] && pass "heartbeat daemon runs ($n beats)" || failed "heartbeat: '$n'"
  fi
  if [ -n "${JAILS:-}" ]; then
    web=$(remote 'rc-service jail.web start 2>&1')
    out=$(remote 'echo "J:$(jls name | wc -l | tr -d " ")"; echo '"'$(echo "$web" | grep -c "running kernel has no nullfs.*reboot")'"'; grep -c "kern.racct.enable" /boot/loader.conf* | grep -c ":1"')
    [ "$(echo "$out" | head -1)" = "J:0" ] && pass "no jail starts before racct is on (tick needs web)" || failed "jails after the switch: '$(echo "$out" | head -1)'"
    [ "$(echo "$out" | sed -n 2p)" -ge 1 ] && pass "jail.web refuses: the running kernel lacks nullfs until the reboot" || failed "jail.web: $web"
    [ "$(echo "$out" | tail -1)" -ge 1 ] && pass "racct is set for the next boot" || failed "kern.racct.enable not in loader.conf"
  fi
  if [ -n "${SWITCH_USER:-}" ]; then
    u=$SWITCH_USER
    printf 'first-pw\nfirst-pw\n' | remote "enewald-passwd $u" >/dev/null
    remote "echo first-pw | enewald-crypt check $u" && pass "root sets $u's password" || failed "root sets $u's password"
    printf 'first-pw\nsecond-pw\nsecond-pw\n' | remote_as "$u" passwd >/dev/null
    remote "echo second-pw | enewald-crypt check $u" && pass "$u changes their own password (doas)" || failed "$u changes their own password"
    printf 'wrong\nx\nx\n' | remote_as "$u" passwd >/dev/null
    remote "echo second-pw | enewald-crypt check $u" && pass "a wrong current password changes nothing" || failed "wrong current password"
  fi
  halt

  echo "== reboot: generation 2 is the default"
  boot "$dir/3-gen2.log" ENEWALD_BOOT=disk
  login_root gen2
  booted 2
  if [ -n "${SWITCH_USER:-}" ]; then
    send "echo second-pw | enewald-crypt check $SWITCH_USER && echo pw-kept"
    check "the changed password survives a reboot" "^pw-kept"
  fi
  if [ -n "${JAILS:-}" ]; then
    send 'echo JLS:$(jls name | sort | tr "\n" " ")'
    check "after the reboot both jails run" "JLS:tick web"
  fi
  send "cat /var/root/note; enewald-rollback"
  check "state survived the switch" "^kept"
  check "rollback to generation 1" "generation 1 is running and boots next"
  if [ -n "${JAILS:-}" ]; then
    send 'echo JR:$(jls name | wc -l | tr -d " ") $(mount -p | grep -c /var/jail/)'
    check "the rollback stops both jails and unmounts them" "JR:0 0" 60
  fi
  if [ -n "${HEARTBEAT:-}" ]; then
    send 'sleep 7; a=$(wc -l < /var/tmp/heartbeat); sleep 7; b=$(wc -l < /var/tmp/heartbeat); [ "$a" = "$b" ] && echo hb-stopped'
    check "the rollback stops the dropped daemon" "^hb-stopped" 60
  fi
  halt

  echo "== reboot: generation 1 stays the default"
  boot "$dir/4-gen1.log" ENEWALD_BOOT=disk
  login_root gen1
  booted 1
  send "enewald-generations"
  check "both generations listed" "2  /nix/store/"
  send "ls /nix/store | wc -l; enewald-gc -k 0; enewald-generations; ls /nix/store | wc -l"
  check "enewald-gc deletes generation 2's paths" "enewald-gc: deleted [1-9][0-9]* store paths"
  if wait_for "2  /nix/store/" 10; then failed "generation 2 still listed after gc"; else pass "generation 2 dropped"; fi
  halt

  echo "== reboot after gc"
  boot "$dir/5-gc.log" ENEWALD_BOOT=disk
  login_root "after gc"
  booted 1
fi
halt

[ $ok = 1 ] && { echo "install works"; exit 0; }
echo "logs: $dir"
echo "install test FAILED"
exit 1
