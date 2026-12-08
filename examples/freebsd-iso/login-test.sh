#!/bin/sh
# Boot an enewaldOS image and log in on the serial console as a configured user:
# getty -> login(1) -> PAM (pam_unix) -> the user's shell; then check the
# account (id, home), su to root (wheel), and power off.
# Usage: login-test.sh <image out path> [user] [password] [timeout seconds]
# With SSH_KEY=<private key>, also logs in over ssh (forwarded port 2222).
# With BOOT_KEYS=<keys>, stops autoboot at the loader menu and types them, then
# Enter (e.g. BOOT_KEYS=k boots the next generation in the "Kernel" list).
# With GENERATION=<n>, checks that the motd reports that generation.
# Needs qemu on PATH (enewald run / nix-shell -p qemu).
set -u
img=${1:?usage: login-test.sh <image out path> [user] [password] [timeout]}
user=${2:-enewald}
pass=${3:-enewald}
limit=${4:-300}
dir=$(mktemp -d -t enewaldos-login.XXXXXX)
log=${LOG:-$dir/console.log}
mkfifo "$dir/in"

"$img/bin/run-enewald-vm" <"$dir/in" >"$log" 2>&1 &
pid=$!
exec 3>"$dir/in"   # keep the console's input open

# wait_for <extended regex> [seconds]: until it appears in the log after $mark
mark=0
wait_for() {
  t=0
  while [ $t -lt "${2:-$limit}" ]; do
    if tail -c +$((mark + 1)) "$log" | grep -Eq "$1"; then
      mark=$(wc -c <"$log"); return 0
    fi
    kill -0 $pid 2>/dev/null || return 1
    sleep 1; t=$((t + 1))
  done
  return 1
}
send() { printf '%s\r' "$1" >&3; }

ok=1
check() { # label, regex, [seconds]
  if wait_for "$2" "${3:-60}"; then echo "  ok    $1"; else echo "  FAIL  $1"; ok=0; fi
}

if [ -n "${BOOT_KEYS:-}" ]; then
  # The loader autoboots after 2 s: poll fast for its countdown.
  t=0
  until grep -aEq "Autoboot in|Hit \[Enter\]" "$log" || [ $t -gt $((limit * 10)) ]; do sleep 0.1; t=$((t + 1)); done
  printf ' ' >&3; sleep 1
  printf '%s' "$BOOT_KEYS" >&3; sleep 1
  printf '\r' >&3
  echo "  sent  loader menu keys '$BOOT_KEYS'"
fi
check "login prompt" "login:" "$limit"
send "$user"
check "password prompt" "Password:"
send "$pass"
check "logged in (motd)" "enewaldOS on FreeBSD"
if [ -n "${GENERATION:-}" ]; then
  if grep -aq "generation $GENERATION of this image" "$log"; then echo "  ok    booted generation $GENERATION"
  else echo "  FAIL  booted generation $GENERATION: $(grep -ao 'generation [0-9?]* of this image' "$log" | head -1)"; ok=0; fi
fi
sleep 1
send "id"
check "uid 1000, in wheel" "uid=1000\\($user\\) gid=1000\\($user\\) groups=.*0\\(wheel\\)"
send "echo HOME=\$HOME; pwd -P"
check "home is /home/$user, on /var" "HOME=/home/$user"
send "touch ~/hello && ls -ln ~/hello"
check "home is writable and owned by the user" "1000 +1000 .*hello"
send "su -m root -c 'id -un; id -u' </dev/null"
check "su to root (wheel)" "^root"
send "exit"
check "logged out: login prompt again" "login: *$"
send "root"
# Root has no password in the example image (console only).
check "root login" "enewaldOS on FreeBSD|Password:"
# Optional: ssh in as the user with SSH_KEY (its public key must be in the
# image: --set "ssh_key=$(cat KEY.pub)").
if [ -n "${SSH_KEY:-}" ]; then
  out=$(ssh -i "$SSH_KEY" -p "${SSH_PORT:-2222}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o ConnectTimeout=20 "$user@127.0.0.1" 'id -un; echo $HOME' 2>/dev/null)
  if [ "$out" = "$user
/home/$user" ]; then echo "  ok    ssh login as $user (key)"; else echo "  FAIL  ssh login as $user: $out"; ok=0; fi
fi
send "poweroff"
# let QEMU exit by itself: an early kill can lose unflushed writes to the data disk
t=0; while kill -0 $pid 2>/dev/null && [ $t -lt 90 ]; do sleep 1; t=$((t + 1)); done

exec 3>&-
kill $pid 2>/dev/null; sleep 1; kill -9 $pid 2>/dev/null
echo "console log: $log"
[ $ok = 1 ] && { echo "login works"; exit 0; }
echo "--- last lines of the console ---"; tail -30 "$log"
exit 1
