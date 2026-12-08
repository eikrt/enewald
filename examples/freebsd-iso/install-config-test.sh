#!/bin/sh
# Installing from an installer's answers (machines/enewaldos/install.lua):
#   1. the host builds this tree's enewald for aarch64-freebsd, publishes it
#      and pins it in a copy of machines/enewaldos (as enewald-test.sh does),
#      and builds the installer ISO. From an answers file (hostname box, user
#      eino as admin, root locked, the web module) it writes the config with
#      `enewald install --dry-run`, builds it and publishes its system;
#   2. the ISO boots with an empty disk; over ssh, `enewald install --answers
#      ... --disk vtbd0 -y` writes the same config from the live system's own
#      (the template), checks it and runs `enewald-install vtbd0 <config>`:
#      the store is copied from the ISO, the rest substituted, the system
#      built by `enewald switch --root /mnt`;
#   3. the disk boots: it runs exactly the system the host built (same store
#      path) as generation 1, named box; eino logs in with the key and is in
#      wheel; root's password is locked; lighttpd runs; the time zone,
#      static network, swap partition, keymap and loader.conf are the
#      answers'; ntpd runs and eino's ssh login has the locale's LANG;
#      the checkout holds the generated config.lua in one commit;
#      `enewald switch` with no config keeps the system.
# With FRONTEND=plain, step 2 logs in on the ISO's serial console as root
# and answers `enewald install`'s questions one by one (the same answers,
# with eino's password empty: keys only, so both configs are equal; eino's
# key is fetched from a URL this host serves, and the cache check shown).
# FRONTEND=tui does the same through the full-screen installer, typing the
# answers as keys; it also checks the plan the summary shows (what the
# install downloads and builds), the progress steps, and a failed install
# (enewald switch killed in step 3, as the OOM killer would) retried with r.
# Usage (repo root): [FRONTEND=plain|tui] examples/freebsd-iso/install-config-test.sh <enewald>
# Needs the builder (harmonia on 127.0.0.1:31180) and MEM (default 8G) for
# the VM. KEEP=1 keeps the VM and the work directory.
set -u
E=${1:?usage: install-config-test.sh <enewald>}
frontend=${FRONTEND:-answers}
key=${ENEWALD_TEST_KEY:-$HOME/.local/share/enewald/enewaldos/ssh_ed25519}
[ -e "$key" ] || ssh-keygen -q -t ed25519 -N "" -C enewaldos-test -f "$key"
pub=$(cat "$key.pub")
port=${SSH_PORT:-2233}
W=$(mktemp -d -t enewaldos-install.XXXXXX)
pid=""
kpid=""
ok=1
pass() { echo "  ok    $1"; }
failed() { echo "  FAIL  $1"; ok=0; }
cleanup() {
  if [ -n "${KEEP:-}" ]; then echo "kept: VM pid $pid, dir $W"; return; fi
  [ -n "$pid" ] && kill $pid 2>/dev/null
  [ -n "$kpid" ] && kill $kpid 2>/dev/null
  rm -f "$W/disk.img"
  [ $ok = 1 ] && rm -rf "$W"
}
trap cleanup EXIT

echo "building this tree's enewald for aarch64-freebsd, publishing and pinning it"
"$E" build enewald.lua --system aarch64-linux --target aarch64-freebsd -o "$W/enewald" >"$W/build-enewald.log" 2>&1 \
  || { tail -30 "$W/build-enewald.log"; exit 1; }
bin=$(readlink "$W/enewald")
"$E" publish --name enewald-seed "$bin" >"$W/publish-enewald.log" 2>&1 \
  || { tail -30 "$W/publish-enewald.log"; exit 1; }
M="$W/machine"
for f in $(git ls-files machines/enewaldos); do
  r=${f#machines/enewaldos/}; mkdir -p "$M/$(dirname "$r")" && cp "$f" "$M/$r" || exit 1
done
cp enewald.lock "$M/"
"$E" pin-seed "$bin" --system aarch64-freebsd --dir "$M" >"$W/pin.log" 2>&1 || { cat "$W/pin.log"; exit 1; }
git -C "$M" init -q && git -C "$M" add -A && git -C "$M" -c user.name=t -c user.email=t@localhost -c commit.gpgsign=false commit -qm machine \
  || { echo "git in $M failed"; exit 1; }

echo "building the installer ISO; writing, building and publishing the config the answers make"
"$E" build "$M/install.lua" --set "ssh_key=$pub" -o "$W/iso" >"$W/build-iso.log" 2>&1 \
  || { tail -30 "$W/build-iso.log"; exit 1; }
# A fixed hash, not a password (hashing salts it): the config must come out
# the same here and on the ISO. (The demo hash: `openssl passwd -6 -salt
# enewaldos enewald`.) Typed at the prompts, an empty password: keys only.
upw='$6$enewaldos$MQ5Xh4BiNVpzo1MESgRNKFXean79FbPSs73ffIPTq8wgHv5hWipAgKv4mupXkxaY0w9ra3yq3SbkXcizCOIoC/'
[ "$frontend" != answers ] && upw='*'
# answers: a system nobody published before (the full name is per run), so
# the installer has to write it itself (see below)
full="Eino Tester"
[ "$frontend" = answers ] && full="Eino Tester $(date +%s)"
cat >"$W/answers.json" <<ANSWERS
{ "hostname": "box", "timezone": "Europe/Helsinki", "keymap": "fi", "locale": "fi_FI.UTF-8", "swap": "1G",
  "network": { "addr": "10.0.2.15/24", "gateway": "10.0.2.2", "dns": ["10.0.2.3"] },
  "root": { "locked": true, "authorized_keys": ["$pub"] },
  "user": { "name": "eino", "full_name": "$full", "admin": true,
            "password_hash": "$upw",
            "authorized_keys": ["$pub"] },
  "modules": ["web"] }
ANSWERS
"$E" install --answers "$W/answers.json" --template "$M" --out "$W/gen" --dry-run >"$W/gen.log" 2>&1 \
  || { cat "$W/gen.log"; exit 1; }
"$E" build "$W/gen/config.lua" -o "$W/want" >"$W/build-want.log" 2>&1 \
  || { tail -30 "$W/build-want.log"; exit 1; }
want=$(nix-store -q --references "$W/want" | grep -- '-system-')
if [ "$frontend" = answers ]; then
  # everything but the system itself: the installer writes the system (an
  # enewald tree) from its answers, and must get the same path and bytes
  "$E" publish --name enewaldos $(nix-store -q --references "$want" | grep -v "^$want\$") >"$W/publish.log" 2>&1 \
    || { tail -30 "$W/publish.log"; exit 1; }
else
  "$E" publish --name enewaldos "$want" >"$W/publish.log" 2>&1 || { tail -30 "$W/publish.log"; exit 1; }
fi

R() { ssh -p "$port" -i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
  -o ConnectTimeout=5 -o BatchMode=yes root@127.0.0.1 "$@"; }
boot() {  # boot <iso|disk> <console log>; fd 3 types on the console
  rm -f "$W/in"; mkfifo "$W/in"
  env ENEWALD_DISK="$W/disk.img" ENEWALD_BOOT=$1 DISK_SIZE=16G MEM=${MEM:-8G} SMP=4 SSH_PORT=$port \
    ENEWALD_HOSTFWD="tcp:127.0.0.1:${WEB_PORT:-8093}-:80" "$W/iso/bin/run-enewald-vm" <"$W/in" >"$2" 2>&1 &
  pid=$!
  exec 3>"$W/in"
  log=$2; mark=0
  t=0
  until R true 2>/dev/null; do
    t=$((t + 3)); [ $t -gt 300 ] && { tail -30 "$2"; failed "ssh ($1)"; exit 1; }
    sleep 3
  done
}
# what a terminal would show, near enough: the TUI skips unchanged cells
# with cursor moves (ESC[row;colH), so those become spaces
screen() { perl -pe 's/\e\[[0-9;]*H/ /g'; }
# the serial console (as login-test.sh): wait_for <extended regex> [seconds]
# waits until it appears after the last match; send types a line.
wait_for() {
  t=0
  while [ $t -lt "${2:-60}" ]; do
    if tail -c +$((mark + 1)) "$log" | screen | grep -aEq "$1"; then mark=$(wc -c <"$log"); return 0; fi
    kill -0 $pid 2>/dev/null || return 1
    sleep 1; t=$((t + 1))
  done
  return 1
}
send() { printf '%s\r' "$1" >&3; }
# answer <prompt regex> <answer>
answer() { wait_for "$1" "${3:-60}" || { failed "no prompt /$1/"; return 1; }; send "$2"; }
halt() {
  R poweroff >/dev/null 2>&1
  t=0; while kill -0 $pid 2>/dev/null; do t=$((t + 1)); [ $t -gt 120 ] && { kill $pid; break; }; sleep 1; done
  pid=""
}

# The console and TUI runs fetch eino's key from a URL (as from gh:<user>):
# this host serves it, which the VM reaches as 10.0.2.2.
kport=${KEY_PORT:-8094}
mkdir -p "$W/keys" && printf '%s\n' "$pub" >"$W/keys/eino.keys"
python3 -m http.server --bind 127.0.0.1 --directory "$W/keys" "$kport" >"$W/keys.log" 2>&1 &
kpid=$!
keyurl=http://10.0.2.2:$kport/eino.keys

boot iso "$W/console-iso.log"
pass "the installer ISO boots and answers ssh"
R 'test -e /etc/enewald/config/config.lua && test -e /etc/enewald/config/enewald.lock' \
  && pass "the live system has its own config checkout" || failed "no /etc/enewald/config on the live system"
t0=$(date +%s)
if [ "$frontend" = plain ]; then
  # log in on the console (root has no password on the installer) and answer
  wait_for "login:" 120 || failed "no login prompt on the console"
  send root
  wait_for "on FreeBSD .*init:" || failed "no root login on the console"
  sleep 1
  send "enewald install --plain --save /tmp/saved.json 2>&1 | tee /tmp/install.log"
  answer "Host name \[enewald\]" box &&
  answer "dhcp or static \[dhcp\]" static &&
  answer "Address with prefix length" 10.0.2.15/24 &&
  answer "Gateway" 10.0.2.2 &&
  answer "DNS servers" 10.0.2.3 &&
  answer "Interface \(empty" "" &&
  answer "Time zone" Europe/Helsinki &&
  answer "Keymap" fi &&
  answer "Locale" fi_FI.UTF-8 &&
  answer "NTP" "" &&
  answer "Install onto disk \(ERASED\) \[vtbd0\]" "" &&
  answer "Swap size" 1G &&
  answer "Root password" "" &&
  answer "Full name of a user" "Eino Tester" &&
  answer "Login name \[eino\]" "" &&
  answer "Password for eino" "" &&
  answer "one per line" "$keyurl" &&
  answer "1 key from http" "" &&
  answer "Allow these keys for root too" y &&
  answer "Web server" y &&
  answer "Binary caches" "" &&
  answer "Type vtbd0 to erase it" vtbd0 300 \
    && pass "answered the installer's questions on the console" || exit 1
  grep -aE "install +(downloads|unknown)" "$log" | grep -q "builds nothing" \
    && pass "it shows the plan: $(grep -aoE "install +downloads [^\r]*builds[^\r]*" "$log" | head -1 | sed 's/install *//')" \
    || failed "the plan: $(grep -aE 'install +' "$log" | tail -2)"
  grep -aqE "cache +http://10.0.2.2:31180 +answers" "$log" && pass "it says the cache answers" \
    || failed "the cache check: $(grep -aE 'cache +' "$log")"
  grep -aq "vtbd0  *16G" "$log" && ! grep -aE "^  cd[0-9]" "$log" >/dev/null \
    && pass "it offers the empty disk, not the installer's medium" || failed "the disk list: $(grep -aA3 '^Disks:' "$log")"
  if wait_for "enewald-install: done|Error: " 1200 && grep -aq "enewald-install: done" "$log"; then
    pass "enewald install from the console's answers ($(( $(date +%s) - t0 )) s)"
  else
    tail -30 "$log"; failed "enewald install from the console"; exit 1
  fi
  R 'cat /tmp/install.log' >"$W/install.log"
  R 'cat /tmp/saved.json' | grep -q '"password_hash": "\*"' && pass "--save wrote the answers (eino: keys only)" || failed "no saved answers"
elif [ "$frontend" = tui ]; then
  wait_for "login:" 120 || failed "no login prompt on the console"
  send root
  wait_for "on FreeBSD .*init:" || failed "no root login on the console"
  sleep 1
  send "ENEWALD_TUI_SCREEN=/tmp/screen.txt enewald install --save /tmp/saved.json; echo tui-exit=\$?"
  wait_for "This installs enewaldOS" 60 || { tail -c 2000 "$log"; failed "the TUI did not start"; exit 1; }
  # keys: \r Enter, ^U clears a field, ESC[C the next choice, space toggles
  keys() { printf "$1" >&3; sleep 1; }
  cu=$(printf '\025')
  keys '\r'                                                        # welcome
  keys "${cu}box\\r\\033[C\\r10.0.2.15/24\\r10.0.2.2\\r10.0.2.3\\r${cu}\\r"  # host, static net, no iface
  keys "${cu}Europe/Helsinki\\rfi\\rfi_FI.UTF-8\\r\\r"              # time zone, keymap, locale, NTP on
  keys "\\r${cu}1G\\r"                                               # disk (the only one), swap
  keys '\r'                                                        # root: locked
  keys 'Eino Tester\r\r\r\r'                                         # user; login eino; no password; admin
  printf '%s\r' "$keyurl" >&3; sleep 3; keys '\r \r'              # the key, fetched; done; also for root
  keys ' \r\r'                                                     # the web module; caches: the template's
  wait_for "Type vtbd0 to ERASE" 300 || { tail -c 3000 "$log"; failed "no summary page"; exit 1; }
  pass "answered the installer's questions in the TUI"
  # screen: what the TUI shows now (ENEWALD_TUI_SCREEN)
  shows() { R "grep -qE '$1' /tmp/screen.txt"; }
  until_shows() {  # until_shows <regex> <seconds>
    t=0; until shows "$1"; do t=$((t + 1)); [ $t -gt "$2" ] && return 1; sleep 1; done
  }
  if until_shows "install +(downloads|unknown)" 300; then
    plan=$(R "grep -oE 'install +(downloads|unknown)[^│]*' /tmp/screen.txt" | sed 's/ *$//')
    case $plan in *"builds nothing"*) pass "the summary shows the plan: ${plan#install }" ;; *) failed "the plan: $plan" ;; esac
  else
    failed "no plan on the summary: $(R 'cat /tmp/screen.txt')"
  fi
  if until_shows "http://10.0.2.2:31180 +answers" 30; then pass "the summary says the cache answers"
  else failed "the cache check: $(R "grep cache /tmp/screen.txt")"; fi
  npaths=$(printf '%s' "$plan" | sed -nE 's/.*\(([0-9]+) store paths\).*/\1/p'); npaths=${npaths:-0}
  keys 'vtbd0\r'
  # a failure in step 3: the evaluation killed (as the OOM killer would)
  until_shows "Step 3/5" 300 || failed "no step 3 on the screen: $(R 'cat /tmp/screen.txt')"
  R 'pkill -f "enewald switch --root"' || failed "killing enewald switch"
  if until_shows "The install failed" 120 && shows "r: retry"; then
    pass "a failed install says so and offers a retry"
  else
    failed "after the kill: $(R 'cat /tmp/screen.txt')"; exit 1
  fi
  keys 'r'
  until_shows "Step 1/5" 60 || until_shows "Step [2-5]/5" 5 || failed "the retry did not start"
  screen <"$log" | grep -aq "< vtbd0  *16G" && pass "it offers the empty disk, not the installer's medium" || failed "the disk choice"
  if until_shows "Installed\. Remove the installer medium|The install failed" 1200 && shows "Installed\."; then
    keys 'q'
    wait_for "tui-exit=0" 30 && pass "the retry installs ($(( $(date +%s) - t0 )) s in all)" || failed "the TUI's exit status"
  else
    R 'cat /tmp/screen.txt'; keys 'q'; failed "enewald install from the TUI"; exit 1
  fi
  R 'cat /tmp/enewald-install.log' >"$W/install.log"
  got=$(sed -nE 's/^@@ plan ([0-9]+) .*/\1/p' "$W/install.log" | tail -1)
  [ "${got:-0}" = "$npaths" ] && pass "it fetched what the summary said ($npaths paths)" \
    || failed "the summary said $npaths paths, the install fetched ${got:-?}"
  steps=$(grep -c '^@@ step' "$W/install.log")
  [ "$steps" = 5 ] && pass "five progress steps" || failed "$steps progress steps"
  R 'cat /tmp/saved.json' | grep -q '"password_hash": "\*"' && pass "--save wrote the answers (eino: keys only)" || failed "no saved answers"
else
  R 'cat > /tmp/answers.json' <"$W/answers.json" || failed "copying the answers"
  t0=$(date +%s)
  if R "enewald install --answers /tmp/answers.json --disk vtbd0 -y" >"$W/install.log" 2>&1; then
    pass "enewald install from the answers ($(( $(date +%s) - t0 )) s)"
  else
    tail -30 "$W/install.log"; failed "enewald install from the answers"; exit 1
  fi
  built=$(grep "^building " "$W/install.log")
  [ "$built" = "building $(nix-store -q --deriver "$want")" ] \
    && pass "the installer wrote the unpublished system itself (an enewald tree; nothing else built)" \
    || failed "what the install built: ${built:-nothing}"
fi
[ "$frontend" != answers ] && grep -q "^building " "$W/install.log" && failed "the install built something (expected only substitution)"
grep -q "swap on /dev/vtbd0p2 (1G)" "$W/install.log" && pass "the installer swaps on the new swap partition while it builds" \
  || failed "no swap during the install"
halt

boot disk "$W/console-disk.log"
pass "the installed disk boots and answers ssh"
cur=$(R 'cd /system/current && pwd -P')
[ "$cur" = "$want" ] && pass "it runs the system the host built: $want" || failed "it runs $cur, not $want"
hash=$(nix-store -q --hash "$want")
R "grep -q '\"narHash\": *\"$hash\"' /nix/var/enewald/db/$(basename "$want" | cut -c1-32).json" \
  && pass "with the same contents (NAR hash $hash)" || failed "the system's NAR hash differs: $(R "cat /nix/var/enewald/db/$(basename "$want" | cut -c1-32).json")"
R 'cat /system/generation' | grep -qx 1 && pass "as generation 1" || failed "not generation 1: $(R 'enewald-generations')"
[ "$(R hostname)" = box ] && pass "its hostname is box" || failed "hostname: $(R hostname)"
ssh -p "$port" -i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
  eino@127.0.0.1 id 2>/dev/null | grep -q '(wheel)' && pass "eino logs in with the key and is in wheel" || failed "eino: no login, or not in wheel"
[ "$(R 'grep "^root:" /etc/master.passwd | cut -d: -f2')" = '*' ] && pass "root's password is locked" || failed "root's password is not locked"
R 'rc-service lighttpd status' >/dev/null 2>&1 && pass "lighttpd runs (the web module)" || failed "lighttpd is not running"
# step 6: NTP, locale (and the key fetched from a URL, above: eino logged in)
R 'rc-service ntpd status && pgrep -u ntp -q ntpd && grep -qx "servers pool.ntp.org" /etc/ntpd.conf' >/dev/null 2>&1 \
  && pass "ntpd runs (openntpd; its privsep child as ntp)" || failed "ntpd: $(R 'rc-service ntpd status; ps -axo user,command | grep ntp; tail /var/log/ntpd.log')"
lang=$(ssh -p "$port" -i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
  eino@127.0.0.1 'echo $LANG' 2>/dev/null)
[ "$lang" = fi_FI.UTF-8 ] && R 'test -d /usr/share/locale/fi_FI.UTF-8' \
  && pass "eino's login has LANG=fi_FI.UTF-8 (the login class), and the locale is there" || failed "LANG for eino: '$lang'"
# step 2 of installer-tui.md: time zone, static network, swap, keymap, loader.conf
case "$(R 'date +%Z')" in EET|EEST) true ;; *) false ;; esac && pass "the time zone is Europe/Helsinki ($(R 'date +%Z'))" || failed "time zone: $(R 'date +%Z; ls -l /etc/localtime')"
R 'ifconfig vtnet0 | grep -q "inet 10.0.2.15 netmask 0xffffff00" && rc-service netstatic status >/dev/null && ! pgrep -q dhcpcd' \
  && pass "vtnet0 has the static 10.0.2.15/24 (netstatic; no dhcpcd)" || failed "static network: $(R 'ifconfig vtnet0; pgrep -l dhcpcd')"
R 'route -n get default | grep -q "gateway: 10.0.2.2" && grep -qx "nameserver 10.0.2.3" /etc/resolv.conf' \
  && pass "default route via 10.0.2.2, nameserver 10.0.2.3" || failed "route or resolv.conf: $(R 'route -n get default; cat /etc/resolv.conf')"
R 'swapctl -l | grep -q "/dev/gpt/enewald-swap"' && pass "swap on /dev/gpt/enewald-swap" || failed "no swap: $(R 'swapctl -l')"
grep -q "keymap fi" "$W/console-disk.log" && R 'kbdcontrol -L /nix/store/*-vt-keymaps/fi.kbd >/dev/null' \
  && pass "keymap fi: in the system and compiles ($(grep -o 'keymap fi[^\r]*' "$W/console-disk.log" | head -1))" \
  || failed "keymap fi"
R 'test "$(cat /boot/loader.conf)" = "$(cat /system/current/loader.conf)" && grep -q "^vfs.root.mountfrom=\"ufs:" /boot/loader.conf' \
  && pass "/boot/loader.conf is the installed system's" || failed "/boot/loader.conf differs from the system's"
R 'cd /etc/enewald/config && test "$(git rev-list --count HEAD)" = 1 && test -z "$(git status --porcelain)"' >/dev/null 2>&1 \
  && pass "the config checkout has one commit and no changes" || failed "config checkout: $(R 'cd /etc/enewald/config && git log --oneline; git status --short')"
R 'cat /etc/enewald/config/config.lua' | cmp -s - "$W/gen/config.lua" && pass "it holds the generated config.lua" \
  || failed "/etc/enewald/config/config.lua is not the generated one"
R 'test -s /nix/var/enewald/closures/'"${want##*/}" && pass "its closure list is there for enewald-gc" || failed "no closure list for $want"
if R "enewald switch" >"$W/same.log" 2>&1; then
  [ "$(R 'cd /system/current && pwd -P')" = "$want" ] && pass "enewald switch to its own config keeps the system" \
    || failed "enewald switch changed the system"
else
  tail -20 "$W/same.log"; failed "enewald switch (own config) on the installed machine"
fi
halt

[ $ok = 1 ] && echo "ALL PASSED" || echo "SOME FAILED (logs in $W)"
[ $ok = 1 ]
