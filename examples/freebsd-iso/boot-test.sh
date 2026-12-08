#!/bin/sh
# Boot an enewaldOS image headless and check the serial console for every stage
# of the boot chain. Usage: boot-test.sh <image out path> [timeout seconds]
# Needs qemu-system-aarch64 on PATH (enewald run / nix-shell -p qemu).
set -u
img=${1:?usage: boot-test.sh <image out path> [timeout]}
limit=${2:-300}
log=${LOG:-$(mktemp -t enewaldos-boot.XXXXXX)}

"$img/bin/run-enewald-vm" </dev/null >"$log" 2>&1 &
pid=$!

# stage label | pattern (extended regex), in boot order
stages='UEFI loads loader.efi|(Consoles:|FreeBSD/[a-z0-9]+ EFI loader)
loader loads the kernel|(/boot/kernel/kernel|Booting\.\.\.|---<<BOOT>>---)
FreeBSD kernel starts|FreeBSD 15\.[0-9]
root mounted from the ISO|(Trying to mount root from cd9660|mountroot)
OpenRC starts|OpenRC .* is starting up
services start|Starting System Logger Daemon
network (dhcpcd)|Starting dhcpcd
sshd|Starting sshd
console (login or shell)|(enewaldOS on FreeBSD|\(ttyu[0-9]\)|login:)'

ok=1
elapsed=0
for i in $(seq 1 "$limit"); do
  all=1
  echo "$stages" > "$log.stages"
  while IFS='|' read -r label pat; do
    grep -Eq "$pat" "$log" || { all=0; break; }
  done < "$log.stages"
  [ $all = 1 ] && break
  kill -0 $pid 2>/dev/null || break
  sleep 1
done
kill $pid 2>/dev/null; sleep 1; kill -9 $pid 2>/dev/null

echo "boot log: $log"
while IFS='|' read -r label pat; do
  if grep -Eq "$pat" "$log"; then echo "  ok    $label"; else echo "  MISS  $label"; ok=0; fi
done < "$log.stages"
rm -f "$log.stages"
[ $ok = 1 ] && { echo "enewaldOS boots"; exit 0; }
echo "--- last lines of the console ---"; tail -25 "$log"
exit 1
