# A Linux machine with no Nix (self-hosting.md, Phase 5): a nixpkgs kernel
# booting straight into an initramfs that holds only static programs (busybox,
# e2fsprogs, dropbear, git) and the static enewald seed. A data disk becomes
# /nix, and enewald's native store, substituter and sandbox do the rest.
#
# Returns the image: `bin/run-enewald-vm` (QEMU, hvf on a Mac, kvm on Linux),
# plus `kernel`, `initrd` and `selfhost.json`. The launcher works in
# $ENEWALD_SELFHOST_DIR (default $XDG_DATA_HOME/enewald/selfhost/<name>): the
# data disk (nix.img, grown to `disk` MiB, never shrunk) and the ssh key.
# Log in as `builder` (uid 1000, owns /nix) with that key.
{
  pkgs,
  lib,
  image,
  resolveGuestPkg,
  enewaldOverlay,
}:
let
  s = image.selfhost or { };
  name = image.name or "enewald-selfhost";
  hostname = image.hostname or name;
  diskMiB = s.disk or 40960;
  sshPort = s.ssh_port or 31130;
  cores = s.cores or 4;
  memory = s.memory or 4096;

  host = pkgs.stdenv.hostPlatform;
  cpu = host.parsed.cpu.name;
  # The guest: the same CPU running Linux (on a Mac, built by the Linux builder).
  guest = import pkgs.path {
    localSystem = { system = "${cpu}-linux"; };
    overlays = [ enewaldOverlay ];
    config = { };
  };
  sp = guest.pkgsStatic;
  ref = what: r: resolveGuestPkg guest (r.__pkg or (throw "enewald: image.selfhost.${what}: expected a package reference"));
  # "locked": the seed pinned in enewald.lock, which enewald resolved
  # (seedPath) and made valid before evaluating this.
  seed =
    if (s.seed or null) == "locked" then builtins.storePath (s.seedPath or (throw "enewald: image.selfhost.seed = \"locked\" but no seed was resolved"))
    else if s ? seed then ref "seed" s.seed
    else throw "enewald: image.selfhost.seed (the static enewald) is required";
  extra = map (ref "packages") (s.packages or [ ]);

  kernel = guest.linuxPackages.kernel;
  kernelFile = "${kernel}/${kernel.passthru.target or (if cpu == "aarch64" then "Image" else "bzImage")}";
  moduleNames = [ "virtio_pci" "virtio_mmio" "virtio_blk" "virtio_net" "virtio_rng" "virtio_console" "ext4" "af_packet" ];
  modules = guest.makeModulesClosure {
    inherit kernel;
    firmware = guest.runCommand "no-firmware" { } "mkdir -p $out/lib/firmware";
    rootModules = moduleNames;
    allowMissing = true;
  };

  bb = "${sp.busybox}/bin/busybox";
  # git is there for `git ls-files` (std.source). Its own test suite fails 3
  # tests on musl (i18n rebase, parallel checkout attributes): skipped.
  git = sp.gitMinimal.overrideAttrs { doInstallCheck = false; };
  tools = [ seed sp.busybox sp.e2fsprogs sp.dropbear git ] ++ extra;

  dhcpScript = guest.writeScript "udhcpc.script" ''
    #!${bb} sh
    case "$1" in
      bound|renew)
        ip addr flush dev "$interface"
        ip addr add "$ip/$mask" dev "$interface"
        [ -n "$router" ] && ip route replace default via "''${router%% *}" dev "$interface"
        : > /etc/resolv.conf
        for d in $dns; do echo "nameserver $d" >> /etc/resolv.conf; done
        ;;
    esac
  '';

  init = guest.writeScript "enewald-init" ''
    #!${bb} sh
    export PATH=/bin
    ${bb} mkdir -p /bin /proc /sys /dev /tmp /run /etc /root /data /home
    ${bb} --install -s /bin
    mount -t proc proc /proc
    mount -t sysfs sys /sys
    mount -t devtmpfs dev /dev
    mkdir -p /dev/pts /dev/shm
    mount -t devpts devpts /dev/pts
    mount -t tmpfs tmpfs /tmp
    mount -t tmpfs tmpfs /run
    mount -t tmpfs tmpfs /dev/shm
    chmod 1777 /tmp
    for p in ${lib.concatStringsSep " " (map toString tools)}; do
      for f in "$p"/bin/*; do [ -e "/bin/''${f##*/}" ] || ln -s "$f" /bin/; done
    done
    ln -sfn ${modules}/lib/modules /lib/modules 2>/dev/null || { mkdir -p /lib; ln -sfn ${modules}/lib/modules /lib/modules; }
    for m in ${lib.concatStringsSep " " moduleNames}; do modprobe "$m" 2>/dev/null; done
    hostname ${lib.escapeShellArg hostname}

    cat > /etc/passwd <<'EOF'
    root:x:0:0:root:/root:/bin/sh
    builder::1000:100:enewald builder:/home/builder:/bin/sh
    alice::1001:100:a user of builder's store (through enewald daemon):/home/alice:/bin/sh
    nobody:x:65534:65534:nobody:/:/bin/false
    EOF
    cat > /etc/group <<'EOF'
    root:x:0:
    users:x:100:builder,alice
    nogroup:x:65534:
    EOF
    echo "127.0.0.1 localhost ${hostname}" > /etc/hosts
    printf 'nameserver 10.0.2.3\n' > /etc/resolv.conf
    # The native builder's /bin/sh (Nix's sandbox-paths): a static busybox.
    mkdir -p /etc/enewald
    ln -sfn ${bb} /etc/enewald/sandbox-shell
    cat > /etc/profile <<'EOF'
    export PATH=/bin
    PS1='\u@\h:\w\$ '
    EOF

    # The data disk: /nix (the store) and the homes.
    if ! blkid /dev/vda | grep -q 'LABEL="ENEWALD_NIX"'; then
      echo "enewald: formatting /dev/vda"
      mkfs.ext4 -q -L ENEWALD_NIX /dev/vda
    fi
    e2fsck -p /dev/vda >/dev/null 2>&1
    resize2fs /dev/vda >/dev/null 2>&1
    mount /dev/vda /data
    mkdir -p /data/nix/store /data/home/builder /data/home/alice /data/dropbear
    # The seed's own paths, so they stay reachable once the disk is /nix.
    # Owned by builder, like everything in its single-user store.
    for p in /nix/store/*; do
      [ -e "/data$p" ] || { cp -a "$p" /data/nix/store/ && chown -Rh 1000:100 "/data$p"; }
    done
    # The seed is a GC root: everything else in the store is enewald's to collect.
    mkdir -p /data/nix/var/enewald/gcroots
    ln -sfn ${seed} /data/nix/var/enewald/gcroots/seed
    chown 1000:100 /data/nix /data/nix/store /data/home/builder
    chown -R 1000:100 /data/nix/var
    mount --bind /data/nix /nix
    mount --bind /data/home /home
    rmdir /etc/dropbear 2>/dev/null; ln -sfn /data/dropbear /etc/dropbear

    # The builder's key (`enewald.ssh_key=<base64>` on the kernel command line).
    key=$(sed -n 's/.*enewald\.ssh_key=\([^ ]*\).*/\1/p' /proc/cmdline)
    if [ -n "$key" ]; then
      for u in builder:1000 alice:1001; do
        h=/home/''${u%%:*}
        mkdir -p $h/.ssh
        echo "$key" | base64 -d > $h/.ssh/authorized_keys
        chown -R ''${u#*:}:100 $h/.ssh
        chmod 700 $h/.ssh
        chmod 600 $h/.ssh/authorized_keys
      done
    fi
    chown 1000:100 /home/builder
    chown 1001:100 /home/alice

    ip link set lo up
    ip link set eth0 up
    udhcpc -i eth0 -s ${dhcpScript} -q -n -t 10 || echo "enewald: no DHCP lease"
    dropbear -R -s -p 22
    echo "enewald-selfhost: up (no Nix here)"
    # pid 1: a shell on the console, respawned; also reaps orphans.
    while true; do
      setsid sh -c 'exec sh </dev/console >/dev/console 2>&1' || sleep 1
    done
  '';

  initrd = guest.makeInitrd {
    name = "${name}-initrd";
    compressor = "zstd";
    contents = [ { object = init; symlink = "/init"; } ];
  };

  info = builtins.toJSON {
    inherit name sshPort cores memory diskMiB;
    system = "${cpu}-linux";
    seed = "${seed}";
  };

  qemu = "${pkgs.qemu}/bin/qemu-system-${cpu}";
  accel = if host.isDarwin then "-accel hvf" else "-accel kvm";
  console = if cpu == "aarch64" then "ttyAMA0" else "ttyS0";
  machine = if cpu == "aarch64" then "virt" else "q35";

  launcher = pkgs.writeShellScriptBin "run-enewald-vm" ''
    set -euo pipefail
    W="''${ENEWALD_SELFHOST_DIR:-''${XDG_DATA_HOME:-$HOME/.local/share}/enewald/selfhost/${name}}"
    mkdir -p "$W/ssh"
    chmod 700 "$W/ssh"
    if [ ! -e "$W/ssh/builder_ed25519" ]; then
      ${pkgs.openssh}/bin/ssh-keygen -q -t ed25519 -N "" -C ${name} -f "$W/ssh/builder_ed25519"
    fi
    key=$(${pkgs.coreutils}/bin/base64 < "$W/ssh/builder_ed25519.pub" | tr -d '\n')
    img="$W/nix.img"
    want=$(( ${toString diskMiB} * 1024 * 1024 ))
    if [ ! -e "$img" ]; then
      ${pkgs.qemu-utils}/bin/qemu-img create -q -f raw "$img" "$want"
    else
      have=$(${pkgs.coreutils}/bin/stat -c %s "$img")
      if [ "$have" -lt "$want" ]; then ${pkgs.qemu-utils}/bin/qemu-img resize -q -f raw "$img" "$want"; fi
    fi
    cat > "$W/selfhost.json" <<'EOF'
    ${info}
    EOF
    echo "enewald selfhost ${name}: ssh -p ${toString sshPort} -i $W/ssh/builder_ed25519 builder@localhost" >&2
    exec ${qemu} -machine ${machine} ${accel} -cpu host -smp ${toString cores} -m ${toString memory} \
      -kernel ${kernelFile} -initrd ${initrd}/initrd \
      -append "console=${console} panic=-1 enewald.ssh_key=$key" \
      -drive file="$img",if=virtio,format=raw,cache=writeback \
      -netdev user,id=n0,hostfwd=tcp:127.0.0.1:${toString sshPort}-:22 -device virtio-net-pci,netdev=n0 \
      -device virtio-rng-pci -nographic -no-reboot "$@"
  '';
in
pkgs.runCommand "${name}-launcher" {
  passthru = { inherit initrd kernel seed; };
  meta.description = "enewald self-hosting VM (no Nix)";
} ''
  mkdir -p $out/bin $out/share/enewald
  ln -s ${launcher}/bin/run-enewald-vm $out/bin/run-enewald-vm
  ln -s ${kernelFile} $out/kernel
  ln -s ${initrd}/initrd $out/initrd
  cat > $out/share/enewald/selfhost.json <<'EOF'
  ${info}
  EOF
''
