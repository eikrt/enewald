# The Linux builder as an enewald product (bootstrap2.md, Phase 3): nixpkgs'
# darwin.linux-builder (NixOS with the nix-builder-vm profile, run by QEMU on
# the Mac) from the locked nixpkgs, plus our module.
#
# Returns the image: a launcher, `bin/run-enewald-vm`, for the chosen
# generation (the newest, or the profile's default after --rollback or
# --generation). Its `system` is one generation: `bin/run-builder` (boots the
# VM), `toplevel` (the NixOS system, for `enewald switch`) and `builder.json`.
#
# The launcher, unlike nixpkgs' create-builder:
# - never sudo-installs keys into /etc/nix (nix-darwin's builder keeps that);
# - keeps the ssh client key in its own working directory (user-owned, so
#   enewald can ssh in) and hands the VM only the public key: run-builder
#   copies the keys directory into the store, world-readable;
# - runs in $ENEWALD_BUILDER_DIR (default $XDG_DATA_HOME/enewald/builders/<name>,
#   with ~/.local/share for XDG_DATA_HOME; src/builder.rs looks there),
#   which holds the VM's disk (nixos.qcow2), so the store persists across
#   generations.
{
  pkgs,
  lib,
  image,
  # package reference -> package, resolved against the guest's package set
  resolveGuestPkg,
  enewaldOverlay,
}:
let
  b = image.builder or { };
  diskMiB = b.disk or 40960;
  name = image.name or "enewald-builder";
  sshPort = b.ssh_port or 31122;
  cachePort = b.cache_port or 31180;

  module = { pkgs, ... }: {
    nixpkgs.overlays = [ enewaldOverlay ];
    networking.hostName = image.hostname or "enewald-builder";
    virtualisation.cores = b.cores or 4;
    virtualisation.darwin-builder = {
      memorySize = b.memory or 4096;
      diskSize = diskMiB;
      hostPort = sshPort;
      # Nix's automatic GC: start below min_free GiB free, stop at max_free.
      # A cold cascade churns several GiB; nixpkgs' 1/3 GiB was too tight
      # (nix-darwin's builder filled up).
      min-free = (b.min_free or 5) * 1024 * 1024 * 1024;
      max-free = (b.max_free or 15) * 1024 * 1024 * 1024;
    };
    # Forward only from the Mac's loopback. (nixpkgs' builder profile binds
    # the ssh forward on every interface: the builder user is effectively
    # root in the VM.) harmonia serves the VM's store on cachePort.
    virtualisation.forwardPorts = lib.mkForce [
      { from = "host"; host.address = "127.0.0.1"; host.port = sshPort; guest.port = 22; }
      { from = "host"; host.address = "127.0.0.1"; host.port = cachePort; guest.port = 5000; }
    ];
    # The cache's signing key (src/builder.rs: KEY_DIR) and the GC roots of
    # published paths (ROOT_DIR). enewald signs only through `publish`, after
    # its reproduce check; harmonia has no key and serves the signatures
    # stored with each path. (With a key it would sign every build here,
    # checked or not.)
    systemd.tmpfiles.rules = [
      "d /var/lib/enewald 0755 builder users -"
      "d /var/lib/enewald/keys 0700 builder users -"
      "d /var/lib/enewald/cache-roots 0755 builder users -"
    ];
    services.harmonia.cache = {
      enable = true;
      settings.bind = "[::]:5000";
    };
    networking.firewall.allowedTCPPorts = [ 5000 ];

    # The launcher grows the disk image when `disk` is raised; the root
    # filesystem (ext4 on the whole disk, no partition table) follows here,
    # online. (`fileSystems."/".autoResize` does nothing in qemu-vm's setup.)
    systemd.services.enewald-growfs = {
      description = "Grow the root filesystem to its disk";
      wantedBy = [ "multi-user.target" ];
      serviceConfig.Type = "oneshot";
      script = "${pkgs.e2fsprogs}/bin/resize2fs /dev/disk/by-label/nixos";
    };
    nix.settings = {
      max-jobs = b.max_jobs or 2;
      experimental-features = [ "nix-command" ];
    };
    # `enewald switch` activates over ssh. The builder user is a trusted Nix
    # user, which is root-equivalent anyway.
    users.users.builder.extraGroups = [ "wheel" ];
    security.sudo.wheelNeedsPassword = false;
    environment.systemPackages = map (r: resolveGuestPkg pkgs (r.__pkg or (throw "enewald: image.builder.packages: expected package references"))) (b.packages or [ ]);
    # The VM boots with its run script's NixOS; record which generation.
    environment.etc."enewald-builder".text = builtins.toJSON { inherit name sshPort; };
  };

  current = pkgs.darwin.linux-builder.override { modules = [ module ]; };
  nixosConfig = current.passthru.nixosConfig;
  runBuilder = current.passthru.run-builder;

  # The generation to launch: this config's, or an older one from the profile.
  gens = image.generations or [ ];
  chosen =
    let
      d = image.default_generation or null;
      g = lib.findFirst (g: g.n == d) null gens;
    in
    if image.add_current or true || g == null then system else builtins.storePath g.system;

  hostKey = builtins.readFile (pkgs.path + "/nixos/modules/profiles/keys/ssh_host_ed25519_key.pub");
  info = builtins.toJSON {
    inherit name sshPort cachePort;
    maxJobs = b.max_jobs or 2;
    diskMiB = diskMiB;
    system = nixosConfig.nixpkgs.hostPlatform.system;
    hostKey = lib.trim hostKey;
  };

  # One generation.
  system = pkgs.runCommand "${name}-system" { } ''
    mkdir -p $out/bin
    ln -s ${runBuilder}/bin/run-builder $out/bin/run-builder
    ln -s ${nixosConfig.system.build.toplevel} $out/toplevel
    cat > $out/builder.json <<'EOF'
    ${info}
    EOF
  '';

  launcher = pkgs.writeShellScriptBin "run-enewald-vm" ''
    set -euo pipefail
    W="''${ENEWALD_BUILDER_DIR:-''${XDG_DATA_HOME:-$HOME/.local/share}/enewald/builders/${name}}"
    mkdir -p "$W/ssh" "$W/pub"
    chmod 700 "$W/ssh"
    if [ ! -e "$W/ssh/builder_ed25519" ]; then
      ${pkgs.openssh}/bin/ssh-keygen -q -t ed25519 -N "" -C ${name} -f "$W/ssh/builder_ed25519"
    fi
    cp "$W/ssh/builder_ed25519.pub" "$W/pub/builder_ed25519.pub"
    printf '[localhost]:%s %s\n' ${toString sshPort} ${lib.escapeShellArg (lib.trim hostKey)} > "$W/ssh/known_hosts"
    # qemu-vm creates the disk image once and never grows it.
    img="$W/${baseNameOf (toString nixosConfig.virtualisation.diskImage)}"
    if [ -e "$img" ]; then
      have=$(${pkgs.qemu-utils}/bin/qemu-img info --output=json "$img" | ${pkgs.jq}/bin/jq '."virtual-size"')
      want=$(( ${toString diskMiB} * 1024 * 1024 ))
      if [ "$have" -lt "$want" ]; then
        echo "run-enewald-vm: growing $img to ${toString diskMiB} MiB" >&2
        ${pkgs.qemu-utils}/bin/qemu-img resize "$img" "$want"
      fi
    fi
    cat > "$W/builder.json" <<'EOF'
    ${info}
    EOF
    cd "$W"
    echo "enewald builder ${name}: ssh -p ${toString sshPort} -i $W/ssh/builder_ed25519 builder@localhost" >&2
    # launchd gives a bare environment: the VM gets the host's CA certificates
    # only through NIX_SSL_CERT_FILE.
    if [ -z "''${NIX_SSL_CERT_FILE:-}" ] && [ -e /etc/ssl/certs/ca-certificates.crt ]; then
      export NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
    fi
    # run-builder copies the keys into the store. At login, or while a
    # nix-darwin switch restarts it, the daemon may not answer yet; QEMU would
    # then start with an empty keys path and die.
    tries=0
    until ${pkgs.nix}/bin/nix-store --query --hash ${chosen} >/dev/null 2>&1; do
      tries=$((tries + 1))
      if [ "$tries" -ge 60 ]; then
        echo "run-enewald-vm: the Nix daemon doesn't answer" >&2
        exit 1
      fi
      sleep 2
    done
    KEYS="$W/pub" exec ${chosen}/bin/run-builder "$@"
  '';

  img = pkgs.runCommand "${name}-launcher" {
    passthru = { inherit current system; };
    meta.description = "enewald Linux builder VM";
  } ''
    mkdir -p $out/bin $out/share/enewald
    ln -s ${launcher}/bin/run-enewald-vm $out/bin/run-enewald-vm
    cat > $out/share/enewald/builder.json <<'EOF'
    ${info}
    EOF
  '';
in
img
