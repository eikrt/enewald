# enewaldOS installed Linux backend: Linux kernel + UKI + OpenRC + ext4 root.
#
# Boot chain (AArch64 UEFI, no QEMU -kernel/-initrd options):
#   UEFI firmware (EDK2 with persistent vars)
#   -> Unified Kernel Image (EFI/enewald/linux-gen-N.efi; fallback EFI/BOOT/BOOTAA64.EFI)
#      (image.bootloader = "grub": the fallback is GRUB's menu, grub.nix, and
#      the confirmed UKI's copy is EFI/enewald/linux-rescue.efi)
#   -> initramfs loads storage drivers, resolves root by GPT PARTUUID, mounts ext4 rw
#   -> /enewald-init selects /nix/var/enewald/generations/N from enewald.gen=N on cmdline
#   -> BusyBox PID 1 (/etc/inittab) -> /etc/rc -> OpenRC (sysinit, boot, default)
#   -> agetty + PAM login on serial console, dhcpcd, sshd
#
# Called from bridge.nix (phase "image") when `image.backend == "linux"`.
{ pkgs, lib, image, packages, enewaldPkgs ? { }, priority ? { }, grubNix ? null }:
let
  hp = pkgs.stdenv.hostPlatform;
  bp = pkgs.buildPackages;

  # Validate target ABI before building.
  _checkTarget =
    if !hp.isLinux then
      throw "enewald: image.backend = \"linux\" requires a Linux hostPlatform (got ${hp.config})"
    else if !hp.isAarch64 then
      throw "enewald: image.backend = \"linux\" currently supports aarch64-linux only (got ${hp.config})"
    else if (image.type or "disk") != "disk" then
      throw "enewald: image.backend = \"linux\" requires image.type = \"disk\" (got ${toString (image.type or null)})"
    else true;

  # The config's own `packages.<name>`, then the locked `enewald.*` recipe
  # collection (`enewaldPkgs`, only openrc for now), then the fallback.
  sysPkg = n: fallback: packages.${n} or enewaldPkgs.${n} or fallback;

  name = image.name or "enewaldOS";
  hostname = image.hostname or "enewald";
  init = image.init or "openrc";
  serial = (image.console or "serial") == "serial";
  consoleDev = if serial then "ttyAMA0" else "tty1";
  autologin = image.autologin or false;
  network = image.network or "none";
  dhcp = network == "dhcp";
  staticNet = if builtins.isAttrs network then network else null;
  timezone = image.timezone or null;
  locale = image.locale or null;
  ssh = image.ssh or false;
  growRoot = image.grow_root or true;
  espSizeMiB = image.esp_size or 640;
  grubLoader = (image.bootloader or "uefi") == "grub";
  grub = if !grubLoader then null
    else if grubNix == null then throw "enewald: image.bootloader = \"grub\" needs the bridge's grub.nix"
    else import grubNix { inherit bp lib; cpu = hp.parsed.cpu.name; own = "linux"; };
  # where the confirmed generation's UKI is copied: the fallback path itself,
  # or (with GRUB there) a vendor path GRUB's menu chainloads
  rescueEfi = if grubLoader then "EFI/enewald/linux-rescue.efi" else "EFI/BOOT/BOOTAA64.EFI";
  dataMount = image.data_mount or null;
  authorizedKeys = image.authorized_keys or [ ];

  # Deterministic RFC 4122 v4 UUIDs derived from the image name so the GPT
  # partition table and gen-1 UKI cmdline always match reproducibly.
  mkUuid = salt:
    let h = builtins.hashString "sha256" "${name}:${salt}"; in
    "${builtins.substring 0 8 h}-${builtins.substring 8 4 h}-4${builtins.substring 13 3 h}-a${builtins.substring 17 3 h}-${builtins.substring 20 12 h}";
  espPartUuid = mkUuid "enewald-linux-esp";
  rootPartUuid = mkUuid "enewald-linux-root";
  rootLabel = "ENEWALD_LINUX";
  espLabel = "EFILINUX";

  ownConfig = image.config or null;
  ownConfigSource =
    let root = /. + ownConfig.source.__path; in
    lib.fileset.toSource { inherit root; fileset = lib.fileset.unions (map (f: root + "/${f}") ownConfig.source.__files); };
  ownConfigLock = if ownConfig ? lock then builtins.toFile "enewald.lock" ownConfig.lock else null;

  # --- services ----------------------------------------------------------------
  servicesIn = image.services or [ ];
  ntp = image.ntp or false;
  ntpService = if ntp == true then { } else if builtins.isAttrs ntp then ntp else null;
  serviceMap = lib.optionalAttrs (ntpService != null) { ntpd = ntpService; }
    // (if builtins.isList servicesIn then lib.genAttrs servicesIn (_: true) else servicesIn);
  openrcServices = builtins.attrNames (lib.filterAttrs (_: v: v == true) serviceMap);

  attrsOr = v: if v == [ ] then { } else v;
  userList = us: lib.mapAttrsToList (n: u: u // { name = n; }) (attrsOr us);
  users = userList (image.users or { });
  rootPassword = image.root_password or "";
  shellOf = u: u.shell or "/bin/sh";
  homeOf = u: "/home/${u.name}";

  systemUsers = {
    www = { uid = 80; desc = "World Wide Web Owner"; };
    ntp = { uid = 123; desc = "NTP Daemon"; home = "/var/empty"; };
  };

  storePath = at: n: v:
    if builtins.isAttrs v && v ? __path then builtins.path { path = /. + v.__path; name = "${n}-content"; }
    else throw "enewald: ${at}.${n}.content must be std.path(...)";

  supervised = { name, description, command, args ? [ ], user ? "root", pre ? "", need ? [ "localmount" ], env ? { } }: ''
    #!/sbin/openrc-run
    description=${lib.escapeShellArg description}
    supervisor=supervise-daemon
    command=${lib.escapeShellArg command}
    command_args=${lib.escapeShellArg (lib.escapeShellArgs args)}
    command_user=${lib.escapeShellArg user}${lib.optionalString (env != { }) ("\nsupervise_daemon_args="
      + lib.escapeShellArg (lib.escapeShellArgs (lib.concatLists (lib.mapAttrsToList (k: v: [ "--env" "${k}=${v}" ]) env))))}
    output_log=/var/log/${name}.log
    error_log=/var/log/${name}.log
    start_pre() {
    	checkpath -f -o ${lib.escapeShellArg user} /var/log/${name}.log
    ${pre}
    }
    depend() {
    ${lib.optionalString (need != [ ]) "\tneed ${lib.concatStringsSep " " need}"}
    	after net
    }
  '';

  knownUsers = [ "root" "nobody" ] ++ builtins.attrNames systemUsers ++ map (u: u.name) users;
  checkUser = n: u:
    if builtins.elem u knownUsers then u
    else throw "enewald: image.services.${n}.user: no user '${u}' (have: ${lib.concatStringsSep ", " knownUsers})";

  serviceModules = {
    lighttpd = n: c:
      let
        pkg = sysPkg "lighttpd" pkgs.lighttpd;
        content = if c ? content then storePath "image.services" n c.content else null;
        root = if content != null then "${content}" else c.root or "/var/www";
      in {
        users = [ "www" ];
        pkgs = [ pkg ];
        files."lighttpd/lighttpd.conf" = ''
          server.port = ${toString (c.port or 80)}
          server.document-root = "${root}"
          server.username = "www"
          server.groupname = "www"
          server.errorlog = "/var/log/lighttpd/error.log"
          server.modules += ( "mod_dirlisting" )
          index-file.names = ( "index.html", "index.htm" )
          dir-listing.activate = "${if c.listing or false then "enable" else "disable"}"
          mimetype.assign = (
            ".html" => "text/html", ".htm" => "text/html", ".txt" => "text/plain",
            ".css" => "text/css", ".js" => "text/javascript", ".json" => "application/json",
            ".png" => "image/png", ".jpg" => "image/jpeg", ".svg" => "image/svg+xml",
            "" => "application/octet-stream" )
        '';
        script = supervised {
          inherit (c) name;
          description = "lighttpd web server";
          command = "${pkg}/sbin/lighttpd";
          args = [ "-D" "-f" "/etc/lighttpd/lighttpd.conf" ];
          need = [ "localmount" "net" ];
          pre = ''
            	checkpath -d -o www:www /var/log/lighttpd
            ${lib.optionalString (content == null) ''
              	if [ ! -e ${root} ]; then
              		mkdir -p ${root}
              		echo "<h1>${name} (Linux)</h1><p>lighttpd on enewaldOS Linux: put your site in ${root}</p>" > ${root}/index.html
              	fi
            ''}
            	${pkg}/sbin/lighttpd -tt -f /etc/lighttpd/lighttpd.conf
          '';
        };
      };
    ntpd = n: c:
      let pkg = sysPkg "openntpd" pkgs.openntpd; in {
        users = [ "ntp" ];
        pkgs = [ pkg ];
        files."ntpd.conf" = lib.concatMapStrings (s: "servers ${s}\n") (c.servers or [ "pool.ntp.org" ]);
        script = supervised {
          inherit (c) name;
          description = "NTP daemon (openntpd)";
          command = "${pkg}/sbin/ntpd";
          args = [ "-d" "-f" "/etc/ntpd.conf" ];
          need = [ "localmount" "net" ];
          pre = ''
            	checkpath -d -m 0555 -o root:root /var/empty
            	checkpath -d /var/db
            	${pkg}/sbin/ntpd -n -f /etc/ntpd.conf
          '';
        };
      };
    daemon = n: c: {
      users = [ ];
      pkgs = [ ];
      files = { };
      script = supervised {
        inherit (c) name;
        description = c.description or "${n} (enewald daemon)";
        command = c.command;
        args = c.args or [ ];
        user = checkUser n (c.user or "nobody");
        need = [ "localmount" ];
        env = attrsOr (c.env or { });
      };
    };
  };

  serviceDefs = lib.mapAttrs (n: c:
    let c' = c // { name = n; }; in
    if serviceModules ? ${n} && n != "daemon" then serviceModules.${n} n c'
    else if c ? command then serviceModules.daemon n c'
    else throw "enewald: image.services.${n}: not a module (${lib.concatStringsSep ", " (lib.remove "daemon" (builtins.attrNames serviceModules))}) and no `command`")
    (lib.filterAttrs (_: v: builtins.isAttrs v) serviceMap);

  serviceUsers = lib.unique (lib.concatMap (d: d.users) (builtins.attrValues serviceDefs));
  servicePkgs = lib.concatMap (d: d.pkgs) (builtins.attrValues serviceDefs);
  serviceHash = d: builtins.hashString "sha256"
    (builtins.unsafeDiscardStringContext (d.script + builtins.toJSON d.files));

  # --- accounts (declarative, matching FreeBSD UIDs/GIDs and crypt hashes) -----
  accounts =
    let
      fixedGroups = { root = 0; wheel = 10; operator = 5; };
      extraGroupNames = lib.subtractLists (builtins.attrNames fixedGroups ++ map (u: u.name) users)
        (lib.unique (lib.sort lib.lessThan (lib.concatMap (u: u.groups or [ ]) users)));
      extraGroups = lib.listToAttrs (lib.imap0 (i: g: { name = g; value = 2000 + i; }) extraGroupNames);
      membersOf = g: map (u: u.name) (builtins.filter (u: builtins.elem g (u.groups or [ ])) users);
      sys = n: systemUsers.${n};
      passwdLine = u: "${u.name}:x:${toString u.uid}:${toString u.uid}:${u.description or ""}:${homeOf u}:${shellOf u}";
      shadowLine = u: "${u.name}:${u.password or "*"}:19000:0:99999:7:::";
    in {
      passwd = ''
        root:x:0:0:root:/root:/bin/sh
        sshd:x:22:22:Secure Shell Daemon:/var/empty:/sbin/nologin
        nobody:x:65534:65534:Unprivileged user:/nonexistent:/sbin/nologin
      '' + lib.concatMapStrings (n: "${n}:x:${toString (sys n).uid}:${toString (sys n).uid}:${(sys n).desc}:${(sys n).home or "/nonexistent"}:/sbin/nologin\n") serviceUsers
        + lib.concatMapStrings (u: passwdLine u + "\n") users;
      shadow = ''
        root:${rootPassword}:19000:0:99999:7:::
        sshd:!:19000:0:99999:7:::
        nobody:!:19000:0:99999:7:::
      '' + lib.concatMapStrings (n: "${n}:!:19000:0:99999:7:::\n") serviceUsers
        + lib.concatMapStrings (u: shadowLine u + "\n") users;
      group = lib.concatStrings (
        [ "root:x:0:root\n"
          "wheel:x:10:${lib.concatStringsSep "," ([ "root" ] ++ membersOf "wheel")}\n"
          "operator:x:5:${lib.concatStringsSep "," ([ "root" ] ++ membersOf "operator")}\n"
          "uucp:x:14:\n" ]
        ++ map (u: "${u.name}:x:${toString u.uid}:\n") users
        ++ lib.mapAttrsToList (g: gid: "${g}:x:${toString gid}:${lib.concatStringsSep "," (membersOf g)}\n") extraGroups) + ''
        sshd:x:22:
        nobody:x:65534:
      '' + lib.concatMapStrings (n: "${n}:x:${toString (sys n).uid}:\n") serviceUsers;
      shells = lib.concatMapStrings (sh: sh + "\n") (lib.unique ([ "/bin/sh" "/bin/bash" ] ++ map shellOf users));
    };

  mkHomes = users: lib.concatMapStrings (u: ''
    if [ ! -d /var/home/${u.name} ]; then
      mkdir -p /var/home/${u.name}
      cp /etc/skel/dot.profile /var/home/${u.name}/.profile
      cp /etc/skel/dot.shrc /var/home/${u.name}/.shrc
      chmod u+w /var/home/${u.name}/.profile /var/home/${u.name}/.shrc
      chown -R ${toString u.uid}:${toString u.uid} /var/home/${u.name}
      chmod 700 /var/home/${u.name}
    fi
  '') users;

  # --- kernel, modules, UEFI stub, and initramfs -------------------------------
  kernel =
    if image ? kernel && builtins.isAttrs image.kernel && image.kernel ? __pkg then
      throw "enewald: custom image.kernel pkg references are not yet wired in linux-installed.nix"
    else pkgs.linuxPackages.kernel;
  kernelFile = "${kernel}/${kernel.passthru.target or "Image"}";
  kernelVersion = kernel.modDirVersion or kernel.version;

  # Extract ONLY the ~154 KiB AArch64 UEFI stub so the runtime closure has no systemd dependency.
  efiStub = bp.runCommand "enewald-linux-efi-stub" { } ''
    mkdir -p $out
    cp ${pkgs.systemd}/lib/systemd/boot/efi/linuxaa64.efi.stub $out/linuxaa64.efi.stub
  '';

  initrdModuleNames = [
    "virtio_pci" "virtio_mmio" "virtio_blk" "virtio_scsi" "sd_mod"
    "ahci" "nvme" "ext4" "vfat" "nls_cp437" "nls_iso8859-1" "nls_utf8"
    "efivarfs" "virtio_net" "virtio_rng" "virtio_console" "af_packet"
  ];
  modules = pkgs.makeModulesClosure {
    kernel = kernel.modules;
    firmware = pkgs.runCommand "no-firmware" { } "mkdir -p $out/lib/firmware";
    rootModules = initrdModuleNames;
    allowMissing = true;
  };

  sp = pkgs.pkgsStatic;
  bbStatic = "${sp.busybox}/bin/busybox";
  initrdInit = pkgs.writeScript "enewald-initramfs-init" ''
    #!${bbStatic} sh
    export PATH=/bin:/sbin
    ${bbStatic} mkdir -p /bin /sbin /proc /sys /dev /newroot /run /tmp
    ${bbStatic} --install -s /bin
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev

    ln -sfn ${modules}/lib/modules /lib/modules 2>/dev/null || { mkdir -p /lib; ln -sfn ${modules}/lib/modules /lib/modules; }
    for m in ${lib.concatStringsSep " " initrdModuleNames}; do
      ${pkgs.kmod}/bin/modprobe "$m" 2>/dev/null || modprobe "$m" 2>/dev/null || true
    done

    root_param=""
    generation=""
    system=""
    for tok in $(cat /proc/cmdline); do
      case "$tok" in
        root=*) root_param=''${tok#root=} ;;
        enewald.gen=*) generation=''${tok#enewald.gen=} ;;
        enewald.system=*) system=''${tok#enewald.system=} ;;
      esac
    done

    resolve_root() {
      case "$1" in
        PARTUUID=*)
          ${pkgs.util-linux.bin}/bin/blkid -t "$1" -o device 2>/dev/null | head -1
          ;;
        LABEL=*)
          ${pkgs.util-linux.bin}/bin/blkid -t "$1" -o device 2>/dev/null | head -1
          ;;
        /dev/*)
          [ -b "$1" ] && echo "$1"
          ;;
        *)
          ${pkgs.util-linux.bin}/bin/blkid -t LABEL=${rootLabel} -o device 2>/dev/null | head -1
          ;;
      esac
    }

    rootdev=""
    i=0
    while [ -z "$rootdev" ] && [ $i -lt 50 ]; do
      rootdev=$(resolve_root "$root_param")
      [ -n "$rootdev" ] && break
      sleep 0.2
      i=$((i + 1))
    done

    if [ -z "$rootdev" ]; then
      echo "enewald-initramfs: failed to resolve root ($root_param)" >&2
      exec sh
    fi

    echo "enewald-initramfs: root=$rootdev ($root_param)"
    ${pkgs.e2fsprogs.bin}/bin/e2fsck -p "$rootdev" >/dev/null 2>&1 || true
    mount -t ext4 -o rw "$rootdev" /newroot || {
      echo "enewald-initramfs: mounting $rootdev failed" >&2
      exec sh
    }
    stage1=/enewald-init
    if [ -n "$generation$system" ]; then
      case "$generation" in ""|*[!0-9]*) echo "invalid enewald generation" >&2; exec sh ;; esac
      case "$system" in /nix/store/*) ;; *) echo "invalid enewald system" >&2; exec sh ;; esac
      linked=$(readlink "/newroot/nix/var/enewald/generations/$generation")
      if [ "$linked" != "$system" ] || [ ! -x "/newroot$system/enewald-stage1" ]; then
        echo "enewald-initramfs: generation $generation ($system) is unavailable" >&2
        exec sh
      fi
      stage1="$system/enewald-stage1"
    fi
    mkdir -p /newroot/proc /newroot/sys /newroot/dev
    mount --move /proc /newroot/proc 2>/dev/null || umount /proc 2>/dev/null || true
    mount --move /sys /newroot/sys 2>/dev/null || umount /sys 2>/dev/null || true
    mount --move /dev /newroot/dev 2>/dev/null || umount /dev 2>/dev/null || true
    exec ${bbStatic} switch_root /newroot "$stage1"
  '';

  initrd = pkgs.makeInitrd {
    name = "${name}-linux-initrd";
    compressor = "zstd";
    contents = [ { object = initrdInit; symlink = "/init"; } ];
  };

  # --- userspace packages & priorities -----------------------------------------
  openrc = sysPkg "openrc" (throw "enewald: image.init = \"openrc\" needs OpenRC: pin a recipe collection with enewald.openrc (enewald lock --recipes) or list `openrc` in packages");
  bashPkg = sysPkg "bash" pkgs.bash;
  coreutilsPkg = sysPkg "coreutils" pkgs.coreutils;
  utilLinuxBin = pkgs.util-linux.bin;
  utilLinuxMount = pkgs.util-linux.mount;
  utilLinuxSwap = pkgs.util-linux.swap;
  shadowPkg = pkgs.shadow;
  shadowSuPkg = pkgs.shadow.su;
  pam = pkgs.linux-pam;
  doasPkg = sysPkg "doas" pkgs.doas;
  sshPkg = sysPkg "openssh" pkgs.openssh;
  dhcpPkg = sysPkg "dhcpcd" pkgs.dhcpcd;
  iproutePkg = sysPkg "iproute2" pkgs.iproute2;
  iputilsPkg = sysPkg "iputils" pkgs.iputils;
  procpsPkg = sysPkg "procps" pkgs.procps;
  kmodPkg = sysPkg "kmod" pkgs.kmod;
  e2fsprogsPkg = pkgs.e2fsprogs.bin;
  dosfstoolsPkg = pkgs.dosfstools;
  efibootmgrPkg = sysPkg "efibootmgr" pkgs.efibootmgr;
  grepPkg = sysPkg "gnugrep" pkgs.gnugrep;
  sedPkg = pkgs.gnused;
  tarPkg = pkgs.gnutar;
  gzipPkg = pkgs.gzip;
  findPkg = pkgs.findutils;
  awkPkg = pkgs.gawk;
  busyboxPkg = pkgs.busybox;

  cryptTool = pkgs.stdenv.mkDerivation {
    name = "enewald-crypt";
    dontUnpack = true;
    buildInputs = [ pkgs.libxcrypt ];
    src = pkgs.writeText "enewald-crypt.c" ''
      /* enewald-crypt hash         : a password on stdin -> its SHA-512 crypt(3) hash
         enewald-crypt check <user> : a password on stdin; exit 0 if it is <user>'s */
      #define _GNU_SOURCE
      #include <crypt.h>
      #include <shadow.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/random.h>
      static const char abc[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
      int main(int argc, char **argv) {
        char pw[1024];
        if (!fgets(pw, sizeof pw, stdin)) return 2;
        pw[strcspn(pw, "\n")] = 0;
        if (argc == 2 && strcmp(argv[1], "hash") == 0) {
          unsigned char r[16];
          char salt[24] = "$6$";
          if (getrandom(r, sizeof r, 0) != (ssize_t)sizeof r) return 1;
          for (int i = 0; i < 16; i++) salt[3 + i] = abc[r[i] % 64];
          salt[19] = '$';
          salt[20] = 0;
          const char *h = crypt(pw, salt);
          if (!h || h[0] != '$') return 1;
          puts(h);
          return 0;
        }
        if (argc == 3 && strcmp(argv[1], "check") == 0) {
          struct spwd *sp = getspnam(argv[2]);
          if (!sp) return 1;
          if (sp->sp_pwdp[0] == 0) return pw[0] == 0 ? 0 : 1;
          const char *h = crypt(pw, sp->sp_pwdp);
          return h && strcmp(h, sp->sp_pwdp) == 0 ? 0 : 1;
        }
        fprintf(stderr, "usage: enewald-crypt hash | check <user>\n");
        return 2;
      }
    '';
    buildPhase = "$CC -O2 -Wall -o enewald-crypt $src -lcrypt";
    installPhase = "mkdir -p $out/bin && cp enewald-crypt $out/bin/";
  };

  basePkgs = [
    bashPkg coreutilsPkg shadowPkg utilLinuxBin utilLinuxMount utilLinuxSwap
    openrc doasPkg cryptTool iproutePkg iputilsPkg procpsPkg kmodPkg
    e2fsprogsPkg dosfstoolsPkg efibootmgrPkg grepPkg sedPkg tarPkg gzipPkg
    findPkg awkPkg busyboxPkg
  ] ++ lib.optionals dhcp [ dhcpPkg ] ++ lib.optionals ssh [ sshPkg ];

  userland = lib.unique (basePkgs ++ lib.attrValues packages ++ servicePkgs);

  pathKey = p: builtins.unsafeDiscardStringContext (toString p);
  # Distinct deterministic priorities for overlapping Linux userland tools.
  basePrios = {
    ${pathKey bashPkg} = 45;
    ${pathKey coreutilsPkg} = 50;
    ${pathKey shadowPkg} = 52;
    ${pathKey utilLinuxBin} = 55;
    ${pathKey utilLinuxMount} = 56;
    ${pathKey utilLinuxSwap} = 57;
    ${pathKey iproutePkg} = 60;
    ${pathKey iputilsPkg} = 61;
    ${pathKey procpsPkg} = 62;
    ${pathKey kmodPkg} = 63;
    ${pathKey e2fsprogsPkg} = 64;
    ${pathKey dosfstoolsPkg} = 65;
    ${pathKey efibootmgrPkg} = 66;
    ${pathKey grepPkg} = 67;
    ${pathKey sedPkg} = 68;
    ${pathKey tarPkg} = 69;
    ${pathKey gzipPkg} = 70;
    ${pathKey findPkg} = 71;
    ${pathKey awkPkg} = 72;
    ${pathKey openrc} = 75;
    ${pathKey doasPkg} = 76;
    ${pathKey busyboxPkg} = 90;
  };
  configKeys = builtins.foldl' (acc: n:
    let o = pathKey packages.${n}; in acc // { ${o} = (acc.${o} or [ ]) ++ [ n ]; }) { } (builtins.attrNames packages);
  farmEntry = p:
    let
      pk = pathKey p;
      keys = configKeys.${pk} or [ ];
      given = builtins.filter (x: x != null) (map (k: priority.${k} or null) keys);
    in {
      pkg = toString p;
      key = if keys != [ ] then lib.concatStringsSep "," keys else p.pname or p.name or (baseNameOf (toString p));
      priority = if given != [ ] then lib.foldl' lib.min (builtins.head given) given
        else basePrios.${pk} or 100;
    };

  # --- privileges & PAM --------------------------------------------------------
  switchUsers = map (u: if builtins.elem u (map (x: x.name) users) then u
    else throw "enewald: image.switch_users: no user '${u}' in image.users") (image.switch_users or [ ]);
  doasConf = ''
    # enewaldOS Linux doas rules (generated). wheel may run anything, with its password.
    permit :wheel
    permit nopass root
  '' + lib.concatMapStrings (u: "permit nopass ${u.name} as root cmd /bin/enewald-passwd\n") users
    + lib.concatMapStrings (u: "permit nopass ${u} as root cmd /bin/enewald-receive\n") switchUsers
    + lib.concatMapStrings (u: "permit nopass ${u} as root cmd /bin/enewald\npermit nopass ${u} as root cmd enewald\n") switchUsers
    + lib.concatMapStrings (r: r + "\n") (image.doas_rules or [ ]);
  pamMod = m: "${pam}/lib/security/${m}";

  enewaldTree = name: ops: derivation {
    inherit name;
    system = "builtin";
    builder = "builtin:enewald-tree-v1";
    spec = builtins.toJSON { inherit ops; };
  };
  writeEtcOps = files: lib.mapAttrsToList (f: text:
    if builtins.isAttrs text && text ? link then { link = "etc/${f}"; to = text.link; }
    else if builtins.isAttrs text then { copy = "etc/${f}"; from = text.file; }
    else { file = "etc/${f}"; inherit text; }) files;

  openrcEtcOps = { boot, openrcServices, serviceDefs, at }:
    [ { copy = "etc"; from = "${openrc}/etc"; }
      { remove = "etc/runlevels"; } ]
    ++ map (r: { dir = "etc/runlevels/${r}"; }) [ "sysinit" "boot" "default" "shutdown" "nonetwork" ]
    ++ map (svc: { link = "etc/runlevels/boot/${svc}"; to = "/etc/init.d/${svc}"; if_exists = "etc/init.d/${svc}"; }) boot
    ++ lib.concatMap (svc: [
      { require = "etc/init.d/${svc}"; msg = "${at}: no OpenRC service '${svc}'"; }
      { link = "etc/runlevels/default/${svc}"; to = "/etc/init.d/${svc}"; }
    ]) openrcServices
    ++ [ { dir = "etc/enewald/services"; } ]
    ++ lib.concatLists (lib.mapAttrsToList (n: d:
      [ { absent = "etc/init.d/${n}"; msg = "${at}.${n}: OpenRC already has a service '${n}'"; }
        { file = "etc/init.d/${n}"; text = d.script; exec = true; } ]
      ++ lib.optional (d.autostart or true) { link = "etc/runlevels/default/${n}"; to = "/etc/init.d/${n}"; }
      ++ [ { file = "etc/enewald/services/${n}"; text = serviceHash d + "\n"; } ]
      ++ writeEtcOps d.files) serviceDefs);

  zoneFile = "${bp.tzdata}/share/zoneinfo/${timezone}";

  # --- /etc files --------------------------------------------------------------
  osReleaseText = ''
    NAME="${name}"
    ID=enewald
    ID_LIKE=linux
    PRETTY_NAME="${name} Linux (Linux ${kernelVersion}, ${init})"
    HOME_URL="https://github.com/"
  '';

  etc = {
    "os-release" = osReleaseText;
    "enewald/target" = "linux\n";
    "enewald/console" = "${consoleDev}\n";
    "motd" = image.motd or ''

        ___  _ __    ___ __      __  __ _ | |  __| |  / _ \ / ___|
       / _ \| '_ \  / _ \\ \ /\ / / / _` || | / _` | | | | |\___ \
      |  __/| | | ||  __/ \ V  V / | (_| || || (_| | | |_| | ___) |
       \___||_| |_| \___|  \_/\_/   \__,_||_| \__,_|  \___/ |____/

      ${name} Linux ${kernelVersion} (${hp.config}), init: ${init}
      Built declaratively by enewald from a Lua config on top of nixpkgs.
    '';

    "inittab" = ''
      ::sysinit:/etc/rc
      ${if serial then
        (if autologin
          then "ttyAMA0::respawn:/sbin/agetty -L ttyAMA0 115200 vt100 -n -l /etc/enewald-console"
          else "ttyAMA0::respawn:/sbin/agetty -L ttyAMA0 115200 vt100 -l /bin/login")
        else
          (if autologin
            then "tty1::respawn:/sbin/agetty 38400 tty1 linux -n -l /etc/enewald-console"
            else "tty1::respawn:/sbin/agetty 38400 tty1 linux -l /bin/login")}
      ::shutdown:/etc/rc.shutdown
      ::ctrlaltdel:/sbin/reboot
    '';

    "rc" = ''
      #!/bin/sh
      # enewaldOS Linux: BusyBox init sysinit script; mounts state and starts OpenRC.
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      HOME=/; export HOME
      mkdir -p /proc /sys /dev /dev/pts /dev/shm /run /tmp /var /boot/efi /run/enewald
      mountpoint -q /proc || mount -t proc proc /proc
      mountpoint -q /sys || mount -t sysfs sysfs /sys
      mountpoint -q /dev || mount -t devtmpfs devtmpfs /dev
      mountpoint -q /dev/pts || mount -t devpts devpts /dev/pts
      mountpoint -q /dev/shm || mount -t tmpfs -o mode=1777 tmpfs /dev/shm
      mountpoint -q /tmp || mount -t tmpfs -o mode=1777 tmpfs /tmp
      mountpoint -q /run || mount -t tmpfs tmpfs /run
      mkdir -p /run/openrc /run/enewald /run/wrappers/bin /var/log /var/tmp /var/db /var/cache/rc /var/empty /var/lib/dhcpcd /var/root /var/home
      [ -L /var/run ] || { rm -rf /var/run && ln -s /run /var/run; }
      : > /run/resolv.conf && chmod 644 /run/resolv.conf
      chmod 700 /var/root
      chmod 555 /var/empty
      chmod 1777 /tmp /var/tmp

      # Load kernel modules needed at run time (efivarfs, virtio_net, af_packet, vfat/nls).
      for m in efivarfs virtio_net virtio_rng virtio_console af_packet nls_cp437 nls_iso8859-1 nls_utf8 vfat; do
        modprobe "$m" 2>/dev/null || true
      done
      if [ -d /sys/firmware/efi/efivars ]; then
        mountpoint -q /sys/firmware/efi/efivars || mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true
      fi

      # Mount the Linux EFI System Partition at /boot/efi (by PARTUUID or PARTLABEL).
      esp_dev=""
      if [ -f /var/db/enewald/esp-partuuid ]; then
        esp_dev=$(blkid -t "PARTUUID=$(cat /var/db/enewald/esp-partuuid)" -o device 2>/dev/null | head -1)
      fi
      if [ -z "$esp_dev" ]; then
        esp_dev=$(blkid -t PARTLABEL=enewald-efi -t LABEL=${espLabel} -o device 2>/dev/null | head -1)
      fi
      if [ -z "$esp_dev" ]; then
        esp_dev=$(blkid -t LABEL=${espLabel} -o device 2>/dev/null | head -1)
      fi
      if [ -n "$esp_dev" ]; then
        mountpoint -q /boot/efi || mount -t vfat -o rw,umask=0077 "$esp_dev" /boot/efi 2>/dev/null && \
          echo "enewald: mounted Linux ESP $esp_dev on /boot/efi"
        # Record parent disk device for UEFI boot entry registration.
        part_base=''${esp_dev#/dev/}
        if [ -e "/sys/class/block/$part_base/partition" ]; then
          parent=$(basename "$(readlink -f "/sys/class/block/$part_base/..")")
          echo "/dev/$parent" > /run/enewald/esp-disk
          cat "/sys/class/block/$part_base/partition" > /run/enewald/esp-partnum
        fi
      fi

      # Record root partition UUID for staging future generations.
      root_uuid=$(sed -n 's/.*root=PARTUUID=\([^ ]*\).*/\1/p' /proc/cmdline)
      [ -n "$root_uuid" ] && echo "$root_uuid" > /run/enewald/root-partuuid

      ${lib.optionalString growRoot ''
        if [ ! -e /enewald-no-grow ] && [ -n "$root_uuid" ]; then
          rdev=$(blkid -t "PARTUUID=$root_uuid" -o device 2>/dev/null | head -1)
          if [ -n "$rdev" ]; then
            resize2fs "$rdev" >/dev/null 2>&1 || true
          fi
        fi
      ''}

      ${lib.optionalString (dataMount != null) ''
        # Opt-in shared data mount (same path and ownership semantics on both targets)
        mkdir -p ${lib.escapeShellArg dataMount.path}
        dm_dev=$(blkid -t LABEL=${lib.escapeShellArg dataMount.label} -o device 2>/dev/null | head -1)
        if [ -z "$dm_dev" ]; then
          dm_dev=$(blkid -t PARTLABEL=${lib.escapeShellArg dataMount.label} -o device 2>/dev/null | head -1)
        fi
        if [ -n "$dm_dev" ]; then
          mount -o rw "$dm_dev" ${lib.escapeShellArg dataMount.path} && \
            echo "enewald: mounted shared data $dm_dev on ${dataMount.path}"
        fi
      ''}

      rm -f /var/run/*.pid /var/run/dhcpcd/pid /run/*.pid 2>/dev/null
      /etc/enewald-accounts
      hostname ${lib.escapeShellArg hostname}
      ip link set lo up 2>/dev/null || true
      ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

      echo "enewald: installed Linux system; the root is writable"
      mountpoint -q /run/openrc || mount -t tmpfs tmpfs /run/openrc
      touch /run/openrc/softlevel
      if openrc sysinit && openrc boot && openrc default; then
        cat /proc/sys/kernel/random/boot_id > /system/boot-complete
      fi
      exit 0
    '';

    "rc.shutdown" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      openrc shutdown || true
      sync
      umount /boot/efi 2>/dev/null || true
      ${lib.optionalString (dataMount != null) "umount ${lib.escapeShellArg dataMount.path} 2>/dev/null || true"}
      mount -o remount,ro / 2>/dev/null || true
      sync
      exit 0
    '';

    "enewald-accounts" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      mkdir -p /var/db/ssh /var/db/enewald /var/run/wrappers
      chmod 700 /var/db/ssh
      # Merge run-time password overrides onto /etc/shadow.declared -> /var/db/shadow
      umask 077
      cp /etc/shadow.declared /var/db/shadow.new
      if [ -s /var/db/enewald/passwords ]; then
        while IFS=: read -r u h; do
          [ -n "$u" ] && [ -n "$h" ] || continue
          sed "s|^$u:[^:]*:|$u:$h:|" /var/db/shadow.new > /var/db/shadow.tmp
          mv /var/db/shadow.tmp /var/db/shadow.new
        done < /var/db/enewald/passwords
      fi
      chmod 600 /var/db/shadow.new
      mv /var/db/shadow.new /var/db/shadow
      umask 022
      [ "''${1:-}" = --passwords ] && exit 0
      # setuid wrappers (copied from store at boot; linux-pam hardcodes /run/wrappers/bin/unix_chkpwd)
      rm -rf /var/run/wrappers && mkdir -p /var/run/wrappers /run/wrappers/bin
      cp ${shadowSuPkg}/bin/su /var/run/wrappers/su
      chown root:root /var/run/wrappers/su && chmod 4555 /var/run/wrappers/su
      cp ${doasPkg}/bin/doas /var/run/wrappers/doas
      chown root:root /var/run/wrappers/doas && chmod 4555 /var/run/wrappers/doas
      cp ${pam}/bin/unix_chkpwd /run/wrappers/bin/unix_chkpwd
      chown root:root /run/wrappers/bin/unix_chkpwd && chmod 4555 /run/wrappers/bin/unix_chkpwd
      {
        cat /etc/motd
        echo "Installed on disk (Linux ext4): generation $(cat /system/generation 2>/dev/null || echo ?)"
        echo
      } > /var/run/motd
      [ -e /var/root/.profile ] || cp /etc/skel/dot.profile /var/root/.profile
      [ -e /var/root/.shrc ] || cp /etc/skel/dot.shrc /var/root/.shrc
      chmod u+w /var/root/.profile /var/root/.shrc
      mkdir -p /var/home
      ${mkHomes users}
      ${lib.optionalString (ownConfig != null) ''
        /etc/enewald-config-sync "generation $(cat /system/generation 2>/dev/null || echo ?): $(cd /system/current && pwd -P)" || true
      ''}
    '';

    "enewald-console" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      HOME=/root; export HOME
      TERM=''${TERM:-vt100}; export TERM
      USER=root; export USER
      cat /var/run/motd 2>/dev/null || true
      PS1='root@${hostname}:\w # '; export PS1
      cd /root
      exec /bin/sh -i
    '';

    "fstab" = ''
      # enewaldOS Linux: / is mounted by initramfs via GPT PARTUUID; /boot/efi by /etc/rc
    '';
    "hosts" = ''
      127.0.0.1  localhost ${hostname}
      ::1        localhost ${hostname}
    '';
    "nsswitch.conf" = ''
      passwd: files
      group: files
      shadow: files
      hosts: files dns
      networks: files
      protocols: files
      services: files
    '';
    "protocols" = ''
      ip      0   IP
      icmp    1   ICMP
      tcp     6   TCP
      udp     17  UDP
      ipv6    41  IPv6
    '';
    "services" = ''
      syslog          514/udp
      ssh             22/tcp
      domain          53/tcp
      domain          53/udp
      http            80/tcp
      https           443/tcp
      ntp             123/udp
      ntp             123/tcp
    '';
    "passwd" = accounts.passwd;
    "shadow.declared" = accounts.shadow;
    "group" = accounts.group;
    "shells" = accounts.shells;
    "doas.conf" = doasConf;
    "login.defs" = ''
      ENV_PATH PATH=/sbin:/bin:/usr/sbin:/usr/bin
      ENV_SUPATH PATH=/sbin:/bin:/usr/sbin:/usr/bin
      LOGIN_RETRIES 3
      LOGIN_TIMEOUT 60
      MOTD_FILE /var/run/motd
      FAIL_DELAY 1
    '';
    "pam.d/system-auth" = ''
      auth      required  ${pamMod "pam_unix.so"} try_first_pass nullok
      account   required  ${pamMod "pam_unix.so"}
      session   required  ${pamMod "pam_env.so"}
      session   required  ${pamMod "pam_unix.so"}
      password  required  ${pamMod "pam_unix.so"} sha512 shadow try_first_pass
    '';
    "pam.d/login" = ''
      auth      include   system-auth
      account   required  ${pamMod "pam_nologin.so"}
      account   include   system-auth
      session   include   system-auth
      password  include   system-auth
    '';
    "pam.d/su" = ''
      auth      sufficient ${pamMod "pam_rootok.so"}
      auth      required   ${pamMod "pam_wheel.so"} use_uid
      auth      include    system-auth
      account   include    system-auth
      session   include    system-auth
    '';
    "pam.d/doas" = ''
      auth      include   system-auth
      account   include   system-auth
      session   required  ${pamMod "pam_permit.so"}
    '';
    "pam.d/sshd" = ''
      auth      include   system-auth
      account   required  ${pamMod "pam_nologin.so"}
      account   include   system-auth
      session   include   system-auth
      password  include   system-auth
    '';
    "pam.d/other" = ''
      auth      include   system-auth
      account   include   system-auth
      session   include   system-auth
      password  include   system-auth
    '';
    "profile" = ''
      export PATH=/sbin:/bin:/usr/sbin:/usr/bin
      export PAGER=less
      [ -r "$HOME/.profile" ] && . "$HOME/.profile"
    '';
    "skel/dot.profile" = ''
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      ENV=$HOME/.shrc; export ENV
      TERM=''${TERM:-vt100}; export TERM
      PAGER=less; export PAGER
      cd
    '';
    "skel/dot.shrc" = ''
      if [ "$(id -u)" -eq 0 ]; then PS1="\u@\h:\w # "; else PS1="\u@\h:\w \$ "; fi
    '';
    "rc.conf" = ''
      rc_parallel="NO"
      rc_logger="NO"
      unicode="YES"
      hostname="${hostname}"
    '';
    "conf.d/hostname" = ''hostname="${hostname}"'' + "\n";

    # Minimal deterministic OpenRC boot services for installed Linux.
    "init.d/localmount" = ''
      #!/sbin/openrc-run
      description="Local filesystems (mounted by initramfs and /etc/rc)"
      depend() { provide localmount; }
      start() { return 0; }
      stop() { return 0; }
    '';
    "init.d/loopback" = ''
      #!/sbin/openrc-run
      description="Loopback interface"
      depend() { provide loopback; }
      start() {
      	ip link set lo up 2>/dev/null || true
      	ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true
      	return 0
      }
      stop() { return 0; }
    '';
  } // lib.optionalAttrs ssh {
    "ssh/sshd_config" = ''
      HostKey /var/db/ssh/ssh_host_ed25519_key
      PermitRootLogin prohibit-password
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      UsePAM yes
      AuthorizedKeysFile /etc/ssh/authorized_keys/%u
      PidFile /var/run/sshd.pid
      Subsystem sftp ${sshPkg}/libexec/sftp-server
    '' + lib.optionalString (locale != null) ''
      SetEnv LANG=${locale}
    '';
    "ssh/authorized_keys/root" = lib.concatMapStrings (k: k + "\n") authorizedKeys;
  } // lib.optionalAttrs ssh (lib.listToAttrs (map (u: {
    name = "ssh/authorized_keys/${u.name}";
    value = lib.concatMapStrings (k: k + "\n") (u.authorized_keys or [ ]);
  }) users)) // lib.optionalAttrs ssh {
    "init.d/sshd" = ''
      #!/sbin/openrc-run
      description="OpenSSH server"
      command=${sshPkg}/bin/sshd
      sshd_config=/etc/ssh/sshd_config
      command_args="-f $sshd_config"
      pidfile=/var/run/sshd.pid
      start_pre() {
      	mkdir -p /var/db/ssh /var/empty /var/run
      	chmod 700 /var/db/ssh
      	chmod 555 /var/empty
      	[ -f /var/db/ssh/ssh_host_ed25519_key ] ||
      		ssh-keygen -q -t ed25519 -N "" -f /var/db/ssh/ssh_host_ed25519_key
      	"$command" -t -f "$sshd_config"
      }
      depend() {
      	need net localmount
      }
    '';
  } // lib.optionalAttrs dhcp {
    "dhcpcd.conf" = ''
      hostname
      nodev
      noarp
      option domain_name_servers, domain_name, domain_search
      option classless_static_routes
      nohook hostname
      noipv6rs
    '';
    "init.d/dhcpcd" = ''
      #!/sbin/openrc-run
      description="DHCP client (dhcpcd)"
      command=/sbin/dhcpcd
      command_args="-b -q ''${dhcpcd_args}"
      pidfile=/var/run/dhcpcd/pid
      start_pre() {
      	mkdir -p /var/run/dhcpcd /var/lib/dhcpcd
      	rm -f /var/run/dhcpcd/sock /var/run/dhcpcd/unpriv.sock /var/run/dhcpcd/pid
      }
      depend() {
      	need localmount
      	after hostname loopback
      	provide net
      }
    '';
  } // lib.optionalAttrs (staticNet != null) {
    "init.d/netstatic" = ''
      #!/sbin/openrc-run
      description="static IPv4 network (image.network)"
      depend() {
      	need localmount
      	after hostname loopback
      	provide net
      }
      iface() {
      	${if staticNet ? iface then "echo ${staticNet.iface}" else ''
      	  for p in /sys/class/net/*; do
      	  	i=''${p##*/}
      	  	[ "$i" = lo ] && continue
      	  	echo "$i"; return
      	  done
      	''}
      }
      start() {
      	i=$(iface)
      	ebegin "Configuring $i: ${staticNet.addr}"
      	ip link set "$i" up && ip addr replace ${staticNet.addr} dev "$i" ${lib.optionalString (staticNet ? gateway) "&& ip route replace default via ${staticNet.gateway}"}
      	eend $?
      }
      stop() {
      	i=$(iface)
      	ip addr del ${staticNet.addr} dev "$i" 2>/dev/null || true
      }
    '';
  } // lib.optionalAttrs (staticNet != null && (staticNet.dns or [ ]) != [ ]) {
    "resolv.conf" = lib.concatMapStrings (d: "nameserver ${d}\n") staticNet.dns;
  } // lib.optionalAttrs (ownConfig != null) {
    "enewald/config.json" = builtins.toJSON ({
      source = "${ownConfigSource}";
      entry = ownConfig.entry;
      set = ownConfig.set or { };
    } // lib.optionalAttrs (ownConfig ? target) { target = ownConfig.target; }
      // lib.optionalAttrs (ownConfig ? system) { system = ownConfig.system; }
      // lib.optionalAttrs (ownConfig ? recipes) { recipes = "${builtins.storePath ownConfig.recipes}"; }
      // lib.optionalAttrs (ownConfigLock != null) { lock = "${ownConfigLock}"; }) + "\n";
    "enewald-config-sync" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      src=${ownConfigSource}
      lock=${if ownConfigLock == null then "" else ownConfigLock}
      d=/var/db/enewald/config
      msg=''${1:-$src}
      mkdir -p $d
      if ! command -v git >/dev/null 2>&1; then
        [ -e $d/${ownConfig.entry} ] || { cp -R $src/. $d/ && { [ -z "$lock" ] || cp $lock $d/enewald.lock; } && chmod -R u+w $d; }
        exit 0
      fi
      HOME=/var/empty; GIT_CONFIG_NOSYSTEM=1; export HOME GIT_CONFIG_NOSYSTEM
      c="-c user.name=enewald -c user.email=enewald@localhost -c commit.gpgsign=false -c core.hooksPath=/var/empty"
      gd() { git -C $d $c "$@"; }
      [ -d $d/.git ] || git -c init.defaultBranch=main init -q $d || exit 1
      ix=$d/.git/enewald-index
      tree() (
        rm -f $ix
        GIT_INDEX_FILE=$ix; export GIT_INDEX_FILE
        git -C "$1" --git-dir=$d/.git --work-tree="$1" $c add -A $2 . || exit 1
        if [ "$1" = "$src" ] && [ -n "$lock" ]; then
          gd update-index --add --cacheinfo "100644,$(gd hash-object -w $lock),enewald.lock" || exit 1
        fi
        gd write-tree
        r=$?; rm -f $ix; exit $r
      )
      new=$(tree $src -f) && cur=$(tree $d) || exit 1
      head=$(gd rev-parse -q --verify 'HEAD^{tree}' 2>/dev/null || true)
      if [ "$cur" = "$new" ]; then
        gd read-tree "$new"
      elif [ -z "$head" ] || [ "$cur" = "$head" ]; then
        gd read-tree -u --reset "$new" || exit 1
      else
        echo "enewald: $d has changes this system wasn't built from; left as it is (this system's config: $src)" >&2
        exit 0
      fi
      if [ "$head" != "$new" ]; then
        gd commit -q --no-verify -m "$msg" && echo "enewald: $d is at the config of $msg"
      fi
    '';
  };

  # --- installed Linux scripts (stage1, activate, rollback, generations, gc, passwd, receive) ---
  installedStage1 = ''
    #!@out@/bin/sh
    PATH=@out@/sbin:@out@/bin; export PATH
    mount -t proc proc /proc 2>/dev/null || true
    mount -t sysfs sysfs /sys 2>/dev/null || true
    g=/nix/var/enewald/generations
    n=""
    for tok in $(cat /proc/cmdline 2>/dev/null); do
      case "$tok" in
        enewald.gen=*) n=''${tok#enewald.gen=} ;;
      esac
    done
    if [ -z "$n" ] || [ ! -e "$g/$n/sbin/init" ]; then
      # Fallback: find matching generation for @out@ or newest generation
      for x in $(ls $g 2>/dev/null); do
        [ "$(cd "$g/$x" && pwd -P)" = "@out@" ] && n=$x
      done
      if [ -z "$n" ]; then
        for x in $(ls $g 2>/dev/null | sort -n); do n=$x; done
      fi
    fi
    mount -t tmpfs -o size=1m tmpfs /system
    ln -sfn "$g/$n" /system/current
    echo "$n" > /system/generation
    echo "linux" > /system/target
    echo "enewaldOS Linux: generation $n ($(cd "$g/$n" && pwd -P))"
    exec "$g/$n/sbin/init" "$@"
  '';

  activateScript = ''
    #!/bin/sh
    # enewald-activate [--boot] [--root DIR]: stage Linux generation (@out@) safely
    # via `enewald boot stage` (verifying manifest, closure, UKI flush+readback,
    # and setting BootNext without clobbering the confirmed default).
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    sys=@out@
    root_dir="/"
    boot_only=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --boot) boot_only=1; shift ;;
        --root) root_dir=''${2:?--root needs DIR}; boot_only=1; shift 2 ;;
        *) echo "usage: enewald-activate [--boot] [--root DIR]" >&2; exit 2 ;;
      esac
    done
    [ -e "$root_dir/enewald-installed" ] || { echo "enewald-activate: $root_dir is not an installed enewaldOS root" >&2; exit 1; }
    esp_mnt="$root_dir/boot/efi"
    [ "$root_dir" = "/" ] && esp_mnt="/boot/efi"
    root_uuid=""
    [ "$root_dir" != "/" ] || { [ ! -r /run/enewald/root-partuuid ] || root_uuid=$(cat /run/enewald/root-partuuid); }
    if [ -z "$root_uuid" ] && [ -r "$root_dir/var/db/enewald/root-partuuid" ]; then
      root_uuid=$(cat "$root_dir/var/db/enewald/root-partuuid")
    fi
    [ -n "$root_uuid" ] || { echo "enewald-activate: cannot determine Linux root PARTUUID" >&2; exit 1; }
    esp_disk_arg=""
    if [ "$root_dir" = "/" ] && [ -r /run/enewald/esp-disk ]; then
      esp_disk_arg="--esp-disk $(cat /run/enewald/esp-disk)"
    fi
    esp_part_arg=""
    if [ "$root_dir" = "/" ] && [ -r /run/enewald/esp-partnum ]; then
      esp_part_arg="--esp-part $(cat /run/enewald/esp-partnum)"
    fi
    console=$(cat "$sys/etc/enewald/console" 2>/dev/null || echo ttyAMA0)
    enewald_bin=$(command -v enewald 2>/dev/null || echo "$sys/bin/enewald")
    staged_json=$("$enewald_bin" boot stage "$sys" --root "$root_dir" --esp "$esp_mnt" \
      --root-partuuid "$root_uuid" --console "$console" $esp_disk_arg $esp_part_arg --boot-next --json)
    n=$(printf '%s' "$staged_json" | sed -n 's/.*"generation":\([0-9][0-9]*\).*/\1/p')
    case "$staged_json" in
      *'"bootNextSet":true'*) echo "enewald: generation $n scheduled for one boot";;
      *) echo "enewald: generation $n staged";;
    esac
    if [ -n "$boot_only" ] || [ "$root_dir" != "/" ] || [ -f /nix/var/enewald/deployment.json ]; then
      exit 0
    fi
    # Live userspace activation on the running Linux kernel (kernel changes take effect on reboot).
    old=$(cd /system/current && pwd -P)
    for f in "$old"/etc/runlevels/default/*; do
      [ -e "$f" ] || continue
      svc=''${f##*/}
      [ -e "$sys/etc/runlevels/default/$svc" ] && continue
      echo "enewald: stopping $svc (not in generation $n)"
      rc-service "$svc" stop >/dev/null 2>&1 || true
    done
    ln -sfn "/nix/var/enewald/generations/$n" /system/current
    echo "$n" > /system/generation
    /etc/enewald-accounts
    rc-update -u >/dev/null 2>&1 || true
    openrc default >/dev/null 2>&1 || true
    for f in "$sys"/etc/enewald/services/*; do
      [ -e "$f" ] || continue
      svc=''${f##*/}
      if [ -e "$old/etc/enewald/services/$svc" ] && [ "$(cat "$f")" != "$(cat "$old/etc/enewald/services/$svc")" ]; then
        echo "enewald: restarting $svc (changed)"
        rc-service "$svc" restart >/dev/null 2>&1 || echo "enewald: $svc failed to restart" >&2
      fi
    done
    echo "enewald: generation $n userspace active; reboot to test its kernel/UKI, then run 'enewald boot confirm'"
  '';

  rollbackScript = ''
    #!/bin/sh
    # enewald-rollback: schedule the previous retained Linux generation via BootNext.
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    if [ -f /nix/var/enewald/deployment.json ]; then
      exec enewald boot rollback "$@"
    fi
    cur=$(cat /system/generation)
    prev=""
    for x in $(ls /nix/var/enewald/generations 2>/dev/null | sort -n); do
      [ "$x" -lt "$cur" ] && prev=$x
    done
    [ -n "$prev" ] || { echo "enewald-rollback: generation $cur is the oldest" >&2; exit 1; }
    if [ -e /var/db/enewald/purity-policy.json ] || [ -L /var/db/enewald/purity-policy.json ]; then
      enewald __purity-check "$(cd "/nix/var/enewald/generations/$prev" && pwd -P)"
    fi
    exec enewald boot next linux --generation "$prev"
  '';

  generationsScript = ''
    #!/bin/sh
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    exec enewald boot list
  '';

  gcScript = ''
    #!/bin/sh
    # enewald-gc [-n] [-k N]: prune old Linux generations (always retaining
    # running, default, pending BootNext, and last confirmed recovery + UKIs),
    # then collect unreferenced store paths.
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    dry=""
    keep=3
    while [ $# -gt 0 ]; do
      case "$1" in
        -n) dry="--dry-run" ;;
        -k) keep=''${2:?enewald-gc: -k needs a number}; shift ;;
        *) echo "usage: enewald-gc [-n] [-k N]" >&2; exit 2 ;;
      esac
      shift
    done
    enewald boot gc --keep "$keep" $dry
    enewald gc $dry
  '';

  passwdScript = ''
    #!/bin/sh
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    [ "$(id -u)" = 0 ] || exec doas /bin/enewald-passwd "$@"
    db=/var/db/enewald/passwords
    self=''${DOAS_USER:-root}
    revert=""; [ "''${1:-}" = "-r" ] && { revert=1; shift; }
    u=''${1:-$self}
    if [ "$self" != root ] && { [ "$u" != "$self" ] || [ -n "$revert" ]; }; then
      echo "enewald-passwd: you can only change your own password" >&2; exit 1
    fi
    case $u in *[!a-z0-9_-]*|"") echo "enewald-passwd: bad user name '$u'" >&2; exit 1 ;; esac
    id "$u" >/dev/null 2>&1 || { echo "enewald-passwd: no user $u" >&2; exit 1; }
    mkdir -p /var/db/enewald && chmod 700 /var/db/enewald
    touch $db && chmod 600 $db
    if [ -z "$revert" ]; then
      trap 'stty echo 2>/dev/null || true' EXIT INT
      ask() { printf '%s' "$1" >&2; stty -echo 2>/dev/null || true; IFS= read -r r; stty echo 2>/dev/null || true; echo >&2; }
      if [ "$self" != root ]; then
        ask "Current password: "
        printf '%s\n' "$r" | enewald-crypt check "$u" || { echo "enewald-passwd: wrong password" >&2; exit 1; }
      fi
      ask "New password: "; a=$r
      ask "Retype new password: "
      [ "$a" = "$r" ] || { echo "enewald-passwd: the passwords differ" >&2; exit 1; }
      [ -n "$a" ] || { echo "enewald-passwd: empty password" >&2; exit 1; }
      h=$(printf '%s\n' "$a" | enewald-crypt hash)
    fi
    { grep -v "^$u:" $db || true; [ -n "$revert" ] || echo "$u:$h"; } > $db.new
    mv $db.new $db
    /etc/enewald-accounts --passwords
    if [ -n "$revert" ]; then echo "enewald-passwd: $u has the declared password again"; else echo "enewald-passwd: password changed for $u"; fi
  '';

  receiveScript = ''
    #!/bin/sh
    # enewald-receive store | register | closure <system> | activate <system> [--boot]
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    [ -e /enewald-installed ] || { echo "enewald-receive: not an installed system" >&2; exit 1; }
    case "''${1:-}" in
      store|register|closure)
        if [ -e /var/db/enewald/purity-policy.json ] || [ -L /var/db/enewald/purity-policy.json ]; then
          echo "enewald-receive: this machine requires a verified transfer" >&2; exit 1
        fi ;;
    esac
    sysarg() {
      case "''${1:-}" in
        /nix/store/*/*|*..*) ;;
        /nix/store/?*-system-*) [ -x "$1/bin/enewald-activate" ] && return 0 ;;
      esac
      echo "enewald-receive: '$1' is not an enewaldOS system in the store" >&2; exit 1
    }
    case "''${1:-}" in
      store)
        exec tar -xpf - -C / --wildcards 'nix/store/*' ;;
      register)
        db=/nix/var/enewald/db
        mkdir -p $db
        tab=$(printf '\t')
        while IFS="$tab" read -r f rec; do
          case "$f" in
            *[!0-9a-z.]*|.*) echo "enewald-receive: bad record name '$f'" >&2; exit 1 ;;
            ????????????????????????????????.json) ;;
            *) echo "enewald-receive: bad record name '$f'" >&2; exit 1 ;;
          esac
          set -- /nix/store/''${f%.json}-*; [ -e "$1" ] || continue
          [ -e $db/$f ] || { printf '%s' "$rec" > $db/$f.tmp && mv $db/$f.tmp $db/$f; }
        done ;;
      closure)
        case "''${2:-}" in /nix/store/?*-system-*) ;; *) echo "enewald-receive: bad system '$2'" >&2; exit 1 ;; esac
        mkdir -p /nix/var/enewald/closures
        f=/nix/var/enewald/closures/''${2##*/}
        cat > $f.new
        if grep -qv '^/nix/store/[^/]*$' $f.new; then rm -f $f.new; echo "enewald-receive: bad closure list" >&2; exit 1; fi
        mv $f.new $f ;;
      activate)
        sysarg "''${2:-}"
        case "''${3:-}" in --boot|"") ;; *) echo "enewald-receive: activate <system> [--boot]" >&2; exit 2 ;; esac
        if [ -e /var/db/enewald/purity-policy.json ] || [ -L /var/db/enewald/purity-policy.json ]; then
          enewald __purity-check "$2"
        fi
        exec "$2/bin/enewald-activate" ''${3:+"$3"} ;;
      activate-strict)
        [ "$#" -ge 2 ] && [ "$#" -le 3 ] || exit 2
        case "''${3:-}" in --boot|"") ;; *) exit 2 ;; esac
        exec enewald __purity-receive "$2" ''${3:+"$3"} ;;
      *) echo "usage: enewald-receive store | register | closure <system> | activate <system> [--boot]" >&2; exit 2 ;;
    esac
  '';

  systemManifest = builtins.toJSON ({
    version = 1;
    backend = "linux";
    rebootDeployment = 1;
    target = hp.config;
    system = "${hp.parsed.cpu.name}-linux";
    arch = hp.parsed.cpu.name;
    os = "linux";
    libc = hp.libc;
    inherit init name hostname;
    bootArtifacts = {
      type = "uki";
      kernel = "kernel/Image";
      initramfs = "kernel/initrd";
      stub = "kernel/linuxaa64.efi.stub";
      kernelVersion = kernelVersion;
    };
  } // lib.optionalAttrs (image ? purityInputs) { purity = image.purityInputs; });

  # --- one generation: the Linux system store path -----------------------------
  system = assert _checkTarget; enewaldTree "${name}-linux-system-${hp.parsed.cpu.name}" (
    [ { dir = "kernel"; }
      { farm2 = map farmEntry userland; report = "etc/enewald/shadowed"; }
      { link = "bin/sh"; to = "${bashPkg}/bin/bash"; }
      { link = "sbin/init"; to = "${busyboxPkg}/bin/busybox"; }
      { link = "sbin/reboot"; to = "${busyboxPkg}/bin/busybox"; }
      { link = "sbin/poweroff"; to = "${busyboxPkg}/bin/busybox"; }
      { link = "sbin/halt"; to = "${busyboxPkg}/bin/busybox"; }
      { link = "bin/reboot"; to = "/sbin/reboot"; }
      { link = "bin/poweroff"; to = "/sbin/poweroff"; }
      { link = "bin/halt"; to = "/sbin/halt"; }
      { link = "usr/sbin/nologin"; to = "${shadowPkg}/bin/nologin"; }
      { link = "sbin/nologin"; to = "${shadowPkg}/bin/nologin"; }
    ]
    ++ lib.concatMap (w: map (d: { link = "${d}/${w}"; to = "/var/run/wrappers/${w}"; }) [ "bin" "usr/bin" "sbin" "usr/sbin" ]) [ "su" "doas" ]
    ++ lib.concatMap (x: [
      { file = "bin/enewald-${x.n}"; text = x.text; exec = true; subst = true; }
      { link = "sbin/enewald-${x.n}"; to = "@out@/bin/enewald-${x.n}"; }
    ]) [
      { n = "activate"; text = activateScript; }
      { n = "rollback"; text = rollbackScript; }
      { n = "generations"; text = generationsScript; }
      { n = "gc"; text = gcScript; }
      { n = "passwd"; text = passwdScript; }
      { n = "receive"; text = receiveScript; }
    ]
    ++ map (d: { link = "${d}/passwd"; to = "@out@/bin/enewald-passwd"; }) [ "bin" "usr/bin" ]
    ++ [
      { file = "enewald-stage1"; text = installedStage1; exec = true; subst = true; }
      { file = "manifest.json"; text = systemManifest + "\n"; }
      { require = kernelFile; msg = "no Linux kernel Image in ${kernel}"; }
      { link = "kernel/Image"; to = kernelFile; }
      { link = "kernel/initrd"; to = "${initrd}/initrd"; }
      { link = "kernel/linuxaa64.efi.stub"; to = "${efiStub}/linuxaa64.efi.stub"; }
      { link = "kernel/modules"; to = "${modules}/lib/modules"; }
      { file = "kernel/version"; text = "${kernelVersion}\n"; }
    ]
    ++ openrcEtcOps {
      boot = [ "hostname" "loopback" "localmount" ];
      inherit openrcServices;
      serviceDefs = serviceDefs;
      at = "image.services";
    }
    ++ writeEtcOps etc
    ++ map (f: { chmod = "etc/${f}"; exec = true; }) [
      "rc" "rc.shutdown" "enewald-console" "enewald-accounts" "init.d/localmount" "init.d/loopback"
    ]
    ++ lib.optionals (ownConfig != null) [
      { chmod = "etc/enewald-config-sync"; exec = true; }
      { link = "etc/enewald/config"; to = "/var/db/enewald/config"; }
    ]
    ++ lib.optionals (staticNet != null) [
      { chmod = "etc/init.d/netstatic"; exec = true; }
      { link = "etc/runlevels/default/netstatic"; to = "/etc/init.d/netstatic"; }
    ]
    ++ lib.optionals (timezone != null) [
      { require = zoneFile; msg = "image.timezone: no time zone '${timezone}' in tzdata"; }
      { link = "etc/localtime"; to = zoneFile; }
    ]
    ++ [
      { link = "usr/share/zoneinfo"; to = "${bp.tzdata}/share/zoneinfo"; unless_exists = true; }
      { link = "etc/shadow"; to = "/var/db/shadow"; }
    ]
    ++ lib.optionals dhcp [
      { chmod = "etc/init.d/dhcpcd"; exec = true; }
      { link = "etc/runlevels/default/dhcpcd"; to = "/etc/init.d/dhcpcd"; }
      { link = "etc/resolv.conf"; to = "/var/run/resolv.conf"; }
    ]
    ++ lib.optionals ssh [
      { chmod = "etc/init.d/sshd"; exec = true; }
      { link = "etc/runlevels/default/sshd"; to = "/etc/init.d/sshd"; }
    ]
    ++ lib.optional ((image.substituters or [ ]) != [ ])
      { file = "etc/enewald/substituters"; text = lib.concatStringsSep " " image.substituters + "\n"; }
  );

  # --- generations & closure ---------------------------------------------------
  previous = map (g: { n = g.n; system = builtins.storePath g.system; }) (image.generations or [ ]);
  addCurrent = image.add_current or true;
  currentN = if previous == [ ] then 1 else lib.foldl' lib.max 0 (map (g: g.n) previous) + 1;
  generations = lib.sort (a: b: a.n < b.n)
    (previous ++ lib.optional addCurrent { n = currentN; system = system; });
  defaultN = image.default_generation or (lib.last generations).n;
  defaultGen = lib.findFirst (g: g.n == defaultN) (throw "enewald: no generation ${toString defaultN}") generations;
  closure = bp.closureInfo { rootPaths = map (g: g.system) generations; };

  storeDb = bp.stdenvNoCC.mkDerivation {
    name = "${name}-linux-store-db";
    __structuredAttrs = true;
    exportReferencesGraph.closure = map (g: g.system) generations;
    nativeBuildInputs = [ bp.jq ];
    buildCommand = ''
      out=''${outputs[out]}
      mkdir -p $out/db
      jq -c '.closure[] | { path, narHash, narSize, references, ca: null, deriver: null, sigs: [] }' \
        < "$NIX_ATTRS_JSON_FILE" | while read -r rec; do
        p=$(printf '%s' "$rec" | jq -r .path); b=''${p#/nix/store/}
        printf '%s' "$rec" > $out/db/''${b%%-*}.json
      done
    '';
  };

  # Pure-Python PE32+ UAPI UKI builder (matches src/uki.rs exactly, no systemdUkify needed).
  ukiBuilder = bp.writeText "build-uki.py" ''
    import struct, sys

    stub_path, osrel_path, uname_str, cmdline_str, linux_path, initrd_path, out_path = sys.argv[1:8]
    with open(stub_path, "rb") as f:
        stub = f.read()
    with open(osrel_path, "rb") as f:
        osrel = f.read()
    with open(linux_path, "rb") as f:
        linux = f.read()
    with open(initrd_path, "rb") as f:
        initrd = f.read()

    def align_up(v, a):
        return (v + a - 1) // a * a

    assert stub[:2] == b"MZ"
    pe_off = struct.unpack_from("<I", stub, 0x3c)[0]
    assert stub[pe_off:pe_off+4] == b"PE\0\0"
    coff_off = pe_off + 4
    orig_nsec = struct.unpack_from("<H", stub, coff_off + 2)[0]
    opt_sz = struct.unpack_from("<H", stub, coff_off + 16)[0]
    opt_off = coff_off + 20
    assert struct.unpack_from("<H", stub, opt_off)[0] == 0x20b
    sec_align, file_align = struct.unpack_from("<II", stub, opt_off + 32)
    orig_soi, hdr_sz = struct.unpack_from("<II", stub, opt_off + 56)
    sec_off = opt_off + opt_sz

    sections = [
        (b".osrel", osrel),
        (b".uname", uname_str.encode("utf-8")),
        (b".cmdline", cmdline_str.encode("utf-8")),
        (b".linux", linux),
        (b".initrd", initrd),
    ]
    new_nsec = orig_nsec + len(sections)
    assert sec_off + new_nsec * 40 <= hdr_sz

    next_va = orig_soi
    next_raw = len(stub)
    for i in range(orig_nsec):
        o = sec_off + i * 40
        vsz, va, rsz, ra = struct.unpack_from("<IIII", stub, o + 8)
        next_va = max(next_va, va + vsz)
        next_raw = max(next_raw, ra + rsz)
    next_va = align_up(next_va, sec_align)
    next_raw = align_up(next_raw, file_align)

    out = bytearray(stub)
    if len(out) < next_raw:
        out.extend(b"\0" * (next_raw - len(out)))

    flags = 0x40000040
    for idx, (sname, data) in enumerate(sections):
        vsz = len(data)
        rsz = align_up(vsz, file_align)
        va = align_up(next_va, sec_align)
        ra = align_up(len(out), file_align)
        if len(out) < ra:
            out.extend(b"\0" * (ra - len(out)))
        out.extend(data)
        if rsz > vsz:
            out.extend(b"\0" * (rsz - vsz))
        hdr = bytearray(40)
        hdr[:len(sname)] = sname
        struct.pack_into("<IIII", hdr, 8, vsz, va, rsz, ra)
        struct.pack_into("<I", hdr, 36, flags)
        ho = sec_off + (orig_nsec + idx) * 40
        out[ho:ho+40] = hdr
        next_va = align_up(va + vsz, sec_align)

    struct.pack_into("<H", out, coff_off + 2, new_nsec)
    struct.pack_into("<I", out, opt_off + 56, next_va)
    struct.pack_into("<I", out, opt_off + 64, 0)
    with open(out_path, "wb") as f:
        f.write(out)
  '';

  diskName = "${name}-linux-${hp.parsed.cpu.name}.img";

  # QEMU runner: AArch64 virt + EDK2 persistent UEFI vars, booting the Linux disk directly via UEFI UKI.
  runner = ''
    #!/bin/sh
    # Boot this enewaldOS Linux disk in QEMU via UEFI (no -kernel/-initrd).
    set -eu
    here=$(cd "$(dirname "$0")/.." && pwd)
    qemu=''${QEMU:-qemu-system-aarch64}
    qemu_bin=$(readlink -f "$(command -v "$qemu")")
    share=$(dirname "$qemu_bin")/../share/qemu
    fw=''${QEMU_EFI:-$share/edk2-aarch64-code.fd}
    [ -r "$fw" ] || { echo "UEFI firmware not found: $fw (set QEMU_EFI)" >&2; exit 1; }
    d=''${ENEWALD_DISK:-$PWD/${diskName}}
    if [ ! -e "$d" ]; then
      cp "$here/${diskName}" "$d"
      chmod u+w "$d"
      if [ -n "''${DISK_SIZE:-}" ]; then truncate -s "$DISK_SIZE" "$d"; fi
      echo "created $d from the image" >&2
    fi
    vars=''${ENEWALD_EFI_VARS:-''${d%.img}-efi-vars.fd}
    if [ ! -e "$vars" ]; then
      template=''${QEMU_EFI_VARS:-$share/edk2-arm-vars.fd}
      [ -r "$template" ] || { echo "UEFI vars template not found: $template (set QEMU_EFI_VARS)" >&2; exit 1; }
      mkdir -p "$(dirname "$vars")"
      cp "$template" "$vars"
      chmod u+w "$vars"
    fi
    accel="-accel tcg -cpu max"
    case "$(uname -s)-$(uname -m)" in
      Darwin-arm64) accel="-accel hvf -cpu host" ;;
      Linux-aarch64) if [ -w /dev/kvm ]; then accel="-accel kvm -cpu host"; fi ;;
    esac
    exec "$qemu" -M virt $accel -m ''${MEM:-2G} -smp ''${SMP:-2} -nographic \
      -drive "if=pflash,format=raw,unit=0,readonly=on,file=$fw" \
      -drive "if=pflash,format=raw,unit=1,file=$vars" \
      -drive "if=none,id=hd,format=raw,file=$d" -device virtio-blk-pci,drive=hd \
      -netdev "user,id=n0${lib.optionalString ssh ",hostfwd=tcp:127.0.0.1:\${SSH_PORT:-2222}-:22"}''${ENEWALD_HOSTFWD:+,hostfwd=$ENEWALD_HOSTFWD}" -device virtio-net-pci,netdev=n0 \
      -device virtio-rng-pci \
      "$@"
  '';

  diskImage = bp.runCommand "${name}-linux-${hp.parsed.cpu.name}-disk" {
    nativeBuildInputs = [
      bp.e2fsprogs bp.dosfstools bp.mtools bp.util-linux bp.fakeroot bp.python3 bp.jq bp.coreutils
    ];
    passthru = { inherit kernel openrc userland system; };
    meta.description = "${name} Linux GPT disk image (UEFI UKI, OpenRC, ext4)";
  } ''
    set -eu
    mkdir -p root/nix/store root/nix/var/enewald/generations root/nix/var/enewald/closures \
      root/var/db/enewald root/boot/efi root/dev root/proc root/sys root/tmp root/run \
      root/mnt root/system root/lib
    ln -s /var/root root/root
    ln -s /var/home root/home
    ln -s /run root/var/run
    ln -s /system/current/kernel/modules root/lib/modules
    for d in bin sbin usr etc; do ln -s /system/current/$d root/$d; done
    while read -r p; do cp -a "$p" root/nix/store/; done < ${closure}/store-paths
    cp -r ${storeDb}/db root/nix/var/enewald/db
    echo "${rootPartUuid}" > root/var/db/enewald/root-partuuid
    echo "${espPartUuid}" > root/var/db/enewald/esp-partuuid
    touch root/enewald-installed
    ${lib.optionalString (!growRoot) "touch root/enewald-no-grow"}

    mkdir -p ukis
    gen_manifest="[]"
    state_gens="{}"
    ${lib.concatMapStrings (g: ''
      ln -s ${g.system} root/nix/var/enewald/generations/${toString g.n}
      cp ${bp.closureInfo { rootPaths = [ g.system ]; }}/store-paths root/nix/var/enewald/closures/${baseNameOf (toString g.system)}
      ver=$(cat ${g.system}/kernel/version)
      cmdline="root=PARTUUID=${rootPartUuid} enewald.gen=${toString g.n} enewald.system=${g.system} console=${consoleDev} rw"
      python3 ${ukiBuilder} \
        ${g.system}/kernel/linuxaa64.efi.stub \
        ${g.system}/etc/os-release \
        "$ver" \
        "$cmdline" \
        ${g.system}/kernel/Image \
        ${g.system}/kernel/initrd \
        ukis/linux-gen-${toString g.n}.efi
      sha=$(sha256sum ukis/linux-gen-${toString g.n}.efi | cut -d' ' -f1)
      gen_manifest=$(printf '%s' "$gen_manifest" | jq \
        --argjson n ${toString g.n} \
        --arg sys "${g.system}" \
        --arg uki "EFI/enewald/linux-gen-${toString g.n}.efi" \
        --arg sha "$sha" \
        '. + [{n: $n, system: $sys, uki: $uki, sha256: $sha}]')
      state_gens=$(printf '%s' "$state_gens" | jq \
        --arg k "${toString g.n}" \
        --arg sys "${g.system}" \
        --arg uki "EFI/enewald/linux-gen-${toString g.n}.efi" \
        --arg sha "$sha" \
        '. + {($k): {system: $sys, uki: $uki, sha256: $sha, boot_num: null}}')
    '') generations}

    jq -n --argjson def ${toString defaultN} --argjson gens "$state_gens" \
      '{confirmed_generation: $def, recovery_generation: null, generations: $gens}' \
      > root/nix/var/enewald/boot-state.json

    cp ${defaultGen.system}/enewald-stage1 root/enewald-init
    chmod 555 root/enewald-init

    # Build ext4 root image (owned by root:root via fakeroot), 25% + 256 MiB headroom.
    root_mb=$(( $(du -sm root | cut -f1) * 5 / 4 + 256 ))
    fakeroot sh -c "chown -R 0:0 root && mkfs.ext4 -q -L ${rootLabel} -m 1 -d root root.ext4 ''${root_mb}M"

    # Build FAT32 ESP image reserving room for current, candidate, and recovery UKIs.
    esp_mb=${toString espSizeMiB}
    truncate -s ''${esp_mb}M esp.img
    mkfs.vfat -F 32 -n ${espLabel} esp.img >/dev/null
    mmd -i esp.img ::/EFI ::/EFI/BOOT ::/EFI/enewald
    for u in ukis/linux-gen-*.efi; do
      mcopy -i esp.img "$u" "::/EFI/enewald/$(basename "$u")"
    done
    mcopy -i esp.img "ukis/linux-gen-${toString defaultN}.efi" ::/${rescueEfi}
    ${lib.optionalString grubLoader ''
      mcopy -i esp.img ${grub}/${grub.file} ::/EFI/enewald/${grub.file}
      mcopy -i esp.img ${grub}/grub.cfg ::/EFI/enewald/grub.cfg
      mcopy -i esp.img ${grub}/${grub.file} ::/EFI/BOOT/BOOTAA64.EFI
    ''}

    # Assemble GPT disk image with deterministic ESP and root PARTUUIDs.
    esp_start=2048
    esp_sectors=$(( esp_mb * 2048 ))
    root_start=$(( esp_start + esp_sectors ))
    root_sectors=$(( root_mb * 2048 ))
    total_sectors=$(( root_start + root_sectors + 2048 ))
    mkdir -p $out/bin
    truncate -s $(( total_sectors * 512 )) $out/${diskName}
    sfdisk --quiet $out/${diskName} <<EOF
label: gpt
unit: sectors
start=$esp_start, size=$esp_sectors, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=${espPartUuid}, name="enewald-efi"
start=$root_start, size=$root_sectors, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=${rootPartUuid}, name="enewald-linux"
EOF
    dd if=esp.img of=$out/${diskName} bs=512 seek=$esp_start conv=notrunc status=none
    dd if=root.ext4 of=$out/${diskName} bs=512 seek=$root_start conv=notrunc status=none

    cp ${bp.writeScript "run-enewald-vm" runner} $out/bin/run-enewald-vm
    echo "${diskName}" > $out/disk-name
    cp ${closure}/store-paths $out/closure.txt
    closure_count=$(wc -l < ${closure}/store-paths | tr -d ' ')
    jq -n \
      --arg backend "linux" \
      --arg target "${hp.config}" \
      --arg system "${hp.parsed.cpu.name}-linux" \
      --arg arch "${hp.parsed.cpu.name}" \
      --arg os "linux" \
      --arg libc "${hp.libc}" \
      --arg init "${init}" \
      --arg name "${name}" \
      --arg hostname "${hostname}" \
      --arg disk "${diskName}" \
      --arg espPartUuid "${espPartUuid}" \
      --arg rootPartUuid "${rootPartUuid}" \
      --argjson espMiB ${toString espSizeMiB} \
      --argjson defaultGen ${toString defaultN} \
      --argjson generations "$gen_manifest" \
      --argjson closureCount "$closure_count" \
      '{
        version: 1,
        backend: $backend,
        target: $target,
        system: $system,
        arch: $arch,
        os: $os,
        libc: $libc,
        init: $init,
        name: $name,
        hostname: $hostname,
        disk: $disk,
        generation: $defaultGen,
        generations: $generations,
        closure: { count: $closureCount, file: "closure.txt" },
        bootArtifacts: {
          type: "uki",
          espPartUuid: $espPartUuid,
          rootPartUuid: $rootPartUuid,
          espMiB: $espMiB,
          fallbackEfi: "EFI/BOOT/BOOTAA64.EFI",
          rescueUki: "${rescueEfi}",
          defaultUki: ("EFI/enewald/linux-gen-" + ($defaultGen | tostring) + ".efi")
        } + ${if grubLoader then ''{ menu: "grub", grub: "EFI/enewald/${grub.file}", grubCfg: "EFI/enewald/grub.cfg" }'' else "{}"}
      }' > $out/manifest.json
  '';
in
diskImage
