# enewaldOS bootable ISO: FreeBSD kernel + OpenRC + the config's packages.
#
# Boot chain (like FreeBSD's release/arm64/mkisoimages.sh, without GRUB):
#   UEFI firmware
#   -> El Torito EFI image (FAT) with EFI/BOOT/BOOT<ARCH>.EFI = FreeBSD loader.efi
#   -> loader.efi reads /boot (lua, loader.conf, kernel) from the cd9660 root
#   -> kernel mounts the ISO as root (read-only, by its GEOM label)
#   -> /sbin/init (FreeBSD, static) -> /etc/rc -> openrc sysinit/boot/default
#   -> /etc/ttys: a console session on the serial line
#
# The root holds a /nix/store with the closure of everything below; /bin, /sbin,
# /usr/bin, /usr/sbin, /libexec and /usr/libexec are symlink farms into it. The
# binaries' interpreter and library paths already point into /nix/store.
#
# Called from bridge.nix (phase "image") with the host package set (`pkgs`, a
# FreeBSD host platform), the validated `image` table, the config's packages,
# and `resolvePkg`, which turns a package reference inside `image` (a jail's
# packages) into a derivation.
{ pkgs, lib, image, packages, enewaldPkgs ? { }, priority ? { }, resolvePkg ? (_: throw "enewald: no package references in this image")
, resolveLinuxPkg ? (_: _: throw "enewald: image.linux needs the bridge's Linux package set")
, grubNix ? null, stage1C ? ./freebsd-stage1.c }:
let
  hp = pkgs.stdenv.hostPlatform;
  bp = pkgs.buildPackages;
  fbsd = pkgs.freebsd;
  fbsdUserland = fbsd.overrideScope (_: _: builtins.intersectAttrs {
    libgeom = null;
    libjail = null;
    libcapsicum = null;
    libcasper = null;
    libxo = null;
  } enewaldPkgs);
  # Prefer the config's own `packages.<name>`, then the locked native `enewald.*`
  # recipe collection (`enewaldPkgs`), falling back to nixpkgs only if unpinned.
  sysPkg = n: fallback: packages.${n} or enewaldPkgs.${n} or fallback;

  name = image.name or "enewaldOS";
  hostname = image.hostname or "enewald";
  label = lib.toUpper (lib.replaceStrings [ "-" " " ] [ "_" "_" ] name);
  init = image.init or "openrc";
  # image.services: a list of OpenRC service names, or a table of
  # name = true (an OpenRC service) | { module options } | { command = ... }.
  servicesIn = image.services or [ ];
  # image.ntp = true | { servers = {...} }: the ntpd module (openntpd); an
  # ntpd entry in image.services wins
  ntp = image.ntp or false;
  ntpService = if ntp == true then { } else if builtins.isAttrs ntp then ntp else null;
  serviceMap = lib.optionalAttrs (ntpService != null) { ntpd = ntpService; }
    // (if builtins.isList servicesIn then lib.genAttrs servicesIn (_: true) else servicesIn);
  openrcServices = builtins.attrNames (lib.filterAttrs (_: v: v == true) serviceMap);
  autologin = image.autologin or true;
  serial = (image.console or "serial") == "serial";
  network = image.network or "none";
  dhcp = network == "dhcp";
  # a static IPv4 setup { addr, gateway, dns, iface } (validated in the prelude)
  staticNet = if builtins.isAttrs network then network else null;
  timezone = image.timezone or null;
  keymap = image.keymap or null;
  # image.locale (fi_FI.UTF-8): the default login class's lang and charset
  locale = image.locale or null;
  ssh = image.ssh or false;
  persist = image.persist or false;
  installer = image.installer or true;
  growRoot = image.grow_root or true;
  espSizeMiB = image.esp_size or 640;
  dataMount = image.data_mount or null;
  # image.config: the config's own tree (std.source(".") at the config root),
  # with the entry file and --set values the host added (main.rs:
  # `own_config`). The system carries it, enewald-config-sync keeps an
  # editable checkout of it at /var/db/enewald/config (/etc/enewald/config),
  # and `enewald switch` with no config rebuilds from that checkout.
  ownConfig = image.config or null;
  ownConfigSource =
    let root = /. + ownConfig.source.__path; in
    lib.fileset.toSource { inherit root; fileset = lib.fileset.unions (map (f: root + "/${f}") ownConfig.source.__files); };
  # The enewald.lock the host evaluated with, which may be above the tree
  # (a machine config in a subdirectory of a repo): it goes into the
  # checkout as enewald.lock, next to the entry. The host leaves a tracked
  # top-level enewald.lock out of the tree's files, so the machine's own
  # checkout gives the same store paths.
  ownConfigLock = if ownConfig ? lock then builtins.toFile "enewald.lock" ownConfig.lock else null;
  dataLabel = "ENEWALD_DATA";
  authorizedKeys = image.authorized_keys or [ ];

  # --- accounts: declarative, like NixOS with mutableUsers = false -------------
  # Each user gets a login group of the same name and id; other groups named in
  # `groups` are created (wheel and operator exist already). Homes live on /var
  # (/home -> /var/home), so they persist with `persist`.
  # A Lua table that was empty crosses the bridge as [].
  attrsOr = v: if v == [ ] then { } else v;
  userList = us: lib.mapAttrsToList (n: u: u // { name = n; }) (attrsOr us);
  users = userList (image.users or { });
  hasUsers = users != [ ];
  rootPassword = image.root_password or "";
  shellOf = u: u.shell or "/bin/sh";
  homeOf = u: "/home/${u.name}";
  # passwd, master.passwd and group for a list of users and the system
  # accounts services need (the host's and each jail's).
  accountsFor = { users, serviceUsers, rootPassword ? "" }:
    let
      fixedGroups = { wheel = 0; operator = 5; };
      extraGroupNames = lib.subtractLists (builtins.attrNames fixedGroups ++ map (u: u.name) users)
        (lib.unique (lib.sort lib.lessThan (lib.concatMap (u: u.groups or [ ]) users)));
      extraGroups = lib.listToAttrs (lib.imap0 (i: g: { name = g; value = 2000 + i; }) extraGroupNames);
      membersOf = g: map (u: u.name) (builtins.filter (u: builtins.elem g (u.groups or [ ])) users);
      passwdLine = u: "${u.name}:*:${toString u.uid}:${toString u.uid}:${u.description or ""}:${homeOf u}:${shellOf u}";
      masterLine = u: "${u.name}:${u.password or "*"}:${toString u.uid}:${toString u.uid}::0:0:${u.description or ""}:${homeOf u}:${shellOf u}";
      sys = n: systemUsers.${n};
    in {
      passwd = ''
        root:*:0:0:Charlie &:/root:/bin/sh
        sshd:*:22:22:Secure Shell Daemon:/var/empty:/usr/sbin/nologin
        nobody:*:65534:65534:Unprivileged user:/nonexistent:/usr/sbin/nologin
      '' + lib.concatMapStrings (n: "${n}:*:${toString (sys n).uid}:${toString (sys n).uid}:${(sys n).desc}:${(sys n).home or "/nonexistent"}:/usr/sbin/nologin\n") serviceUsers
        + lib.concatMapStrings (u: passwdLine u + "\n") users;
      # Root has no password unless image.root_password is set (FreeBSD's
      # default): only the console can use that, ssh refuses root passwords.
      master = ''
        root:${rootPassword}:0:0::0:0:Charlie &:/root:/bin/sh
        sshd:*:22:22::0:0:Secure Shell Daemon:/var/empty:/usr/sbin/nologin
        nobody:*:65534:65534::0:0:Unprivileged user:/nonexistent:/usr/sbin/nologin
      '' + lib.concatMapStrings (n: "${n}:*:${toString (sys n).uid}:${toString (sys n).uid}::0:0:${(sys n).desc}:${(sys n).home or "/nonexistent"}:/usr/sbin/nologin\n") serviceUsers
        + lib.concatMapStrings (u: masterLine u + "\n") users;
      group = lib.concatStrings (
        [ "wheel:*:0:${lib.concatStringsSep "," ([ "root" ] ++ membersOf "wheel")}\n"
          "operator:*:5:${lib.concatStringsSep "," ([ "root" ] ++ membersOf "operator")}\n" ]
        ++ map (u: "${u.name}:*:${toString u.uid}:\n") users
        ++ lib.mapAttrsToList (g: gid: "${g}:*:${toString gid}:${lib.concatStringsSep "," (membersOf g)}\n") extraGroups) + ''
        sshd:*:22:
        nobody:*:65534:
      '' + lib.concatMapStrings (n: "${n}:*:${toString (sys n).uid}:\n") serviceUsers;
      shells = lib.concatMapStrings (sh: sh + "\n") (lib.unique ([ "/bin/sh" "/bin/csh" "/bin/tcsh" ] ++ map shellOf users));
    };
  # Homes on /var (/home -> /var/home), made on first start from /etc/skel.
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
  pam = enewaldPkgs.libpam or fbsd.libpam;
  hostAccounts = accountsFor { inherit users serviceUsers rootPassword; };

  # --- declarative services ------------------------------------------------------
  # Each becomes an OpenRC service in the default runlevel, run by
  # supervise-daemon (restarted if it dies), with its config files under /etc.
  # A switch restarts the services whose script or files changed.
  systemUsers = {
    www = { uid = 80; desc = "World Wide Web Owner"; };
    # openntpd chroots its privsep child into ntp's home
    ntp = { uid = 123; desc = "NTP Daemon"; home = "/var/empty"; };
  };
  # openntpd: nixpkgs' builds for FreeBSD once configure knows libc has
  # __progname (cross, it can't run the check and defines its own).
  openntpdPkg = enewaldPkgs.openntpd or (pkgs.openntpd.overrideAttrs (o: { env = (o.env or { }) // { ac_cv_libc_defines___progname = "yes"; }; }));
  # a std.path from the config tree (crosses the bridge as { __path })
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
    	use logger
    }
  '';
  # Declarative services (image.services, or a jail's services) -> per
  # service { users, pkgs, files, script }. `at` names the table in errors;
  # `pkgFor name default` picks the config's package; in a jail there is no
  # localmount or net to need (the host has set both up).
  mkServiceDefs = { serviceMap, at, users, pkgFor, inJail ? false, linuxOk ? image ? linux }:
  let
  knownUsers = [ "root" "nobody" ] ++ builtins.attrNames systemUsers ++ map (u: u.name) users;
  checkUser = n: u:
    if builtins.elem u knownUsers then u
    else throw "enewald: ${at}.${n}.user: no user '${u}' (have: ${lib.concatStringsSep ", " knownUsers})";
  serviceModules = {
    # lighttpd = { port = 80, root = "/var/www" | content = std.path("site"), listing = false }
    lighttpd = n: c:
      let
        pkg = pkgFor "lighttpd" (enewaldPkgs.lighttpd or pkgs.lighttpd);
        content = if c ? content then storePath at n c.content else null;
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
          need = if inJail then [ ] else [ "localmount" "net" ];
          pre = ''
            	checkpath -d -o www:www /var/log/lighttpd
            ${lib.optionalString (content == null) ''
              	if [ ! -e ${root} ]; then
              		mkdir -p ${root}
              		echo "<h1>${name}</h1><p>lighttpd on enewaldOS: put your site in ${root}</p>" > ${root}/index.html
              	fi
            ''}
            	${pkg}/sbin/lighttpd -tt -f /etc/lighttpd/lighttpd.conf
          '';
        };
      };
    # ntpd = { servers = { "pool.ntp.org" } }: openntpd (image.ntp)
    ntpd = n: c:
      let pkg = pkgFor "openntpd" openntpdPkg; in {
        users = [ "ntp" ];
        pkgs = [ pkg ];
        files."ntpd.conf" = lib.concatMapStrings (s: "servers ${s}\n") (c.servers or [ "pool.ntp.org" ]);
        script = supervised {
          inherit (c) name;
          description = "NTP daemon (openntpd)";
          command = "${pkg}/sbin/ntpd";
          # -d: in the foreground (supervise-daemon). A clock that is far
          # off is set at once at startup (openntpd 6 does that by itself).
          args = [ "-d" "-f" "/etc/ntpd.conf" ];
          need = if inJail then [ ] else [ "localmount" "net" ];
          pre = ''
            	checkpath -d -m 0555 -o root:wheel /var/empty
            	checkpath -d /var/db
            	${pkg}/sbin/ntpd -n -f /etc/ntpd.conf
          '';
        };
      };
    # any program: name = { command = "/bin/prog", args = {...}, user = "nobody" }
    # A command under /linux/ (image.linux's programs) needs the linux service.
    daemon = n: c:
      let isLinux = lib.hasPrefix "/linux/" c.command; in
      if isLinux && !linuxOk then throw "enewald: ${at}.${n}.command ${c.command}: a Linux program, but ${if inJail then "the jail" else "the image"} has no linux = { packages = ... }"
      else {
      users = [ ];
      pkgs = [ ];
      files = { };
      script = supervised ({
        inherit (c) name;
        description = c.description or "${n} (enewald daemon)";
        command = c.command;
        args = c.args or [ ];
        user = checkUser n (c.user or "nobody");
        need = lib.optional (!inJail) "localmount" ++ lib.optional (isLinux && !inJail) "linux";
        env = attrsOr (c.env or { });
      });
    };
  };
  in lib.mapAttrs (n: c:
    let c' = c // { name = n; }; in
    if serviceModules ? ${n} && n != "daemon" then serviceModules.${n} n c'
    else if c ? command then serviceModules.daemon n c'
    else throw "enewald: ${at}.${n}: not a module (${lib.concatStringsSep ", " (lib.remove "daemon" (builtins.attrNames serviceModules))}) and no `command`")
    (lib.filterAttrs (_: v: builtins.isAttrs v) serviceMap);
  serviceMapOf = v: if builtins.isList v then lib.genAttrs v (_: true) else v;
  openrcServicesOf = m: builtins.attrNames (lib.filterAttrs (_: v: v == true) m);
  serviceDefs = mkServiceDefs {
    inherit serviceMap users;
    at = "image.services";
    pkgFor = n: d: sysPkg n d;
  };
  serviceUsers = lib.unique (lib.concatMap (d: d.users) (builtins.attrValues serviceDefs));
  servicePkgs = lib.concatMap (d: d.pkgs) (builtins.attrValues serviceDefs);
  # changes that need a restart on switch: the script and the service's files
  # (Without context: CppNix ignores it here, Snix refuses it. Same hash.)
  serviceHash = d: builtins.hashString "sha256"
    (builtins.unsafeDiscardStringContext (d.script + builtins.toJSON d.files));

  # --- privileges, passwords, switching ------------------------------------------
  # doas: native `enewald.doas` recipe (falls back to nixpkgs' OpenDoas built
  # against FreeBSD's OpenPAM without Linux-only timestamp support). Installed
  # setuid at boot, like su.
  doas = sysPkg "doas" ((pkgs.doas.override { inherit pam; libxcrypt = null; withTimestamp = false; })
    .overrideAttrs (old: { meta = (old.meta or { }) // { platforms = lib.platforms.unix; }; }));
  # crypt(3) for enewald-passwd: neither pw(8) nor openssl(1) is in the image.
  cryptTool = pkgs.stdenv.mkDerivation {
    name = "enewald-crypt";
    dontUnpack = true;
    buildInputs = [ (enewaldPkgs.libcrypt or fbsd.libcrypt) ];
    src = pkgs.writeText "enewald-crypt.c" ''
      /* enewald-crypt hash         : a password on stdin -> its SHA-512 crypt(3) hash
         enewald-crypt check <user> : a password on stdin; exit 0 if it is <user>'s */
      #include <pwd.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <unistd.h>
      static const char abc[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
      int main(int argc, char **argv) {
        char pw[1024];
        if (!fgets(pw, sizeof pw, stdin)) return 2;
        pw[strcspn(pw, "\n")] = 0;
        if (argc == 2 && strcmp(argv[1], "hash") == 0) {
          unsigned char r[16];
          char salt[24] = "$6$";
          arc4random_buf(r, sizeof r);
          for (int i = 0; i < 16; i++) salt[3 + i] = abc[r[i] % 64];
          salt[19] = '$';
          salt[20] = 0;
          const char *h = crypt(pw, salt);
          if (!h || h[0] != '$') return 1;
          puts(h);
          return 0;
        }
        if (argc == 3 && strcmp(argv[1], "check") == 0) {
          struct passwd *p = getpwnam(argv[2]);
          if (!p) return 1;
          if (p->pw_passwd[0] == 0) return pw[0] == 0 ? 0 : 1;
          const char *h = crypt(pw, p->pw_passwd);
          return h && strcmp(h, p->pw_passwd) == 0 ? 0 : 1;
        }
        fprintf(stderr, "usage: enewald-crypt hash | check <user>\n");
        return 2;
      }
    '';
    buildPhase = "$CC -O2 -Wall -o enewald-crypt $src -lcrypt";
    installPhase = "mkdir -p $out/bin && cp enewald-crypt $out/bin/";
  };
  # image.switch_users: who may `enewald switch` this machine over ssh (doas,
  # no password: they can install any system, so they are effectively root).
  switchUsers = map (u: if builtins.elem u (map (x: x.name) users) then u
    else throw "enewald: image.switch_users: no user '${u}' in image.users") (image.switch_users or [ ]);
  doasConf = ''
    # enewaldOS doas rules (generated). wheel may run anything, with its password.
    permit :wheel
    permit nopass root
  '' + lib.concatMapStrings (u: "permit nopass ${u.name} as root cmd /bin/enewald-passwd\n") users
    + lib.concatMapStrings (u: "permit nopass ${u} as root cmd /bin/enewald-receive\n") switchUsers
    # `doas enewald switch` on the machine itself (they may install any
    # system over ssh already, so this gives them nothing more)
    # (doas matches the command as typed: both spellings)
    + lib.concatMapStrings (u: "permit nopass ${u} as root cmd /bin/enewald\npermit nopass ${u} as root cmd enewald\n") switchUsers
    + lib.concatMapStrings (r: r + "\n") (image.doas_rules or [ ]);
  pamMod = m: "${pam}/lib/${m}";
  efiArch = { aarch64 = "AA64"; x86_64 = "X64"; riscv64 = "RISCV64"; }.${hp.parsed.cpu.name}
    or (throw "enewald: no UEFI boot file name for ${hp.parsed.cpu.name}");
  # image.bootloader = "grub": GRUB owns the ESP's fallback path and
  # chainloads the FreeBSD loader from its vendor path (grub.nix). The
  # system carries GRUB (boot/grub.efi, boot/grub.cfg) so enewald-install
  # can put it on the disk. The ISO's own El Torito boot is unchanged.
  grubLoader = (image.bootloader or "uefi") == "grub";
  grub = if !grubLoader then null
    else if grubNix == null then throw "enewald: image.bootloader = \"grub\" needs the bridge's grub.nix"
    else import grubNix { inherit bp lib; cpu = hp.parsed.cpu.name; own = "freebsd"; };
  isoName = "${name}-${hp.parsed.cpu.name}.iso";

  # GENERIC already has everything a QEMU virt guest needs (virtio, cd9660,
  # tmpfs). Building all ~800 modules is slow, and some don't link when cross
  # compiled for aarch64 (ath_hal_ar5212: undefined ar5111RfAttach).
  #
  # riscv64 GENERIC has no virtio-scsi or SCSI CD driver, which the ISO is
  # attached through; add them there only (other arches keep nixpkgs' kernel).
  #
  # Service jails and Linux build jails use nullfs for store mounts.
  # GENERIC only supplies it as a module. (VIMAGE, RACCT and RCTL are in GENERIC.)
  kernelExtra = ({ riscv64 = "device virtio_scsi\ndevice cd\n"; }.${hp.parsed.cpu.name} or "")
    + lib.optionalString (hasJails || hasLinux) "options NULLFS\n"
    # vnet jails: an epair per jail, on a bridge (GENERIC has only VIMAGE)
    + lib.optionalString hasVnet "device epair\ndevice if_bridge\n"
    # a firewall on a vnet jail: pf on the host, on the jail's bridge port
    + lib.optionalString hasJailFirewall "device pf\n"
    # opt-in shared data mount (ext2/ext4 with matching POSIX UID/GID semantics)
    + lib.optionalString (dataMount != null) "options EXT2FS\n"
    # linux64.ko doesn't link with CTF: after ctfconvert, the Linux-hosted lld
    # 21.1.8 leaves 8 section symbols of the `ld -r` output (.rodata,
    # set_sdt_*, ...) undefined; the same lld built for darwin doesn't.
    + lib.optionalString hasLinux "nomakeoptions WITH_CTF\n";
  #
  # The Linuxulator exists only as modules (COMPAT_LINUX is not a kernel option
  # since FreeBSD 14), and only on aarch64 and amd64. With image.linux the
  # kernel builds just those modules, so other kernels keep their hashes.
  # Directories under sys/modules, and the files to load in order: linux64
  # needs mqueuefs (POSIX message queues), which arm64 GENERIC doesn't have.
  linuxModuleDirs = [ "linux_common" "mqueue" "linux64" "linprocfs" "linsysfs" "fdescfs" ];
  linuxModules = [ "linux_common" "mqueuefs" "linux64" "linprocfs" "linsysfs" "fdescfs" ];
  kernelSpec = if builtins.isAttrs (image.kernel or null) then image.kernel else { };
  baseConfig = kernelSpec.base or "GENERIC";
  userKernelExtra = kernelSpec.extra_config or "";
  extraConfig = kernelExtra + lib.optionalString (userKernelExtra != "") ("\n" + userKernelExtra + "\n");
  kernel =
    if !(enewaldPkgs ? kernel) then legacyKernel
    else if baseConfig == "GENERIC" && extraConfig == "" && !hasLinux then enewaldPkgs.kernel
    else enewaldPkgs.kernel.overrideAttrs (old: {
      env = old.env // {
        FREEBSD_KERNEL_CONFIG = baseConfig;
        FREEBSD_KERNEL_EXTRA = extraConfig;
        FREEBSD_KERNEL_MODULES = lib.optionalString hasLinux (lib.concatStringsSep " " linuxModuleDirs);
      };
    });
  # Older recipe pins and configurations without the enewald repository.
  legacyKernel = (if baseConfig == "GENERIC" && extraConfig == "" then fbsd.sys else fbsd.sys.override {
    inherit baseConfig;
    extraConfig = if extraConfig == "" then null else extraConfig;
  })
    .overrideAttrs (old: if hasLinux then {
      MODULES_OVERRIDE = lib.concatStringsSep " " linuxModuleDirs;
      # FreeBSD's ELF note parser skips a note that ends exactly at the end of
      # its PT_NOTE (`>=` where `>` is meant). nixpkgs' Linux binaries have a
      # PT_NOTE with only the GNU ABI tag, so the kernel never sees it and
      # refuses them ("ELF binary type 0 not known"). Upstream candidate.
      postPatch = (old.postPatch or "") + ''
        f=sys/kern/imgact_elf.c
        grep -q 'note->n_descsz >= (const char \*)note_end' $f
        sed -i 's|note->n_descsz >= (const char \*)note_end|note->n_descsz > (const char *)note_end|' $f
      '';
    } else { NO_MODULES = "yes"; });

  # --- image.linux: Linux programs under the Linuxulator ------------------------
  # Plain <cpu>-linux nixpkgs packages. Their interpreter and libraries are
  # absolute /nix/store paths, and the Linuxulator falls back from
  # /compat/linux/<path> to <path>, so they need no Linux root: they share
  # the store with the FreeBSD userland. Linked under the system's linux/bin.
  # The host's kernel and `linux` service serve the image's Linux programs and
  # every Linux jail's.
  hasLinux = image ? linux || lib.any (j: j ? linux) (builtins.attrValues jailsIn);
  # image.linux or a jail's linux: package references -> plain <cpu>-linux nixpkgs
  linuxPkgsOf = at: l:
    let ps = l.packages or [ ]; cpu = hp.parsed.cpu.name; in
    if !(builtins.elem cpu [ "aarch64" "x86_64" ]) then
      throw "enewald: ${at}: FreeBSD has no Linuxulator on ${cpu} (only aarch64 and x86_64)"
    else map (v: if builtins.isAttrs v && v ? __pkg then resolveLinuxPkg cpu v.__pkg
                 else throw "enewald: ${at}.packages: expected package references")
      (if builtins.isList ps then ps else builtins.attrValues ps);
  linuxPkgs = if image ? linux then linuxPkgsOf "image.linux" image.linux else [ ];
  staticBusybox = resolveLinuxPkg hp.parsed.cpu.name { path = [ "pkgsStatic" "busybox" ]; ops = [ ]; };
  # Static musl binaries may have neither a GNU ABI note nor an interpreter
  # path. Set ELF EI_OSABI to Linux so the kernel selects the Linuxulator.
  sandboxShell = bp.runCommand "enewald-linux-sandbox-shell" { } ''
    mkdir -p "$out/bin"
    install -m 755 ${staticBusybox}/bin/busybox "$out/bin/busybox"
    printf '\003' | dd of="$out/bin/busybox" bs=1 seek=7 conv=notrunc status=none
  '';
  # a system's linux/bin: its Linux programs, apart from FreeBSD's /bin
  linuxFarmOf = ps: ''
    mkdir -p $out/linux/bin
    for p in ${lib.concatMapStringsSep " " toString ps}; do
      for f in "$p"/bin/*; do [ -e "$f" ] && ln -sfn "$f" $out/linux/bin/; done
    done'';
  # (spliced in without a line of their own: images without Linux keep their hashes)
  # (also /linux -> the booted system's Linux programs: /linux/bin/...)
  linuxDirs = lib.optionalString hasLinux (" root/compat/linux/proc root/compat/linux/sys root/compat/linux/dev"
    + "\n  ln -s /system/current/linux root/linux");
  linuxFarm = lib.optionalString hasLinux ("\n# image.linux: Linux programs, apart from FreeBSD's /bin\n"
    + linuxFarmOf linuxPkgs);
  linuxServices = lib.optionalAttrs hasLinux {
    linux = {
      files = { };
      script = ''
        #!/sbin/openrc-run
        description="Linux binary compatibility (Linuxulator)"
        depend() { need localmount; }
        load_jail_devfs_rules() {
        ${jailDevfsRules}
        }
        start() {
          load_jail_devfs_rules || return 1
        	ebegin "Loading the Linuxulator"
        	# the booted generation's modules (built with its kernel)
        	for m in ${lib.concatStringsSep " " linuxModules}; do
        		kldload -n /system/current/kernel/$m.ko || { eend 1 "kldload $m failed"; return 1; }
        	done
        	# the Linuxulator logs every syscall and ioctl it lacks to the console
        	sysctl -q compat.linux.debug=${toString ((image.linux or { }).debug or 0)} >/dev/null
        	e=/compat/linux
        	mkdir -p $e/proc $e/sys $e/dev 2>/dev/null
        	mount -t linprocfs linprocfs $e/proc &&
        	mount -t linsysfs linsysfs $e/sys &&
        	mount -t devfs devfs $e/dev &&
        	mount -o linrdlnk -t fdescfs fdescfs $e/dev/fd
        	eend $? "mounting the Linux /proc, /sys and /dev failed"
        	{ mkdir -p $e/dev/shm && mount -o mode=1777 -t tmpfs tmpfs $e/dev/shm; } 2>/dev/null ||
        		ewarn "no /dev/shm for Linux programs"
        }
        stop() {
        	e=/compat/linux
        	for d in dev/shm dev/fd dev sys proc; do umount $e/$d 2>/dev/null; done
        	return 0
        }
      '';
    };
  };
  # QEMU machine, UEFI firmware (from qemu's share/qemu) and accelerators.
  vm = {
    aarch64 = { qemu = "aarch64"; machine = "virt"; code = "edk2-aarch64-code.fd"; vars = null; cpu = "max";
                native = { "Darwin-arm64" = "hvf"; "Linux-aarch64" = "kvm"; }; };
    # acpi=off: edk2 then publishes the device tree, which FreeBSD/riscv needs
    riscv64 = { qemu = "riscv64"; machine = "virt,acpi=off"; code = "edk2-riscv-code.fd"; vars = "edk2-riscv-vars.fd"; cpu = "rv64";
                native = { "Linux-riscv64" = "kvm"; }; };
    x86_64 = { qemu = "x86_64"; machine = "q35"; code = "edk2-x86_64-code.fd"; vars = "edk2-i386-vars.fd"; cpu = "max";
               native = { "Darwin-x86_64" = "hvf"; "Linux-x86_64" = "kvm"; }; };
  }.${hp.parsed.cpu.name} or (throw "enewald: no QEMU setup for ${hp.parsed.cpu.name}");
  # The loader's serial console: amd64 needs comconsole (0x3f8) alongside efi.
  # On arm64/riscv64 UEFI ConOut already routes to the serial port on QEMU and
  # headless systems, while eficom fails to initialize under EDK2 (and
  # drawer.lua re-triggers the error while drawing the menu). boot_serial and
  # boot_multicons still instruct the kernel to use the UART.
  # riscv: with several consoles the kernel writes everything twice (UART and
  # SBI console both reach QEMU's stdio).
  loaderConsole = if hp.isx86 then "efi,comconsole" else "efi";
  multicons = !hp.isRiscV;
  # nixpkgs' stand-efi is only exercised on x86; arm64 loaders also link the
  # flattened-device-tree library (stand/fdt/libfdt.a), so build it first.
  loader = enewaldPkgs.stand_efi or (fbsd.stand-efi.overrideAttrs (old: {
    # (src.libnames.mk insists that lib/libfdt exists, which the filtered source
    # leaves out; stand/fdt builds its own libfdt.a.)
    #
    # nixpkgs' label patch stores EFI_STATUS in an int in efipart_get_volname,
    # so EFI_ERROR(0x8000000000000003) is false and the loader dereferences a
    # NULL EFI_PARTITION_INFO for every whole-disk/CD handle. aarch64 edk2 leaves
    # page 0 unmapped, so the loader faults right after "Consoles: EFI console".
    preBuild = ''
      sed -i '/EFI_PARTITION_INFO \*partinfo;/{n;s/int status;/EFI_STATUS status;/}' \
        $BSDSRCDIR/stand/efi/libefi/efipart.c
      grep -A1 'EFI_PARTITION_INFO \*partinfo;' $BSDSRCDIR/stand/efi/libefi/efipart.c | grep -q 'EFI_STATUS status;'
    '' + old.preBuild + lib.optionalString (hp.isAarch64 || hp.isRiscV) ''
      mkdir -p $BSDSRCDIR/lib/libfdt
      make -C $BSDSRCDIR/stand/fdt $makeFlags
    '';
  }));
  deploymentInit = pkgs.stdenv.mkDerivation {
    name = "enewald-freebsd-deployment-init";
    dontUnpack = true;
    buildPhase = ''
      $CC -static -Wall -Wextra -o enewald-boot-init ${stage1C}
    '';
    installPhase = ''
      install -Dm555 enewald-boot-init "$out/bin/enewald-boot-init"
    '';
  };
  # FreeBSD links init statically (NO_SHARED) and nixpkgs marks it broken unless
  # the whole package set is static, but pkgsStatic's rtld-elf fails to link on
  # aarch64 (undefined _DYNAMIC). A dynamic init works here: the kernel mounts
  # the root (with /nix/store) before it starts init.
  initPkg = fbsd.init.overrideAttrs (old: {
    makeFlags = (old.makeFlags or [ ]) ++ [ "NO_SHARED=no" ];
    meta = (old.meta or { }) // { broken = false; };
  });
  openrc = sysPkg "openrc" (throw "enewald: image.init = \"openrc\" needs OpenRC: pin a recipe collection with enewald.openrc (enewald lock --recipes) or list `openrc` in packages");
  binPkg = sysPkg "bin" fbsd.bin;
  ifconfigPkg = sysPkg "ifconfig" fbsd.ifconfig;
  loginPkg = sysPkg "login" fbsd.login;
  gettyPkg = fbsd.getty.override { login = loginPkg; };
  pwdMkdbPkg = sysPkg "pwd_mkdb" fbsd.pwd_mkdb;
  fsckFfsPkg = sysPkg "fsck_ffs" fbsd.fsck_ffs;
  # The base userland every image needs, in addition to the config's packages.
  basePkgs = builtins.filter (p: p != null) (map (n: fbsdUserland.${n} or null)
    [ "reboot" "kldload" "kldstat" "mdconfig" "route" "sed" "logger" "id" ]
    ++ [ binPkg gettyPkg ifconfigPkg pwdMkdbPkg (sysPkg "mount" fbsd.mount) (sysPkg "umount" fbsd.umount)
         (sysPkg "dmesg" (fbsd.dmesg or null)) (sysPkg "newfs" (fbsd.newfs or null))
         (sysPkg "sysctl" (fbsd.sysctl or null)) (sysPkg "syslogd" (fbsd.syslogd or null))
         (sysPkg "less" pkgs.less) ]);
  # The config's own packages win, then native `enewald.*`, then nixpkgs'.
  sshPkg = sysPkg "openssh" pkgs.openssh;
  dhcpPkg = sysPkg "dhcpcd" pkgs.dhcpcd;
  coreutilsPkg = sysPkg "coreutils" pkgs.coreutils;
  grepPkg = sysPkg "gnugrep" pkgs.gnugrep;
  libarchivePkg = sysPkg "libarchive" pkgs.libarchive;
  # dhcpcd hooks need sed (in basePkgs).
  networkPkgs = lib.optionals dhcp [ dhcpPkg ] ++ lib.optionals ssh [ sshPkg ]
    # the data disk: newfs/fsck for UFS, tr/wc to check that a disk is blank
    ++ lib.optionals persist [ fsckFfsPkg coreutilsPkg ];
  # OpenRC's scripts need grep and fsck (the localmount dependency chain).
  openrcDeps = [ openrc grepPkg (sysPkg "fsck" fbsd.fsck) mountCd9660 ];
  # Not packaged in nixpkgs; same recipe shape as freebsd.mount_msdosfs. OpenRC's
  # localmount/root services run `mount` on the cd9660 root.
  # chown(8) isn't packaged in nixpkgs either (whoami and groups come with id).
  # (Its Makefile links chgrp at the absolute /usr/bin/chgrp.)
  chown = (fbsd.mkDerivation { path = "usr.sbin/chown"; MK_TESTS = "no"; }).overrideAttrs (old: {
    makeFlags = (old.makeFlags or [ ]) ++ [ "LINKS=" ];
    postInstall = (old.postInstall or "") + "ln -s chown $out/bin/chgrp\n";
  });
  mountCd9660 = sysPkg "mount_cd9660" (fbsd.mkDerivation {
    path = "sbin/mount_cd9660";
    extraPaths = [ "sbin/mount" ];
    buildInputs = [ (enewaldPkgs.libkiconv or fbsd.libkiconv) (enewaldPkgs.libutil or fbsd.libutil) ];
  });
  # login(1) with PAM (pam_unix against the generated master.passwd), su(1)
  # for wheel (installed setuid at boot: the store can't hold setuid files).
  suPkg = sysPkg "su" fbsd.su;
  accountPkgs = [ loginPkg suPkg pam chown doas cryptTool ];
  # enewald-install (partitioning, UFS and FAT, copying the store) and
  # enewald switch (store paths arrive as a tar stream): in every system.
  # chroot: enewald-activate --root (enewald-install with a config);
  # swapon: the swap partition enewald-install --swap makes.
  installPkgs = [
    (sysPkg "geom" fbsd.geom) (sysPkg "newfs_msdos" fbsd.newfs_msdos) (sysPkg "mount_msdosfs" fbsd.mount_msdosfs)
    fsckFfsPkg (sysPkg "growfs" fbsd.growfs) libarchivePkg chrootPkg (sysPkg "swapon" fbsd.swapon)
  ];
  chrootPkg = sysPkg "chroot" (fbsd.mkDerivation { path = "usr.sbin/chroot"; MK_TESTS = "no"; });
  # image.keymap: kbdcontrol (not in nixpkgs) and vt(4)'s keymaps, only in
  # systems that set one.
  kbdcontrolPkg = (fbsd.mkDerivation { path = "usr.sbin/kbdcontrol"; MK_TESTS = "no"; })
    .overrideAttrs (old: { nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ bp.flex ]; });
  vtKeymaps = bp.runCommand "vt-keymaps" { } "cp -r ${fbsd.source}/share/vt/keymaps $out";
  # The few files systems take from FreeBSD's source tree. The tree is 1.5 GB:
  # a system's build must not need it (an installer that builds a system from
  # its answers would fetch it all). Systems link to this (/etc/protocols,
  # /etc/pf.os), so it is in their closures: published with them, and on ISOs.
  fbsdFiles = bp.runCommand "freebsd-base-files" { } ''
    mkdir -p $out
    cp ${fbsd.source}/lib/libc/net/protocols ${fbsd.source}/sbin/pfctl/pf.os \
      ${fbsd.source}/libexec/getty/gettytab ${fbsd.source}/usr.bin/login/login.conf \
      ${fbsd.source}/share/termcap/termcap $out/
  '';
  keymapFile = "${vtKeymaps}/${keymap}.kbd";
  # image.timezone: /etc/localtime from tzdata (data only, no references)
  zoneFile = "${bp.tzdata}/share/zoneinfo/${timezone}";
  userland = lib.unique (basePkgs ++ accountPkgs ++ installPkgs ++ lib.attrValues packages ++ [ initPkg ] ++ networkPkgs ++ servicePkgs
    ++ lib.optional (keymap != null) kbdcontrolPkg
    ++ hostJailPkgs ++ lib.optionals hasLinux [ fbsd.kldload fbsd.devfs fbsdUserland.jls ]
    ++ lib.optionals (init == "openrc") openrcDeps);
  rootLabel = "ENEWALD_ROOT";

  # The termcap database (libedit in sh, vi, top, ...). FreeBSD's ncurses looks
  # in /etc/termcap and /usr/share/misc/termcap(.db); cap_mkdb runs on the build
  # host and writes the target's byte order.
  termcap = bp.runCommand "termcap-${hp.parsed.cpu.name}" { nativeBuildInputs = [ bp.freebsd.cap_mkdb ]; } ''
    mkdir -p $out
    cp ${fbsdFiles}/termcap $out/termcap
    cap_mkdb ${if hp.isLittleEndian then "-l" else "-b"} -f $out/termcap $out/termcap
  '';
  # Login classes (PATH, umask, limits) for login(1) and su(1), same treatment.
  loginConfFor = locale: bp.runCommand "login.conf-${hp.parsed.cpu.name}" { nativeBuildInputs = [ bp.freebsd.cap_mkdb ]; } (''
    mkdir -p $out
    cp ${fbsdFiles}/login.conf $out/login.conf
    chmod u+w $out/login.conf
  '' + lib.optionalString (locale != null) ''
    # image.locale: the default class's language and charset
    sed -i 's|^default:\\$|default:\\\n\t:charset=${lib.last (lib.splitString "." locale)}:\\\n\t:lang=${locale}:\\|' $out/login.conf
    grep -q ':lang=${locale}:' $out/login.conf || { echo "login.conf: no default class to set the locale in" >&2; exit 1; }
  '' + ''
    cap_mkdb ${if hp.isLittleEndian then "-l" else "-b"} -f $out/login.conf $out/login.conf
  '');
  loginConf = loginConfFor null;
  # image.locale's data (localedef'd; 26 MB): systems that set one, and the
  # installer (its list of locales)
  localeData = "${fbsd.locales}/share/locale";

  # FreeBSD base derivations all carry the release as their version.
  isBase = p: (p.version or null) == fbsd.bin.version;
  # Later links win: other packages first, FreeBSD base last, so a config
  # that adds GNU coreutils doesn't replace FreeBSD's id, dd, ls, ... (GNU id
  # misreports supplementary groups on FreeBSD 15).
  baseLast = ps: builtins.filter (p: !isBase p) ps ++ builtins.filter isBase ps;
  linkOrder = baseLast userland;
  # The system's farm (`farm2`, src/native/tree.rs): each package with the
  # key and priority that decide a file two packages provide (lower wins; a
  # tie fails the build). Config entries: their keys, `priority` or 100.
  # FreeBSD base: 50 (FreeBSD's id over GNU's). The image's own packages:
  # their names, 100. Entries that are the same package (enewald.hello and
  # enewald_bin.hello) share one: every key, the lowest priority given.
  # (an output path as an attribute name: only a lookup key, so without context)
  pathKey = p: builtins.unsafeDiscardStringContext (toString p);
  configKeys = builtins.foldl' (acc: n:
    let o = pathKey packages.${n}; in acc // { ${o} = (acc.${o} or [ ]) ++ [ n ]; }) { } (builtins.attrNames packages);
  farmEntry = p:
    let
      keys = configKeys.${pathKey p} or [ ];
      given = builtins.filter (x: x != null) (map (k: priority.${k} or null) keys);
    in {
      pkg = toString p;
      key = if keys != [ ] then lib.concatStringsSep "," keys else p.pname or p.name or (baseNameOf (toString p));
      priority = if given != [ ] then lib.foldl' lib.min (builtins.head given) given
        else if isBase p then 50 else 100;
    };
  # The FHS symlink farm of a system (the host's or a jail's) in $root.
  farm = ps: ''
    mkdir -p $root/bin $root/sbin $root/usr/bin $root/usr/sbin $root/usr/libexec $root/libexec \
      $root/etc $root/usr/share/misc
    link() { # dir-in-package target-dir...
      local pkg=$1 sub=$2; shift 2
      [ -d "$pkg/$sub" ] || return 0
      for f in "$pkg/$sub"/*; do
        [ -e "$f" ] || continue
        for d in "$@"; do ln -sfn "$f" "$root/$d/$(basename "$f")"; done
      done
    }
    for p in ${lib.concatMapStringsSep " " toString ps}; do
      # FreeBSD packages in nixpkgs install everything to bin/, while scripts
      # expect /usr/sbin/syslogd etc.: make every program reachable everywhere.
      link "$p" bin bin usr/bin sbin usr/sbin
      link "$p" sbin sbin usr/sbin bin usr/bin
      link "$p" libexec libexec usr/libexec
    done
  '';
  # Files under $root/etc (a name -> text table).
  # An entry is the file's text, or `{ file = "<path in a store path>"; }`, copied
  # at build time: reading it at evaluation time would be import-from-derivation,
  # which an evaluator without a builder (Snix) can't do.
  writeEtcIn = files: lib.concatStringsSep "\n" (lib.mapAttrsToList
    (f: text: ''
      mkdir -p "$(dirname $root/etc/${f})"
      ${if builtins.isAttrs text && text ? link then "ln -s ${text.link}"
        else "cp ${if builtins.isAttrs text then text.file
                   else bp.writeText "etc-${lib.replaceStrings [ "/" ] [ "-" ] f}" text}"} $root/etc/${f}
    '')
    files);
  # OpenRC's /etc (init.d, conf.d, runlevels) with `boot` services in the boot
  # runlevel, the named OpenRC services and declarative ones (with their files
  # and a hash for restarts on switch) in the default runlevel.
  openrcEtc = { boot, openrcServices, serviceDefs, at }: ''
    cp -r ${openrc}/etc/. $root/etc/
    chmod -R u+w $root/etc
    # Runlevels are ours: only what the config asks for (plus the minimum).
    rm -rf $root/etc/runlevels
    mkdir -p $root/etc/runlevels/sysinit $root/etc/runlevels/boot $root/etc/runlevels/default \
             $root/etc/runlevels/shutdown $root/etc/runlevels/nonetwork
    for svc in ${lib.escapeShellArgs boot}; do
      [ -e $root/etc/init.d/$svc ] && ln -s /etc/init.d/$svc $root/etc/runlevels/boot/$svc
    done
    for svc in ${lib.escapeShellArgs openrcServices}; do
      if [ ! -e $root/etc/init.d/$svc ]; then echo "enewald: ${at}: no OpenRC service '$svc'" >&2; exit 1; fi
      ln -s /etc/init.d/$svc $root/etc/runlevels/default/$svc
    done
    # declarative services: script, files, and a hash for restarts on switch
    mkdir -p $root/etc/enewald/services
    ${lib.concatStrings (lib.mapAttrsToList (n: d: ''
      if [ -e $root/etc/init.d/${n} ]; then echo "enewald: ${at}.${n}: OpenRC already has a service '${n}'" >&2; exit 1; fi
      cp ${bp.writeText "service-${n}" d.script} $root/etc/init.d/${n}
      chmod 555 $root/etc/init.d/${n}
      ${lib.optionalString (d.autostart or true) "ln -s /etc/init.d/${n} $root/etc/runlevels/default/${n}"}
      echo ${serviceHash d} > $root/etc/enewald/services/${n}
      ${writeEtcIn d.files}
    '') serviceDefs)}
  '';

  # builtin:enewald-tree-v1: a tree enewald writes itself (src/native/tree.rs)
  enewaldTree = name: ops: derivation {
    inherit name;
    system = "builtin";
    builder = "builtin:enewald-tree-v1";
    spec = builtins.toJSON { inherit ops; };
  };
  # writeEtcIn and openrcEtc as tree ops (the host's system)
  writeEtcOps = files: lib.mapAttrsToList (f: text:
    if builtins.isAttrs text && text ? link then { link = "etc/${f}"; to = text.link; }
    else if builtins.isAttrs text then { copy = "etc/${f}"; from = text.file; }
    else { file = "etc/${f}"; inherit text; }) files;
  openrcEtcOps = { boot, openrcServices, serviceDefs, at }:
    [ { copy = "etc"; from = "${openrc}/etc"; }
      # Runlevels are ours: only what the config asks for (plus the minimum).
      { remove = "etc/runlevels"; } ]
    ++ map (r: { dir = "etc/runlevels/${r}"; }) [ "sysinit" "boot" "default" "shutdown" "nonetwork" ]
    ++ map (svc: { link = "etc/runlevels/boot/${svc}"; to = "/etc/init.d/${svc}"; if_exists = "etc/init.d/${svc}"; }) boot
    ++ lib.concatMap (svc: [
      { require = "etc/init.d/${svc}"; msg = "${at}: no OpenRC service '${svc}'"; }
      { link = "etc/runlevels/default/${svc}"; to = "/etc/init.d/${svc}"; }
    ]) openrcServices
    # declarative services: script, files, and a hash for restarts on switch
    ++ [ { dir = "etc/enewald/services"; } ]
    ++ lib.concatLists (lib.mapAttrsToList (n: d:
      [ { absent = "etc/init.d/${n}"; msg = "${at}.${n}: OpenRC already has a service '${n}'"; }
        { file = "etc/init.d/${n}"; text = d.script; exec = true; } ]
      ++ lib.optional (d.autostart or true) { link = "etc/runlevels/default/${n}"; to = "/etc/init.d/${n}"; }
      ++ [ { file = "etc/enewald/services/${n}"; text = serviceHash d + "\n"; } ]
      ++ writeEtcOps d.files) serviceDefs);

  etc = {
    "rc" = ''
      #!/bin/sh
      # enewaldOS: FreeBSD init runs this once; hand over to OpenRC.
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      HOME=/; export HOME
      # Installed (enewald-install): the root is a UFS disk, writable, with
      # /var on it. Live: the root is a read-only ISO, and writable state lives
      # in memory, or on the data disk (/var, with /root -> /var/root) when the
      # image persists.
      mount -t tmpfs tmpfs /tmp
      if [ -e /enewald-installed ]; then
        fsck_ffs -p /dev/ufs/${rootLabel} || echo "enewald: fsck of the root failed"
        mount -u -o rw / && echo "enewald: installed system; the root is writable"
        # A disk image is smaller than its disk: fix the GPT backup header and
        # grow the root partition and filesystem to fill the disk unless
        # automatic growth is disabled (e.g. single-disk dual-boot layout).
        ${lib.optionalString growRoot ''
        if [ ! -e /enewald-no-grow ]; then
          set -- $(glabel status -s 2>/dev/null | grep "ufs/${rootLabel} ")
          if [ -n "''${3:-}" ]; then
            disk=''${3%p*}; idx=''${3##*p}
            gpart recover $disk >/dev/null 2>&1 || true
            if gpart resize -i $idx $disk >/dev/null 2>&1 && growfs -y /dev/ufs/${rootLabel} >/dev/null 2>&1; then
              echo "enewald: grew the root to fill $disk"
            fi
          fi
        fi
        ''}
        ${lib.optionalString (dataMount != null) ''
        mkdir -p ${lib.escapeShellArg dataMount.path}
        for dm in /dev/ext2fs/${dataMount.label} /dev/gpt/${dataMount.label}; do
          if [ -e "$dm" ]; then
            mount -t ext2fs -o rw "$dm" ${lib.escapeShellArg dataMount.path} && \
              echo "enewald: mounted shared data $dm on ${dataMount.path}" && break
          fi
        done
        ''}
        rm -f /var/run/*.pid /var/run/dhcpcd/pid 2>/dev/null
        # the swap partition enewald-install --swap made, if any
        if [ -e /dev/gpt/enewald-swap ] && swapon /dev/gpt/enewald-swap >/dev/null 2>&1; then
          echo "enewald: swap on /dev/gpt/enewald-swap"
        fi
      else
      ${if persist then ''
        data=/dev/ufs/${dataLabel}
        if [ ! -e $data ]; then
          for d in /dev/vtbd0 /dev/da0 /dev/ada0 /dev/nda0; do
            [ -e $d ] || continue
            # Only ever format a blank disk: the first MB was read in full and
            # is all zeros. (Portable dd syntax: /bin/dd may be GNU's when the
            # config adds coreutils. A failed read counts as not blank.)
            total=$(dd if=$d bs=65536 count=16 2>/dev/null | wc -c)
            nonzero=$(dd if=$d bs=65536 count=16 2>/dev/null | tr -d '\000' | wc -c)
            if [ "$total" -eq 1048576 ] && [ "$nonzero" -eq 0 ]; then
              echo "enewald: formatting blank disk $d as UFS (${dataLabel})"
              newfs -U -L ${dataLabel} $d >/dev/null
              i=0; while [ ! -e $data ] && [ $i -lt 20 ]; do sleep 0.1; i=$((i+1)); done
            else
              echo "enewald: $d is not blank and has no ${dataLabel} label; not touching it"
            fi
            break
          done
        fi
        # the disk may have grown since it was formatted
        [ -e $data ] && fsck_ffs -p $data >/dev/null && growfs -y $data >/dev/null 2>&1 &&
          echo "enewald: grew the data disk's filesystem to fit $data"
        if [ -e $data ] && fsck_ffs -p $data && mount -o rw $data /var; then
          echo "enewald: persistent /var on $data"
        else
          echo "enewald: no data disk; /var is in memory"
          mount -t tmpfs tmpfs /var
        fi
      '' else ''
        mount -t tmpfs tmpfs /var
      ''}
      fi
      mkdir -p /var/root && chmod 700 /var/root
      mkdir -p /var/run /var/log /var/tmp /var/db /var/cache/rc /var/empty /var/lib/dhcpcd
      if [ -e /enewald-installed ]; then cp /etc/fstab.installed /var/run/fstab; else cp /etc/fstab.live /var/run/fstab; fi
      chmod 1777 /tmp /var/tmp
      : > /var/log/messages   # syslogd only appends to existing files
      /etc/enewald-accounts
      hostname ${hostname}
      ${lib.optionalString (keymap != null) ''
        # image.keymap: for the screen console (vt); a serial console's
        # keyboard is the terminal's
        if [ -c /dev/ttyv0 ] && kbdcontrol -l ${keymapFile} < /dev/ttyv0 >/dev/null 2>&1; then
          echo "enewald: keymap ${keymap}"
        else
          echo "enewald: no screen console; keymap ${keymap} not loaded"
        fi
      ''}
      ${lib.optionalString (init == "openrc") ''
        if openrc sysinit && openrc boot && openrc default; then
          cp /system/generation /system/boot-complete
        fi
      ''}
      exit 0
    '';

    # Users, setuid wrappers, homes and the motd: at boot, and again when
    # enewald-activate switches a running system to another generation.
    "enewald-accounts" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      # The user database: pwd_mkdb renames its input, so build it from a copy
      # (/etc/{pwd,spwd}.db point here).
      mkdir -p /var/db/ssh && chmod 700 /var/db/ssh
      # Passwords changed at run time (enewald-passwd) override the declared
      # ones: /var/db/enewald/passwords has user:hash lines.
      umask 077
      cp /etc/master.passwd /var/db/master.passwd.new
      if [ -s /var/db/enewald/passwords ]; then
        while IFS=: read -r u h; do
          [ -n "$u" ] && [ -n "$h" ] || continue
          sed "s|^$u:[^:]*:|$u:$h:|" /var/db/master.passwd.new > /var/db/master.passwd.tmp
          mv /var/db/master.passwd.tmp /var/db/master.passwd.new
        done < /var/db/enewald/passwords
      fi
      umask 022
      pwd_mkdb -d /var/db /var/db/master.passwd.new
      [ "''${1:-}" = --passwords ] && exit 0
      # setuid programs: copied from the store onto /var at every boot
      rm -rf /var/run/wrappers && mkdir -p /var/run/wrappers
      cp ${suPkg}/bin/su /var/run/wrappers/su
      chown root:wheel /var/run/wrappers/su && chmod 4555 /var/run/wrappers/su
      cp ${doas}/bin/doas /var/run/wrappers/doas
      chown root:wheel /var/run/wrappers/doas && chmod 4555 /var/run/wrappers/doas
      # login(1) shows it (login.conf: welcome); with the running generation
      if [ -e /enewald-installed ]; then
        where="installed; enewald-generations lists them"
        disk="Installed on disk: the root is writable; /tmp is in memory."
      else
        where="of this image (choose at the loader menu: Kernel)"
        disk="${if persist then "The root is read-only; /var and /root are on the data disk if one is attached, /tmp is in memory." else "The root is read-only; /tmp, /var and /root are in memory."}"
        ${lib.optionalString installer ''
          if command -v enewald >/dev/null 2>&1; then
            disk="$disk
To install, run enewald install: it asks the installer's questions, writes this machine's config and installs it."
          else
            disk="$disk
List disks with sysctl kern.disks. To install, run enewald-install <disk> and confirm erasing that disk."
          fi
        ''}
      fi
      { cat /etc/motd; echo "$disk"; echo "generation $(cat /system/generation 2>/dev/null || echo ?) $where"; echo; } > /var/run/motd
      [ -e /var/root/.profile ] || cp /etc/skel/dot.profile /var/root/.profile
      [ -e /var/root/.shrc ] || cp /etc/skel/dot.shrc /var/root/.shrc
      chmod u+w /var/root/.profile /var/root/.shrc
      mkdir -p /var/home
      ${mkHomes users}
      ${lib.optionalString (ownConfig != null) ''
        /etc/enewald-config-sync "generation $(cat /system/generation 2>/dev/null || echo ?): $(cd /system/current && pwd -P)" || true
      ''}
    '';
    # Debugging aid: boot with image.loader_conf = 'init_path="/etc/debug-init"'
    # to get a shell on the console instead of init (no rc, no OpenRC).
    "debug-init" = ''
      #!/bin/sh
      exec </dev/console >/dev/console 2>&1
      echo "enewald debug-init: /bin/sh runs as pid $$"
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      exec /bin/sh -i
    '';
    "rc.shutdown" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      ${lib.optionalString (init == "openrc") "openrc shutdown"}
      exit 0
    '';
    "ttys" =
      let
        cmd = if autologin then ''"/usr/libexec/getty enewald"'' else ''"/usr/libexec/getty 3wire"'';
      in ''
        # name  getty                  type    status        comments
        console none                   unknown off           secure
        ${if serial then "ttyu0   ${cmd} vt100   onifconsole   secure" else ""}
        ttyv0   ${cmd} xterm   onifexists    secure
      '';
    # getty opens the line, makes it the controlling terminal (so job control
    # works) and, with `al` (autologin), execs `lo` instead of login(1): a root
    # shell without PAM or password (a live image).
    "enewald-console" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      HOME=/root; export HOME
      TERM=''${TERM:-vt100}; export TERM
      USER=root; export USER
      cat /var/run/motd
      PS1='root@${hostname}:\w # '; export PS1
      cd /root
      exec /bin/sh -i -o emacs
    '';
    "motd" = image.motd or ''

        ___  _ __    ___ __      __  __ _ | |  __| |  / _ \ / ___|
       / _ \| '_ \  / _ \\ \ /\ / / / _` || | / _` | | | | |\___ \
      |  __/| | | ||  __/ \ V  V / | (_| || || (_| | | |_| | ___) |
       \___||_| |_| \___|  \_/\_/   \__,_||_| \__,_|  \___/ |____/

      ${name} on FreeBSD ${kernel.version or ""} (${hp.config}), init: ${init}
      Built declaratively by enewald from a Lua config on top of nixpkgs.
    '';
    "os-release" = ''
      NAME="${name}"
      ID=enewald
      ID_LIKE=freebsd
      PRETTY_NAME="${name} (FreeBSD ${kernel.version or ""} kernel, ${init})"
      HOME_URL="https://github.com/"
    '';
    # /etc/fstab -> /var/run/fstab, which /etc/rc writes from one of these:
    # /etc is shared by the live image and the installed disk. The kernel
    # mounts the root (vfs.root.mountfrom); `ro` tells OpenRC's root service
    # not to try remounting the ISO read-write.
    "fstab.live" = ''
      # Device                 Mountpoint  FStype  Options  Dump  Pass
      /dev/iso9660/${label}  /           cd9660  ro       0     0
    '';
    "fstab.installed" = ''
      # Device                 Mountpoint  FStype  Options  Dump  Pass
      /dev/ufs/${rootLabel}    /           ufs     rw       1     0
    '';
    # syslogd resolves its port by name.
    # protocol names (getprotobyname: pfctl, netstat)
    "protocols" = { link = "${fbsdFiles}/protocols"; };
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
    "syslog.conf" = ''
      *.err;kern.warning;auth.notice    /dev/console
      *.notice;authpriv.none;kern.debug /var/log/messages
    '';
    "conf.d/syslogd" = ''
      # no network sockets: local logging only
      syslogd_args="-ss"
    '';
    "passwd" = hostAccounts.passwd;
    "master.passwd" = hostAccounts.master;
    "group" = hostAccounts.group;
    "doas.conf" = doasConf;
    "pam.d/doas" = ''
      auth      include   system
      account   include   system
      session   required  ${pamMod "pam_permit.so"}
    '';
    "shells" = hostAccounts.shells;
    # PAM (OpenPAM): modules by absolute store path. As FreeBSD's defaults,
    # minus lastlog/utmpx.
    "pam.d/system" = ''
      auth      required  ${pamMod "pam_unix.so"}  no_warn try_first_pass nullok
      account   required  ${pamMod "pam_login_access.so"}
      account   required  ${pamMod "pam_unix.so"}
      session   required  ${pamMod "pam_permit.so"}
      password  required  ${pamMod "pam_unix.so"}  no_warn try_first_pass
    '';
    "pam.d/login" = ''
      auth      sufficient  ${pamMod "pam_self.so"}  no_warn
      auth      include     system
      account   requisite   ${pamMod "pam_securetty.so"}
      account   required    ${pamMod "pam_nologin.so"}
      account   include     system
      session   include     system
      password  include     system
    '';
    # su: only members of wheel may become root.
    "pam.d/su" = ''
      auth      sufficient  ${pamMod "pam_rootok.so"}  no_warn
      auth      sufficient  ${pamMod "pam_self.so"}  no_warn
      auth      requisite   ${pamMod "pam_group.so"}  no_warn group=wheel root_only fail_safe ruser
      auth      include     system
      account   include     system
      session   required    ${pamMod "pam_permit.so"}
    '';
    "pam.d/other" = ''
      auth      include  system
      account   include  system
      session   include  system
      password  include  system
    '';
    "login.access" = "+:ALL:ALL\n";
    "skel/dot.profile" = ''
      # enewaldOS login shell profile
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      ENV=$HOME/.shrc; export ENV
      TERM=''${TERM:-vt100}; export TERM
      PAGER=less; export PAGER
      cd   # login(1) enters the physical home (/var/home/...); use $HOME
    '';
    "skel/dot.shrc" = ''
      # enewaldOS interactive sh settings
      set -o emacs
      if [ "$(id -u)" -eq 0 ]; then PS1="\u@\h:\w # "; else PS1="\u@\h:\w \$ "; fi
    '';
  } // lib.optionalAttrs ssh {
    # Host keys are made at first start on the in-memory /var (a live image has
    # no persistent identity); root logs in only with the configured keys.
    "ssh/sshd_config" = ''
      HostKey /var/db/ssh/ssh_host_ed25519_key
      PermitRootLogin prohibit-password
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      AuthorizedKeysFile /etc/ssh/authorized_keys/%u
      PidFile /var/run/sshd.pid
      Subsystem sftp ${sshPkg}/libexec/sftp-server
    '' + lib.optionalString (locale != null) ''
      # image.locale: nixpkgs' sshd has no login classes (login.conf's lang)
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
      	[ -f /var/db/ssh/ssh_host_ed25519_key ] ||
      		ssh-keygen -q -t ed25519 -N "" -f /var/db/ssh/ssh_host_ed25519_key
        "$command" -t -f "$sshd_config"
      }
      depend() {
      	need net localmount
      	use logger
      }
    '';
  } // lib.optionalAttrs hasJailFirewall {
    "pf.conf" = hostPfConf;
    # pfctl reads the OS fingerprints whenever it loads rules
    "pf.os" = { link = "${fbsdFiles}/pf.os"; };
  } // lib.optionalAttrs dhcp {
    "dhcpcd.conf" = ''
      # enewaldOS: DHCP on every interface; no hostname from the server.
      hostname
      option domain_name_servers, domain_name, domain_search
      option classless_static_routes
      nohook hostname
      noipv6rs
      # vnet jails' bridges and epairs (their DHCP, if any, runs in the jail)
      denyinterfaces bridge* epair* ej*
    '';
    "init.d/dhcpcd" = ''
      #!/sbin/openrc-run
      description="DHCP client (dhcpcd)"
      command=/sbin/dhcpcd
      command_args="-b -q ''${dhcpcd_args}"
      pidfile=/var/run/dhcpcd/pid
      depend() {
      	need localmount
      	after hostname loopback
      	provide net
      	use logger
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
      	  for i in $(ifconfig -l); do
      	  	case $i in lo*|bridge*|epair*|ej*|pflog*|pfsync*|enc*) ;; *) echo $i; return ;; esac
      	  done
      	''}
      }
      start() {
      	i=$(iface)
      	ebegin "Configuring $i: ${staticNet.addr}"
      	ifconfig "$i" inet ${staticNet.addr} up ${lib.optionalString (staticNet ? gateway) "&& route -q add default ${staticNet.gateway}"}
      	eend $?
      }
      stop() {
      	i=$(iface)
      	${lib.optionalString (staticNet ? gateway) "route -q delete default >/dev/null 2>&1"}
      	ifconfig "$i" inet ${builtins.head (lib.splitString "/" staticNet.addr)} -alias
      }
    '';
  } // lib.optionalAttrs (staticNet != null && (staticNet.dns or [ ]) != [ ]) {
    "resolv.conf" = lib.concatMapStrings (d: "nameserver ${d}\n") staticNet.dns;
  } // lib.optionalAttrs (ownConfig != null) {
    # what `enewald switch` (no config) rebuilds: the entry in the checkout,
    # with these --set values
    "enewald/config.json" = builtins.toJSON ({
      source = "${ownConfigSource}";
      entry = ownConfig.entry;
      set = ownConfig.set or { };
    } // lib.optionalAttrs (ownConfig ? target) { target = ownConfig.target; }
      // lib.optionalAttrs (ownConfig ? system) { system = ownConfig.system; }
      // lib.optionalAttrs (ownConfig ? recipes) { recipes = "${builtins.storePath ownConfig.recipes}"; }
      // lib.optionalAttrs (ownConfigLock != null) { lock = "${ownConfigLock}"; }) + "\n";
    # enewald-config-sync [message]: bring the checkout to this system's config.
    # Each change is a commit, so `git log` there shows the configs switched
    # to. Local edits that aren't in this system are left alone.
    "enewald-config-sync" = ''
      #!/bin/sh
      PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
      src=${ownConfigSource}
      lock=${if ownConfigLock == null then "" else ownConfigLock}
      d=/var/db/enewald/config
      msg=''${1:-$src}
      mkdir -p $d
      if ! command -v git >/dev/null 2>&1; then
        # no git: a plain copy, once (std.source on the machine needs git)
        [ -e $d/${ownConfig.entry} ] || { cp -R $src/. $d/ && { [ -z "$lock" ] || cp $lock $d/enewald.lock; } && chmod -R u+w $d; }
        exit 0
      fi
      HOME=/var/empty; GIT_CONFIG_NOSYSTEM=1; export HOME GIT_CONFIG_NOSYSTEM
      c="-c user.name=enewald -c user.email=enewald@localhost -c commit.gpgsign=false -c core.hooksPath=/var/empty"
      gd() { git -C $d $c "$@"; }
      [ -d $d/.git ] || git -c init.defaultBranch=main init -q $d || exit 1
      ix=$d/.git/enewald-index
      # the tree of a directory's files (all of $src's plus the lock as
      # enewald.lock; $d's minus ignored ones)
      # (a subshell that exports the index: FreeBSD sh doesn't pass a VAR=x
      # prefix through a function call such as gd)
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
  } // {
    "rc.conf" = ''
      # OpenRC
      rc_parallel="NO"
      rc_logger="NO"
      unicode="YES"
      hostname="${hostname}"
    '';
    "conf.d/hostname" = ''hostname="${hostname}"'' + "\n";
  };

  # The loader's settings that come from the config (console, racct,
  # image.loader_conf), for the ISO (loaderConf, with its generations) and
  # for installed systems: every system carries loader.conf, and the boot
  # default's becomes /boot/loader.conf (set_default, enewald-install, disk
  # images), so console and loader settings follow the config.
  loaderCommon = ''
    autoboot_delay="2"
    loader_logo="none"
    init_path="/enewald-init"
    ${lib.optionalString serial ''
      boot_serial="YES"
      boot_multicons="${if multicons then "YES" else "NO"}"
      console="${loaderConsole}"
    ''}
    ${lib.optionalString jailsRacct ''
      # jails' resource limits (rctl)
      kern.racct.enable="1"
    ''}
    # image.loader_conf: extra loader settings (boot_verbose="YES", ...)
    ${image.loader_conf or ""}
  '';
  loaderConf = ''
    # enewaldOS loader configuration
    vfs.root.mountfrom="cd9660:/dev/iso9660/${label}"
    # generations: newest first; the menu's "Kernel" entry picks one
    kernel="${genName defaultGen}"
    kernels="${lib.concatMapStringsSep " " genName generations}"
    kernels_autodetect="NO"
    ${loaderCommon}
  '';
  # an installed system's (the generations are in loader.conf.local)
  installedLoaderConf = ''
    # enewaldOS loader configuration (from the boot default's system;
    # the generations are in loader.conf.local)
    vfs.root.mountfrom="ufs:/dev/ufs/${rootLabel}"
    ${loaderCommon}
  '';

  # gettytab entry for the autologin console, appended to FreeBSD's own file.
  gettytabExtra = bp.writeText "gettytab-enewald" gettytabExtraText;
  gettytabExtraText = ''

    enewald|enewaldOS console autologin:\
    	:al=root:lo=/etc/enewald-console:np:nc:sp#115200:
  '';


  # --- jails (image.jails) -------------------------------------------------------
  # Each jail is a small system of its own: a store path with its FHS symlink
  # farm and /etc (OpenRC, accounts, its services), like the host's. A host
  # OpenRC service jail.<name> builds the jail's root under /var/jail/<name>
  # (links into that system, the host's /nix/store mounted read-only with
  # nullfs, tmpfs on /tmp and /run, /var in memory or kept), then runs
  # jail(8), whose exec.start is the jail's /etc/rc: OpenRC inside the jail.
  jailsIn = attrsOr (image.jails or { });
  hasJails = jailsIn != { };
  # vnet jails, numbered for their epair names: ej<i>h on the host's bridge,
  # ej<i>j inside the jail
  vnetJails = builtins.filter (n: ((attrsOr (jailsIn.${n}.network or { })).mode or "") == "vnet") (builtins.attrNames jailsIn);
  vnetIndex = lib.listToAttrs (lib.imap0 (i: n: { name = n; value = toString i; }) vnetJails);
  hasVnet = vnetJails != [ ];
  # kernel modules (compiled in) a jail needs; start() checks for them
  kernelModsFor = vnet: fw: [ "nullfs" ] ++ lib.optionals vnet [ "if_epair" "if_bridge" ] ++ lib.optional fw "pf";
  hasJailFirewall = lib.any (n: (attrsOr jailsIn.${n}.network) ? firewall) vnetJails;
  # pfctl isn't packaged in nixpkgs; libpfctl is an internal (uninstalled)
  # library, so it's compiled into pfctl.
  pfctlPkg = (fbsd.mkDerivation {
    path = "sbin/pfctl";
    extraPaths = [ "sys/netpfil/pf" "lib/libpfctl" ];
    buildInputs = [
      (enewaldPkgs.libnv or fbsd.libnv)
      (enewaldPkgs.libmd or fbsd.libmd)
      (enewaldPkgs.msun or fbsd.msun)
    ];
    MK_TESTS = "no";
  }).overrideAttrs (old: {
    nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ bp.byacc ];
    postPatch = (old.postPatch or "") + ''
      sed -i 's/^LIBADD=.*/LIBADD= m md nv/' sbin/pfctl/Makefile
      sed -i 's|^SRCS+= pf_ruleset.c|SRCS+= pf_ruleset.c libpfctl.c\n.PATH: ''${SRCTOP}/lib/libpfctl|' sbin/pfctl/Makefile
    '';
  });
  # The host's ruleset: everything passes, without state (a state made on
  # the uplink would let a connection through a jail's port unchecked); each
  # vnet jail with a firewall loads anchor jail/<name>, which filters on its
  # bridge port.
  hostPfConf = ''
    # enewaldOS: pf for jail firewalls (image.jails.<name>.network.firewall)
    set skip on lo0
    pass all no state
    anchor "jail/*"
  '';
  # jail(8) allow.* parameters (the prelude checks the names), all set
  # explicitly. Off unless the config turns them on, except reserved_ports
  # (jailed root binds ports below 1024, as FreeBSD's default; servers need
  # it). FreeBSD's default also allows set_hostname: here the hostname is
  # declared, so it's off.
  jailAllow = [ "chflags" "mlock" "raw_sockets" "reserved_ports" "set_hostname" "socket_af" "sysvipc" ];
  jailAllowDefault = { reserved_ports = true; };
  # A devfs ruleset for jails (FreeBSD's devfsrules_jail without its pty
  # names): null, zero, random, ptys, fd, stdin/out/err.
  jailDevfsRuleset = 14;
  jailDevfsRules = ''
      devfs rule -s ${toString jailDevfsRuleset} delset 2>/dev/null || true
      devfs rule -s ${toString jailDevfsRuleset} add hide || return 1
    	for p in null zero crypto random urandom ptmx pts 'pts/*' fd 'fd/*' stdin stdout stderr; do
        devfs rule -s ${toString jailDevfsRuleset} add path "$p" unhide || return 1
    	done
  '';
  # (OpenRC's dependency scan calls ifconfig.)
  jailBasePkgs = [ binPkg fbsd.sed fbsdUserland.logger pwdMkdbPkg fbsd.id ifconfigPkg openrc grepPkg ];
  # rctl(8) and cpuset(1) aren't packaged in nixpkgs.
  rctlPkg = fbsd.mkDerivation {
    path = "usr.bin/rctl";
    buildInputs = [ (enewaldPkgs.libutil or fbsd.libutil) ];
    MK_TESTS = "no";
  };
  jails = lib.mapAttrs (n: j:
    let
      at = "image.jails.${n}";
      ps = j.packages or [ ];
      jpkgs = map (v: if builtins.isAttrs v && v ? __pkg then resolvePkg v.__pkg
        else throw "enewald: ${at}.packages: expected package references") (if builtins.isList ps then ps else builtins.attrValues ps);
      jusers = userList (j.users or { });
      smap = serviceMapOf (j.services or [ ]);
      # a Linux jail: its Linux programs in /linux/bin, the Linux /proc, /sys
      # and /dev/shm under its /compat/linux (the host loads the modules)
      jlinux = j ? linux;
      defs = mkServiceDefs {
        serviceMap = smap;
        at = "${at}.services";
        users = jusers;
        inJail = true;
        linuxOk = jlinux;
        # the jail's own package, else the host config's, else native enewald.*, else nixpkgs'
        pkgFor = pn: d: lib.findFirst (p: (p.pname or "") == pn) (sysPkg pn d) jpkgs;
      };
      accounts = accountsFor { users = jusers; serviceUsers = lib.unique (lib.concatMap (d: d.users) (builtins.attrValues defs)); };
      net = j.network or { };
      mode = net.mode or "inherit";
      vnet = mode == "vnet";
      vi = vnetIndex.${n} or "";
      epHost = "ej${vi}h";
      epJail = "ej${vi}j";
      bridge = net.bridge or "bridge0";
      vdhcp = vnet && net.addr == "dhcp";
      fw = attrsOr (net.firewall or { });
      hasFw = vnet && net ? firewall;
      ports = proto: map toString (fw.${proto} or [ ]);
      # pf rules for the jail's bridge port: out on it is toward the jail
      fwRules = lib.concatStringsSep "\n" ([
        "block out on ${epHost} all"
      ] ++ lib.optional (ports "tcp" != [ ]) "pass out on ${epHost} proto tcp to port { ${toString (ports "tcp")} } keep state"
        ++ lib.optional (ports "udp" != [ ]) "pass out on ${epHost} proto udp to port { ${toString (ports "udp")} } keep state"
        ++ lib.optional (fw.icmp or false) "pass out on ${epHost} inet proto icmp all keep state"
        ++ lib.optional vdhcp "pass out on ${epHost} inet proto udp from port 67 to port 68"
        ++ [ "pass in on ${epHost} all keep state" ]);
      uplink = if net ? uplink then net.uplink else "vtnet0";
      limits = attrsOr (j.limits or { });
      rctl = removeAttrs limits [ "cpuset" ];
      allow = attrsOr (j.allow or { });
      persist = j.persist or false;
      mounts = j.mounts or [ ];
      hostname = j.hostname or n;
      root = "/var/jail/${n}/root";
      etcFiles = {
        "rc" = ''
          #!/bin/sh
          # enewaldOS jail ${n}: jail(8) runs this (exec.start); hand over to OpenRC.
          PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
          HOME=/; export HOME
          mkdir -p /var/run /var/log /var/tmp /var/db /var/empty /var/root /var/home
          chmod 700 /var/root
          chmod 1777 /tmp /var/tmp
          # pwd_mkdb renames its input: build the user database from a copy
          umask 077
          cp /etc/master.passwd /var/db/master.passwd.new
          umask 022
          pwd_mkdb -d /var/db /var/db/master.passwd.new
          ${mkHomes jusers}${lib.optionalString vnet ''

          # the jail's own network stack (vnet): loopback and its end of the epair
          ifconfig lo0 inet 127.0.0.1/8 up
          ${if vdhcp then ''
            ifconfig ${epJail} up
            mkdir -p /var/db/dhcpcd /var/run/dhcpcd
            # waits for a lease (up to 30 s), then stays in the background
            dhcpcd -q -t 30 ${epJail} || echo "jail ${n}: no DHCP lease yet (dhcpcd keeps trying)"''
          else ''
            ifconfig ${epJail} inet ${net.addr} up
            ${lib.optionalString (net ? gateway) "route -q add default ${net.gateway}"}''}''}
          openrc sysinit
          openrc boot
          openrc default
          exit 0
        '';
        "rc.shutdown" = ''
          #!/bin/sh
          PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
          openrc shutdown
          exit 0
        '';
        "rc.conf" = ''
          # OpenRC in jail ${n}
          rc_sys="jail"
          rc_parallel="NO"
          rc_logger="NO"
          unicode="YES"
        '';
        "fstab" = "# the host mounts the jail's file systems (OpenRC service jail.${n})\n";
      } // lib.optionalAttrs vdhcp {
        "dhcpcd.conf" = ''
          # jail ${n}: DHCP on its end of the epair (vnet)
          option domain_name_servers, domain_name, domain_search
          option classless_static_routes
          nohook hostname
          noipv6rs
        '';
      } // {
        "hosts" = ''
          127.0.0.1  localhost ${hostname}
          ::1        localhost ${hostname}
        '';
        "passwd" = accounts.passwd;
        "master.passwd" = accounts.master;
        "group" = accounts.group;
        "shells" = accounts.shells;
        "services" = etc.services;
        "protocols" = etc.protocols;
        "skel/dot.profile" = etc."skel/dot.profile";
        "skel/dot.shrc" = etc."skel/dot.shrc";
      };
      system = bp.runCommand "${name}-jail-${n}-${hp.parsed.cpu.name}" { } ''
        set -eu
        root=$out
        ${farm (baseLast (lib.unique (jailBasePkgs ++ jpkgs ++ lib.concatMap (d: d.pkgs) (builtins.attrValues defs)
          ++ lib.optional (jusers != [ ]) chown ++ lib.optional vnet fbsdUserland.route ++ lib.optional vdhcp dhcpPkg)))}
        ${openrcEtc { boot = [ ]; openrcServices = openrcServicesOf smap; serviceDefs = defs; at = "${at}.services"; }}
        ${writeEtcIn etcFiles}
        chmod +x $out/etc/rc $out/etc/rc.shutdown
        ln -sfn /var/run/resolv.conf $out/etc/resolv.conf
        ln -sfn /var/db/pwd.db $out/etc/pwd.db
        ln -sfn /var/db/spwd.db $out/etc/spwd.db
        cp ${loginConf}/login.conf ${loginConf}/login.conf.db $out/etc/
        cp ${termcap}/termcap ${termcap}/termcap.db $out/usr/share/misc/
        ln -sfn /usr/share/misc/termcap $out/etc/termcap${lib.optionalString jlinux ("\n" + linuxFarmOf (linuxPkgsOf "${at}.linux" j.linux))}
      '';
      conf = ''
        # jail ${n} (generated by enewald from image.jails.${n})
        ${n} {
        	path = "${root}";
        	host.hostname = "${hostname}";
        	mount.devfs;
        	devfs_ruleset = ${toString (if vdhcp then jailDevfsRuleset + 1 else jailDevfsRuleset)};
        	persist;
        	# 1: the jail sees the mounts below its root (its own), so OpenRC
        	# finds /run/openrc mounted; 2 would show only the root's mount.
        	enforce_statfs = 1;
        	children.max = 0;
        ${lib.optionalString (j ? securelevel) "\tsecurelevel = ${toString j.securelevel};\n"}${
          lib.concatMapStrings (a: "\tallow.${lib.optionalString (!(allow.${a} or jailAllowDefault.${a} or false)) "no"}${a};\n") jailAllow}${
          if mode == "inherit" then "\tip4 = inherit;\n\tip6 = inherit;\n"
          else if vnet then "\tvnet;\n\tvnet.interface = \"${epJail}\";\n"
          else if mode == "ip4" then "\tip4.addr = \"${net.iface or "vtnet0"}|${net.addr}\";\n\tip6 = disable;\n"
          else "\tip4 = disable;\n\tip6 = disable;\n"}	exec.start = "/bin/sh /etc/rc";
        	exec.stop = "/bin/sh /etc/rc.shutdown";
        	exec.consolelog = "/var/log/jail-${n}.log";
        }
      '';
      sh = lib.escapeShellArg;
      # The host's OpenRC service for the jail.
      script = ''
        #!/sbin/openrc-run
        description="jail ${n} (enewald)"
        r=${root}
        conf=/etc/jail.d/${n}.conf
        depend() {
          need localmount${lib.optionalString hasLinux " linux"}${lib.concatMapStrings (d: " jail.${d}") (j.depends or [ ])}
        	after net
        	use logger
        }
        # the mounts under the jail's root, deepest first
        mounted() {
        	list=""
        	for m in $(mount -p | sed -n "s|^[^[:space:]]*[[:space:]][[:space:]]*\($r/[^[:space:]]*\)[[:space:]].*|\1|p"); do
        		list="$m $list"
        	done
        	echo $list
        }
        unmount_all() {
        	for m in $(mounted); do umount -f "$m" 2>/dev/null || true; done
        }
        setup() {
        	mkdir -p $r/nix/store $r/dev $r/tmp $r/var $r/run/openrc
        	for d in bin sbin usr etc libexec; do ln -sfn ${system}/$d $r/$d; done
        	ln -sfn /var/root $r/root
        	ln -sfn /var/home $r/home
        ${lib.optionalString (!hasLinux) jailDevfsRules}${lib.optionalString vdhcp ''
          	# with bpf, for dhcpcd
          	devfs rule -s ${toString (jailDevfsRuleset + 1)} delset
          	devfs rule -s ${toString (jailDevfsRuleset + 1)} add include ${toString jailDevfsRuleset}
          	devfs rule -s ${toString (jailDevfsRuleset + 1)} add path 'bpf*' unhide
        ''}
        	mount_nullfs -o ro /nix/store $r/nix/store || return 1
        	mount -t tmpfs tmpfs $r/tmp || return 1
        	# OpenRC's state: a mount point of its own, or OpenRC makes a ramdisk
        	mount -t tmpfs tmpfs $r/run/openrc || return 1${lib.optionalString jlinux (lib.concatMapStrings (l: "\n\t" + l) [
          "ln -sfn ${system}/linux $r/linux"
          "mkdir -p $r/compat/linux/proc $r/compat/linux/sys $r/compat/linux/dev/shm"
          "mount -t linprocfs linprocfs $r/compat/linux/proc || return 1"
          "mount -t linsysfs linsysfs $r/compat/linux/sys || return 1"
          "mount -o mode=1777 -t tmpfs tmpfs $r/compat/linux/dev/shm || return 1"
        ])}
        ${lib.optionalString (!persist) "\tmount -t tmpfs tmpfs $r/var || return 1\n"}${
          lib.concatMapStrings (m: ''
            	mkdir -p ${sh m.host} "$r"${sh m.jail} || return 1
            	mount_nullfs${lib.optionalString (m.ro or true) " -o ro"} ${sh m.host} "$r"${sh m.jail} || return 1
          '') mounts}	mkdir -p $r/var/run
        	cp /var/run/resolv.conf $r/var/run/resolv.conf 2>/dev/null || true
        }
        # vnet: the bridge (created once, with its uplink), and a fresh epair
        # whose ${epJail} end jail(8) moves into the jail
        net_up() {
        ${lib.optionalString vnet ''
          	ifconfig ${bridge} >/dev/null 2>&1 || ifconfig ${bridge} create >/dev/null || return 1
          	ifconfig ${bridge} up || return 1
          ${lib.optionalString (uplink != false) ''
            	ifconfig ${bridge} | grep -q "member: ${uplink} " || ifconfig ${bridge} addm ${uplink} || return 1
          ''}	ifconfig ${epHost} >/dev/null 2>&1 && ifconfig ${epHost} destroy
          	e=$(ifconfig epair create) || return 1
          	ifconfig $e name ${epHost} >/dev/null || return 1
          	ifconfig ''${e%a}b name ${epJail} >/dev/null || return 1
          	ifconfig ${epHost} up || return 1
          	ifconfig ${bridge} addm ${epHost} || return 1
        ''}${lib.optionalString hasFw ''
          	if ! pfctl -s info 2>/dev/null | grep -q "Status: Enabled"; then
          		pfctl -q -f /etc/pf.conf || return 1
          		pfctl -q -e || return 1
          	fi
          	# filter bridged packets on the member ports (off by default
          	# since FreeBSD 15), where the jail's anchor matches
          	sysctl -q net.link.bridge.pfil_member=1 >/dev/null || return 1
          	pfctl -q -a jail/${n} -f /etc/jail.d/${n}.pf || return 1
        ''}	return 0
        }
        # after jail -r: the jail's end is back on the host; destroying one
        # end destroys the pair
        net_down() {
        ${lib.optionalString vnet "	ifconfig ${epHost} destroy 2>/dev/null
"}${lib.optionalString hasFw "	pfctl -q -a jail/${n} -F rules 2>/dev/null
"}	return 0
        }
        # rctl rules name the jail, so they hold from its first process on
        limit() {
        ${lib.optionalString (rctl != { }) ''
          	if [ "$(sysctl -n kern.racct.enable 2>/dev/null)" != 1 ]; then
          		eerror "jail ${n}: resource limits need kern.racct.enable=1 (it is set at boot; reboot)"
          		return 1
          	fi
          	rctl -r jail:${n} 2>/dev/null
        ''}${lib.concatStrings (lib.mapAttrsToList (k: v: "\trctl -a jail:${n}:${k}:deny=${toString v} || return 1\n") rctl)}	return 0
        }
        pin() {
        ${lib.optionalString (limits ? cpuset) "\tcpuset -l ${sh limits.cpuset} -j \"$(jls -j ${n} jid)\" || return 1\n"}	return 0
        }
        start() {
        	ebegin "Starting jail ${n}"
        	if jls -j ${n} jid >/dev/null 2>&1; then eend 0; return 0; fi
        	# The kernel options jails need are only in kernels of generations
        	# with jails: after a switch from one without, the running kernel
        	# lacks them until the reboot.
        	for m in ${lib.concatStringsSep " " (kernelModsFor vnet hasFw)}; do
        		if ! kldstat -q -m $m; then
        			eend 1 "jail ${n}: the running kernel has no $m (it comes with this generation's kernel): reboot"
        			return 1
        		fi
        	done
        	unmount_all
        	if setup && net_up && limit && jail -f $conf -q -c ${n} >/dev/null && pin; then
        		eend 0
        	else
        		jail -f $conf -q -r ${n} >/dev/null 2>&1
        		net_down
        ${lib.optionalString (rctl != { }) "\t\trctl -r jail:${n} 2>/dev/null\n"}		unmount_all
        		eend 1 "jail ${n} did not start (see /var/log/jail-${n}.log)"
        	fi
        }
        stop() {
        	ebegin "Stopping jail ${n}"
        	jail -f $conf -q -r ${n} >/dev/null 2>&1
        	net_down
        ${lib.optionalString (rctl != { }) "\trctl -r jail:${n} 2>/dev/null\n"}	unmount_all
        	eend 0
        }
      '';
    in {
      inherit system;
      needsRacct = rctl != { };
      service = {
        inherit script;
        users = [ ];
        pkgs = [ ];
        files = { "jail.d/${n}.conf" = conf; } // lib.optionalAttrs hasFw { "jail.d/${n}.pf" = fwRules + "\n"; };
        autostart = j.autostart or true;
      };
    }) jailsIn;
  # host OpenRC services jail.<name> (installed like declarative services)
  jailServices = lib.mapAttrs' (n: jl: { name = "jail.${n}"; value = jl.service; }) jails;
  jailsRacct = lib.any (jl: jl.needsRacct) (builtins.attrValues jails);
  hostJailPkgs = lib.optionals hasJails ([ fbsdUserland.jail fbsdUserland.jexec fbsdUserland.jls fbsd.mount_nullfs fbsd.devfs ]
    ++ lib.optional jailsRacct rctlPkg
    ++ lib.optional hasJailFirewall pfctlPkg);

  # --- installed systems: install, activate, roll back -------------------------
  # Generations on an installed disk: /nix/var/enewald/generations/N -> system,
  # /boot/gen-N/ its kernel, /boot/loader.conf.local the default and the menu.
  genLib = ''
    g=/nix/var/enewald/generations
    # numbers of all generations, ascending (no sort(1) in the base set)
    gens() {
      max=0; for x in $(ls $g 2>/dev/null); do [ "$x" -gt "$max" ] && max=$x; done
      i=1; while [ $i -le $max ]; do [ -e $g/$i ] && echo $i; i=$((i+1)); done
    }
    # the store path a generation points at
    sysof() { (cd "$g/$1" && pwd -P); }
    # make generation $1 the loader's default; the menu lists all, newest first.
    # Stage 1 (/enewald-init) and /libexec follow the default, so they only
    # ever need store paths of a generation that enewald-gc keeps.
    set_default() {
      list=""; for x in $(gens); do list="gen-$x $list"; done
      printf 'kernel="gen-%s"\nkernels="%s"\nkernels_autodetect="NO"\n' "$1" "''${list% }" > /boot/loader.conf.local.new
      mv /boot/loader.conf.local.new /boot/loader.conf.local
      s=$(sysof $1)
      # the boot default's loader settings (console, racct, image.loader_conf)
      if [ -e "$s/loader.conf" ]; then
        cp "$s/loader.conf" /boot/loader.conf.new && mv /boot/loader.conf.new /boot/loader.conf
      fi
      if [ -e "$s/enewald-stage1" ]; then
        cp "$s/enewald-stage1" /enewald-init.new && chmod 555 /enewald-init.new && mv /enewald-init.new /enewald-init
        for f in "$s"/libexec/*; do ln -sfn "$f" "/libexec/''${f##*/}"; done
        for f in /libexec/*; do [ -e "$s/libexec/''${f##*/}" ] || rm -f "$f"; done
      fi
    }
    # the generation the loader boots by default
    boot_default() { sed -n 's/^kernel="gen-\(.*\)"$/\1/p' /boot/loader.conf.local 2>/dev/null; }
    need_installed() {
      [ -e /enewald-installed ] || { echo "$0: this is the live image; run enewald-install first" >&2; exit 1; }
    }
  '';

  # enewald-activate [--boot]: make this system (the store path the script is
  # in) a generation, the boot default, and (without --boot) the running one.
  activateScript = ''
    #!/bin/sh
    # enewald-activate [--boot]: switch to this generation (@out@).
    # enewald-activate --root DIR: make it the boot default of the installed
    # root mounted at DIR (enewald-install, `enewald switch --root`), by
    # running `enewald-activate --boot` chrooted there.
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    sys=@out@
    R=/
    [ "''${1:-}" != "--root" ] || R="''${2:?--root needs DIR}"
    if [ -f "$R/nix/var/enewald/freebsd-deployment.json" ]; then
      exec enewald boot stage-freebsd "$sys" --root "$R"
    fi
    if [ "''${1:-}" = "--root" ]; then
      R=''${2:?usage: enewald-activate --root DIR}
      [ -e "$R/enewald-installed" ] || { echo "enewald-activate: $R is not an installed root" >&2; exit 1; }
      [ -x "$R$sys/bin/sh" ] || { echo "enewald-activate: $sys is not in $R's store" >&2; exit 1; }
      # Inside, /bin etc. resolve through /system/current (stage 1 mounts a
      # tmpfs over /system at boot, so the link goes again after) and
      # programs need the run-time linker (set_default sets it for good).
      mkdir -p "$R/system" "$R/libexec" "$R/dev"
      ln -sfn "$sys" "$R/system/current"
      for f in "$R$sys"/libexec/*; do ln -sfn "$sys/libexec/''${f##*/}" "$R/libexec/''${f##*/}"; done
      mount -t devfs devfs "$R/dev"
      st=0
      chroot "$R" "$sys/bin/enewald-activate" --boot || st=$?
      umount "$R/dev" || true
      rm -f "$R/system/current"
      exit $st
    fi
    ${genLib}
    need_installed
    n=""
    for x in $(gens); do [ "$(sysof $x)" = "$sys" ] && n=$x; done
    if [ -z "$n" ]; then
      n=1; for x in $(gens); do n=$((x+1)); done
    fi
    if [ ! -s "/boot/gen-$n/kernel" ] || [ ! -e "$g/$n" ]; then
      tmp=$(mktemp -d "/boot/.gen-$n.new.XXXXXX")
      trap 'rm -rf "$tmp"' EXIT
      cp -L "$sys"/kernel/* "$tmp/"
      sync
      rm -rf "/boot/gen-$n"
      mv "$tmp" "/boot/gen-$n"
      [ -e "$g/$n" ] || ln -s "$sys" "$g/$n"
      echo "enewald: new generation $n"
    fi
    set_default $n
    # Jails' resource limits need RACCT, which is only switched on at boot.
    if [ -e "$sys/etc/enewald/racct" ] && ! grep -q '^kern.racct.enable=' /boot/loader.conf; then
      echo 'kern.racct.enable="1"' >> /boot/loader.conf
      echo "enewald: jails' resource limits take effect after a reboot (kern.racct.enable)"
    fi
    sync   # the loader reads the disk directly: no unflushed soft updates
    if [ "''${1:-}" = "--boot" ]; then
      echo "enewald: generation $n boots next"
      exit 0
    fi
    old=$(cd /system/current && pwd -P)
    ${lib.optionalString (init == "openrc") ''
      # Stop services the new generation drops while their scripts still exist
      # (after the switch, /etc/init.d no longer has them).
      for f in "$old"/etc/runlevels/default/*; do
        svc=''${f##*/}
        [ -e "$sys/etc/runlevels/default/$svc" ] && continue
        echo "enewald: stopping $svc (not in generation $n)"
        rc-service "$svc" stop >/dev/null 2>&1 || true
      done
    ''}
    ln -sfh $g/$n /system/current
    echo $n > /system/generation
    /etc/enewald-accounts
    ${lib.optionalString (init == "openrc") ''
      # Start what the new generation adds, stop what it drops, and restart
      # services whose script or files changed. The dependency cache must be
      # rebuilt first: OpenRC compares mtimes, and every store file has 1970's.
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
    ''}
    echo "enewald: generation $n is running and boots next"
  '';

  rollbackScript = ''
    #!/bin/sh
    # enewald-rollback [--boot]: switch to the generation before the running one.
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    ${genLib}
    need_installed
    if [ -f /nix/var/enewald/freebsd-deployment.json ]; then
      exec enewald boot rollback "$@"
    fi
    cur=$(cat /system/generation)
    prev=""; for x in $(gens); do [ "$x" -lt "$cur" ] && prev=$x; done
    [ -n "$prev" ] || { echo "enewald-rollback: generation $cur is the oldest" >&2; exit 1; }
    if [ -e /var/db/enewald/purity-policy.json ] || [ -L /var/db/enewald/purity-policy.json ]; then
      enewald __purity-check "$(sysof "$prev")"
    fi
    exec $g/$prev/bin/enewald-activate "$@"
  '';

  generationsScript = ''
    #!/bin/sh
    # enewald-generations: list the installed generations.
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    ${genLib}
    need_installed
    if [ -f /nix/var/enewald/freebsd-deployment.json ]; then
      exec enewald boot list
    fi
    cur=$(cat /system/generation 2>/dev/null)
    def=$(boot_default)
    for x in $(gens); do
      m=""; [ "$x" = "$cur" ] && m="$m (running)"; [ "$x" = "$def" ] && m="$m (boot default)"
      echo "  $x  $(sysof $x)$m"
    done
  '';

  # enewald-gc [-n] [-k N]: drop old generations, then unreferenced store paths.
  gcScript = ''
    #!/bin/sh
    # enewald-gc [-n] [-k N]: delete all but the N newest generations (default
    # 3; the running one and the boot default always stay), then every store
    # path that no remaining generation needs. -n: only show what would go.
    # A generation's closure comes from /nix/var/enewald/closures/<system>
    # (written by enewald-install and enewald switch).
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    ${genLib}
    need_installed
    dry=""; keep=3
    while [ $# -gt 0 ]; do
      case $1 in
        -n) dry=1 ;;
        -k) keep=''${2:?enewald-gc: -k needs a number}; shift ;;
        *) echo "usage: enewald-gc [-n] [-k N]" >&2; exit 2 ;;
      esac
      shift
    done
    if [ -f /nix/var/enewald/freebsd-deployment.json ]; then
      enewald boot gc --keep "$keep" ''${dry:+--dry-run}
      exec enewald gc ''${dry:+--dry-run}
    fi
    cl=/nix/var/enewald/closures
    cur=$(cat /system/generation); def=$(boot_default)
    count=0; for x in $(gens); do count=$((count + 1)); done
    i=0; drop=""
    for x in $(gens); do
      i=$((i + 1))
      if [ $((count - i)) -ge "$keep" ] && [ "$x" != "$cur" ] && [ "$x" != "$def" ]; then drop="$drop $x"; fi
    done
    live=/tmp/enewald-gc.$$; : > $live
    missing=""
    roots=""
    for x in $(gens); do case " $drop " in *" $x "*) ;; *) roots="$roots $(sysof $x)" ;; esac; done
    # stage 1's interpreter (older installs: the first generation's)
    roots="$roots $(sed -n '1s|^#!\(.*\)/bin/sh$|\1|p' /enewald-init)"
    for s in $roots; do
      if [ -s "$cl/''${s##*/}" ]; then cat "$cl/''${s##*/}" >> $live; else missing="$missing $s"; fi
    done
    for x in $drop; do
      echo "generation $x: $(sysof $x)"
      [ -n "$dry" ] || { rm -f $g/$x; rm -rf /boot/gen-$x; }
    done
    [ -n "$dry" ] || [ -z "$drop" ] || set_default "$def"
    if [ -n "$missing" ]; then
      echo "enewald-gc: no closure list for$missing; keeping all store paths" >&2
      rm -f $live; exit 1
    fi
    n=0
    for e in $(ls /nix/store); do
      grep -qxF "/nix/store/$e" $live && continue
      n=$((n + 1))
      if [ -n "$dry" ]; then echo "  /nix/store/$e"; else rm -rf "/nix/store/$e"; fi
    done
    [ -n "$dry" ] || for c in $cl/*; do grep -qxF "/nix/store/''${c##*/}" $live || rm -f "$c"; done
    rm -f $live
    if [ -n "$dry" ]; then echo "enewald-gc: would delete $n store paths"; else echo "enewald-gc: deleted $n store paths"; fi
  '';

  # enewald-passwd: run-time passwords (the declared ones stay the default).
  passwdScript = ''
    #!/bin/sh
    # enewald-passwd [user]       change a password (root: anyone's; others,
    #                             through doas: their own, after the current one)
    # enewald-passwd -r <user>    back to the password the config declares
    # Kept in /var/db/enewald/passwords, applied over /etc/master.passwd at boot.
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

  # enewald-receive: the target side of `enewald switch` (as root, or through
  # doas for image.switch_users).
  receiveScript = ''
    #!/bin/sh
    # enewald-receive store                      unpack store paths (a tar stream)
    # enewald-receive closure <system>           record its closure (stdin) for enewald-gc
    # enewald-receive activate <system> [--boot] switch to it
    # enewald-receive register                   store records (stdin: <hash>.json<TAB><json>)
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    ${genLib}
    need_installed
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
        # only entries under nix/store (bsdtar refuses .. and absolute paths)
        exec bsdtar -xpf - -C / --include 'nix/store/*' ;;
      register)
        # enewald's native store database: a path is valid with its record.
        # Kept records stay (the same path always has the same contents).
        db=/nix/var/enewald/db
        mkdir -p $db
        tab=$(printf '\t')
        while IFS="$tab" read -r f rec; do
          case "$f" in
            *[!0-9a-z.]*|.*) echo "enewald-receive: bad record name '$f'" >&2; exit 1 ;;
            ????????????????????????????????.json) ;;
            *) echo "enewald-receive: bad record name '$f'" >&2; exit 1 ;;
          esac
          # only for a path that is here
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

  # Stage 1 of an installed system (/enewald-init, copied from the boot
  # default by enewald-install and set_default): the generation of the kernel
  # the loader booted.
  installedStage1 = ''
    #!@out@/bin/sh
    PATH=@out@/sbin:@out@/bin; export PATH
    g=/nix/var/enewald/generations
    b=$(sysctl -n kern.bootfile); n=''${b#/boot/gen-}; n=''${n%/kernel}
    if [ ! -e "$g/$n/init" ]; then
      echo "enewald: no generation for $b; booting @out@"
      for x in $(ls $g); do [ "$(cd $g/$x && pwd -P)" = @out@ ] && n=$x; done
    fi
    mount -t tmpfs -o size=1m tmpfs /system
    ln -s "$g/$n" /system/current
    echo "$n" > /system/generation
    echo "freebsd" > /system/target
    echo "enewaldOS: generation $n ($(cd $g/$n && pwd -P))"
    exec "$g/$n/init" "$@"
  '';

  # enewald-install <disk> [<config>]: install onto a disk, either the
  # running live system or a system built from a config.
  installScript = ''
    #!/bin/sh
    # enewald-install [-y] [--progress] [--swap SIZE] <disk> [<config> [enewald switch options...]]
    # Install onto <disk> (e.g. vtbd0). ERASES the disk: GPT with an EFI
    # system partition, a swap partition with --swap (e.g. 4G; labelled
    # enewald-swap, used at once, and at every boot) and a UFS root.
    # Without <config>, the booted generation becomes generation 1.
    # With <config> (a directory, whose config.lua is the entry, or an entry
    # file in one), the installed system is built from it: the directory
    # becomes the machine's own config (its checkout, /etc/enewald/config),
    # and `enewald switch --root` builds it there as generation 1, reusing
    # the live store and substituting the rest. Options after it (--set
    # FLAG=VALUE, --target ...) go to enewald switch, and are recorded if the
    # config sets image.config = std.source("."). The directory needs an
    # enewald.lock, else the live system's own config's is used.
    # --progress adds machine-readable lines for the installer's TUI: `@@ step
    # N/M <what>` here, and enewald's `@@ plan|fetched|build|built ...`.
    set -eu
    PATH=/sbin:/bin:/usr/sbin:/usr/bin; export PATH
    yes=""; swap=""; progress=""; esp_size="${toString espSizeMiB}m"; freebsd_size=""; linux_size=""; data_size=""
    while :; do
      case "''${1:-}" in
        -y) yes=1; shift ;;
        --progress) progress=1; ENEWALD_PROGRESS=1; export ENEWALD_PROGRESS; shift ;;
        --esp-size)
          esp_size=''${2:?enewald-install: --esp-size needs a size (e.g. 256M)}; shift 2 ;;
        --freebsd-size)
          freebsd_size=''${2:?enewald-install: --freebsd-size needs a size (e.g. 16G)}; shift 2 ;;
        --linux-size)
          linux_size=''${2:?enewald-install: --linux-size needs a size (e.g. 16G)}; shift 2 ;;
        --data-size)
          data_size=''${2:?enewald-install: --data-size needs a size (e.g. 8G)}; shift 2 ;;
        --swap)
          swap=''${2:?enewald-install: --swap needs a size (e.g. 4G)}; shift 2
          case $swap in [!1-9]*|*[!0-9KMGT]*|*[KMGT]?*) echo "enewald-install: --swap $swap: a size like 4G" >&2; exit 2 ;; esac ;;
        *) break ;;
      esac
    done
    d=''${1:?usage: enewald-install [-y] [--swap SIZE] <disk> [<config> [--set FLAG=VALUE ...]]   (e.g. vtbd0; ERASES it)}
    shift
    dev=/dev/''${d#/dev/}
    [ -e /enewald-installed ] && { echo "enewald-install: already running from an installed disk" >&2; exit 1; }
    [ -c "$dev" ] || { echo "enewald-install: no disk $dev" >&2; exit 1; }
    cfg=""; entry=""
    if [ $# -gt 0 ]; then
      if [ -d "$1" ]; then cfg=$(cd "$1" && pwd -P); entry=config.lua
      elif [ -f "$1" ]; then
        case $1 in */*) cfg=''${1%/*} ;; *) cfg=. ;; esac
        cfg=$(cd "''${cfg:-/}" && pwd -P); entry=''${1##*/}
      else echo "enewald-install: no config $1" >&2; exit 1; fi
      shift
      [ -f "$cfg/$entry" ] || { echo "enewald-install: no $entry in $cfg" >&2; exit 1; }
      for t in enewald git; do
        command -v $t >/dev/null 2>&1 || { echo "enewald-install: installing a config needs $t on the live system" >&2; exit 1; }
      done
      lock=$cfg/enewald.lock
      [ -f "$lock" ] || lock=/etc/enewald/config/enewald.lock
      [ -f "$lock" ] || { echo "enewald-install: no enewald.lock in $cfg (and the live system has no config of its own)" >&2; exit 1; }
    fi
    if [ -z "$yes" ]; then
      printf 'This erases %s. Type "yes" to continue: ' "$dev"; read a; [ "$a" = yes ] || exit 1
    fi
    sys=$(cd /system/current && pwd -P)
    # step <n> <what>: one stage of five
    step() {
      [ -z "$progress" ] || echo "@@ step $1/5 $2"
      echo "enewald-install: $2"
    }
    step 1 "partitioning $dev"
    gpart destroy -F $dev >/dev/null 2>&1 || true
    gpart create -s gpt $dev >/dev/null
    gpart add -t efi -s "$esp_size" -l enewald-efi $dev >/dev/null
    rootp=''${dev}p2
    if [ -n "$swap" ]; then
      gpart add -t freebsd-swap -s $swap -l enewald-swap $dev >/dev/null
      rootp=''${dev}p3
    fi
    if [ -n "$freebsd_size" ]; then
      gpart add -t freebsd-ufs -s "$freebsd_size" -l enewald-root $dev >/dev/null
    else
      gpart add -t freebsd-ufs -l enewald-root $dev >/dev/null
    fi
    if [ -n "$linux_size" ]; then
      gpart add -t linux-data -s "$linux_size" -l enewald-linux $dev >/dev/null
    fi
    if [ -n "$data_size" ]; then
      gpart add -t linux-data -s "$data_size" -l ENEWALD_SHARED $dev >/dev/null
    fi
    newfs_msdos -L EFISYS ''${dev}p1 >/dev/null
    newfs -U -L ${rootLabel} $rootp >/dev/null
    # swap at once: evaluating the config takes several GB
    if [ -n "$swap" ] && swapon ''${dev}p2; then
      echo "enewald-install: swap on ''${dev}p2 ($swap)"
    else
      swap=""
    fi
    i=0; while [ ! -e /dev/ufs/${rootLabel} ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
    mount /dev/ufs/${rootLabel} /mnt
    trap 'umount /mnt/mnt 2>/dev/null || true; umount /mnt/dev 2>/dev/null || true; umount /mnt 2>/dev/null || true; [ -z "$swap" ] || swapoff ''${dev}p2 2>/dev/null || true' EXIT
    step 2 "copying the store"
    mkdir -p /mnt/nix/store /mnt/nix/var/enewald
    # (Any entry the ISO can't give back is reported; the system itself must
    # arrive whole.)
    if ! cp -Rp /nix/store/. /mnt/nix/store/ 2>/tmp/enewald-install.err; then
      echo "enewald-install: $(wc -l < /tmp/enewald-install.err) unreadable entries skipped (see /tmp/enewald-install.err)"
    fi
    for f in init bin/sh sbin/init etc/rc; do
      [ -e "/mnt$sys/$f" ] || { echo "enewald-install: $sys/$f did not copy; giving up" >&2; exit 1; }
    done
    # enewald's records of the store, so enewald reuses it
    [ ! -d /nix/var/enewald/db ] || cp -R /nix/var/enewald/db /mnt/nix/var/enewald/
    mkdir -p /mnt/dev /mnt/tmp /mnt/var /mnt/system /mnt/proc /mnt/mnt /mnt/run \
      /mnt/libexec /mnt/boot /mnt/nix/var/enewald/generations
    for x in bin sbin usr etc; do ln -s /system/current/$x /mnt/$x; done
    ln -s /var/root /mnt/root
    ln -s /var/home /mnt/home
    cp -R /boot/lua /boot/defaults /mnt/boot/
    # the booted system's installed loader.conf (with a config, activation
    # replaces it with the new system's)
    cp "$sys/loader.conf" /mnt/boot/loader.conf
    touch /mnt/enewald-installed
    if [ -n "$freebsd_size" ] || [ -n "$linux_size" ] || [ -n "$data_size" ]; then
      touch /mnt/enewald-no-grow
    fi
    if [ -z "$cfg" ]; then
      step 3 "making the booted system generation 1"
      cp -RP /libexec/. /mnt/libexec/
      ln -s "$sys" /mnt/nix/var/enewald/generations/1
      # the closure lists of the ISO's systems (enewald-gc)
      cp -R /nix/var/enewald/closures /mnt/nix/var/enewald/
      mkdir -p /mnt/boot/gen-1
      cp -L "$sys"/kernel/* /mnt/boot/gen-1/
      printf 'kernel="gen-1"\nkernels="gen-1"\nkernels_autodetect="NO"\n' > /mnt/boot/loader.conf.local
      # Stage 1: the generation of the kernel the loader booted.
      cp "$sys/enewald-stage1" /mnt/enewald-init
      chmod 555 /mnt/enewald-init
    else
      # The machine's own config: a checkout on the new root (the installed
      # /etc/enewald/config), its files staged so std.source sees them.
      # enewald-config-sync makes the first commit at the first boot.
      c=/mnt/var/db/enewald/config
      mkdir -p $c
      (cd "$cfg" && bsdtar -cf - --exclude .git --exclude ./.git .) | bsdtar -xpf - -C $c
      [ -f $c/enewald.lock ] || cp "$lock" $c/enewald.lock
      chmod -R u+w $c
      HOME=/var/empty GIT_CONFIG_NOSYSTEM=1 git -c init.defaultBranch=main init -q $c
      HOME=/var/empty GIT_CONFIG_NOSYSTEM=1 git -C $c add -A
      step 3 "building $entry from $cfg"
      enewald switch --root /mnt "$c/$entry" "$@" || { echo "enewald-install: the build failed; $dev is not bootable" >&2; exit 1; }
    fi
    step 4 "EFI loader"
    mount_msdosfs ''${dev}p1 /mnt/mnt
    mkdir -p /mnt/mnt/EFI/BOOT /mnt/mnt/EFI/freebsd
    # the FreeBSD loader at its vendor path, for GRUB and firmware entries
    cp /boot/loader.efi /mnt/mnt/EFI/freebsd/loader.efi
    # image.bootloader = "grub" in the installed system: GRUB at the
    # fallback path (and at EFI/enewald), else the loader itself
    gsys=$(readlink /mnt/nix/var/enewald/generations/1 || true)
    if [ -n "$gsys" ] && [ -L "/mnt$gsys/boot/grub.efi" ]; then
      gefi=/mnt$(readlink "/mnt$gsys/boot/grub.efi")
      mkdir -p /mnt/mnt/EFI/enewald
      cp "$gefi" "/mnt/mnt/EFI/enewald/''${gefi##*/}"
      cp "/mnt$(readlink "/mnt$gsys/boot/grub.cfg")" /mnt/mnt/EFI/enewald/grub.cfg
      cp "$gefi" /mnt/mnt/EFI/BOOT/BOOT${efiArch}.EFI
      echo "enewald-install: GRUB menu at EFI/BOOT/BOOT${efiArch}.EFI"
    else
      cp /boot/loader.efi /mnt/mnt/EFI/BOOT/BOOT${efiArch}.EFI
    fi
    umount /mnt/mnt
    umount /mnt
    [ -z "$swap" ] || swapoff ''${dev}p2 || true
    trap - EXIT
    step 5 "done. Power off, remove the ISO and boot from $dev."
  '';

  # --- one generation: the system ---------------------------------------------
  # Everything that differs between generations, as one store path: the FHS
  # symlink farms (bin, sbin, usr, libexec), /etc, the kernel and init. The ISO
  # links /bin, /sbin, /usr and /etc to /system/current, which /enewald-init
  # points at the generation the loader booted.
  # Built by enewald itself (builtin:enewald-tree-v1, src/native/tree.rs), not
  # by a shell on the build host: an installer on enewaldOS (which can't
  # build) makes the system for its answers, and gets the same store path as
  # the host. Every store path it reads from is also linked from it, so it
  # is in the system's closure (published with it, on the ISO).
  system = enewaldTree "${name}-system-${hp.parsed.cpu.name}" (
    [ { dir = "kernel"; } { farm2 = map farmEntry linkOrder; report = "etc/enewald/shadowed"; }
      # FreeBSD's init, getty and login live at fixed paths.
      { find = "init"; under = [ "${initPkg}" ]; link = [ "sbin/init" "init" ]; }
      { find = "getty"; under = map toString userland; link = [ "usr/libexec/getty" ]; unless_exists = true; optional = true; }
      { link = "usr/sbin/nologin"; to = "/sbin/nologin"; }
    ]
    # setuid copies made at boot (see /etc/rc)
    ++ lib.concatMap (w: map (d: { link = "${d}/${w}"; to = "/var/run/wrappers/${w}"; }) [ "bin" "usr/bin" "sbin" "usr/sbin" ]) [ "su" "doas" ]
    ++ lib.concatMap (x: [
      { file = "bin/enewald-${x.n}"; text = x.text; exec = true; subst = true; }
      { link = "sbin/enewald-${x.n}"; to = "@out@/bin/enewald-${x.n}"; }
    ]) (lib.optional installer { n = "install"; text = installScript; } ++ [
      { n = "activate"; text = activateScript; }
      { n = "rollback"; text = rollbackScript; }
      { n = "generations"; text = generationsScript; }
      { n = "gc"; text = gcScript; }
      { n = "passwd"; text = passwdScript; }
      { n = "receive"; text = receiveScript; }
    ])
    ++ map (d: { link = "${d}/passwd"; to = "@out@/bin/enewald-passwd"; }) [ "bin" "usr/bin" ]
    ++ [
      { file = "enewald-stage1"; text = installedStage1; exec = true; subst = true; }
      { link = "enewald-boot-init"; to = "${deploymentInit}/bin/enewald-boot-init"; }
      { file = "etc/enewald/target"; text = "freebsd\n"; }
    ]
    ++ lib.optionals grubLoader [
      { link = "boot/grub.efi"; to = "${grub}/${grub.file}"; }
      { link = "boot/grub.cfg"; to = "${grub}/grub.cfg"; }
    ]
    ++ [
      { file = "manifest.json"; text = builtins.toJSON ({
          version = 1;
          backend = "freebsd";
          rebootDeployment = 1;
          target = hp.config;
          system = "${hp.parsed.cpu.name}-freebsd";
          arch = hp.parsed.cpu.name;
          os = "freebsd";
          libc = hp.libc;
          inherit init name hostname;
          bootArtifacts = {
            type = "freebsd-loader";
            loader = if grubLoader then "EFI/freebsd/loader.efi" else "EFI/BOOT/BOOT${efiArch}.EFI";
            kernel = "kernel/kernel";
          } // lib.optionalAttrs grubLoader { menu = "grub"; fallbackEfi = "EFI/BOOT/BOOT${efiArch}.EFI"; };
        } // lib.optionalAttrs (image ? purityInputs) { purity = image.purityInputs; }) + "\n"; }
      { file = "sbin/poweroff"; text = "#!/bin/sh\nexec /sbin/halt -p \"$@\"\n"; exec = true; }
      { link = "bin/poweroff"; to = "/sbin/poweroff"; }
      # the kernel (copied onto the ISO's /boot/gen-N/: the loader reads real files)
      { require = "${kernel}/kernel/kernel"; msg = "no kernel in ${kernel}"; }
      { link = "kernel/kernel"; to = "${kernel}/kernel/kernel"; }
      { link_each = "kernel"; from = "${kernel}/kernel"; suffix = ".ko"; }
    ]
    # image.linux: Linux programs, apart from FreeBSD's /bin
    ++ lib.optionals hasLinux (map (p: { link_each = "linux/bin"; from = "${p}/bin"; }) linuxPkgs)
    # --- /etc
    ++ lib.optionals (init == "openrc") (openrcEtcOps {
      boot = [ "hostname" "loopback" ];
      inherit openrcServices;
      serviceDefs = serviceDefs // jailServices // linuxServices;
      at = "image.services";
    })
    ++ writeEtcOps etc
    ++ lib.optional hasLinux { link = "etc/enewald/sandbox-shell"; to = "${sandboxShell}/bin/busybox"; }
    ++ lib.optional jailsRacct { file = "etc/enewald/racct"; text = ""; }
    ++ map (f: { chmod = "etc/${f}"; exec = true; }) [ "rc" "rc.shutdown" "enewald-console" "debug-init" "enewald-accounts" ]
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
    ++ lib.optional (keymap != null)
      { require = keymapFile; msg = "image.keymap: no keymap '${keymap}' (see /usr/share/vt/keymaps in FreeBSD)"; }
    ++ [
      { file = "loader.conf"; text = installedLoaderConf; }
      # time zones (TZ=..., the installer's list) and vt keymaps (kbdcontrol,
      # the installer's list): small data, in every system
      { dir = "usr/share/vt"; }
      { link = "usr/share/zoneinfo"; to = "${bp.tzdata}/share/zoneinfo"; unless_exists = true; }
      { link = "usr/share/vt/keymaps"; to = "${vtKeymaps}"; unless_exists = true; }
    ]
    ++ lib.optionals dhcp [
      { chmod = "etc/init.d/dhcpcd"; exec = true; }
      { link = "etc/runlevels/default/dhcpcd"; to = "/etc/init.d/dhcpcd"; }
      # dhcpcd writes resolv.conf through this link onto the in-memory /var.
      { link = "etc/resolv.conf"; to = "/var/run/resolv.conf"; }
    ]
    ++ lib.optionals ssh [
      { chmod = "etc/init.d/sshd"; exec = true; }
      { link = "etc/runlevels/default/sshd"; to = "/etc/init.d/sshd"; }
    ]
    ++ [
      # Generated at boot by /etc/rc (pwd_mkdb), on the in-memory /var.
      { link = "etc/fstab"; to = "/var/run/fstab"; }
      { link = "etc/pwd.db"; to = "/var/db/pwd.db"; }
      { link = "etc/spwd.db"; to = "/var/db/spwd.db"; }
      { file = "etc/gettytab"; parts = [ { from = "${fbsdFiles}/gettytab"; } { text = gettytabExtraText; } ]; }
      # login classes; no login.conf.db (cap_mkdb would be a build): getcap
      # reads the text when there is none
      ({ file = "etc/login.conf"; parts = [ { from = "${fbsdFiles}/login.conf"; } ]; }
        // lib.optionalAttrs (locale != null) {
          # image.locale: the default class's language and charset
          replace = [ [ "\ndefault:\\\n" "\ndefault:\\\n\t:charset=${lib.last (lib.splitString "." locale)}:\\\n\t:lang=${locale}:\\\n" ] ];
        })
    ]
    ++ lib.optionals (locale != null) [
      { require = "${localeData}/${locale}"; msg = "image.locale: no locale '${locale}' (see /usr/share/locale in FreeBSD)"; }
    ]
    ++ lib.optional (locale != null || (image.installer or false))
      { link = "usr/share/locale"; to = localeData; unless_exists = true; }
    ++ [
      { link = "usr/share/misc/termcap"; to = "${termcap}/termcap"; }
      { link = "usr/share/misc/termcap.db"; to = "${termcap}/termcap.db"; }
      { link = "etc/termcap"; to = "/usr/share/misc/termcap"; }
    ]
    # image.substituters: where enewald on this machine substitutes from (in
    # place of the lock's cache URL; see ENEWALD_SUBSTITUTERS)
    ++ lib.optional ((image.substituters or [ ]) != [ ])
      { file = "etc/enewald/substituters"; text = lib.concatStringsSep " " image.substituters + "\n"; }
  );

  # --- generations ----------------------------------------------------------------
  # image.generations: earlier systems kept by the host's profile ([{ n, system }]);
  # this config's system is added as the next generation unless
  # image.add_current = false (rollback: only the default changes).
  previous = map (g: { n = g.n; system = builtins.storePath g.system; }) (image.generations or [ ]);
  addCurrent = image.add_current or true;
  currentN = if previous == [ ] then 1 else lib.foldl' lib.max 0 (map (g: g.n) previous) + 1;
  generations = lib.sort (a: b: a.n > b.n)   # newest first: the loader menu order
    (previous ++ lib.optional addCurrent { n = currentN; system = system; });
  defaultN = image.default_generation or (lib.head generations).n;
  defaultGen = lib.findFirst (g: g.n == defaultN) (throw "enewald: no generation ${toString defaultN}") generations;
  closure = bp.closureInfo { rootPaths = map (g: g.system) generations; };
  genName = g: "gen-${toString g.n}";

  # Stage 1 (init_path): pick the generation by the kernel the loader booted
  # (the menu's "Kernel" entry chooses), point /system/current at it, and exec
  # its init. Runs as pid 1 before anything is mounted; uses the default
  # generation's programs by absolute path.
  stage1 = bp.writeText "enewald-init" ''
    #!${defaultGen.system}/bin/sh
    PATH=${defaultGen.system}/sbin:${defaultGen.system}/bin; export PATH
    case "$(sysctl -n kern.bootfile)" in
    ${lib.concatMapStrings (g: ''
      /boot/${genName g}/kernel) n=${toString g.n}; s=${g.system} ;;
    '') generations}
      *) n=${toString defaultN}; s=${defaultGen.system} ;;
    esac
    mount -t tmpfs -o size=1m tmpfs /system
    ln -s "$s" /system/current
    echo "$n" > /system/generation
    echo "enewaldOS: generation $n ($s)"
    exec "$s/init" "$@"
  '';

  # The QEMU runner; `media` attaches the ISO (and disks) or the disk image.
  runnerFor = media: ''
    #!/bin/sh
    # Boot this image in QEMU (${vm.qemu} ${vm.machine} + UEFI), console on stdio.
    set -eu
    here=$(cd "$(dirname "$0")/.." && pwd)
    qemu=''${QEMU:-qemu-system-${vm.qemu}}
    # Resolve symlinks first: the qemu on PATH may be a link (nix-darwin's
    # /run/current-system/sw/bin) whose share/ directory is not linked beside it.
    qemu_bin=$(readlink -f "$(command -v "$qemu")")
    share=$(dirname "$qemu_bin")/../share/qemu
    fw=''${QEMU_EFI:-$share/${vm.code}}
    [ -r "$fw" ] || { echo "UEFI firmware not found: $fw (set QEMU_EFI)" >&2; exit 1; }
    set -- -drive "if=pflash,format=raw,unit=0,readonly=on,file=$fw" "$@"
    ${if vm.vars != null then ''
      # writable UEFI variable store, kept per user and arch
      vars=''${ENEWALD_EFI_VARS:-''${XDG_CACHE_HOME:-$HOME/.cache}/enewald/efi-vars-${vm.qemu}.fd}
      if [ ! -e "$vars" ]; then
        template=''${QEMU_EFI_VARS:-$share/${vm.vars}}
        [ -r "$template" ] || { echo "UEFI variables template not found: $template (set QEMU_EFI_VARS)" >&2; exit 1; }
        mkdir -p "$(dirname "$vars")"
        cp "$template" "$vars"
        chmod u+w "$vars"
      fi
      set -- -drive "if=pflash,format=raw,unit=1,file=$vars" "$@"
    '' else ''
      # Optional persistent UEFI variable store (set ENEWALD_EFI_VARS=<file>)
      if [ -n "''${ENEWALD_EFI_VARS:-}" ]; then
        if [ ! -e "$ENEWALD_EFI_VARS" ]; then
          template=''${QEMU_EFI_VARS:-$share/edk2-arm-vars.fd}
          [ -r "$template" ] || { echo "UEFI variables template not found: $template (set QEMU_EFI_VARS)" >&2; exit 1; }
          mkdir -p "$(dirname "$ENEWALD_EFI_VARS")"
          cp "$template" "$ENEWALD_EFI_VARS"
          chmod u+w "$ENEWALD_EFI_VARS"
        fi
        set -- -drive "if=pflash,format=raw,unit=1,file=$ENEWALD_EFI_VARS" "$@"
      fi
    ''}
    if [ -n "''${ENEWALD_LINUX_DISK:-}" ]; then
      set -- -drive "if=none,id=linuxhd,format=raw,file=$ENEWALD_LINUX_DISK" -device virtio-blk-pci,drive=linuxhd "$@"
    fi
    accel="-accel tcg -cpu ${vm.cpu}"
    case "$(uname -s)-$(uname -m)" in
    ${lib.concatStrings (lib.mapAttrsToList (k: a: ''
      ${k}) if [ "${a}" != kvm ] || [ -w /dev/kvm ]; then accel="-accel ${a} -cpu host"; fi ;;
    '') vm.native)}
    esac
    ${media}
    exec "$qemu" -M ${vm.machine} $accel -m ''${MEM:-1G} -smp ''${SMP:-2} -nographic \
      -netdev "user,id=n0${lib.optionalString ssh ",hostfwd=tcp:127.0.0.1:\${SSH_PORT:-2222}-:22"}''${ENEWALD_HOSTFWD:+,hostfwd=$ENEWALD_HOSTFWD}" -device virtio-net-pci,netdev=n0 \
      "$@"
  '';
  isoMedia = ''
    iso="$here/${isoName}"
    # ENEWALD_HOSTFWD=tcp:127.0.0.1:8080-:80: forward one more host port.
    # ENEWALD_DISK=<file>: a disk to install onto (enewald-install vtbd0) or,
    # with ENEWALD_BOOT=disk, to boot the installed system from (no ISO).
    # It replaces the data disk: an installed system keeps /var on its root.
    if [ -n "''${ENEWALD_DISK:-}" ]; then
      [ -e "$ENEWALD_DISK" ] || { truncate -s "''${DISK_SIZE:-4G}" "$ENEWALD_DISK"; echo "created disk $ENEWALD_DISK" >&2; }
      set -- -drive "if=none,id=hd,format=raw,file=$ENEWALD_DISK" -device virtio-blk-pci,drive=hd "$@"
    ${lib.optionalString persist ''
    else
      # The data disk (/var, /root); made on first use, formatted by the guest.
      # A smaller one is extended to DATA_SIZE (never shrunk); the guest
      # grows its filesystem at boot.
      data=''${ENEWALD_DATA:-$PWD/${name}-data.img}
      size=''${DATA_SIZE:-${image.data_size or "1G"}}
      n=''${size%[KkMmGgTt]}
      case $size in
        *[Kk]) want=$((n * 1024)) ;; *[Mm]) want=$((n * 1048576)) ;;
        *[Gg]) want=$((n * 1073741824)) ;; *[Tt]) want=$((n * 1099511627776)) ;; *) want=$n ;;
      esac
      if [ ! -e "$data" ]; then
        truncate -s "$want" "$data"; echo "created data disk $data ($size)" >&2
      elif [ "$(wc -c <"$data" | tr -d ' ')" -lt "$want" ]; then
        truncate -s "$want" "$data"; echo "extended data disk $data to $size" >&2
      fi
      set -- -drive "if=none,id=data,format=raw,file=$data" -device virtio-blk-pci,drive=data "$@"
    ''}
    fi
    if [ "''${ENEWALD_BOOT:-}" != disk ]; then
      set -- -drive "if=none,id=cd,format=raw,readonly=on,media=cdrom,file=$iso" \
        -device virtio-scsi-pci -device scsi-cd,drive=cd "$@"
    fi

  '';
  diskMedia = ''
    # ENEWALD_HOSTFWD=tcp:127.0.0.1:8080-:80: forward one more host port.
    # ENEWALD_DISK=<file>: the machine's disk, a writable copy of the image
    # made on first use and grown to DISK_SIZE (default 8G); the system grows
    # its root partition and filesystem to fit at boot.
    d=''${ENEWALD_DISK:-$PWD/${diskName}}
    if [ ! -e "$d" ]; then
      cp "$here/${diskName}" "$d"
      chmod u+w "$d"
      truncate -s ''${DISK_SIZE:-8G} "$d"
      echo "created $d from the image" >&2
    fi
    set -- -drive "if=none,id=hd,format=raw,file=$d" -device virtio-blk-pci,drive=hd "$@"

  '';

  generationsJson = builtins.toJSON {
    default = defaultN;
    generations = map (g: { inherit (g) n; system = "${g.system}"; }) generations;
  };

  # enewald's native store database for the image's store (src/native/mod.rs):
  # one record per path, `nix/var/enewald/db/<hash>.json`, from the closure's
  # exportReferencesGraph (narHash is `sha256:<nix32>`, as the records want).
  # With it, an enewald on the machine sees the store as valid: it substitutes
  # only what's missing, switches and collects garbage without Nix.
  storeDb = bp.stdenvNoCC.mkDerivation {
    name = "${name}-store-db";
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

  # --- image.type = "disk": the installed layout as a GPT disk image -----------------
  # What enewald-install writes, built on the build host: an EFI system
  # partition with the loader and a UFS root (makefs) with every generation,
  # joined by mkimg. Write it to a disk (dd) or boot it; rc grows the root
  # partition and filesystem to the disk's size at boot.
  diskName = "${name}-${hp.parsed.cpu.name}.img";
  diskImage = bp.runCommand "${name}-${hp.parsed.cpu.name}-disk" {
    nativeBuildInputs = [ bp.freebsd.makefs bp.freebsd.mkimg bp.dosfstools bp.mtools bp.findutils ];
    passthru = { inherit kernel loader openrc userland system; };
    meta.description = "${name} disk image (FreeBSD kernel, ${init})";
  } ''
    set -eu
    mkdir -p root/nix/store root/nix/var/enewald/generations root/nix/var/enewald/closures \
      root/libexec root/boot root/dev root/tmp root/var root/run/openrc root/proc root/mnt root/system${linuxDirs}
    ln -s /var/root root/root
    ln -s /var/home root/home
    for d in bin sbin usr etc; do ln -s /system/current/$d root/$d; done
    while read -r p; do cp -a "$p" root/nix/store/; done < ${closure}/store-paths
    cp -r ${storeDb}/db root/nix/var/enewald/db
    ${lib.concatMapStrings (g: ''
      ln -s ${g.system} root/nix/var/enewald/generations/${toString g.n}
      cp ${bp.closureInfo { rootPaths = [ g.system ]; }}/store-paths root/nix/var/enewald/closures/${baseNameOf (toString g.system)}
      mkdir -p root/boot/${genName g}
      cp -L ${g.system}/kernel/* root/boot/${genName g}/
    '') generations}
    cp -P ${defaultGen.system}/libexec/* root/libexec/
    cp ${defaultGen.system}/enewald-stage1 root/enewald-init
    chmod 555 root/enewald-init
    touch root/enewald-installed

    efi=$(find ${loader} -name loader.efi -o -name loader_lua.efi | head -1)
    cp -r "$(find ${loader} -type d -name lua | head -1)" root/boot/lua
    cp -r "$(find ${loader} -type d -name defaults | head -1)" root/boot/defaults
    if [ -e ${defaultGen.system}/loader.conf ]; then
      cp ${defaultGen.system}/loader.conf root/boot/loader.conf
    else  # a generation from before systems carried it
      sed -e '/^vfs.root.mountfrom=/d' -e '/^kernel=/d' -e '/^kernels=/d' -e '/^kernels_autodetect=/d' \
        ${bp.writeText "loader.conf" loaderConf} > root/boot/loader.conf
      echo 'vfs.root.mountfrom="ufs:/dev/ufs/${rootLabel}"' >> root/boot/loader.conf
    fi
    printf 'kernel="gen-%s"\nkernels="%s"\nkernels_autodetect="NO"\n' ${toString defaultN} \
      "${lib.concatMapStringsSep " " genName generations}" > root/boot/loader.conf.local

    # the root filesystem: everything owned by root, 25% + 256 MB free
    (cd root && { echo '#mtree'; echo '/set uid=0 gid=0';
      find . -printf '%p %y\n' | sed -e 's/ d$/ type=dir/' -e 's/ f$/ type=file/' -e 's/ l$/ type=link/'; }) > root.mtree
    size=$(( $(du -sm root | cut -f1) * 5 / 4 + 256 ))
    makefs -t ffs -F root.mtree -s ''${size}m -o version=2,softupdates=1,label=${rootLabel} root.ufs root
    # the EFI system partition (reserve room for FreeBSD loader + Linux UKIs)
    truncate -s ${toString espSizeMiB}M esp.img
    mkfs.vfat -n EFISYS esp.img >/dev/null
    mmd -i esp.img ::/EFI ::/EFI/BOOT ::/EFI/freebsd
    mcopy -i esp.img "$efi" ::/EFI/freebsd/loader.efi
    ${if grubLoader then ''
      # GRUB's menu owns the fallback path; it chainloads the loader above
      mmd -i esp.img ::/EFI/enewald
      mcopy -i esp.img ${grub}/${grub.file} ::/EFI/enewald/${grub.file}
      mcopy -i esp.img ${grub}/grub.cfg ::/EFI/enewald/grub.cfg
      mcopy -i esp.img ${grub}/${grub.file} ::/EFI/BOOT/BOOT${efiArch}.EFI
    '' else ''
      mcopy -i esp.img "$efi" ::/EFI/BOOT/BOOT${efiArch}.EFI
    ''}

    mkdir -p $out/bin
    mkimg -s gpt -p efi/enewald-efi:=esp.img -p freebsd-ufs/enewald-root:=root.ufs -o $out/${diskName}
    cp ${bp.writeScript "run-enewald-vm" (runnerFor diskMedia)} $out/bin/run-enewald-vm
    echo "${diskName}" > $out/disk-name
    cp ${closure}/store-paths $out/closure.txt
    cat > $out/manifest.json <<'EOF'
${builtins.toJSON {
  version = 1;
  backend = "freebsd";
  target = hp.config;
  system = "${hp.parsed.cpu.name}-freebsd";
  arch = hp.parsed.cpu.name;
  os = "freebsd";
  libc = hp.libc;
  inherit init name hostname;
  disk = diskName;
  generation = defaultN;
  generations = map (g: { inherit (g) n; system = "${g.system}"; bootDir = "/boot/${genName g}"; }) generations;
  closure = { file = "closure.txt"; };
  bootArtifacts = {
    type = "freebsd-loader";
    espMiB = espSizeMiB;
    loader = "EFI/freebsd/loader.efi";
    fallbackEfi = "EFI/BOOT/BOOT${efiArch}.EFI";
    bootDir = "/boot/${genName defaultGen}";
  } // lib.optionalAttrs grubLoader { menu = "grub"; grub = "EFI/enewald/${grub.file}"; grubCfg = "EFI/enewald/grub.cfg"; };
}}
EOF
  '';
in
if (image.type or "iso") == "disk" then diskImage else
bp.runCommand "${name}-${hp.parsed.cpu.name}-iso" {
  nativeBuildInputs = [ bp.xorriso bp.dosfstools bp.mtools bp.findutils ];
  passthru = { inherit kernel loader openrc userland system; };
  meta.description = "${name} bootable ISO (FreeBSD kernel, ${init})";
} ''
  set -eu
  mkdir -p root/nix/store root/libexec root/lib root/boot root/dev root/tmp root/var \
    root/run/openrc root/proc root/mnt root/system${linuxDirs}
  ln -s /var/root root/root
  ln -s /var/home root/home

  # --- the store: every generation's closure ---------------------------------------
  while read -r p; do cp -a "$p" root/nix/store/; done < ${closure}/store-paths
  # enewald's records of it (enewald-install copies them: the installed
  # store reuses what the ISO has instead of substituting it)
  mkdir -p root/nix/var/enewald
  cp -r ${storeDb}/db root/nix/var/enewald/db
  # each generation's own closure (enewald-install copies them for enewald-gc)
  mkdir -p root/nix/var/enewald/closures
  ${lib.concatMapStrings (g: ''
    cp ${bp.closureInfo { rootPaths = [ g.system ]; }}/store-paths root/nix/var/enewald/closures/${baseNameOf (toString g.system)}
  '') generations}

  # --- the FHS tree: the booted generation's (see /enewald-init) --------------------
  for d in bin sbin usr etc; do ln -s /system/current/$d root/$d; done
  # The run-time linker must resolve before /system is mounted (stage 1 is
  # dynamically linked too): the default generation's, as real links.
  cp -P ${defaultGen.system}/libexec/* root/libexec/
  cp ${stage1} root/enewald-init
  chmod 555 root/enewald-init
  echo '${generationsJson}' > root/boot/enewald-generations.json

  # --- /boot: loader scripts, one kernel directory per generation -------------------
  efi=$(find ${loader} -name loader.efi -o -name loader_lua.efi | head -1)
  [ -n "$efi" ] || { echo "no loader.efi in ${loader}" >&2; exit 1; }
  luadir=$(find ${loader} -type d -name lua | head -1)
  defaults=$(find ${loader} -type d -name defaults | head -1)
  cp -r "$luadir" root/boot/lua
  cp -r "$defaults" root/boot/defaults
  cp "$efi" root/boot/loader.efi   # for enewald-install
  ${lib.concatMapStrings (g: ''
    mkdir -p root/boot/${genName g}
    cp -L ${g.system}/kernel/* root/boot/${genName g}/
  '') generations}
  cp ${bp.writeText "loader.conf" loaderConf} root/boot/loader.conf

  # --- EFI system partition image -----------------------------------------------
  truncate -s 4M efiboot.img
  mkfs.vfat -n EFIBOOT efiboot.img >/dev/null
  mmd -i efiboot.img ::/EFI ::/EFI/BOOT
  mcopy -i efiboot.img "$efi" ::/EFI/BOOT/BOOT${efiArch}.EFI
  cp efiboot.img root/efiboot.img

  # --- ISO 9660 + Rock Ridge, El Torito EFI boot entry ----------------------------
  # FreeBSD's cd9660 doesn't read Rock Ridge data continued outside the
  # directory record (a "CE" area): entries with a long name and a long
  # symlink target (/sbin/start-stop-daemon -> /nix/store/...) then show up
  # under their bare ISO 9660 name (START_STOP_DAEMON.;1). Keep every record
  # within 255 bytes: 8.3 base names without versions or forced dots (the
  # Rock Ridge names are what FreeBSD shows), no deep directory relocation.
  # -r: every file owned by root, read-only. (makefs -t cd9660 had the same
  # problem: it made 1170 of libc's nls catalogs unreadable, then parts of
  # the system once it grew.)
  mkdir -p $out
  xorriso -as mkisofs -quiet -iso-level 1 -D -N -d -r \
    -V ${label} -publisher enewald \
    -e efiboot.img -no-emul-boot \
    -o $out/${isoName} root

  # --- runner (uses the host's qemu from PATH; `enewald run` provides it) ---------
  mkdir -p $out/bin
  cp ${bp.writeScript "run-enewald-vm" (runnerFor isoMedia)} $out/bin/run-enewald-vm
  echo "${isoName}" > $out/iso-name
''
