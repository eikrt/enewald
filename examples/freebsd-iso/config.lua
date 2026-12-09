-- enewaldOS: a bootable ISO for qemu-aarch64.
-- FreeBSD 15 kernel, booted by FreeBSD's loader.efi straight from UEFI (no
-- GRUB), OpenRC as the service manager, and the packages below on a read-only
-- root with a Nix-style /nix/store.
--
--   enewald build examples/freebsd-iso/config.lua -o result
--   enewald run   examples/freebsd-iso/config.lua          # boots it in QEMU
--
-- Optional parts are modules in modules/, imported by their own entry
-- configs: jellyfin.lua is this config plus modules/jellyfin.lua.
return std.system {
  -- Built on the aarch64-linux builder, cross-compiled to aarch64 FreeBSD.
  platform = { system = "aarch64-linux", cross = "aarch64-freebsd" },
  -- nixpkgs marks FreeBSD build tools (vtfontcvt, makefs, ...) FreeBSD-only,
  -- but they cross-build fine from Linux.
  nixpkgs = { config = { allowUnsupportedSystem = true } },

  options = {
    hostname = std.option{ type = std.types.string, default = "enewald" },
    image_type = std.option{ type = std.types.enum{ "iso", "disk" }, default = "iso",
      doc = "iso: a live image with enewald-install; disk: the installed system as a GPT disk image" },
    syslog = std.option{ type = std.types.bool, default = true, doc = "Run syslogd (OpenRC default runlevel)" },
    network = std.option{ type = std.types.enum{ "none", "dhcp" }, default = "dhcp",
      doc = "Configure the first NIC with dhcpcd (from nixpkgs) at boot" },
    ssh = std.option{ type = std.types.bool, default = true,
      doc = "Run sshd (from nixpkgs); root logs in with ssh_key only" },
    ssh_key = std.option{ type = std.types.string, default = "",
      doc = "Public key allowed to log in as root, e.g. --set \"ssh_key=$(cat ~/.ssh/id_ed25519.pub)\"" },
    persist = std.option{ type = std.types.bool, default = false,
      doc = "Keep /var and /root on a data disk (the runner creates ./enewaldOS-data.img)" },
    autologin = std.option{ type = std.types.bool, default = false,
      doc = "Root shell on the console without logging in; false: getty + login(1) with PAM" },
    user = std.option{ type = std.types.string, default = "enewald",
      doc = "Name of the demo user (in wheel, so it may `su`); empty for none" },
    user_password = std.option{ type = std.types.string,
      -- `openssl passwd -6 enewald`: a demo password for a local VM. ssh never
      -- accepts passwords; set your own hash for anything else.
      default = "$6$enewaldos$MQ5Xh4BiNVpzo1MESgRNKFXean79FbPSs73ffIPTq8wgHv5hWipAgKv4mupXkxaY0w9ra3yq3SbkXcizCOIoC/",
      doc = "crypt(3) hash of the user's password (e.g. `openssl passwd -6`)" },
    loader_conf = std.option{ type = std.types.string, default = "",
      doc = "Extra loader.conf lines, e.g. --set 'loader_conf=boot_verbose=\"YES\"'" },
    root_password = std.option{ type = std.types.string, default = "",
      doc = "crypt(3) hash of root's password; empty: no password (console only)" },
    web = std.option{ type = std.types.bool, default = false,
      doc = "Serve /var/www with lighttpd on port 80 (enewald run: ENEWALD_HOSTFWD=tcp:127.0.0.1:8080-:80)" },
    fido = std.option{ type = std.types.bool, default = false,
      doc = "FIDO/U2F security keys in ssh" },
    pam = std.option{ type = std.types.bool, default = false,
      doc = "PAM in openssh/lighttpd: linux-pam, so masked (reported) on FreeBSD" },
    heartbeat = std.option{ type = std.types.bool, default = false,
      doc = "A supervised demo daemon: appends the time to /var/tmp/heartbeat every 5 s" },
    jails = std.option{ type = std.types.bool, default = false,
      doc = "Two jails: web (lighttpd on its own address 10.0.2.20, serving the host's /var/www read-only; " ..
        "enewald run: ENEWALD_HOSTFWD=tcp:127.0.0.1:8081-10.0.2.20:80) and tick (a daemon, no network, kept /var)" },
    vnet_jail = std.option{ type = std.types.bool, default = false,
      doc = "A vnet jail edge: its own network stack (an epair on bridge0 with vtnet0), lighttpd on " ..
        "10.0.2.23 serving the host's /var/www (enewald run: ENEWALD_HOSTFWD=tcp:127.0.0.1:8083-10.0.2.23:80)" },
    linux = std.option{ type = std.types.bool, default = false,
      doc = "Linux programs from aarch64-linux nixpkgs under the Linuxulator, in /linux/bin" },
    linux_jail = std.option{ type = std.types.bool, default = false,
      doc = "A Linux jail kv: Linux nixpkgs' redis on its own address 10.0.2.21 (jexec kv /linux/bin/redis-cli ping)" },
    redis = std.option{ type = std.types.bool, default = false,
      doc = "Linux nixpkgs' redis as a supervised service on 127.0.0.1:6379 (implies linux)" },
  },

  packages = function()
    return {
      -- the FreeBSD base userland (sh, ls, cp, ps, ...), tools and OpenRC
      bin = nixpkgs.freebsd.bin,
      sysctl = nixpkgs.freebsd.sysctl,
      ifconfig = nixpkgs.freebsd.ifconfig,
      syslogd = nixpkgs.freebsd.syslogd,
      openrc = enewald.openrc,
      -- straight from nixpkgs, cross-compiled to aarch64 FreeBSD
      coreutils = nixpkgs.coreutils,
      vim = nixpkgs.vim,
      ping = nixpkgs.freebsd.ping,
      netstat = nixpkgs.freebsd.netstat,
      -- system information. nixpkgs always builds it against chafa,
      -- ImageMagick and sqlite: the first two only draw images and are heavy
      -- to cross-build, sqlite's tcl doesn't link for FreeBSD, and sqlite only
      -- counts packages of databases (pkg, rpm) enewaldOS doesn't have.
      -- nixpkgs' postPatch would point the shell completions at a target
      -- python3 (and so cross-build Python); they keep calling plain
      -- `python3`. FreeBSD's libbluetooth isn't in nixpkgs: the bluetooth
      -- module becomes fastfetch's "not supported" stub.
      fastfetch = nixpkgs["fastfetch-unwrapped"]
        :overrideAttrs{
          buildInputs = { nixpkgs.yyjson, nixpkgs.freebsd.libdevstat, nixpkgs.freebsd.libgeom,
            nixpkgs.freebsd.libusbhid },
          postPatch = [[
            sed -i -e 's|src/detection/bluetooth/bluetooth_bsd.c|src/detection/bluetooth/bluetooth_nosupport.c|' \
              -e '/PRIVATE "bluetooth"/d' CMakeLists.txt
          ]],
        }
        :appendAttrs{ cmakeFlags = { "-DENABLE_CHAFA=OFF", "-DENABLE_IMAGEMAGICK7=OFF", "-DENABLE_SQLITE3=OFF" } },
      -- first-class packages (enewald base): config flags reach them by type,
      -- and the image's sshd and DHCP client are these
      openssh = std.base.openssh,
      dhcpcd = std.base.dhcpcd,
    }
  end,

  image = function(flags)
    -- OpenRC services by name (= true), modules, and supervised daemons
    local services = {}
    if flags.syslog then services.syslogd = true end
    if flags.web then services.lighttpd = { port = 80, root = "/var/www", listing = true } end
    if flags.redis then
      -- a Linux program (from image.linux below) as a supervised daemon
      services.redis = {
        command = "/linux/bin/redis-server",
        -- redis tests the kernel for a Linux arm64 copy-on-write bug through
        -- /proc/self/smaps, which linprocfs lacks; the bug isn't FreeBSD's
        args = { "--bind", "127.0.0.1", "--port", "6379", "--save", "", "--appendonly", "no",
                 "--dir", "/tmp", "--ignore-warnings", "ARM64-COW-BUG" },
        user = "nobody",
        description = "redis (aarch64-linux nixpkgs, under the Linuxulator)",
      }
    end
    if flags.heartbeat then
      services.heartbeat = {
        command = "/bin/sh",
        args = { "-c", "while :; do date >> /var/tmp/heartbeat; sleep 5; done" },
        user = "nobody",
      }
    end
    return {
      type = flags.image_type,
      -- The GENERIC baseline is used by default. Uncomment to add a directive.
      -- kernel = { base = "GENERIC", extra_config = "options KTR" },
      init = "openrc",
      name = "enewaldOS",
      hostname = flags.hostname,
      services = services,
      console = "serial",
      autologin = flags.autologin,
      network = flags.network,
      persist = flags.persist,
      ssh = flags.ssh and flags.network ~= "none",
      authorized_keys = flags.ssh_key ~= "" and { flags.ssh_key } or {},
      root_password = flags.root_password,
      loader_conf = flags.loader_conf ~= "" and flags.loader_conf or nil,
      users = flags.user ~= "" and {
        [flags.user] = {
          uid = 1000,
          groups = { "wheel", "operator", "staff" },
          description = "enewaldOS user",
          password = flags.user_password,
          authorized_keys = flags.ssh_key ~= "" and { flags.ssh_key } or {},
        },
      } or {},
      -- the demo user may `enewald switch` this machine (doas, no password)
      switch_users = flags.user ~= "" and { flags.user } or {},
      -- FreeBSD jails: each a small system of its own, started by OpenRC
      -- (rc-service jail.web restart; jls; jexec web sh)
      jails = (flags.jails or flags.linux_jail or flags.vnet_jail) and {
        web = flags.jails and {
          packages = { nixpkgs.lighttpd },
          services = { lighttpd = { port = 80, root = "/srv/www", listing = true } },
          network = { mode = "ip4", addr = "10.0.2.20/32" },
          mounts = { { host = "/var/www", jail = "/srv/www", ro = true } },
          limits = { maxproc = 64, memoryuse = "256m" },
        } or nil,
        tick = flags.jails and {
          services = {
            tick = { command = "/bin/sh", args = { "-c", "while :; do date >> /var/tmp/tick; sleep 5; done" },
              user = "nobody" },
          },
          network = { mode = "none" },
          persist = true,     -- its /var lives on the host's /var (the data disk with persist)
          depends = { "web" },
        } or nil,
        -- a vnet jail: its own network stack, bridged to the host's uplink
        -- (its own interfaces, routes and sockets; ping needs raw sockets)
        edge = flags.vnet_jail and {
          packages = { nixpkgs.lighttpd, nixpkgs.freebsd.ping, nixpkgs.freebsd.netstat },
          services = { lighttpd = { port = 80, root = "/srv/www", listing = true } },
          network = { mode = "vnet", addr = "10.0.2.23/24", gateway = "10.0.2.2",
            -- pf on the host, on edge's bridge port: only http comes in
            -- (what edge opens itself is answered)
            firewall = { tcp = { 80 } } },
          mounts = { { host = "/var/www", jail = "/srv/www", ro = true } },
          allow = { raw_sockets = true },
        } or nil,
        -- a second vnet jail, its address from QEMU's DHCP server, no firewall
        probe = flags.vnet_jail and {
          packages = { nixpkgs.freebsd.ping },
          network = { mode = "vnet", addr = "dhcp" },
          allow = { raw_sockets = true },
        } or nil,
        -- a Linux jail: Linux programs from aarch64-linux nixpkgs, managed by
        -- the jail's OpenRC, with the Linux /proc and /sys under /compat/linux
        kv = flags.linux_jail and {
          linux = { packages = { nixpkgs.redis } },
          services = {
            redis = { command = "/linux/bin/redis-server",
              -- on the jail's own address, which redis doesn't count as loopback
              args = { "--bind", "0.0.0.0", "--port", "6379", "--save", "", "--appendonly", "no", "--dir", "/tmp",
                       "--protected-mode", "no", "--ignore-warnings", "ARM64-COW-BUG" },
              user = "nobody" },
          },
          network = { mode = "ip4", addr = "10.0.2.21/32" },
        } or nil,
      } or {},
      -- Linux binaries (plain nixpkgs for aarch64-linux, from cache.nixos.org)
      -- run by the FreeBSD kernel; they share /nix/store with the FreeBSD userland
      linux = (flags.linux or flags.redis) and {
        packages = flags.redis and { nixpkgs.hello, nixpkgs.jq, nixpkgs.redis } or { nixpkgs.hello, nixpkgs.jq },
      } or nil,
    }
  end,

  smokeIgnore = { ["*"] = {} },
}
