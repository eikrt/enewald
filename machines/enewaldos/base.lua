-- The enewaldOS machine without its identity: FreeBSD, OpenRC and enewald,
-- as an installed system (a GPT disk image), with sshd, DHCP and the
-- machine's own config. config.lua adds a demo user and flags on top;
-- `enewald install` writes a config.lua that imports this from the answers.
return std.module {
  -- Built on the aarch64-linux builder, cross-compiled to aarch64 FreeBSD.
  platform = { system = "aarch64-linux", cross = "aarch64-freebsd" },
  -- nixpkgs marks FreeBSD build tools (vtfontcvt, makefs, ...) FreeBSD-only,
  -- but they cross-build fine from Linux.
  nixpkgs = { config = { allowUnsupportedSystem = true } },

  packages = function()
    return {
      -- the FreeBSD base userland (sh, ls, cp, ps, ...) and native enewald.* packages
      bin = enewald["freebsd-bin"],
      dmesg = enewald["freebsd-dmesg"],
      sysctl = enewald["freebsd-sysctl"],
      ifconfig = enewald["freebsd-ifconfig"],
      syslogd = enewald["freebsd-syslogd"],
      openrc = enewald.openrc,
      ping = enewald["freebsd-ping"],
      netstat = enewald["freebsd-netstat"],
      coreutils = enewald.coreutils,
      less = enewald.less,
      vim = enewald.vim,
      -- std.source lists a config's tracked files with `git ls-files`
      git = enewald.git,
      -- the image's sshd and DHCP client, plus CLI tools from pkgs/by-name
      openssh = enewald.openssh,
      dhcpcd = enewald.dhcpcd,
      cowsay = enewald.cowsay,
      fastfetch = enewald.fastfetch,
    }
  end,

  image = {
    type = "disk",
    -- Run same-CPU Linux build jobs in FreeBSD jails.
    linux = { packages = {} },
    init = "openrc",
    name = "enewaldOS",
    hostname = std.mkDefault("enewald"),
    services = { syslogd = true },
    console = "serial",
    autologin = false,
    network = std.mkDefault("dhcp"),
    ssh = true,
    -- enewald and enewald-eval: the binary pinned in enewald.lock
    enewald = "locked",
    -- this directory, shipped so the machine can rebuild itself
    config = std.source("."),
    -- the builder's harmonia (cache_port), reached through QEMU's user network
    substituters = { "http://10.0.2.2:31180" },
  },
}
