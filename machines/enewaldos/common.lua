-- Shared enewaldOS base module: common package intents and image defaults for
-- both FreeBSD (base.lua / config.lua) and Linux (linux.lua). OS-specific
-- packages and services are chosen from the resolved `platform.os`.
return std.module {
  packages = function(_, platform)
    if platform.os == "freebsd" then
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
    end
    return {
      openrc = enewald.openrc,
      coreutils = nixpkgs.coreutils,
      less = nixpkgs.less,
      vim = nixpkgs.vim,
      git = nixpkgs.gitMinimal,
      openssh = nixpkgs.openssh,
      dhcpcd = nixpkgs.dhcpcd,
      cowsay = nixpkgs.cowsay,
      fastfetch = nixpkgs.fastfetch,
      util_linux = nixpkgs["util-linux"],
      iproute2 = nixpkgs.iproute2,
      iputils = nixpkgs.iputils,
      efibootmgr = nixpkgs.efibootmgr,
      e2fsprogs = nixpkgs.e2fsprogs,
      kmod = nixpkgs.kmod,
      procps = nixpkgs.procps,
      bash = nixpkgs.bash,
    }
  end,

  image = function(_, platform)
    return {
      type = "disk",
      init = "openrc",
      name = "enewaldOS",
      hostname = std.mkDefault("enewald"),
      services = platform.os == "freebsd" and { syslogd = true } or {},
      console = "serial",
      autologin = false,
      network = std.mkDefault("dhcp"),
      ssh = true,
      -- enewald and enewald-eval: the binary pinned in enewald.lock for this target
      enewald = "locked",
      -- this directory, shipped so the machine can rebuild itself
      config = std.source("."),
      -- the builder's harmonia (cache_port), reached through QEMU's user network
      substituters = { "http://10.0.2.2:31180" },
    }
  end,
}
