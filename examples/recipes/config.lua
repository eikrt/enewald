-- Native Enewald recipes from the locked `pkgs/by-name` collection:
--   enewald build examples/recipes/config.lua --system aarch64-linux --target aarch64-freebsd
return std.system {
  options = {},
  packages = function(_, platform)
    local pkgs = {
      -- applications & tools
      hello = enewald.hello,
      cowsay = enewald.cowsay,
      fastfetch = enewald.fastfetch,
      doas = enewald.doas,
      gnugrep = enewald.gnugrep,
      openntpd = enewald.openntpd,
      libarchive = enewald.libarchive,
      lighttpd = enewald.lighttpd,
      coreutils = enewald.coreutils,
      less = enewald.less,
      dhcpcd = enewald.dhcpcd,
      openrc = enewald.openrc,
      openssh = enewald.openssh,
      vim = enewald.vim,
      git = enewald.git,
      -- recursive runtime & library dependencies
      bash = enewald.bash,
      ["bash-noninteractive"] = enewald["bash-noninteractive"],
      bzip2 = enewald.bzip2,
      ["c-ares"] = enewald["c-ares"],
      cmocka = enewald.cmocka,
      curl = enewald.curl,
      db = enewald.db,
      ["dns-root-data"] = enewald["dns-root-data"],
      expat = enewald.expat,
      file = enewald.file,
      gawk = enewald.gawk,
      gmp = enewald.gmp,
      hidapi = enewald.hidapi,
      hwdata = enewald.hwdata,
      krb5 = enewald.krb5,
      ldns = enewald.ldns,
      libcbor = enewald.libcbor,
      libedit = enewald.libedit,
      libev = enewald.libev,
      libfido2 = enewald.libfido2,
      libiconv = enewald.libiconv,
      libressl = enewald.libressl,
      libssh2 = enewald.libssh2,
      libusb = enewald.libusb,
      libxcrypt = enewald.libxcrypt,
      libxml2 = enewald.libxml2,
      lzo = enewald.lzo,
      ncurses = enewald.ncurses,
      nghttp2 = enewald.nghttp2,
      openpam = enewald.openpam,
      openssl = enewald.openssl,
      pam = enewald.pam,
      pcre2 = enewald.pcre2,
      pcsclite = enewald.pcsclite,
      readline = enewald.readline,
      which = enewald.which,
      xz = enewald.xz,
      yyjson = enewald.yyjson,
      zlib = enewald.zlib,
      ["zlib-ng"] = enewald["zlib-ng"],
      zstd = enewald.zstd,
    }
    if platform.os == "freebsd" then
      for _, name in ipairs({
        "bin", "mount", "umount", "mount-cd9660", "mount-msdosfs", "login",
        "su", "pwd-mkdb", "chroot", "swapon", "newfs-msdos", "growfs",
        "fsck", "fsck-ffs", "geom", "newfs",
      }) do
        pkgs["freebsd-" .. name] = enewald["freebsd-" .. name]
      end
      pkgs["freebsd-dmesg"] = enewald["freebsd-dmesg"]
      pkgs["freebsd-ifconfig"] = enewald["freebsd-ifconfig"]
      pkgs["freebsd-netstat"] = enewald["freebsd-netstat"]
      pkgs["freebsd-sysctl"] = enewald["freebsd-sysctl"]
      pkgs["freebsd-ping"] = enewald["freebsd-ping"]
      pkgs["freebsd-syslogd"] = enewald["freebsd-syslogd"]
    elseif platform.os == "linux" then
      pkgs.acl = enewald.acl
      pkgs.attr = enewald.attr
      pkgs.keyutils = enewald.keyutils
      pkgs["libudev-zero"] = enewald["libudev-zero"]
      pkgs["linux-pam"] = enewald["linux-pam"]
    end
    return pkgs
  end,
}
