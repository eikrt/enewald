-- The enewaldOS FreeBSD machine base without its identity: imports common.lua
-- and selects the aarch64-freebsd cross target and FreeBSD Linuxulator support.
-- config.lua adds identity.lua on top; `enewald install` writes a config.lua
-- that imports this from the answers.
return std.module {
  imports = { "common" },

  -- Built on the aarch64-linux builder, cross-compiled to aarch64 FreeBSD.
  platform = { system = "aarch64-linux", cross = "aarch64-freebsd" },
  -- nixpkgs marks FreeBSD build tools (vtfontcvt, makefs, ...) FreeBSD-only,
  -- but they cross-build fine from Linux.
  nixpkgs = { config = { allowUnsupportedSystem = true } },

  image = {
    backend = "freebsd",
    -- Run same-CPU Linux build jobs in FreeBSD jails.
    linux = { packages = {} },
  },
}
