-- The enewaldOS desktop machine without its identity: machines/enewaldos'
-- base (common.lua, aarch64-freebsd cross target) plus the Sway desktop
-- (modules/sway.lua). A config's imports stay inside its own directory (it
-- is what the machine ships as /etc/enewald/config), so common.lua and
-- identity.lua are copies of machines/enewaldos' (with the desktop's name
-- and hostname).
return std.module {
  imports = { "common", "modules/sway" },

  -- Built on the aarch64-linux builder, cross-compiled to aarch64 FreeBSD.
  platform = { system = "aarch64-linux", cross = "aarch64-freebsd" },
  -- nixpkgs marks FreeBSD build tools (vtfontcvt, makefs, ...) and some of
  -- the desktop's libraries Linux- or FreeBSD-only, but they cross-build.
  nixpkgs = { config = { allowUnsupportedSystem = true } },

  image = {
    backend = "freebsd",
    -- Run same-CPU Linux build jobs in FreeBSD jails.
    linux = { packages = {} },
  },
}
