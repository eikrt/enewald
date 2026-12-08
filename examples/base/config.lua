-- Milestone 4: a small base system, native on aarch64-linux or cross-compiled to
-- an unusual target.
--
--   enewald build config.lua --smoke --keep-going --report status-native.json
--   enewald build config.lua --target s390x --smoke --keep-going --report status-s390x.json
--
-- The platform is chosen before flags, because arch profiles (which set flags) are
-- picked by it: profiles/arch/<target>.lua.
local bool = "bool"

-- Packages known not to build or run on a target: Gentoo-style keyword masks,
-- maintained from `--report` results.
local masks = require("masks")

return std.system {
  platform = { system = "aarch64-linux" },

  options = {
    nls     = std.option{ type = bool, default = true,  doc = "Translations" },
    systemd = std.option{ type = bool, default = false, doc = "systemd integration" },
    ncurses = std.option{ type = bool, default = true,  doc = "Terminal UI support" },
  },
  profiles = function(platform)
    return { "profiles/base", "profiles/arch/" .. platform.target }
  end,
  useFlags = true,

  -- Smoke-test false negatives (`--version`/`--help` can't judge these).
  smokeIgnore = {
    coreutils = { "false" },              -- exits 1 by design
    bzip2 = { "bzip2recover" },           -- no --version / --help
    ["util-linux"] = { "chmem" },         -- needs real memory-hotplug hardware
    openssl = { "c_rehash" },             -- cross: wrapper for `openssl rehash`, which rejects --version
  },

  packages = function(flags, platform)
    local names = {
      "bash", "coreutils", "findutils", "diffutils", "gnugrep", "gnused", "gawk",
      "gnutar", "gzip", "xz", "bzip2", "zstd", "zlib", "openssl", "curlMinimal",
      "file", "less", "util-linux",
    }
    local masked = masks[platform.target] or {}
    local pkgs = {}
    for _, n in ipairs(names) do
      if not masked[n] then pkgs[n] = nixpkgs[n] end
    end
    return pkgs
  end,
}
