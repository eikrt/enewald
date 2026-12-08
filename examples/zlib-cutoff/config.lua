-- Rebuild-cascade demo: replace zlib system-wide with a patched build.
--
-- `enewald build config.lua` builds the old and new zlib and compares their ABI.
-- If they're compatible, the dependents below are taken unchanged from the binary
-- cache and only their references to zlib are rewritten (a graft). Otherwise
-- everything that depends on zlib is rebuilt (`--cutoff rebuild` forces that).
--
-- Select the patch with the `zlib_patch` flag (try "breaking").
local patches = {
  ["impl-only"] = "patches/zlib-impl-only.patch",  -- code change, same ABI
  additive      = "patches/zlib-additive.patch",   -- new exported function
  breaking      = "patches/zlib-breaking.patch",   -- exported function renamed
}

return std.system {
  options = {
    -- a store name of another length, as a version bump would give
    -- (zlib-1.3.1 -> zlib-enewald-1.3.1): the graft goes through an alias
    zlib_rename = std.option{ type = std.types.bool, default = false,
      doc = "Rename the replacement (longer store name)" },
    zlib_patch = std.option{
      type = std.types.enum{ "none", "impl-only", "additive", "breaking" },
      default = "impl-only",
      doc = "Which zlib patch to apply system-wide",
    },
  },

  replace = function(flags)
    if flags.zlib_patch == "none" then return {} end
    return {
      zlib = flags.zlib_rename
        and nixpkgs.zlib:appendAttrs{ patches = { std.path(patches[flags.zlib_patch]) } }:overrideAttrs{ pname = "zlib-enewald" }
        or nixpkgs.zlib:appendAttrs{ patches = { std.path(patches[flags.zlib_patch]) } },
    }
  end,

  packages = function(flags)
    return {
      pigz = nixpkgs.pigz,       -- parallel gzip, links libz
      libpng = nixpkgs.libpng,   -- links libz
      file = nixpkgs.file,       -- libmagic links libz
      curl = nixpkgs.curl,       -- links libz, and so do several of its dependencies
    }
  end,
}
