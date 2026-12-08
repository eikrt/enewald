-- One package from three sources, side by side (source.md). The keys are the
-- entries' names; the source roots say where each comes from:
--   enewald.x         recipes/x.lua, substituted if a cache has it, else built
--   enewald_bin.x     the same recipe, only from a binary cache (never built here)
--   enewald_source.x  the same recipe, always built here
--   nixpkgs.x         the pinned nixpkgs (nixpkgs_bin.x: never built here)
-- hello and hello_bin are the same derivation: enewald_bin needs it published
-- (`enewald publish`) first, or the build stops before downloading anything.
return std.system {
  options = {},
  packages = function()
    return {
      hello     = enewald.hello,
      hello_bin = enewald_bin.hello,
      hello_nix = nixpkgs.hello,
    }
  end,
}
