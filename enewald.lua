-- enewald, built by enewald (bootstrap2.md, Phase 1): the locked nixpkgs'
-- rustc, the crates in Cargo.lock, and this repo's git-tracked files.
--   enewald build enewald.lua -o result-enewald
--   enewald build enewald.lua --system aarch64-linux
-- `--set repro=<salt>` builds a twin that differs only by an unused variable:
-- a second, independent build to compare with the first (`nix-store --check`
-- can't send a check to a remote builder). See bootstrap/repro-check.sh.
-- For enewaldOS (machines/enewaldos, which takes the binary pinned in the lock):
--   enewald build enewald.lua --system aarch64-linux --target aarch64-freebsd
return std.system {
  -- nixpkgs marks some FreeBSD build tools FreeBSD-only (a --target
  -- aarch64-freebsd build); this changes no derivation, only meta checks
  nixpkgs = { config = { allowUnsupportedSystem = true } },
  options = {
    repro = std.option{ type = std.types.string, default = "" },
    -- A static (musl) enewald: the seed for a machine with no Nix
    -- (self-hosting.md, Phase 5). Linux only.
    static = std.option{ type = std.types.bool, default = false },
  },
  packages = function(flags)
    local set = flags.static and nixpkgs.pkgsStatic or nixpkgs
    local p = set.enewald:override{ src = std.source(".") }
    if flags.repro ~= "" then p = p:appendAttrs{ env = { ENEWALD_REPRO_SALT = flags.repro } } end
    return { enewald = p }
  end,
}
