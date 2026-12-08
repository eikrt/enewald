-- A Linux machine with no Nix (self-hosting.md, Phase 5): static programs and
-- a static enewald seed, booted by QEMU. Inside, enewald builds enewald.
--   enewald run selfhost.lua            # build and boot (hvf on a Mac)
--   ssh -p 31130 -i ~/.local/share/enewald/selfhost/enewald-selfhost/ssh/builder_ed25519 builder@localhost
return std.system {
  options = {
    cores = std.option{ type = std.types.int, default = 4 },
    memory = std.option{ type = std.types.int, default = 4096 },
    disk = std.option{ type = std.types.int, default = 40960 },  -- MiB
    ssh_port = std.option{ type = std.types.int, default = 31130 },
    -- "locked": the seed pinned in enewald.lock (`enewald pin-seed`),
    -- substituted from the cache; "tree": a static enewald built from this tree.
    seed = std.option{ type = std.types.enum{ "locked", "tree" }, default = "locked" },
  },
  packages = function() return {} end,
  image = function(flags)
    return {
      type = "selfhost",
      kernel = "linux",
      name = "enewald-selfhost",
      selfhost = {
        cores = flags.cores,
        memory = flags.memory,
        disk = flags.disk,
        ssh_port = flags.ssh_port,
        seed = flags.seed == "tree" and nixpkgs.pkgsStatic.enewald:override{ src = std.source(".") } or "locked",
      },
    }
  end,
}
