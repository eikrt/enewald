-- The Linux build VM for this Mac, as an enewald product (bootstrap2.md, Phase 3):
-- NixOS from the locked nixpkgs (darwin.linux-builder), with enewald itself
-- built from this repo. It runs next to nix-darwin's builder (port 31022).
--   enewald run builder.lua --profile enewald-builder        # build and boot (QEMU, hvf)
--   enewald switch builder.lua --host builder@localhost --port 31122 \
--     --identity ~/.local/share/enewald/builders/enewald-builder/ssh/builder_ed25519
--       # a new generation, live in the running VM and booted next time
--   enewald run builder.lua --profile enewald-builder --rollback
return std.system {
  options = {
    cores = std.option{ type = std.types.int, default = 4 },
    memory = std.option{ type = std.types.int, default = 6144 },
    max_jobs = std.option{ type = std.types.int, default = 2 },
    ssh_port = std.option{ type = std.types.int, default = 31122 },
    cache_port = std.option{ type = std.types.int, default = 31180 },
    disk = std.option{ type = std.types.int, default = 40960 },  -- MiB
  },
  packages = function() return {} end,
  image = function(flags)
    return {
      type = "builder",
      kernel = "linux",
      name = "enewald-builder",
      builder = {
        cores = flags.cores,
        memory = flags.memory,
        disk = flags.disk, -- MiB; raising it grows the image at the next launch
        min_free = 5,      -- GiB free: Nix's GC starts below this...
        max_free = 15,     -- ...and stops here
        ssh_port = flags.ssh_port,
        cache_port = flags.cache_port, -- harmonia, serving the VM's store (127.0.0.1 only)
        max_jobs = flags.max_jobs,
        packages = { nixpkgs.enewald:override{ src = std.source(".") }, nixpkgs.git },
      },
    }
  end,
}
