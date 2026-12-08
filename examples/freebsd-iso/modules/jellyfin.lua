-- Jellyfin, a .NET program nixpkgs can't build for FreeBSD, as a Linux
-- program (aarch64-linux nixpkgs, from cache.nixos.org) in a Linux jail
-- media on 10.0.2.22:8096, serving the host's /var/media. Importing this
-- module turns it on; see ../jellyfin.lua.
--
--   enewald run examples/freebsd-iso/jellyfin.lua
--     with ENEWALD_HOSTFWD=tcp:127.0.0.1:8096-10.0.2.22:8096 MEM=4G
return std.module {
  image = {
    -- Jellyfin won't start with less than 2 GiB free for its data
    data_size = "8G",
    jails = {
      -- its library and settings in jellyfin's home (persist: kept on the
      -- host's /var)
      media = {
        linux = { packages = { nixpkgs.jellyfin } },
        users = { jellyfin = { uid = 1100 } },
        services = {
          jellyfin = {
            command = "/linux/bin/jellyfin",
            args = { "--datadir", "/home/jellyfin/data", "--cachedir", "/home/jellyfin/cache",
                     "--logdir", "/home/jellyfin/log" },
            user = "jellyfin",
            env = { HOME = "/home/jellyfin", DOTNET_CLI_TELEMETRY_OPTOUT = "1" },
          },
        },
        network = { mode = "ip4", addr = "10.0.2.22/32" },
        mounts = { { host = "/var/media", jail = "/media", ro = true } },
        -- .NET's runtime flushes other threads' write buffers with
        -- membarrier(2), which the Linuxulator lacks; its fallback mlocks a
        -- page, which a jail may only do with allow.mlock
        allow = { mlock = true },
        persist = true,
      },
    },
  },
}
