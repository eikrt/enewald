-- enewaldOS with Jellyfin: the base config (config.lua) plus the jellyfin
-- module. config.lua alone doesn't carry it.
--
--   enewald build examples/freebsd-iso/jellyfin.lua -o result
return std.system {
  imports = { "config", "modules/jellyfin" },
  -- the media library and jellyfin's data live on the data disk
  flags = { persist = true },
}
