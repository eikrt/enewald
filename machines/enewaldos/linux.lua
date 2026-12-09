-- enewaldOS Linux entry point: Linux installed backend + shared machine identity.
-- Uses the same common.lua, identity.lua, and enewald.lock as config.lua (FreeBSD).
--
--   enewald build machines/enewaldos/linux.lua --set "ssh_key=$(cat ~/.ssh/id_ed25519.pub)" -o r-linux
--   r-linux/bin/run-enewald-vm
return std.system {
  imports = { "common", "identity" },

  platform = { system = "aarch64-linux" },

  image = {
    backend = "linux",
  },
}
