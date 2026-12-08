-- The installer for this machine: config.lua as a live ISO with
-- enewald-install. Boot it, then install this directory's config (the
-- live system's own checkout) onto a disk:
--   enewald build machines/enewaldos/install.lua --set "ssh_key=..." -o i
--   MEM=8G ENEWALD_DISK=./enewaldOS-installed.img i/bin/run-enewald-vm
--   (on the console, as root) enewald-install vtbd0 /etc/enewald/config [--set web=true]
return std.system {
  imports = { "config" },
  image = {
    type = std.mkForce("iso"),
    name = std.mkForce("enewaldOS-install"),
    installer = true,
  },
}
