-- enewaldOS FreeBSD entry point: FreeBSD base + shared machine identity.
-- Uses the same identity.lua, common.lua, and enewald.lock as linux.lua.
--
--   enewald build machines/enewaldos/config.lua --set "ssh_key=$(cat ~/.ssh/id_ed25519.pub)" -o r
--   enewald publish $(nix-store -q --references r | grep -- -system-)
--   ENEWALD_BOOT=disk MEM=8G r/bin/run-enewald-vm
-- On the machine: edit /etc/enewald/config, then `enewald switch [--set web=true]`.
--
-- A new enewald for the machine (from the repo root):
--   enewald build enewald.lua --system aarch64-linux --target aarch64-freebsd -o e
--   enewald publish $(readlink e) --name enewald-seed
--   enewald pin-seed $(readlink e) --system aarch64-freebsd
return std.system {
  imports = { "base", "identity" },
}
