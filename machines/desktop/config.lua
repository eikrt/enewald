-- enewaldOS with a GUI: Wayland + Sway (FreeBSD + OpenRC, aarch64).
--
-- QEMU gives FreeBSD no KMS device, so Sway runs headless (pixman, no GPU)
-- and wayvnc exports its screen over VNC. All of the graphical stack is
-- native recipes from enewaldpkgs (enewald.sway, enewald.wlroots, ...).
--
--   enewald build machines/desktop/config.lua --set "ssh_key=$(cat ~/.ssh/id_ed25519.pub)" -o r
--   enewald publish $(nix-store -q --references r | grep -- -system-)
--   ENEWALD_BOOT=disk MEM=8G r/bin/run-enewald-vm
--   ssh -p 2222 -L 5901:127.0.0.1:5900 enewald@127.0.0.1    # then a VNC client on 127.0.0.1:5901
--
-- Or, on a host-only network such as QEMU's user net, listen on every
-- address and forward the port instead of tunnelling (no VNC password!):
--   enewald build ... --set vnc_address=0.0.0.0 -o r
--   ENEWALD_HOSTFWD=tcp:127.0.0.1:5901-:5900 ENEWALD_BOOT=disk MEM=8G r/bin/run-enewald-vm
return std.system {
  imports = { "base", "identity" },
}
