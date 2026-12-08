return std.system {
  imports = { "config" },
  flags = { autologin = true, persist = false },
  image = {
    name = std.mkForce("enewald-live"),
    installer = false,
    motd = "Welcome to enewaldOS. Run fastfetch for system information.\nSession changes disappear on reboot.",
  },
}
