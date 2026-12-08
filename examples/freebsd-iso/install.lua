return std.system {
  imports = { "config" },
  flags = { user = "", autologin = false },
  image = {
    name = std.mkForce("enewald-install"),
    installer = true,
  },
}
