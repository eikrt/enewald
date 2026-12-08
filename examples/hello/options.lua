-- Typed flags for this system. Each is a std.option; profiles and the entry
-- config set values, and constraints are checked before anything builds.
local bool = "bool"

return {
  nls     = std.option{ type = bool, default = true,  doc = "Native language support (gettext)" },
  tests   = std.option{ type = bool, default = false, doc = "Run package test suites" },
  gui     = std.option{ type = bool, default = false, doc = "Graphical user interface support" },
  x11     = std.option{ type = bool, default = false, doc = "X11 support" },
  wayland = std.option{ type = bool, default = false, doc = "Wayland support" },
  opt     = std.option{ type = std.types.enum{ "size", "speed" }, default = "speed", doc = "Optimization goal" },
}
