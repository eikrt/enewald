-- installer: Sway desktop (Wayland, headless, over VNC)
--
-- Sway with one virtual 1920x1080 output, run for the machine's user by a
-- supervised service (`sway`, log /var/log/sway.log), and wayvnc serving it.
-- In the session: Mod4+Return foot, Mod4+d wmenu-run, Mod4+Shift+e exit
-- (the service starts it again). Own settings: ~/.config/sway/config.d/*.
-- The VNC server has no authentication or TLS: keep it on 127.0.0.1 (the
-- default) and tunnel it through ssh, or bind it only on host-only networks.
return std.module {
  options = {
    vnc_address = std.option{ type = std.types.string, default = "127.0.0.1",
      doc = "Address wayvnc listens on (0.0.0.0: every interface; it has no password)" },
    vnc_port = std.option{ type = std.types.int, default = 5900, doc = "wayvnc's port" },
  },

  -- A function, so the recipes are evaluated for the resolved platform
  -- (aarch64-freebsd); a plain table would call them while this file loads,
  -- with the host's platform.
  packages = function()
    return {
      sway = enewald.sway,                    -- sway, swaymsg, swaybar, swaynag
      swaybg = enewald.swaybg,
      foot = enewald.foot,                    -- the default config's $term
      wmenu = enewald.wmenu,                  -- the default config's $menu (wmenu-run)
      grim = enewald.grim,                    -- screenshots (Print), also without VNC
      wayvnc = enewald.wayvnc,
      sway_session = enewald["enewald-sway-session"],
    }
  end,

  image = function(flags)
    if flags.user == "" then return nil end
    return {
      services = {
        sway = {
          command = "/bin/enewald-sway-session",
          args = { flags.vnc_address, tostring(flags.vnc_port) },
          user = flags.user,
          description = "Headless Sway session, served over VNC",
          env = { HOME = "/var/home/" .. flags.user },
        },
      },
    }
  end,
}
