-- Entry config: layers profiles, sets user flags, and picks packages.
return std.system {
  options = require("options"),

  -- Lowest precedence first; `flags` below wins over every profile.
  profiles = { "profiles/base", "profiles/desktop" },

  flags = {
    nls = false,
    opt = "size",
  },

  constraints = {
    std.constraint("gui requires x11 or wayland", function(f)
      return not f.gui or f.x11 or f.wayland
    end),
  },

  packages = function(flags)
    local hello = nixpkgs.hello
    if not flags.nls then
      hello = hello:appendAttrs{ configureFlags = { "--disable-nls" } }
    end
    hello = hello:overrideAttrs{ doCheck = flags.tests }
    if flags.opt == "size" then
      hello = hello:appendAttrs{ env = { NIX_CFLAGS_COMPILE = "-Os" } }
    end
    return {
      hello = hello,
      -- Untouched nixpkgs package: same store path as upstream, so it substitutes
      -- from cache.nixos.org instead of building.
      jq = nixpkgs.jq,
    }
  end,
}
