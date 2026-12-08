-- Gentoo-style global flags applied to nixpkgs packages.
--
-- With `useFlags = true`, every bool flag `foo` sets any withFoo / enableFoo /
-- useFoo / fooSupport argument of each package's callPackage function. `args`
-- lists extra argument names, and `nixpkgs = false` keeps a flag on our side
-- only. A flag value equal to the nixpkgs default leaves the derivation (and so
-- the binary-cache hit) unchanged.
local bool = "bool"

return std.system {
  options = {
    gui        = std.option{ type = bool, default = false, doc = "Graphical frontends" },
    nls        = std.option{ type = bool, default = true,  doc = "Translations" },
    python     = std.option{ type = bool, default = true,  doc = "Python bindings and scripts" },
    pulseaudio = std.option{ type = bool, default = false, doc = "PulseAudio output",
                             args = { "pulseSupport" } },
    kerberos   = std.option{ type = bool, default = true,  doc = "Kerberos / GSSAPI" },
    ssh        = std.option{ type = bool, default = true,  doc = "SSH transport" },
    tests      = std.option{ type = bool, default = false, doc = "Run test suites",
                             nixpkgs = false },
  },
  profiles = { "profiles/minimal" },
  useFlags = true,

  packages = function(flags)
    return {
      git = nixpkgs.git,
      gnupg = nixpkgs.gnupg,
      libxml2 = nixpkgs.libxml2,
      openssh = nixpkgs.openssh,
      ffmpeg = nixpkgs.ffmpeg,
    }
  end,
}
