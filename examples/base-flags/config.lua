-- The first-class base: packages with curated, typed flags (`enewald base`
-- lists them). Unlike useFlags (name heuristics over every package), a
-- first-class package knows exactly which flags it takes and of what type:
--   * a config flag reaches every std.base package that lists it;
--   * a value the package doesn't support (ssl = "gnutls" for rsync) is
--     reported as unsupported for that package, never silently dropped;
--   * packageFlags sets one package's flags; an unknown flag or a wrong type
--     there is an evaluation error, and so is breaking a package's requires
--     (git: svn needs perl).
--
--   enewald eval examples/base-flags/config.lua
--   enewald eval examples/base-flags/config.lua --set ssl=gnutls --set nls=false
return std.system {
  options = {
    ssl = std.option{ type = std.types.enum{ "openssl", "gnutls" }, default = "openssl", doc = "TLS library" },
    nls = std.option{ type = "bool", default = true, doc = "Translations" },
    kerberos = std.option{ type = "bool", default = false, doc = "Kerberos / GSSAPI" },
  },
  packages = function(flags)
    return {
      curl = std.base.curl,
      wget = std.base.wget,
      rsync = std.base.rsync,
      git = std.base.git,
      openssh = std.base.openssh,
    }
  end,
  packageFlags = {
    curl = { http3 = false, zstd = true },
    git = { python = false },
  },
}
