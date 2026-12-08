-- Flags that aren't on/off.
--
--   enewald build examples/non-bool-flags/config.lua --set ssl=gnutls
--   enewald eval  examples/non-bool-flags/config.lua --set ncurses_abi=5
--   enewald build examples/non-bool-flags/config.lua --target riscv64 --set march=rv64gc
--
-- * `switches = true` (enums): each choice drives its own switches. ssl = "gnutls"
--   sets gnutlsSupport / withGnutls / ... = true and opensslSupport / withOpenssl /
--   ... = false, in every package that has them (curl, rtmpdump, ...).
-- * `args = {...}` (any type): the value is passed to those callPackage arguments
--   as is (ncurses' abiVersion is a string).
-- * `platform = "march" | "mtune"`: the value becomes nixpkgs' gcc.arch / gcc.tune
--   for the platform the packages run on. A tuned build is never in the binary
--   cache; natively it rebuilds the whole bootstrap, so prefer it with --target.
return std.system {
  options = {
    ssl = std.option{ type = std.types.enum{ "openssl", "gnutls" }, default = "openssl",
      switches = true, doc = "TLS backend" },
    ncurses_abi = std.option{ type = std.types.enum{ "5", "6" }, default = "6",
      args = { "abiVersion" }, doc = "ncurses ABI version (libncursesw.so.N)" },
    march = std.option{ type = "string", default = "", platform = "march",
      doc = "CPU architecture for gcc -march (empty: the platform's default)" },
  },
  useFlags = true,
  packages = function(flags)
    return {
      curl = nixpkgs.curlMinimal,
      rtmpdump = nixpkgs.rtmpdump,
      ncurses = nixpkgs.ncurses,
    }
  end,
}
