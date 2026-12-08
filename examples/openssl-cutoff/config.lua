-- ABI-cutoff demo on openssl (Linux/ELF, symbol-versioned exports).
--
--   enewald build config.lua --set openssl_patch=impl-only     -> graft
--   enewald build config.lua --set openssl_patch=additive      -> graft (new symbol @@OPENSSL_3.5.0)
--   enewald build config.lua --set openssl_patch=version-move  -> rebuild: same name and
--     header, but OPENSSL_strnlen moved from version OPENSSL_3.0.0 to OPENSSL_3.5.0, so
--     binaries bound to the old version would fail to load.
local patches = {
  ["impl-only"]    = "patches/openssl-impl-only.patch",
  additive         = "patches/openssl-additive.patch",
  ["version-move"] = "patches/openssl-version-move.patch",
}

return std.system {
  platform = { system = "aarch64-linux" },

  options = {
    nonce = std.option{ type = std.types.string, default = "",
      doc = "Set to anything to get fresh derivations (re-measure a cold rebuild)" },
    -- a store name of another length, as a version bump would give: grafts
    -- go through aliases (src/store.rs alias_basename)
    openssl_rename = std.option{ type = std.types.bool, default = false,
      doc = "Rename the replacement to openssl-enewald (a longer store name)" },
    openssl_patch = std.option{
      type = std.types.enum{ "none", "impl-only", "additive", "version-move" },
      default = "impl-only",
    },
  },

  replace = function(flags)
    if flags.openssl_patch == "none" then return {} end
    local openssl = nixpkgs.openssl:appendAttrs{
      patches = { std.path(patches[flags.openssl_patch]) },
      -- a different nonce gives the same patch fresh derivations (to measure
      -- a cold cascade again); empty leaves the hashes alone
      env = flags.nonce ~= "" and { ENEWALD_NONCE = flags.nonce } or nil,
    }
    if flags.openssl_rename then openssl = openssl:overrideAttrs{ pname = "openssl-enewald" } end
    return { openssl = openssl }
  end,

  -- curl/wget/openssh link libssl + libcrypto; python3's _ssl module does too.
  packages = function()
    return {
      curl = nixpkgs.curl,
      wget = nixpkgs.wget,
      openssh = nixpkgs.openssh,
      python3 = nixpkgs.python3,
    }
  end,

  smokeIgnore = { ["*"] = {} },
}
