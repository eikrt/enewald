-- Trusted prelude. Runs once, in the real global table (which only holds the safe
-- standard libraries: base, table, string, math, utf8). It builds the sandboxed
-- environment that every user module runs in, and the `std` library.
--
-- Called with one argument, `H`, the host functions provided by Rust:
--   H.require(name)  load a config module (content-hashed, cached, frozen)
--   H.fninfo(f)      "file.lua:LINE" where a Lua function is defined
--   H.trace(s)       write a line to stderr
--   H.path(rel)      unforgeable reference to a file under the config root
--   H.source(rel)    the same for a directory in a git working tree ("." allowed): tracked files only
--   H.nixpkgs        root nixpkgs package reference (userdata)
--   H.refkey(u)      a package or path reference as a string (equal refs, equal keys)
--   H.package(def)   snapshot a validated native recipe as a package reference
-- Returns { env = <sandbox env>, evaluate = fn, freeze = fn, unwrap = fn }.

local H = ...

local next, type, error, select, tostring, pcall = next, type, error, select, tostring, pcall
local setmetatable, ipairs = setmetatable, ipairs
local sort, concat, unpack = table.sort, table.concat, table.unpack
local mtype = math.type

---------------------------------------------------------------------------
-- Deterministic iteration
---------------------------------------------------------------------------

-- proxy -> backing store, for every frozen table.
local frozen = setmetatable({}, { __mode = "k" })

local function key_rank(k)
  local t = type(k)
  if t == "boolean" then return 0 end
  if t == "number" then return 1 end
  if t == "string" then return 2 end
  error("table keys must be booleans, numbers or strings so iteration order is deterministic (got a "
    .. t .. " key)", 4)
end

local function key_less(a, b)
  local ra, rb = key_rank(a), key_rank(b)
  if ra ~= rb then return ra < rb end
  if ra == 0 then return (not a) and b end
  return a < b
end

local function sorted_keys(store)
  local ks = {}
  for k in next, store do
    key_rank(k) -- validate every key: sort() skips the comparator for 0/1 keys
    ks[#ks + 1] = k
  end
  sort(ks, key_less)
  return ks
end

--- pairs() replacement: always iterates in sorted key order.
local function sorted_pairs(t)
  if type(t) ~= "table" then error("bad argument to 'pairs' (table expected, got " .. type(t) .. ")", 2) end
  local store = frozen[t] or t
  local ks = sorted_keys(store)
  local i = 0
  return function()
    i = i + 1
    local k = ks[i]
    if k ~= nil then return k, store[k] end
  end, t, nil
end

---------------------------------------------------------------------------
-- Frozen tables
---------------------------------------------------------------------------

local function deny() error("attempt to modify a frozen table", 2) end
local function frozen_tostring() return "<frozen table>" end

local function make_proxy(store, index)
  local proxy = setmetatable({}, {
    __index = index or store,
    __newindex = deny,
    __len = function() return #store end,
    __tostring = frozen_tostring,
    __metatable = false,
  })
  frozen[proxy] = store
  return proxy
end

--- Deep-freeze a value. Tables are copied into a hidden store behind a read-only
--- proxy; already-frozen tables are returned unchanged.
local function freeze(v, seen)
  if type(v) ~= "table" or frozen[v] then return v end
  seen = seen or {}
  if seen[v] then return seen[v] end
  local store = {}
  local proxy = make_proxy(store)
  seen[v] = proxy
  for k, x in next, v do
    key_rank(k)
    store[k] = freeze(x, seen)
  end
  return proxy
end

--- Backing store of a frozen table (nil for plain tables). Used by the host serializer.
local function unwrap(t) return frozen[t] end

---------------------------------------------------------------------------
-- Deterministic tostring / string.format
---------------------------------------------------------------------------

local function safe_tostring(v)
  local t = type(v)
  if t == "table" then return frozen[v] and "<frozen table>" or "<table>" end
  if t == "function" then return "<function>" end
  if t == "thread" then return "<thread>" end
  return tostring(v) -- nil/boolean/number/string, and our userdata (which define __tostring)
end

local raw_format = string.format
local function safe_format(fmt, ...)
  if type(fmt) == "string" then
    for conv in fmt:gmatch("%%[-+ #0-9.]*(.)") do
      if conv == "p" then error("string.format: '%p' is not allowed (addresses are nondeterministic)", 2) end
    end
  end
  local n = select("#", ...)
  local args = { ... }
  for i = 1, n do
    local t = type(args[i])
    if t == "table" or t == "function" or t == "thread" then args[i] = safe_tostring(args[i]) end
  end
  return raw_format(fmt, unpack(args, 1, n))
end

-- Patch the *real* string table: it is also the __index of the string metatable,
-- so method calls like ("%p"):format(x) or s:dump() go through it.
string.format = safe_format
string.dump = nil

local function frozen_copy(src, names)
  local t = {}
  for _, n in ipairs(names) do t[n] = src[n] end
  return freeze(t)
end

local safe_string = frozen_copy(string, {
  "byte", "char", "find", "format", "gmatch", "gsub", "len", "lower", "match", "pack",
  "packsize", "rep", "reverse", "sub", "unpack", "upper",
})
local safe_table = frozen_copy(table, { "concat", "insert", "move", "remove", "sort", "unpack" })
-- No transcendental functions (libm results differ across architectures) and no randomness.
local safe_math = frozen_copy(math, {
  "abs", "ceil", "floor", "fmod", "huge", "max", "maxinteger", "min", "mininteger", "modf",
  "pi", "sqrt", "tointeger", "type", "ult",
})
local safe_utf8 = frozen_copy(utf8, { "char", "charpattern", "codepoint", "codes", "len", "offset" })

---------------------------------------------------------------------------
-- std: types, options, priorities, constraints, systems
---------------------------------------------------------------------------

local std = {}
local is_fetch_src = setmetatable({}, { __mode = "k" })

local function recipe_fields(def, at, fields, level)
  if type(def) ~= "table" then error(at .. " must be a table", level) end
  for k, v in sorted_pairs(def) do
    local field = fields[k]
    if not field then error(at .. ": unknown field '" .. tostring(k) .. "'", level) end
    if type(v) ~= field then error(at .. "." .. k .. " must be a " .. field, level) end
  end
end

function std.fetchurl(def)
  recipe_fields(def, "std.fetchurl", { url = "string", hash = "string", name = "string" }, 3)
  if not def.url or def.url == "" then error("std.fetchurl.url is required", 2) end
  if not def.hash or def.hash == "" then error("std.fetchurl.hash is required", 2) end
  local src = { url = def.url, hash = def.hash }
  if def.name and def.name ~= "" then src.name = def.name end
  src = freeze(src)
  is_fetch_src[src] = true
  return src
end

function std.fetchpatch(def)
  recipe_fields(def, "std.fetchpatch", {
    url = "string", hash = "string", name = "string", extraPrefix = "string", stripLen = "number",
  }, 3)
  if not def.url or def.url == "" then error("std.fetchpatch.url is required", 2) end
  if not def.hash or def.hash == "" then error("std.fetchpatch.hash is required", 2) end
  if def.stripLen ~= nil and mtype(def.stripLen) ~= "integer" then
    error("std.fetchpatch.stripLen must be an integer", 2)
  end
  local p = { fetcher = "fetchpatch", url = def.url, hash = def.hash }
  if def.name and def.name ~= "" then p.name = def.name end
  if def.extraPrefix ~= nil then p.extraPrefix = def.extraPrefix end
  if def.stripLen ~= nil then p.stripLen = def.stripLen end
  p = freeze(p)
  is_fetch_src[p] = true
  return p
end

function std.fetchFromGitHub(def)
  recipe_fields(def, "std.fetchFromGitHub", {
    owner = "string", repo = "string", rev = "string", tag = "string", hash = "string",
  }, 3)
  if not def.owner or def.owner == "" then error("std.fetchFromGitHub.owner is required", 2) end
  if not def.repo or def.repo == "" then error("std.fetchFromGitHub.repo is required", 2) end
  if (def.rev == nil or def.rev == "") == (def.tag == nil or def.tag == "") then
    error("std.fetchFromGitHub requires exactly one of 'rev' or 'tag'", 2)
  end
  if not def.hash or def.hash == "" then error("std.fetchFromGitHub.hash is required", 2) end
  local src = { owner = def.owner, repo = def.repo, hash = def.hash }
  if def.rev and def.rev ~= "" then src.rev = def.rev end
  if def.tag and def.tag ~= "" then src.tag = def.tag end
  src = freeze(src)
  is_fetch_src[src] = true
  return src
end

function std.fetchFromGitLab(def)
  recipe_fields(def, "std.fetchFromGitLab", {
    domain = "string", owner = "string", repo = "string", rev = "string", tag = "string", hash = "string",
  }, 3)
  if not def.owner or def.owner == "" then error("std.fetchFromGitLab.owner is required", 2) end
  if not def.repo or def.repo == "" then error("std.fetchFromGitLab.repo is required", 2) end
  if (def.rev == nil or def.rev == "") == (def.tag == nil or def.tag == "") then
    error("std.fetchFromGitLab requires exactly one of 'rev' or 'tag'", 2)
  end
  if not def.hash or def.hash == "" then error("std.fetchFromGitLab.hash is required", 2) end
  local src = { fetcher = "gitlab", owner = def.owner, repo = def.repo, hash = def.hash }
  if def.domain and def.domain ~= "" then src.domain = def.domain end
  if def.rev and def.rev ~= "" then src.rev = def.rev end
  if def.tag and def.tag ~= "" then src.tag = def.tag end
  src = freeze(src)
  is_fetch_src[src] = true
  return src
end

-- Codeberg (Forgejo) archives: same NAR hash as nixpkgs' fetchFromCodeberg.
function std.fetchFromCodeberg(def)
  recipe_fields(def, "std.fetchFromCodeberg", {
    owner = "string", repo = "string", rev = "string", tag = "string", hash = "string",
  }, 3)
  if not def.owner or def.owner == "" then error("std.fetchFromCodeberg.owner is required", 2) end
  if not def.repo or def.repo == "" then error("std.fetchFromCodeberg.repo is required", 2) end
  if (def.rev == nil or def.rev == "") == (def.tag == nil or def.tag == "") then
    error("std.fetchFromCodeberg requires exactly one of 'rev' or 'tag'", 2)
  end
  if not def.hash or def.hash == "" then error("std.fetchFromCodeberg.hash is required", 2) end
  local src = { fetcher = "codeberg", owner = def.owner, repo = def.repo, hash = def.hash }
  if def.rev and def.rev ~= "" then src.rev = def.rev end
  if def.tag and def.tag ~= "" then src.tag = def.tag end
  src = freeze(src)
  is_fetch_src[src] = true
  return src
end

-- meta.license: one SPDX identifier, or a list of them when the package
-- combines several licenses (all apply). An entry may also be a choice,
-- "GPL-2.0-or-later OR XFree86-1.0" (any one applies). `LicenseRef-*` names
-- a license SPDX doesn't list; the bridge knows the reviewed ones
-- (`extraLicenses`) and treats any other unknown id as unfree.
local function check_license(v, level)
  local function id(x) return x:match("^[%w.+-]+$") ~= nil end
  local function ok(e)
    if type(e) ~= "string" then return false end
    local rest = e
    while true do
      local a, b = rest:find(" OR ", 1, true)
      if not a then return id(rest) end
      if not id(rest:sub(1, a - 1)) then return false end
      rest = rest:sub(b + 1)
    end
  end
  if ok(v) then return end
  if type(v) == "table" and #v > 0 then
    local n = 0
    for k, e in sorted_pairs(v) do
      n = n + 1
      if k ~= n or not ok(e) then n = -1; break end
    end
    if n == #v then return end
  end
  error("std.package.meta.license must be an SPDX identifier (or a choice, \"A OR B\") or a non-empty list of them", level)
end

local BUILD_SYSTEMS = { autotools = true, cmake = true, meson = true, make = true, custom = true, freebsd = true }

function std.seed(def)
  recipe_fields(def, "std.seed", { name = "string", file = "string" }, 3)
  if not def.name or not def.name:match("^[%w_][%w_.-]*$") then
    error("std.seed.name must name a seed in enewald.lock", 2)
  end
  if not def.file or def.file == "" then error("std.seed.file is required", 2) end
  return H.package({ pname = def.name, seed = def.name, file = def.file })
end

function std.package(def)
  recipe_fields(def, "std.package", {
    pname = "string", version = "string", src = "table", buildSystem = "string",
    doCheck = "boolean", meta = "table", freebsd = "table",
    patches = "table", patchFlags = "table",
    sourceRoot = "string", configureScript = "string", configurePlatforms = "table",
    cmakeDir = "string", cmakeBuildDir = "string", dontUseCmakeBuildDir = "boolean",
    configureFlags = "table", cmakeFlags = "table", mesonFlags = "table",
    makeFlags = "table", buildFlags = "table", installFlags = "table",
    installTargets = "table", hardeningDisable = "table",
    env = "table",
    dontConfigure = "boolean", dontBuild = "boolean", dontStrip = "boolean",
    dontDisableStatic = "boolean", dontAddStaticConfigureFlags = "boolean",
    enableParallelBuilding = "boolean", enableParallelInstalling = "boolean",
    postPatch = "string", preConfigure = "string", configurePhase = "string", postConfigure = "string",
    preBuild = "string", buildPhase = "string", postBuild = "string",
    preCheck = "string", checkPhase = "string", postCheck = "string",
    preInstall = "string", installPhase = "string", postInstall = "string",
    preFixup = "string", postFixup = "string",
    buildInputs = "table", propagatedBuildInputs = "table",
    nativeBuildInputs = "table", depsBuildBuild = "table",
  }, 3)
  if not def.pname or def.pname == "" then error("std.package.pname is required", 2) end
  if not def.version or def.version == "" then error("std.package.version is required", 2) end
  if not is_fetch_src[def.src] or def.src.fetcher == "fetchpatch" then
    error("std.package.src must come from std.fetchurl, std.fetchFromGitHub, std.fetchFromGitLab, or std.fetchFromCodeberg", 2)
  end
  if not BUILD_SYSTEMS[def.buildSystem] then
    error("std.package.buildSystem must be one of: autotools, cmake, meson, make, custom, freebsd", 2)
  end
  if def.buildSystem == "freebsd" then
    recipe_fields(def.freebsd, "std.package.freebsd", {
      component = "string", extraPaths = "table", outputs = "table", manualSection = "string",
      aliases = "table",
      noLibc = "boolean", skipIncludes = "boolean", keepStatic = "boolean",
    }, 3)
    if not def.freebsd.component or def.freebsd.component == "" then
      error("std.package.freebsd.component is required", 2)
    end
    for _, field in ipairs({ "extraPaths", "outputs", "aliases" }) do
      local i = 0
      for k, v in sorted_pairs(def.freebsd[field] or {}) do
        i = i + 1
        if k ~= i or type(v) ~= "string" then
          error("std.package.freebsd." .. field .. " must be a list of strings", 2)
        end
      end
    end
  elseif def.freebsd then
    error('std.package.freebsd requires buildSystem = "freebsd"', 2)
  end
  if def.meta then
    local license = def.meta.license
    recipe_fields(def.meta, "std.package.meta", {
      description = "string", homepage = "string", license = type(license), mainProgram = "string",
    }, 3)
    if license ~= nil then check_license(license, 3) end
  end
  if def.env then
    for k, v in sorted_pairs(def.env) do
      if type(k) ~= "string" or type(v) ~= "string" then
        error("std.package.env must be a table of string -> string", 2)
      end
    end
  end
  for _, field in ipairs({
    "configureFlags", "configurePlatforms", "cmakeFlags", "mesonFlags", "makeFlags", "buildFlags",
    "installFlags", "installTargets", "hardeningDisable", "patchFlags",
    "patches", "buildInputs", "propagatedBuildInputs", "nativeBuildInputs", "depsBuildBuild",
  }) do
    local expected = field == "patches" and "patch (std.path, std.fetchurl, or std.fetchpatch)"
      or (field == "buildInputs" or field == "propagatedBuildInputs" or field == "nativeBuildInputs" or field == "depsBuildBuild") and "package reference"
      or "string"
    local i = 0
    for k, v in sorted_pairs(def[field] or {}) do
      i = i + 1
      local valid = type(v) == "string" and expected == "string"
      if field == "patches" then
        if type(v) == "userdata" then
          local key = H.refkey(v)
          valid = key and key:sub(1, 5) == "path:"
        elseif type(v) == "table" and is_fetch_src[v] and (v.fetcher == "fetchpatch" or v.url ~= nil) then
          valid = true
        end
      elseif expected == "package reference" and type(v) == "userdata" then
        local key = H.refkey(v)
        valid = key and key:sub(1, 4) == "pkg:"
      end
      if k ~= i or not valid then
        error("std.package." .. field .. " must be a list of " .. expected .. " values", 2)
      end
    end
  end
  return H.package(def)
end

function std.freebsdComponent(def)
  def.buildSystem = "freebsd"
  return std.package(def)
end

function std.freebsdProgram(def, section)
  def.freebsd.manualSection = section
  return std.freebsdComponent(def)
end

function std.freebsdBootstrap(name)
  if type(name) ~= "string" or not name:match("^[%w][%w_-]*$") then
    error("std.freebsdBootstrap: expected a FreeBSD bootstrap package name", 2)
  end
  return H.package({ pname = "freebsd-" .. name, freebsdBootstrap = name })
end

function std.hostTool(name)
  if type(name) ~= "string" or not name:match("^[%w][%w_-]*$") then
    error("std.hostTool: expected a host tool name", 2)
  end
  return H.package({ pname = "host-" .. name, hostTool = name })
end

local is_type = setmetatable({}, { __mode = "k" })
local is_option = setmetatable({}, { __mode = "k" })
local is_prio = setmetatable({}, { __mode = "k" })
local is_constraint = setmetatable({}, { __mode = "k" })
local is_system = setmetatable({}, { __mode = "k" })
local is_module = setmetatable({}, { __mode = "k" }) -- std.system or std.module
local enum_values = setmetatable({}, { __mode = "k" }) -- enum type -> its values

local function mktype(name, check)
  local t = freeze({ name = name })
  is_type[t] = check
  return t
end

local function check_type(ty, v)
  local check = is_type[ty]
  local ok, why = check(v)
  if ok then return true end
  return false, why or ("expected " .. ty.name .. ", got " .. safe_tostring(v) .. " (" .. type(v) .. ")")
end

local types = {}
types.bool = mktype("bool", function(v) return type(v) == "boolean" end)
types.int = mktype("int", function(v) return mtype(v) == "integer" end)
types.string = mktype("string", function(v) return type(v) == "string" end)

function types.enum(values)
  if type(values) ~= "table" or #values == 0 then error("std.types.enum: expected a non-empty list of strings", 2) end
  local set, names = {}, {}
  for i, v in ipairs(values) do
    if type(v) ~= "string" then error("std.types.enum: value #" .. i .. " is not a string", 2) end
    set[v] = true
    names[#names + 1] = v
  end
  local t = mktype("one of " .. concat(names, ", "), function(v) return set[v] == true end)
  enum_values[t] = names
  return t
end

function types.listOf(elem)
  local inner = std.type(elem, 2)
  return mktype("list of " .. inner.name, function(v)
    if type(v) ~= "table" then return false end
    local store = frozen[v] or v
    local n = 0
    for _ in next, store do n = n + 1 end
    if n ~= #store then return false, "expected a list (keys 1..n)" end
    for i = 1, n do
      local ok, why = check_type(inner, store[i])
      if not ok then return false, "element #" .. i .. ": " .. why end
    end
    return true
  end)
end

std.types = freeze(types)

--- Accept a type object, or one of the shorthand names "bool" | "int" | "string".
function std.type(t, level)
  if is_type[t] then return t end
  if type(t) == "string" and types[t] and is_type[types[t]] then return types[t] end
  error("expected a type (std.types.* or \"bool\"/\"int\"/\"string\"), got " .. safe_tostring(t), (level or 1) + 1)
end

--- Declare a typed flag: std.option{ type = "bool", default = false, doc = "..." }
function std.option(spec)
  if type(spec) ~= "table" then error("std.option: expected a table", 2) end
  local ty = std.type(spec.type, 2)
  if spec.default ~= nil then
    local ok, why = check_type(ty, spec.default)
    if not ok then error("std.option: default: " .. why, 2) end
  end
  -- Mapping to nixpkgs package arguments (bool flags only): by default a flag
  -- `foo` sets any withFoo / enableFoo / useFoo / fooSupport argument (and the
  -- inverted withoutFoo / disableFoo / noFoo, negated), plus the keys of its
  -- curated alias group (std.flagAliases); `args` adds explicit argument names,
  -- `keys` extra alias keys; `nixpkgs = false` opts out.
  if spec.args ~= nil then
    if type(spec.args) ~= "table" then error("std.option: args must be a list of strings", 2) end
    for i = 1, #spec.args do
      if type(spec.args[i]) ~= "string" then error("std.option: args[" .. i .. "] must be a string", 2) end
    end
  end
  if spec.keys ~= nil then
    if type(spec.keys) ~= "table" then error("std.option: keys must be a list of strings", 2) end
    for i = 1, #spec.keys do
      if type(spec.keys[i]) ~= "string" then error("std.option: keys[" .. i .. "] must be a string", 2) end
    end
  end
  if spec.nixpkgs ~= nil and type(spec.nixpkgs) ~= "boolean" then error("std.option: nixpkgs must be a boolean", 2) end
  -- Non-bool flags:
  --   args = { "argName" }   passes the flag's value to those arguments as is;
  --   switches = true        (enums) each choice drives its own switches:
  --                          ssl = "gnutls" sets withGnutls/gnutlsSupport = true and
  --                          withOpenssl/opensslSupport = false for the other choices;
  --   platform = "march" | "mtune"   (strings) the value becomes nixpkgs'
  --                          gcc.arch / gcc.tune of the target platform ("" = unset).
  local choices = nil
  if spec.switches ~= nil then
    if spec.switches ~= true then error("std.option: switches must be true", 2) end
    choices = enum_values[ty]
    if not choices then error("std.option: switches = true needs an enum type (std.types.enum{...})", 2) end
  end
  if spec.platform ~= nil then
    if spec.platform ~= "march" and spec.platform ~= "mtune" then
      error("std.option: platform must be \"march\" or \"mtune\"", 2)
    end
    if ty ~= types.string and not enum_values[ty] then
      error("std.option: platform = \"" .. spec.platform .. "\" needs a string or enum type", 2)
    end
  end
  local o = freeze({
    type = ty, default = spec.default, doc = spec.doc, args = spec.args or {}, keys = spec.keys or {},
    nixpkgs = spec.nixpkgs ~= false, choices = choices, platform = spec.platform,
  })
  is_option[o] = true
  return o
end

local function prio(p, v)
  local w = freeze({ prio = p, value = v })
  is_prio[w] = true
  return w
end
--- Lower number wins. Plain values have priority 100; option defaults 1500.
function std.mkDefault(v) return prio(1000, v) end
function std.mkForce(v) return prio(50, v) end
function std.mkOverride(p, v)
  if mtype(p) ~= "integer" then error("std.mkOverride: priority must be an integer", 2) end
  return prio(p, v)
end

--- std.constraint("gui needs a display server", function(f) return not f.gui or f.x11 or f.wayland end)
function std.constraint(msg, check)
  if type(msg) ~= "string" or type(check) ~= "function" then
    error("std.constraint: expected (message, function)", 2)
  end
  local c = freeze({ msg = msg, check = check, where = H.fninfo(check) })
  is_constraint[c] = true
  return c
end

local SYSTEM_FIELDS = {
  options = true, profiles = true, flags = true, constraints = true, packages = true, nixpkgs = true,
  replace = true, useFlags = true, platform = true, smokeIgnore = true, image = true, packageFlags = true,
  baseFlags = true, imports = true, priority = true, repositories = true,
  purity = true, reproducibility = true,
}

---------------------------------------------------------------------------
-- The first-class base: curated, typed flags per package
---------------------------------------------------------------------------
-- Each entry: attr (nixpkgs attribute path; deepAttr: the one to override
-- system-wide, if different), flags = { name = spec }, and
-- optional requires = { { "flag", "other flag", why } } (REQUIRED_USE: when
-- the first is on, the second must be too) and implies = { { when = { flag =
-- value }, set = { flag = value }, why } } (a choice that forces another
-- flag: applied, or an error if that flag was set otherwise). Flag specs:
--   "argName"                    bool -> that argument
--   { arg = "noGui", invert = true }   bool, negated
--   { enum = { a = { argA = true, argB = false }, b = {...} } }   one of the keys
--   { value = "argName", type = std.types.* }   passed as is
-- A bool spec may carry os = { "linux" }: turning it on elsewhere is masked
-- (reported for config flags, an error in packageFlags). Off is always fine.
-- A package receives every config flag whose name it lists (no useFlags
-- needed) plus its packageFlags; values are checked against its own types.
local function one_of(m) -- { choice = "arg" } -> exactly that arg on, the others off
  local r = {}
  for c in next, m do
    local args = {}
    for c2, a2 in next, m do if a2 ~= true then args[a2] = (c2 == c) end end
    r[c] = args
  end
  return r
end
local LINUX = { "linux" }
local BASE = {
  bash = { attr = "bash", flags = { docs = "withDocs" } },
  coreutils = { attr = "coreutils", flags = {
    acl = "aclSupport", xattr = "attrSupport", gmp = "gmpSupport", selinux = { arg = "selinuxSupport", os = LINUX },
    ssl = { enum = { openssl = { withOpenssl = true }, none = { withOpenssl = false } } } } },
  -- deep: `curl` (what dependents use); curlMinimal stays nixpkgs' own, for
  -- build tools (cmake) and fetchers, which would otherwise form cycles.
  curl = { attr = "curlMinimal", deepAttr = "curl", flags = {
    ssl = { enum = one_of({ openssl = "opensslSupport", gnutls = "gnutlsSupport", rustls = "rustlsSupport" }) },
    http2 = "http2Support", http3 = "http3Support", brotli = "brotliSupport", zstd = "zstdSupport",
    idn = "idnSupport", ldap = "ldapSupport", kerberos = "gssSupport", psl = "pslSupport", ssh = "scpSupport",
    websocket = "websocketSupport", zlib = "zlibSupport", ares = "c-aresSupport", sasl = "gsaslSupport" },
    implies = {
      { when = { ssl = "gnutls" }, set = { http3 = false }, why = "nixpkgs' ngtcp2 (HTTP/3) is built for OpenSSL" },
      { when = { ssl = "rustls" }, set = { http3 = false }, why = "nixpkgs' ngtcp2 (HTTP/3) is built for OpenSSL" },
    } },
  dbus = { attr = "dbus", flags = { systemd = { arg = "enableSystemd", os = LINUX }, x11 = "x11Support" } },
  dhcpcd = { attr = "dhcpcd", flags = { privsep = "enablePrivSep", udev = { arg = "withUdev", os = LINUX } } },
  emacs = { attr = "emacs", flags = {
    gui = { arg = "noGui", invert = true }, x11 = "withX", gtk3 = "withGTK3", pgtk = "withPgtk",
    native = "withNativeCompilation", treesitter = "withTreeSitter", sqlite = "withSQLite3", dbus = "withDbus",
    systemd = "withSystemd", imagemagick = "withImageMagick", webp = "withWebP", cairo = "withCairo",
    acl = "withAcl", selinux = "withSelinux", gpm = "withGpm" } },
  git = { attr = "git", flags = {
    nls = "nlsSupport", perl = "perlSupport", python = "pythonSupport", gui = "guiSupport", svn = "svnSupport",
    sendemail = "sendEmailSupport", docs = "withManual", ssh = "withSsh", libsecret = "withLibsecret",
    rust = "rustSupport" },
    requires = { { "svn", "perl", "git-svn is a Perl program" }, { "sendemail", "perl", "git send-email is a Perl program" } } },
  gnupg = { attr = "gnupg", flags = { gui = "guiSupport", minimal = "enableMinimal", pcsc = "withPcsc", tpm = "withTpm2Tss" } },
  htop = { attr = "htop", flags = { sensors = { arg = "sensorsSupport", os = LINUX }, systemd = { arg = "systemdSupport", os = LINUX }, vimkeys = "withVimKeys" } },
  less = { attr = "less", flags = { secure = "withSecure" } },
  libxml2 = { attr = "libxml2", flags = {
    python = "pythonSupport", icu = "icuSupport", zlib = "zlibSupport", http = "enableHttp",
    static = "enableStatic", shared = "enableShared" } },
  lighttpd = { attr = "lighttpd", flags = {
    ldap = "enableLdap", pam = { arg = "enablePam", os = LINUX }, webdav = "enableWebDAV", mysql = "enableMysql", sasl = "enableSasl",
    dbi = "enableDbi", magnet = "enableMagnet", xattr = "enableExtendedAttrs" } },
  ncurses = { attr = "ncurses", flags = {
    ncurses_abi = { value = "abiVersion", type = types.enum({ "5", "6" }) },
    static = "enableStatic", mouse = "mouseSupport", unicode = "unicodeSupport", cxx = "withCxx",
    termlib = "withTermlib" } },
  openssh = { attr = "openssh", flags = {
    kerberos = "withKerberos", pam = { arg = "withPAM", os = LINUX }, ldns = "withLdns", fido = "withFIDO", audit = { arg = "withAudit", os = LINUX },
    selinux = { arg = "withSelinux", os = LINUX }, securitykey = "withSecurityKey", memlock = { arg = "withLinuxMemlock", os = LINUX } } },
  postgresql = { attr = "postgresql", flags = {
    blocksize = { value = "withBlocksize", type = types.enum({ "1", "2", "4", "8", "16", "32" }) },
    nls = "nlsSupport", pam = "pamSupport", ldap = "ldapSupport", kerberos = "gssSupport", icu = "icuSupport",
    jit = "jitSupport", perl = "perlSupport", python = "pythonSupport", tcl = "tclSupport",
    systemd = { arg = "systemdSupport", os = LINUX }, selinux = { arg = "selinuxSupport", os = LINUX }, uring = { arg = "uringSupport", os = LINUX }, numa = { arg = "numaSupport", os = LINUX },
    curl = "curlSupport", bonjour = "bonjourSupport" } },
  python3 = { attr = "python3", flags = {
    ssl = { enum = { openssl = { withOpenssl = true }, none = { withOpenssl = false } } },
    readline = "withReadline", sqlite = "withSqlite", zstd = "withZstd", gdbm = "withGdbm",
    lto = "enableLTO", optimizations = "enableOptimizations", minimal = "withMinimalDeps", gil = "enableGIL",
    bluez = "bluezSupport" } },
  rsync = { attr = "rsync", flags = {
    ssl = { enum = { openssl = { enableOpenSSL = true }, none = { enableOpenSSL = false } } },
    acl = "enableACLs", lz4 = "enableLZ4", xxhash = "enableXXHash", zstd = "enableZstd" } },
  tmux = { attr = "tmux", flags = { systemd = { arg = "withSystemd", os = LINUX }, sixel = "withSixel", utf8proc = "withUtf8proc", utempter = "withUtempter" } },
  ["util-linux"] = { attr = "util-linux", flags = {
    nls = "nlsSupport", pam = "pamSupport", systemd = "systemdSupport", ncurses = "ncursesSupport",
    capabilities = "capabilitiesSupport", cryptsetup = "cryptsetupSupport", shadow = "shadowSupport",
    write = "writeSupport", lastlog = "withLastlog" } },
  wget = { attr = "wget", flags = {
    ssl = { enum = { openssl = { withOpenssl = true }, gnutls = { withOpenssl = false } } }, psl = "withLibpsl" } },
  xz = { attr = "xz", flags = { static = "enableStatic" } },
  zstd = { attr = "zstd", flags = { static = "enableStatic", legacy = "legacySupport" } },
}

-- Normalize a flag spec: kind, type, and value -> { arg = value } mapping.
local function base_flag(spec)
  if type(spec) == "string" then spec = { arg = spec } end
  if spec.arg then
    return { kind = "bool", type = types.bool, args = function(v) return { [spec.arg] = (spec.invert and not v) or (not spec.invert and v) } end,
             names = { spec.arg }, os = spec.os }
  elseif spec.enum then
    local choices, names, seen = {}, {}, {}
    for c, m in sorted_pairs(spec.enum) do
      choices[#choices + 1] = c
      for a in sorted_pairs(m) do if not seen[a] then seen[a] = true; names[#names + 1] = a end end
    end
    return { kind = "enum", type = types.enum(choices), choices = choices, names = names,
             args = function(v) local r = {}; for a, x in next, spec.enum[v] do r[a] = x end; return r end }
  else
    return { kind = "value", type = spec.type, names = { spec.value }, args = function(v) return { [spec.value] = v } end }
  end
end

local base_marker = setmetatable({}, { __mode = "k" })
local base_api = {}
for name, e in next, BASE do
  local flags = {}
  for f, spec in next, e.flags do flags[f] = base_flag(spec) end
  local d = freeze({ name = name, attr = e.attr })
  base_marker[d] = { name = name, attr = e.attr, deep_attr = e.deepAttr or e.attr, flags = flags, requires = e.requires or {},
    implies = e.implies or {} }
  base_api[name] = d
end
--- std.base.<name>: a first-class package for `packages` (flags applied by type).
std.base = freeze(base_api)
--- The curated table as plain data (enewald base, tests).
function std.baseTable()
  local out = {}
  for _, name in ipairs(sorted_keys(BASE)) do
    local m = base_marker[base_api[name]]
    local fl = {}
    for _, f in ipairs(sorted_keys(m.flags)) do
      local x = m.flags[f]
      fl[f] = { kind = x.kind, type = x.type.name, args = x.names, os = x.os }
    end
    out[name] = { attr = m.attr, flags = fl }
  end
  return out
end

-- Bootable image description (plain data; the bridge builds it).
local IMAGE_FIELDS = {
  backend = { "freebsd", "linux" },
  -- "uefi": the firmware starts the OS loader (FreeBSD's loader.efi, a Linux
  -- UKI) directly; "grub": GRUB's menu owns the ESP's fallback path and
  -- chainloads them (src/nix/image/grub.nix)
  bootloader = { "uefi", "grub" },
  type = { "iso", "disk", "builder", "selfhost" },
  init = { "openrc" },
  console = { "serial", "efi" },
}
local IMAGE_STRINGS = { name = true, hostname = true, motd = true, root_password = true, loader_conf = true,
  data_size = true, timezone = true, keymap = true, locale = true }

local DATA_MOUNT_RESERVED = {
  [""] = true, bin = true, sbin = true, usr = true, etc = true, nix = true, dev = true,
  proc = true, sys = true, run = true, tmp = true, boot = true, system = true, lib = true, libexec = true,
}
local function check_data_mount(dm, level)
  if type(dm) ~= "table" then error("std.system: image.data_mount must be a table { path = ..., label = ... }", level) end
  for k in sorted_pairs(dm) do
    if k ~= "path" and k ~= "label" and k ~= "fs" then
      error("std.system: image.data_mount: unknown field '" .. tostring(k) .. "' (path, label, fs)", level)
    end
  end
  if type(dm.path) ~= "string" or not dm.path:match("^/[%w._/-]+$") or dm.path:find("/%.%.?/") or dm.path:find("/%.%.?$") then
    error("std.system: image.data_mount.path must be an absolute path (e.g. \"/srv/shared\")", level)
  end
  local top = dm.path:match("^/([^/]*)")
  if DATA_MOUNT_RESERVED[top or ""] then
    error("std.system: image.data_mount.path: /" .. tostring(top) .. " is managed by enewald; mount somewhere else (e.g. /srv/shared or /data)", level)
  end
  if type(dm.label) ~= "string" or not dm.label:match("^[A-Za-z0-9_-]+$") or #dm.label > 16 then
    error("std.system: image.data_mount.label must be 1-16 characters of [A-Za-z0-9_-]", level)
  end
  if dm.fs ~= nil and dm.fs ~= "ext2" and dm.fs ~= "ext4" then
    error("std.system: image.data_mount.fs must be \"ext2\" or \"ext4\"", level)
  end
end

local function check_freebsd_kernel(v, level)
  if v == "GENERIC" or v == "freebsd" then return end
  if type(v) ~= "table" then
    error('std.system: image.kernel must be "GENERIC", "freebsd", or a FreeBSD config table { base, extra_config }', level)
  end
  for k, value in sorted_pairs(v) do
    if k == "base" then
      if type(value) ~= "string" or not value:match("^[A-Za-z0-9_][A-Za-z0-9_.-]*$") then
        error('std.system: image.kernel.base must be a FreeBSD kernel config name (e.g. "GENERIC")', level)
      end
    elseif k == "extra_config" then
      if type(value) ~= "string" then error("std.system: image.kernel.extra_config must be a string", level) end
    else
      error("std.system: image.kernel: unknown field '" .. tostring(k) .. "'", level)
    end
  end
end

-- image.network: "none" | "dhcp" | a static IPv4 setup
--   { addr = "192.168.1.10/24", gateway = "192.168.1.1", dns = { "192.168.1.1" }, iface = "vtnet0" }
-- (iface: default the first interface that isn't loopback)
local NETWORK_FIELDS = { addr = true, gateway = true, dns = true, iface = true }
local function is_ipv4(s)
  if type(s) ~= "string" then return false end
  local o = { s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$") }
  if #o ~= 4 then return false end
  for _, x in ipairs(o) do if tonumber(x) > 255 then return false end end
  return true
end
local function check_network(v, level)
  if v == "none" or v == "dhcp" then return end
  if type(v) ~= "table" then
    error("std.system: image.network must be \"none\", \"dhcp\" or a static setup { addr, gateway, dns, iface }", level)
  end
  for k in sorted_pairs(v) do
    if not NETWORK_FIELDS[k] then
      error("std.system: image.network: unknown field '" .. tostring(k) .. "' (addr, gateway, dns, iface)", level)
    end
  end
  local ip, len
  if type(v.addr) == "string" then ip, len = v.addr:match("^([^/]+)/(%d+)$") end
  if not is_ipv4(ip) or tonumber(len) < 1 or tonumber(len) > 32 then
    error("std.system: image.network.addr must be an IPv4 address with a prefix length (192.168.1.10/24)", level)
  end
  if v.gateway ~= nil and not is_ipv4(v.gateway) then
    error("std.system: image.network.gateway must be an IPv4 address (192.168.1.1)", level)
  end
  if v.dns ~= nil then
    if type(v.dns) ~= "table" then error("std.system: image.network.dns must be a list of IPv4 addresses", level) end
    for i = 1, #v.dns do
      if not is_ipv4(v.dns[i]) then error("std.system: image.network.dns[" .. i .. "] must be an IPv4 address", level) end
    end
  end
  if v.iface ~= nil and (type(v.iface) ~= "string" or not v.iface:match("^[%a][%w]*$") or #v.iface > 15) then
    error("std.system: image.network.iface must be an interface name (vtnet0, em0, igc0)", level)
  end
end
-- image.users = { <name> = { uid = 1000, groups = {...}, password = "<crypt hash>",
--   authorized_keys = {...}, shell = "/bin/sh", description = "..." } }
local USER_FIELDS = { uid = "number", groups = "list", password = "string", authorized_keys = "list",
  shell = "string", description = "string" }
local function check_user_field(k, v, level)
  if type(v) == "string" and (v:find("[:\n]")) then
    error("std.system: image." .. k .. " must not contain ':' or newlines", level)
  end
end
local function check_users(users, level, at)
  at = at or "image.users"
  if type(users) ~= "table" then error("std.system: " .. at .. " must be a table of name -> { uid = ..., ... }", level) end
  local uids = {}
  for name, u in sorted_pairs(users) do
    local where = at .. "." .. tostring(name)
    if type(name) ~= "string" or not name:match("^[a-z_][a-z0-9_-]*$") or #name > 32 then
      error("std.system: " .. where .. ": user names are lowercase letters, digits, '_' and '-'", level)
    end
    if name == "root" or name == "sshd" or name == "nobody" then
      error("std.system: " .. where .. ": '" .. name .. "' is a system account (set image.root_password for root)", level)
    end
    if type(u) ~= "table" then error("std.system: " .. where .. " must be a table", level) end
    for k, v in sorted_pairs(u) do
      local t = USER_FIELDS[k]
      if not t then error("std.system: " .. where .. ": unknown field '" .. tostring(k) .. "'", level) end
      if t == "list" then
        if type(v) ~= "table" then error("std.system: " .. where .. "." .. k .. " must be a list of strings", level) end
        for i = 1, #v do
          if type(v[i]) ~= "string" then error("std.system: " .. where .. "." .. k .. "[" .. i .. "] must be a string", level) end
          if k == "groups" then check_user_field(where .. ".groups", v[i], level) end
        end
      elseif type(v) ~= t then
        error("std.system: " .. where .. "." .. k .. " must be a " .. t, level)
      else
        check_user_field(where .. "." .. k, v, level)
      end
    end
    if math.type(u.uid) ~= "integer" or u.uid < 1000 or u.uid > 60000 then
      error("std.system: " .. where .. ".uid must be an integer from 1000 to 60000", level)
    end
    if uids[u.uid] then error("std.system: " .. where .. ".uid " .. u.uid .. " is also used by " .. uids[u.uid], level) end
    uids[u.uid] = name
    if u.password ~= nil and u.password ~= "" and u.password ~= "*" and not u.password:match("^%$") then
      error("std.system: " .. where .. ".password must be a crypt(3) hash (e.g. from `openssl passwd -6`), '*' or ''", level)
    end
  end
end
local function edit_distance(a, b)
  local prev = {}
  for j = 0, #b do prev[j] = j end
  for i = 1, #a do
    local cur = { [0] = i }
    for j = 1, #b do
      local cost = a:sub(i, i) == b:sub(j, j) and 0 or 1
      cur[j] = math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
    end
    prev = cur
  end
  return prev[#b]
end

local function suggest(name, names)
  local best, bestd = nil, 3
  for _, n in ipairs(names) do
    local d = edit_distance(name, n)
    if d < bestd then best, bestd = n, d end
  end
  return best and (" (did you mean '" .. best .. "'?)") or ""
end

-- image.services: a list of OpenRC service names, or a table of
--   name = true                                   an OpenRC service
--   lighttpd = { port = 80, root = "/var/www" | content = std.path("site"), listing = false }
--   name = { command = "/abs/prog", args = {...}, user = "nobody", description = "...", env = { K = "v" } }
--     (any program, kept running by supervise-daemon)
local SERVICE_MODULES = {
  lighttpd = { port = "port", root = "abspath", content = "path", listing = "boolean" },
  ntpd = { servers = "hosts" },
}
local DAEMON_FIELDS = { command = "abspath", args = "list", user = "string", description = "string", env = "env" }
local function check_services(v, level, at)
  at = at or "image.services"
  if type(v) ~= "table" then error("std.system: " .. at .. " must be a list of OpenRC service names or a table of name -> service", level) end
  local n = #v
  for k, x in sorted_pairs(v) do
    if math.type(k) == "integer" and k >= 1 and k <= n then
      if type(x) ~= "string" then error("std.system: " .. at .. "[" .. k .. "] must be a string", level) end
    elseif type(k) ~= "string" then
      error("std.system: " .. at .. ": keys must be service names", level)
    else
      if n > 0 then error("std.system: " .. at .. ": don't mix a list with named services; write " .. v[1] .. " = true", level) end
      local where = at == "image.ntp" and at or at .. "." .. k
      if not k:match("^[a-z][a-z0-9_-]*$") then error("std.system: " .. where .. ": service names are lowercase letters, digits, '_' and '-'", level) end
      if x ~= true then
        if type(x) ~= "table" then error("std.system: " .. where .. " must be true (an OpenRC service) or a table", level) end
        local fields = SERVICE_MODULES[k] or DAEMON_FIELDS
        for f, fv in sorted_pairs(x) do
          local t = fields[f]
          if not t then
            local names = sorted_keys(fields)
            error("std.system: " .. where .. ": unknown option '" .. tostring(f) .. "'" .. suggest(tostring(f), names) ..
              " (" .. (SERVICE_MODULES[k] and "module " .. k .. " takes: " or "a daemon takes: ") .. concat(names, ", ") .. ")", level)
          end
          local ok = (t == "port" and math.type(fv) == "integer" and fv >= 1 and fv <= 65535)
            or (t == "abspath" and type(fv) == "string" and fv:sub(1, 1) == "/" and not fv:find("[\n\"']"))
            or (t == "path" and type(fv) == "userdata")
            or (t == "boolean" and type(fv) == "boolean")
            or (t == "string" and type(fv) == "string" and not fv:find("\n"))
            or (t == "list" and type(fv) == "table")
            or (t == "hosts" and type(fv) == "table" and #fv > 0)
            or (t == "env" and type(fv) == "table")
          if t == "list" and ok then
            for i = 1, #fv do if type(fv[i]) ~= "string" then ok = false end end
          end
          if t == "hosts" and ok then
            for i = 1, #fv do
              if type(fv[i]) ~= "string" or not fv[i]:match("^[%w][%w.:-]*$") then ok = false end
            end
          end
          if t == "env" and ok then
            for ek, ev in sorted_pairs(fv) do
              if type(ek) ~= "string" or not ek:match("^[A-Za-z_][A-Za-z0-9_]*$") or type(ev) ~= "string" or ev:find("\n") then
                ok = false
              end
            end
          end
          if not ok then
            local want = ({ port = "a port number (1-65535)", abspath = "an absolute path", path = "std.path(...)",
              boolean = "a boolean", string = "a string", list = "a list of strings",
              hosts = "a non-empty list of host names or addresses",
              env = "a table of NAME = \"value\" (one-line strings)" })[t]
            error("std.system: " .. where .. "." .. f .. " must be " .. want, level)
          end
        end
        if not SERVICE_MODULES[k] and x.command == nil then
          error("std.system: " .. where .. ": not a module (" .. concat(sorted_keys(SERVICE_MODULES), ", ") ..
            ") and no `command`", level)
        end
        if k == "lighttpd" and x.root ~= nil and x.content ~= nil then
          error("std.system: " .. where .. ": set root (a directory on the machine) or content (served from the store), not both", level)
        end
      end
    end
  end
end

-- image.jails = { <name> = { packages = {...}, services = {...}, hostname = "...",
--   network = { mode = "inherit" | "none" | "ip4", addr = "10.0.2.20/32", iface = "vtnet0" }
--          or { mode = "vnet", addr = "10.0.2.23/24" | "dhcp", gateway = "10.0.2.2",
--               bridge = "bridge0", uplink = "vtnet0" | false,
--               firewall = { tcp = { 80 }, udp = { 53 }, icmp = true } },
--   mounts = { { host = "/var/www", jail = "/srv/www", ro = true } },
--   limits = { memoryuse = "256m", vmemoryuse = ..., maxproc = 100, openfiles = 1024,
--              pcpu = 50, cpuset = "0-1" },
--   users = {...}, persist = false, autostart = true, securelevel = 2,
--   allow = { raw_sockets = false, ... }, depends = { "db" } } }
-- image.linux = { packages = { nixpkgs.foo, ... } } (also a jail's `linux`):
-- Linux programs run by the FreeBSD kernel's Linuxulator, in /linux/bin. The
-- references resolve against plain nixpkgs for <cpu>-linux (cache.nixos.org),
-- not the FreeBSD cross set.
local function check_linux(l, level, at)
  local host = at == nil
  at = at or "image.linux"
  if type(l) ~= "table" then error("std.system: " .. at .. " must be a table { packages = {...} }", level) end
  for k in sorted_pairs(l) do
    if k ~= "packages" and not (host and k == "debug") then
      error("std.system: " .. at .. ": unknown field '" .. tostring(k) .. "' (it takes: packages"
        .. (host and ", debug" or "") .. ")", level)
    end
  end
  -- compat.linux.debug: the kernel's warnings about what the Linuxulator
  -- lacks (0 off, the default; 1 each ioctl; 2 each syscall once; 3 every time)
  if l.debug ~= nil and (math.type(l.debug) ~= "integer" or l.debug < 0 or l.debug > 3) then
    error("std.system: " .. at .. ".debug must be an integer 0-3", level)
  end
  if type(l.packages) ~= "table" then error("std.system: " .. at .. ".packages must be a list of packages", level) end
  for k, p in sorted_pairs(l.packages) do
    if type(p) ~= "userdata" then
      error("std.system: " .. at .. ".packages[" .. tostring(k) .. "] must be a package (nixpkgs.foo)", level)
    end
  end
end

local JAIL_FIELDS = { packages = true, services = true, hostname = true, network = true, mounts = true,
  limits = true, users = true, persist = true, autostart = true, securelevel = true, allow = true, depends = true,
  linux = true }
-- jail(8) allow.* parameters a jail may be given (off unless set, except
-- reserved_ports, on as in FreeBSD)
local JAIL_ALLOW = { raw_sockets = true, sysvipc = true, mlock = true, chflags = true, set_hostname = true,
  reserved_ports = true, socket_af = true }
local JAIL_LIMITS = { memoryuse = "size", vmemoryuse = "size", maxproc = "count", openfiles = "count",
  pcpu = "count", cpuset = "cpus" }
-- the jail's root links these to its system or mounts them itself
local JAIL_RESERVED = { nix = true, dev = true, etc = true, bin = true, sbin = true, usr = true,
  libexec = true, tmp = true, run = true, root = true, home = true, linux = true, compat = true }
local function check_jails(jails, img, level)
  if type(jails) ~= "table" then error("std.system: image.jails must be a table of name -> { ... }", level) end
  local addrs, uplinks = {}, {}
  for name, j in sorted_pairs(jails) do
    local at = "image.jails." .. tostring(name)
    if type(name) ~= "string" or not name:match("^[a-z][a-z0-9_-]*$") or #name > 32 then
      error("std.system: " .. at .. ": jail names are lowercase letters, digits, '_' and '-'", level)
    end
    if type(j) ~= "table" then error("std.system: " .. at .. " must be a table", level) end
    for k in sorted_pairs(j) do
      if not JAIL_FIELDS[k] then
        local names = sorted_keys(JAIL_FIELDS)
        error("std.system: " .. at .. ": unknown field '" .. tostring(k) .. "'" .. suggest(tostring(k), names) ..
          " (a jail takes: " .. concat(names, ", ") .. ")", level)
      end
    end
    if j.packages ~= nil then
      if type(j.packages) ~= "table" then error("std.system: " .. at .. ".packages must be a list of packages", level) end
      for k, p in sorted_pairs(j.packages) do
        if type(p) ~= "userdata" then
          error("std.system: " .. at .. ".packages[" .. tostring(k) .. "] must be a package (nixpkgs.foo)", level)
        end
      end
    end
    if j.services ~= nil then check_services(j.services, level + 1, at .. ".services") end
    if j.linux ~= nil then check_linux(j.linux, level + 1, at .. ".linux") end
    if j.users ~= nil then check_users(j.users, level + 1, at .. ".users") end
    if j.hostname ~= nil and (type(j.hostname) ~= "string" or not j.hostname:match("^[%w][%w.-]*$")) then
      error("std.system: " .. at .. ".hostname must be a host name", level)
    end
    for _, k in ipairs({ "persist", "autostart" }) do
      if j[k] ~= nil and type(j[k]) ~= "boolean" then error("std.system: " .. at .. "." .. k .. " must be a boolean", level) end
    end
    if j.securelevel ~= nil and (math.type(j.securelevel) ~= "integer" or j.securelevel < -1 or j.securelevel > 3) then
      error("std.system: " .. at .. ".securelevel must be an integer from -1 to 3", level)
    end
    local net = j.network
    if net ~= nil then
      if type(net) ~= "table" then error("std.system: " .. at .. ".network must be a table { mode = ... }", level) end
      local mode = net.mode
      if mode ~= "inherit" and mode ~= "none" and mode ~= "ip4" and mode ~= "vnet" then
        error("std.system: " .. at .. ".network.mode must be one of: inherit, none, ip4, vnet (got " .. tostring(mode) .. ")", level)
      end
      local fields = mode == "ip4" and { "addr", "iface" } or mode == "vnet" and { "addr", "bridge", "firewall", "gateway", "uplink" } or {}
      local ok_field = { mode = true }
      for _, f in ipairs(fields) do ok_field[f] = true end
      for k in sorted_pairs(net) do
        if not ok_field[k] then
          if #fields == 0 then
            error("std.system: " .. at .. ".network: mode = \"" .. mode .. "\" takes no other fields (got '" .. tostring(k) .. "')", level)
          end
          error("std.system: " .. at .. ".network: unknown field '" .. tostring(k) .. "' for mode = \"" .. mode ..
            "\" (mode, " .. concat(fields, ", ") .. ")", level)
        end
      end
      local function ipv4(s)
        if type(s) ~= "string" then return nil end
        local o = { s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$") }
        if #o ~= 4 then return nil end
        for _, x in ipairs(o) do if tonumber(x) > 255 then return nil end end
        return s
      end
      local function ifname(f, v)
        if v ~= nil and (type(v) ~= "string" or not v:match("^[%a][%w]*$") or #v > 15) then
          error("std.system: " .. at .. ".network." .. f .. " must be an interface name (vtnet0)", level)
        end
      end
      if mode == "vnet" and net.addr == "dhcp" then
        if net.gateway ~= nil then
          error("std.system: " .. at .. ".network: gateway comes from DHCP with addr = \"dhcp\"", level)
        end
      elseif mode == "ip4" or mode == "vnet" then
        local a = net.addr
        local ip, len
        if type(a) == "string" then ip, len = a:match("^([^/]+)/(%d+)$") end
        if not ipv4(ip) or tonumber(len) > 32 then
          error("std.system: " .. at .. ".network.addr must be an IPv4 address with a prefix length (" ..
            (mode == "ip4" and "10.0.2.20/32" or "10.0.2.23/24") .. ")", level)
        end
        if addrs[ip] then error("std.system: " .. at .. ".network.addr " .. ip .. " is also used by jail " .. addrs[ip], level) end
        addrs[ip] = name
        ifname("iface", net.iface)
      end
      if mode == "vnet" then
        if net.gateway ~= nil and not ipv4(net.gateway) then
          error("std.system: " .. at .. ".network.gateway must be an IPv4 address (10.0.2.2)", level)
        end
        ifname("bridge", net.bridge)
        if net.bridge ~= nil and not net.bridge:match("^bridge%d+$") then
          error("std.system: " .. at .. ".network.bridge must be named bridge<N> (bridge0)", level)
        end
        if net.uplink ~= false then ifname("uplink", net.uplink) end
        -- one uplink per bridge
        local br = net.bridge or "bridge0"
        local up = net.uplink == nil and "vtnet0" or net.uplink
        if uplinks[br] ~= nil and uplinks[br].up ~= up then
          error("std.system: " .. at .. ".network: bridge " .. br .. " has uplink " .. tostring(uplinks[br].up) ..
            " in jail " .. uplinks[br].jail .. ", here " .. tostring(up), level)
        end
        uplinks[br] = { up = up, jail = name }
        local fw = net.firewall
        if fw ~= nil then
          local fat = at .. ".network.firewall"
          if type(fw) ~= "table" then error("std.system: " .. fat .. " must be a table { tcp = {...}, udp = {...}, icmp = ... }", level) end
          for k in sorted_pairs(fw) do
            if k ~= "tcp" and k ~= "udp" and k ~= "icmp" then
              error("std.system: " .. fat .. ": unknown field '" .. tostring(k) .. "' (tcp, udp, icmp)", level)
            end
          end
          for _, proto in ipairs({ "tcp", "udp" }) do
            local ports = fw[proto]
            if ports ~= nil then
              if type(ports) ~= "table" then error("std.system: " .. fat .. "." .. proto .. " must be a list of ports", level) end
              for i, p in ipairs(ports) do
                if math.type(p) ~= "integer" or p < 1 or p > 65535 then
                  error("std.system: " .. fat .. "." .. proto .. "[" .. i .. "] must be a port (1-65535)", level)
                end
              end
            end
          end
          if fw.icmp ~= nil and type(fw.icmp) ~= "boolean" then error("std.system: " .. fat .. ".icmp must be a boolean", level) end
        end
      end
    end
    if j.mounts ~= nil then
      if type(j.mounts) ~= "table" then error("std.system: " .. at .. ".mounts must be a list of { host = ..., jail = ..., ro = ... }", level) end
      for i, m in ipairs(j.mounts) do
        local mat = at .. ".mounts[" .. i .. "]"
        if type(m) ~= "table" then error("std.system: " .. mat .. " must be a table { host = ..., jail = ..., ro = ... }", level) end
        for k, v in sorted_pairs(m) do
          if k == "host" or k == "jail" then
            if type(v) ~= "string" or not v:match("^/[%w._/-]*$") or v:find("/%.%.?/") or v:find("/%.%.?$") then
              error("std.system: " .. mat .. "." .. k .. " must be an absolute path (letters, digits, . _ - /)", level)
            end
          elseif k == "ro" then
            if type(v) ~= "boolean" then error("std.system: " .. mat .. ".ro must be a boolean", level) end
          else
            error("std.system: " .. mat .. ": unknown field '" .. tostring(k) .. "' (host, jail, ro)", level)
          end
        end
        if m.host == nil or m.jail == nil then error("std.system: " .. mat .. " needs host and jail", level) end
        local top = m.jail:match("^/([^/]*)")
        if top == "" or JAIL_RESERVED[top] then
          error("std.system: " .. mat .. ".jail: the jail's /" .. top .. " is managed by enewald; mount somewhere else (/srv, /var/...)", level)
        end
      end
    end
    if j.limits ~= nil then
      if type(j.limits) ~= "table" then error("std.system: " .. at .. ".limits must be a table", level) end
      for k, v in sorted_pairs(j.limits) do
        local t = JAIL_LIMITS[k]
        if not t then
          local names = sorted_keys(JAIL_LIMITS)
          error("std.system: " .. at .. ".limits: unknown limit '" .. tostring(k) .. "'" .. suggest(tostring(k), names) ..
            " (" .. concat(names, ", ") .. ")", level)
        end
        local ok = (t == "count" and math.type(v) == "integer" and v > 0)
          or (t == "size" and ((math.type(v) == "integer" and v > 0) or (type(v) == "string" and v:match("^%d+[kKmMgGtT]?$"))))
          or (t == "cpus" and type(v) == "string" and v:match("^%d+[%d,-]*$"))
        if not ok then
          local want = ({ count = "a positive integer", size = "a size in bytes, or with a suffix (\"512m\", \"2g\")",
            cpus = "a CPU list (\"0-1\", \"0,2\")" })[t]
          error("std.system: " .. at .. ".limits." .. k .. " must be " .. want, level)
        end
      end
    end
    if j.allow ~= nil then
      if type(j.allow) ~= "table" then error("std.system: " .. at .. ".allow must be a table of name -> boolean", level) end
      for k, v in sorted_pairs(j.allow) do
        if not JAIL_ALLOW[k] then
          local names = sorted_keys(JAIL_ALLOW)
          error("std.system: " .. at .. ".allow: unknown permission '" .. tostring(k) .. "'" .. suggest(tostring(k), names) ..
            " (" .. concat(names, ", ") .. ")", level)
        end
        if type(v) ~= "boolean" then error("std.system: " .. at .. ".allow." .. k .. " must be a boolean", level) end
      end
    end
    if j.depends ~= nil then
      if type(j.depends) ~= "table" then error("std.system: " .. at .. ".depends must be a list of jail names", level) end
      for i, d in ipairs(j.depends) do
        if type(d) ~= "string" or type(jails[d]) ~= "table" then
          error("std.system: " .. at .. ".depends[" .. i .. "]: no jail '" .. tostring(d) .. "' in image.jails", level)
        end
        if d == name then error("std.system: " .. at .. ".depends: a jail can't depend on itself", level) end
      end
    end
  end
  -- start order: depends must not form a cycle
  local state = {}
  local function visit(n, path)
    if state[n] == "done" then return end
    if state[n] == "active" then
      error("std.system: image.jails: depends form a cycle: " .. concat(path, " -> ") .. " -> " .. n, level)
    end
    state[n] = "active"
    path[#path + 1] = n
    for _, d in ipairs(jails[n].depends or {}) do visit(d, path) end
    path[#path] = nil
    state[n] = "done"
  end
  for n in sorted_pairs(jails) do visit(n, {}) end
end

-- image.type = "builder" (kernel "linux"): a Linux build VM for this Mac, from
-- nixpkgs' darwin.linux-builder (see image/linux-builder.nix).
local BUILDER_FIELDS = { cores = "count", memory = "count", disk = "count", max_jobs = "count",
  ssh_port = "port", packages = "list", min_free = "count", max_free = "count", cache_port = "port" }
local function check_builder(img, level)
  if img.kernel ~= "linux" then error("std.system: image.type \"builder\" needs image.kernel = \"linux\"", level) end
  for k in sorted_pairs(img) do
    if k ~= "type" and k ~= "kernel" and k ~= "name" and k ~= "hostname" and k ~= "builder" then
      error("std.system: image." .. tostring(k) .. " is not for a builder (builder images take name, hostname, builder)", level)
    end
  end
  local b = img.builder
  if b == nil then return end
  if type(b) ~= "table" then error("std.system: image.builder must be a table", level) end
  for k, v in sorted_pairs(b) do
    local want = BUILDER_FIELDS[k]
    if not want then
      local names = {}
      for n in sorted_pairs(BUILDER_FIELDS) do names[#names + 1] = n end
      error("std.system: image.builder: unknown field '" .. tostring(k) .. "' (fields: " .. concat(names, ", ") .. ")", level)
    elseif want == "count" and (mtype(v) ~= "integer" or v < 1) then
      error("std.system: image.builder." .. k .. " must be a positive integer", level)
    elseif want == "port" and (mtype(v) ~= "integer" or v < 1024 or v > 65535) then
      error("std.system: image.builder." .. k .. " must be a port number (1024-65535)", level)
    elseif want == "list" and type(v) ~= "table" then
      error("std.system: image.builder." .. k .. " must be a list of package references", level)
    end
  end
  if (b.min_free or 5) >= (b.max_free or 15) then
    error("std.system: image.builder.min_free must be below max_free (GiB free at which Nix's GC starts and stops)", level)
  end
end

-- image.type = "selfhost" (kernel "linux"): a Linux machine with no Nix, only
-- static programs and the static enewald seed (see image/selfhost.nix).
local SELFHOST_FIELDS = { cores = "count", memory = "count", disk = "count", ssh_port = "port",
  seed = "pkg", packages = "list" }
local function check_selfhost(img, level)
  if img.kernel ~= "linux" then error("std.system: image.type \"selfhost\" needs image.kernel = \"linux\"", level) end
  for k in sorted_pairs(img) do
    if k ~= "type" and k ~= "kernel" and k ~= "name" and k ~= "hostname" and k ~= "selfhost" then
      error("std.system: image." .. tostring(k) .. " is not for a selfhost image (it takes name, hostname, selfhost)", level)
    end
  end
  local b = img.selfhost
  if type(b) ~= "table" then error("std.system: image.selfhost must be a table with at least `seed` (the static enewald)", level) end
  if b.seed == nil then error("std.system: image.selfhost.seed is required (\"locked\", or e.g. nixpkgs.pkgsStatic.enewald:override{...})", level) end
  if type(b.seed) == "string" and b.seed ~= "locked" then
    error("std.system: image.selfhost.seed must be \"locked\" (the lock's seed) or a package reference", level)
  end
  for k, v in sorted_pairs(b) do
    local want = SELFHOST_FIELDS[k]
    if not want then
      local names = {}
      for n in sorted_pairs(SELFHOST_FIELDS) do names[#names + 1] = n end
      error("std.system: image.selfhost: unknown field '" .. tostring(k) .. "' (fields: " .. concat(names, ", ") .. ")", level)
    elseif want == "count" and (mtype(v) ~= "integer" or v < 1) then
      error("std.system: image.selfhost." .. k .. " must be a positive integer", level)
    elseif want == "port" and (mtype(v) ~= "integer" or v < 1024 or v > 65535) then
      error("std.system: image.selfhost." .. k .. " must be a port number (1024-65535)", level)
    elseif want == "list" and type(v) ~= "table" then
      error("std.system: image.selfhost." .. k .. " must be a list of package references", level)
    end
  end
end

local function check_linux_installed(img, platform, level)
  if img.type == nil then error("std.system: image.type is required (\"disk\" for image.backend = \"linux\")", level) end
  if img.type ~= "disk" then
    error("std.system: image.backend = \"linux\" requires image.type = \"disk\" (got \"" .. tostring(img.type) .. "\")", level)
  end
  if platform ~= nil then
    if platform.os ~= "linux" then
      error("std.system: image.backend = \"linux\" requires a Linux target (platform.os is '" .. tostring(platform.os) .. "')", level)
    end
    if type(platform.target) ~= "string" or not platform.target:match("^aarch64%-") then
      error("std.system: image.backend = \"linux\" currently targets aarch64-linux (got '" .. tostring(platform.target) .. "')", level)
    end
  end
  if img.jails ~= nil then
    error("std.system: image.jails is FreeBSD-only and cannot be realized on the installed Linux target", level)
  end
  if img.linux ~= nil then
    error("std.system: image.linux (FreeBSD Linuxulator) is FreeBSD-only and cannot be used with image.backend = \"linux\"", level)
  end
  if img.loader_conf ~= nil then
    error("std.system: image.loader_conf is FreeBSD-only and cannot be realized on the installed Linux target", level)
  end
  if img.keymap ~= nil then
    error("std.system: image.keymap (FreeBSD vt keymap) is FreeBSD-only and cannot be realized on the installed Linux target", level)
  end
  if img.kernel ~= nil then
    local key = type(img.kernel) == "userdata" and H.refkey(img.kernel) or ""
    if key:sub(1, 4) ~= "pkg:" then
      error("std.system: image.kernel on image.backend = \"linux\" must be omitted (default Linux kernel) or a package reference", level)
    end
  end
  for k, v in sorted_pairs(img) do
    local choices = IMAGE_FIELDS[k]
    if choices then
      local ok = false
      for _, c in ipairs(choices) do ok = ok or v == c end
      if not ok then
        error("std.system: image." .. k .. " must be one of: " .. concat(choices, ", ") .. " (got " .. tostring(v) .. ")", level)
      end
    elseif IMAGE_STRINGS[k] then
      if type(v) ~= "string" then error("std.system: image." .. k .. " must be a string", level) end
      if k == "timezone" and (not v:match("^[%w_+-]+[%w_+/-]*$") or v:find("//") or v:sub(-1) == "/") then
        error("std.system: image.timezone must be a time zone name like \"Europe/Helsinki\" or \"UTC\", not '" .. v .. "'", level)
      end
      if k == "locale" and not v:match("^%a%a%a?_%u%u%.[%w-]+$") then
        error("std.system: image.locale must be a locale like \"fi_FI.UTF-8\" or \"en_US.UTF-8\", not '" .. v .. "'", level)
      end
    elseif k == "kernel" then
      -- checked above
    elseif k == "network" then
      check_network(v, level + 1)
    elseif k == "ntp" then
      if type(v) == "table" then
        check_services({ ntpd = v }, level + 1, "image.ntp")
      elseif type(v) ~= "boolean" then
        error("std.system: image.ntp must be true, false or { servers = { \"host\", ... } }", level)
      end
    elseif k == "services" then
      check_services(v, level + 1)
      if type(v) == "table" then
        if v.syslogd == true then
          error("std.system: image.services.syslogd is FreeBSD-only and cannot be realized on the installed Linux target", level)
        end
        for i = 1, #v do
          if v[i] == "syslogd" then
            error("std.system: image.services: 'syslogd' is FreeBSD-only and cannot be realized on the installed Linux target", level)
          end
        end
      end
    elseif k == "authorized_keys" or k == "switch_users" or k == "doas_rules" or k == "substituters" then
      if type(v) ~= "table" then error("std.system: image." .. k .. " must be a list of strings", level) end
      for i = 1, #v do
        if type(v[i]) ~= "string" or v[i]:find("\n") then error("std.system: image." .. k .. "[" .. i .. "] must be a one-line string", level) end
        if k == "substituters" and not v[i]:match("^https?://[^%s]+$") and not v[i]:match("^file:///[^%s]*$") then
          error("std.system: image.substituters[" .. i .. "] must be an http(s):// or file:/// cache URL, not '" .. v[i] .. "'", level)
        end
      end
    elseif k == "users" then
      check_users(v, level + 1)
    elseif k == "autologin" or k == "ssh" or k == "persist" or k == "installer" or k == "grow_root" then
      if type(v) ~= "boolean" then error("std.system: image." .. k .. " must be a boolean", level) end
    elseif k == "esp_size" then
      if mtype(v) ~= "integer" or v < 64 then
        error("std.system: image.esp_size must be an integer >= 64 (MiB)", level)
      end
    elseif k == "data_mount" then
      check_data_mount(v, level + 1)
    elseif k == "enewald" then
      local key = type(v) == "userdata" and H.refkey(v) or ""
      if not (v == "locked" or key:sub(1, 4) == "pkg:") then
        error("std.system: image.enewald must be \"locked\" (the binary pinned in enewald.lock) or a package reference", level)
      end
    elseif k == "config" then
      local key = type(v) == "userdata" and H.refkey(v) or nil
      if not (key and key:sub(1, 12) == "path:true:.:") then
        error("std.system: image.config must be std.source(\".\") (the config root, in a git working tree)", level)
      end
    else
      error("std.system: image: unknown field '" .. tostring(k) .. "'", level)
    end
  end
  for _, u in ipairs(img.switch_users or {}) do
    if not (img.users and img.users[u]) then
      error("std.system: image.switch_users: '" .. u .. "' is not in image.users", level)
    end
  end
  local rp = img.root_password
  if rp ~= nil and rp ~= "" and rp ~= "*" and (not rp:match("^%$") or rp:find("[:\n]")) then
    error("std.system: image.root_password must be a crypt(3) hash (e.g. from `openssl passwd -6`), '*' or ''", level)
  end
end

local function check_image(img, level, platform)
  if type(img) ~= "table" then error("std.system: 'image' must be a table (or function(flags, platform) -> table)", level) end
  if img.type == "initramfs" then
    for k in sorted_pairs(img) do
      if k ~= "type" and k ~= "kernel" then
        error("std.system: unsupported initramfs image field '" .. tostring(k) .. "'", level)
      end
    end
    local key = type(img.kernel) == "userdata" and H.refkey(img.kernel)
    if not key or key:sub(1, 4) ~= "pkg:" then
      error("std.system: initramfs image.kernel must be a package reference", level)
    end
    return
  end
  if img.type == "selfhost" then return check_selfhost(img, level) end
  if img.backend == "linux" then return check_linux_installed(img, platform, level) end
  if img.backend == "freebsd" and platform ~= nil and platform.os ~= "freebsd" then
    error("std.system: image.backend = \"freebsd\" requires a FreeBSD target (platform.os is '" .. tostring(platform.os) .. "')", level)
  end
  if img.type == "builder" or img.kernel == "linux" then
    if img.type ~= "builder" then error("std.system: image.kernel \"linux\" is only for image.type = \"builder\" or \"selfhost\"", level) end
    return check_builder(img, level)
  end
  for k, v in sorted_pairs(img) do
    local choices = IMAGE_FIELDS[k]
    if choices then
      local ok = false
      for _, c in ipairs(choices) do ok = ok or v == c end
      if not ok then
        error("std.system: image." .. k .. " must be one of: " .. concat(choices, ", ") .. " (got " .. tostring(v) .. ")", level)
      end
    elseif IMAGE_STRINGS[k] then
      if type(v) ~= "string" then error("std.system: image." .. k .. " must be a string", level) end
      if k == "data_size" and not v:match("^[1-9]%d*[KMGT]?$") then
        error("std.system: image.data_size must be a size like \"8G\" (K, M, G or T), not '" .. v .. "'", level)
      end
      -- a zoneinfo name (Europe/Helsinki, UTC); the build checks it exists
      if k == "timezone" and (not v:match("^[%w_+-]+[%w_+/-]*$") or v:find("//") or v:sub(-1) == "/") then
        error("std.system: image.timezone must be a time zone name like \"Europe/Helsinki\" or \"UTC\", not '" .. v .. "'", level)
      end
      -- a vt(4) keymap (/usr/share/vt/keymaps/<name>.kbd); the build checks it exists
      if k == "keymap" and not v:match("^[%w_-]+[%w._-]*$") then
        error("std.system: image.keymap must be a vt keymap name like \"fi\" or \"us.dvorak\", not '" .. v .. "'", level)
      end
      -- a locale (/usr/share/locale/<name>); the build checks it exists
      if k == "locale" and not v:match("^%a%a%a?_%u%u%.[%w-]+$") then
        error("std.system: image.locale must be a locale like \"fi_FI.UTF-8\" or \"en_US.UTF-8\", not '" .. v .. "'", level)
      end
    elseif k == "kernel" then
      check_freebsd_kernel(v, level + 1)
    elseif k == "network" then
      check_network(v, level + 1)
    elseif k == "ntp" then
      -- true (pool.ntp.org) | false | { servers = { ... } }: the ntpd module
      if type(v) == "table" then
        check_services({ ntpd = v }, level + 1, "image.ntp")
      elseif type(v) ~= "boolean" then
        error("std.system: image.ntp must be true, false or { servers = { \"host\", ... } }", level)
      end
    elseif k == "services" then
      check_services(v, level + 1)
    elseif k == "authorized_keys" or k == "switch_users" or k == "doas_rules" or k == "substituters" then
      if type(v) ~= "table" then error("std.system: image." .. k .. " must be a list of strings", level) end
      for i = 1, #v do
        if type(v[i]) ~= "string" or v[i]:find("\n") then error("std.system: image." .. k .. "[" .. i .. "] must be a one-line string", level) end
        if k == "substituters" and not v[i]:match("^https?://[^%s]+$") and not v[i]:match("^file:///[^%s]*$") then
          error("std.system: image.substituters[" .. i .. "] must be an http(s):// or file:/// cache URL, not '" .. v[i] .. "'", level)
        end
      end
    elseif k == "users" then
      check_users(v, level + 1)
    elseif k == "jails" then
      check_jails(v, img, level + 1)
    elseif k == "linux" then
      check_linux(v, level + 1)
    elseif k == "autologin" or k == "ssh" or k == "persist" or k == "installer" or k == "grow_root" then
      if type(v) ~= "boolean" then error("std.system: image." .. k .. " must be a boolean", level) end
    elseif k == "esp_size" then
      if mtype(v) ~= "integer" or v < 64 then
        error("std.system: image.esp_size must be an integer >= 64 (MiB)", level)
      end
    elseif k == "data_mount" then
      check_data_mount(v, level + 1)
    elseif k == "enewald" then
      -- enewald on the machine: "locked" is the binary pinned for the
      -- target's system in enewald.lock (`enewald pin-seed`), fetched from
      -- the lock's cache; or a package reference (built here)
      local key = type(v) == "userdata" and H.refkey(v) or ""
      if not (v == "locked" or key:sub(1, 4) == "pkg:") then
        error("std.system: image.enewald must be \"locked\" (the binary pinned in enewald.lock) or a package reference", level)
      end
    elseif k == "config" then
      -- the config's own tree, shipped so the machine can rebuild itself
      -- (`enewald switch` with no config); the host adds the entry and --set
      local key = type(v) == "userdata" and H.refkey(v) or nil
      if not (key and key:sub(1, 12) == "path:true:.:") then
        error("std.system: image.config must be std.source(\".\") (the config root, in a git working tree)", level)
      end
    else
      error("std.system: image: unknown field '" .. tostring(k) .. "'", level)
    end
  end
  if img.type == nil then error("std.system: image.type is required (\"iso\" or \"disk\")", level) end
  for _, u in ipairs(img.switch_users or {}) do
    if not (img.users and img.users[u]) then
      error("std.system: image.switch_users: '" .. u .. "' is not in image.users", level)
    end
  end
  local rp = img.root_password
  if rp ~= nil and rp ~= "" and rp ~= "*" and (not rp:match("^%$") or rp:find("[:\n]")) then
    error("std.system: image.root_password must be a crypt(3) hash (e.g. from `openssl passwd -6`), '*' or ''", level)
  end
end

-- Field checks shared by std.system and std.module. A module may leave any
-- field out, and its image may be partial (it is checked after the merge).
local function check_def(def, what, level)
  level = level + 1
  if type(def) ~= "table" then error(what .. ": expected a table", level) end
  for k in sorted_pairs(def) do
    if not SYSTEM_FIELDS[k] then error(what .. ": unknown field '" .. tostring(k) .. "'" .. suggest(tostring(k), sorted_keys(SYSTEM_FIELDS)), level) end
  end
  if def.imports ~= nil then
    if type(def.imports) ~= "table" then error(what .. ": 'imports' must be a list of module names", level) end
    for i = 1, #def.imports do
      if type(def.imports[i]) ~= "string" then error(what .. ": imports[" .. i .. "] must be a module name string", level) end
    end
  end
  if def.options ~= nil and type(def.options) ~= "table" then error(what .. ": 'options' must be a table of std.option{...}", level) end
  if def.packages ~= nil and type(def.packages) ~= "function" and type(def.packages) ~= "table" then
    error(what .. ": 'packages' must be a function(flags, platform) -> table (or a table)", level)
  end
  if def.flags ~= nil and type(def.flags) ~= "table" then error(what .. ": 'flags' must be a table of flag values", level) end
  if def.constraints ~= nil and type(def.constraints) ~= "table" then error(what .. ": 'constraints' must be a list of std.constraint(...)", level) end
  if def.packageFlags ~= nil and type(def.packageFlags) ~= "table" then
    error(what .. ": 'packageFlags' must be a table of package -> { flag = value }", level)
  end
  if def.priority ~= nil then
    if type(def.priority) ~= "table" then error(what .. ": 'priority' must be a table of package -> integer", level) end
    for pkg, v in sorted_pairs(def.priority) do
      if type(pkg) ~= "string" or math.type(v) ~= "integer" or v < 0 then
        error(what .. ": priority." .. tostring(pkg) .. ": expected a non-negative integer (lower wins; packages default to 100, FreeBSD base to 50), got " .. safe_tostring(v), level)
      end
    end
  end
  if def.nixpkgs ~= nil and type(def.nixpkgs) ~= "table" then error(what .. ": 'nixpkgs' must be a table of arguments for import <nixpkgs>", level) end
  if def.repositories ~= nil then
    if type(def.repositories) ~= "table" then error(what .. ": 'repositories' must be a list", level) end
    local i, seen = 0, {}
    for k, repo in sorted_pairs(def.repositories) do
      i = i + 1
      if k ~= i or (repo ~= "enewald" and repo ~= "nixpkgs") then
        error(what .. ": 'repositories' must be a list of 'enewald' and 'nixpkgs'", level)
      end
      if seen[repo] then error(what .. ": duplicate repository '" .. repo .. "'", level) end
      seen[repo] = true
    end
    if i == 0 then error(what .. ": 'repositories' must contain at least one repository", level) end
  end
  if def.platform ~= nil then
    if type(def.platform) ~= "table" then error(what .. ": 'platform' must be a table { system = ..., cross = ... }", level) end
    for k, v in sorted_pairs(def.platform) do
      if k ~= "system" and k ~= "cross" then error(what .. ": platform: unknown field '" .. tostring(k) .. "'", level) end
      if type(v) ~= "string" then error(what .. ": platform." .. k .. " must be a string", level) end
    end
  end
  if def.smokeIgnore ~= nil then
    if type(def.smokeIgnore) ~= "table" then error(what .. ": 'smokeIgnore' must be a table of package -> { binary, ... }", level) end
    for pkg, bins in sorted_pairs(def.smokeIgnore) do
      if type(pkg) ~= "string" or type(bins) ~= "table" then
        error(what .. ": smokeIgnore: expected package name -> list of binary names", level)
      end
    end
  end
  if def.profiles ~= nil and type(def.profiles) ~= "table" and type(def.profiles) ~= "function" then
    error(what .. ": 'profiles' must be a list of module names or function(platform) -> list", level)
  end
  if def.image ~= nil and type(def.image) ~= "function" and type(def.image) ~= "table" then
    error(what .. ": 'image' must be a table (or function(flags, platform) -> table)", level)
  end
  if def.baseFlags ~= nil and def.baseFlags ~= "packages" and def.baseFlags ~= "deep" then
    error(what .. ": 'baseFlags' must be \"packages\" (std.base packages listed in `packages`) or \"deep\" (every first-class package, system-wide)", level)
  end
  if def.useFlags ~= nil and type(def.useFlags) ~= "boolean" and def.useFlags ~= "deep" then
    error(what .. ": 'useFlags' must be true (listed packages only) or \"deep\" (the whole dependency tree)", level)
  end
  if def.replace ~= nil and type(def.replace) ~= "table" and type(def.replace) ~= "function" then
    error(what .. ": 'replace' must be a table (or function(flags) -> table) of nixpkgs attr -> package", level)
  end
end

--- Describe a system. Returned from the entry config file. A system with
--- `imports` takes the rest of its fields from the modules it imports; any
--- system can itself be imported as a module.
function std.system(def)
  check_def(def, "std.system", 2)
  if def.purity ~= nil and def.purity ~= "strict" then
    error("std.system: purity must be 'strict'", 2)
  end
  if def.reproducibility ~= nil and def.reproducibility ~= "required" then
    error("std.system: reproducibility must be 'required'", 2)
  end
  if def.imports == nil then
    if type(def.options) ~= "table" then error("std.system: 'options' must be a table of std.option{...}", 2) end
    if type(def.packages) ~= "function" then error("std.system: 'packages' must be a function(flags) -> table", 2) end
    -- a complete image is checked where it's written; it's checked again after the merge
    if type(def.image) == "table" then check_image(def.image, 3) end
  end
  local s = freeze(def)
  is_system[s] = true
  is_module[s] = true
  return s
end

--- A part of a system, for `imports`: any std.system field. Options,
--- constraints and profiles are collected; packages, image, replace and the
--- other tables are merged (std.mkDefault / std.mkForce decide conflicts).
function std.module(def)
  check_def(def, "std.module", 2)
  if def.purity ~= nil or def.reproducibility ~= nil then
    error("purity and reproducibility belong on the entry std.system", 2)
  end
  local m = freeze(def)
  is_module[m] = true
  return m
end

-- Curated alias groups: switch keys (lowercased, after stripping with/enable/
-- use/Support/without/disable/no) that mean exactly the same feature in nixpkgs.
-- A bool flag named after any member drives all members. Alternative
-- implementations are deliberately NOT merged (gnutls is not ssl, xcb is not x11,
-- editline is not readline). Package counts are from `enewald harvest`.
local FLAG_ALIASES = {
  { "pulseaudio", "pulse", "libpulseaudio" },        -- 61 + 64 + 2
  { "docs", "doc", "documentation", "gtkdoc" },        -- 54 + 43 + 35 + 2
  { "manpages", "man", "manpage" },                    -- 45 + 6 + 2
  { "nls", "i18n", "gettext" },                        -- 19 + 6 + 1
  { "kerberos", "gssapi", "gss", "krb5" },             -- 8 + 14 + 10 + 3
  { "opengl", "gl", "libgl" },                         -- 35 + 14 + 2
  { "x11", "x", "xlib", "libx11" },                    -- 111 + 13 + 18 + 3
  { "python", "python3" },                             -- 135 + 1
  { "tests", "test" },                                 -- 17 + 1
  { "ncurses", "curses", "ncursesw" },                 -- 18 + 14
  { "udev", "libudev" },                               -- 31 + 1
  { "introspection", "gi" },                           -- 53 + 1
  { "alsa", "libasound" },
}
local alias_of = {}
for _, group in ipairs(FLAG_ALIASES) do
  for _, k in ipairs(group) do alias_of[k] = group end
end
std.flagAliases = freeze(FLAG_ALIASES)

std.pairs = sorted_pairs
std.freeze = freeze
std.path = H.path
std.source = H.source
function std.isFrozen(t) return frozen[t] ~= nil end
function std.trace(msg, v)
  H.trace(safe_tostring(msg))
  return v
end

---------------------------------------------------------------------------
-- Evaluation
---------------------------------------------------------------------------



local function fail(msg) error(msg, 0) end

---------------------------------------------------------------------------
-- Modules: imports, and merging their fields
---------------------------------------------------------------------------

-- Two values that are the same thing: the same Lua value, or package/path
-- references with the same contents (each `nixpkgs.redis` is a fresh userdata).
local function same(a, b)
  if rawequal(a, b) then return true end
  if type(a) == "userdata" and type(b) == "userdata" and H.refkey then
    local ka, kb = H.refkey(a), H.refkey(b)
    return ka ~= nil and ka == kb
  end
  return false
end

local function show(v)
  if type(v) == "string" then return raw_format("%q", v) end
  return safe_tostring(v)
end

-- (is a list, number of entries) of a plain or frozen table
local function list_shape(t)
  local s = frozen[t] or t
  local n = 0
  for _ in next, s do n = n + 1 end
  return n == #s, n
end

-- Merge `b` (set by module `ob`) into `a` at `path`. `owners` records which
-- module set each path, for conflict messages. Attrsets merge per key, lists
-- concatenate (dropping values `a` already has), and anything else must be
-- the same on both sides unless a priority (std.mkDefault / std.mkForce)
-- decides. `deep` is true or how many table levels merge; below that,
-- tables are values too (packages: deep = 1, a package is set by one module).
local merge
local function owner_of(owners, path)
  local p = path
  while p do
    if owners[p] then return owners[p] end
    p = p:match("^(.*)%.[^.]*$")
  end
  return "?"
end
local function merge_values(a, b, path, ob, owners, deep)
  if same(a, b) then return a end
  if (deep == true or deep > 0) and type(a) == "table" and type(b) == "table" and not is_prio[a] and not is_prio[b] then
    local inner = deep == true or deep - 1
    local la, na = list_shape(a)
    local lb, nb = list_shape(b)
    if nb == 0 then return a end
    if na == 0 then owners[path] = ob; return b end
    local sa, sb = frozen[a] or a, frozen[b] or b
    if la and lb then
      local out = {}
      for i = 1, na do out[i] = sa[i] end
      for i = 1, nb do
        local x, dup = sb[i], false
        if type(x) ~= "table" then
          for j = 1, na do if same(sa[j], x) then dup = true; break end end
        end
        if not dup then out[#out + 1] = x end
      end
      return freeze(out)
    elseif not la and not lb then
      local out = {}
      for k, v in next, sa do out[k] = v end
      for _, k in ipairs(sorted_keys(sb)) do
        out[k] = merge(sa[k], sb[k], path .. "." .. safe_tostring(k), ob, owners, inner)
      end
      return freeze(out)
    end
    fail(safe_format("%s: a list (%s) and a table (%s) can't be merged", path,
      la and owner_of(owners, path) or ob, la and ob or owner_of(owners, path)))
  end
  fail(safe_format("%s: %s (set by %s) conflicts with %s (set by %s); choose with std.mkForce or std.mkDefault",
    path, show(a), owner_of(owners, path), show(b), ob))
end
merge = function(a, b, path, ob, owners, deep)
  if a == nil then owners[path] = ob; return b end
  if b == nil then return a end
  local pa, va = 100, a
  if is_prio[a] then pa, va = a.prio, a.value end
  local pb, vb = 100, b
  if is_prio[b] then pb, vb = b.prio, b.value end
  if pa < pb then return a end
  if pb < pa then owners[path] = ob; return b end
  local m = merge_values(va, vb, path, ob, owners, deep)
  if is_prio[a] or is_prio[b] then return prio(pa, m) end
  return m
end

-- Drop priority wrappers once everything is merged. Tables without wrappers
-- are returned as they are (std.base packages are known by identity).
local function strip(v)
  if is_prio[v] then return (strip(v.value)), true end
  if type(v) ~= "table" then return v, false end
  local s = frozen[v] or v
  local out, changed = nil, false
  for k, x in next, s do
    local y, c = strip(x)
    if c then
      if not out then out = {}; for k2, x2 in next, s do out[k2] = x2 end end
      out[k] = y
      changed = true
    end
  end
  if changed then return freeze(out), true end
  return v, false
end

-- The entry and everything it imports, imports first (each module once).
local function collect_modules(sys, entry)
  local order, state = {}, {}
  local function visit(m, name, chain)
    if state[m] == "done" then return end
    if state[m] == "active" then fail("import cycle: " .. concat(chain, " -> ") .. " -> " .. name) end
    state[m] = "active"
    chain[#chain + 1] = name
    local imports = m.imports or {}
    for i = 1, #imports do
      local n = imports[i]
      local v = H.require(n)
      if not is_module[v] then
        fail(name .. ": imports '" .. n .. "', which must return std.module{...} or std.system{...}")
      end
      visit(v, n .. ".lua", chain)
    end
    chain[#chain] = nil
    state[m] = "done"
    order[#order + 1] = { def = m, name = name }
  end
  visit(sys, entry, {})
  return order
end

-- Merge one field over all modules, in order. `get(module)` gives its value.
local function merge_field(mods, field, deep, get)
  local acc, owners = nil, {}
  for _, M in ipairs(mods) do
    local v
    if get then v = get(M) else v = M.def[field] end
    if v ~= nil then acc = merge(acc, v, field, M.name, owners, deep) end
  end
  return (strip(acc))
end

local function os_of(target)
  return target:find("freebsd") and "freebsd"
    or target:find("darwin") and "darwin"
    or target:find("openbsd") and "openbsd"
    or target:find("netbsd") and "netbsd"
    or "linux"
end

local current_platform = freeze({
  system = H.currentSystem,
  target = H.currentSystem,
  os = os_of(H.currentSystem),
})
local ROOTS
-- False while config files load (the entry and its imports): the platform
-- comes from them, so recipes can't see it yet (see unresolved_platform).
local platform_resolved = false

-- What a recipe gets as `platform` before the platform is resolved: a
-- `packages = { x = enewald.x }` table runs recipes while its file loads,
-- which used to hand them the host's platform without a word.
local function unresolved_platform(src, name)
  return setmetatable({}, {
    __index = function(_, k)
      error(src .. "." .. name .. ": the recipe reads platform." .. tostring(k) ..
        " while a config file is loading, before the platform is known; refer to recipes" ..
        " inside a function, e.g. packages = function(flags, platform) return { ... } end", 2)
    end,
    __newindex = function() error("platform is immutable", 2) end,
    __metatable = false,
  })
end

local function build_platform_of(p)
  if p.cross == nil then return p end
  return freeze({
    system = p.system,
    target = p.system,
    os = os_of(p.system),
  })
end

function std.forBuild(fn)
  if type(fn) ~= "function" then error("std.forBuild: expected a function", 2) end
  local saved = current_platform
  current_platform = build_platform_of(saved)
  local ok, res = pcall(fn)
  current_platform = saved
  if not ok then error(res, 0) end
  return res
end

local function evaluate(sys, entry, overrides, platform_override)
  if not is_system[sys] then fail(entry .. ": the config must return std.system{...}") end
  platform_resolved = false
  local mods = collect_modules(sys, entry)
  for _, M in ipairs(mods) do
    if M.name ~= entry and (M.def.purity ~= nil or M.def.reproducibility ~= nil) then
      fail(M.name .. ": purity and reproducibility belong on the entry std.system")
    end
  end
  local module_names = {}
  for i, M in ipairs(mods) do module_names[i] = M.name end

  -- Option declarations, from every module.
  local decls, names, declared_by = {}, {}, {}
  for _, M in ipairs(mods) do
    for name, d in sorted_pairs(M.def.options or {}) do
      if type(name) ~= "string" then fail(M.name .. ": options: flag names must be strings") end
      if not is_option[d] then fail(M.name .. ": options." .. name .. ": expected std.option{...}") end
      if decls[name] then fail("option '" .. name .. "' is declared by both " .. declared_by[name] .. " and " .. M.name) end
      decls[name] = d
      declared_by[name] = M.name
      names[#names + 1] = name
    end
  end
  sort(names)

  -- Fields that are known before flags.
  local sys_platform = merge_field(mods, "platform", true)
  local repositories = merge_field(mods, "repositories", false)
  local sys_nixpkgs = merge_field(mods, "nixpkgs", true)
  local sys_smoke = merge_field(mods, "smokeIgnore", true)
  local sys_use_flags = merge_field(mods, "useFlags", true)
  local sys_base_flags = merge_field(mods, "baseFlags", true)
  local sys_pkg_flags = merge_field(mods, "packageFlags", true)
  local sys_priority = merge_field(mods, "priority", true)

  -- Layers, lowest precedence first: option defaults, profiles in order, then `flags`.
  local layers = {}
  -- Platform first: it is not a flag, because arch profiles (which set flags)
  -- are chosen by it. `cross` is a nixpkgs lib.systems.examples name or a triple.
  local platform = { system = H.currentSystem, cross = nil }
  for k, v in sorted_pairs(sys_platform or {}) do platform[k] = v end
  for k, v in sorted_pairs(platform_override or {}) do platform[k] = v end
  if sys.purity or sys.reproducibility then
    if not ((sys_platform and sys_platform.system) or (platform_override and platform_override.system)) or platform.system == "" then
      fail("strict build policy requires an explicit platform.system (or --system)")
    end
    if not platform.cross or platform.cross == "" then
      fail("strict build policy requires an explicit platform.cross (or --target); use 'native' for the build platform")
    end
  end
  if platform.cross == "native" then platform.cross = nil end
  platform.target = platform.cross or platform.system
  -- the OS the packages run on (for per-OS flag masks)
  platform.os = os_of(platform.target)
  platform = freeze(platform)
  current_platform = platform
  platform_resolved = true

  -- Per module, imports first: its profiles, then its own `flags`. So the
  -- entry's layers come last, as for a config without imports, and a module
  -- that imports another overrides it.
  for _, M in ipairs(mods) do
    local profiles = M.def.profiles or {}
    if type(profiles) == "function" then profiles = profiles(platform) end
    if type(profiles) ~= "table" then fail("profiles(platform) must return a list of module names") end
    for i = 1, #profiles do
      local mod = profiles[i]
      if type(mod) ~= "string" then fail("profiles[" .. i .. "]: expected a module name string") end
      layers[#layers + 1] = { name = mod, values = H.require(mod) }
    end
    if M.def.flags ~= nil then layers[#layers + 1] = { name = M.name .. " (flags)", values = M.def.flags } end
  end
  if overrides ~= nil then layers[#layers + 1] = { name = "command line (--set)", values = overrides, cli = true } end

  local chosen = {}
  for _, name in ipairs(names) do
    local d = decls[name]
    if d.default ~= nil then chosen[name] = { value = d.default, prio = 1500, origin = "default" } end
  end
  for _, L in ipairs(layers) do
    if type(L.values) ~= "table" then fail(L.name .. ": a profile must return a table of flag values") end
    for k, v in sorted_pairs(L.values) do
      local d = type(k) == "string" and decls[k]
      if not d then fail(L.name .. ": unknown flag '" .. tostring(k) .. "'" .. suggest(tostring(k), names)) end
      local p, val = 100, v
      if is_prio[v] then p, val = v.prio, v.value end
      local ok, why = check_type(d.type, val)
      -- --set parses 5 and true as JSON; a string or enum flag takes their text
      if not ok and L.cli and (type(val) == "number" or type(val) == "boolean") then
        local text = mtype(val) == "integer" and raw_format("%d", val) or safe_tostring(val)
        if check_type(d.type, text) then ok, val = true, text end
      end
      if not ok then fail(L.name .. ": flag '" .. k .. "': " .. why) end
      local cur = chosen[k]
      -- Lower priority number wins; at equal priority the later layer wins.
      if cur == nil or p <= cur.prio then chosen[k] = { value = val, prio = p, origin = L.name } end
    end
  end

  local values, origins = {}, {}
  for _, name in ipairs(names) do
    local c = chosen[name]
    if c == nil then fail("flag '" .. name .. "' has no default and no profile sets it") end
    values[name] = c.value
    origins[name] = c.origin
  end
  values = freeze(values)

  -- Platform flags (march / mtune) complete the platform: they don't choose
  -- profiles, so they can be flags (set by arch profiles, --set, mkDefault).
  local gcc, gcc_from = {}, {}
  for _, name in ipairs(names) do
    local d = decls[name]
    if d.platform then
      local key = d.platform == "march" and "arch" or "tune"
      if gcc_from[key] then fail("flags '" .. gcc_from[key] .. "' and '" .. name .. "' both set platform " .. d.platform) end
      gcc_from[key] = name
      local v = frozen[values][name]
      if v ~= "" then gcc[key] = v end
    end
  end
  if next(gcc) ~= nil then
    local p2 = {}
    for k, v in sorted_pairs(platform) do p2[k] = v end
    p2.gcc = freeze(gcc)
    platform = freeze(p2)
    current_platform = platform
  end

  -- Flags as seen by user code: frozen, and reading an undeclared flag is an error.
  local function strict_flags(reads)
    return make_proxy(frozen[values], function(_, k)
      local v = frozen[values][k]
      if v == nil then
        error("unknown flag '" .. tostring(k) .. "'" .. suggest(tostring(k), names), 2)
      end
      if reads then reads[k] = true end
      return v
    end)
  end

  -- Constraints: report the flags the failing check read, with where each was set.
  local constraints = {}
  for _, M in ipairs(mods) do
    local cs = M.def.constraints or {}
    for i = 1, #cs do constraints[#constraints + 1] = cs[i] end
  end
  for i = 1, #constraints do
    local c = constraints[i]
    if not is_constraint[c] then fail("constraints[" .. i .. "]: expected std.constraint(msg, fn)") end
    local reads = {}
    local ok, res = pcall(c.check, strict_flags(reads))
    if not ok then fail("constraint '" .. c.msg .. "' (" .. c.where .. ") raised an error: " .. safe_tostring(res)) end
    if not res then
      local lines = { "constraint failed: " .. c.msg .. "  [" .. c.where .. "]" }
      for _, k in ipairs(sorted_keys(reads)) do
        lines[#lines + 1] = "  " .. k .. " = " .. safe_tostring(frozen[values][k]) .. "    (set by " .. origins[k] .. ")"
      end
      fail(concat(lines, "\n"))
    end
  end

  -- A module's field, or what its function returns for these flags.
  local function dynamic(field, what)
    return function(M)
      local v = M.def[field]
      if type(v) == "function" then
        v = v(strict_flags(nil), platform)
        if v ~= nil and type(v) ~= "table" then fail(M.name .. ": " .. what) end
      end
      return v
    end
  end
  local packages = merge_field(mods, "packages", 1,
    dynamic("packages", "packages(flags) must return a table of name -> package")) or {}

  -- First-class packages (std.base.*): config flags they list, then their
  -- packageFlags, each checked against the package's own types. With
  -- baseFlags = "deep", every first-class package gets its flags system-wide
  -- (a nixpkgs overlay), so dependencies are built the same way.
  local pkg_flags = sys_pkg_flags or {}
  if type(pkg_flags) ~= "table" then fail("packageFlags must be a table of package -> { flag = value }") end
  local base_deep = sys_base_flags == "deep"
  local base_report, base_overlay = {}, {}
  local function masked(x, v)
    if not x.os or v ~= true then return false end
    for _, o in ipairs(x.os) do if o == platform.os then return false end end
    return true
  end
  local function base_choose(name, m)
    local chosen, unsupported, from = {}, {}, {}
    for f, x in sorted_pairs(m.flags) do
      local v = frozen[values][f]
      if v ~= nil then
        local ok = check_type(x.type, v)
        if not ok then
          unsupported[f] = safe_format("%s = %s is not one of its choices (%s)", f, safe_tostring(v), x.type.name)
        elseif masked(x, v) then
          unsupported[f] = safe_format("%s = %s is %s only (target: %s)", f, safe_tostring(v), concat(x.os, "/"), platform.os)
        else chosen[f] = v; from[f] = "flags" end
      end
    end
    for f, v in sorted_pairs(pkg_flags[name] or {}) do
      local x = m.flags[f]
      if not x then
        fail(safe_format("packageFlags.%s: %s has no flag '%s'%s (its flags: %s)", name, m.name, tostring(f),
          suggest(tostring(f), sorted_keys(m.flags)), concat(sorted_keys(m.flags), ", ")))
      end
      local ok, why = check_type(x.type, v)
      if not ok then fail("packageFlags." .. name .. "." .. f .. ": " .. why) end
      if masked(x, v) then
        fail(safe_format("packageFlags.%s.%s: %s only, and the packages run on %s", name, f, concat(x.os, "/"), platform.os))
      end
      chosen[f] = v; from[f] = "packageFlags"; unsupported[f] = nil
    end
    local implied = {}
    for _, imp in ipairs(m.implies) do
      local hit = true
      for k, v in next, imp.when do if chosen[k] ~= v then hit = false end end
      if hit then
        for k, v in sorted_pairs(imp.set) do
          if chosen[k] ~= nil and chosen[k] ~= v then
            fail(safe_format("%s: %s = %s needs %s = %s (%s); set by %s", name, next(imp.when),
              safe_tostring(imp.when[next(imp.when)]), k, safe_tostring(v), imp.why, from[k]))
          end
          chosen[k] = v; from[k] = "implied"
          implied[k] = imp.why
        end
      end
    end
    for _, r in ipairs(m.requires) do
      if chosen[r[1]] == true and chosen[r[2]] == false then
        fail(safe_format("%s: flag '%s' needs '%s' (%s); set by %s and %s", name, r[1], r[2], r[3], from[r[1]], from[r[2]]))
      end
    end
    local args, n = {}, 0
    for f, v in sorted_pairs(chosen) do
      for a, x in next, m.flags[f].args(v) do args[a] = x; n = n + 1 end
    end
    base_report[name] = { attr = base_deep and m.deep_attr or m.attr, flags = chosen, unsupported = unsupported,
      implied = next(implied) and implied or nil, deep = base_deep or nil }
    return args, n
  end
  local function attr_ref(attr)
    local ref = H.nixpkgs
    for part in attr:gmatch("[^.]+") do ref = ref[part] end
    return ref
  end
  if base_deep then
    for _, name in ipairs(sorted_keys(base_api)) do
      local m = base_marker[base_api[name]]
      local args, n = base_choose(name, m)
      if n > 0 then base_overlay[m.deep_attr] = args end
    end
  end
  local resolved = {}
  for name, p in sorted_pairs(packages) do
    local m = base_marker[p]
    if m then
      if base_deep then
        resolved[name] = attr_ref(m.deep_attr)   -- the overlay carries its flags
      else
        local args, n = base_choose(name, m)
        local ref = attr_ref(m.attr)
        resolved[name] = n > 0 and ref:override(args) or ref
      end
    else
      if pkg_flags[name] ~= nil and not (base_deep and base_api[name]) then
        fail("packageFlags." .. name .. ": not a first-class package (std.base." .. name .. "); use :override{...}")
      end
      resolved[name] = p
    end
  end
  for name in sorted_pairs(pkg_flags) do
    if base_deep then
      if not base_api[name] then
        fail("packageFlags." .. tostring(name) .. ": no first-class package '" .. tostring(name) .. "'" ..
          suggest(tostring(name), sorted_keys(base_api)))
      end
    elseif packages[name] == nil then
      fail("packageFlags." .. tostring(name) .. ": no such package in `packages`" ..
        (base_api[name] and " (or set baseFlags = \"deep\" to configure it as a dependency)" or ""))
    end
  end
  packages = resolved
  -- Which entry wins a file both link into the system's FHS farm (lower wins).
  local has_priority = false
  for name in sorted_pairs(sys_priority or {}) do
    has_priority = true
    if packages[name] == nil then
      fail("priority." .. tostring(name) .. ": no such package in `packages`" .. suggest(tostring(name), sorted_keys(packages)))
    end
  end

  -- System-wide replacements: nixpkgs attr -> new package. Everything that
  -- depends on the attr is affected; the host decides graft vs rebuild by ABI.
  local replace = merge_field(mods, "replace", true, dynamic("replace", "replace(flags) must return a table"))

  local image = merge_field(mods, "image", true, dynamic("image", "image(flags, platform) must return a table"))
  if image ~= nil then check_image(image, 2, platform) end
  local image_pkgs = nil
  local use_enewald = repositories == nil
  for _, repo in ipairs(repositories or {}) do
    if repo == "enewald" then use_enewald = true end
  end
  if use_enewald and image ~= nil and image.type ~= "initramfs" and image.kernel ~= "linux" and image.backend ~= "linux" then
    local ip = {}
    for _, n in ipairs({
      "coreutils", "dhcpcd", "doas", "gnugrep", "libarchive",
      "lighttpd", "openntpd", "openrc", "openssh",
    }) do
      if H.has_recipe(n) then ip[n] = ROOTS.enewald[n] end
    end
    for _, n in ipairs({
      "bin", "mount", "umount", "mount-cd9660", "mount-msdosfs", "login",
      "su", "pwd-mkdb", "chroot", "swapon", "newfs-msdos", "growfs",
      "fsck", "fsck-ffs", "geom", "newfs",
      "kernel", "stand-efi", "libpam", "libcrypt", "libkiconv", "libutil",
      "libnv", "libmd", "msun", "libgeom", "libjail", "libcapsicum", "libcasper", "libxo",
    }) do
      local recipe = "freebsd-" .. n
      if H.has_recipe(recipe) then ip[n:gsub("-", "_")] = ROOTS.enewald[recipe] end
    end
    if next(ip) ~= nil then image_pkgs = freeze(ip) end
  elseif use_enewald and image ~= nil and image.backend == "linux" and H.has_recipe("openrc") then
    -- the installed Linux backend takes only OpenRC from the collection so far
    image_pkgs = freeze({ openrc = ROOTS.enewald.openrc })
  end

  -- Flags offered to nixpkgs package arguments (when useFlags is on):
  --   bool flags drive switches (withFoo, fooSupport, ...) and their `args`;
  --   other flags pass their value to their `args` only;
  --   enum flags with `switches` become one bool entry per choice ("ssl.gnutls").
  local use_flags = nil
  if sys_use_flags then
    use_flags = {}
    local key_owner = {} -- switch key -> entry, to catch two flags driving one switch
    local function switch_keys(entry, own, extra)
      local keys, seen = {}, { [own:lower()] = true }
      local function add(k)
        k = k:lower()
        if not seen[k] then seen[k] = true; keys[#keys + 1] = k end
      end
      for _, k in ipairs(alias_of[own:lower()] or {}) do add(k) end
      for i = 1, #extra do add(extra[i]) end
      sort(keys)
      local all = { own:lower() }
      for i = 1, #keys do all[#all + 1] = keys[i] end
      for _, k in ipairs(all) do
        if key_owner[k] and key_owner[k] ~= entry then
          fail("flags '" .. key_owner[k] .. "' and '" .. entry .. "' both drive the '" .. k .. "' switches")
        end
        key_owner[k] = entry
      end
      return keys
    end
    for _, name in ipairs(names) do
      local d = decls[name]
      local v = frozen[values][name]
      if d.nixpkgs and d.type == types.bool then
        use_flags[name] = { value = v, args = d.args, keys = switch_keys(name, name, d.keys), switch = true }
      elseif d.nixpkgs then
        if #d.args > 0 then use_flags[name] = { value = v, args = d.args, keys = {}, switch = false } end
        for _, c in ipairs(d.choices or {}) do
          local entry = name .. "." .. c
          -- the entry's own name is no switch key; the choice is
          local keys = switch_keys(entry, c, {})
          table.insert(keys, 1, c:lower())
          use_flags[entry] = { value = v == c, args = {}, keys = keys, switch = true }
        end
      end
    end
  end

  return {
    flags = values, origins = freeze(origins), packages = packages, nixpkgs = sys_nixpkgs, repositories = repositories,
    purity = sys.purity, reproducibility = sys.reproducibility,
    base = next(base_report) and base_report or nil,
    platform = platform, smokeIgnore = sys_smoke, image = image, imagePkgs = image_pkgs,
    priority = has_priority and sys_priority or nil,
    replace = replace, useFlags = use_flags, useFlagsDeep = sys_use_flags == "deep",
    modules = freeze(module_names),
    baseDeep = next(base_overlay) and base_overlay or nil,
  }
end

---------------------------------------------------------------------------
-- The sandbox environment
---------------------------------------------------------------------------

-- Package sources. `nixpkgs` and `nixpkgs_bin` are nixpkgs (the latter never
-- builds the package itself). `enewald`, `enewald_bin` and `enewald_source` are
-- the native recipe collection (`pkgs/by-name/<xx>/<name>/package.lua` from
-- `enewald.lock` / `--recipes`, falling back to `recipes/<name>.lua` under the
-- config root when unpinned): the same recipes, realised automatically, only
-- from a binary cache, or always built here. The policy applies to the
-- package's own derivation and isn't part of it, so `enewald.hello` and
-- `enewald_bin.hello` are the same store path.
local function recipe_root(src, realise)
  return setmetatable({}, {
    __index = function(_, name)
      if type(name) ~= "string" or not name:match("^[%w_][%w_%-%.]*$") then
        error(src .. ": recipe names are strings of [A-Za-z0-9_-.], got " .. safe_tostring(name), 2)
      end
      local ref, where = H.recipe(src, name, platform_resolved and current_platform or unresolved_platform(src, name))
      local key = type(ref) == "userdata" and H.refkey(ref)
      if not (key and key:sub(1, 4) == "pkg:" and key:find('"recipe":', 1, true)) then
        error(src .. "." .. name .. ": " .. (where or name) .. " must return std.package{...}", 2)
      end
      return realise and H.realise(ref, realise) or ref
    end,
    __newindex = function() error(src .. " is immutable", 2) end,
    __tostring = function() return src end,
    __metatable = false,
  })
end

-- Outside G: freeze would copy them and drop their metatables.
ROOTS = {
  enewald = recipe_root("enewald", nil),
  enewald_bin = recipe_root("enewald_bin", "binary"),
  enewald_source = recipe_root("enewald_source", "source"),
}

local G = freeze({
  nixpkgs_bin = H.nixpkgs_bin,
  -- base library, minus load/loadfile/dofile/collectgarbage/rawset/rawget/rawlen/next/
  -- setmetatable/getmetatable/print
  assert = assert, error = error, ipairs = ipairs, pairs = sorted_pairs, pcall = pcall,
  rawequal = rawequal, select = select, tonumber = tonumber, tostring = safe_tostring,
  type = type, xpcall = xpcall, _VERSION = _VERSION,
  string = safe_string, table = safe_table, math = safe_math, utf8 = safe_utf8,
  require = H.require, nixpkgs = H.nixpkgs, std = freeze(std),
})

local env = setmetatable({}, {
  __index = function(_, k)
    local v = G[k]
    if v == nil then v = ROOTS[k] end
    if v == nil then error("undefined global '" .. tostring(k) .. "'", 2) end
    return v
  end,
  __newindex = function(_, k)
    error("assignment to global '" .. tostring(k) .. "' is not allowed (use 'local')", 2)
  end,
  __metatable = false,
})

return { env = env, evaluate = evaluate, freeze = freeze, unwrap = unwrap }
