//! Tests for the sandbox rules and the flag/profile/constraint semantics.

use super::*;
use serde_json::json;

const OPTIONS: &str = r#"
return {
  gui     = std.option{ type = "bool", default = false },
  x11     = std.option{ type = "bool", default = false },
  wayland = std.option{ type = "bool", default = false },
  level   = std.option{ type = "int", default = 1 },
  libc    = std.option{ type = std.types.enum{ "glibc", "musl" }, default = "glibc" },
  langs   = std.option{ type = std.types.listOf("string"), default = { "en" } },
}
"#;

fn eval(files: &[(&str, &str)]) -> Result<Evaluation> {
    let mut m: BTreeMap<String, String> = files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    m.entry("options".into()).or_insert_with(|| OPTIONS.into());
    evaluate(Source::Mem(m), "config", Limits { memory_bytes: 64 << 20, instructions: 50_000_000 })
}

/// A system whose `packages` function runs `body` (which must return a table).
fn system(extra: &str, body: &str) -> String {
    format!(
        r#"return std.system {{
  options = require("options"),
  {extra}
  packages = function(flags) {body} end,
}}"#
    )
}

/// Run a snippet in the sandbox at module top level, then return an empty system.
fn snippet(code: &str) -> Result<Evaluation> {
    let cfg = format!("{code}\n{}", system("", "return {}"));
    eval(&[("config", &cfg)])
}

#[test]
fn native_recipe_keeps_package_dependencies_and_overrides_structural() {
    let cfg = r#"
local hello = require("recipe")
return std.system {
  options = {},
  packages = function()
    return {
      hello = hello:overrideAttrs{ doCheck = false },
      upstream = nixpkgs.hello:appendAttrs{ nativeBuildInputs = { hello } },
    }
  end,
}
"#;
    let recipe = r#"
return std.package {
  pname = "hello",
  version = "1",
  src = std.fetchurl { url = "https://example.test/hello.tar.gz", hash = "test-hash" },
  buildSystem = "autotools",
  doCheck = true,
  buildInputs = { nixpkgs.gettext },
}
"#;
    let got = eval(&[("config", cfg), ("recipe", recipe)]).unwrap();
    assert!(got.inputs.contains_key("recipe.lua"));
    let pkgs = &got.spec["packages"];
    let native = &pkgs["hello"]["recipe"];
    assert_eq!(native["src"]["hash"], "test-hash");
    assert_eq!(native["buildInputs"][0]["__pkg"]["path"], json!(["gettext"]));
    assert_eq!(pkgs["hello"]["ops"][0]["args"]["doCheck"], false);
    let nested = &pkgs["upstream"]["ops"][0]["args"]["nativeBuildInputs"][0]["__pkg"];
    assert_eq!(&nested["recipe"], native);
    assert_eq!(nested["ops"], json!([]));
}

const HELLO_RECIPE: &str = r#"
return std.package {
  pname = "hello",
  version = "1",
  src = std.fetchurl { url = "https://example.test/hello.tar.gz", hash = "test-hash" },
  buildSystem = "autotools",
}
"#;

#[test]
fn repository_selection_checks_transitive_package_references() {
    let recipe = HELLO_RECIPE.replace(
        "buildSystem =",
        "buildInputs = { nixpkgs.gettext }, buildSystem =",
    );
    let packages = "return { hello = enewald.hello }";
    let mixed = system(r#"repositories = { "nixpkgs", "enewald" },"#, packages);
    let got = eval(&[("config", &mixed), ("recipes/hello", &recipe)]).unwrap();
    assert_eq!(got.spec["repositories"], json!(["nixpkgs", "enewald"]));

    let native = system(r#"repositories = { "enewald" },"#, packages);
    let err = eval(&[("config", &native), ("recipes/hello", &recipe)]).unwrap_err();
    assert!(err.to_string().contains("packages.hello.recipe.buildInputs[1]: nixpkgs.gettext requires repository 'nixpkgs'"), "{err:#}");
}

#[test]
fn source_roots_select_recipes_and_policies() {
    let cfg = system(
        "",
        "return { hello = enewald.hello, hello_bin = enewald_bin.hello, hello_src = enewald_source.hello,
                  hello_nix = nixpkgs.hello, hello_nixbin = nixpkgs_bin.hello, tool = nixpkgs_bin.python3Packages.black }",
    );
    let got = eval(&[("config", &cfg), ("recipes/hello", HELLO_RECIPE)]).unwrap();
    let p = &got.spec["packages"];
    // the same recipe; only the policy differs, and auto has none
    assert_eq!(p["hello"]["recipe"], p["hello_bin"]["recipe"]);
    assert_eq!(p["hello"]["recipe"]["pname"], "hello");
    assert!(p["hello"].get("realise").is_none());
    assert_eq!(p["hello_bin"]["realise"], "binary");
    assert_eq!(p["hello_src"]["realise"], "source");
    assert_eq!(p["hello_nix"], json!({ "path": ["hello"], "ops": [] }));
    assert_eq!(p["hello_nixbin"], json!({ "path": ["hello"], "ops": [], "realise": "binary" }));
    assert_eq!(p["tool"]["path"], json!(["python3Packages", "black"]));
    assert_eq!(p["tool"]["realise"], "binary");
    // the recipe is an input (eval cache key), loaded once
    assert!(got.inputs.contains_key("recipes/hello.lua"));
}

#[test]
fn source_roots_keep_policies_through_overrides() {
    let cfg = system("", "return { h = enewald_bin.hello:overrideAttrs{ doCheck = false } }");
    let got = eval(&[("config", &cfg), ("recipes/hello", HELLO_RECIPE)]).unwrap();
    assert_eq!(got.spec["packages"]["h"]["realise"], "binary");
    assert_eq!(got.spec["packages"]["h"]["ops"][0]["args"]["doCheck"], false);
}

#[test]
fn source_roots_errors() {
    let e = err(eval(&[("config", &system("", "return { vim = enewald.vim }"))]));
    assert!(e.contains("enewald.vim: no recipe recipes/vim.lua"), "{e}");
    let e = err(eval(&[("config", &system("", "return { x = enewald_bin['../x'] }"))]));
    assert!(e.contains("recipe names are strings"), "{e}");
    let e = err(eval(&[("config", &system("", "return { x = enewald.notpkg }")), ("recipes/notpkg", "return { 1 }")]));
    assert!(e.contains("must return std.package"), "{e}");
    let e = err(snippet("enewald.hello = 1"));
    assert!(e.contains("enewald is immutable"), "{e}");
    // a policy on a dependency would be ignored: refused
    let e = err(eval(&[
        ("config", &system("", "return { git = nixpkgs.git:override{ curl = nixpkgs_bin.curl } }")),
    ]));
    assert!(e.contains("packages.git: a dependency has a realisation policy (binary)"), "{e}");
    let e = err(eval(&[(
        "config",
        "return std.system { options = {}, packages = function() return {} end, replace = function() return { zlib = nixpkgs_bin.zlib } end }",
    )]));
    assert!(e.contains("replace.zlib: a realisation policy (\"binary\") applies to packages entries only"), "{e}");
}

#[test]
fn recipe_collection_resolves_sharded_by_name() {
    let eval_with_recipes = |cfg_files: &[(&str, &str)], recipe_files: &[(&str, &str)]| {
        let mut cfg_map: BTreeMap<String, String> = cfg_files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        cfg_map.entry("options".into()).or_insert_with(|| OPTIONS.into());
        let rmap: BTreeMap<String, String> = recipe_files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let args = EvalArgs { recipes: Some(RecipeCollection::Ready(Source::Mem(rmap))), ..Default::default() };
        evaluate_with(Source::Mem(cfg_map), "config", Limits { memory_bytes: 64 << 20, instructions: 50_000_000 }, &args)
    };

    // Standard NixOS/nixpkgs layout: pkgs/by-name/<xx>/<name>/package.lua
    let helper = r#"return { mirror = "mirror://gnu/hello/" }"#;
    let hello_pkg = r#"
local h = require("lib/mirrors")
return std.package {
  pname = "hello",
  version = "2.12.3",
  src = std.fetchurl { url = h.mirror .. "hello-2.12.3.tar.gz", hash = "sha256-test" },
  buildSystem = "autotools",
}:appendAttrs { patches = { std.path("fix.patch") } }
"#;
    let single_char_pkg = r#"
return std.package {
  pname = "R",
  version = "4.0",
  src = std.fetchurl { url = "https://example.test/R.tar.gz", hash = "sha256-r" },
  buildSystem = "autotools",
  buildInputs = { enewald.hello },
}
"#;
    let cfg = system(
        "",
        r#"return {
          hello = enewald.hello,
          hello_bin = enewald_bin.hello,
          hello_src = enewald_source.hello,
          r = enewald.R,
          local_hello = require("recipes/hello"),
        }"#,
    );
    let ev = eval_with_recipes(
        &[("config", &cfg), ("recipes/hello", HELLO_RECIPE)],
        &[
            ("lib/mirrors", helper),
            ("pkgs/by-name/he/hello/package", hello_pkg),
            ("pkgs/by-name/he/hello/fix.patch", "--- a\n+++ b\n"),
            ("pkgs/by-name/r/R/package", single_char_pkg),
        ],
    )
    .unwrap();
    let p = &ev.spec["packages"];
    // Pinned collection wins for enewald.*; explicit require() still reads config-local recipes/
    assert_eq!(p["hello"]["recipe"]["version"], "2.12.3");
    assert_eq!(p["local_hello"]["recipe"]["version"], "1");
    assert_eq!(p["hello_bin"]["realise"], "binary");
    assert_eq!(p["hello_src"]["realise"], "source");
    // std.path inside a collection recipe resolves relative to pkgs/by-name/he/hello/
    assert_eq!(p["hello"]["ops"][0]["args"]["patches"][0]["__path"], "/pkgs/by-name/he/hello/fix.patch");
    // Single-char uppercase package shards to lowercase 1-char prefix and can depend on enewald.hello
    assert_eq!(p["r"]["recipe"]["pname"], "R");
    assert_eq!(p["r"]["recipe"]["buildInputs"][0]["__pkg"]["recipe"]["version"], "2.12.3");
    // Inputs include the recipe, its helper module, and its patch
    assert!(ev.inputs.contains_key("<recipes>/pkgs/by-name/he/hello/package.lua"));
    assert!(ev.inputs.contains_key("<recipes>/lib/mirrors.lua"));
    assert!(ev.inputs.contains_key("<recipes>/pkgs/by-name/he/hello/fix.patch"));

    // Editing a recipe changes the input hash
    let ev2 = eval_with_recipes(
        &[("config", &cfg), ("recipes/hello", HELLO_RECIPE)],
        &[
            ("lib/mirrors", helper),
            ("pkgs/by-name/he/hello/package", &hello_pkg.replace("2.12.3", "2.12.4")),
            ("pkgs/by-name/he/hello/fix.patch", "--- a\n+++ b\n"),
            ("pkgs/by-name/r/R/package", single_char_pkg),
        ],
    )
    .unwrap();
    assert_ne!(ev.input_hash(), ev2.input_hash());

    // Direct by-name/ layout (e.g. locking the `pkgs/` directory directly)
    let ev_direct = eval_with_recipes(
        &[("config", &system("", "return { hello = enewald.hello }"))],
        &[("by-name/he/hello/package", HELLO_RECIPE)],
    )
    .unwrap();
    assert_eq!(ev_direct.spec["packages"]["hello"]["recipe"]["pname"], "hello");

    // Errors: missing recipe, wrong return type, and recipe dependency cycle
    let e = err(eval_with_recipes(
        &[("config", &system("", "return { vim = enewald.vim }"))],
        &[("pkgs/by-name/he/hello/package", HELLO_RECIPE)],
    ));
    assert!(e.contains("enewald.vim: no recipe pkgs/by-name/vi/vim/package.lua in the recipe collection"), "{e}");

    let e = err(eval_with_recipes(
        &[("config", &system("", "return { bad = enewald.bad }"))],
        &[("pkgs/by-name/ba/bad/package", "return { 1 }")],
    ));
    assert!(e.contains("pkgs/by-name/ba/bad/package.lua must return std.package"), "{e}");

    let e = err(eval_with_recipes(
        &[("config", &system("", "return { a = enewald.aa }"))],
        &[
            ("pkgs/by-name/aa/aa/package", "local b = enewald.bb; return b"),
            ("pkgs/by-name/bb/bb/package", "local a = enewald.aa; return a"),
        ],
    ));
    assert!(e.contains("require cycle"), "{e}");
}

#[test]
fn std_package_extended_build_systems_github_and_platform_recipes() {
    let eval_with = |platform: BTreeMap<String, String>, recipe_files: &[(&str, &str)]| {
        let cfg = system("", "return { tool = enewald.tool }");
        let mut cfg_map: BTreeMap<String, String> = [("config".into(), cfg), ("options".into(), OPTIONS.into())].into();
        let rmap: BTreeMap<String, String> = recipe_files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let args = EvalArgs { platform, recipes: Some(RecipeCollection::Ready(Source::Mem(rmap))), ..Default::default() };
        evaluate_with(Source::Mem(std::mem::take(&mut cfg_map)), "config", Limits { memory_bytes: 64 << 20, instructions: 50_000_000 }, &args)
    };

    let recipe = r#"
return function(platform)
  return std.package {
    pname = "tool",
    version = "1.0",
    src = std.fetchFromGitHub { owner = "org", repo = "tool", tag = "v1.0", hash = "sha256-test" },
    buildSystem = "cmake",
    cmakeFlags = { "-DFOO=ON" },
    patches = { std.path("fix.patch") },
    env = { TARGET_OS = platform.os },
    postInstall = "true",
    buildInputs = platform.os == "freebsd" and { nixpkgs.freebsd.libpam } or { nixpkgs.zlib },
  }
end
"#;
    let files = [
        ("pkgs/by-name/to/tool/package", recipe),
        ("pkgs/by-name/to/tool/fix.patch", "--- a\n+++ b\n"),
    ];
    let fbsd = eval_with([("system".into(), "aarch64-linux".into()), ("cross".into(), "aarch64-freebsd".into())].into(), &files).unwrap();
    let r = &fbsd.spec["packages"]["tool"]["recipe"];
    assert_eq!(r["buildSystem"], "cmake");
    assert_eq!(r["src"], json!({ "owner": "org", "repo": "tool", "tag": "v1.0", "hash": "sha256-test" }));
    assert_eq!(r["env"]["TARGET_OS"], "freebsd");
    assert_eq!(r["patches"][0]["__path"], "/pkgs/by-name/to/tool/fix.patch");
    assert_eq!(r["buildInputs"][0]["__pkg"]["path"], json!(["freebsd", "libpam"]));

    let linux = eval_with([("system".into(), "aarch64-linux".into())].into(), &files).unwrap();
    assert_eq!(linux.spec["packages"]["tool"]["recipe"]["env"]["TARGET_OS"], "linux");
    assert_eq!(linux.spec["packages"]["tool"]["recipe"]["buildInputs"][0]["__pkg"]["path"], json!(["zlib"]));

    // Validation errors: fetchFromGitHub needs exactly one of rev/tag, bad buildSystem rejected
    let e = err(eval(&[(
        "config",
        r#"return std.system { options = {}, packages = function()
             return { x = std.package { pname = "x", version = "1",
               src = std.fetchFromGitHub { owner = "o", repo = "r", rev = "a", tag = "b", hash = "h" },
               buildSystem = "make" } } end }"#,
    )]));
    assert!(e.contains("exactly one of 'rev' or 'tag'"), "{e}");

    let e = err(eval(&[(
        "config",
        r#"return std.system { options = {}, packages = function()
             return { x = std.package { pname = "x", version = "1",
               src = std.fetchurl { url = "https://x", hash = "h" },
               buildSystem = "bazel" } } end }"#,
    )]));
    assert!(e.contains("buildSystem must be one of"), "{e}");
}

#[test]
fn recipes_read_the_platform_only_once_it_is_known() {
    let eval_cfg = |cfg: &str| {
        let recipe = r#"
return function(platform)
  return std.package {
    pname = "tool", version = "1",
    src = std.fetchurl { url = "https://x", hash = "h" },
    buildSystem = "make",
    env = { TARGET_OS = platform.os },
  }
end
"#;
        let plain = r#"return std.package { pname = "plain", version = "1",
  src = std.fetchurl { url = "https://y", hash = "h" }, buildSystem = "make" }"#;
        let rmap: BTreeMap<String, String> = [
            ("pkgs/by-name/to/tool/package".to_string(), recipe.to_string()),
            ("pkgs/by-name/pl/plain/package".to_string(), plain.to_string()),
        ]
        .into();
        let args = EvalArgs {
            platform: [("system".into(), "aarch64-linux".into()), ("cross".into(), "aarch64-freebsd".into())].into(),
            recipes: Some(RecipeCollection::Ready(Source::Mem(rmap))),
            ..Default::default()
        };
        // config.lua imports m.lua; a static `packages` table is allowed in a module
        let files: BTreeMap<String, String> = [
            ("config".to_string(), r#"return std.system { imports = { "m" } }"#.to_string()),
            ("m".to_string(), cfg.to_string()),
        ]
        .into();
        evaluate_with(Source::Mem(files), "config", Limits { memory_bytes: 64 << 20, instructions: 50_000_000 }, &args)
    };

    // In a function, the recipe sees the target.
    let ok = eval_cfg(r#"return std.module { packages = function() return { tool = enewald.tool } end }"#).unwrap();
    assert_eq!(ok.spec["packages"]["tool"]["recipe"]["env"]["TARGET_OS"], "freebsd");

    // In a module's table, it would run while the file loads: an error that says why.
    let e = err(eval_cfg(r#"return std.module { packages = { tool = enewald.tool } }"#));
    assert!(e.contains("enewald.tool: the recipe reads platform.os while a config file is loading"), "{e}");
    assert!(e.contains("packages = function(flags, platform)"), "{e}");

    // A recipe that doesn't look at the platform is fine either way.
    let plain = eval_cfg(r#"return std.module { packages = { plain = enewald.plain } }"#).unwrap();
    assert_eq!(plain.spec["packages"]["plain"]["recipe"]["pname"], "plain");
}

#[test]
fn std_package_codeberg_source_and_license_lists() {
    let pkg = |src: &str, license: &str| {
        format!(
            r#"return std.system {{ options = {{}}, packages = function()
                 return {{ x = std.package {{ pname = "x", version = "1", src = {src},
                   buildSystem = "meson", meta = {{ license = {license} }} }} }} end }}"#
        )
    };
    let gh = r#"std.fetchFromGitHub { owner = "o", repo = "r", tag = "1", hash = "h" }"#;

    let ok = eval(&[(
        "config",
        &pkg(r#"std.fetchFromCodeberg { owner = "dnkl", repo = "foot", tag = "1.0", hash = "sha256-x" }"#,
            r#"{ "MIT", "Unicode-3.0", "LicenseRef-digital-equipment-corporation" }"#),
    )])
    .unwrap();
    let r = &ok.spec["packages"]["x"]["recipe"];
    assert_eq!(r["src"], json!({ "fetcher": "codeberg", "owner": "dnkl", "repo": "foot", "tag": "1.0", "hash": "sha256-x" }));
    assert_eq!(r["meta"]["license"], json!(["MIT", "Unicode-3.0", "LicenseRef-digital-equipment-corporation"]));

    // a single id is still a string
    let one = eval(&[("config", &pkg(gh, r#""ISC""#))]).unwrap();
    assert_eq!(one.spec["packages"]["x"]["recipe"]["meta"]["license"], "ISC");

    // a choice, alone or in a list
    let or = eval(&[("config", &pkg(gh, r#"{ "MIT", "GPL-2.0-or-later OR XFree86-1.0" }"#))]).unwrap();
    assert_eq!(or.spec["packages"]["x"]["recipe"]["meta"]["license"], json!(["MIT", "GPL-2.0-or-later OR XFree86-1.0"]));
    eval(&[("config", &pkg(gh, r#""GPL-2.0-or-later OR BSD-3-Clause""#))]).unwrap();

    for bad in [r#"{}"#, r#"{ "MIT", 3 }"#, r#""MIT AND ISC""#, r#"{ a = "MIT" }"#, r#""MIT OR""#, r#""MIT or ISC""#] {
        let e = err(eval(&[("config", &pkg(gh, bad))]));
        assert!(e.contains("meta.license must be an SPDX identifier"), "{bad}: {e}");
    }

    let e = err(eval(&[("config", &pkg(r#"std.fetchFromCodeberg { owner = "o", repo = "r", hash = "h" }"#, r#""MIT""#))]));
    assert!(e.contains("exactly one of 'rev' or 'tag'"), "{e}");
}

fn err(r: Result<Evaluation>) -> String {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Sandbox

#[test]
fn dangerous_globals_are_absent() {
    for g in [
        "io", "os", "load", "loadfile", "dofile", "debug", "package", "collectgarbage", "rawset",
        "rawget", "rawlen", "next", "setmetatable", "getmetatable", "print", "coroutine",
    ] {
        let e = err(snippet(&format!("local x = {g}")));
        assert!(e.contains(&format!("undefined global '{g}'")), "{g}: {e}");
    }
}

#[test]
fn global_assignment_is_rejected() {
    let e = err(snippet("x = 1"));
    assert!(e.contains("assignment to global 'x' is not allowed"), "{e}");
}

#[test]
fn nondeterministic_and_transcendental_math_is_absent() {
    for f in ["random", "randomseed", "sin", "cos", "exp", "log", "atan"] {
        snippet(&format!("assert(math.{f} == nil, '{f}')")).unwrap();
    }
    snippet("assert(math.sqrt(16) == 4.0 and math.floor(2.5) == 2)").unwrap();
}

#[test]
fn string_dump_and_addresses_are_unavailable() {
    snippet("assert(string.dump == nil and ('').dump == nil)").unwrap();
    let e = err(snippet("local s = ('%p'):format({})"));
    assert!(e.contains("'%p' is not allowed"), "{e}");
    snippet("assert(tostring({}) == '<table>')").unwrap();
    snippet("assert(string.format('%s', {}) == '<table>')").unwrap();
    snippet("assert(('%d%%p'):format(5) == '5%p')").unwrap();
}

#[test]
fn library_tables_are_frozen() {
    let e = err(snippet("string.upper = nil"));
    assert!(e.contains("attempt to modify a frozen table"), "{e}");
    let e = err(snippet("std.option = nil"));
    assert!(e.contains("frozen"), "{e}");
}

#[test]
fn pairs_iterates_in_sorted_order() {
    snippet(
        r#"
        local t = { b = 1, a = 2, [3] = 0, [1] = 0, [true] = 0, [false] = 0, [2.5] = 0 }
        local ks = {}
        for k in pairs(t) do ks[#ks + 1] = tostring(k) end
        local got = table.concat(ks, ",")
        assert(got == "false,true,1,2.5,3,a,b", got)
        "#,
    )
    .unwrap();
}

#[test]
fn table_keys_must_be_orderable() {
    let e = err(snippet("for k in pairs({ [{}] = 1 }) do end"));
    assert!(e.contains("table keys must be"), "{e}");
}

#[test]
fn required_modules_are_frozen_and_cached() {
    let cfg = format!(
        r#"
        local lib = require("lib")
        assert(require("lib") == lib, "require must cache")
        assert(std.isFrozen(lib) and std.isFrozen(lib.nested))
        local ok, e = pcall(function() lib.nested.x = 1 end)
        assert(not ok and tostring(e):find("frozen"), e)
        local ok2 = pcall(table.insert, lib.list, 4)
        assert(not ok2)
        assert(#lib.list == 3 and lib.list[2] == 2)
        local n = 0
        for i, v in ipairs(lib.list) do n = n + v end
        assert(n == 6)
        {}"#,
        system("", "return {}")
    );
    eval(&[("config", &cfg), ("lib", "return { nested = { x = 0 }, list = { 1, 2, 3 } }")]).unwrap();
}

#[test]
fn require_rejects_bad_names_and_cycles() {
    let e = err(snippet("require('../etc/passwd')"));
    assert!(e.contains("without '..'"), "{e}");
    let e = err(snippet("require('/abs')"));
    assert!(e.contains("relative path"), "{e}");
    let cfg = format!("require('a')\n{}", system("", "return {}"));
    let e = err(eval(&[("config", &cfg), ("a", "return require('b')"), ("b", "return require('a')")]));
    assert!(e.contains("require cycle"), "{e}");
}

#[test]
fn precompiled_bytecode_is_rejected() {
    let cfg = format!("require('bc')\n{}", system("", "return {}"));
    let e = err(eval(&[("config", &cfg), ("bc", "\x1bLua\x54\x00")]));
    assert!(e.contains("binary") || e.contains("mode"), "{e}");
}

#[test]
fn runaway_evaluation_is_stopped() {
    let e = err(snippet("while true do end"));
    assert!(e.contains("exceeded"), "{e}");
    let e = err(snippet("local s = string.rep('x', 1 << 30)"));
    assert!(e.to_lowercase().contains("memory"), "{e}");
}

// ---------------------------------------------------------------------------
// Flags, profiles, priorities, constraints

#[test]
fn layers_later_wins_and_priorities_override() {
    let cfg = system(
        r#"profiles = { "p/base", "p/desktop" },
           flags = { level = 3, x11 = std.mkDefault(true) },"#,
        "return {}",
    );
    let ev = eval(&[
        ("config", &cfg),
        ("p/base", "return { gui = std.mkForce(false), level = 2, libc = 'musl' }"),
        ("p/desktop", "return { gui = true, x11 = false, langs = { 'en', 'fi' } }"),
    ])
    .unwrap();
    assert_eq!(ev.flags["gui"], json!(false)); // mkForce in base beats plain in desktop
    assert_eq!(ev.origins["gui"], "p/base");
    assert_eq!(ev.flags["level"], json!(3)); // flags beat profiles at equal priority
    assert_eq!(ev.origins["level"], "config.lua (flags)");
    assert_eq!(ev.flags["x11"], json!(false)); // mkDefault in flags loses to plain in desktop
    assert_eq!(ev.flags["libc"], json!("musl"));
    assert_eq!(ev.flags["langs"], json!(["en", "fi"]));
    assert_eq!(ev.origins["wayland"], "default");
}

#[test]
fn unknown_flags_are_reported_with_suggestion() {
    let cfg = system(r#"profiles = { "p" },"#, "return {}");
    let e = err(eval(&[("config", &cfg), ("p", "return { gu = true }")]));
    assert!(e.contains("p: unknown flag 'gu' (did you mean 'gui'?)"), "{e}");

    let cfg = system("", "local x = flags.wayand; return {}");
    let e = err(eval(&[("config", &cfg)]));
    assert!(e.contains("unknown flag 'wayand' (did you mean 'wayland'?)"), "{e}");
}

#[test]
fn flag_values_are_type_checked() {
    for (v, want) in [
        ("gui = 'yes'", "expected bool"),
        ("level = 1.5", "expected int"),
        ("libc = 'uclibc'", "expected one of glibc, musl"),
        ("langs = { 'en', 3 }", "element #2"),
    ] {
        let cfg = system(&format!("flags = {{ {v} }},"), "return {}");
        let e = err(eval(&[("config", &cfg)]));
        assert!(e.contains(want), "{v}: {e}");
    }
}

#[test]
fn flags_are_frozen_inside_packages() {
    let cfg = system("", "flags.gui = true; return {}");
    let e = err(eval(&[("config", &cfg)]));
    assert!(e.contains("frozen"), "{e}");
}

#[test]
fn failed_constraint_points_at_cause() {
    let cfg = system(
        r#"profiles = { "p/desktop" },
           constraints = {
             std.constraint("gui requires x11 or wayland", function(f)
               return not f.gui or f.x11 or f.wayland
             end),
           },"#,
        "return {}",
    );
    let e = err(eval(&[("config", &cfg), ("p/desktop", "return { gui = true }")]));
    assert!(e.contains("constraint failed: gui requires x11 or wayland  [config.lua:5]"), "{e}");
    assert!(e.contains("gui = true    (set by p/desktop)"), "{e}");
    assert!(e.contains("x11 = false    (set by default)"), "{e}");
    assert!(e.contains("wayland = false    (set by default)"), "{e}");
}

#[test]
fn config_must_be_a_system() {
    let e = err(eval(&[("config", "return { packages = {} }")]));
    assert!(e.contains("must return std.system"), "{e}");
    let e = err(eval(&[("config", "return std.system{ options = {}, packages = function() return {} end, pkgs = 1 }")]));
    assert!(e.contains("unknown field 'pkgs'"), "{e}");
}

// ---------------------------------------------------------------------------
// Bridge

#[test]
fn package_references_serialise_to_spec() {
    let cfg = system(
        r#"nixpkgs = { config = { allowUnfree = false } },"#,
        r#"
        local req = nixpkgs.python3Packages.requests
        local curl = nixpkgs.curl:override{ http3Support = flags.gui, openssl = nixpkgs.libressl }
        assert(tostring(curl) == "nixpkgs.curl:override{...}")
        return {
          curl = curl:appendAttrs{ configureFlags = { "--disable-ldap" }, patches = { std.path("fix.patch") } },
          requests = req,
        }"#,
    );
    let ev = eval(&[("config", &cfg), ("fix.patch", "--- a\n+++ b\n")]).unwrap();
    assert_eq!(
        ev.spec,
        json!({
          "nixpkgs": { "config": { "allowUnfree": false } },
          "platform": { "system": host_system(), "target": host_system(),
                        "os": if host_system().ends_with("darwin") { "darwin" } else { "linux" } },
          "packages": {
            "curl": { "path": ["curl"], "ops": [
              { "kind": "override", "args": {
                  "http3Support": false,
                  "openssl": { "__pkg": { "path": ["libressl"], "ops": [] } } } },
              { "kind": "appendAttrs", "args": {
                  "configureFlags": ["--disable-ldap"],
                  "patches": [ { "__path": "/fix.patch",
                                 "__hash": blake3::hash(b"--- a\n+++ b\n").to_hex().to_string() } ] } }
            ]},
            "requests": { "path": ["python3Packages", "requests"], "ops": [] }
          }
        })
    );
    assert!(ev.inputs.contains_key("fix.patch"), "std.path files are evaluation inputs");
}

#[test]
fn functions_cannot_cross_the_bridge() {
    let cfg = system("", "return { hello = nixpkgs.hello:overrideAttrs{ postInstall = function() end } }");
    let e = err(eval(&[("config", &cfg)]));
    assert!(e.contains("a function cannot cross the Lua→Nix bridge"), "{e}");
    assert!(e.contains("nixpkgs.hello:overrideAttrs.postInstall"), "{e}");
}

#[test]
fn package_refs_are_immutable_and_checked() {
    let e = err(snippet("nixpkgs.hello.x = 1"));
    assert!(e.contains("immutable"), "{e}");
    let e = err(snippet("local x = nixpkgs.hello:override{}.lib"));
    assert!(e.contains("after an override"), "{e}");
    let cfg = system("", "return { hello = 'hello' }");
    let e = err(eval(&[("config", &cfg)]));
    assert!(e.contains("packages.hello: expected a package reference"), "{e}");
    let e = err(snippet("local x = nixpkgs.hello:override{ 1, a = 2 }"));
    assert!(e.contains("mixes list entries and named keys"), "{e}");
}

#[test]
fn std_path_stays_inside_root_and_is_unforgeable() {
    let e = err(snippet("local p = std.path('../secret')"));
    assert!(e.contains("without '..'"), "{e}");
    // A table shaped like a reference must not turn into one on the Nix side.
    for forged in ["{ __path = '/etc' }", "{ __pkg = { path = { 'hello' }, ops = {} } }"] {
        let cfg = system("", &format!("return {{ h = nixpkgs.hello:overrideAttrs{{ src = {forged} }} }}"));
        let e = err(eval(&[("config", &cfg)]));
        assert!(e.contains("is reserved"), "{forged}: {e}");
    }
}

#[test]
fn evaluation_is_deterministic() {
    let cfg = system(
        r#"profiles = { "p" },"#,
        r#"local t = {}
           for k, v in pairs({ z = 1, a = 2, m = 3 }) do t[#t + 1] = k end
           return { hello = nixpkgs.hello:overrideAttrs{ order = table.concat(t, "") } }"#,
    );
    let files = [("config", cfg.as_str()), ("p", "return { gui = true, x11 = true }")];
    let a = eval(&files).unwrap();
    let b = eval(&files).unwrap();
    assert_eq!(a.spec, b.spec);
    assert_eq!(a.input_hash(), b.input_hash());
    assert_eq!(a.spec["packages"]["hello"]["ops"][0]["args"]["order"], json!("amz"));
    let c = eval(&[("config", cfg.as_str()), ("p", "return { gui = true, wayland = true }")]).unwrap();
    assert_ne!(a.input_hash(), c.input_hash());
}

#[test]
fn command_line_overrides_win_and_are_checked() {
    let cfg = system(r#"flags = { level = 3 },"#, "return {}");
    let m: BTreeMap<String, String> = [("config".to_string(), cfg), ("options".to_string(), OPTIONS.to_string())].into();
    let ov: BTreeMap<String, Json> = [("level".to_string(), json!(7)), ("libc".to_string(), json!("musl"))].into();
    let args = |flags: BTreeMap<String, Json>| EvalArgs { flags, ..Default::default() };
    let ev = evaluate_with(Source::Mem(m.clone()), "config", Limits::default(), &args(ov)).unwrap();
    assert_eq!(ev.flags["level"], json!(7));
    assert_eq!(ev.origins["level"], "command line (--set)");
    assert_eq!(ev.flags["libc"], json!("musl"));
    // `--set` parses `5` as a number: a string or enum flag takes its text
    let opts = OPTIONS.replace("default = \"glibc\" },", "default = \"glibc\" },\n  abi = std.option{ type = std.types.enum{ \"5\", \"6\" }, default = \"6\" },\n  name = std.option{ type = \"string\", default = \"\" },");
    let m2: BTreeMap<String, String> = [("config".to_string(), m["config"].clone()), ("options".to_string(), opts)].into();
    let num: BTreeMap<String, Json> = [("abi".to_string(), json!(5)), ("name".to_string(), json!(true))].into();
    let ev = evaluate_with(Source::Mem(m2.clone()), "config", Limits::default(), &args(num)).unwrap();
    assert_eq!((&ev.flags["abi"], &ev.flags["name"]), (&json!("5"), &json!("true")));
    let wrong: BTreeMap<String, Json> = [("abi".to_string(), json!(7))].into();
    assert!(evaluate_with(Source::Mem(m2), "config", Limits::default(), &args(wrong)).is_err());
    let bad: BTreeMap<String, Json> = [("libcc".to_string(), json!("musl"))].into();
    let e = evaluate_with(Source::Mem(m), "config", Limits::default(), &args(bad)).unwrap_err().to_string();
    assert!(e.contains("command line (--set): unknown flag 'libcc' (did you mean 'libc'?)"), "{e}");
}

#[test]
fn use_flags_offers_only_bool_flags_to_nixpkgs() {
    let cfg = r#"return std.system {
      options = {
        nls = std.option{ type = "bool", default = false },
        pulseaudio = std.option{ type = "bool", default = true, args = { "pulseSupport" } },
        tests = std.option{ type = "bool", default = true, nixpkgs = false },
        level = std.option{ type = "int", default = 2 },
      },
      useFlags = true,
      packages = function() return { git = nixpkgs.git } end,
    }"#;
    let ev = eval(&[("config", cfg)]).unwrap();
    assert_eq!(
        ev.spec["useFlags"],
        json!({
          "nls": { "value": false, "args": [], "keys": ["gettext", "i18n"], "switch": true },
          "pulseaudio": { "value": true, "args": ["pulseSupport"], "keys": ["libpulseaudio", "pulse"], "switch": true },
        })
    );
    let off = eval(&[("config", &cfg.replace("useFlags = true,", ""))]).unwrap();
    assert!(off.spec.get("useFlags").is_none());
    let e = err(eval(&[("config", &cfg.replace("args = { \"pulseSupport\" }", "args = { 3 }"))]));
    assert!(e.contains("args[1] must be a string"), "{e}");
}

#[test]
fn non_bool_flags_reach_nixpkgs_and_the_platform() {
    let cfg = r#"return std.system {
      options = {
        ssl = std.option{ type = std.types.enum{ "openssl", "gnutls" }, default = "openssl", switches = true },
        jobs = std.option{ type = "int", default = 4, args = { "maxJobs" } },
        level = std.option{ type = "int", default = 2 },
        march = std.option{ type = "string", default = "", platform = "march" },
        mtune = std.option{ type = std.types.enum{ "", "cortex-a76" }, default = "", platform = "mtune" },
      },
      useFlags = true,
      packages = function(flags, p) return { curl = nixpkgs.curl } end,
    }"#;
    let ev = eval(&[("config", cfg)]).unwrap();
    let f = &ev.spec["useFlags"];
    assert_eq!(f["ssl.gnutls"], json!({ "value": false, "args": [], "keys": ["gnutls"], "switch": true }));
    assert_eq!(f["ssl.openssl"]["value"], json!(true));
    assert_eq!(f["ssl.openssl"]["keys"][0], json!("openssl"));
    assert_eq!(f["jobs"], json!({ "value": 4, "args": ["maxJobs"], "keys": [], "switch": false }));
    assert!(f.get("level").is_none() && f.get("ssl").is_none(), "{f}");
    // no march set: no gcc in the platform
    assert!(ev.spec["platform"].get("gcc").is_none(), "{}", ev.spec["platform"]);

    let tuned = cfg.replace(r#"type = "string", default = """#, r#"type = "string", default = "armv8.2-a""#);
    let ev = eval(&[("config", &tuned)]).unwrap();
    assert_eq!(ev.spec["platform"]["gcc"], json!({ "arch": "armv8.2-a" }));

    let e = err(eval(&[("config", &cfg.replace("default = 2 }", "default = 2, switches = true }"))]));
    assert!(e.contains("switches = true needs an enum"), "{e}");
    let e = err(eval(&[("config", &cfg.replace("default = 2 }", "default = 2, platform = \"march\" }"))]));
    assert!(e.contains("needs a string or enum"), "{e}");
    let both = cfg.replace("level = std.option{ type = \"int\", default = 2 },", "gnutls = std.option{ type = \"bool\", default = true },");
    let e = err(eval(&[("config", &both)]));
    assert!(e.contains("both drive the 'gnutls' switches"), "{e}");
}

#[test]
fn use_flags_deep_mode() {
    let cfg = |v: &str| {
        format!(
            r#"return std.system {{
          options = {{ nls = std.option{{ type = "bool", default = false }} }},
          useFlags = {v},
          packages = function() return {{}} end,
        }}"#
        )
    };
    let ev = eval(&[("config", &cfg("\"deep\""))]).unwrap();
    assert_eq!(ev.spec["useFlagsDeep"], json!(true));
    assert!(eval(&[("config", &cfg("true"))]).unwrap().spec.get("useFlagsDeep").is_none());
    let e = err(eval(&[("config", &cfg("\"everywhere\""))]));
    assert!(e.contains("'useFlags' must be true"), "{e}");
}

#[test]
fn platform_selects_profiles_and_reaches_packages() {
    let cfg = r#"return std.system {
      options = require("options"),
      platform = { system = "aarch64-linux" },
      profiles = function(p) return { "arch/" .. p.target } end,
      packages = function(flags, p)
        local pkgs = { hello = nixpkgs.hello }
        if p.cross ~= "s390x" then pkgs.gui = nixpkgs["gnome-calculator"] end -- per-arch mask
        return pkgs
      end,
    }"#;
    let files = [("config", cfg), ("arch/aarch64-linux", "return { libc = 'glibc' }"), ("arch/s390x", "return { libc = 'musl' }")];
    let m: BTreeMap<String, String> =
        files.iter().map(|(k, v)| (k.to_string(), v.to_string())).chain([("options".to_string(), OPTIONS.to_string())]).collect();

    let native = evaluate_with(Source::Mem(m.clone()), "config", Limits::default(), &EvalArgs::default()).unwrap();
    assert_eq!(native.spec["platform"], json!({ "system": "aarch64-linux", "target": "aarch64-linux", "os": "linux" }));
    assert_eq!(native.origins["libc"], "arch/aarch64-linux");
    assert!(native.spec["packages"].get("gui").is_some());

    let args = EvalArgs { platform: [("cross".to_string(), "s390x".to_string())].into(), ..Default::default() };
    let cross = evaluate_with(Source::Mem(m), "config", Limits::default(), &args).unwrap();
    assert_eq!(cross.spec["platform"], json!({ "system": "aarch64-linux", "cross": "s390x", "target": "s390x", "os": "linux" }));
    assert_eq!(cross.flags["libc"], json!("musl"));
    assert!(cross.spec["packages"].get("gui").is_none());
    assert_ne!(native.input_hash(), cross.input_hash());
}

#[test]
fn image_is_validated_and_reaches_the_spec() {
    let run = |image: &str| {
        let cfg = format!(
            r#"return std.system {{
              options = {{ host = std.option{{ type = std.types.string, default = "enewald" }} }},
              packages = function() return {{ hello = nixpkgs.hello }} end,
              image = {image},
            }}"#
        );
        let m: BTreeMap<String, String> = [("config".to_string(), cfg)].into();
        evaluate_with(Source::Mem(m), "config", Limits::default(), &EvalArgs::default())
    };
    let ok = run(r#"function(f) return { type = "iso", kernel = "freebsd", init = "openrc", hostname = f.host,
                                         services = { "syslogd" }, autologin = true } end"#)
    .unwrap();
    assert_eq!(
        ok.spec["image"],
        json!({ "type": "iso", "kernel": "freebsd", "init": "openrc", "hostname": "enewald",
                "services": ["syslogd"], "autologin": true })
    );
    let err = |image: &str| run(image).unwrap_err().to_string();
    run(r#"{ type = "iso", kernel = "GENERIC" }"#).unwrap();
    let custom = run(r#"{ type = "disk", kernel = { base = "GENERIC-NODEBUG", extra_config = "options KTR\n" } }"#).unwrap();
    assert_eq!(
        custom.spec["image"]["kernel"],
        json!({ "base": "GENERIC-NODEBUG", "extra_config": "options KTR\n" })
    );
    assert!(err(r#"{ type = "iso", kernel = "linux" }"#).contains("image.kernel \"linux\" is only for image.type = \"builder\""));
    assert!(err(r#"{ type = "iso", kernel = "plan9" }"#).contains("image.kernel must be \"GENERIC\""));
    assert!(err(r#"{ type = "iso", kernel = { base = "../GENERIC" } }"#).contains("image.kernel.base must be a FreeBSD kernel config name"));
    assert!(err(r#"{ type = "iso", kernel = { extra_config = true } }"#).contains("image.kernel.extra_config must be a string"));
    assert!(err(r#"{ type = "iso", kernel = { config = "" } }"#).contains("image.kernel: unknown field 'config'"));
    // Builder images (image/linux-builder.nix).
    assert!(err(r#"{ type = "builder" }"#).contains("needs image.kernel = \"linux\""));
    assert!(err(r#"{ type = "builder", kernel = "linux", ssh = true }"#).contains("image.ssh is not for a builder"));
    assert!(err(r#"{ type = "builder", kernel = "linux", builder = { cpus = 4 } }"#).contains("unknown field 'cpus' (fields: cache_port, cores, disk,"));
    assert!(err(r#"{ type = "builder", kernel = "linux", builder = { cores = 0 } }"#).contains("cores must be a positive integer"));
    assert!(err(r#"{ type = "builder", kernel = "linux", builder = { ssh_port = 22 } }"#).contains("must be a port number"));
    assert!(err(r#"{ type = "builder", kernel = "linux", builder = { min_free = 20 } }"#).contains("min_free must be below max_free"));
    run(r#"{ type = "builder", kernel = "linux", name = "b", builder = { cores = 2, memory = 4096, ssh_port = 31122, min_free = 8, max_free = 20 } }"#).unwrap();
    assert!(err(r#"{ type = "iso", boot_menu = "grub" }"#).contains("image: unknown field 'boot_menu'"));
    assert!(err(r#"{ kernel = "freebsd" }"#).contains("image.type is required"));
    assert!(err(r#"function() return { type = "img" } end"#).contains("image.type must be one of: iso"));
    assert!(err(r#"{ type = "iso", network = "static" }"#).contains("image.network must be \"none\", \"dhcp\" or a static setup"));
    assert!(err(r#"{ type = "iso", network = { addr = "10.0.2.15" } }"#).contains("image.network.addr must be an IPv4 address with a prefix length"));
    assert!(err(r#"{ type = "iso", network = { addr = "10.0.2.15/24", gateway = "x" } }"#).contains("image.network.gateway must be an IPv4"));
    assert!(err(r#"{ type = "iso", network = { addr = "10.0.2.15/24", dns = { "10.0.2.256" } } }"#).contains("image.network.dns[1] must be an IPv4"));
    assert!(err(r#"{ type = "iso", network = { addr = "10.0.2.15/24", netmask = "x" } }"#).contains("image.network: unknown field 'netmask'"));
    assert!(err(r#"{ type = "iso", network = { addr = "10.0.2.15/24", iface = "vt net0" } }"#).contains("image.network.iface must be an interface name"));
    let st = run(r#"{ type = "iso", network = { addr = "10.0.2.15/24", gateway = "10.0.2.2", dns = { "10.0.2.3" }, iface = "vtnet0" } }"#).unwrap();
    assert_eq!(st.spec["image"]["network"], json!({ "addr": "10.0.2.15/24", "gateway": "10.0.2.2", "dns": ["10.0.2.3"], "iface": "vtnet0" }));
    assert!(err(r#"{ type = "iso", timezone = "../../etc/passwd" }"#).contains("image.timezone must be a time zone name"));
    assert!(err(r#"{ type = "iso", timezone = "Europe/" }"#).contains("image.timezone must be a time zone name"));
    assert!(err(r#"{ type = "iso", keymap = "fi kbd" }"#).contains("image.keymap must be a vt keymap name"));
    let tz = run(r#"{ type = "iso", timezone = "America/Argentina/Buenos_Aires", keymap = "us.dvorak" }"#).unwrap();
    assert_eq!(tz.spec["image"]["timezone"], json!("America/Argentina/Buenos_Aires"));
    assert!(err(r#"{ type = "iso", locale = "fi_FI" }"#).contains("image.locale must be a locale like"));
    assert!(err(r#"{ type = "iso", locale = "fi_FI.UTF-8; rm" }"#).contains("image.locale must be a locale like"));
    assert!(err(r#"{ type = "iso", ntp = "yes" }"#).contains("image.ntp must be true, false or"));
    assert!(err(r#"{ type = "iso", ntp = { servers = {} } }"#).contains("image.ntp.servers must be a non-empty list of host names"));
    assert!(err(r#"{ type = "iso", ntp = { server = { "x" } } }"#).contains("image.ntp: unknown option 'server'"));
    assert!(err(r#"{ type = "iso", services = { ntpd = { servers = { "a b" } } } }"#).contains("image.services.ntpd.servers must be"));
    let lc = run(r#"{ type = "iso", locale = "fi_FI.UTF-8", ntp = { servers = { "10.0.2.2", "time.example.org" } } }"#).unwrap();
    assert_eq!(lc.spec["image"]["locale"], json!("fi_FI.UTF-8"));
    assert_eq!(lc.spec["image"]["ntp"], json!({ "servers": ["10.0.2.2", "time.example.org"] }));
    run(r#"{ type = "iso", ntp = true }"#).unwrap();
    assert!(err(r#"{ type = "iso", ssh = "yes" }"#).contains("image.ssh must be a boolean"));
    assert!(err(r#"{ type = "iso", persist = 1 }"#).contains("image.persist must be a boolean"));
    assert!(err(r#"{ type = "iso", installer = "false" }"#).contains("image.installer must be a boolean"));
    assert!(err(r#"{ type = "iso", authorized_keys = { 1 } }"#).contains("image.authorized_keys[1] must be a one-line string"));
    let net = run(r#"{ type = "iso", network = "dhcp", ssh = true, authorized_keys = { "ssh-ed25519 AAAA k" } }"#).unwrap();
    assert_eq!(net.spec["image"]["authorized_keys"], json!(["ssh-ed25519 AAAA k"]));

    // users
    let u = run(r#"{ type = "iso", root_password = "$6$s$h", users = { alice = { uid = 1000, groups = { "wheel" },
                     password = "$6$salt$hash", authorized_keys = { "ssh-ed25519 AAAA a" } } } }"#)
    .unwrap();
    assert_eq!(u.spec["image"]["users"]["alice"]["uid"], json!(1000));
    assert_eq!(u.spec["image"]["users"]["alice"]["groups"], json!(["wheel"]));
    let users = |u: &str| err(&format!(r#"{{ type = "iso", users = {u} }}"#));
    assert!(users(r#"{ Alice = { uid = 1000 } }"#).contains("lowercase"));
    assert!(users(r#"{ root = { uid = 1000 } }"#).contains("system account"));
    assert!(users(r#"{ a = { uid = 5 } }"#).contains("uid must be an integer from 1000"));
    assert!(users(r#"{ a = { uid = 1000 }, b = { uid = 1000 } }"#).contains("also used by a"));
    assert!(users(r#"{ a = { uid = 1000, password = "hunter2" } }"#).contains("crypt(3) hash"));
    assert!(users(r#"{ a = { uid = 1000, shell = "/bin/sh:x" } }"#).contains("must not contain"));
    assert!(users(r#"{ a = { uid = 1000, home = "/x" } }"#).contains("unknown field 'home'"));
    assert!(err(r#"{ type = "iso", root_password = "secret" }"#).contains("root_password must be a crypt(3) hash"));
}

// ---------------------------------------------------------------------------
// The first-class base

#[test]
fn base_packages_get_typed_flags() {
    let cfg = |extra: &str| {
        format!(
            r#"return std.system {{
      options = {{
        ssl = std.option{{ type = std.types.enum{{ "openssl", "gnutls" }}, default = "gnutls" }},
        nls = std.option{{ type = "bool", default = false }},
        gui = std.option{{ type = "bool", default = false }},
      }},
      packages = function() return {{ curl = std.base.curl, rsync = std.base.rsync, git = std.base.git, jq = nixpkgs.jq }} end,
      {extra}
    }}"#
        )
    };
    let ev = eval(&[("config", &cfg("packageFlags = { curl = { http3 = true, ssl = \"openssl\" } },"))]).unwrap();
    let base = &ev.spec["base"];
    assert_eq!(base["curl"]["attr"], "curlMinimal");
    assert_eq!(base["curl"]["flags"], json!({ "ssl": "openssl", "http3": true }));
    // rsync takes ssl only as openssl|none: reported, not applied
    assert!(base["rsync"]["unsupported"]["ssl"].as_str().unwrap().contains("not one of its choices"), "{base}");
    assert_eq!(base["git"]["flags"], json!({ "nls": false, "gui": false }));
    assert!(base.get("jq").is_none());
    // the override reaches the package reference: openssl on, the others off
    let curl = &ev.spec["packages"]["curl"];
    assert_eq!(curl["path"], json!(["curlMinimal"]));
    let args = &curl["ops"][0]["args"];
    assert_eq!((&args["gnutlsSupport"], &args["opensslSupport"], &args["http3Support"]), (&json!(false), &json!(true), &json!(true)));
    assert_eq!(ev.spec["packages"]["git"]["ops"][0]["args"]["guiSupport"], json!(false));

    let e = err(eval(&[("config", &cfg("packageFlags = { curl = { http4 = true } },"))]));
    assert!(e.contains("curl has no flag 'http4' (did you mean 'http") && e.contains("its flags: ares"), "{e}");
    let e = err(eval(&[("config", &cfg("packageFlags = { curl = { ssl = 'mbedtls' } },"))]));
    assert!(e.contains("packageFlags.curl.ssl: expected one of gnutls, openssl, rustls"), "{e}");
    let e = err(eval(&[("config", &cfg("packageFlags = { git = { svn = true, perl = false } },"))]));
    assert!(e.contains("git: flag 'svn' needs 'perl'"), "{e}");
    let e = err(eval(&[("config", &cfg("packageFlags = { jq = { x = true } },"))]));
    assert!(e.contains("packageFlags.jq: not a first-class package"), "{e}");
    let e = err(eval(&[("config", &cfg("packageFlags = { vim = { x = true } },"))]));
    assert!(e.contains("packageFlags.vim: no such package"), "{e}");
}

#[test]
fn base_table_is_listed() {
    let t = base_table().unwrap();
    assert!(t.as_object().unwrap().len() >= 20);
    assert_eq!(t["emacs"]["flags"]["gui"], json!({ "kind": "bool", "type": "bool", "args": ["noGui"] }));
    assert_eq!(t["ncurses"]["flags"]["ncurses_abi"]["kind"], "value");
}

#[test]
fn base_flags_deep_reach_every_first_class_package() {
    let cfg = |extra: &str| {
        format!(
            r#"return std.system {{
      options = {{ nls = std.option{{ type = "bool", default = false }} }},
      packages = function() return {{ git = std.base.git, jq = nixpkgs.jq }} end,
      baseFlags = "deep",
      {extra}
    }}"#
        )
    };
    let ev = eval(&[("config", &cfg("packageFlags = { curl = { http3 = true } },"))]).unwrap();
    // git is the plain attribute: the overlay carries its flags
    assert_eq!(ev.spec["packages"]["git"], json!({ "path": ["git"], "ops": [] }));
    let deep = &ev.spec["baseDeep"];
    assert_eq!(deep["git"]["nlsSupport"], json!(false));
    assert_eq!(deep["util-linux"]["nlsSupport"], json!(false));
    // curl isn't in `packages`, but as a dependency it gets its packageFlags
    assert_eq!(deep["curl"], json!({ "http3Support": true }));
    assert!(deep.get("xz").is_none(), "no flags, no override: {deep}");
    assert_eq!(ev.spec["base"]["util-linux"]["deep"], json!(true));

    let e = err(eval(&[("config", &cfg("packageFlags = { culr = { http3 = true } },"))]));
    assert!(e.contains("no first-class package 'culr' (did you mean 'curl'?)"), "{e}");
    let e = err(eval(&[("config", "return std.system { options = {}, packages = function() return {} end, baseFlags = 'all' }")]));
    assert!(e.contains("'baseFlags' must be"), "{e}");
}

#[test]
fn image_services_are_validated() {
    let cfg = |services: &str, extra: &str| {
        format!(
            r#"return std.system {{ options = {{}}, packages = function() return {{}} end,
              image = {{ type = "iso", services = {services}, {extra} }} }}"#
        )
    };
    let ok = eval(&[(
        "config",
        &cfg(
            r#"{ syslogd = true, lighttpd = { port = 8080, listing = true },
                 tick = { command = "/bin/sh", args = { "-c", "sleep 9" }, user = "nobody" } }"#,
            "",
        ),
    )])
    .unwrap();
    assert_eq!(ok.spec["image"]["services"]["lighttpd"]["port"], 8080);
    assert_eq!(ok.spec["image"]["services"]["syslogd"], true);
    // the old list form still works
    assert!(eval(&[("config", &cfg(r#"{ "syslogd" }"#, ""))]).is_ok());

    let bad = |services: &str, extra: &str| err(eval(&[("config", &cfg(services, extra))]));
    let e = bad(r#"{ lighttpd = { prot = 80 } }"#, "");
    assert!(e.contains("image.services.lighttpd: unknown option 'prot' (did you mean 'port'?)"), "{e}");
    let e = bad(r#"{ lighttpd = { port = 99999 } }"#, "");
    assert!(e.contains("lighttpd.port must be a port number"), "{e}");
    let e = bad(r#"{ tick = { args = { "x" } } }"#, "");
    assert!(e.contains("image.services.tick: not a module (lighttpd, ntpd) and no `command`"), "{e}");
    let e = bad(r#"{ tick = { command = "sh" } }"#, "");
    assert!(e.contains("tick.command must be an absolute path"), "{e}");
    let e = bad(r#"{ "syslogd", lighttpd = {} }"#, "");
    assert!(e.contains("don't mix a list with named services; write syslogd = true"), "{e}");
    let e = bad("{}", r#"switch_users = { "bob" }"#);
    assert!(e.contains("image.switch_users: 'bob' is not in image.users"), "{e}");
    let e = bad("{}", "doas_rules = { \"permit bob\\npermit eve\" }");
    assert!(e.contains("image.doas_rules[1] must be a one-line string"), "{e}");
}

#[test]
fn image_jails_are_validated() {
    let cfg = |jails: &str| {
        format!(
            r#"return std.system {{ options = {{}}, packages = function() return {{}} end,
              image = {{ type = "iso", jails = {jails} }} }}"#
        )
    };
    let ok = eval(&[(
        "config",
        &cfg(
            r#"{
              web = { packages = { nixpkgs.lighttpd }, services = { lighttpd = { port = 80 } },
                      network = { mode = "ip4", addr = "10.0.2.20/32" },
                      mounts = { { host = "/var/www", jail = "/srv/www", ro = true } },
                      limits = { maxproc = 64, memoryuse = "256m", cpuset = "0-1" },
                      allow = { raw_sockets = true }, securelevel = 2 },
              tick = { services = { tick = { command = "/bin/sh" } }, network = { mode = "none" },
                       persist = true, depends = { "web" }, users = { app = { uid = 1001 } } },
            }"#,
        ),
    )])
    .unwrap();
    let web = &ok.spec["image"]["jails"]["web"];
    assert_eq!(web["packages"][0]["__pkg"]["path"], json!(["lighttpd"]));
    assert_eq!(web["network"]["addr"], "10.0.2.20/32");
    assert_eq!(ok.spec["image"]["jails"]["tick"]["depends"], json!(["web"]));

    let bad = |jails: &str| err(eval(&[("config", &cfg(jails))]));
    let e = bad(r#"{ web = { pakages = {} } }"#);
    assert!(e.contains("image.jails.web: unknown field 'pakages' (did you mean 'packages'?)"), "{e}");
    let e = bad(r#"{ ["a.b"] = {} }"#);
    assert!(e.contains("jail names are lowercase letters"), "{e}");
    let e = bad(r#"{ web = { packages = { "lighttpd" } } }"#);
    assert!(e.contains("image.jails.web.packages[1] must be a package"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "bridge" } } }"#);
    assert!(e.contains("network.mode must be one of: inherit, none, ip4, vnet"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "vnet" } } }"#);
    assert!(e.contains("network.addr must be an IPv4 address with a prefix length (10.0.2.23/24)"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "vnet", addr = "dhcp", gateway = "10.0.2.2" } } }"#);
    assert!(e.contains("gateway comes from DHCP"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "vnet", addr = "dhcp", firewall = { tcp = { 0 } } } } }"#);
    assert!(e.contains("network.firewall.tcp[1] must be a port"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "vnet", addr = "dhcp", firewall = { sctp = { 1 } } } } }"#);
    assert!(e.contains("firewall: unknown field 'sctp' (tcp, udp, icmp)"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "vnet", addr = "10.0.2.23/24", gateway = "10.0.2" } } }"#);
    assert!(e.contains("network.gateway must be an IPv4 address"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "vnet", addr = "10.0.2.23/24", bridge = "br0" } } }"#);
    assert!(e.contains("network.bridge must be named bridge<N>"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "vnet", addr = "10.0.2.23/24", iface = "vtnet0" } } }"#);
    assert!(e.contains("unknown field 'iface' for mode = \"vnet\" (mode, addr, bridge, firewall, gateway, uplink)"), "{e}");
    let e = bad(r#"{ a = { network = { mode = "vnet", addr = "10.0.2.23/24" } },
                     b = { network = { mode = "vnet", addr = "10.0.3.2/24", uplink = false } } }"#);
    assert!(e.contains("bridge bridge0 has uplink vtnet0 in jail a, here false"), "{e}");
    let e = bad(r#"{ a = { network = { mode = "vnet", addr = "10.0.2.23/24" } },
                     b = { network = { mode = "ip4", addr = "10.0.2.23/32" } } }"#);
    assert!(e.contains("10.0.2.23 is also used by jail a"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "ip4", addr = "10.0.2.300/32" } } }"#);
    assert!(e.contains("network.addr must be an IPv4 address"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "ip4" } } }"#);
    assert!(e.contains("network.addr must be an IPv4 address"), "{e}");
    let e = bad(r#"{ a = { network = { mode = "ip4", addr = "10.0.0.2/24" } },
                     b = { network = { mode = "ip4", addr = "10.0.0.2/32" } } }"#);
    assert!(e.contains("image.jails.b.network.addr 10.0.0.2 is also used by jail a"), "{e}");
    let e = bad(r#"{ web = { network = { mode = "inherit", addr = "10.0.0.2/24" } } }"#);
    assert!(e.contains("mode = \"inherit\" takes no other fields (got 'addr')"), "{e}");
    let e = bad(r#"{ web = { mounts = { { host = "/var/www", jail = "/etc/www" } } } }"#);
    assert!(e.contains("the jail's /etc is managed by enewald"), "{e}");
    let e = bad(r#"{ web = { mounts = { { host = "/var/../etc", jail = "/srv" } } } }"#);
    assert!(e.contains("mounts[1].host must be an absolute path"), "{e}");
    let e = bad(r#"{ web = { mounts = { { host = "/var/www" } } } }"#);
    assert!(e.contains("mounts[1] needs host and jail"), "{e}");
    let e = bad(r#"{ web = { limits = { memoryuze = "1g" } } }"#);
    assert!(e.contains("unknown limit 'memoryuze' (did you mean 'memoryuse'?)"), "{e}");
    let e = bad(r#"{ web = { limits = { memoryuse = "lots" } } }"#);
    assert!(e.contains("limits.memoryuse must be a size"), "{e}");
    let e = bad(r#"{ web = { allow = { mount = true } } }"#);
    assert!(e.contains("allow: unknown permission 'mount'"), "{e}");
    let e = bad(r#"{ web = { securelevel = 4 } }"#);
    assert!(e.contains("securelevel must be an integer from -1 to 3"), "{e}");
    let e = bad(r#"{ web = { depends = { "db" } } }"#);
    assert!(e.contains("image.jails.web.depends[1]: no jail 'db'"), "{e}");
    let e = bad(r#"{ a = { depends = { "b" } }, b = { depends = { "a" } } }"#);
    assert!(e.contains("depends form a cycle: a -> b -> a"), "{e}");
    let e = bad(r#"{ web = { services = { lighttpd = { prot = 80 } } } }"#);
    assert!(e.contains("image.jails.web.services.lighttpd: unknown option 'prot'"), "{e}");
    let e = bad(r#"{ web = { users = { app = { uid = 5 } } } }"#);
    assert!(e.contains("image.jails.web.users.app.uid must be an integer"), "{e}");
}

#[test]
fn base_flags_are_masked_per_os() {
    let cfg = |plat: &str, extra: &str| {
        format!(
            r#"return std.system {{
      platform = {plat},
      options = {{ pam = std.option{{ type = "bool", default = true }} }},
      packages = function() return {{ openssh = std.base.openssh }} end,
      {extra}
    }}"#
        )
    };
    let linux = eval(&[("config", &cfg(r#"{ system = "aarch64-linux" }"#, ""))]).unwrap();
    assert_eq!(linux.spec["base"]["openssh"]["flags"]["pam"], true);
    let bsd = eval(&[("config", &cfg(r#"{ system = "aarch64-linux", cross = "aarch64-freebsd" }"#, ""))]).unwrap();
    assert!(bsd.spec["base"]["openssh"]["flags"].get("pam").is_none());
    let why = bsd.spec["base"]["openssh"]["unsupported"]["pam"].as_str().unwrap();
    assert!(why.contains("pam = true is linux only (target: freebsd)"), "{why}");
    // turning it off is always fine; turning it on explicitly is an error
    assert!(eval(&[("config", &cfg(r#"{ system = "aarch64-linux", cross = "aarch64-freebsd" }"#, "packageFlags = { openssh = { pam = false } },"))]).is_ok());
    let e = err(eval(&[("config", &cfg(r#"{ system = "aarch64-linux", cross = "aarch64-freebsd" }"#, "packageFlags = { openssh = { pam = true } },"))]));
    assert!(e.contains("packageFlags.openssh.pam: linux only, and the packages run on freebsd"), "{e}");
}

#[test]
fn base_choices_imply_other_flags() {
    let cfg = |extra: &str| {
        format!(
            r#"return std.system {{
      options = {{ ssl = std.option{{ type = std.types.enum{{ "openssl", "gnutls" }}, default = "gnutls" }} }},
      packages = function() return {{ curl = std.base.curl }} end,
      {extra}
    }}"#
        )
    };
    let ev = eval(&[("config", &cfg(""))]).unwrap();
    assert_eq!(ev.spec["base"]["curl"]["flags"]["http3"], false);
    assert!(ev.spec["base"]["curl"]["implied"]["http3"].as_str().unwrap().contains("ngtcp2"));
    assert_eq!(ev.spec["packages"]["curl"]["ops"][0]["args"]["http3Support"], false);
    let e = err(eval(&[("config", &cfg("packageFlags = { curl = { http3 = true } },"))]));
    assert!(e.contains("curl: ssl = gnutls needs http3 = false"), "{e}");
}

// ---------------------------------------------------------------------------
// Modules (imports)

/// A module with its own option, flags for another module's option, packages
/// and part of the image.
const JAIL_MODULE: &str = r#"
return std.module {
  options = { media = std.option{ type = "bool", default = true } },
  flags = { level = 2 },
  constraints = { std.constraint("media needs gui", function(f) return not f.media or f.gui end) },
  packages = function(flags) return { jq = nixpkgs.jq } end,
  image = function(flags)
    return { data_size = "8G", authorized_keys = { "k1", "k2" },
      jails = { media = { network = { mode = "none" } } } }
  end,
}
"#;

fn modular(entry: &str, extra: &[(&str, &str)]) -> Result<Evaluation> {
    let mut files = vec![("config", entry), ("m/jail", JAIL_MODULE)];
    files.extend_from_slice(extra);
    eval(&files)
}

const ENTRY: &str = r#"
return std.system {
  imports = { "m/jail" },
  options = require("options"),
  flags = { gui = true },
  packages = function(flags) return { hello = nixpkgs.hello } end,
  image = { type = "iso", hostname = "h", authorized_keys = { "k0", "k1" },
    jails = { web = { network = { mode = "none" } } } },
}
"#;

#[test]
fn imported_modules_merge_into_the_system() {
    let ev = modular(ENTRY, &[]).unwrap();
    assert_eq!(ev.modules, vec!["m/jail.lua", "config.lua"]);
    // the module's option, and its flag for the entry's option
    assert_eq!(ev.flags["media"], json!(true));
    assert_eq!(ev.flags["level"], json!(2));
    assert_eq!(ev.origins["level"], "m/jail.lua (flags)");
    let pkgs = ev.spec["packages"].as_object().unwrap();
    assert!(pkgs.contains_key("hello") && pkgs.contains_key("jq"));
    let img = &ev.spec["image"];
    assert_eq!(img["data_size"], json!("8G"));
    assert_eq!(img["hostname"], json!("h"));
    // lists concatenate in module order, without repeats
    assert_eq!(img["authorized_keys"], json!(["k1", "k2", "k0"]));
    assert!(img["jails"]["web"].is_object() && img["jails"]["media"].is_object());
    assert!(ev.inputs.contains_key("m/jail.lua"));
}

#[test]
fn module_constraints_apply() {
    let entry = ENTRY.replace("flags = { gui = true },", "");
    let e = err(modular(&entry, &[]));
    assert!(e.contains("media needs gui"), "{e}");
}

#[test]
fn conflicting_values_name_both_modules() {
    let other = r#"return std.module { image = { hostname = "other" } }"#;
    let entry = ENTRY.replace(r#"imports = { "m/jail" }"#, r#"imports = { "m/jail", "m/other" }"#);
    let e = err(modular(&entry, &[("m/other", other)]));
    assert!(e.contains("image.hostname") && e.contains("m/other.lua") && e.contains("config.lua"), "{e}");

    // std.mkDefault yields, std.mkForce wins
    let other = r#"return std.module { image = { hostname = std.mkDefault("other"), data_size = std.mkForce("9G") } }"#;
    let ev = modular(&entry, &[("m/other", other)]).unwrap();
    assert_eq!(ev.spec["image"]["hostname"], json!("h"));
    assert_eq!(ev.spec["image"]["data_size"], json!("9G"));
}

#[test]
fn a_package_is_set_by_one_module() {
    let other = r#"return std.module { packages = { jq = nixpkgs.jq:overrideAttrs{ doCheck = false } } }"#;
    let entry = ENTRY.replace(r#"imports = { "m/jail" }"#, r#"imports = { "m/jail", "m/other" }"#);
    let e = err(modular(&entry, &[("m/other", other)]));
    assert!(e.contains("packages.jq"), "{e}");
    // the same reference twice is fine
    let other = r#"return std.module { packages = { jq = nixpkgs.jq } }"#;
    modular(&entry, &[("m/other", other)]).unwrap();
}

#[test]
fn priorities_name_packages_and_merge_per_key() {
    let with = |p: &str| ENTRY.replace("flags = { gui = true },", &format!("flags = {{ gui = true }}, priority = {p},"));
    let ev = modular(&with("{ hello = 10 }"), &[]).unwrap();
    assert_eq!(ev.spec["priority"], json!({ "hello": 10 }));
    assert!(modular(ENTRY, &[]).unwrap().spec.get("priority").is_none(), "absent when unset");
    // a module sets its own package's priority; another value for the same entry is a conflict
    let other = r#"return std.module { priority = { jq = 20 } }"#;
    let entry = with("{ hello = 10 }").replace(r#"imports = { "m/jail" }"#, r#"imports = { "m/jail", "m/other" }"#);
    let ev = modular(&entry, &[("m/other", other)]).unwrap();
    assert_eq!(ev.spec["priority"], json!({ "hello": 10, "jq": 20 }));
    let other = r#"return std.module { priority = { hello = 20 } }"#;
    let e = err(modular(&entry, &[("m/other", other)]));
    assert!(e.contains("priority.hello") && e.contains("m/other.lua"), "{e}");
    // unknown entries and bad values
    let e = err(modular(&with("{ helo = 10 }"), &[]));
    assert!(e.contains("priority.helo: no such package in `packages`") && e.contains("hello"), "{e}");
    let e = err(modular(&with("{ hello = 1.5 }"), &[]));
    assert!(e.contains("priority.hello: expected a non-negative integer"), "{e}");
    let e = err(modular(&with("{ hello = -1 }"), &[]));
    assert!(e.contains("non-negative integer"), "{e}");
}

#[test]
fn an_option_is_declared_once() {
    let other = r#"return std.module { options = { media = std.option{ type = "bool", default = false } } }"#;
    let entry = ENTRY.replace(r#"imports = { "m/jail" }"#, r#"imports = { "m/jail", "m/other" }"#);
    let e = err(modular(&entry, &[("m/other", other)]));
    assert!(e.contains("'media'") && e.contains("m/jail.lua") && e.contains("m/other.lua"), "{e}");
}

#[test]
fn diamond_imports_are_included_once_and_cycles_fail() {
    let a = r#"return std.module { imports = { "m/jail" } }"#;
    let entry = ENTRY.replace(r#"imports = { "m/jail" }"#, r#"imports = { "m/a", "m/jail" }"#);
    let ev = modular(&entry, &[("m/a", a)]).unwrap();
    assert_eq!(ev.modules, vec!["m/jail.lua", "m/a.lua", "config.lua"]);

    let b = r#"return std.module { imports = { "m/c" } }"#;
    let c = r#"return std.module { imports = { "m/b" } }"#;
    let entry = ENTRY.replace(r#"imports = { "m/jail" }"#, r#"imports = { "m/b" }"#);
    let e = err(modular(&entry, &[("m/b", b), ("m/c", c)]));
    assert!(e.contains("import cycle") && e.contains("m/b.lua -> m/c.lua -> m/b.lua"), "{e}");

    let e = err(modular(&ENTRY.replace("m/jail", "options"), &[]));
    assert!(e.contains("must return std.module"), "{e}");
}

#[test]
fn a_system_can_extend_another() {
    // the entry is the old config plus a module, and overrides its flags
    let ext = r#"return std.system { imports = { "base", "m/extra" }, flags = { level = 7 } }"#;
    let extra = r#"return std.module { image = { data_size = "1G" } }"#;
    let base = ENTRY.replace(r#"imports = { "m/jail" },"#, "flags = { gui = true, level = 3 },").replace("  flags = { gui = true },\n", "");
    let ev = eval(&[("config", ext), ("base", &base), ("m/extra", extra)]).unwrap();
    assert_eq!(ev.modules, vec!["base.lua", "m/extra.lua", "config.lua"]);
    assert_eq!(ev.flags["level"], json!(7));
    assert_eq!(ev.flags["gui"], json!(true));
    assert_eq!(ev.spec["image"]["data_size"], json!("1G"));
    assert_eq!(ev.spec["image"]["hostname"], json!("h"));
}

#[test]
fn flag_layers_follow_module_order() {
    // an imported module's flags < the entry's profiles < the entry's flags < --set
    let m = r#"return std.module { flags = { level = 2, libc = "musl", gui = true } }"#;
    let entry = system(r#"imports = { "m" }, profiles = { "p" }, flags = { level = 4 },"#, "return {}");
    let mut files: BTreeMap<String, String> = [("config", entry.as_str()), ("m", m), ("p", "return { level = 3, libc = \"glibc\" }")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    files.insert("options".into(), OPTIONS.into());
    let args = EvalArgs { flags: [("gui".to_string(), json!(false))].into(), ..Default::default() };
    let ev = evaluate_with(Source::Mem(files), "config", Limits::default(), &args).unwrap();
    assert_eq!(ev.flags["level"], json!(4));
    assert_eq!(ev.flags["libc"], json!("glibc"));
    assert_eq!(ev.origins["libc"], "p");
    assert_eq!(ev.flags["gui"], json!(false));
}

#[test]
fn modules_are_checked_but_partial_images_wait_for_the_merge() {
    let bad = r#"return std.module { imagee = {} }"#;
    let entry = ENTRY.replace("m/jail", "m/bad");
    let e = err(modular(&entry, &[("m/bad", bad)]));
    assert!(e.contains("unknown field 'imagee'") && e.contains("image"), "{e}");

    // a partial image (no type) is fine in a module, and checked once merged
    let only_jail = r#"return std.module { image = { jails = { x = { network = { mode = "nope" } } } } }"#;
    let entry = ENTRY.replace("m/jail", "m/j");
    let e = err(modular(&entry, &[("m/j", only_jail)]));
    assert!(e.contains("jails.x"), "{e}");

    // a system with imports may leave out options and packages
    let part = r#"return std.module { image = { hostname = "x" } }"#;
    let ev = eval(&[("config", r#"return std.system { imports = { "m/part" } }"#), ("m/part", part)]);
    let e = err(ev);
    assert!(e.contains("image.type is required"), "{e}");
}

#[test]
fn freebsd_program_validates_aliases() {
    let ok = r#"
return std.freebsdProgram({
  pname = "freebsd-swapon",
  version = "15.0.0",
  src = std.fetchFromGitHub { owner = "freebsd", repo = "freebsd-src", rev = "abc", hash = "sha256-x" },
  freebsd = { component = "sbin/swapon", aliases = { "swapoff", "swapctl" } },
  meta = { mainProgram = "swapon" },
}, "8")
"#;
    let cfg = system(r#"repositories = { "enewald" },"#, "return { swapon = enewald.swapon }");
    let ev = eval(&[("config", &cfg), ("recipes/swapon", ok)]).unwrap();
    let fbsd = &ev.spec["packages"]["swapon"]["recipe"]["freebsd"];
    assert_eq!(fbsd["manualSection"], json!("8"));
    assert_eq!(fbsd["aliases"], json!(["swapoff", "swapctl"]));

    let bad = ok.replace(r#"{ "swapoff", "swapctl" }"#, "{ 42 }");
    let e = err(eval(&[("config", &cfg), ("recipes/swapon", &bad)]));
    assert!(e.contains("std.package.freebsd.aliases must be a list of strings"), "{e}");

    let host_tool_recipe = r#"
return std.freebsdComponent({
  pname = "freebsd-libelf",
  version = "15.0.0",
  src = std.fetchFromGitHub { owner = "freebsd", repo = "freebsd-src", rev = "abc", hash = "sha256-x" },
  freebsd = { component = "lib/libelf" },
  nativeBuildInputs = { std.hostTool("m4") },
})
"#;
    let cfg_elf = system(r#"repositories = { "enewald" },"#, "return { libelf = enewald.libelf }");
    let ev = eval(&[("config", &cfg_elf), ("recipes/libelf", host_tool_recipe)]).unwrap();
    assert_eq!(
        ev.spec["packages"]["libelf"]["recipe"]["nativeBuildInputs"][0]["__pkg"]["recipe"]["hostTool"],
        json!("m4")
    );
}

#[test]
fn installed_linux_backend_validates_target_and_rejects_freebsd_only_options() {
    let run = |platform: &str, image: &str| {
        let cfg = format!(
            r#"return std.system {{
              platform = {platform},
              options = {{}},
              packages = function() return {{ hello = nixpkgs.hello }} end,
              image = {image},
            }}"#
        );
        eval(&[("config", &cfg)])
    };

    // Valid installed Linux target on aarch64-linux.
    let ok = run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "disk", init = "openrc", network = "dhcp", ssh = true,
             esp_size = 256, grow_root = false, data_mount = { path = "/srv/shared", label = "ENEWALD_SHARED" } }"#,
    )
    .unwrap();
    assert_eq!(ok.spec["image"]["backend"], json!("linux"));
    assert_eq!(ok.spec["image"]["esp_size"], json!(256));
    assert_eq!(ok.spec["image"]["data_mount"]["path"], json!("/srv/shared"));

    // Target validation: Linux backend requires a Linux aarch64 target and disk image.
    assert!(err(run(
        r#"{ system = "aarch64-linux", cross = "aarch64-freebsd" }"#,
        r#"{ backend = "linux", type = "disk" }"#,
    ))
    .contains("requires a Linux target"));
    assert!(err(run(
        r#"{ system = "x86_64-linux" }"#,
        r#"{ backend = "linux", type = "disk" }"#,
    ))
    .contains("targets aarch64-linux"));
    assert!(err(run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "iso" }"#,
    ))
    .contains("requires image.type = \"disk\""));

    // FreeBSD-only options are explicitly reported when used on Linux.
    assert!(err(run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "disk", jails = { web = {} } }"#,
    ))
    .contains("image.jails is FreeBSD-only"));
    assert!(err(run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "disk", linux = { packages = {} } }"#,
    ))
    .contains("image.linux (FreeBSD Linuxulator) is FreeBSD-only"));
    assert!(err(run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "disk", loader_conf = "boot_verbose=\"YES\"" }"#,
    ))
    .contains("image.loader_conf is FreeBSD-only"));
    assert!(err(run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "disk", services = { syslogd = true } }"#,
    ))
    .contains("image.services.syslogd is FreeBSD-only"));

    // Explicit FreeBSD backend rejects Linux target.
    assert!(err(run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "freebsd", type = "disk" }"#,
    ))
    .contains("requires a FreeBSD target"));

    // image.bootloader: "uefi" (the default) or "grub", on both backends.
    let grub = run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "disk", bootloader = "grub" }"#,
    )
    .unwrap();
    assert_eq!(grub.spec["image"]["bootloader"], json!("grub"));
    let fbsd = run(
        r#"{ system = "aarch64-linux", cross = "aarch64-freebsd" }"#,
        r#"{ backend = "freebsd", type = "disk", bootloader = "grub" }"#,
    )
    .unwrap();
    assert_eq!(fbsd.spec["image"]["bootloader"], json!("grub"));
    let e = err(run(
        r#"{ system = "aarch64-linux" }"#,
        r#"{ backend = "linux", type = "disk", bootloader = "limine" }"#,
    ));
    assert!(e.contains("image.bootloader must be one of: uefi, grub"), "{e}");
}
