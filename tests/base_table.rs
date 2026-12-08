//! The curated first-class base (`enewald base`) against real nixpkgs: every
//! package attribute exists and takes every argument the table maps a flag
//! to. Catches the table rotting when nixpkgs renames a switch.
//! Needs Nix and <nixpkgs>: `cargo test -- --ignored base_table`.

use serde_json::Value;
use std::process::Command;

#[test]
#[ignore = "needs nix and <nixpkgs>"]
fn base_table_matches_nixpkgs() {
    let out = Command::new(env!("CARGO_BIN_EXE_enewald")).args(["base", "--json"]).output().unwrap();
    assert!(out.status.success());
    let table: Value = serde_json::from_slice(&out.stdout).unwrap();
    // { pkg = { attr = "..."; args = [ ... ]; } } -> missing args per package
    let mut expr = String::from("let pkgs = import <nixpkgs> { system = \"aarch64-linux\"; }; lib = pkgs.lib; in lib.filterAttrs (_: v: v != [ ]) {\n");
    for (pkg, e) in table.as_object().unwrap() {
        let attr = e["attr"].as_str().unwrap();
        let mut args: Vec<String> = Vec::new();
        for f in e["flags"].as_object().unwrap().values() {
            for a in f["args"].as_array().unwrap() {
                args.push(format!("\"{}\"", a.as_str().unwrap()));
            }
        }
        expr.push_str(&format!(
            "  \"{pkg}\" = let fa = lib.functionArgs (lib.attrByPath (lib.splitString \".\" \"{attr}\") (throw \"no {attr}\") pkgs).override; in builtins.filter (a: !(fa ? ${{a}})) [ {} ];\n",
            args.join(" ")
        ));
    }
    expr.push('}');
    let out = Command::new("nix-instantiate").args(["--eval", "--strict", "--json", "-E", &expr]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let missing: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(missing, serde_json::json!({}), "arguments the table maps but nixpkgs doesn't take");
}

/// baseFlags = "deep": git's curl (a dependency, not in `packages`) is the
/// gnutls one, and the fetchers' git keeps nixpkgs' curl (no cycle).
#[test]
#[ignore = "needs nix and <nixpkgs>"]
fn base_flags_deep_reach_dependencies() {
    let dir = std::env::temp_dir().join(format!("enewald-base-deep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Outside the repo: the config needs its own copy of the repo's lock.
    std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/enewald.lock"), dir.join("enewald.lock")).unwrap();
    std::fs::write(
        dir.join("config.lua"),
        r#"return std.system {
  options = { ssl = std.option{ type = std.types.enum{ "openssl", "gnutls" }, default = "gnutls" } },
  packages = function() return { git = std.base.git } end,
  baseFlags = "deep",
}"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_enewald"))
        .args(["eval", "--json", "--system", "aarch64-linux"])
        .arg(dir.join("config.lua"))
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let git = v["packages"]["git"]["drvPath"].as_str().or(v["packages"]["git"]["drv"].as_str()).expect("git drv").to_string();
    let refs = |drv: &str| -> Vec<String> {
        let o = Command::new("nix-store").args(["-q", "--references", drv]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).lines().map(str::to_string).collect()
    };
    let curl = refs(&git).into_iter().find(|r| r.contains("-curl-")).expect("git links curl");
    assert!(refs(&curl).iter().any(|r| r.contains("-gnutls-")), "{curl} has no gnutls");
    assert!(!refs(&curl).iter().any(|r| r.contains("-openssl-")), "{curl} still has openssl");
}
