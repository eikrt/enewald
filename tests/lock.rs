//! enewald.lock pins nixpkgs (bootstrap2.md, Phase 0): the same config gives the
//! same `.drv` paths whatever the host's NIX_PATH says, and a config with no
//! lock above it is refused. Needs Nix: `cargo test -- --ignored lock`.

use serde_json::Value;
use std::process::Command;

fn eval(config: &std::path::Path, nix_path: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_enewald"))
        .args(["eval", "--json", "--no-eval-cache"])
        .arg(config)
        .env("NIX_PATH", nix_path)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap()
}

fn drvs(out: &std::process::Output) -> Vec<(String, String)> {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    v["packages"].as_object().unwrap().iter().map(|(k, p)| (k.clone(), p["drvPath"].as_str().unwrap().to_string())).collect()
}

#[test]
#[ignore = "needs nix"]
fn lock_decides_nixpkgs_not_nix_path() {
    let cfg = std::path::Path::new("examples/hello/config.lua");
    let a = drvs(&eval(cfg, ""));
    let b = drvs(&eval(cfg, "nixpkgs=/nonexistent"));
    assert!(!a.is_empty());
    assert_eq!(a, b);
}

#[test]
#[ignore = "needs nix"]
fn no_lock_is_refused() {
    let dir = std::env::temp_dir().join(format!("enewald-nolock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.lua"), "return std.system { options = {}, packages = function() return { hello = nixpkgs.hello } end }").unwrap();
    let out = eval(&dir.join("config.lua"), "");
    std::fs::remove_dir_all(&dir).ok();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no enewald.lock") && err.contains("enewald lock"), "{err}");
}
