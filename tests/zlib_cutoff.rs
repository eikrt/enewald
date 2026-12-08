//! End-to-end ABI-cutoff test on real nixpkgs zlib. Needs Nix and <nixpkgs>, and
//! builds zlib three times: `cargo test -- --ignored`.

use serde_json::Value;
use std::process::Command;

fn plan(patch: &str, cutoff: &str) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_enewald"))
        .args(["build", "examples/zlib-cutoff/config.lua", "--dry-run", "--json"])
        .args(["--set", &format!("zlib_patch={patch}"), "--cutoff", cutoff])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
#[ignore = "needs nix; builds zlib"]
fn abi_cutoff_grafts_compatible_and_rebuilds_breaking() {
    let rebuild = plan("impl-only", "rebuild");
    assert_eq!(rebuild["replace"]["zlib"]["mode"], "rebuild");
    let full = rebuild["plan"]["builds"].as_u64().unwrap();

    for patch in ["impl-only", "additive"] {
        let v = plan(patch, "abi");
        assert_eq!(v["replace"]["zlib"]["mode"], "graft", "{patch}: {v}");
        assert_eq!(v["replace"]["zlib"]["abi"]["compatible"], true);
        let builds = v["plan"]["builds"].as_u64().unwrap();
        // One graft step per affected package at most, never the cascade.
        assert!(builds <= 2 * v["packages"].as_object().unwrap().len() as u64, "{patch}: {builds} builds");
        assert!(builds * 10 < full, "{patch}: {builds} vs {full}");
    }

    // Breaking: never grafted. `--executor auto` (the default) hands it to the
    // per-derivation executor; `--executor nix` would rebuild the cascade.
    let v = plan("breaking", "abi");
    let mode = v["replace"]["zlib"]["mode"].as_str().unwrap_or_default();
    assert!(mode == "per-derivation" || mode == "rebuild", "breaking zlib: mode {mode}");
    let breaking = v["replace"]["zlib"]["abi"]["breaking"].to_string();
    assert!(breaking.contains("zlibCompileFlags removed"), "{breaking}");
}
