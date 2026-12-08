//! enewald builds itself (bootstrap2.md, Phase 1): `enewald build enewald.lua`
//! gives a package whose binary evaluates the same config to the same
//! derivation, and a second build of it is bit-identical (`nix-store --check`,
//! native only; for a remote builder use bootstrap/repro-check.sh).
//! Builds enewald once more: `cargo test -- --ignored self_build`.

use serde_json::Value;
use std::process::Command;

fn eval(bin: &str) -> (String, String) {
    let out = Command::new(bin)
        .args(["eval", "enewald.lua", "--json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{bin}: {}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let p = &v["packages"]["enewald"];
    (p["drvPath"].as_str().unwrap().to_string(), p["outPath"].as_str().unwrap().to_string())
}

#[test]
#[ignore = "needs nix; builds enewald twice"]
fn self_build_is_stable_and_reproducible() {
    let (drv, out) = eval(env!("CARGO_BIN_EXE_enewald"));
    let built = Command::new(env!("CARGO_BIN_EXE_enewald"))
        .args(["build", "enewald.lua", "--json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));

    // The enewald it built agrees on what enewald is.
    assert_eq!(eval(&format!("{out}/bin/enewald")), (drv.clone(), out.clone()));

    // An independent rebuild gives the same bytes.
    let check = Command::new("nix-store").args(["--realise", "--check", &drv]).output().unwrap();
    assert!(check.status.success(), "not reproducible: {}", String::from_utf8_lossy(&check.stderr));
}
