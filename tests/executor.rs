//! The enewald executor on a breaking openssl change (a symbol moved to another
//! version node) on aarch64-linux: Nix's own scheduling rebuilds the whole
//! cascade; per-derivation cutoff rebuilds only what sees the break and grafts
//! the rest. Needs Nix, <nixpkgs> and an aarch64-linux builder; slow on a cold
//! store: `cargo test -- --ignored executor`.

use serde_json::Value;
use std::process::Command;

fn build(executor: &str, dry_run: bool) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_enewald"));
    cmd.args(["build", "examples/openssl-cutoff/config.lua", "--json", "--keep-going"])
        .args(["--set", "openssl_patch=version-move", "--executor", executor])
        // The default policy rebuilds dependents of python (a build tool),
        // including libpsl, whose own test suite fails in nixpkgs today.
        .args(if executor == "enewald" { &["--trust-abi-tools"][..] } else { &[][..] })
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    if dry_run {
        cmd.arg("--dry-run");
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
#[ignore = "needs nix and an aarch64-linux builder; builds openssl dependents"]
fn executor_cuts_off_a_breaking_openssl_change() {
    let v = build("enewald", false);
    let e = &v["executor"];
    assert_eq!(e["failed"], 0, "{e}");
    assert_eq!(e["blocked"], 0, "{e}");
    // Everything the cascade needs is either built or grafted...
    let (built, grafted) = (e["built"].as_u64().unwrap(), e["grafted"].as_u64().unwrap());
    let todo = e["todo"].as_u64().unwrap();
    assert_eq!(built + grafted, todo, "{e}");
    // On a cold store the cutoff must graft most of the cascade.
    if todo > 20 {
        assert!(grafted > built, "{e}");
    }
    // ...and nothing is left for Nix to build afterwards.
    let again = build("nix", true);
    assert_eq!(again["plan"]["builds"], 0, "{}", again["plan"]);
    // Every package is realised at its own (rebuild-mode) output path.
    for (name, p) in v["packages"].as_object().unwrap() {
        let out = p["outPath"].as_str().unwrap();
        assert!(std::path::Path::new(out).exists(), "{name}: {out}");
    }
}
