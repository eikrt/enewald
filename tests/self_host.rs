//! Self-hosting without Nix (self-hosting.md, Phase 5): boots the selfhost VM
//! (`selfhost.lua`: static programs and the static enewald seed, no Nix) and
//! runs bootstrap/selfhost-test.sh: no Nix in the machine; enewald_0 builds
//! enewald_1; enewald_1 builds enewald_2 from an empty store with the same
//! output path and NAR hash. About 20 minutes: `cargo test -- --ignored self_host`.

use std::process::Command;

#[test]
#[ignore = "needs nix and a Linux builder to build the image; boots a VM; ~20 min"]
fn self_host_loop_closes() {
    let dir = std::env::temp_dir().join(format!("enewald-selfhost-test-{}", std::process::id()));
    let out = Command::new("bootstrap/selfhost-test.sh")
        .arg(env!("CARGO_BIN_EXE_enewald"))
        .env("ENEWALD_SELFHOST_DIR", &dir)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    println!("{text}");
    assert!(out.status.success() && text.contains("ALL PASSED"), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}
