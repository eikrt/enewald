//! Non-bool flags against real nixpkgs (evaluation only, no builds): an enum
//! that selects curl's TLS backend through its switches, a value flag passed to
//! ncurses' `abiVersion`, and `march` reaching the cross gcc as `--with-arch`.
//! Needs Nix and <nixpkgs>: `cargo test -- --ignored non_bool`.

use serde_json::Value;
use std::process::Command;

fn eval(args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_enewald"))
        .args(["eval", "examples/non-bool-flags/config.lua", "--json", "--system", "aarch64-linux"])
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
#[ignore = "needs nix and <nixpkgs>"]
fn non_bool_flags_select_backends_values_and_cpu() {
    let plain = eval(&[]);
    for p in ["curl", "rtmpdump", "ncurses"] {
        assert_eq!(plain["packages"][p]["upstream"], true, "{p}: defaults equal nixpkgs' (cache hits)");
    }

    let tls = eval(&["--set", "ssl=gnutls"]);
    let applied = &tls["packages"]["curl"]["flags"]["applied"];
    assert_eq!(applied["gnutlsSupport"]["value"], true, "{applied}");
    assert_eq!(applied["opensslSupport"]["value"], false, "{applied}");
    assert_eq!(tls["packages"]["ncurses"]["upstream"], true);

    let abi = eval(&["--set", "ncurses_abi=5"]);
    assert_eq!(abi["packages"]["ncurses"]["flags"]["applied"]["abiVersion"]["value"], "5");
    assert!(abi["packages"]["ncurses"]["name"].as_str().unwrap().contains("abi5"));

    let tuned = eval(&["--target", "riscv64", "--set", "march=rv64gc_zba_zbb"]);
    let drv = tuned["packages"]["ncurses"]["drvPath"].as_str().unwrap();
    let closure = Command::new("nix-store").args(["-qR", drv]).output().unwrap();
    let gcc = String::from_utf8_lossy(&closure.stdout)
        .lines()
        .find(|l| l.contains("riscv64") && l.contains("-gcc-") && l.ends_with(".drv") && !l.contains("wrapper"))
        .map(str::to_string)
        .expect("a riscv64 gcc in the closure");
    let text = std::fs::read_to_string(&gcc).unwrap();
    assert!(text.contains("--with-arch=rv64gc_zba_zbb"), "{gcc}");
}
