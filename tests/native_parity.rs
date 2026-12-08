//! enewald-eval (Snix plus our store glue, no Nix installation) against CppNix
//! as the oracle (self-hosting.md, Phase 0): the same configs give the same
//! derivations, and the store objects enewald-eval writes are byte-identical
//! to Nix's, with the same NAR hashes, CA and references.
//! `cargo build --release -p enewald-eval` first (the test looks for it next to
//! the enewald binary); then `cargo test -- --ignored native_parity`.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn enewald_eval() -> PathBuf {
    let p = Path::new(env!("CARGO_BIN_EXE_enewald")).with_file_name("enewald-eval");
    assert!(p.exists(), "{} missing: run `cargo build -p enewald-eval` (same profile) first", p.display());
    p
}

fn drvs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if s.ends_with(".drv") => {
            out.insert(s.clone());
        }
        Value::Array(a) => a.iter().for_each(|x| drvs(x, out)),
        Value::Object(o) => o.values().for_each(|x| drvs(x, out)),
        _ => {}
    }
}

/// The derivations `enewald eval <args> --json` names, with CppNix (`None`)
/// or enewald-eval.
fn eval(args: &[&str], with: Option<(&Path, Option<&Path>)>) -> BTreeSet<String> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_enewald"));
    cmd.arg("eval").args(args).args(["--json", "--no-eval-cache"]).current_dir(env!("CARGO_MANIFEST_DIR"));
    if let Some((bin, root)) = with {
        cmd.env("ENEWALD_EVAL", bin);
        if let Some(r) = root {
            cmd.env("ENEWALD_STORE_ROOT", r);
        }
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "eval {args:?} ({with:?}): {}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut s = BTreeSet::new();
    drvs(&v, &mut s);
    assert!(!s.is_empty(), "eval {args:?}: no derivations");
    s
}

#[test]
#[ignore = "needs nix (the oracle) and the locked nixpkgs"]
fn native_parity_same_derivations() {
    let ee = enewald_eval();
    let cases: &[&[&str]] = &[
        &["enewald.lua"],
        &["enewald.lua", "--system", "aarch64-linux"],
        &["builder.lua"],
        &["examples/hello/config.lua"],
        &["examples/hello/native.lua"],
        &["examples/hello/sources.lua"],
        &["examples/recipes/config.lua"],
        &["examples/recipes/config.lua", "--system", "aarch64-linux", "--target", "aarch64-freebsd"],
        &["examples/base/config.lua", "--target", "s390x"],
        &["examples/base-flags/config.lua"],
        &["examples/use-flags/config.lua"],
        &["examples/non-bool-flags/config.lua", "--set", "ssl=gnutls", "--set", "march=armv8.2-a"],
        &["examples/zlib-cutoff/config.lua", "--set", "zlib_patch=breaking"],
        &["examples/openssl-cutoff/config.lua", "--set", "openssl_patch=version-move", "--set", "openssl_rename=true"],
        &["examples/freebsd-iso/config.lua", "--set", "jails=true", "--set", "vnet_jail=true", "--set", "linux=true"],
        &["examples/freebsd-iso/jellyfin.lua"],
    ];
    for args in cases {
        assert_eq!(eval(args, Some((&ee, None))), eval(args, None), "{args:?}");
    }
}

/// `sha256-<base64>` (Nix's JSON) as `sha256:<nixbase32>` (our records).
fn sri_to_nix32(h: &str) -> String {
    const A: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    let Some(b64) = h.strip_prefix("sha256-") else { return h.to_string() };
    let b = base64_decode(b64);
    let n = b.len();
    let len = (n * 8 - 1) / 5 + 1;
    let mut s = String::from("sha256:");
    for i in (0..len).rev() {
        let bit = i * 5;
        let (j, k) = (bit / 8, bit % 8);
        let c = (b[j] as u16 >> k) | if j + 1 < n { (b[j + 1] as u16) << (8 - k) } else { 0 };
        s.push(A[(c & 0x1f) as usize] as char);
    }
    s
}

fn base64_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=').map(val).collect();
    let mut out = Vec::new();
    for ch in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, &v) in ch.iter().enumerate() {
            acc |= (v as u32) << (18 - 6 * i);
        }
        out.extend_from_slice(&acc.to_be_bytes()[1..ch.len()]);
    }
    out
}

#[test]
#[ignore = "needs nix (the oracle) and the locked nixpkgs"]
fn native_parity_store_objects() {
    let ee = enewald_eval();
    let root = std::env::temp_dir().join(format!("enewald-parity-{}", std::process::id()));
    let args = ["enewald.lua", "--system", "aarch64-linux"];
    let ours = eval(&args, Some((&ee, Some(&root))));
    assert_eq!(ours, eval(&args, None));

    let db = root.join("nix/var/enewald/db");
    let recs: Vec<Value> = std::fs::read_dir(&db)
        .unwrap()
        .map(|e| serde_json::from_slice(&std::fs::read(e.unwrap().path()).unwrap()).unwrap())
        .collect();
    assert!(recs.len() > 1000, "only {} records", recs.len());
    let paths: Vec<&str> = recs.iter().map(|r| r["path"].as_str().unwrap()).collect();
    let out = Command::new("nix").args(["path-info", "--json", "--json-format", "1"]).args(&paths).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    for r in &recs {
        let p = r["path"].as_str().unwrap();
        let i = &info[p];
        assert_eq!(r["narHash"].as_str().unwrap(), sri_to_nix32(i["narHash"].as_str().unwrap()), "{p}");
        assert_eq!(r["narSize"], i["narSize"], "{p}");
        assert_eq!(r["ca"], i["ca"], "{p}");
        let mut a: Vec<&str> = r["references"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        let mut b: Vec<&str> = i["references"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "{p}");
    }
    let _ = Command::new("chmod").args(["-R", "u+w"]).arg(&root).status();
    let _ = std::fs::remove_dir_all(&root);
}
