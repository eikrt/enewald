//! enewald-eval: evaluate a Nix file without a Nix installation.
//!
//!   enewald-eval FILE [--argstr NAME VALUE]... [--store-root DIR] [-I NAME=PATH]...
//!
//! Evaluates `import FILE { NAME = "VALUE"; ... }` strictly and prints it as
//! JSON (like `nix-instantiate --eval --strict --json`). With `--store-root`,
//! the derivations and imported files it creates are written to that store
//! (`/` for the real one); without, their paths are only computed.

mod builtins;
mod io;
mod store;

use std::path::PathBuf;
use std::rc::Rc;

/// A Nix string literal for `s`: inside "...", only `\`, `"` and `$` need escaping.
fn nix_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn usage() -> ! {
    eprintln!("usage: enewald-eval FILE [--argstr NAME VALUE]... [--store-root DIR] [-I NAME=PATH]...");
    std::process::exit(2);
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut file: Option<String> = None;
    let mut argstrs: Vec<(String, String)> = Vec::new();
    let mut root: Option<PathBuf> = None;
    let mut read_roots = Vec::new();
    let mut nix_path = vec![format!("nix={}", io::COREPKGS)];
    while let Some(a) = args.next() {
        match a.as_str() {
            "--argstr" => {
                let (Some(n), Some(v)) = (args.next(), args.next()) else { usage() };
                argstrs.push((n, v));
            }
            "--argstr-file" => {
                let (Some(n), Some(path)) = (args.next(), args.next()) else { usage() };
                let value = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                    eprintln!("enewald-eval: {path}: {e}");
                    std::process::exit(1);
                });
                argstrs.push((n, value));
            }
            "--store-root" => root = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--read-root" => read_roots.push(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "-I" => nix_path.push(args.next().unwrap_or_else(|| usage())),
            "-h" | "--help" => usage(),
            _ if file.is_none() && !a.starts_with('-') => file = Some(a),
            _ => usage(),
        }
    }
    let Some(file) = file else { usage() };
    let file = std::fs::canonicalize(&file).unwrap_or_else(|e| {
        eprintln!("enewald-eval: {file}: {e}");
        std::process::exit(1)
    });
    let fields: String = argstrs.iter().map(|(n, v)| format!("{} = {}; ", nix_string(n), nix_string(v))).collect();
    let code = format!("builtins.toJSON (import {} {{ {fields}}})", nix_string(&file.to_string_lossy()));

    let mut store = store::Store::new(root);
    let restricted = !read_roots.is_empty();
    if restricted {
        let Some(root) = &store.root else { usage() };
        read_roots.push(root.join("nix/store"));
        read_roots.push(PathBuf::from(&file));
        let resolved = read_roots.into_iter().map(|p| p.canonicalize()).collect::<std::io::Result<Vec<_>>>()
            .unwrap_or_else(|e| { eprintln!("enewald-eval: setting strict read roots: {e}"); std::process::exit(1) });
        store.restrict_reads(resolved);
    }
    let mut io_builtins = snix_eval::builtins::impure_builtins();
    if store.restricted() {
        io_builtins.retain(|(name, _)| *name != "currentTime");
    }
    let store = Rc::new(store);
    let eval = snix_eval::Evaluation::builder(Box::new(io::Io { store: store.clone() }) as Box<dyn snix_eval::EvalIO>)
        .enable_import()
        .mode(snix_eval::EvalMode::Strict)
        .add_builtins(io_builtins)
        .add_builtins(builtins::all(store.clone()))
        .nix_path(Some(nix_path.join(":")))
        .build();
    let result = eval.evaluate(&code, None);
    if !result.errors.is_empty() {
        for e in &result.errors {
            if restricted { eprintln!("{e}"); } else { eprint!("{}", e.fancy_format_str()); }
        }
        std::process::exit(1);
    }
    match result.value {
        Some(snix_eval::Value::String(s)) => {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(s.as_bytes());
            let _ = out.write_all(b"\n");
        }
        other => {
            eprintln!("enewald-eval: unexpected result {other:?}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_evaluation_reads_only_captured_inputs() {
        use snix_eval::EvalIO;
        let dir = std::env::temp_dir().join(format!("enewald-eval-restricted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let captured = dir.join("config");
        std::fs::create_dir_all(&captured).unwrap();
        let outside = dir.join("outside");
        std::fs::write(&outside, "outside").unwrap();
        std::fs::write(captured.join("input"), "captured").unwrap();
        std::os::unix::fs::symlink(&outside, captured.join("escape")).unwrap();
        let mut store = store::Store::new(Some(dir.clone()));
        store.restrict_reads(vec![captured.canonicalize().unwrap()]);
        let io = io::Io { store: Rc::new(store) };
        assert!(io.open(&captured.join("input").canonicalize().unwrap()).is_ok());
        assert!(io.open(&outside).is_err());
        assert!(io.open(&captured.canonicalize().unwrap().join("escape")).is_err());
        assert!(io.get_env(std::ffi::OsStr::new("PATH")).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn eval_json(expr: &str) -> Result<serde_json::Value, String> {
        let store = Rc::new(store::Store::new(None));
        let eval = snix_eval::Evaluation::builder(Box::new(io::Io { store: store.clone() }) as Box<dyn snix_eval::EvalIO>)
            .enable_import()
            .mode(snix_eval::EvalMode::Strict)
            .add_builtins(snix_eval::builtins::impure_builtins())
            .add_builtins(builtins::all(store))
            .nix_path(Some(format!("nix={}", io::COREPKGS)))
            .build();
        let result = eval.evaluate(format!("builtins.toJSON ({expr})"), None);
        if !result.errors.is_empty() {
            return Err(result.errors.iter().map(|e| e.fancy_format_str()).collect());
        }
        let Some(snix_eval::Value::String(s)) = result.value else {
            return Err(format!("unexpected result: {:?}", result.value));
        };
        serde_json::from_slice(s.as_bytes()).map_err(|e| e.to_string())
    }

    #[test]
    fn derivation_is_lazy_on_non_path_attrs() {
        let v = eval_json(
            r#"
            let d = derivation {
              name = throw "must not force name";
              builder = throw "must not force builder";
              system = "x86_64-linux";
              meta = { ok = true; };
            };
            in {
              inherit (d) type outputName meta;
              same = d.out.type == "derivation";
              allLen = builtins.length d.all;
              strictFails = !(builtins.tryEval d.outPath).success;
              drvFails = !(builtins.tryEval d.drvPath).success;
            }
            "#,
        )
        .unwrap();
        assert_eq!(v["type"], "derivation");
        assert_eq!(v["outputName"], "out");
        assert_eq!(v["meta"]["ok"], true);
        assert_eq!(v["same"], true);
        assert_eq!(v["allLen"], 1);
        assert_eq!(v["strictFails"], true);
        assert_eq!(v["drvFails"], true);
    }

    #[test]
    fn derivation_multi_output_and_deep_seq() {
        let v = eval_json(
            r#"
            let d = derivation {
              name = "multi";
              builder = "/bin/sh";
              system = "x86_64-linux";
              outputs = [ "out" "dev" "doc" ];
            };
            in builtins.deepSeq d {
              outName = d.outputName;
              devName = d.dev.outputName;
              docName = d.doc.outputName;
              selfCycle = d.out.dev.doc.out.outputName;
              sameDrv = d.drvPath == d.dev.drvPath && d.drvPath == d.doc.drvPath;
              diffOut = d.outPath != d.dev.outPath && d.dev.outPath != d.doc.outPath;
              allNames = map (x: x.outputName) d.all;
              hasDrvAttrs = d.drvAttrs.name == "multi";
            }
            "#,
        )
        .unwrap();
        assert_eq!(v["outName"], "out");
        assert_eq!(v["devName"], "dev");
        assert_eq!(v["docName"], "doc");
        assert_eq!(v["selfCycle"], "out");
        assert_eq!(v["sameDrv"], true);
        assert_eq!(v["diffOut"], true);
        assert_eq!(v["allNames"], serde_json::json!(["out", "dev", "doc"]));
        assert_eq!(v["hasDrvAttrs"], true);
    }

    #[test]
    fn corepkgs_fetchurl_sri_and_legacy_hashes() {
        let v = eval_json(
            r#"
            let
              f = import <nix/fetchurl.nix>;
              a = f {
                url = "https://example.org/files/foo-1.0.tar.gz";
                sha256 = "0000000000000000000000000000000000000000000000000000";
              };
              b = f {
                url = "https://example.org/files/bar.bin";
                hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
                executable = true;
              };
              c = f {
                url = "https://example.org/files/baz.tar";
                sha512 = "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
                unpack = true;
                name = "custom-baz";
              };
            in {
              aName = a.name;
              aMode = a.outputHashMode;
              aAlgo = a.outputHashAlgo;
              aSystem = a.system;
              aBuilder = a.builder;
              aUrls = a.urls;
              aOut = a.outPath;
              bName = b.name;
              bMode = b.outputHashMode;
              bAlgo = b.outputHashAlgo;
              bOut = b.outPath;
              cName = c.name;
              cMode = c.outputHashMode;
              cAlgo = c.outputHashAlgo;
              cOut = c.outPath;
            }
            "#,
        )
        .unwrap();
        assert_eq!(v["aName"], "foo-1.0.tar.gz");
        assert_eq!(v["aMode"], "flat");
        assert_eq!(v["aAlgo"], "sha256");
        assert_eq!(v["aSystem"], "builtin");
        assert_eq!(v["aBuilder"], "builtin:fetchurl");
        assert_eq!(v["aUrls"], serde_json::json!(["https://example.org/files/foo-1.0.tar.gz"]));
        assert!(v["aOut"].as_str().unwrap().starts_with("/nix/store/"));
        assert_eq!(v["bName"], "bar.bin");
        assert_eq!(v["bMode"], "recursive");
        assert_eq!(v["bAlgo"], "");
        assert!(v["bOut"].as_str().unwrap().starts_with("/nix/store/"));
        assert_eq!(v["cName"], "custom-baz");
        assert_eq!(v["cMode"], "recursive");
        assert_eq!(v["cAlgo"], "sha512");
        assert!(v["cOut"].as_str().unwrap().starts_with("/nix/store/"));
    }

    #[test]
    fn corepkgs_fetchurl_rejects_unknown_arg() {
        let err = eval_json(r#"(import <nix/fetchurl.nix>) { url = "https://example.org/a"; bogus = 1; }"#);
        assert!(err.is_err());
    }
}
