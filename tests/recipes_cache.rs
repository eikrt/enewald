//! End-to-end tests for the nixpkgs-style native recipe collection & cache:
//! - locking a sharded `pkgs/by-name/<xx>/<name>/package.lua` tree and tarball URL
//! - fetching and verifying the locked recipe tree in an empty native store
//! - `--recipes PATH` override and tampered `narHash` rejection
//! - CppNix vs Snix (`enewald-eval`) derivation parity for the locked collection
//! - building (`enewald_source`), publishing (`--publish`), and binary-cache
//!   substitution (`enewald_bin`) of a native recipe from the locked collection
//!
//! Run with: `cargo test --test recipes_cache -- --ignored`

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_enewald");

fn ok(o: Output) -> Output {
    assert!(o.status.success(), "{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    o
}

fn json(o: Output) -> Value {
    serde_json::from_slice(&ok(o).stdout).unwrap()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let salt = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        );
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("enewald-{label}-{salt}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = Command::new("chmod").args(["-R", "u+w"]).arg(&self.0).status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hello_recipe(extra_flag: Option<&str>) -> String {
    let flags = match extra_flag {
        Some(f) => format!(r#"{{ "--disable-nls", "{f}" }}"#),
        None => r#"{ "--disable-nls" }"#.to_string(),
    };
    format!(
        r#"local version = "2.12.3"
return std.package {{
  pname = "hello",
  version = version,
  src = std.fetchurl {{
    url = "mirror://gnu/hello/hello-" .. version .. ".tar.gz",
    hash = "sha256-DV9gFUOC/uELEUocNOeF2LH0kgc64tOm97FHaHs2aqA=",
  }},
  buildSystem = "autotools",
  doCheck = true,
  configureFlags = {flags},
  meta = {{
    description = "GNU Hello",
    homepage = "https://www.gnu.org/software/hello/",
    license = "GPL-3.0-or-later",
    mainProgram = "hello",
  }},
}}
"#
    )
}

#[test]
#[ignore = "needs nix and the locked nixpkgs"]
fn recipe_collection_lock_fetch_and_verify() {
    let tmp = TempDir::new("recipes-lock");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    // Start from the repo's nixpkgs lock, without recipes or cache.
    let mut lock_json: Value = serde_json::from_slice(&std::fs::read(repo.join("enewald.lock")).unwrap()).unwrap();
    lock_json.as_object_mut().unwrap().remove("recipes");
    lock_json.as_object_mut().unwrap().remove("cache");
    std::fs::write(tmp.path().join("enewald.lock"), serde_json::to_string_pretty(&lock_json).unwrap()).unwrap();

    // Build a standalone nixpkgs-style recipe tree and a tarball of it.
    let tree = tmp.path().join("enewald-recipes");
    std::fs::create_dir_all(tree.join("pkgs/by-name/he/hello")).unwrap();
    std::fs::write(tree.join("pkgs/by-name/he/hello/package.lua"), hello_recipe(None)).unwrap();
    let tarball = tmp.path().join("enewald-recipes.tar.gz");
    ok(Command::new("tar")
        .args(["-czf"])
        .arg(&tarball)
        .args(["-C"])
        .arg(tmp.path())
        .arg("enewald-recipes")
        .output()
        .unwrap());
    let tar_url = format!("file://{}", tarball.display());

    // 1. Lock the local directory + verify tarball URL matches its NAR hash.
    ok(Command::new(BIN)
        .current_dir(tmp.path())
        .args(["lock", "--recipes"])
        .arg(&tree)
        .args(["--recipes-url", &tar_url, "--update"])
        .output()
        .unwrap());

    let locked: Value = serde_json::from_slice(&std::fs::read(tmp.path().join("enewald.lock")).unwrap()).unwrap();
    let locked_path = locked["recipes"]["path"].as_str().unwrap().to_string();
    let locked_hash = locked["recipes"]["narHash"].as_str().unwrap().to_string();
    assert_eq!(locked["recipes"]["url"].as_str().unwrap(), tar_url);
    assert!(locked_path.starts_with("/nix/store/") && locked_path.ends_with("-source"), "{locked_path}");
    assert!(locked_hash.starts_with("sha256-"), "{locked_hash}");

    // 2. Lock directly from --recipes-url alone in a second directory: must yield identical pin.
    let tmp2 = TempDir::new("recipes-url-only");
    std::fs::write(tmp2.path().join("enewald.lock"), serde_json::to_string_pretty(&lock_json).unwrap()).unwrap();
    ok(Command::new(BIN)
        .current_dir(tmp2.path())
        .args(["lock", "--recipes-url", &tar_url, "--update"])
        .output()
        .unwrap());
    let locked2: Value = serde_json::from_slice(&std::fs::read(tmp2.path().join("enewald.lock")).unwrap()).unwrap();
    assert_eq!(locked2["recipes"]["path"], locked["recipes"]["path"]);
    assert_eq!(locked2["recipes"]["narHash"], locked["recipes"]["narHash"]);

    // 3. Evaluate a config using `enewald.hello` against the locked collection.
    let cfg = tmp.path().join("config.lua");
    std::fs::write(
        &cfg,
        "return std.system { options = {}, packages = function() return { hello = enewald.hello } end }",
    )
    .unwrap();
    let ev = json(Command::new(BIN).current_dir(tmp.path()).args(["eval", "--lua-only", "--json"]).arg(&cfg).output().unwrap());
    assert_eq!(ev["spec"]["packages"]["hello"]["recipe"]["pname"], "hello");
    assert!(ev["inputs"].get("<recipes>").is_some(), "{}", ev["inputs"]);
    assert!(ev["inputs"].get("<recipes>/pkgs/by-name/he/hello/package.lua").is_some(), "{}", ev["inputs"]);

    // 4. Fetch & verify the locked recipe tree into a completely empty native store
    //    via `ENEWALD_STORE_ROOT`, proving tarball-based store caching works without Nix.
    let native_root = tmp.path().join("native-store");
    std::fs::create_dir_all(&native_root).unwrap();
    let ev_native = json(
        Command::new(BIN)
            .current_dir(tmp.path())
            .env("ENEWALD_STORE_ROOT", &native_root)
            .args(["eval", "--lua-only", "--json"])
            .arg(&cfg)
            .output()
            .unwrap(),
    );
    assert_eq!(ev_native["spec"]["packages"]["hello"], ev["spec"]["packages"]["hello"]);
    assert!(native_root.join(locked_path.trim_start_matches('/')).join("pkgs/by-name/he/hello/package.lua").is_file());

    // 5. `--recipes PATH` overrides enewald.lock.
    let override_tree = tmp.path().join("override-recipes");
    std::fs::create_dir_all(override_tree.join("pkgs/by-name/he/hello")).unwrap();
    std::fs::write(override_tree.join("pkgs/by-name/he/hello/package.lua"), hello_recipe(Some("--enable-silent-rules"))).unwrap();
    let ev_ov = json(
        Command::new(BIN)
            .current_dir(tmp.path())
            .args(["eval", "--lua-only", "--json", "--recipes"])
            .arg(&override_tree)
            .arg(&cfg)
            .output()
            .unwrap(),
    );
    assert_eq!(ev_ov["spec"]["packages"]["hello"]["recipe"]["configureFlags"], serde_json::json!(["--disable-nls", "--enable-silent-rules"]));

    // 6. Tampering with `recipes.narHash` in enewald.lock is caught on evaluation.
    let mut bad_lock = locked.clone();
    bad_lock["recipes"]["narHash"] = serde_json::json!("sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    std::fs::write(tmp.path().join("enewald.lock"), serde_json::to_string_pretty(&bad_lock).unwrap()).unwrap();
    let fail = Command::new(BIN).current_dir(tmp.path()).args(["eval", "--lua-only"]).arg(&cfg).output().unwrap();
    assert!(!fail.status.success());
    let err = String::from_utf8_lossy(&fail.stderr);
    assert!(err.contains("has NAR hash"), "{err}");
}

#[test]
#[ignore = "needs nix, enewald-eval, and the locked nixpkgs"]
fn recipe_collection_eval_parity_cppnix_and_snix() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ee = Path::new(BIN).with_file_name("enewald-eval");
    assert!(ee.exists(), "{} missing: run `cargo build -p enewald-eval` first", ee.display());

    let eval_drv = |cfg: &str, with_snix: bool| -> Value {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(repo).args(["eval", cfg, "--json", "--no-eval-cache"]);
        if with_snix {
            cmd.env("ENEWALD_EVAL", &ee);
        }
        json(cmd.output().unwrap())
    };

    let cpp_sources = eval_drv("examples/hello/sources.lua", false);
    let snix_sources = eval_drv("examples/hello/sources.lua", true);
    let cpp_native = eval_drv("examples/hello/native.lua", false);

    // Locked `pkgs/by-name/he/hello/package.lua` gives the exact same `.drv` on CppNix and Snix,
    // and matches `examples/hello/native.lua`.
    assert_eq!(cpp_sources["packages"]["hello"]["drvPath"], snix_sources["packages"]["hello"]["drvPath"]);
    assert_eq!(cpp_sources["packages"]["hello_bin"]["drvPath"], snix_sources["packages"]["hello_bin"]["drvPath"]);
    assert_eq!(cpp_sources["packages"]["hello"]["drvPath"], cpp_native["packages"]["hello"]["drvPath"]);
}

#[test]
#[ignore = "needs nix as a trusted user; builds native hello recipe"]
fn recipe_collection_build_publish_and_substitute_enewald_bin() {
    let tmp = TempDir::new("recipes-bin-cache");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));

    // Copy nixpkgs pin, drop repo's cache & recipes.
    let mut lock_json: Value = serde_json::from_slice(&std::fs::read(repo.join("enewald.lock")).unwrap()).unwrap();
    lock_json.as_object_mut().unwrap().remove("recipes");
    lock_json.as_object_mut().unwrap().remove("cache");
    std::fs::write(tmp.path().join("enewald.lock"), serde_json::to_string_pretty(&lock_json).unwrap()).unwrap();

    // Create a salted native recipe in nixpkgs-style pkgs/by-name layout so its output is unique.
    let salt = format!("{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
    let tree = tmp.path().join("recipes-repo");
    std::fs::create_dir_all(tree.join("pkgs/by-name/he/hello")).unwrap();
    std::fs::write(
        tree.join("pkgs/by-name/he/hello/package.lua"),
        format!(
            "{}:overrideAttrs {{ ENEWALD_RECIPE_CACHE_TEST = \"{salt}\" }}\n",
            hello_recipe(None).trim_end()
        ),
    )
    .unwrap();

    // Lock the recipe tree and initialize a throwaway file:// binary cache.
    let run = |args: &[&str]| {
        Command::new(BIN)
            .current_dir(tmp.path())
            .env("XDG_CONFIG_HOME", tmp.path().join("xdg-config"))
            .args(args)
            .output()
            .unwrap()
    };
    ok(run(&["lock", "--recipes", tree.to_str().unwrap(), "--update"]));
    let cache_url = format!("file://{}?compression=none", tmp.path().join("cache").display());
    ok(run(&["cache-init", ".", "--key-name", "recipes-test-1", "--url", &cache_url]));

    let cfg_bin = tmp.path().join("bin.lua");
    std::fs::write(
        &cfg_bin,
        "return std.system { options = {}, packages = function() return { hello = enewald_bin.hello } end }",
    )
    .unwrap();
    let cfg_src = tmp.path().join("src.lua");
    std::fs::write(
        &cfg_src,
        "return std.system { options = {}, packages = function() return { hello = enewald_source.hello } end }",
    )
    .unwrap();

    // 1. Before publishing, `enewald_bin.hello` refuses to build.
    let refused = run(&["build", cfg_bin.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("binary-only package is not on any trusted binary cache"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // 2. Build locally with `enewald_source.hello` and publish to the binary cache.
    let built = json(run(&["build", cfg_src.to_str().unwrap(), "--publish", "--check", "none", "--json"]));
    let hello_out = built["packages"]["hello"]["outPath"].as_str().unwrap().to_string();
    assert!(Path::new(&hello_out).join("bin/hello").is_file());

    // 3. Delete the built output locally, then build `enewald_bin.hello`:
    //    must substitute from the binary cache without rebuilding.
    ok(Command::new("nix-store").args(["--delete", &hello_out]).output().unwrap());
    assert!(!Path::new(&hello_out).exists());

    let sub = json(run(&["build", cfg_bin.to_str().unwrap(), "--json"]));
    assert_eq!(sub["packages"]["hello"]["outPath"].as_str().unwrap(), hello_out);
    let policies = sub["policies"].as_array().unwrap();
    assert!(policies.iter().any(|p| p.as_str().unwrap_or("").contains("substituted (binary)")), "{sub}");

    // 4. Run the substituted native recipe binary!
    let greeting = ok(Command::new(Path::new(&hello_out).join("bin/hello")).output().unwrap());
    assert_eq!(String::from_utf8_lossy(&greeting.stdout).trim(), "Hello, world!");
}
