//! The private binary cache (bootstrap2.md, Phases 2 and 4), end to end, on a
//! throwaway lock, key and file:// cache:
//! - `build --publish` signs and copies the outputs' whole closures (a Nix
//!   cache must hold every reference), and publishing again copies nothing;
//! - an empty store fills from the cache alone (offline), trusting only the
//!   locked key;
//! - a client with another key refuses it, and so does one fed a tampered NAR;
//! - once the output is gone locally, `enewald build` plans to fetch it, not
//!   to build it;
//! - `--check all` rebuilds the local build before signing it, and
//!   `cache-verify` rebuilds a published path and compares it with the
//!   signed NAR hash;
//! - `cache-gc` keeps the newest records per name and their closures;
//! - `cache-revoke` withdraws a path with its dependents, the revocation is
//!   signed, and the same NAR can't be published again.
//!
//! Builds a salted hello: `cargo test -- --ignored cache`.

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

struct Env {
    dir: PathBuf,
}

impl Env {
    fn cmd(&self, prog: &str) -> Command {
        let mut c = Command::new(prog);
        c.current_dir(&self.dir).env("XDG_CONFIG_HOME", self.dir.join("config"));
        c
    }
    fn cache_dir(&self) -> PathBuf {
        self.dir.join("cache")
    }
    fn public_key(&self) -> String {
        let l: Value = serde_json::from_slice(&std::fs::read(self.dir.join("enewald.lock")).unwrap()).unwrap();
        l["cache"]["publicKeys"][0].as_str().unwrap().to_string()
    }
    /// Copy `path` from the cache into a new, empty store, trusting `key` only.
    fn fetch_into_empty_store(&self, name: &str, path: &str, key: &str) -> Output {
        let root = self.dir.join(name);
        self.cmd("nix")
            .args(["--extra-experimental-features", "nix-command", "copy", "--option", "substituters", ""])
            .args(["--option", "trusted-public-keys", key])
            .arg("--from")
            .arg(format!("file://{}", self.cache_dir().display()))
            .arg("--to")
            .arg(format!("local?root={}", root.display()))
            .arg(path)
            .output()
            .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Chroot stores have read-only directories.
        let _ = Command::new("chmod").arg("-R").arg("u+w").arg(&self.dir).status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
#[ignore = "needs nix as a trusted user; builds hello"]
fn cache_publish_substitute_and_reject() {
    let salt = format!("{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
    // Chroot stores refuse symlinked parents (macOS /tmp, /var).
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("enewald-cache-test-{salt}"));
    std::fs::create_dir_all(&dir).unwrap();
    let env = Env { dir };
    let repo = env!("CARGO_MANIFEST_DIR");
    std::fs::copy(Path::new(repo).join("enewald.lock"), env.dir.join("enewald.lock")).unwrap();
    // The repo's lock may pin a cache already: start from none.
    let mut l: Value = serde_json::from_slice(&std::fs::read(env.dir.join("enewald.lock")).unwrap()).unwrap();
    l.as_object_mut().unwrap().remove("cache");
    std::fs::write(env.dir.join("enewald.lock"), l.to_string()).unwrap();
    std::fs::write(
        env.dir.join("config.lua"),
        format!(
            "return std.system {{ options = {{}}, packages = function() return {{ hello = nixpkgs.hello:overrideAttrs{{ ENEWALD_CACHE_TEST = \"{salt}\" }} }} end }}"
        ),
    )
    .unwrap();

    // No compression, so the poisoning step can edit a NAR in place.
    let url = format!("file://{}?compression=none", env.cache_dir().display());
    ok(env.cmd(BIN).args(["cache-init", ".", "--key-name", "test-cache-1", "--url", &url]).output().unwrap());
    let key = env.public_key();
    assert!(key.starts_with("test-cache-1:"), "{key}");
    let secret = env.dir.join("config/enewald/keys/test-cache-1.sec");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777, 0o600);

    // Publish the whole closure, after rebuilding the local build (hello).
    let v = json(env.cmd(BIN).args(["build", "config.lua", "--publish", "--check", "all", "--json"]).output().unwrap());
    let hello = v["packages"]["hello"]["outPath"].as_str().unwrap().to_string();
    let p = &v["published"];
    let checked = p["checked"].as_array().unwrap();
    assert_eq!(checked.len(), 1, "{p}");
    assert_eq!((&checked[0]["path"], &checked[0]["reproducible"]), (&serde_json::json!(hello), &serde_json::json!(true)), "{p}");
    let copied: Vec<&str> = p["copied"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(copied.contains(&hello.as_str()), "{p}");
    assert_eq!(copied.len() as u64, p["closure"].as_u64().unwrap(), "{p}");

    // Again: nothing new.
    let v = json(env.cmd(BIN).args(["publish", &hello, "--json"]).output().unwrap());
    assert_eq!(v["copied"], serde_json::json!([]), "{v}");
    assert_eq!(v["already"], v["closure"], "{v}");

    // The scheduled re-check: rebuild it, compare with the signed NAR hash.
    let o = ok(env.cmd(BIN).args(["cache-verify", "--path", &hello]).output().unwrap());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains(&format!("{hello}  reproduces")), "{out}");

    // A build that really differs each time is refused, and nothing of it
    // is published.
    let o = ok(Command::new("nix-build")
        .args(["--no-out-link", "-E"])
        .arg(format!(
            "derivation {{ name = \"nondet-{salt}\"; system = builtins.currentSystem; builder = \"/bin/sh\"; args = [ \"-c\" \"echo $RANDOM$RANDOM$RANDOM > $out\" ]; }}"
        ))
        .output()
        .unwrap());
    let nondet = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let o = env.cmd(BIN).args(["publish", &nondet, "--check", "all"]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not reproducible, nothing published"), "{}", String::from_utf8_lossy(&o.stderr));
    let nondet_hash = Path::new(&nondet).file_name().unwrap().to_string_lossy()[..32].to_string();
    assert!(!env.cache_dir().join(format!("{nondet_hash}.narinfo")).exists());

    // Offline round trip: no substituter but the cache, no key but ours.
    ok(env.fetch_into_empty_store("store-ok", &hello, &key));
    assert!(env.dir.join("store-ok").join(hello.trim_start_matches('/')).exists());

    // Another key: refused.
    let wrong = "other-1:9TEqmVwjZ5Mw6mHCbHNo2pLsF+Ky1o0Xw6P8l5jX1yY=";
    let o = env.fetch_into_empty_store("store-wrong-key", &hello, wrong);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("signature"), "{}", String::from_utf8_lossy(&o.stderr));

    // A tampered NAR under the right narinfo and signature: refused.
    let hash = Path::new(&hello).file_name().unwrap().to_string_lossy()[..32].to_string();
    let narinfo = std::fs::read_to_string(env.cache_dir().join(format!("{hash}.narinfo"))).unwrap();
    let nar = narinfo.lines().find_map(|l| l.strip_prefix("URL: ")).unwrap();
    let nar = env.cache_dir().join(nar);
    let mut bytes = std::fs::read(&nar).unwrap();
    let at = bytes.windows(5).position(|w| w == b"Hello").expect("hello's NAR mentions Hello");
    bytes[at] = b'J';
    std::fs::write(&nar, bytes).unwrap();
    let o = env.fetch_into_empty_store("store-poisoned", &hello, &key);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("hash mismatch"), "{}", String::from_utf8_lossy(&o.stderr));

    // The consumer side, on a fresh cache: drop hello from the local store and
    // ask enewald what it would do.
    std::fs::remove_dir_all(env.cache_dir()).ok();
    ok(env.cmd(BIN).args(["publish", &hello]).output().unwrap());
    ok(Command::new("nix-store").args(["--delete", &hello]).output().unwrap());
    let v = json(env.cmd(BIN).args(["build", "config.lua", "--dry-run", "--json"]).output().unwrap());
    assert_eq!(v["plan"]["builds"], 0, "{v}");
    assert!(v["plan"]["fetches"].as_u64().unwrap() >= 1, "{v}");
    ok(env.cmd(BIN).args(["build", "config.lua"]).output().unwrap());
    assert!(Path::new(&hello).exists());

    // Retention: two records under "other", for x then y; keeping one per
    // name drops x, keeps y and hello's closure ("manual").
    let add = |name: &str| {
        let f = env.dir.join(name);
        std::fs::write(&f, format!("{name} {salt}")).unwrap();
        let o = ok(Command::new("nix-store").arg("--add").arg(&f).output().unwrap());
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    let (x, y) = (add("x"), add("y"));
    ok(env.cmd(BIN).args(["publish", &x, "--name", "other"]).output().unwrap());
    ok(env.cmd(BIN).args(["publish", &y, "--name", "other"]).output().unwrap());
    let o = ok(env.cmd(BIN).args(["cache-gc", "--keep", "1"]).output().unwrap());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("1 dropped") && out.contains(&format!("  {x}")) && !out.contains(&format!("  {y}")), "{out}");
    let hash_of = |p: &str| Path::new(p).file_name().unwrap().to_string_lossy()[..32].to_string();
    assert!(!env.cache_dir().join(format!("{}.narinfo", hash_of(&x))).exists());
    assert!(env.cache_dir().join(format!("{}.narinfo", hash_of(&y))).exists());
    assert!(env.cache_dir().join(format!("{hash}.narinfo")).exists());

    // Revoke a dependency of hello: hello goes with it.
    let o = ok(Command::new("nix-store").args(["--query", "--references", &hello]).output().unwrap());
    let dep = String::from_utf8_lossy(&o.stdout).lines().find(|l| *l != hello).expect("hello has a dependency").to_string();
    let o = ok(env.cmd(BIN).args(["cache-revoke", &dep, "--reason", "test"]).output().unwrap());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains(&format!("  {hello}")), "{out}");
    assert!(!env.cache_dir().join(format!("{hash}.narinfo")).exists());
    // The same NAR can't come back.
    let o = env.cmd(BIN).args(["publish", &hello]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("was revoked (test)"), "{}", String::from_utf8_lossy(&o.stderr));
    // The revocation is signed by the locked key.
    let o = ok(env.cmd(BIN).args(["cache-verify", "--sample", "0"]).output().unwrap());
    assert!(String::from_utf8_lossy(&o.stdout).contains("1 signed by the locked keys, 0 not"), "{}", String::from_utf8_lossy(&o.stdout));
}
