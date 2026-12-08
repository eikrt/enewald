//! `enewald.lock`: the pins that decide store paths (bootstrap2.md, Phase 0).
//!
//! Today it pins nixpkgs: its source as a store path, identified by its NAR
//! hash, plus a URL that refetches exactly that tree on a machine that doesn't
//! have it. The store path is a function of (name "source", NAR hash), so the
//! same lock gives the same nixpkgs, and so the same `.drv` paths, on every
//! host, whatever its NIX_PATH or channels say.

use anyhow::{Context, Result, bail};
use serde_json::{Value as Json, json};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const FILE: &str = "enewald.lock";
const VERSION: u64 = 1;

#[derive(Clone, Debug, PartialEq)]
pub struct SourcePin {
    /// `/nix/store/<hash>-source`
    pub path: String,
    /// SRI, `sha256-<base64>`: the NAR hash of `path`.
    pub nar_hash: String,
    /// Git revision, when known.
    pub rev: Option<String>,
    /// A tarball whose unpacked tree has `nar_hash` (checked when locking).
    pub url: Option<String>,
}

pub type NixpkgsPin = SourcePin;

/// Our own binary cache (private): where it is, and the public keys whose
/// signatures make its paths trusted. More than one key during a rotation.
#[derive(Clone, Debug, PartialEq)]
pub struct CachePin {
    /// A Nix store URL: `file:///...`, `ssh-ng://host`, `https://...`.
    pub url: String,
    /// `name:base64`, as `nix key convert-secret-to-public` prints them.
    pub public_keys: Vec<String>,
    /// Who signs: an enewald builder holding the key (`src/builder.rs`), or,
    /// when absent, a secret key on this machine (`src/cache.rs`).
    pub signer: Option<SignerPin>,
}

/// The secret key lives on a builder VM and never leaves it.
#[derive(Clone, Debug, PartialEq)]
pub struct SignerPin {
    /// the builder's name (its `builder.json`)
    pub builder: String,
    /// the key's name, e.g. `enewald-cache-2`
    pub key: String,
}

/// A recorded enewald seed for one system (self-hosting.md, Phase 5): the
/// static enewald a machine without Nix starts from. It is substituted from
/// the lock's cache, and checked against `nar_hash`.
#[derive(Clone, Debug, PartialEq)]
pub struct SeedPin {
    /// Store output providing the pinned artifact.
    pub path: String,
    /// `sha256:<nix32>`, as the native store records it.
    pub nar_hash: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Lock {
    pub nixpkgs: Option<SourcePin>,
    pub recipes: Option<SourcePin>,
    pub cache: Option<CachePin>,
    /// Enewald seeds keyed by system and other bootstrap artifacts keyed by name.
    pub seeds: std::collections::BTreeMap<String, SeedPin>,
}

fn source_pin_to_json(n: &SourcePin) -> Json {
    let mut j = json!({ "narHash": n.nar_hash, "path": n.path });
    if let Some(r) = &n.rev {
        j["rev"] = json!(r);
    }
    if let Some(u) = &n.url {
        j["url"] = json!(u);
    }
    j
}

fn parse_source_pin(n: &Json, what: &str, file: &Path) -> Result<SourcePin> {
    let field = |k: &str| n[k].as_str().map(str::to_string);
    let (Some(path), Some(nar_hash)) = (field("path"), field("narHash")) else {
        bail!("{}: `{what}` needs `path` and `narHash`", file.display());
    };
    if !is_store_root(Path::new(&path)) {
        bail!("{}: {what}.path is not a store path: {path}", file.display());
    }
    if !nar_hash.starts_with("sha256-") {
        bail!("{}: {what}.narHash must be an SRI sha256 hash (sha256-...): {nar_hash}", file.display());
    }
    Ok(SourcePin { path, nar_hash, rev: field("rev"), url: field("url") })
}

impl Lock {
    pub fn to_json(&self) -> Json {
        let mut v = json!({ "version": VERSION });
        if let Some(n) = &self.nixpkgs {
            v["nixpkgs"] = source_pin_to_json(n);
        }
        if let Some(r) = &self.recipes {
            v["recipes"] = source_pin_to_json(r);
        }
        if !self.seeds.is_empty() {
            v["seeds"] = self.seeds.iter().map(|(k, s)| (k.clone(), json!({ "path": s.path, "narHash": s.nar_hash }))).collect();
        }
        if let Some(c) = &self.cache {
            v["cache"] = json!({ "url": c.url, "publicKeys": c.public_keys });
            if let Some(s) = &c.signer {
                v["cache"]["signer"] = json!({ "builder": s.builder, "key": s.key });
            }
        }
        v
    }

    pub fn parse(text: &str, file: &Path) -> Result<Lock> {
        let v: Json = serde_json::from_str(text).with_context(|| format!("{}: not valid JSON", file.display()))?;
        if v["version"] != json!(VERSION) {
            bail!("{}: unsupported lock version {} (expected {VERSION})", file.display(), v["version"]);
        }
        let nixpkgs = match &v["nixpkgs"] {
            Json::Null => None,
            n => Some(parse_source_pin(n, "nixpkgs", file)?),
        };
        let recipes = match &v["recipes"] {
            Json::Null => None,
            r => Some(parse_source_pin(r, "recipes", file)?),
        };
        let cache = match &v["cache"] {
            Json::Null => None,
            c => {
                let url = c["url"].as_str().with_context(|| format!("{}: cache.url missing", file.display()))?.to_string();
                let keys: Vec<String> = c["publicKeys"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|k| k.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                if keys.is_empty() || keys.iter().any(|k| k.split_once(':').is_none_or(|(n, b)| n.is_empty() || b.is_empty())) {
                    bail!("{}: cache.publicKeys must be a non-empty list of `name:base64` keys", file.display());
                }
                let signer = match &c["signer"] {
                    Json::Null => None,
                    s => {
                        let (Some(builder), Some(key)) = (s["builder"].as_str(), s["key"].as_str()) else {
                            bail!("{}: cache.signer needs `builder` and `key`", file.display());
                        };
                        if !keys.iter().any(|k| k.starts_with(&format!("{key}:"))) {
                            bail!("{}: cache.signer.key {key} is not among cache.publicKeys", file.display());
                        }
                        Some(SignerPin { builder: builder.into(), key: key.into() })
                    }
                };
                Some(CachePin { url, public_keys: keys, signer })
            }
        };
        let mut seeds = std::collections::BTreeMap::new();
        for (sys, sv) in v["seeds"].as_object().into_iter().flatten() {
            let (Some(path), Some(nar_hash)) = (sv["path"].as_str(), sv["narHash"].as_str()) else {
                bail!("{}: seeds.{sys} needs `path` and `narHash`", file.display());
            };
            if !is_store_root(Path::new(path)) {
                bail!("{}: seeds.{sys}.path is not a store path: {path}", file.display());
            }
            seeds.insert(sys.clone(), SeedPin { path: path.into(), nar_hash: nar_hash.into() });
        }
        Ok(Lock { nixpkgs, recipes, cache, seeds })
    }

    pub fn read(file: &Path) -> Result<Lock> {
        let text = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        Lock::parse(&text, file)
    }

    pub fn write(&self, file: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.to_json())? + "\n";
        std::fs::write(file, text).with_context(|| format!("writing {}", file.display()))
    }
}

fn is_store_root(p: &Path) -> bool {
    p.starts_with("/nix/store/") && p.components().count() == 4
}

static PINNED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Record the nixpkgs this process evaluates against (first call wins).
pub fn set_pinned(p: PathBuf) {
    let _ = PINNED.set(p);
}

/// The nixpkgs this process evaluates against, once resolved.
pub fn pinned() -> Option<&'static Path> {
    PINNED.get().map(PathBuf::as_path)
}

static CACHE: std::sync::OnceLock<CachePin> = std::sync::OnceLock::new();

/// Record the lock's cache: every Nix command this process runs (through
/// [`nix`]) then substitutes from it, trusting only its locked keys.
pub fn set_cache(c: CachePin) {
    let _ = CACHE.set(c);
}

pub fn cache() -> Option<&'static CachePin> {
    CACHE.get()
}

/// A Nix command that also substitutes from the locked cache (if any) and
/// builds on enewald's running builders (if any; `src/builder.rs`), added
/// through NIX_CONFIG so it applies to every Nix tool alike. Clients must be
/// trusted users for the daemon to accept extra substituters, keys and
/// builders.
pub fn nix(program: &str) -> Command {
    let mut cmd = Command::new(program);
    let mut extra = String::new();
    if let Some(c) = cache() {
        extra.push_str(&format!("extra-substituters = {}\nextra-trusted-public-keys = {}\n", c.url, c.public_keys.join(" ")));
    }
    if let Some(m) = crate::builder::machines() {
        extra.push_str(&format!("builders = {m}\nbuilders-use-substitutes = true\n"));
    }
    if !extra.is_empty() {
        let mut conf = std::env::var("NIX_CONFIG").unwrap_or_default();
        if !conf.is_empty() {
            conf.push('\n');
        }
        conf.push_str(&extra);
        cmd.env("NIX_CONFIG", conf);
    }
    cmd
}

/// The nearest `enewald.lock` in `start` or one of its parents.
pub fn find(start: &Path) -> Option<PathBuf> {
    let start = start.canonicalize().ok()?;
    let mut dir = if start.is_dir() { Some(start.as_path()) } else { start.parent() };
    while let Some(d) = dir {
        let f = d.join(FILE);
        if f.is_file() {
            return Some(f);
        }
        dir = d.parent();
    }
    None
}

/// The locked nixpkgs as a store path that exists and has the locked NAR hash.
/// Fetches it from the lock's URL when the store doesn't have it (first use on
/// this machine, or after a GC).
pub fn realise_nixpkgs(lock: &Lock, file: &Path) -> Result<PathBuf> {
    let pin = lock.nixpkgs.as_ref().with_context(|| format!("{} has no nixpkgs pin", file.display()))?;
    realise_source(pin, "nixpkgs", file)
}

/// The locked native recipe collection as a store path that exists and has the
/// locked NAR hash. Fetches it from `pin.url` (or substitutes from the lock's
/// cache when no URL is set) if the store doesn't have it yet.
pub fn realise_recipes(pin: &SourcePin, file: &Path) -> Result<PathBuf> {
    realise_source(pin, "recipes", file)
}

/// Whether `dir` looks like a nixpkgs-style native recipe collection
/// (`pkgs/by-name/` at the repo root, or `by-name/` directly).
pub fn is_recipe_collection(dir: &Path) -> bool {
    dir.join("pkgs/by-name").is_dir() || dir.join("by-name").is_dir()
}

fn realise_source(n: &SourcePin, what: &str, file: &Path) -> Result<PathBuf> {
    if let Some(store) = crate::native::active() {
        return realise_source_native(&store, n, what, file);
    }
    if !Path::new(&n.path).exists() {
        if let Some(url) = &n.url {
            let got = fetch_tarball(url, &n.nar_hash)
                .with_context(|| format!("{}: fetching {what} from {url}", file.display()))?;
            if got != n.path {
                bail!("{}: {url} unpacked to {got}, but the lock says {}", file.display(), n.path);
            }
        } else if cache().is_some() && crate::store::realise([n.path.as_str()]).is_ok() && Path::new(&n.path).exists() {
            // Substituted from the lock's binary cache.
        } else {
            bail!(
                "{}: {what} {} is not in the store and the lock has no `url` to fetch it from",
                file.display(),
                n.path
            );
        }
    }
    let actual = nar_hash(Path::new(&n.path))?;
    if actual != n.nar_hash {
        bail!(
            "{}: {what} at {} has NAR hash {actual}, the lock says {}",
            file.display(),
            n.path,
            n.nar_hash
        );
    }
    Ok(PathBuf::from(&n.path))
}

/// The same without Nix: our own store, fetching and unpacking the tarball
/// natively (or substituting from the lock's cache). Returns where the tree
/// really is (under the store's root).
fn realise_source_native(store: &crate::native::Store, n: &SourcePin, what: &str, file: &Path) -> Result<PathBuf> {
    if !store.is_valid(&n.path) {
        if let Some(url) = &n.url {
            eprintln!("fetching {what} from {url} ...");
            let got = match crate::native::daemon::Client::for_store(store) {
                Some(mut c) => c
                    .call(json!({ "op": "fetch-tarball", "url": url, "name": "source" }), None)?
                    .as_str()
                    .context("fetch-tarball: no path")?
                    .to_string(),
                None => store
                    .fetch_tarball(url, "source")
                    .with_context(|| format!("{}: fetching {what} from {url}", file.display()))?,
            };
            if got != n.path {
                bail!("{}: {url} unpacked to {got}, but the lock says {}", file.display(), n.path);
            }
        } else if cache().is_some()
            && crate::native::substitute::Substituter::from_lock().substitute(store, &n.path).is_ok()
            && store.is_valid(&n.path)
        {
            // Substituted from the lock's binary cache.
        } else {
            bail!(
                "{}: {what} {} is not in the store and the lock has no `url` to fetch it from",
                file.display(),
                n.path
            );
        }
    }
    let rec = store.record(&n.path)?.with_context(|| format!("{} is not valid", n.path))?;
    let want = crate::native::substitute::normalize_hash(&n.nar_hash)?;
    if rec.nar_hash != want {
        bail!(
            "{}: {what} at {} has NAR hash {}, the lock says {}",
            file.display(),
            n.path,
            rec.nar_hash,
            n.nar_hash
        );
    }
    Ok(store.real(&n.path))
}

/// Lock a native recipe collection (a nixpkgs-style tree containing
/// `pkgs/by-name/` or `by-name/`): either a local directory (copied into the
/// store as `source`, `.git` excluded, with optional tarball `url` verified to
/// unpack identically) or a tarball `url` directly.
pub fn lock_recipes(explicit: Option<&Path>, url: Option<String>) -> Result<SourcePin> {
    match (explicit, url) {
        (Some(p), url) => {
            let p = p.canonicalize().with_context(|| format!("recipes path {}", p.display()))?;
            if !is_recipe_collection(&p) {
                bail!(
                    "{}: not a recipe collection (expected `pkgs/by-name/` or `by-name/` directory)",
                    p.display()
                );
            }
            let (path, rev) = if is_store_root(&p) {
                (p.to_string_lossy().into_owned(), git_rev(&p))
            } else {
                let path = add_source_any(&p)?;
                (path, git_rev(&p))
            };
            let nar = nar_hash_any(&path)?;
            let rev = rev.or_else(|| {
                std::fs::read_to_string(crate::native::real_path(&path).join(".git-revision"))
                    .ok()
                    .map(|s| s.trim().to_string())
            });
            if let Some(u) = &url {
                let h = prefetch_unpacked_any(u)?;
                if h != nar {
                    bail!("{u} unpacks to {h}, not {nar} (from {})", p.display());
                }
            }
            Ok(SourcePin { path, nar_hash: nar, rev, url })
        }
        (None, Some(u)) => {
            let (path, nar) = if let Some(store) = crate::native::active() {
                let path = store.fetch_tarball(&u, "source").with_context(|| format!("fetching recipes from {u}"))?;
                let nar = nar_hash_any(&path)?;
                (path, nar)
            } else {
                let nar = prefetch_unpacked(&u).with_context(|| format!("fetching recipes from {u}"))?;
                let path = fetch_tarball(&u, &nar).with_context(|| format!("fetching recipes from {u}"))?;
                (path, nar)
            };
            let real = crate::native::real_path(&path);
            if !is_recipe_collection(&real) {
                bail!("{u} unpacked to {path}, which has no `pkgs/by-name/` or `by-name/` directory");
            }
            Ok(SourcePin { path, nar_hash: nar, rev: None, url: Some(u) })
        }
        (None, None) => bail!("pass --recipes PATH or --recipes-url URL to lock a recipe collection"),
    }
}

fn add_source_any(dir: &Path) -> Result<String> {
    if let Some(store) = crate::native::active() {
        return store.add_tree(dir, "source").with_context(|| format!("copying {} into the native store", dir.display()));
    }
    add_source(dir)
}

fn nar_hash_any(path: &str) -> Result<String> {
    if let Some(store) = crate::native::active() {
        let rec = store.record(path)?.with_context(|| format!("{path} is not valid"))?;
        let b32 = rec.nar_hash.strip_prefix("sha256:").with_context(|| format!("unexpected hash {}", rec.nar_hash))?;
        return Ok(format!("sha256-{}", base64(&nix32_decode(b32, 32)?)));
    }
    nar_hash(Path::new(path))
}

fn prefetch_unpacked_any(url: &str) -> Result<String> {
    if let Some(store) = crate::native::active() {
        let path = store.fetch_tarball(url, "source")?;
        return nar_hash_any(&path);
    }
    prefetch_unpacked(url)
}

/// Lock a nixpkgs: an explicit source tree (copied into the store, `.git`
/// left out), or else the flake registry's `nixpkgs` (what `<nixpkgs>` means
/// on this machine). A URL is recorded only after it has been checked to give
/// the same tree.
pub fn lock_nixpkgs(explicit: Option<&Path>, url: Option<String>) -> Result<NixpkgsPin> {
    let (path, mut rev) = match explicit {
        Some(p) => {
            let p = p.canonicalize().with_context(|| format!("nixpkgs path {}", p.display()))?;
            let path = if is_store_root(&p) { p.to_string_lossy().into_owned() } else { add_source(&p)? };
            (path, git_rev(&p))
        }
        None => {
            let out = Command::new("nix")
                .args(["--extra-experimental-features", "nix-command flakes", "flake", "metadata", "nixpkgs", "--json"])
                .output()
                .context("running `nix flake metadata nixpkgs`")?;
            if !out.status.success() {
                bail!(
                    "can't resolve the registry's nixpkgs (pass --nixpkgs PATH):\n{}",
                    String::from_utf8_lossy(&out.stderr).trim_end()
                );
            }
            let m: Json = serde_json::from_slice(&out.stdout)?;
            let Some(path) = m["path"].as_str() else { bail!("`nix flake metadata nixpkgs`: no path") };
            let rev = m["locked"]["rev"].as_str().or(m["revision"].as_str()).map(str::to_string);
            (path.to_string(), rev)
        }
    };
    let nar = nar_hash(Path::new(&path))?;
    if rev.is_none() {
        rev = std::fs::read_to_string(Path::new(&path).join(".git-revision")).ok().map(|s| s.trim().to_string());
    }
    let url = url.or_else(|| rev.as_ref().map(|r| format!("https://github.com/NixOS/nixpkgs/archive/{r}.tar.gz")));
    let url = match url {
        Some(u) => match prefetch_unpacked(&u) {
            Ok(h) if h == nar => Some(u),
            Ok(h) => {
                eprintln!("note: {u} unpacks to {h}, not {nar}; locking without a url");
                None
            }
            Err(e) => {
                eprintln!("note: couldn't check {u} ({e:#}); locking without a url");
                None
            }
        },
        None => None,
    };
    if url.is_none() {
        eprintln!("note: without a url, machines that don't have {path} can't use this lock");
    }
    Ok(NixpkgsPin { path, nar_hash: nar, rev, url })
}

fn git_rev(dir: &Path) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(dir).args(["rev-parse", "HEAD"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    // A dirty checkout has no revision that reproduces it.
    let dirty = Command::new("git").arg("-C").arg(dir).args(["status", "--porcelain"]).output().ok()?;
    if !dirty.stdout.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn nix_eval_string(expr: &str) -> Result<String> {
    let out = Command::new("nix-instantiate")
        .args(["--eval", "--read-write-mode", "--json", "--expr", expr])
        .output()
        .context("running nix-instantiate")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    Ok(serde_json::from_slice::<String>(&out.stdout)?)
}

fn nix_string(s: &str) -> String {
    Json::String(s.to_string()).to_string().replace("${", "\\${")
}

/// Copy a source tree into the store as `source`, like a flake input.
fn add_source(dir: &Path) -> Result<String> {
    let expr = format!(
        "builtins.path {{ name = \"source\"; path = {}; filter = p: t: baseNameOf p != \".git\"; }}",
        nix_string(&dir.to_string_lossy())
    );
    nix_eval_string(&expr).with_context(|| format!("copying {} into the store", dir.display()))
}

fn fetch_tarball(url: &str, sri: &str) -> Result<String> {
    nix_eval_string(&format!(
        "builtins.fetchTarball {{ name = \"source\"; url = {}; sha256 = {}; }}",
        nix_string(url),
        nix_string(sri)
    ))
}

/// The NAR hash of a store path, as SRI.
pub fn nar_hash(path: &Path) -> Result<String> {
    let out = Command::new("nix-store").arg("--query").arg("--hash").arg(path).output().context("running nix-store")?;
    if !out.status.success() {
        bail!("nix-store --query --hash {}: {}", path.display(), String::from_utf8_lossy(&out.stderr).trim_end());
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let b32 = s.strip_prefix("sha256:").with_context(|| format!("unexpected hash {s}"))?;
    Ok(format!("sha256-{}", base64(&nix32_decode(b32, 32)?)))
}

/// NAR hash of a tarball's unpacked tree (downloads it).
fn prefetch_unpacked(url: &str) -> Result<String> {
    eprintln!("checking {url} ...");
    let out = Command::new("nix-prefetch-url")
        .args(["--unpack", "--type", "sha256", "--name", "source", url])
        .output()
        .context("running nix-prefetch-url")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    let b32 = String::from_utf8_lossy(&out.stdout).lines().last().unwrap_or("").trim().to_string();
    Ok(format!("sha256-{}", base64(&nix32_decode(&b32, 32)?)))
}

const NIX32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Nix's base-32 (least significant digit last, its own alphabet).
pub fn nix32_decode(s: &str, len: usize) -> Result<Vec<u8>> {
    if s.len() != (len * 8).div_ceil(5) {
        bail!("nix32 hash of wrong length: {s}");
    }
    let mut out = vec![0u8; len];
    for (n, c) in s.bytes().rev().enumerate() {
        let d = NIX32.iter().position(|&x| x == c).with_context(|| format!("bad nix32 digit in {s}"))? as u16;
        let b = n * 5;
        let (i, j) = (b / 8, b % 8);
        out[i] |= (d << j) as u8;
        if i + 1 < len {
            out[i + 1] |= (d >> (8 - j)) as u8;
        } else if d >> (8 - j) != 0 {
            bail!("nix32 hash overflows: {s}");
        }
    }
    Ok(out)
}

/// Nix's base-32, the inverse of [`nix32_decode`].
pub fn nix32_encode(bytes: &[u8]) -> String {
    let len = (bytes.len() * 8).div_ceil(5);
    (0..len)
        .rev()
        .map(|n| {
            let b = n * 5;
            let (i, j) = (b / 8, b % 8);
            let lo = (bytes[i] as u16) >> j;
            let hi = if i + 1 < bytes.len() { (bytes[i + 1] as u16) << (8 - j) } else { 0 };
            NIX32[((lo | hi) & 31) as usize] as char
        })
        .collect()
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let s = s.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = A.iter().position(|&x| x == c).with_context(|| format!("bad base64: {s}"))? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

pub fn base64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |a, (i, &b)| a | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            s.push(if i <= chunk.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix32_to_sri() {
        // nixpkgs 6510408d: `nix-store -q --hash` vs `nix flake metadata`.
        let b = nix32_decode("012w2z2w4k0c3kg9hcy9cpd7qgxgrpxvf0735vy014r7x9qhmbjw", 32).unwrap();
        assert_eq!(base64(&b), "XK4KceonkwD8LuMAt/vNrz982mXJM5jeHAxMwsUXXAQ=");
        assert!(nix32_decode("012w", 32).is_err());
        assert!(nix32_decode("e12w2z2w4k0c3kg9hcy9cpd7qgxgrpxvf0735vy014r7x9qhmbjw", 32).is_err());
    }

    #[test]
    fn nix32_and_base64_roundtrip() {
        let s = "012w2z2w4k0c3kg9hcy9cpd7qgxgrpxvf0735vy014r7x9qhmbjw";
        assert_eq!(nix32_encode(&nix32_decode(s, 32).unwrap()), s);
        for b in [&b""[..], b"f", b"fo", b"foo", b"foob"] {
            assert_eq!(base64_decode(&base64(b)).unwrap(), b);
        }
    }

    #[test]
    fn base64_padding() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
    }

    #[test]
    fn parse_roundtrip_and_errors() {
        let f = Path::new("enewald.lock");
        let l = Lock {
            nixpkgs: Some(SourcePin {
                path: "/nix/store/rhsxvv1380jmchb5p3a43d24mhlmp2ry-source".into(),
                nar_hash: "sha256-XK4KceonkwD8LuMAt/vNrz982mXJM5jeHAxMwsUXXAQ=".into(),
                rev: Some("6510408d147d8c5e6d76043e899e9251756f6a75".into()),
                url: None,
            }),
            recipes: None,
            cache: None,
            seeds: Default::default(),
        };
        assert_eq!(Lock::parse(&l.to_json().to_string(), f).unwrap(), l);
        let mut r = l.clone();
        r.recipes = Some(SourcePin {
            path: "/nix/store/00000000000000000000000000000000-source".into(),
            nar_hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            rev: Some("deadbeef".into()),
            url: Some("https://example.test/recipes.tar.gz".into()),
        });
        assert_eq!(Lock::parse(&r.to_json().to_string(), f).unwrap(), r);
        let e = Lock::parse(r#"{"version":1,"nixpkgs":{"path":"/nix/store/rhsxvv1380jmchb5p3a43d24mhlmp2ry-source","narHash":"sha256-x"},"recipes":{"path":"/tmp/x","narHash":"sha256-x"}}"#, f).unwrap_err();
        assert!(e.to_string().contains("enewald.lock: recipes.path is not a store path"), "{e}");
        let e = Lock::parse(r#"{"version":1,"nixpkgs":{"path":"/nix/store/rhsxvv1380jmchb5p3a43d24mhlmp2ry-source","narHash":"sha256-x"},"recipes":{"path":"/nix/store/rhsxvv1380jmchb5p3a43d24mhlmp2ry-source","narHash":"md5-x"}}"#, f).unwrap_err();
        assert!(e.to_string().contains("enewald.lock: recipes.narHash must be an SRI"), "{e}");
        let mut sd = l.clone();
        sd.seeds.insert(
            "aarch64-linux".into(),
            SeedPin { path: "/nix/store/zcgn1ifga6yn955a6cxm9qp9rdij92yn-enewald-static".into(), nar_hash: "sha256:1llv".into() },
        );
        assert_eq!(Lock::parse(&sd.to_json().to_string(), f).unwrap(), sd);
        let mut c = l.clone();
        c.cache = Some(CachePin { url: "file:///srv/cache".into(), public_keys: vec!["enewald-1:AAAA".into()], signer: None });
        assert_eq!(Lock::parse(&c.to_json().to_string(), f).unwrap(), c);
        c.cache = Some(CachePin {
            url: "file:///srv/cache".into(),
            public_keys: vec!["enewald-1:AAAA".into(), "enewald-2:BBBB".into()],
            signer: Some(SignerPin { builder: "b".into(), key: "enewald-2".into() }),
        });
        assert_eq!(Lock::parse(&c.to_json().to_string(), f).unwrap(), c);
        let e = Lock::parse(r#"{"version":1,"nixpkgs":{"path":"/nix/store/rhsxvv1380jmchb5p3a43d24mhlmp2ry-source","narHash":"sha256-x"},"cache":{"url":"file:///c","publicKeys":["a-1:x"],"signer":{"builder":"b","key":"a-2"}}}"#, f).unwrap_err();
        assert!(e.to_string().contains("not among cache.publicKeys"), "{e}");
        let e = Lock::parse(r#"{"version":1,"nixpkgs":{"path":"/nix/store/rhsxvv1380jmchb5p3a43d24mhlmp2ry-source","narHash":"sha256-x"},"cache":{"url":"file:///c","publicKeys":["nocolon"]}}"#, f).unwrap_err();
        assert!(e.to_string().contains("cache.publicKeys"), "{e}");
        let e = Lock::parse(r#"{"version":1,"nixpkgs":{"path":"/tmp/x","narHash":"sha256-x"}}"#, f).unwrap_err();
        assert!(e.to_string().contains("enewald.lock: nixpkgs.path is not a store path"), "{e}");
        let e = Lock::parse(r#"{"version":2}"#, f).unwrap_err();
        assert!(e.to_string().contains("unsupported lock version"), "{e}");
    }

    #[test]
    fn find_walks_up() {
        let d = std::env::temp_dir().join(format!("enewald-lock-test-{}", std::process::id()));
        let sub = d.join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(d.join(FILE), "{}").unwrap();
        assert_eq!(find(&sub).unwrap(), d.canonicalize().unwrap().join(FILE));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn is_recipe_collection_detects_layouts() {
        let d = std::env::temp_dir().join(format!("enewald-recipes-layout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("repo/pkgs/by-name/he/hello")).unwrap();
        std::fs::create_dir_all(d.join("direct/by-name/he/hello")).unwrap();
        std::fs::create_dir_all(d.join("empty")).unwrap();
        assert!(is_recipe_collection(&d.join("repo")));
        assert!(is_recipe_collection(&d.join("direct")));
        assert!(!is_recipe_collection(&d.join("empty")));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
