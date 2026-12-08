//! Our private binary cache (bootstrap2.md, Phases 2 and 4).
//!
//! - A signing key per cache: the secret stays in `~/.config/enewald/keys/`
//!   (mode 600, never in the repo); its public half is pinned in
//!   `enewald.lock`, so a key change is a lock change.
//! - `publish` signs a set of store paths' closures and copies them to the
//!   cache: whole closures, since a Nix binary cache must hold every
//!   reference of a path it serves.
//! - Consumers substitute through [`crate::lock::nix`], which adds the cache
//!   and its locked keys to every Nix command: a path signed by another key
//!   is refused, and Nix checks each NAR against its signed hash.
//!
//! The cache is a Nix store URL: a `file://` directory now; the builder's
//! harmonia (`ssh-ng://` / `https://`) once the builder is ours (Phase 3).

use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

fn nix_cli() -> Command {
    let mut c = crate::lock::nix("nix");
    c.args(["--extra-experimental-features", "nix-command"]);
    c
}

/// Where secret keys live: `$XDG_CONFIG_HOME/enewald/keys` (or `~/.config/...`).
pub fn key_dir() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("neither XDG_CONFIG_HOME nor HOME is set")?;
    Ok(base.join("enewald").join("keys"))
}

pub fn secret_key_file(name: &str) -> Result<PathBuf> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        bail!("key name '{name}': use [A-Za-z0-9-_.]");
    }
    Ok(key_dir()?.join(format!("{name}.sec")))
}

/// The secret key matching one of `public_keys`, by its name (`name:...`).
pub fn find_secret_key(public_keys: &[String]) -> Result<PathBuf> {
    for k in public_keys {
        let name = k.split(':').next().unwrap_or_default();
        let f = secret_key_file(name)?;
        if f.exists() {
            return Ok(f);
        }
    }
    bail!(
        "no secret key for {} in {} (publishing needs the cache's secret key; only one machine should have it)",
        public_keys.join(", "),
        key_dir()?.display()
    )
}

/// Who signs what goes into the cache: narinfos (Nix's own signatures),
/// claims and revocations (`src/claims.rs`).
pub enum Signer {
    /// a secret key file on this machine
    Local(PathBuf),
    /// a builder VM holding the key (`cache.signer` in the lock); the key
    /// never leaves it
    Builder(crate::builder::Builder, String),
}

/// The lock's signer.
pub fn signer(c: &crate::lock::CachePin) -> Result<Signer> {
    match &c.signer {
        Some(s) => Ok(Signer::Builder(crate::builder::named(&s.builder)?, s.key.clone())),
        None => Ok(Signer::Local(find_secret_key(&c.public_keys)?)),
    }
}

impl Signer {
    /// Add the cache's signature to local store paths.
    pub fn sign_paths(&self, paths: &[String]) -> Result<()> {
        if let Some(store) = crate::native::active() {
            return match self {
                Signer::Local(key) => {
                    let (name, k) = crate::native::cache::read_secret(key)?;
                    crate::native::cache::sign_paths(&store, paths, &name, &k)
                }
                Signer::Builder(b, key) => {
                    // The key stays in the VM: it signs fingerprints only.
                    let mut recs = Vec::new();
                    for p in paths {
                        recs.push(store.record(p)?.with_context(|| format!("{p} is not valid"))?);
                    }
                    let fps: Vec<String> = recs.iter().map(crate::native::cache::fingerprint).collect();
                    let sigs = b.sign_fingerprints(key, &fps)?;
                    for (mut r, sig) in recs.into_iter().zip(sigs) {
                        r.sigs.retain(|s| !s.starts_with(&format!("{key}:")));
                        r.sigs.push(sig);
                        store.register(&r)?;
                    }
                    Ok(())
                }
            };
        }
        match self {
            Signer::Local(key) => {
                for chunk in paths.chunks(500) {
                    let out = nix_cli().args(["store", "sign", "--key-file"]).arg(key).args(chunk).output()?;
                    if !out.status.success() {
                        bail!("nix store sign: {}", String::from_utf8_lossy(&out.stderr).trim_end());
                    }
                }
                Ok(())
            }
            Signer::Builder(b, key) => b.sign_paths(key, paths),
        }
    }

    pub fn sign_json(&self, claim: &Json) -> Result<Json> {
        match self {
            Signer::Local(key) => crate::claims::sign(claim, key),
            Signer::Builder(b, key) => b.sign_json(key, claim),
        }
    }

    pub fn builder(&self) -> Option<&crate::builder::Builder> {
        match self {
            Signer::Builder(b, _) => Some(b),
            Signer::Local(_) => None,
        }
    }
}

/// Create a signing key (or reuse an existing one); returns its public key.
pub fn ensure_key(name: &str) -> Result<(PathBuf, String, bool)> {
    let file = secret_key_file(name)?;
    let created = !file.exists();
    if created {
        let (secret, _) = crate::native::cache::generate_key(name)?;
        let dir = file.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file)?;
        std::io::Write::write_all(&mut f, secret.as_bytes())?;
    }
    let (kname, k) = crate::native::cache::read_secret(&file)?;
    Ok((file, crate::native::cache::public_of(&kname, &k), created))
}

/// The store paths in the closures of `paths`.
fn closure(paths: &[String]) -> Result<Vec<String>> {
    if let Some(store) = crate::native::active() {
        return Ok(store.closure(paths.iter().map(String::as_str))?.into_iter().collect());
    }
    let out = crate::lock::nix("nix-store").arg("--query").arg("--requisites").args(paths).output()?;
    if !out.status.success() {
        bail!("nix-store --query --requisites: {}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    Ok(String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect())
}

/// Which of `paths` a binary cache has (`nix path-info` gives null for the others).
pub fn present_in(store: &str, paths: &[String]) -> Result<BTreeSet<String>> {
    if crate::native::active().is_some() || ["file://", "http://", "https://"].iter().any(|p| store.starts_with(p)) {
        return crate::native::cache::present(store, paths);
    }
    let mut have = BTreeSet::new();
    for chunk in paths.chunks(500) {
        let out = Command::new("nix")
            .args(["--extra-experimental-features", "nix-command", "path-info", "--json", "--json-format", "1", "--store", store])
            .args(chunk)
            .output()
            .with_context(|| format!("querying {store}"))?;
        let v: Json = serde_json::from_slice(&out.stdout)
            .with_context(|| format!("querying {store}: {}", String::from_utf8_lossy(&out.stderr).trim_end()))?;
        if let Json::Object(m) = v {
            have.extend(m.into_iter().filter(|(_, i)| !i.is_null()).map(|(p, _)| p));
        }
    }
    Ok(have)
}

/// How much of what we built ourselves is rebuilt before it's signed
/// (rule 5.2). Paths cache.nixos.org signed were built by Hydra; grafted
/// paths carry a claim instead; fixed-output paths are pinned by hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum CheckPolicy {
    /// Trust local builds as they are.
    None,
    /// Rebuild a sample (10%, at least one) of the local builds.
    Sample,
    /// Rebuild every local build (seeds, the builder's own closure).
    All,
}

#[derive(Debug, Default)]
pub struct Published {
    pub closure: usize,
    pub already: usize,
    pub copied: Vec<String>,
    /// local builds rebuilt and compared: (path, reproducible, how)
    pub checked: Vec<(String, bool, String)>,
    /// local builds that weren't rebuilt (not sampled, or no deriver)
    pub unchecked: usize,
    pub claims: usize,
}

pub struct PublishOpts<'a> {
    pub check: CheckPolicy,
    /// Name of the root record (retention: `cache-gc` keeps the newest records per name).
    pub root: &'a str,
}

/// Local path info: deriver and signatures.
pub(crate) fn path_info(paths: &[String]) -> Result<BTreeMap<String, Json>> {
    let mut m = BTreeMap::new();
    if let Some(store) = crate::native::active() {
        for p in paths {
            let r = store.record(p)?.with_context(|| format!("{p} is not valid"))?;
            m.insert(p.clone(), serde_json::json!({ "narHash": r.nar_hash, "narSize": r.nar_size, "signatures": r.sigs, "ca": r.ca, "deriver": r.deriver, "references": r.references }));
        }
        return Ok(m);
    }
    for chunk in paths.chunks(500) {
        let out = nix_cli().args(["path-info", "--json", "--json-format", "1"]).args(chunk).output()?;
        if !out.status.success() {
            bail!("nix path-info: {}", String::from_utf8_lossy(&out.stderr).trim_end());
        }
        if let Json::Object(o) = serde_json::from_slice(&out.stdout)? {
            m.extend(o);
        }
    }
    Ok(m)
}

/// A pseudo-random sample of about `percent`% (at least one) of `items`.
fn sample(items: &[String], percent: usize) -> Vec<String> {
    if items.is_empty() {
        return vec![];
    }
    let seed = crate::claims::now().to_le_bytes();
    let mut keyed: Vec<(String, &String)> = items
        .iter()
        .map(|p| {
            let mut h = blake3::Hasher::new();
            h.update(&seed);
            h.update(p.as_bytes());
            (h.finalize().to_hex().to_string(), p)
        })
        .collect();
    keyed.sort();
    let n = (items.len() * percent).div_ceil(100).max(1);
    keyed.into_iter().take(n).map(|(_, p)| p.clone()).collect()
}

/// Sign the closures of `paths` with `key` and copy them to `url`, all of
/// them: a Nix binary cache refuses a path whose references it doesn't have
/// ("reference ... is not valid"), so paths cache.nixos.org also serves can't
/// be left out. In exchange the cache works on its own, offline. Paths the
/// cache already has are neither signed again nor copied.
///
/// Before anything is copied, local builds are rebuilt per `opts.check`; one
/// that doesn't reproduce stops the publish. Revoked outputs are refused.
/// Grafted paths' claims are signed and stored next to the narinfos
/// (file:// caches), and the publish is recorded as a root for `cache-gc`.
pub fn publish(paths: &[String], url: &str, signer: &Signer, opts: &PublishOpts) -> Result<Published> {
    let missing: Vec<&String> = paths.iter().filter(|p| !crate::native::exists(p)).collect();
    let native = crate::native::active();
    if !missing.is_empty() {
        bail!("not in the store (build first): {}", missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "));
    }
    let dir = file_dir(url);
    let all = closure(paths)?;
    let already = present_in(url, &all)?;
    let todo: Vec<String> = all.iter().filter(|p| !already.contains(*p)).cloned().collect();
    let mut r = Published { closure: all.len(), already: already.len(), ..Default::default() };

    if !todo.is_empty() {
        let info = path_info(&todo)?;
        // Revoked outputs: the same NAR may not come back.
        if let Some(d) = &dir {
            for p in &todo {
                if let Some(rev) = read_json(&d.join("revoked").join(format!("{}.json", crate::claims::hash_part(p)))) {
                    let nar = info.get(p).and_then(|i| i["narHash"].as_str()).unwrap_or_default();
                    if same_hash(nar, rev["narHash"].as_str().unwrap_or_default()) {
                        bail!(
                            "{p} was revoked ({}); delete it (nix-store --delete) and rebuild before publishing",
                            rev["reason"].as_str().unwrap_or("no reason given")
                        );
                    }
                }
            }
        }
        // Local builds: not signed by cache.nixos.org, no claim, not fixed-output.
        let mut local = Vec::new();
        for p in &todo {
            let i = &info[p];
            let upstream = i["signatures"].as_array().into_iter().flatten().filter_map(Json::as_str).any(|s| s.starts_with("cache.nixos.org-"));
            let fixed = i["ca"].as_str().is_some_and(|c| c.starts_with("fixed:"));
            if upstream || fixed || crate::claims::local(p).is_some() {
                continue;
            }
            local.push(p.clone());
        }
        let chosen = match opts.check {
            CheckPolicy::None => vec![],
            CheckPolicy::Sample => sample(&local, 10),
            CheckPolicy::All => local.clone(),
        };
        let salt = format!("{}-{}", crate::claims::now(), std::process::id());
        let mut bad = Vec::new();
        for p in &chosen {
            let Some(deriver) = info[p]["deriver"].as_str().filter(|d| crate::native::exists(d)) else {
                r.unchecked += 1;
                continue;
            };
            let d = crate::drv::read(deriver)?;
            let Some(out_name) = d.outputs.iter().find(|(_, op)| *op == p).map(|(o, _)| o.clone()) else {
                r.unchecked += 1;
                continue;
            };
            eprintln!("enewald: rebuilding {} to check it reproduces", crate::store::basename(p));
            let expect = BTreeMap::from([(out_name, crate::repro::local_nar_hash(p)?)]);
            let c = crate::repro::check(deriver, &expect, &salt)?;
            r.checked.push((p.clone(), c.reproducible(), c.how.clone()));
            if !c.reproducible() {
                bad.push(format!("{p} (rebuilt by {})", c.how));
            }
        }
        r.unchecked += local.len() - chosen.len();
        if !bad.is_empty() {
            bail!("not reproducible, nothing published:\n  {}", bad.join("\n  "));
        }

        // Sign in the local store (the signatures travel with `nix copy`, to
        // any kind of store), then copy. A builder signer signs in its own
        // store, and only the signatures come back.
        signer.sign_paths(&todo)?;
        if let Some(store) = &native {
            crate::native::cache::copy_to(store, url, &todo)?;
        } else {
            let out = nix_cli().args(["copy", "--to", url]).args(&todo).output()?;
            if !out.status.success() {
                bail!("nix copy --to {url}: {}", String::from_utf8_lossy(&out.stderr).trim_end());
            }
        }
        r.copied = todo;
    }

    // harmonia serves the builder's store with the signatures stored there.
    // Paths the file cache already had (signed earlier, maybe elsewhere) must
    // be signed in the builder's store too, or it serves them unsigned.
    // (Not with a native store: no harmonia serves it.)
    if let Some(b) = signer.builder().filter(|_| native.is_none())
        && let Signer::Builder(_, key) = signer
    {
        let rest: Vec<String> = all.iter().filter(|p| already.contains(*p)).cloned().collect();
        b.sign_paths(key, &rest)?;
    }

    if let Some(d) = &dir {
        // Claims of grafted paths, signed, next to their narinfos.
        for p in &all {
            let f = d.join("claims").join(format!("{}.json", crate::claims::hash_part(p)));
            if f.exists() {
                continue;
            }
            if let Some(c) = crate::claims::local(p) {
                std::fs::create_dir_all(f.parent().unwrap())?;
                std::fs::write(&f, serde_json::to_vec_pretty(&signer.sign_json(&c)?)?)?;
                r.claims += 1;
            }
        }
        // The root record, for retention.
        let rd = d.join("roots").join(safe_name(opts.root));
        std::fs::create_dir_all(&rd)?;
        let rec = serde_json::json!({ "name": opts.root, "time": crate::claims::now(), "paths": paths });
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let id = format!("{nanos}-{}", std::process::id());
        std::fs::write(rd.join(format!("{id}.json")), serde_json::to_vec_pretty(&rec)?)?;
        // The builder's store serves the cache too (harmonia): keep the
        // record's paths alive there, under the same record.
        if let Some(b) = signer.builder().filter(|_| native.is_none()) {
            b.root(opts.root, &id, paths)?;
        }
    }
    Ok(r)
}

fn safe_name(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.@".contains(c) { c } else { '_' }).collect()
}

fn read_json(f: &Path) -> Option<Json> {
    serde_json::from_slice(&std::fs::read(f).ok()?).ok()
}

/// NAR hashes as `sha256:<nix32>` or SRI `sha256-<base64>`.
pub fn same_hash(a: &str, b: &str) -> bool {
    let norm = |h: &str| -> Option<Vec<u8>> {
        if let Some(x) = h.strip_prefix("sha256:") {
            crate::lock::nix32_decode(x, 32).ok()
        } else {
            crate::lock::base64_decode(h.strip_prefix("sha256-")?).ok()
        }
    };
    matches!((norm(a), norm(b)), (Some(x), Some(y)) if x == y)
}

/// The directory of a `file://` cache.
pub fn file_dir(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("file://")?;
    Some(PathBuf::from(rest.split('?').next().unwrap_or(rest)))
}

#[derive(Debug, Clone)]
pub struct NarInfo {
    pub store_path: String,
    pub url: String,
    pub nar_hash: String,
    /// basenames
    pub references: Vec<String>,
    /// basename
    pub deriver: Option<String>,
}

pub fn parse_narinfo(text: &str) -> Option<NarInfo> {
    let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}: "))).map(str::to_string);
    Some(NarInfo {
        store_path: field("StorePath")?,
        url: field("URL")?,
        nar_hash: field("NarHash")?,
        references: field("References").map(|r| r.split_whitespace().map(str::to_string).collect()).unwrap_or_default(),
        deriver: field("Deriver").filter(|d| d != "unknown-deriver"),
    })
}

/// hash part -> narinfo, for every narinfo in a file:// cache.
pub fn narinfos(dir: &Path) -> Result<BTreeMap<String, NarInfo>> {
    let mut m = BTreeMap::new();
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(h) = name.strip_suffix(".narinfo")
            && let Some(n) = std::fs::read_to_string(e.path()).ok().as_deref().and_then(parse_narinfo)
        {
            m.insert(h.to_string(), n);
        }
    }
    Ok(m)
}

fn need_file_cache(url: &str) -> Result<PathBuf> {
    file_dir(url).with_context(|| format!("{url}: only file:// caches can be managed here (for now)"))
}

/// Withdraw a published path: its narinfo and those of every cached path
/// that depends on it (a cache must stay closed under references) are
/// deleted, and a signed revocation (keyed by the NAR hash) is recorded.
/// Clients that already substituted it keep their copy.
pub fn revoke(url: &str, signer: &Signer, path: &str, reason: &str) -> Result<Vec<String>> {
    let dir = need_file_cache(url)?;
    let infos = narinfos(&dir)?;
    let h = crate::claims::hash_part(path).to_string();
    let target = infos.get(&h).with_context(|| format!("{path} is not in {url}"))?.clone();
    // Reverse references, then everything that reaches the target.
    let mut rdeps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, n) in &infos {
        for r in &n.references {
            let rh = r[..32.min(r.len())].to_string();
            if rh != *k {
                rdeps.entry(rh).or_default().push(k.clone());
            }
        }
    }
    let mut gone = BTreeSet::from([h.clone()]);
    let mut todo = vec![h.clone()];
    while let Some(x) = todo.pop() {
        for d in rdeps.get(&x).into_iter().flatten() {
            if gone.insert(d.clone()) {
                todo.push(d.clone());
            }
        }
    }
    let dependents: Vec<String> = gone.iter().filter(|g| **g != h).map(|g| infos[g].store_path.clone()).collect();
    let rec = signer.sign_json(&crate::claims::revocation(&target.store_path, &target.nar_hash, reason, &dependents))?;
    std::fs::create_dir_all(dir.join("revoked"))?;
    std::fs::write(dir.join("revoked").join(format!("{h}.json")), serde_json::to_vec_pretty(&rec)?)?;
    for g in &gone {
        std::fs::remove_file(dir.join(format!("{g}.narinfo")))?;
    }
    let gone: Vec<String> = gone.iter().map(|g| infos[g].store_path.clone()).collect();
    // harmonia serves the builder's store with the signatures stored there:
    // the revoked paths must leave it too.
    if let Some(b) = signer.builder() {
        let left = b.delete_paths(&gone)?;
        if !left.is_empty() {
            eprintln!(
                "enewald: warning: still in builder {}'s store (something there needs them), so harmonia still serves them, signed:\n  {}",
                b.name,
                left.join("\n  ")
            );
        }
    }
    Ok(gone)
}

/// One published path rebuilt from its deriver and compared with the NAR
/// hash the cache serves (signed): the scheduled re-check.
#[derive(Debug)]
pub struct Verified {
    pub path: String,
    pub result: std::result::Result<bool, String>,
}

pub fn verify(url: &str, n: usize, only: Option<&str>) -> Result<Vec<Verified>> {
    let dir = need_file_cache(url)?;
    let infos = narinfos(&dir)?;
    // Only what was built from a derivation we still have, and not by Hydra.
    let mut cands: Vec<String> = Vec::new();
    for ni in infos.values() {
        if only.is_some_and(|o| o != ni.store_path) {
            continue;
        }
        let Some(d) = &ni.deriver else { continue };
        let drv = format!("/nix/store/{d}");
        if crate::native::exists(&drv) {
            cands.push(ni.store_path.clone());
        }
    }
    let upstream = present_in("https://cache.nixos.org", &cands).unwrap_or_default();
    cands.retain(|p| !upstream.contains(p));
    let chosen = if only.is_some() { cands } else { sample(&cands, 100).into_iter().take(n).collect() };
    let salt = format!("verify-{}-{}", crate::claims::now(), std::process::id());
    let mut out = Vec::new();
    for p in chosen {
        let ni = &infos[crate::claims::hash_part(&p)];
        let drv_path = format!("/nix/store/{}", ni.deriver.as_deref().unwrap_or_default());
        let res = (|| -> Result<bool> {
            let d = crate::drv::read(&drv_path)?;
            let o = d.outputs.iter().find(|(_, op)| **op == p).map(|(o, _)| o.clone()).context("deriver doesn't produce it")?;
            let c = crate::repro::check(&drv_path, &BTreeMap::from([(o, ni.nar_hash.clone())]), &salt)?;
            Ok(c.outputs.values().all(|(want, got)| same_hash(want, got)))
        })();
        out.push(Verified { path: p, result: res.map_err(|e| format!("{e:#}")) });
    }
    Ok(out)
}

/// Check the signature of every claim and revocation in a file:// cache.
/// Returns (valid, files with no valid signature by `public_keys`).
pub fn audit(url: &str, public_keys: &[String]) -> Result<(usize, Vec<String>)> {
    let dir = need_file_cache(url)?;
    let (mut ok, mut bad) = (0, Vec::new());
    for sub in ["claims", "revoked"] {
        for e in std::fs::read_dir(dir.join(sub)).into_iter().flatten().flatten() {
            let f = e.path();
            match read_json(&f).map(|c| crate::claims::verify(&c, public_keys)) {
                Some(Ok(_)) => ok += 1,
                Some(Err(e)) => bad.push(format!("{}: {e:#}", f.display())),
                None => bad.push(format!("{}: not JSON", f.display())),
            }
        }
    }
    Ok((ok, bad))
}

#[derive(Debug, Default)]
pub struct Collected {
    pub kept_records: usize,
    pub dropped_records: usize,
    pub live: usize,
    pub removed: Vec<String>,
    pub nars_removed: usize,
    /// publish records whose GC roots on the signing builder were dropped
    pub builder_roots_dropped: usize,
}

/// Retention: keep the newest `keep` root records per name, the closures of
/// their paths (within the cache), and nothing else. Narinfos, NAR files and
/// claims of everything else go. `dry_run` only reports.
pub fn gc(url: &str, keep: usize, dry_run: bool, builder: Option<&crate::builder::Builder>) -> Result<Collected> {
    let dir = need_file_cache(url)?;
    let infos = narinfos(&dir)?;
    let mut c = Collected::default();
    let mut roots: BTreeSet<String> = BTreeSet::new();
    let mut drop_files = Vec::new();
    let mut kept_ids: Vec<String> = Vec::new();
    if let Ok(names) = std::fs::read_dir(dir.join("roots")) {
        for n in names.flatten() {
            let mut recs: Vec<PathBuf> = std::fs::read_dir(n.path())?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "json")).collect();
            // `<nanoseconds>-<pid>.json`: newest first
            recs.sort_by_key(|p| std::cmp::Reverse(p.file_name().and_then(|f| f.to_str()).and_then(|f| f.split('-').next()).and_then(|t| t.parse::<u128>().ok()).unwrap_or(0)));
            for (i, r) in recs.iter().enumerate() {
                if i < keep {
                    c.kept_records += 1;
                    if let Some(stem) = r.file_stem().and_then(|s| s.to_str()) {
                        kept_ids.push(format!("{}/{stem}", n.file_name().to_string_lossy()));
                    }
                    for p in read_json(r).and_then(|v| v["paths"].as_array().cloned()).unwrap_or_default() {
                        if let Some(p) = p.as_str() {
                            roots.insert(crate::claims::hash_part(p).to_string());
                        }
                    }
                } else {
                    c.dropped_records += 1;
                    drop_files.push(r.clone());
                }
            }
        }
    }
    let mut live: BTreeSet<String> = BTreeSet::new();
    let mut todo: Vec<String> = roots.into_iter().filter(|h| infos.contains_key(h)).collect();
    while let Some(h) = todo.pop() {
        if !live.insert(h.clone()) {
            continue;
        }
        for r in &infos[&h].references {
            let rh = r[..32.min(r.len())].to_string();
            if infos.contains_key(&rh) && !live.contains(&rh) {
                todo.push(rh);
            }
        }
    }
    c.live = live.len();
    let dead: Vec<&String> = infos.keys().filter(|h| !live.contains(*h)).collect();
    c.removed = dead.iter().map(|h| infos[*h].store_path.clone()).collect();
    let live_nars: BTreeSet<&str> = live.iter().map(|h| infos[h].url.as_str()).collect();
    let nar_files: Vec<PathBuf> = std::fs::read_dir(dir.join("nar"))
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    let dead_nars: Vec<&PathBuf> = nar_files
        .iter()
        .filter(|f| {
            let rel = format!("nar/{}", f.file_name().unwrap_or_default().to_string_lossy());
            !live_nars.contains(rel.as_str()) && !rel.contains(".enewald-write-test")
        })
        .collect();
    c.nars_removed = dead_nars.len();
    if !dry_run {
        for h in &dead {
            std::fs::remove_file(dir.join(format!("{h}.narinfo")))?;
            let _ = std::fs::remove_file(dir.join("claims").join(format!("{h}.json")));
        }
        for f in dead_nars {
            std::fs::remove_file(f)?;
        }
        for f in drop_files {
            std::fs::remove_file(f)?;
        }
        if let Some(b) = builder {
            c.builder_roots_dropped = b.prune_roots(&kept_ids)?.len();
        }
    }
    Ok(c)
}

/// Lay out a file:// cache as the current user before anything else opens it.
/// Otherwise the nix-daemon (root), opening it as a substituter, creates
/// `nar/` itself and `nix copy` (run as the user) can't write there.
pub fn prepare(url: &str) -> Result<()> {
    let Some(rest) = url.strip_prefix("file://") else { return Ok(()) };
    let dir = Path::new(rest.split('?').next().unwrap_or(rest));
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    if crate::native::active().is_some() {
        std::fs::create_dir_all(dir.join("nar"))?;
        let info = dir.join("nix-cache-info");
        if !info.exists() {
            std::fs::write(&info, "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n")?;
        }
    } else {
        let out = nix_cli().args(["store", "info", "--store", url]).output()?;
        if !out.status.success() {
            bail!("nix store info --store {url}: {}", String::from_utf8_lossy(&out.stderr).trim_end());
        }
    }
    let nar = dir.join("nar");
    let probe = nar.join(format!(".enewald-write-test-{}", std::process::id()));
    if std::fs::write(&probe, b"").is_err() {
        bail!("{} is not writable by this user (made by the nix-daemon?); fix its owner: sudo chown -R $USER {}", nar.display(), dir.display());
    }
    let _ = std::fs::remove_file(probe);
    Ok(())
}
