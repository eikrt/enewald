//! Independent rebuilds (bootstrap2.md, rule 5.2 "reproducible before cached").
//!
//! `nix-store --check` rebuilds a derivation and compares, but only on the
//! machine it runs on: it can't send the check to a remote builder. So
//! [`check`] runs it locally for systems this machine builds, and over ssh on
//! one of enewald's own builders (`src/builder.rs`) for systems one of them
//! builds. For the rest it makes a *salted twin*: the same derivation plus one unused variable
//! (`ENEWALD_REPRO_SALT`), added with `nix derivation add`, which fills in the
//! new output paths. Nix builds the twin from scratch, wherever it builds that
//! system. Its outputs are then compared with the original's NAR hashes, with
//! the twin's own output hashes rewritten to the original's (outputs refer to
//! themselves and to each other).

use crate::drv;
use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

fn nix_cli() -> std::process::Command {
    let mut c = crate::lock::nix("nix");
    c.args(["--extra-experimental-features", "nix-command"]);
    c
}

/// Write the salted twin of `drv_path`; returns its path and outputs.
pub fn salted_twin(drv_path: &str, salt: &str) -> Result<(String, BTreeMap<String, String>)> {
    let out = nix_cli().args(["derivation", "show", drv_path]).output()?;
    if !out.status.success() {
        bail!("nix derivation show {drv_path}: {}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    let v: Json = serde_json::from_slice(&out.stdout)?;
    let v = v.get("derivations").unwrap_or(&v);
    let mut d = v.as_object().and_then(|m| m.values().next()).cloned().context("nix derivation show: no derivation")?;
    let outs: Vec<String> = d["outputs"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    if d["outputs"].as_object().into_iter().flatten().any(|(_, o)| o.get("hash").is_some() || o.get("method").is_some()) {
        bail!("{drv_path}: fixed-output or content-addressed; nothing to reproduce");
    }
    for o in &outs {
        if let Some(m) = d["outputs"][o].as_object_mut() {
            m.remove("path");
        }
        if d["env"].get(o).is_some() {
            d["env"][o] = Json::String(String::new());
        }
    }
    d["env"]["ENEWALD_REPRO_SALT"] = Json::String(salt.to_string());
    let mut child = nix_cli()
        .args(["derivation", "add"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(d.to_string().as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("nix derivation add (twin of {drv_path}): {}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    let twin = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let t = drv::read(&twin)?;
    Ok((twin, t.outputs))
}

/// `sha256:<nix32>` of a store path's NAR, with `map` (hash part -> hash part,
/// equal lengths) applied to its bytes first.
pub fn masked_nar_hash(path: &str, map: &[(String, String)]) -> Result<String> {
    let mut nar = crate::store::nar_dump(path)?;
    for (from, to) in map {
        let (f, t) = (from.as_bytes(), to.as_bytes());
        let mut i = 0;
        while let Some(p) = memchr::memmem::find(&nar[i..], f) {
            nar[i + p..i + p + f.len()].copy_from_slice(t);
            i += p + f.len();
        }
    }
    Ok(format!("sha256:{}", crate::lock::nix32_encode(&Sha256::digest(&nar))))
}

#[derive(Debug)]
pub struct Check {
    /// How it was rebuilt: `nix-store --check`, or the salted twin's path.
    pub how: String,
    /// output -> (expected NAR hash, what the rebuild gave)
    pub outputs: BTreeMap<String, (String, String)>,
}

impl Check {
    pub fn reproducible(&self) -> bool {
        self.outputs.values().all(|(a, b)| a == b)
    }
}

/// Systems this machine builds itself (`system` and `extra-platforms`).
pub fn local_systems() -> &'static Vec<String> {
    static S: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        let get = |k: &str| {
            nix_cli()
                .args(["config", "show", k])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().map(str::to_string).collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let mut v = get("system");
        v.extend(get("extra-platforms"));
        v
    })
}

/// Rebuild `drv_path` and compare each output with `expected` (output ->
/// `sha256:<nix32>` NAR hash of the published original).
///
/// - A system this machine builds: `nix-store --check`, which rebuilds under
///   the same output path and compares exactly. The original is made valid
///   locally first (substituted, e.g. from our cache) and must have the
///   expected hash.
/// - A system a running enewald builder builds: the original is copied there
///   (so the builder checks our bytes, not its own build), then
///   `nix-store --check` runs on the builder.
/// - Otherwise (a remote builder, which `--check` can't use): the salted twin,
///   compared with its own output hashes masked. That is conservative: an
///   output whose bytes hash its own path (a Mach-O UUID or code signature, an
///   ELF build-id over an rpath to itself) differs although the build is
///   deterministic.
pub fn check(drv_path: &str, expected: &BTreeMap<String, String>, salt: &str) -> Result<Check> {
    let orig = drv::read(drv_path)?;
    if let Some(store) = crate::native::active() {
        return check_native(&store, drv_path, &orig, expected);
    }
    if crate::native::tree::is_tree(&orig.builder) {
        // enewald writes trees itself (Nix can't): write it again, compare
        let (nar, _) = crate::store::build_tree(drv_path, &orig)?;
        use sha2::Digest;
        let got = crate::native::sha256_nix32(&sha2::Sha256::digest(&nar).into());
        let outputs = expected.iter().map(|(o, e)| (o.clone(), (e.clone(), got.clone()))).collect();
        return Ok(Check { how: "enewald tree, written again".into(), outputs });
    }
    if local_systems().contains(&orig.system) {
        let out = crate::lock::nix("nix-store").args(["--realise", drv_path]).output()?;
        if !out.status.success() {
            bail!("realising {}: {}", drv::store_name(drv_path), String::from_utf8_lossy(&out.stderr).trim_end());
        }
        let mut outputs = BTreeMap::new();
        for (o, want) in expected {
            let p = orig.outputs.get(o).with_context(|| format!("{drv_path} has no output {o}"))?;
            outputs.insert(o.clone(), (want.clone(), local_nar_hash(p)?));
        }
        let out = crate::lock::nix("nix-store").args(["--realise", "--check", "--keep-failed", drv_path]).output()?;
        let mut how = "nix-store --check".to_string();
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.contains("may not be deterministic") {
                bail!("rebuilding {}: {}", drv::store_name(drv_path), err.trim_end());
            }
            // Nix kept the rebuild as `<out>.check`. Differences confined to
            // Mach-O UUIDs and code signatures are no sign of a bad build.
            for (o, (_, got)) in outputs.iter_mut() {
                let p = &orig.outputs[o];
                let c = format!("{p}.check");
                match Path::new(&c).exists().then(|| same_tree_modulo_macho_ids(Path::new(p), Path::new(&c))) {
                    Some(Ok(Equal::Exactly)) => {}
                    Some(Ok(Equal::ModuloMachoIds)) => how = "nix-store --check (modulo Mach-O UUID/signature)".into(),
                    Some(Ok(Equal::No(why))) => *got = format!("differs on rebuild: {why}"),
                    Some(Err(e)) => *got = format!("differs on rebuild ({e:#})"),
                    None => *got = "differs on rebuild".into(),
                }
            }
        }
        return Ok(Check { how, outputs });
    }
    if let Some(b) = crate::builder::running(&orig.system) {
        return check_on_builder(&b, drv_path, &orig, expected);
    }
    let (twin, touts) = salted_twin(drv_path, salt)?;
    let out = crate::lock::nix("nix-store").args(["--realise", &twin]).output()?;
    if !out.status.success() {
        bail!("rebuilding {} (as {twin}): {}", drv::store_name(drv_path), String::from_utf8_lossy(&out.stderr).trim_end());
    }
    let map: Vec<(String, String)> = touts
        .iter()
        .filter_map(|(o, tp)| Some((crate::claims::hash_part(tp).to_string(), crate::claims::hash_part(orig.outputs.get(o)?).to_string())))
        .collect();
    let mut outputs = BTreeMap::new();
    for (o, want) in expected {
        let tp = touts.get(o).with_context(|| format!("twin has no output {o}"))?;
        outputs.insert(o.clone(), (want.clone(), masked_nar_hash(tp, &map)?));
    }
    Ok(Check { how: format!("salted twin {twin}"), outputs })
}

fn check_on_builder(b: &crate::builder::Builder, drv_path: &str, orig: &drv::Drv, expected: &BTreeMap<String, String>) -> Result<Check> {
    for o in expected.keys() {
        orig.outputs.get(o).with_context(|| format!("{drv_path} has no output {o}"))?;
    }
    // `--check` needs every output valid on the builder, not only the ones
    // published (openssl's `doc` and `man` aren't in a closure): make them
    // all valid here first (substituted, or rebuilt if no cache has them).
    if orig.outputs.values().any(|p| !std::path::Path::new(p).exists()) {
        let out = crate::lock::nix("nix-store").args(["--realise", drv_path]).output()?;
        if !out.status.success() {
            bail!("realising every output of {}: {}", drv::store_name(drv_path), String::from_utf8_lossy(&out.stderr).trim_end());
        }
    }
    let mut paths = vec![drv_path];
    paths.extend(orig.outputs.values().map(String::as_str));
    b.copy_to(&paths)?;
    // The builder may have had its own build of these paths already; then
    // the check is against that, and its hash has to match ours as well.
    let mut outputs = BTreeMap::new();
    for (o, want) in expected {
        let got = b.run(&format!("nix-store --query --hash {}", orig.outputs[o]))?;
        outputs.insert(o.clone(), (want.clone(), got.trim().to_string()));
    }
    let out = b.ssh().arg(format!("nix-store --realise --check {drv_path}")).output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.contains("may not be deterministic") {
            bail!("rebuilding {} on builder {}: {}", drv::store_name(drv_path), b.name, err.trim_end());
        }
        for (_, got) in outputs.values_mut() {
            *got = "differs on rebuild".into();
        }
    }
    Ok(Check { how: format!("nix-store --check on builder {}", b.name), outputs })
}

#[derive(Debug, PartialEq)]
enum Equal {
    Exactly,
    ModuloMachoIds,
    No(String),
}

/// Compare two output trees; Mach-O files may differ only in their LC_UUID
/// and code signature (both hashes over the rest, which ld and codesign
/// compute from inputs that include darwin's randomly named build directory).
fn same_tree_modulo_macho_ids(a: &Path, b: &Path) -> Result<Equal> {
    let mut verdict = Equal::Exactly;
    let mut todo = vec![PathBuf::new()];
    while let Some(rel) = todo.pop() {
        let (pa, pb) = (a.join(&rel), b.join(&rel));
        let (ma, mb) = (std::fs::symlink_metadata(&pa)?, std::fs::symlink_metadata(&pb).ok());
        let Some(mb) = mb else { return Ok(Equal::No(format!("{} missing", rel.display()))) };
        if ma.file_type().is_symlink() || mb.file_type().is_symlink() {
            if std::fs::read_link(&pa).ok() != std::fs::read_link(&pb).ok() {
                return Ok(Equal::No(format!("{}: symlink differs", rel.display())));
            }
        } else if ma.is_dir() {
            if !mb.is_dir() {
                return Ok(Equal::No(format!("{}: type differs", rel.display())));
            }
            let names = |p: &Path| -> Result<std::collections::BTreeSet<std::ffi::OsString>> {
                Ok(std::fs::read_dir(p)?.flatten().map(|e| e.file_name()).collect())
            };
            let (na, nb) = (names(&pa)?, names(&pb)?);
            if na != nb {
                return Ok(Equal::No(format!("{}: entries differ", rel.display())));
            }
            todo.extend(na.into_iter().map(|n| rel.join(n)));
        } else {
            use std::os::unix::fs::PermissionsExt;
            if ma.permissions().mode() & 0o111 != mb.permissions().mode() & 0o111 {
                return Ok(Equal::No(format!("{}: mode differs", rel.display())));
            }
            let (ba, bb) = (std::fs::read(&pa)?, std::fs::read(&pb)?);
            if ba == bb {
                continue;
            }
            match (macho_id_ranges(&ba), macho_id_ranges(&bb)) {
                (Some(ra), Some(rb)) if ra == rb && ba.len() == bb.len() && masked_eq(&ba, &bb, &ra) => {
                    verdict = Equal::ModuloMachoIds;
                }
                _ => return Ok(Equal::No(format!("{} differs", rel.display()))),
            }
        }
    }
    Ok(verdict)
}

fn masked_eq(a: &[u8], b: &[u8], ranges: &[(usize, usize)]) -> bool {
    let mut i = 0;
    for &(s, e) in ranges {
        if a[i..s] != b[i..s] {
            return false;
        }
        i = e;
    }
    a[i..] == b[i..]
}

/// Byte ranges of a thin little-endian 64-bit Mach-O's UUID and code
/// signature blob, sorted. `None` for anything else.
fn macho_id_ranges(b: &[u8]) -> Option<Vec<(usize, usize)>> {
    let u32_at = |o: usize| b.get(o..o + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()));
    if u32_at(0)? != 0xfeed_facf {
        return None;
    }
    let ncmds = u32_at(16)? as usize;
    let mut off = 32;
    let mut r = Vec::new();
    for _ in 0..ncmds {
        let (cmd, size) = (u32_at(off)?, u32_at(off + 4)? as usize);
        match cmd {
            0x1b => r.push((off + 8, off + 24)), // LC_UUID
            0x1d => {
                // LC_CODE_SIGNATURE: dataoff, datasize
                let (d, n) = (u32_at(off + 8)? as usize, u32_at(off + 12)? as usize);
                if d + n > b.len() {
                    return None;
                }
                r.push((d, d + n));
            }
            _ => {}
        }
        if size < 8 {
            return None;
        }
        off += size;
    }
    r.sort();
    if r.windows(2).any(|w| w[0].1 > w[1].0) {
        return None;
    }
    Some(r)
}

/// The NAR hash of a valid local store path, `sha256:<nix32>`.
pub fn local_nar_hash(path: &str) -> Result<String> {
    crate::native::local_nar_hash(path)
}

/// The system this machine builds natively (`aarch64-linux`, ...).
pub fn native_system() -> String {
    let os = if cfg!(target_os = "linux") { "linux" } else if cfg!(target_os = "macos") { "darwin" } else { std::env::consts::OS };
    format!("{}-{os}", std::env::consts::ARCH)
}

/// `check` with the native store: realise the original (substitute or
/// build), rebuild it in the sandbox without registering, compare NAR hashes.
fn check_native(store: &crate::native::Store, drv_path: &str, orig: &drv::Drv, expected: &BTreeMap<String, String>) -> Result<Check> {
    if orig.system != native_system() && orig.system != "builtin" {
        bail!("{drv_path}: a {} derivation; the native store checks only {} builds", orig.system, native_system());
    }
    let roots = BTreeMap::from([(drv_path.to_string(), Default::default())]);
    let opts = crate::native::build::BuildOpts::from_env();
    crate::native::realise::realise(store, &roots, &crate::native::substitute::Substituter::from_lock(), &opts, 1)?;
    let rebuilt = crate::native::build::rebuild_records(store, drv_path, orig, &opts)?;
    let mut outputs = BTreeMap::new();
    for (o, want) in expected {
        let p = orig.outputs.get(o).with_context(|| format!("{drv_path} has no output {o}"))?;
        let have = local_nar_hash(p)?;
        let got = rebuilt.iter().find(|r| &r.path == p).map(|r| r.nar_hash.clone()).unwrap_or_else(|| "not rebuilt".into());
        // The local copy must be the published one, and the rebuild equal to it.
        outputs.insert(o.clone(), (want.clone(), if have != *want { format!("local copy differs ({have})") } else { got }));
    }
    Ok(Check { how: "enewald native rebuild".into(), outputs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn macho(uuid: u8, sig: u8, body: u8) -> Vec<u8> {
        // header (32) + LC_UUID (24) + LC_CODE_SIGNATURE (16) + body (8) + signature (8)
        let mut b = Vec::new();
        b.extend(0xfeed_facfu32.to_le_bytes());
        b.extend([0u8; 12]);
        b.extend(2u32.to_le_bytes()); // ncmds
        b.extend([0u8; 12]);
        b.extend(0x1bu32.to_le_bytes());
        b.extend(24u32.to_le_bytes());
        b.extend([uuid; 16]);
        b.extend(0x1du32.to_le_bytes());
        b.extend(16u32.to_le_bytes());
        b.extend(80u32.to_le_bytes()); // dataoff
        b.extend(8u32.to_le_bytes()); // datasize
        b.extend([body; 8]);
        b.extend([sig; 8]);
        b
    }

    #[test]
    fn macho_ids_are_masked_and_nothing_else() {
        let (a, b, c) = (macho(1, 2, 7), macho(3, 4, 7), macho(3, 4, 8));
        let r = macho_id_ranges(&a).unwrap();
        assert_eq!(r, vec![(40, 56), (80, 88)]);
        assert!(masked_eq(&a, &b, &r));
        assert!(!masked_eq(&a, &c, &r));
        assert_eq!(macho_id_ranges(b"\x7fELF...................................."), None);
    }
}
