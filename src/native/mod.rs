//! enewald's own store, for machines without Nix (self-hosting.md, Phase 2).
//!
//! Layout: store objects in `<root>/nix/store/<hash>-<name>` (store paths are
//! always `/nix/store/...`; `root` is `/` on a real machine, a scratch
//! directory in tests), and one record per valid path in
//! `<root>/nix/var/enewald/db/<hash>.json`:
//! `{ path, narHash: "sha256:<nix32>", narSize, references, ca, deriver }`.
//! enewald-eval writes the same records. A path is valid iff its record
//! exists; the record is written last.

pub mod autotools;
pub mod freebsd;
pub mod freebsd_cross;
pub mod vm;
pub mod build;
#[cfg(target_os = "freebsd")]
mod jail;
pub mod cache;
pub mod daemon;
pub mod gc;
pub mod initramfs;
pub mod nar;
pub mod realise;
pub mod substitute;
pub mod tree;

use std::os::unix::fs::PermissionsExt;
use anyhow::{Context, Result, bail};
use serde_json::{Value as Json, json};
use sha2::Digest;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const STORE_DIR: &str = "/nix/store";

/// The native store to use instead of Nix, if any: `ENEWALD_STORE_ROOT=<dir>`
/// (a store under that root), `ENEWALD_BACKEND=native` (the real /nix/store),
/// or automatically when there is no `nix-store` on PATH: a machine without Nix.
pub fn active() -> Option<Store> {
    let s = selected()?;
    gc::hold_shared(&s);
    Some(s)
}

/// The selected native store, without taking its lock (see [`gc::hold_shared`]).
pub fn selected() -> Option<Store> {
    if let Some(r) = std::env::var_os("ENEWALD_STORE_ROOT") {
        return Some(Store::new(PathBuf::from(r)));
    }
    match std::env::var("ENEWALD_BACKEND").as_deref() {
        Ok("native") => return Some(Store::new("/")),
        Ok("nix") => return None,
        _ => {}
    }
    let on_path = std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("nix-store").is_file()));
    (!on_path).then(|| Store::new("/"))
}

/// A machine-readable progress line (`@@ <event> ...` on stderr) when
/// ENEWALD_PROGRESS is set: enewald-install --progress sets it for the
/// installer's TUI. Events: `plan <paths> <bytes> <builds>`, `fetched
/// <bytes> <path>`, `build <drv>`, `built <drv>`.
pub fn progress(event: &str) {
    if std::env::var_os("ENEWALD_PROGRESS").is_some() {
        use std::io::Write;
        let _ = writeln!(std::io::stderr().lock(), "@@ {event}");
    }
}

/// Where a store path is on disk: under the active native store's root, or
/// the path itself.
pub fn real_path(path: &str) -> PathBuf {
    match active() {
        Some(s) if path.starts_with("/nix/store/") => s.real(path),
        _ => PathBuf::from(path),
    }
}

/// Does a store path exist (in the active native store, else in /nix/store)?
pub fn exists(path: &str) -> bool {
    match active() {
        Some(s) => s.is_valid(path),
        None => Path::new(path).exists(),
    }
}

/// The NAR hash (`sha256:<nix32>`) of a valid path: from the native store's
/// record when one is active, else from Nix.
pub fn local_nar_hash(path: &str) -> Result<String> {
    if let Some(s) = active() {
        return Ok(s.record(path)?.with_context(|| format!("{path} is not valid"))?.nar_hash);
    }
    let out = crate::lock::nix("nix-store").args(["--query", "--hash", path]).output()?;
    if !out.status.success() {
        bail!("nix-store --query --hash {path}: {}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[derive(Clone, Debug)]
pub struct Store {
    pub root: PathBuf,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub path: String,
    /// `sha256:<nix32>`
    pub nar_hash: String,
    pub nar_size: u64,
    pub references: BTreeSet<String>,
    pub ca: Option<String>,
    pub deriver: Option<String>,
    /// narinfo `Sig:` lines it was substituted with (`name:base64`).
    pub sigs: Vec<String>,
}

impl Record {
    fn to_json(&self) -> Json {
        json!({
            "path": self.path, "narHash": self.nar_hash, "narSize": self.nar_size,
            "references": self.references, "ca": self.ca, "deriver": self.deriver, "sigs": self.sigs,
        })
    }

    fn from_json(v: &Json) -> Result<Record> {
        let s = |k: &str| v[k].as_str().map(str::to_string);
        Ok(Record {
            path: s("path").context("record without a path")?,
            nar_hash: s("narHash").context("record without a narHash")?,
            nar_size: v["narSize"].as_u64().context("record without a narSize")?,
            references: v["references"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
            ca: s("ca"),
            deriver: s("deriver"),
            sigs: v["sigs"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
        })
    }
}

/// `/nix/store/<hash>-<name>` -> (hash, name), checking the shape.
pub fn parse_store_path(p: &str) -> Result<(&str, &str)> {
    let base = p.strip_prefix("/nix/store/").with_context(|| format!("{p}: not in {STORE_DIR}"))?;
    if base.len() < 34 || base.as_bytes()[32] != b'-' || base.contains('/') {
        bail!("{p}: not a store path");
    }
    let (h, n) = (&base[..32], &base[33..]);
    if !h.bytes().all(|c| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&c)) {
        bail!("{p}: bad hash part");
    }
    Ok((h, n))
}

/// A store path from its type, inner hash and name, as Nix computes it:
/// sha256 of `<type>:sha256:<hex>:/nix/store:<name>`, folded to 20 bytes.
pub fn make_store_path(ty: &str, inner_sha256: &[u8; 32], name: &str) -> String {
    let hex: String = inner_sha256.iter().map(|b| format!("{b:02x}")).collect();
    let fp = format!("{ty}:sha256:{hex}:{STORE_DIR}:{name}");
    let h: [u8; 32] = sha2::Sha256::digest(fp.as_bytes()).into();
    let mut c = [0u8; 20];
    for (i, b) in h.iter().enumerate() {
        c[i % 20] ^= b;
    }
    format!("{STORE_DIR}/{}-{name}", crate::lock::nix32_encode(&c))
}

/// The store path of a source tree added by NAR hash (`builtins.path`,
/// `fetchTarball`, `nix-store --add`): `source` type, no references.
pub fn source_path(nar_sha256: &[u8; 32], name: &str) -> String {
    make_store_path("source", nar_sha256, name)
}

pub fn sha256_nix32(d: &[u8; 32]) -> String {
    format!("sha256:{}", crate::lock::nix32_encode(d))
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Store {
        Store { root: root.into() }
    }

    /// Where a store path lives on disk.
    pub fn real(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn db(&self) -> PathBuf {
        self.root.join("nix/var/enewald/db")
    }

    fn record_file(&self, path: &str) -> Result<PathBuf> {
        let (h, _) = parse_store_path(path)?;
        Ok(self.db().join(format!("{h}.json")))
    }

    pub fn record(&self, path: &str) -> Result<Option<Record>> {
        let f = self.record_file(path)?;
        match std::fs::read(&f) {
            Ok(b) => {
                let r = Record::from_json(&serde_json::from_slice(&b).with_context(|| format!("{}", f.display()))?)?;
                if r.path != path {
                    bail!("{}: record is for {}, not {path}", f.display(), r.path);
                }
                Ok(Some(r))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", f.display())),
        }
    }

    pub fn is_valid(&self, path: &str) -> bool {
        matches!(self.record(path), Ok(Some(_))) && std::fs::symlink_metadata(self.real(path)).is_ok()
    }

    /// Register a path whose contents are in place. References must be valid
    /// already (closure invariant), except the path itself.
    pub fn register(&self, r: &Record) -> Result<()> {
        for x in &r.references {
            if x != &r.path && !self.is_valid(x) {
                bail!("registering {}: its reference {x} is not valid", r.path);
            }
        }
        std::fs::create_dir_all(self.db())?;
        let f = self.record_file(&r.path)?;
        let tmp = f.with_extension(format!("tmp{}", std::process::id()));
        std::fs::write(&tmp, r.to_json().to_string())?;
        std::fs::rename(&tmp, &f)?;
        Ok(())
    }

    /// The closure of `paths` (all valid), in no particular order.
    pub fn closure<'a>(&self, paths: impl IntoIterator<Item = &'a str>) -> Result<BTreeSet<String>> {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<String> = paths.into_iter().map(str::to_string).collect();
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) {
                continue;
            }
            let r = self.record(&p)?.with_context(|| format!("{p} is not valid"))?;
            todo.extend(r.references.into_iter().filter(|x| !seen.contains(x)));
        }
        Ok(seen)
    }

    /// A fresh temporary location in the store directory (same filesystem, so
    /// it can be renamed into place).
    pub fn temp_path(&self, tag: &str) -> Result<PathBuf> {
        let dir = self.root.join("nix/store");
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = dir.join(format!(".tmp-{}-{n}-{tag}", std::process::id()));
        nar::remove_tree(&p)?;
        Ok(p)
    }

    /// Move `tmp` into place as `path`, replacing leftovers of an interrupted
    /// attempt (an unregistered path), then register it.
    pub fn commit(&self, tmp: &Path, rec: &Record) -> Result<()> {
        let dest = self.real(&rec.path);
        if self.is_valid(&rec.path) {
            nar::remove_tree(tmp)?;
            return Ok(());
        }
        // Already there but unregistered (copied in by hand, e.g. a seed's
        // own paths, or an interrupted commit): keep it if it is exactly
        // what we would put there.
        if std::fs::symlink_metadata(&dest).is_ok()
            && let Ok((h, size)) = nar::hash(&dest)
                && size == rec.nar_size
                && format!("sha256:{}", crate::lock::nix32_encode(&h)) == rec.nar_hash
            {
                nar::remove_tree(tmp)?;
                return self.register(rec);
            }
        nar::remove_tree(&dest).with_context(|| format!("removing a stale {}", rec.path))?;
        // Moving a directory to another parent rewrites its `..`, which needs
        // write permission on it: open the (canonical, 0555) top for the move.
        let dir = std::fs::symlink_metadata(tmp)?.is_dir();
        if dir {
            std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o755))?;
        }
        std::fs::rename(tmp, &dest).with_context(|| format!("moving {} into place", rec.path))?;
        if dir {
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o555))?;
        }
        self.register(rec)
    }

    /// `builtins.fetchTarball`: download a `.tar.gz`, unpack it, strip the
    /// single top-level directory and add the tree as `name`.
    pub fn fetch_tarball(&self, url: &str, name: &str) -> Result<String> {
        let tmp = self.temp_path("unpack")?;
        std::fs::create_dir_all(&tmp)?;
        let res = (|| -> Result<String> {
            let r = substitute::get(url)?;
            let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(std::io::BufReader::new(r)));
            ar.set_preserve_permissions(true);
            ar.set_preserve_mtime(false);
            ar.unpack(&tmp).with_context(|| format!("unpacking {url}"))?;
            let entries: Vec<_> = std::fs::read_dir(&tmp)?.collect::<std::io::Result<_>>()?;
            let top = match entries.as_slice() {
                [one] if one.file_type()?.is_dir() => one.path(),
                _ => tmp.clone(),
            };
            self.add_tree(&top, name)
        })();
        nar::remove_tree(&tmp)?;
        res
    }

    /// Add a directory tree as a content-addressed `source` path (what
    /// `builtins.path` and `fetchTarball` give).
    pub fn add_tree(&self, src: &Path, name: &str) -> Result<String> {
        let (sha, size) = nar::hash(src)?;
        let path = source_path(&sha, name);
        if self.is_valid(&path) {
            return Ok(path);
        }
        let tmp = self.temp_path(name)?;
        let mut nar_bytes = Vec::new();
        nar::dump(src, &mut nar_bytes)?;
        nar::restore(std::io::Cursor::new(&nar_bytes), &tmp)?;
        let nix32 = sha256_nix32(&sha);
        self.commit(
            &tmp,
            &Record {
                path: path.clone(),
                nar_hash: nix32.clone(),
                nar_size: size,
                references: BTreeSet::new(),
                ca: Some(format!("fixed:r:{nix32}")),
                deriver: None,
                sigs: vec![],
            },
        )?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_paths_match_nix() {
        // `nix-store --add` of a directory holding one file "x" with "hi\n"
        // gives this path in Nix (source type, no references): checked by
        // tests/native_store.rs against the real Nix; here only the shape.
        let p = source_path(&[0u8; 32], "source");
        assert!(parse_store_path(&p).is_ok());
        assert_eq!(p.len(), "/nix/store/".len() + 32 + 1 + "source".len());
        // Text paths for `.drv` files are `text:<refs>` typed; known value from
        // nix-compat's tests: `builtins.toFile "foo" "bar"`.
        let h: [u8; 32] = sha2::Sha256::digest(b"bar").into();
        assert_eq!(make_store_path("text", &h, "foo"), "/nix/store/vxjiwkjkn7x4079qvh1jkl5pn05j2aw0-foo");
    }

    #[test]
    fn records_round_trip_and_closure() {
        let root = std::env::temp_dir().join(format!("enewald-store-{}", std::process::id()));
        let s = Store::new(&root);
        let a = "/nix/store/00000000000000000000000000000000-a";
        let b = "/nix/store/11111111111111111111111111111111-b";
        for p in [a, b] {
            std::fs::create_dir_all(s.real(p).parent().unwrap()).unwrap();
            std::fs::write(s.real(p), p).unwrap();
        }
        let rec = |p: &str, refs: &[&str]| Record {
            path: p.into(),
            nar_hash: "sha256:x".into(),
            nar_size: 1,
            references: refs.iter().map(|x| x.to_string()).collect(),
            ca: None,
            deriver: None,
            sigs: vec![],
        };
        assert!(s.register(&rec(b, &[a])).is_err(), "a reference must be valid first");
        s.register(&rec(a, &[a])).unwrap();
        s.register(&rec(b, &[a])).unwrap();
        assert_eq!(s.record(b).unwrap().unwrap(), rec(b, &[a]));
        assert_eq!(s.closure([b]).unwrap(), BTreeSet::from([a.to_string(), b.to_string()]));
        nar::remove_tree(&root).unwrap();
    }
}
