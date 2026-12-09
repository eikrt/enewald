//! The store side of evaluation: the derivations an evaluation creates, and
//! the files it imports (`toFile`, `builtins.path`, `"${./file}"`).
//!
//! Store paths are computed exactly as Nix does (nix-compat). With a store
//! root, every object is also written there: `<root>/nix/store/<path>` plus a
//! record in `<root>/nix/var/enewald/db/<hash>.json` (enewald's native store,
//! self-hosting.md Phase 2). Without one, paths are only computed.

use anyhow::{Context, Result, bail};
use nix_compat::derivation::{Derivation, DerivationBuilder, HashDerivationModuloLookup};
use nix_compat::nixbase32;
use nix_compat::nixhash::{CAHash, NixHash, Sha256};
use nix_compat::store_path::{StorePath, StorePathName, StorePathRef, build_ca_path, build_text_path};
use sha2::Digest;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const STORE_DIR: &str = "/nix/store";

/// A file tree to import, already filtered: what NAR serialisation and copying
/// both walk.
pub enum Tree {
    File { executable: bool, path: PathBuf },
    Symlink { target: Vec<u8> },
    /// Entries sorted by name (NAR order).
    Dir(BTreeMap<Vec<u8>, Tree>),
}

impl Tree {
    /// Read `path` without filtering.
    pub fn read(path: &Path) -> std::io::Result<Tree> {
        let meta = std::fs::symlink_metadata(path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            use std::os::unix::ffi::OsStrExt;
            Ok(Tree::Symlink { target: std::fs::read_link(path)?.as_os_str().as_bytes().to_vec() })
        } else if ft.is_dir() {
            let mut m = BTreeMap::new();
            for e in std::fs::read_dir(path)? {
                let e = e?;
                use std::os::unix::ffi::OsStrExt;
                m.insert(e.file_name().as_bytes().to_vec(), Tree::read(&e.path())?);
            }
            Ok(Tree::Dir(m))
        } else if ft.is_file() {
            Ok(Tree::File { executable: meta.permissions().mode() & 0o111 != 0, path: path.to_path_buf() })
        } else {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, format!("{}: unsupported file type", path.display())))
        }
    }

    /// Serialise as a NAR into `w`.
    pub fn nar(&self, w: &mut impl Write) -> std::io::Result<()> {
        let node = nix_compat::nar::writer::open(w)?;
        self.nar_node(node)
    }

    fn nar_node<W: Write>(&self, node: nix_compat::nar::writer::Node<'_, W>) -> std::io::Result<()> {
        match self {
            Tree::File { executable, path } => {
                let f = std::fs::File::open(path)?;
                let size = f.metadata()?.len();
                node.file(*executable, size, &mut std::io::BufReader::new(f))
            }
            Tree::Symlink { target } => node.symlink(target),
            Tree::Dir(entries) => {
                let mut dir = node.directory()?;
                for (name, t) in entries {
                    t.nar_node(dir.entry(name)?)?;
                }
                dir.close()
            }
        }
    }

    /// Copy into `dest` (which must not exist), with Nix's canonical
    /// permissions; read-only directories are made so after their contents.
    fn copy_to(&self, dest: &Path) -> std::io::Result<()> {
        match self {
            Tree::File { executable, path } => {
                std::fs::copy(path, dest)?;
                let mode = if *executable { 0o555 } else { 0o444 };
                std::fs::set_permissions(dest, std::fs::Permissions::from_mode(mode))
            }
            Tree::Symlink { target } => {
                use std::os::unix::ffi::OsStrExt;
                std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(target), dest)
            }
            Tree::Dir(entries) => {
                std::fs::create_dir(dest)?;
                for (name, t) in entries {
                    use std::os::unix::ffi::OsStrExt;
                    t.copy_to(&dest.join(std::ffi::OsStr::from_bytes(name)))?;
                }
                std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o555))
            }
        }
    }
}

/// sha256 and size of a NAR, without keeping it.
struct NarHasher {
    h: sha2::Sha256,
    size: u64,
}

impl Write for NarHasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.h.update(buf);
        self.size += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn nar_hash(tree: &Tree) -> std::io::Result<([u8; 32], u64)> {
    let mut w = NarHasher { h: sha2::Sha256::new(), size: 0 };
    tree.nar(&mut w)?;
    Ok((w.h.finalize().into(), w.size))
}

/// One object's record in the native store's database.
struct Record<'a> {
    path: &'a str,
    nar_sha256: [u8; 32],
    nar_size: u64,
    references: BTreeSet<String>,
    ca: Option<String>,
}

#[derive(Default)]
pub struct Store {
    /// Write objects under this root (`/` for the real store).
    pub root: Option<PathBuf>,
    read_roots: Vec<PathBuf>,
    /// Derivations by absolute drv path: (hash derivation modulo, derivation).
    drvs: RefCell<BTreeMap<String, (Sha256, Derivation)>>,
}

struct Lookup<'a>(&'a BTreeMap<String, (Sha256, Derivation)>);

impl HashDerivationModuloLookup for Lookup<'_> {
    fn lookup_hdm(&self, drv_path: &StorePathRef<'_>) -> Option<Sha256> {
        self.0.get(&drv_path.to_absolute_path()).map(|(h, _)| *h)
    }
}

impl Store {
    pub fn new(root: Option<PathBuf>) -> Store {
        Store { root, read_roots: Vec::new(), drvs: RefCell::default() }
    }

    pub fn restrict_reads(&mut self, roots: Vec<PathBuf>) {
        self.read_roots = roots;
    }

    pub fn restricted(&self) -> bool {
        !self.read_roots.is_empty()
    }

    pub fn readable(&self, path: &Path) -> std::io::Result<PathBuf> {
        if !self.restricted() {
            return Ok(self.real(path));
        }
        let real = if let Ok(rel) = path.strip_prefix(STORE_DIR) {
            self.root.as_ref().unwrap().join("nix/store").join(rel)
        } else {
            path.to_path_buf()
        };
        let allowed = |p: &Path| self.read_roots.iter().any(|root| p.starts_with(root));
        let denied = || std::io::Error::new(std::io::ErrorKind::PermissionDenied,
            format!("strict evaluation cannot read {}", path.display()));
        if !allowed(&real) {
            return Err(denied());
        }
        let canonical = real.canonicalize()?;
        if !allowed(&canonical) { return Err(denied()); }
        Ok(canonical)
    }

    /// Where a path really is: a store path under a store root that isn't `/`
    /// lives below that root (when it's there).
    pub fn real(&self, p: &Path) -> PathBuf {
        if let Some(root) = &self.root
            && p.starts_with(STORE_DIR)
        {
            let r = root.join(p.strip_prefix("/").unwrap_or(p));
            if std::fs::symlink_metadata(&r).is_ok() {
                return r;
            }
        }
        p.to_path_buf()
    }

    /// Output names of a derivation seen in this evaluation.
    pub fn drv_output_names(&self, drv_path: &str) -> Option<Vec<String>> {
        let drvs = self.drvs.borrow();
        let (_, d) = drvs.get(drv_path)?;
        Some(d.outputs().names().map(|n| n.to_string()).collect())
    }

    /// Verify a derivation (computing its outputs and path), register and
    /// write it. Returns (drv path, [(output name, output path)]).
    pub fn add_derivation(&self, name: &StorePathName, b: DerivationBuilder) -> Result<(String, Vec<(String, String)>)> {
        let mut drvs = self.drvs.borrow_mut();
        let drv = b.build(name, Lookup(&drvs)).map_err(|e| anyhow::anyhow!("{e}"))?;
        let hdm = drv.hash_derivation_modulo(Lookup(&drvs)).map_err(|e| anyhow::anyhow!("{e}"))?;
        let drv_path = drv.drv_path().to_absolute_path();
        let outs = drv.outputs().iter().map(|(n, p)| (n.to_string(), p.to_absolute_path())).collect();
        if !drvs.contains_key(&drv_path) {
            if self.root.is_some() {
                let aterm = drv.as_unverified().to_aterm_bytes();
                let refs = drv
                    .input_sources()
                    .iter()
                    .chain(drv.input_derivations().keys())
                    .map(|p| p.to_absolute_path())
                    .collect();
                self.write_text(&drv_path, &aterm, refs)?;
            }
            drvs.insert(drv_path.clone(), (hdm, drv));
        }
        Ok((drv_path, outs))
    }

    /// `builtins.toFile`: a text object referring to `refs`.
    pub fn add_text(&self, name: &StorePathName, content: &[u8], refs: BTreeSet<String>) -> Result<String> {
        let parsed: Vec<StorePathRef> = refs
            .iter()
            .map(|r| StorePathRef::from_absolute_path(r.as_bytes()).map_err(|e| anyhow::anyhow!("{r}: {e}")))
            .collect::<Result<_>>()?;
        let path = build_text_path(name, content, parsed).to_absolute_path();
        if self.root.is_some() {
            self.write_text(&path, content, refs)?;
        }
        Ok(path)
    }

    /// Import a file tree as a content-addressed path (`builtins.path`,
    /// `filterSource`, path interpolation). `recursive = false` hashes a single
    /// file flat. `expected` is a sha256 to check.
    pub fn add_tree(&self, name: &StorePathName, tree: &Tree, recursive: bool, expected: Option<[u8; 32]>) -> Result<String> {
        let (nar_sha256, nar_size) = nar_hash(tree)?;
        let ca = if recursive {
            CAHash::Nar(NixHash::Sha256(nar_sha256))
        } else {
            let Tree::File { path, .. } = tree else { bail!("flat import of something that is not a file") };
            CAHash::Flat(NixHash::Sha256(sha2::Sha256::digest(std::fs::read(path)?).into()))
        };
        let got = match &ca {
            CAHash::Nar(NixHash::Sha256(d)) | CAHash::Flat(NixHash::Sha256(d)) => *d,
            _ => unreachable!(),
        };
        if let Some(e) = expected
            && e != got
        {
            bail!("hash mismatch importing {}: expected sha256:{}, got sha256:{}", name.as_ref() as &str, nixbase32::encode(&e), nixbase32::encode(&got));
        }
        let path = build_ca_path(name, recursive, &ca.hash(), [], false).to_absolute_path();
        if self.root.is_some() {
            let ca_str = format!("fixed:{}sha256:{}", if recursive { "r:" } else { "" }, nixbase32::encode(&got));
            self.write_object(&path, |dest| tree.copy_to(dest), Record { path: &path, nar_sha256, nar_size, references: BTreeSet::new(), ca: Some(ca_str) })?;
        }
        Ok(path)
    }

    fn write_text(&self, path: &str, content: &[u8], refs: BTreeSet<String>) -> Result<()> {
        let mut nar = Vec::new();
        {
            let node = nix_compat::nar::writer::open(&mut nar)?;
            node.file(false, content.len() as u64, &mut std::io::Cursor::new(content))?;
        }
        let nar_sha256: [u8; 32] = sha2::Sha256::digest(&nar).into();
        let ca = format!("text:sha256:{}", nixbase32::encode(&sha2::Sha256::digest(content)));
        self.write_object(
            path,
            |dest| {
                std::fs::write(dest, content)?;
                std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o444))
            },
            Record { path, nar_sha256, nar_size: nar.len() as u64, references: refs, ca: Some(ca) },
        )
    }

    /// Write one store object (unless it's already valid) and then its record:
    /// a path with a record is complete.
    fn write_object(&self, path: &str, write: impl FnOnce(&Path) -> std::io::Result<()>, rec: Record) -> Result<()> {
        let root = self.root.as_ref().expect("write_object without a root");
        let sp = StorePath::from_absolute_path(path.as_bytes()).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
        let db = root.join("nix/var/enewald/db");
        let rec_file = db.join(format!("{}.json", nixbase32::encode(sp.digest())));
        if rec_file.exists() {
            return Ok(());
        }
        let dest = root.join(path.trim_start_matches('/'));
        let store = dest.parent().unwrap();
        std::fs::create_dir_all(store).with_context(|| format!("creating {}", store.display()))?;
        std::fs::create_dir_all(&db)?;
        if std::fs::symlink_metadata(&dest).is_ok() {
            // Left over from an interrupted write (no record): redo it.
            make_writable(&dest)?;
            remove_any(&dest)?;
        }
        let tmp = store.join(format!(".tmp-{}-{}", std::process::id(), nixbase32::encode(sp.digest())));
        let _ = remove_any(&tmp);
        write(&tmp).with_context(|| format!("writing {path}"))?;
        std::fs::rename(&tmp, &dest).with_context(|| format!("moving {path} into place"))?;
        let json = serde_json::json!({
            "path": rec.path,
            "narHash": format!("sha256:{}", nixbase32::encode(&rec.nar_sha256)),
            "narSize": rec.nar_size,
            "references": rec.references,
            "ca": rec.ca,
            "deriver": null,
        });
        let tmp_rec = db.join(format!(".tmp-{}.json", std::process::id()));
        std::fs::write(&tmp_rec, json.to_string())?;
        std::fs::rename(&tmp_rec, &rec_file)?;
        Ok(())
    }
}

fn make_writable(p: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(p)?;
    if meta.is_dir() {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))?;
        for e in std::fs::read_dir(p)? {
            make_writable(&e?.path())?;
        }
    }
    Ok(())
}

fn remove_any(p: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(p)?;
    if meta.is_dir() {
        make_writable(p)?;
        std::fs::remove_dir_all(p)
    } else {
        std::fs::remove_file(p)
    }
}
