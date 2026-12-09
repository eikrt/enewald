//! File access for the evaluator: the real filesystem, plus Nix's
//! `<nix/fetchurl.nix>` corepkg (nixpkgs' bootstrap fetches through it), and
//! path imports into the store.

use crate::store::{Store, Tree};
use snix_eval::{EvalIO, FileType, StdIO};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub const COREPKGS: &str = "/__corepkgs__";
const FETCHURL: &str = "/__corepkgs__/fetchurl.nix";

pub struct Io {
    pub store: Rc<Store>,
}

impl EvalIO for Io {
    fn path_exists(&self, path: &Path) -> io::Result<bool> {
        if path.starts_with(COREPKGS) {
            return Ok(path == Path::new(COREPKGS) || path == Path::new(FETCHURL));
        }
        match self.store.readable(path) {
            Ok(path) => StdIO.path_exists(&path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn open(&self, path: &Path) -> io::Result<Box<dyn io::Read>> {
        if path == Path::new(FETCHURL) {
            return Ok(Box::new(io::Cursor::new(&b"builtins.__fetchurl"[..])));
        }
        StdIO.open(&self.store.readable(path)?)
    }

    fn file_type(&self, path: &Path) -> io::Result<FileType> {
        if path == Path::new(FETCHURL) {
            return Ok(FileType::Regular);
        }
        StdIO.file_type(&self.store.readable(path)?)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<(bytes::Bytes, FileType)>> {
        StdIO.read_dir(&self.store.readable(path)?)
    }

    /// A path coerced to a string is copied to the store, named after its
    /// basename (Nix semantics).
    fn import_path(&self, path: &Path) -> io::Result<PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        let base = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidFilename, "path without a basename"))?;
        let name = nix_compat::store_path::StorePathName::from_slice(base.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            .to_owned();
        let tree = Tree::read(&self.store.readable(path)?)?;
        let out = self.store.add_tree(&name, &tree, true, None).map_err(io::Error::other)?;
        Ok(PathBuf::from(out))
    }

    fn store_dir(&self) -> Option<String> {
        Some(crate::store::STORE_DIR.to_string())
    }

    fn get_env(&self, key: &OsStr) -> Option<OsString> {
        if self.store.restricted() { None } else { std::env::var_os(key) }
    }
}
