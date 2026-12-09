//! Roots and garbage collection for the native store, like Nix's:
//! - `<root>/nix/var/enewald/gcroots/**`: symlinks to store paths (direct
//!   roots); `gcroots/auto/<hash>` points at a link elsewhere (a profile,
//!   `-o result`) whose target is the root (indirect, dropped when the link
//!   goes away or points elsewhere);
//! - `<root>/nix/var/enewald/generations/<n>`: enewaldOS's generations (links
//!   to systems, kept by enewald-activate and enewald-gc), direct roots too;
//! - live = the closures of the roots, plus the derivers of live paths that
//!   are still valid (Nix's default `keep-derivations`);
//! - every enewald using the store holds a shared lock on `gc.lock` for its
//!   whole run (paths it just substituted or built aren't rooted yet); GC
//!   needs it exclusively, so it never runs next to a build.

use super::{Store, nar};
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

static LOCK: std::sync::OnceLock<Option<std::fs::File>> = std::sync::OnceLock::new();

/// Take the store's shared lock for the rest of this process (first call).
pub fn hold_shared(store: &Store) {
    LOCK.get_or_init(|| {
        let dir = store.root.join("nix/var/enewald");
        std::fs::create_dir_all(&dir).ok()?;
        let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("gc.lock")).ok()?;
        use std::os::fd::AsRawFd;
        // Blocks while a GC runs.
        (unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH) } == 0).then_some(f)
    });
}

fn gcroots(store: &Store) -> PathBuf {
    store.root.join("nix/var/enewald/gcroots")
}

/// The store path a link's target names (`/nix/store/x/...` -> `/nix/store/x`;
/// a target under the store's root is mapped back).
fn store_path_of(store: &Store, target: &Path) -> Option<String> {
    let t = target.to_str()?;
    let root = store.root.to_str()?.trim_end_matches('/');
    let t = if !root.is_empty() && t.starts_with(root) { &t[root.len()..] } else { t };
    let rest = t.strip_prefix("/nix/store/")?;
    let base = rest.split('/').next()?;
    let p = format!("/nix/store/{base}");
    let ok = super::parse_store_path(&p).is_ok();
    ok.then_some(p)
}

impl Store {
    /// `link` -> `path` (made or replaced), registered as an indirect root.
    pub fn add_root(&self, link: &Path, path: &str) -> Result<()> {
        if let Some(mut c) = super::daemon::Client::for_store(self) {
            let target = if self.root == Path::new("/") { PathBuf::from(path) } else { self.real(path) };
            if std::fs::read_link(link).ok().as_deref() != Some(target.as_path()) {
                let _ = std::fs::remove_file(link);
                std::os::unix::fs::symlink(&target, link)?;
            }
            let abs = if link.is_absolute() { link.to_path_buf() } else { std::env::current_dir()?.join(link) };
            c.call(serde_json::json!({ "op": "add-root", "link": abs, "path": path }), None)?;
            return Ok(());
        }
        if !self.is_valid(path) {
            bail!("{path} is not valid");
        }
        let target = if self.root == Path::new("/") { PathBuf::from(path) } else { self.real(path) };
        if std::fs::read_link(link).ok().as_deref() != Some(target.as_path()) {
            let _ = std::fs::remove_file(link);
            std::os::unix::fs::symlink(&target, link).with_context(|| format!("linking {}", link.display()))?;
        }
        let abs = if link.is_absolute() { link.to_path_buf() } else { std::env::current_dir()?.join(link) };
        let auto = gcroots(self).join("auto");
        std::fs::create_dir_all(&auto)?;
        let name = blake3::hash(abs.as_os_str().as_encoded_bytes()).to_hex()[..32].to_string();
        let a = auto.join(name);
        let _ = std::fs::remove_file(&a);
        std::os::unix::fs::symlink(&abs, &a)?;
        Ok(())
    }

    /// Every rooted store path; stale indirect roots are dropped.
    pub fn roots(&self) -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        if let Some(system) = crate::boot::in_progress_system(&self.root)? {
            out.insert(system);
        }
        let mut stack = vec![gcroots(self), self.root.join("nix/var/enewald/generations")];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let ft = e.file_type()?;
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_symlink() {
                    let t = std::fs::read_link(&p)?;
                    let indirect = d.ends_with("auto");
                    let target = if indirect {
                        match std::fs::read_link(&t) {
                            Ok(x) => x,
                            Err(_) => {
                                let _ = std::fs::remove_file(&p);
                                continue;
                            }
                        }
                    } else {
                        t
                    };
                    match store_path_of(self, &target) {
                        Some(sp) if self.is_valid(&sp) => {
                            out.insert(sp);
                        }
                        _ if indirect => {
                            let _ = std::fs::remove_file(&p);
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(out)
    }

    /// The live set: closures of the roots and of live paths' derivers.
    pub fn live(&self) -> Result<BTreeSet<String>> {
        let mut live = self.closure(self.roots()?.iter().map(String::as_str))?;
        loop {
            let mut derivers = Vec::new();
            for p in &live {
                if let Some(d) = self.record(p)?.and_then(|r| r.deriver)
                    && !live.contains(&d)
                    && self.is_valid(&d)
                {
                    derivers.push(d);
                }
            }
            if derivers.is_empty() {
                return Ok(live);
            }
            live.extend(self.closure(derivers.iter().map(String::as_str))?);
        }
    }

    /// Delete every store path that isn't live (and leftovers: unregistered
    /// entries, temporary files, abandoned build directories). Needs the
    /// store's lock exclusively. Returns (deleted paths, bytes freed).
    pub fn gc(&self, dry_run: bool) -> Result<(Vec<String>, u64)> {
        hold_shared(self);
        let lock = LOCK.get().and_then(|l| l.as_ref()).context("can't lock the store")?;
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("the store is in use by another enewald (a build or evaluation); try again later");
        }
        let res = (|| {
            let _deployment = self.root.join("enewald-installed").is_file()
                .then(|| crate::boot::BootLock::acquire(&self.root)).transpose()?;
            let live = self.live()?;
            let mut dead = Vec::new();
            let mut freed = 0u64;
            let dir = self.root.join("nix/store");
            for e in std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let path = format!("/nix/store/{name}");
                if live.contains(&path) {
                    continue;
                }
                let registered = super::parse_store_path(&path).is_ok() && self.record(&path).ok().flatten().is_some();
                let leftover = name.starts_with(".tmp-") || !registered;
                if name.starts_with('.') && !leftover {
                    continue;
                }
                freed += du(&e.path());
                if !dry_run {
                    if registered {
                        let (h, _) = super::parse_store_path(&path)?;
                        let _ = std::fs::remove_file(self.root.join("nix/var/enewald/db").join(format!("{h}.json")));
                    }
                    nar::remove_tree(&e.path())?;
                }
                if registered {
                    dead.push(path);
                }
            }
            // Records whose path is gone.
            if let Ok(rd) = std::fs::read_dir(self.root.join("nix/var/enewald/db")) {
                for e in rd.flatten() {
                    let f = e.path();
                    if let Some(h) = f.file_stem().and_then(|s| s.to_str())
                        && let Ok(Some(r)) = std::fs::read(&f).map(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                        && let Some(p) = r["path"].as_str()
                        && !live.contains(p)
                        && std::fs::symlink_metadata(self.real(p)).is_err()
                        && p.contains(h)
                        && !dry_run
                    {
                        let _ = std::fs::remove_file(&f);
                    }
                }
            }
            if !dry_run {
                let _ = nar::remove_tree(&self.root.join("nix/var/enewald/builds"));
            }
            dead.sort();
            Ok((dead, freed))
        })();
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH) };
        res
    }
}

fn du(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else { return 0 };
    if m.is_dir() {
        std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| du(&e.path())).sum::<u64>() + m.len()
    } else {
        m.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gc_keeps_rooted_closures_and_derivers() {
        let t = std::env::temp_dir().join(format!("enewald-gc-{}", std::process::id()));
        let _ = nar::remove_tree(&t);
        let s = Store::new(t.join("root"));
        let mk = |name: &str, body: &str| {
            let d = t.join("src").join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("f"), body).unwrap();
            s.add_tree(&d, name).unwrap()
        };
        let dep = mk("dep", "dep");
        let drv = mk("x.drv", "a derivation");
        let top = mk("top", "top");
        let junk = mk("junk", "junk");
        // top references dep, and was made by drv
        let mut r = s.record(&top).unwrap().unwrap();
        r.references.insert(dep.clone());
        r.deriver = Some(drv.clone());
        s.register(&r).unwrap();
        std::fs::create_dir_all(t.join("links")).unwrap();
        s.add_root(&t.join("links/result"), &top).unwrap();
        assert_eq!(s.roots().unwrap(), BTreeSet::from([top.clone()]));
        let (dead, _) = s.gc(true).unwrap();
        assert_eq!(dead, vec![junk.clone()]);
        assert!(s.is_valid(&junk));
        let (dead, freed) = s.gc(false).unwrap();
        assert_eq!(dead, vec![junk.clone()]);
        assert!(freed > 0);
        assert!(!s.is_valid(&junk) && s.is_valid(&top) && s.is_valid(&dep) && s.is_valid(&drv));
        // Dropping the link drops the root.
        std::fs::remove_file(t.join("links/result")).unwrap();
        let (dead, _) = s.gc(false).unwrap();
        assert_eq!(dead.len(), 3);
        assert!(std::fs::read_dir(s.root.join("nix/store")).unwrap().next().is_none());
        nar::remove_tree(&t).unwrap();
    }
}
