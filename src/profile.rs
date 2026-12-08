//! Image profiles: the generations of a bootable image, kept on the build host.
//!
//! A profile lives in `$XDG_STATE_HOME/enewald/profiles/<name>/` (default
//! `~/.local/state`): `generations.json` lists each generation's system store
//! path, and `system-<n>` / `image` are Nix GC roots. Every image built for a
//! profile carries all of its generations (see image/freebsd-iso.nix); the
//! loader menu boots any of them, and the profile's default decides which one
//! boots without a choice.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value as Json};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct Generation {
    pub n: u32,
    /// the system store path (`<name>-system-<arch>`)
    pub system: String,
    /// seconds since the epoch when it was added
    pub time: u64,
}

#[derive(Debug, Default)]
pub struct Profile {
    pub dir: PathBuf,
    /// the generation that boots by default
    pub default: Option<u32>,
    pub generations: Vec<Generation>,
}

/// What a build does to the profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// add the config's system as a new generation (unless it equals the
    /// newest one) and make it the default
    Switch,
    /// make the generation before the current default the default
    Rollback,
    /// make generation n the default
    Select(u32),
}

pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/state"));
    base.join("enewald/profiles")
}

pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) || name.starts_with('.') {
        bail!("profile name '{name}': use letters, digits, '.', '_' and '-'");
    }
    Ok(())
}

impl Profile {
    pub fn load(name: &str) -> Result<Profile> {
        check_name(name)?;
        Self::load_dir(&state_dir().join(name))
    }

    pub fn load_dir(dir: &Path) -> Result<Profile> {
        let file = dir.join("generations.json");
        let v: Json = match std::fs::read(&file) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("reading {}", file.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
            Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
        };
        let bad = || anyhow::anyhow!("{}: malformed generation entry", file.display());
        let mut generations = Vec::new();
        for g in v["generations"].as_array().cloned().unwrap_or_default() {
            generations.push(Generation {
                n: g["n"].as_u64().ok_or_else(bad)? as u32,
                system: g["system"].as_str().ok_or_else(bad)?.to_string(),
                time: g["time"].as_u64().unwrap_or(0),
            });
        }
        Ok(Profile { dir: dir.to_path_buf(), default: v["default"].as_u64().map(|n| n as u32), generations })
    }

    pub fn save(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir).with_context(|| format!("creating {}", self.dir.display()))?;
        let file = self.dir.join("generations.json");
        let tmp = file.with_extension("json.tmp");
        let gens: Vec<Json> =
            self.generations.iter().map(|g| json!({ "n": g.n, "system": g.system, "time": g.time })).collect();
        let v = json!({ "default": self.default, "generations": gens });
        std::fs::write(&tmp, serde_json::to_string_pretty(&v)? + "\n")?;
        std::fs::rename(&tmp, &file)?;
        Ok(())
    }

    pub fn newest(&self) -> Option<&Generation> {
        self.generations.iter().max_by_key(|g| g.n)
    }

    pub fn next_n(&self) -> u32 {
        self.newest().map_or(1, |g| g.n + 1)
    }

    pub fn get(&self, n: u32) -> Option<&Generation> {
        self.generations.iter().find(|g| g.n == n)
    }

    /// The default generation for `action`, before the build. For Switch it's
    /// decided after instantiation (a new generation, or the newest if the
    /// system is unchanged).
    pub fn target(&self, action: Action) -> Result<Option<u32>> {
        match action {
            Action::Switch => Ok(None),
            Action::Select(n) => {
                if self.get(n).is_none() {
                    bail!("profile {}: no generation {n} (have: {})", self.dir.display(), self.list());
                }
                Ok(Some(n))
            }
            Action::Rollback => {
                let cur = self.default.or(self.newest().map(|g| g.n));
                let Some(cur) = cur else { bail!("profile {}: no generations to roll back", self.dir.display()) };
                match self.generations.iter().filter(|g| g.n < cur).map(|g| g.n).max() {
                    Some(n) => Ok(Some(n)),
                    None => bail!("profile {}: generation {cur} is the oldest; nothing to roll back to", self.dir.display()),
                }
            }
        }
    }

    fn list(&self) -> String {
        let v: Vec<String> = self.generations.iter().map(|g| g.n.to_string()).collect();
        if v.is_empty() { "none".into() } else { v.join(", ") }
    }

    /// `image` fields for the image builder: the generations to carry, whether
    /// to add the config's own system, and the default.
    pub fn image_spec(&self, add_current: bool, default: Option<u32>) -> Json {
        let gens: Vec<Json> = self.generations.iter().map(|g| json!({ "n": g.n, "system": g.system })).collect();
        let mut o = json!({ "generations": gens, "add_current": add_current });
        if let Some(n) = default {
            o["default_generation"] = json!(n);
        }
        o
    }

    /// Record a built image: the new generation (if added), the default, and
    /// GC roots for every system and the image.
    pub fn record(&mut self, added: Option<&str>, default: u32, image_out: &str) -> Result<()> {
        if let Some(system) = added {
            let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            self.generations.push(Generation { n: default, system: system.to_string(), time });
        }
        self.default = Some(default);
        self.save()?;
        for g in &self.generations {
            gc_root(&self.dir.join(format!("system-{}", g.n)), &g.system)?;
        }
        gc_root(&self.dir.join("image"), image_out)?;
        Ok(())
    }
}

/// An indirect GC root: `link` -> `path`, registered with Nix.
fn gc_root(link: &Path, path: &str) -> Result<()> {
    if std::fs::read_link(link).is_ok_and(|t| t == Path::new(path)) {
        return Ok(());
    }
    let _ = std::fs::remove_file(link);
    if let Some(store) = crate::native::active() {
        return store.add_root(link, path);
    }
    let out = crate::lock::nix("nix-store")
        .args(["--realise", path, "--add-root"])
        .arg(link)
        .arg("--indirect")
        .output()
        .context("running nix-store --add-root")?;
    if !out.status.success() {
        bail!("nix-store --add-root {}: {}", link.display(), String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generation(n: u32) -> Generation {
        Generation { n, system: format!("/nix/store/{n:0>32}-enewaldOS-system-aarch64"), time: 0 }
    }

    #[test]
    fn rollback_and_select() {
        let mut p = Profile { dir: "/nonexistent".into(), default: None, generations: vec![] };
        assert!(p.target(Action::Rollback).is_err());
        assert_eq!(p.next_n(), 1);
        p.generations = vec![generation(1), generation(2), generation(4)];
        // default unset: the newest is current
        assert_eq!(p.target(Action::Rollback).unwrap(), Some(2));
        p.default = Some(2);
        assert_eq!(p.target(Action::Rollback).unwrap(), Some(1));
        p.default = Some(1);
        assert!(p.target(Action::Rollback).unwrap_err().to_string().contains("oldest"));
        assert_eq!(p.target(Action::Select(4)).unwrap(), Some(4));
        assert!(p.target(Action::Select(3)).unwrap_err().to_string().contains("have: 1, 2, 4"));
        assert_eq!(p.next_n(), 5);
        assert_eq!(p.target(Action::Switch).unwrap(), None);
        let s = p.image_spec(false, Some(2));
        assert_eq!(s["generations"][2]["n"], 4);
        assert_eq!((s["add_current"].clone(), s["default_generation"].clone()), (json!(false), json!(2)));
    }

    #[test]
    fn names_and_round_trip() {
        assert!(check_name("enewaldOS").is_ok());
        for bad in ["", "../x", ".hidden", "a/b", "a b"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        let dir = std::env::temp_dir().join(format!("enewald-profile-test-{}", std::process::id()));
        let mut p = Profile::load_dir(&dir).unwrap();
        p.generations.push(generation(1));
        p.default = Some(1);
        p.save().unwrap();
        let q = Profile::load_dir(&dir).unwrap();
        assert_eq!((q.default, q.generations.clone()), (Some(1), vec![generation(1)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
