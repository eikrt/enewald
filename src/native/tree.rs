//! `builtin:enewald-tree-v1`: a derivation whose output is a tree of
//! directories, symlinks and small files, described by a JSON spec (the
//! derivation's `spec` attribute). enewald writes it itself, with no build
//! sandbox and no toolchain, so any machine with enewald can produce it: the
//! installer on enewaldOS (which can't build) makes the system for its
//! answers this way, and the host gets the same store path and contents.
//!
//! Its meaning must never change: a change in behaviour is a new builder
//! name (`-v2`), or the same derivation would give different outputs.
//!
//! The spec is `{ "ops": [ ... ] }`, applied in order; paths are relative to
//! the output, and parent directories are made as needed. `@out@` in link
//! targets (and in file text with `"subst": true`) is the output's own path.
//! - `{ "dir": P }`
//! - `{ "link": P, "to": T, "unless_exists": bool, "if_exists": Q }`: like
//!   `ln -sfn`; skipped when P exists (`unless_exists`) or Q doesn't
//! - `{ "file": P, "text": S | "parts": [{ "text": S } | { "from": F }],
//!   "replace": [[A, B], ...], "exec": bool, "subst": bool }`
//! - `{ "copy": P, "from": F }`: a file or a tree (merged into what's there)
//! - `{ "remove": P }`, `{ "chmod": P, "exec": bool }`
//! - `{ "require": F, "msg": S }`: F (a store path, or a path in the
//!   output) must exist;
//!   `{ "absent": P, "msg": S }`: P must not exist in the output
//! - `{ "find": NAME, "under": [F...], "link": [P...], "unless_exists": bool,
//!   "optional": bool }`: the first regular file named NAME
//! - `{ "link_each": P, "from": F, "suffix": S }`: link every entry of F
//!   (that resolves) into P
//! - `{ "farm": [F...] }`: the FHS symlink farm of packages (bin, sbin and
//!   libexec; see `farm` in freebsd-iso.nix's jails); a later package wins
//!   a name two provide
//! - `{ "farm2": [{ "pkg": F, "key": K, "priority": N }...], "report": P }`:
//!   the same farm, but a name two packages provide goes to the lower
//!   priority; at equal priority the build fails (naming the keys and
//!   files). Within one package, a file's own directory wins over the
//!   cross-links (bin/x over sbin/x linked into bin). The files a lower
//!   priority won are listed in P (if given), one line per pair of packages.

use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use std::path::{Path, PathBuf};

pub const BUILDER: &str = "builtin:enewald-tree-v1";

pub fn is_tree(builder: &str) -> bool {
    builder == BUILDER
}

/// Write the tree for `spec` at `dest` (which must not exist), for output
/// path `out`. `real` maps a store path to where it is on this machine.
pub fn build(spec: &str, out: &str, dest: &Path, real: &dyn Fn(&str) -> PathBuf) -> Result<()> {
    let spec: Json = serde_json::from_str(spec).context("the tree spec is not JSON")?;
    let ops = spec["ops"].as_array().context("the tree spec has no ops")?;
    std::fs::create_dir_all(dest)?;
    let t = Tree { out, dest, real };
    for (i, op) in ops.iter().enumerate() {
        t.op(op).with_context(|| format!("tree op {i}: {op}"))?;
    }
    Ok(())
}

struct Tree<'a> {
    out: &'a str,
    dest: &'a Path,
    real: &'a dyn Fn(&str) -> PathBuf,
}

fn s<'j>(op: &'j Json, k: &str) -> Result<&'j str> {
    op[k].as_str().with_context(|| format!("`{k}` must be a string"))
}

fn flag(op: &Json, k: &str) -> bool {
    op[k].as_bool().unwrap_or(false)
}

fn list<'j>(op: &'j Json, k: &str) -> Result<Vec<&'j str>> {
    op[k].as_array()
        .with_context(|| format!("`{k}` must be a list"))?
        .iter()
        .map(|v| v.as_str().with_context(|| format!("`{k}` must be a list of strings")))
        .collect()
}

fn exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

/// Names in a directory (no dotfiles, as a shell glob), in byte order.
fn names(dir: &Path) -> Result<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    v.sort();
    Ok(v)
}

impl Tree<'_> {
    fn at(&self, rel: &str) -> Result<PathBuf> {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() || rel.split('/').any(|c| c == "..") {
            bail!("bad path '{rel}'");
        }
        Ok(self.dest.join(rel))
    }

    fn parent(&self, p: &Path) -> Result<()> {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).with_context(|| format!("making {}", d.display()))?;
        }
        Ok(())
    }

    fn subst(&self, t: &str) -> String {
        t.replace("@out@", self.out)
    }

    /// Does a store path exist, following symlinks through the store
    /// (whose targets are /nix/store paths, wherever the store really is)?
    fn resolves(&self, store_path: &str) -> bool {
        let mut p = store_path.to_string();
        for _ in 0..40 {
            let r = (self.real)(&p);
            match std::fs::symlink_metadata(&r) {
                Err(_) => return false,
                Ok(m) if !m.file_type().is_symlink() => return true,
                Ok(_) => {
                    let Ok(t) = std::fs::read_link(&r) else { return false };
                    let t = t.to_string_lossy().into_owned();
                    p = if t.starts_with('/') {
                        t
                    } else {
                        let parent = Path::new(&p).parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                        format!("{parent}/{t}")
                    };
                }
            }
        }
        false
    }

    /// `ln -sfn to p`: replaces a file or link; into a real directory, the
    /// link goes inside it.
    fn link(&self, p: &Path, to: &str) -> Result<()> {
        self.parent(p)?;
        let p = match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => p.join(Path::new(to).file_name().context("link target has no name")?),
            _ => p.to_path_buf(),
        };
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if m.is_dir() {
                bail!("{} is a directory", p.display());
            }
            std::fs::remove_file(&p)?;
        }
        std::os::unix::fs::symlink(to, &p).with_context(|| format!("linking {}", p.display()))
    }

    fn write(&self, p: &Path, bytes: &[u8], exec: bool) -> Result<()> {
        self.parent(p)?;
        if let Ok(m) = std::fs::symlink_metadata(p) {
            if m.is_dir() {
                bail!("{} is a directory", p.display());
            }
            std::fs::remove_file(p)?;
        }
        std::fs::write(p, bytes).with_context(|| format!("writing {}", p.display()))?;
        set_exec(p, exec)
    }

    fn copy(&self, from: &Path, to: &Path) -> Result<()> {
        let m = std::fs::symlink_metadata(from).with_context(|| format!("reading {}", from.display()))?;
        if m.file_type().is_symlink() {
            return self.link(to, &std::fs::read_link(from)?.to_string_lossy());
        }
        if m.is_dir() {
            if exists(to) && !std::fs::symlink_metadata(to)?.is_dir() {
                std::fs::remove_file(to)?;
            }
            std::fs::create_dir_all(to)?;
            for n in std::fs::read_dir(from)? {
                let n = n?.file_name();
                self.copy(&from.join(&n), &to.join(&n))?;
            }
            return Ok(());
        }
        use std::os::unix::fs::PermissionsExt;
        let exec = m.permissions().mode() & 0o100 != 0;
        self.write(to, &std::fs::read(from)?, exec)
    }

    fn op(&self, op: &Json) -> Result<()> {
        if let Some(p) = op["dir"].as_str() {
            std::fs::create_dir_all(self.at(p)?)?;
        } else if let Some(p) = op["link"].as_str() {
            let at = self.at(p)?;
            if flag(op, "unless_exists") && exists(&at) {
                return Ok(());
            }
            if let Some(q) = op["if_exists"].as_str()
                && !exists(&self.at(q)?)
            {
                return Ok(());
            }
            self.link(&at, &self.subst(s(op, "to")?))?;
        } else if let Some(p) = op["file"].as_str() {
            let mut text: Vec<u8> = Vec::new();
            if let Some(t) = op["text"].as_str() {
                text.extend_from_slice(t.as_bytes());
            } else {
                for part in op["parts"].as_array().context("a file needs text or parts")? {
                    if let Some(t) = part["text"].as_str() {
                        text.extend_from_slice(t.as_bytes());
                    } else {
                        let f = s(part, "from")?;
                        text.extend(std::fs::read((self.real)(f)).with_context(|| format!("reading {f}"))?);
                    }
                }
            }
            if op["replace"].is_array() || flag(op, "subst") {
                let mut t = String::from_utf8(text).context("text to replace in is not UTF-8")?;
                for r in op["replace"].as_array().into_iter().flatten() {
                    let (a, b) = (r[0].as_str().context("replace: [from, to]")?, r[1].as_str().context("replace: [from, to]")?);
                    if !t.contains(a) {
                        bail!("{p}: nothing to replace: {a:?}");
                    }
                    t = t.replace(a, b);
                }
                if flag(op, "subst") {
                    t = self.subst(&t);
                }
                text = t.into_bytes();
            }
            self.write(&self.at(p)?, &text, flag(op, "exec"))?;
        } else if let Some(p) = op["copy"].as_str() {
            let f = s(op, "from")?;
            self.copy(&(self.real)(f), &self.at(p)?)?;
        } else if let Some(p) = op["remove"].as_str() {
            let at = self.at(p)?;
            match std::fs::symlink_metadata(&at) {
                Ok(m) if m.is_dir() => std::fs::remove_dir_all(&at)?,
                Ok(_) => std::fs::remove_file(&at)?,
                Err(_) => {}
            }
        } else if let Some(p) = op["chmod"].as_str() {
            set_exec(&self.at(p)?, flag(op, "exec"))?;
        } else if let Some(f) = op["require"].as_str() {
            let ok = if f.starts_with("/nix/store/") { self.resolves(f) } else { exists(&self.at(f)?) };
            if !ok {
                bail!("enewald: {}", s(op, "msg").unwrap_or("missing"));
            }
        } else if let Some(p) = op["absent"].as_str() {
            if exists(&self.at(p)?) {
                bail!("enewald: {}", s(op, "msg").unwrap_or("already there"));
            }
        } else if let Some(name) = op["find"].as_str() {
            let found = list(op, "under")?.into_iter().find_map(|u| find_file(&(self.real)(u), u, name));
            let Some(found) = found else {
                if flag(op, "optional") {
                    return Ok(());
                }
                bail!("enewald: no {name} in {}", list(op, "under")?.join(" "));
            };
            for p in list(op, "link")? {
                let at = self.at(p)?;
                if flag(op, "unless_exists") && exists(&at) {
                    continue;
                }
                self.link(&at, &found)?;
            }
        } else if let Some(p) = op["link_each"].as_str() {
            let from = s(op, "from")?;
            let suffix = op["suffix"].as_str().unwrap_or("");
            let dir = (self.real)(from);
            std::fs::create_dir_all(self.at(p)?)?;
            if !dir.is_dir() {
                return Ok(());
            }
            for n in names(&dir)? {
                let src = format!("{from}/{n}");
                if n.ends_with(suffix) && self.resolves(&src) {
                    self.link(&self.at(&format!("{p}/{n}"))?, &src)?;
                }
            }
        } else if let Some(entries) = op["farm2"].as_array() {
            self.farm2(entries, op["report"].as_str())?;
        } else if op.get("farm").is_some() {
            for d in ["bin", "sbin", "usr/bin", "usr/sbin", "usr/libexec", "libexec", "etc", "usr/share/misc"] {
                std::fs::create_dir_all(self.at(d)?)?;
            }
            // FreeBSD packages in nixpkgs install everything to bin/, while
            // scripts expect /usr/sbin/syslogd etc.: every program everywhere.
            const SUBS: [(&str, &[&str]); 3] = [
                ("bin", &["bin", "usr/bin", "sbin", "usr/sbin"]),
                ("sbin", &["sbin", "usr/sbin", "bin", "usr/bin"]),
                ("libexec", &["libexec", "usr/libexec"]),
            ];
            for pkg in list(op, "farm")? {
                for (sub, dirs) in SUBS {
                    let dir = (self.real)(&format!("{pkg}/{sub}"));
                    if !dir.is_dir() {
                        continue;
                    }
                    for n in names(&dir)? {
                        let src = format!("{pkg}/{sub}/{n}");
                        if !self.resolves(&src) {
                            continue;
                        }
                        for d in dirs {
                            self.link(&self.at(&format!("{d}/{n}"))?, &src)?;
                        }
                    }
                }
            }
        } else {
            bail!("unknown tree op");
        }
        Ok(())
    }
}

/// Where the farm links each directory of a package. FreeBSD packages in
/// nixpkgs install everything to bin/, while scripts expect /usr/sbin/syslogd
/// etc.: every program everywhere. The first directory is the file's own.
const FARM_SUBS: [(&str, &[&str]); 3] = [
    ("bin", &["bin", "usr/bin", "sbin", "usr/sbin"]),
    ("sbin", &["sbin", "usr/sbin", "bin", "usr/bin"]),
    ("libexec", &["libexec", "usr/libexec"]),
];

/// One package's claim on a farm path.
struct Claim<'e> {
    pkg: &'e str,
    priority: u64,
    key: &'e str,
    /// 0: the path is in the file's own directory; more: a cross-link
    rank: usize,
    src: String,
}

impl Tree<'_> {
    fn farm2(&self, entries: &[Json], report: Option<&str>) -> Result<()> {
        for d in ["bin", "sbin", "usr/bin", "usr/sbin", "usr/libexec", "libexec", "etc", "usr/share/misc"] {
            std::fs::create_dir_all(self.at(d)?)?;
        }
        // path -> the claims on it, one per package (its best rank)
        let mut claims: std::collections::BTreeMap<String, Vec<Claim>> = Default::default();
        for e in entries {
            let pkg = s(e, "pkg")?;
            let key = s(e, "key")?;
            let priority = e["priority"].as_u64().with_context(|| format!("farm2: {key}: no priority"))?;
            for (sub, dirs) in FARM_SUBS {
                let dir = (self.real)(&format!("{pkg}/{sub}"));
                if !dir.is_dir() {
                    continue;
                }
                for n in names(&dir)? {
                    let src = format!("{pkg}/{sub}/{n}");
                    if !self.resolves(&src) {
                        continue;
                    }
                    for (rank, d) in dirs.iter().enumerate() {
                        let v = claims.entry(format!("{d}/{n}")).or_default();
                        let claim = Claim { pkg, priority, key, rank, src: src.clone() };
                        match v.iter_mut().find(|c| c.pkg == pkg) {
                            Some(c) if c.rank <= rank => {}
                            Some(c) => *c = claim,
                            None => v.push(claim),
                        }
                    }
                }
            }
        }
        // (tie keys) -> names; (winner, loser) -> names
        let mut ties: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> = Default::default();
        let mut shadowed: std::collections::BTreeMap<(String, String), std::collections::BTreeSet<String>> = Default::default();
        let name_of = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
        for (path, mut v) in claims {
            v.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.key.cmp(b.key)).then(a.pkg.cmp(b.pkg)));
            let best = v[0].priority;
            let top: Vec<&Claim> = v.iter().filter(|c| c.priority == best).collect();
            if top.len() > 1 {
                let who: Vec<String> = top.iter().map(|c| format!("{} ({})", c.key, c.priority)).collect();
                ties.entry(who.join(" and ")).or_default().insert(name_of(&path));
                continue;
            }
            for c in &v[1..] {
                shadowed
                    .entry((format!("{} ({})", v[0].key, v[0].priority), format!("{} ({})", c.key, c.priority)))
                    .or_default()
                    .insert(name_of(&path));
            }
            self.link(&self.at(&path)?, &v[0].src)?;
        }
        if !ties.is_empty() {
            let lines: Vec<String> = ties
                .iter()
                .map(|(who, ns)| {
                    let ns: Vec<&str> = ns.iter().map(String::as_str).collect();
                    let more = ns.len().saturating_sub(8);
                    format!(
                        "  {who}: {}{}",
                        ns[..ns.len().min(8)].join(" "),
                        if more > 0 { format!(" and {more} more") } else { String::new() }
                    )
                })
                .collect();
            bail!(
                "enewald: packages with the same priority provide the same programs:\n{}\n                 Set `priority = {{ <package> = N }}` in the config for one of them (lower wins; packages are 100, FreeBSD base 50). \
                 Every package stays reachable under its own store path.",
                lines.join("\n")
            );
        }
        if let Some(r) = report {
            let mut text = String::new();
            for ((win, lose), ns) in &shadowed {
                text.push_str(&format!("{win} over {lose}: {}\n", ns.iter().cloned().collect::<Vec<_>>().join(" ")));
            }
            self.write(&self.at(r)?, text.as_bytes(), false)?;
        }
        Ok(())
    }
}

/// The first regular file named `name` under `real` (depth first, in byte
/// order), as a path under `store` (`real`'s store path).
fn find_file(real: &Path, store: &str, name: &str) -> Option<String> {
    let m = std::fs::symlink_metadata(real).ok()?;
    if m.is_file() {
        return (Path::new(store).file_name()? == name).then(|| store.to_string());
    }
    if !m.is_dir() {
        return None;
    }
    let mut v: Vec<String> = std::fs::read_dir(real).ok()?.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect();
    v.sort();
    v.into_iter().find_map(|n| find_file(&real.join(&n), &format!("{store}/{n}"), name))
}

fn set_exec(p: &Path, exec: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::symlink_metadata(p).with_context(|| format!("chmod {}: missing", p.display()))?;
    if m.file_type().is_symlink() {
        return Ok(());
    }
    let mode = if m.is_dir() { 0o755 } else if exec { 0o755 } else { 0o644 };
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_tree_from_ops() {
        let base = std::env::temp_dir().join(format!("enewald-tree-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // a fake store: /nix/store/<h>-pkg -> base/store/<h>-pkg
        let store = base.join("store");
        let pkg = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg";
        let base_pkg = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-base";
        let real = |p: &str| store.join(p.trim_start_matches("/nix/store/"));
        for (p, files) in [(pkg, vec!["bin/ls", "bin/id", "libexec/getty", "etc/init.d/x", "boot/kernel/kernel", "boot/kernel/a.ko"]),
                           (base_pkg, vec!["bin/id", "sbin/init", "login.conf"])] {
            for f in files {
                let r = real(&format!("{p}/{f}"));
                std::fs::create_dir_all(r.parent().unwrap()).unwrap();
                std::fs::write(&r, format!("{f}\n")).unwrap();
            }
        }
        std::os::unix::fs::symlink("/nix/store/missing-x/bin/y", real(&format!("{pkg}/bin/dangling"))).unwrap();
        std::fs::write(real(&format!("{base_pkg}/login.conf")), "default:\\\n\t:x:\n").unwrap();
        let out = "/nix/store/cccccccccccccccccccccccccccccccc-system";
        let spec = json!({ "ops": [
            { "farm": [pkg, base_pkg] },
            { "find": "init", "under": [pkg, base_pkg], "link": ["sbin/init", "init"] },
            { "find": "getty", "under": [pkg], "link": ["usr/libexec/getty"], "unless_exists": true },
            { "copy": "etc", "from": format!("{pkg}/etc") },
            { "absent": "etc/init.d/web", "msg": "web exists" },
            { "file": "etc/init.d/web", "text": "#!/bin/sh\necho @out@\n", "exec": true },
            { "file": "bin/enewald-x", "text": "#!/bin/sh\nexec @out@/bin/y\n", "exec": true, "subst": true },
            { "link": "sbin/enewald-x", "to": "@out@/bin/enewald-x" },
            { "link": "etc/runlevels/boot/x", "to": "/etc/init.d/x", "if_exists": "etc/init.d/x" },
            { "link": "etc/runlevels/boot/nope", "to": "/etc/init.d/nope", "if_exists": "etc/init.d/nope" },
            { "file": "etc/login.conf", "parts": [{ "from": format!("{base_pkg}/login.conf") }, { "text": "# more\n" }],
              "replace": [["default:\\\n", "default:\\\n\t:lang=fi_FI.UTF-8:\\\n"]] },
            { "link_each": "kernel", "from": format!("{pkg}/boot/kernel"), "suffix": ".ko" },
            { "require": format!("{pkg}/boot/kernel/kernel"), "msg": "no kernel" },
        ]});
        let dest = base.join("out");
        build(&spec.to_string(), out, &dest, &real).unwrap();
        let rl = |p: &str| std::fs::read_link(dest.join(p)).unwrap().to_string_lossy().into_owned();
        assert_eq!(rl("usr/sbin/ls"), format!("{pkg}/bin/ls"));
        assert_eq!(rl("bin/id"), format!("{base_pkg}/bin/id"), "later packages win");
        assert!(!dest.join("bin/dangling").exists() && std::fs::symlink_metadata(dest.join("bin/dangling")).is_err(), "dangling links are skipped");
        assert_eq!(rl("init"), format!("{base_pkg}/sbin/init"));
        assert_eq!(rl("usr/libexec/getty"), format!("{pkg}/libexec/getty"), "the farm made it");
        assert_eq!(std::fs::read_to_string(dest.join("bin/enewald-x")).unwrap(), format!("#!/bin/sh\nexec {out}/bin/y\n"));
        assert_eq!(std::fs::read_to_string(dest.join("etc/init.d/web")).unwrap(), "#!/bin/sh\necho @out@\n", "no subst without asking");
        assert_eq!(rl("sbin/enewald-x"), format!("{out}/bin/enewald-x"));
        assert_eq!(rl("etc/runlevels/boot/x"), "/etc/init.d/x");
        assert!(std::fs::symlink_metadata(dest.join("etc/runlevels/boot/nope")).is_err());
        assert_eq!(std::fs::read_to_string(dest.join("etc/login.conf")).unwrap(), "default:\\\n\t:lang=fi_FI.UTF-8:\\\n\t:x:\n# more\n");
        assert_eq!(rl("kernel/a.ko"), format!("{pkg}/boot/kernel/a.ko"));
        assert!(std::fs::symlink_metadata(dest.join("kernel/kernel")).is_err(), "only the suffix");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dest.join("etc/init.d/web")).unwrap().permissions().mode() & 0o111, 0o111);
        // errors: a failed require or absent, a missing replace
        for bad in [json!({ "require": format!("{pkg}/nope"), "msg": "image.timezone: no time zone" }),
                    json!({ "absent": "bin", "msg": "taken" }),
                    json!({ "file": "x", "text": "a", "replace": [["b", "c"]] })] {
            let d = base.join("bad");
            let _ = std::fs::remove_dir_all(&d);
            let e = build(&json!({ "ops": [{ "dir": "bin" }, bad] }).to_string(), out, &d, &real).unwrap_err();
            assert!(format!("{e:#}").contains("tree op 1"), "{e:#}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn farm2_resolves_by_priority() {
        let base = std::env::temp_dir().join(format!("enewald-farm2-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let store = base.join("store");
        let real = |p: &str| store.join(p.trim_start_matches("/nix/store/"));
        let gnu = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-coreutils";
        let bsd = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-bins";
        let h1 = "/nix/store/cccccccccccccccccccccccccccccccc-hello";
        let h2 = "/nix/store/dddddddddddddddddddddddddddddddd-hello";
        let both = "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-both";
        for (p, files) in [(gnu, vec!["bin/ls", "bin/id", "bin/tac"]), (bsd, vec!["bin/ls", "bin/id"]),
                           (h1, vec!["bin/hello"]), (h2, vec!["bin/hello"]), (both, vec!["bin/x", "sbin/x"])] {
            for f in files {
                let r = real(&format!("{p}/{f}"));
                std::fs::create_dir_all(r.parent().unwrap()).unwrap();
                std::fs::write(&r, format!("{p}/{f}\n")).unwrap();
            }
        }
        let out = "/nix/store/ffffffffffffffffffffffffffffffff-system";
        let entry = |pkg: &str, key: &str, priority: u64| json!({ "pkg": pkg, "key": key, "priority": priority });
        let farm = |entries: Vec<Json>, dest: &str| {
            let spec = json!({ "ops": [{ "farm2": entries, "report": "etc/enewald/shadowed" }] });
            let d = base.join(dest);
            build(&spec.to_string(), out, &d, &real).map(|_| d)
        };
        // base (50) over GNU (100), whatever the order; hello_nix (10) over hello (100)
        let d = farm(vec![entry(bsd, "bins", 50), entry(gnu, "coreutils", 100), entry(h1, "hello", 100), entry(h2, "hello_nix", 10), entry(both, "both", 100)], "ok").unwrap();
        let rl = |p: &str| std::fs::read_link(d.join(p)).unwrap().to_string_lossy().into_owned();
        assert_eq!(rl("bin/ls"), format!("{bsd}/bin/ls"));
        assert_eq!(rl("usr/sbin/id"), format!("{bsd}/bin/id"));
        assert_eq!(rl("bin/tac"), format!("{gnu}/bin/tac"), "nobody else has it");
        assert_eq!(rl("bin/hello"), format!("{h2}/bin/hello"));
        assert_eq!(rl("bin/x"), format!("{both}/bin/x"), "a file's own directory wins within a package");
        assert_eq!(rl("sbin/x"), format!("{both}/sbin/x"));
        assert_eq!(
            std::fs::read_to_string(d.join("etc/enewald/shadowed")).unwrap(),
            "bins (50) over coreutils (100): id ls\nhello_nix (10) over hello (100): hello\n"
        );
        // a tie fails, naming both keys and the program
        let e = farm(vec![entry(h1, "hello", 100), entry(h2, "hello_nix", 100)], "tie").unwrap_err();
        let e = format!("{e:#}");
        assert!(e.contains("hello (100) and hello_nix (100): hello"), "{e}");
        assert!(e.contains("priority = { <package> = N }"), "{e}");
        std::fs::remove_dir_all(&base).unwrap();
    }
}
