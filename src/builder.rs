//! enewald's own Linux builders (bootstrap2.md, Phase 3; image/linux-builder.nix).
//!
//! A builder VM runs from its working directory,
//! `$XDG_DATA_HOME/enewald/builders/<name>/` (default `~/.local/share`). The
//! launcher writes `builder.json` there (`name`, `sshPort`, `system`) next to
//! the user's ssh key (`ssh/builder_ed25519`) and the VM's pinned host key
//! (`ssh/known_hosts`). enewald finds a running builder for a system there, and
//! talks to its Nix over `ssh-ng://builder@localhost`.
//!
//! While one runs, every Nix command enewald starts (`lock::nix`) builds that
//! system on it: [`machines`] becomes the daemon's `builders`, in place of
//! `/etc/nix/machines` (nix-darwin's builder). `ENEWALD_NO_BUILDER=1` turns
//! both off.

use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where builders keep signing keys (mode 700, owned by `builder`).
pub const KEY_DIR: &str = "/var/lib/enewald/keys";
/// GC roots for published paths: `<name>/<record id>/<basename>`.
pub const ROOT_DIR: &str = "/var/lib/enewald/cache-roots";

fn key_file(name: &str) -> String {
    format!("{KEY_DIR}/{name}.sec")
}

fn check_key_name(name: &str) -> Result<()> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        bail!("key name '{name}': use letters, digits, '-', '_' and '.'");
    }
    Ok(())
}

fn safe(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.@".contains(c) { c } else { '_' }).collect()
}

/// The running builder called `name`.
pub fn named(name: &str) -> Result<Builder> {
    let b = known().into_iter().find(|b| b.name == name).with_context(|| format!("no builder '{name}' (see `enewald builder`)"))?;
    if !up().iter().any(|u| u.name == name) {
        bail!("builder '{name}' doesn't answer; it holds the cache's signing key (see `enewald builder`)");
    }
    Ok(b)
}

#[derive(Clone, Debug)]
pub struct Builder {
    pub name: String,
    pub dir: PathBuf,
    pub port: u16,
    pub system: String,
    pub max_jobs: u64,
    /// `ssh-ed25519 AAAA...`, pinned in the image
    pub host_key: String,
}

pub fn root() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/share"));
    base.join("enewald/builders")
}

/// Every builder that has been launched here (running or not).
pub fn known() -> Vec<Builder> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(root()).into_iter().flatten().flatten() {
        let Ok(b) = std::fs::read(e.path().join("builder.json")) else { continue };
        let Ok(j) = serde_json::from_slice::<Json>(&b) else { continue };
        let (Some(name), Some(port), Some(system)) = (j["name"].as_str(), j["sshPort"].as_u64(), j["system"].as_str()) else { continue };
        v.push(Builder {
            name: name.into(),
            dir: e.path(),
            port: port as u16,
            system: system.into(),
            max_jobs: j["maxJobs"].as_u64().unwrap_or(1),
            host_key: j["hostKey"].as_str().unwrap_or_default().into(),
        });
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// The builders that answer over ssh right now (probed once per process).
fn up() -> &'static [Builder] {
    static UP: std::sync::OnceLock<Vec<Builder>> = std::sync::OnceLock::new();
    UP.get_or_init(|| {
        if std::env::var_os("ENEWALD_NO_BUILDER").is_some_and(|v| v != "0") {
            return Vec::new();
        }
        known()
            .into_iter()
            .filter(|b| b.ssh().args(["-o", "ConnectTimeout=3", "true"]).output().is_ok_and(|o| o.status.success()))
            .collect()
    })
}

/// A builder for `system` that answers over ssh right now.
pub fn running(system: &str) -> Option<Builder> {
    up().iter().find(|b| b.system == system).cloned()
}

/// Nix's `builders` value for the running builders (machines-file syntax,
/// `;`-separated), if any run. The daemon (root) reads the user's key.
pub fn machines() -> Option<String> {
    let lines: Vec<String> = up()
        .iter()
        .map(|b| {
            format!(
                "ssh-ng://builder@localhost:{} {} {} {} 1 nixos-test,benchmark,big-parallel,kvm - {}",
                b.port,
                b.system,
                b.dir.join("ssh/builder_ed25519").display(),
                b.max_jobs,
                crate::lock::base64(format!("{}\n", b.host_key).as_bytes())
            )
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join(" ; "))
}

impl Builder {
    fn ssh_opts(&self) -> Vec<String> {
        vec![
            "-p".into(),
            self.port.to_string(),
            "-i".into(),
            self.dir.join("ssh/builder_ed25519").display().to_string(),
            "-o".into(),
            format!("UserKnownHostsFile={}", self.dir.join("ssh/known_hosts").display()),
            "-o".into(),
            "BatchMode=yes".into(),
        ]
    }

    /// `ssh ... builder@localhost`; append the remote command.
    pub fn ssh(&self) -> Command {
        let mut c = Command::new("ssh");
        c.args(self.ssh_opts()).arg("builder@localhost");
        c
    }

    /// Run a shell command on the builder; its stdout.
    pub fn run(&self, cmd: &str) -> Result<String> {
        let out = self.ssh().arg(cmd).output().with_context(|| format!("ssh to builder {}", self.name))?;
        if !out.status.success() {
            bail!("on builder {}: {cmd}: {}", self.name, String::from_utf8_lossy(&out.stderr).trim_end());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Run a shell command on the builder with `input` on its stdin.
    pub fn run_with(&self, cmd: &str, input: &[u8]) -> Result<String> {
        use std::io::Write;
        let mut c = self
            .ssh()
            .arg(cmd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .with_context(|| format!("ssh to builder {}", self.name))?;
        c.stdin.take().expect("piped").write_all(input)?;
        let out = c.wait_with_output()?;
        if !out.status.success() {
            bail!("on builder {}: {cmd}: {}", self.name, String::from_utf8_lossy(&out.stderr).trim_end());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn sshopts_env(&self) -> Result<String> {
        let opts = self.ssh_opts();
        if opts.iter().any(|o| o.contains(char::is_whitespace)) {
            bail!("builder directory {} contains whitespace (NIX_SSHOPTS can't quote it)", self.dir.display());
        }
        Ok(opts.join(" "))
    }

    /// Create the signing key `name` on the builder unless it exists; its
    /// public key. The secret never leaves the VM (`KEY_DIR`, mode 600).
    pub fn ensure_key(&self, name: &str) -> Result<String> {
        check_key_name(name)?;
        let k = key_file(name);
        let out = self.run(&format!(
            "set -e; umask 077; mkdir -p {KEY_DIR}; test -e {k} || nix --extra-experimental-features nix-command key generate-secret --key-name {name} > {k}; \
             nix --extra-experimental-features nix-command key convert-secret-to-public < {k}"
        ))?;
        Ok(out.trim().to_string())
    }

    /// Sign store paths with the builder's key and bring the signatures into
    /// the local store (`nix store copy-sigs`): the paths are copied there
    /// (or substituted by it), signed in its store, and only the signatures
    /// come back.
    pub fn sign_paths(&self, key: &str, paths: &[String]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        self.copy_to(&refs)?;
        self.run_with(
            &format!("xargs nix --extra-experimental-features nix-command store sign --key-file {}", key_file(key)),
            (paths.join("\n") + "\n").as_bytes(),
        )?;
        for chunk in paths.chunks(500) {
            let out = crate::lock::nix("nix")
                .args(["--extra-experimental-features", "nix-command", "store", "copy-sigs", "--substituter", "ssh-ng://builder@localhost"])
                .args(chunk)
                .env("NIX_SSHOPTS", self.sshopts_env()?)
                .output()
                .context("running nix store copy-sigs")?;
            if !out.status.success() {
                bail!("nix store copy-sigs from builder {}: {}", self.name, String::from_utf8_lossy(&out.stderr).trim_end());
            }
        }
        Ok(())
    }

    /// Sign narinfo fingerprints with the builder's key (`enewald
    /// sign-fingerprints` in the VM): for a native store, whose paths the
    /// builder doesn't have. One signature per fingerprint, in order.
    pub fn sign_fingerprints(&self, key: &str, fps: &[String]) -> Result<Vec<String>> {
        if fps.is_empty() {
            return Ok(vec![]);
        }
        let out = self
            .run_with(&format!("enewald sign-fingerprints --key-file {}", key_file(key)), (fps.join("\n") + "\n").as_bytes())
            .context("signing on the builder (its enewald needs `sign-fingerprints`: `enewald switch builder.lua ...`)")?;
        let sigs: Vec<String> = out.lines().map(str::to_string).collect();
        if sigs.len() != fps.len() {
            bail!("builder {}: {} signatures for {} fingerprints", self.name, sigs.len(), fps.len());
        }
        Ok(sigs)
    }

    /// Sign a claim or revocation (JSON) with the builder's key, by the
    /// enewald inside the VM (`enewald sign-json`).
    pub fn sign_json(&self, key: &str, claim: &Json) -> Result<Json> {
        let out = self.run_with(&format!("enewald sign-json --key-file {}", key_file(key)), &serde_json::to_vec(claim)?)?;
        serde_json::from_str(&out).context("enewald sign-json on the builder: not JSON")
    }

    /// GC roots in the builder's store for one publish record (`id`, under
    /// `name`), so what harmonia serves stays alive.
    pub fn root(&self, name: &str, id: &str, paths: &[String]) -> Result<()> {
        let dir = format!("{ROOT_DIR}/{}/{}", safe(name), safe(id));
        let mut cmd = format!("set -e; mkdir -p {dir}");
        for p in paths {
            let b = crate::store::basename(p);
            cmd += &format!("; nix-store --realise {p} --add-root {dir}/{b} >/dev/null");
        }
        self.run(&cmd)?;
        Ok(())
    }

    /// Drop the roots of publish records not in `keep` (`name/id`).
    pub fn prune_roots(&self, keep: &[String]) -> Result<Vec<String>> {
        let list: Vec<String> = keep.iter().map(|k| k.split_once('/').map(|(n, i)| format!("{}/{}", safe(n), safe(i))).unwrap_or_default()).collect();
        let out = self.run_with(
            &format!("cd {ROOT_DIR} 2>/dev/null || exit 0; keep=$(cat); for d in */*; do [ -d \"$d\" ] || continue; case \"\n$keep\n\" in *\"\n$d\n\"*) ;; *) rm -rf \"$d\"; echo \"$d\";; esac; done"),
            list.join("\n").as_bytes(),
        )?;
        Ok(out.lines().map(str::to_string).collect())
    }

    /// Delete paths from the builder's store (a revocation), best effort:
    /// what something still needs stays. Returns the paths still there.
    pub fn delete_paths(&self, paths: &[String]) -> Result<Vec<String>> {
        let cmd = format!(
            "while read -r p; do b=${{p#/nix/store/}}; rm -f {ROOT_DIR}/*/*/\"$b\"; \
             nix-store --delete \"$p\" >/dev/null 2>&1; [ -e \"$p\" ] && echo \"$p\"; done; true"
        );
        let out = self.run_with(&cmd, (paths.join("\n") + "\n").as_bytes())?;
        Ok(out.lines().map(str::to_string).collect())
    }

    /// Copy store paths (and their closures) to the builder's store; what the
    /// builder can substitute, it fetches itself. Unsigned local builds are
    /// sent as they are (`--no-check-sigs`; the builder user is trusted): we
    /// own the VM, and these are the bytes to be checked.
    pub fn copy_to(&self, paths: &[&str]) -> Result<()> {
        let opts = self.ssh_opts();
        if opts.iter().any(|o| o.contains(char::is_whitespace)) {
            bail!("builder directory {} contains whitespace (NIX_SSHOPTS can't quote it)", self.dir.display());
        }
        let out = crate::lock::nix("nix")
            .args(["--extra-experimental-features", "nix-command", "copy", "--no-check-sigs", "--substitute-on-destination", "--to", "ssh-ng://builder@localhost"])
            .args(paths)
            .env("NIX_SSHOPTS", opts.join(" "))
            .output()
            .context("running nix copy")?;
        if !out.status.success() {
            bail!("nix copy to builder {}: {}", self.name, String::from_utf8_lossy(&out.stderr).trim_end());
        }
        Ok(())
    }
}

/// `enewald builder`: each known builder, whether it answers, what it runs,
/// and its disk.
pub fn status(json: bool) -> Result<()> {
    let mut rows = Vec::new();
    for b in known() {
        let up = up().iter().any(|u| u.name == b.name);
        let mut row = serde_json::json!({ "name": b.name, "system": b.system, "port": b.port, "dir": b.dir, "up": up });
        // The profile named after the builder (src/profile.rs): its default.
        if let Ok(p) = crate::profile::Profile::load(&b.name) {
            let default = p.default.and_then(|n| p.get(n)).map(|g| (g.n, g.system.clone()));
            if let Some((n, sys)) = &default {
                row["defaultGeneration"] = serde_json::json!(n);
                if let Ok(t) = std::fs::read_link(Path::new(sys).join("toplevel")) {
                    row["defaultToplevel"] = serde_json::json!(t);
                }
            }
            row["generations"] = serde_json::json!(p.generations.len());
        }
        if up {
            let out = b.run("readlink /run/booted-system; readlink /run/current-system; df -B1 --output=size,avail / | tail -1; cut -d. -f1 /proc/uptime; nix config show max-jobs").unwrap_or_default();
            let l: Vec<&str> = out.lines().collect();
            if l.len() >= 5 {
                row["booted"] = serde_json::json!(l[0]);
                row["current"] = serde_json::json!(l[1]);
                let df: Vec<u64> = l[2].split_whitespace().filter_map(|x| x.parse().ok()).collect();
                if df.len() == 2 {
                    row["diskBytes"] = serde_json::json!(df[0]);
                    row["freeBytes"] = serde_json::json!(df[1]);
                }
                row["uptimeSeconds"] = serde_json::json!(l[3].trim().parse::<u64>().ok());
                row["maxJobs"] = serde_json::json!(l[4]);
            }
        }
        rows.push(row);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    if rows.is_empty() {
        println!("no builders (launch one: enewald run builder.lua --profile enewald-builder)");
    }
    let gib = |v: &Json| v.as_u64().map(|b| format!("{:.1}", b as f64 / (1u64 << 30) as f64)).unwrap_or("?".into());
    for r in &rows {
        let name = r["name"].as_str().unwrap_or("?");
        if r["up"] != true {
            println!("{name} ({}, port {}): down", r["system"].as_str().unwrap_or("?"), r["port"]);
            println!("  start: {}/bin/run-enewald-vm, or the launchd agent", r["dir"].as_str().unwrap_or("?"));
            continue;
        }
        let up_for = r["uptimeSeconds"].as_u64().map(|s| format!(" for {}h{:02}m", s / 3600, s / 60 % 60)).unwrap_or_default();
        println!("{name} ({}, port {}): up{up_for}", r["system"].as_str().unwrap_or("?"), r["port"]);
        println!("  disk: {} GiB free of {} GiB; max-jobs {}", gib(&r["freeBytes"]), gib(&r["diskBytes"]), r["maxJobs"].as_str().unwrap_or("?"));
        let booted = r["booted"].as_str().unwrap_or("");
        let note = match (r["defaultToplevel"].as_str(), r["current"].as_str()) {
            (Some(d), _) if d != booted && r["current"].as_str() == Some(d) => " (switched live to the default; it boots at the next launch)",
            (Some(d), _) if d != booted => " (not the profile's default: relaunch to boot it)",
            _ => "",
        };
        println!("  booted: {booted}{note}");
        if let Some(n) = r["defaultGeneration"].as_u64() {
            println!("  profile: default generation {n} of {}", r["generations"]);
        }
    }
    Ok(())
}

/// Warn when `system` can't be built here and no enewald builder for it
/// answers (Nix then falls back to /etc/nix/machines, if anything).
pub fn warn_if_missing(system: &str) {
    if crate::repro::local_systems().iter().any(|s| s == system) || running(system).is_some() {
        return;
    }
    if known().iter().any(|b| b.system == system) {
        eprintln!("enewald: warning: the {system} builder doesn't answer (see `enewald builder`); Nix falls back to /etc/nix/machines");
    }
}
