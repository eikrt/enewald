//! FreeBSD deployments use a UFS selector and a manual loader trial.

use super::deployment::{check_services, flush_dir, inspect_closure, read_artifact, write_durable};
use super::*;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::process::Command;

const JOURNAL: &str = "nix/var/enewald/freebsd-deployment.json";
const INSTALLATION: &str = "nix/var/enewald/freebsd-installation";
const GENERATIONS: &str = "nix/var/enewald/generations";
const SELECTOR: &str = "boot/enewald-selected.conf";
const LOADER_CONF: &str = "boot/loader.conf";
const BOOTSTRAP: &str = concat!(
    "local_loader_conf_files=\"/boot/enewald-selected.conf\"\n",
    "loader_conf_dirs=\"\"\n",
    "nextboot_enable=\"NO\"\n",
);
const LOADER_COMMANDS: &str = include_str!("freebsd-loader.lua");

#[derive(Deserialize, Serialize)]
pub(super) struct Deployment {
    installation: String,
    confirmed: Option<u32>,
    previous: Option<u32>,
    rescue: u32,
    pending: Option<u32>,
    requested_at_boot: Option<String>,
    promotion: Option<u32>,
    in_progress: Option<(u32, String)>,
    generations: BTreeMap<u32, Generation>,
}

#[derive(Deserialize, Serialize)]
struct Generation {
    system: String,
    manifest_sha256: String,
    handoff_sha256: String,
    closure: BTreeSet<String>,
    boot_files: BTreeMap<String, String>,
}

pub(super) fn load(root: &Path) -> Result<Option<Deployment>> {
    match fs::read(root.join(JOURNAL)) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("parsing FreeBSD deployment journal")?,
        )),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).context("reading FreeBSD deployment journal"),
    }
}

pub(super) fn in_progress_system(root: &Path) -> Result<Option<String>> {
    Ok(load(root)?.and_then(|state| state.in_progress.map(|(_, system)| system)))
}

fn boot_dir(n: u32) -> String {
    format!("boot/enewald/gen-{n}")
}

fn selector(n: u32) -> String {
    format!("loader_conf_files=\"/{}/loader.conf\"\n", boot_dir(n))
}

fn read_trimmed(root: &Path, path: &str) -> Result<String> {
    Ok(fs::read_to_string(root.join(path))?.trim().to_owned())
}

fn sysctl(key: &str) -> Result<String> {
    let output = Command::new("sysctl").args(["-n", key]).output()?;
    anyhow::ensure!(output.status.success(), "could not read {key}");
    Ok(std::str::from_utf8(&output.stdout)?.trim().to_owned())
}

fn check_host(root: &Path) -> Result<()> {
    anyhow::ensure!(
        cfg!(target_os = "freebsd"),
        "FreeBSD deployment requires a FreeBSD host"
    );
    anyhow::ensure!(
        root.join("enewald-installed").is_file(),
        "not an installed enewaldOS root"
    );
    Ok(())
}

// A FreeBSD deployment can include newly imported store objects. Flush them
// before allowing the loader to select them.
fn flush_closure(root: &Path, generation: &Generation) -> Result<()> {
    fn flush_object(path: &Path) -> Result<()> {
        let kind = fs::symlink_metadata(path)?.file_type();
        if kind.is_symlink() {
            return Ok(());
        }
        if kind.is_dir() {
            for entry in fs::read_dir(path)? {
                flush_object(&entry?.path())?;
            }
        }
        File::open(path)?
            .sync_all()
            .with_context(|| format!("flushing {}", path.display()))
    }

    for path in &generation.closure {
        flush_object(&root.join(path.trim_start_matches('/')))?;
        let (hash, _) = crate::native::parse_store_path(path)?;
        flush_object(&root.join(format!("nix/var/enewald/db/{hash}.json")))?;
    }
    let closure = root.join("nix/var/enewald/closures");
    flush_object(&closure.join(crate::store::basename(&generation.system)))?;
    for directory in [
        root.join("nix/store"),
        root.join("nix/var/enewald/db"),
        closure,
    ] {
        flush_dir(&directory)?;
    }
    Ok(())
}

impl Deployment {
    fn save(&self, root: &Path) -> Result<()> {
        write_durable(&root.join(JOURNAL), &serde_json::to_vec_pretty(self)?)
    }

    fn selected(&self, root: &Path) -> Result<Option<u32>> {
        if fs::read_to_string(root.join(LOADER_CONF))? != BOOTSTRAP {
            anyhow::ensure!(
                self.confirmed.is_none(),
                "the FreeBSD loader bootstrap changed outside deployment"
            );
            return Ok(None);
        }
        let bytes = fs::read_to_string(root.join(SELECTOR))?;
        let n = [self.confirmed, self.promotion]
            .into_iter()
            .flatten()
            .find(|&n| bytes == selector(n))
            .context("the FreeBSD selector changed outside deployment")?;
        Ok(Some(n))
    }

    fn reconcile(&mut self, root: &Path) -> Result<bool> {
        let selected = self.selected(root)?;
        if selected == self.confirmed {
            return Ok(false);
        }
        self.previous = self.confirmed;
        self.confirmed = selected;
        self.pending = None;
        self.requested_at_boot = None;
        self.promotion = None;
        self.save(root)?;
        Ok(true)
    }

    pub(super) fn is_staged(&self, n: u32) -> bool {
        self.generations.contains_key(&n)
    }

    pub(super) fn status(&self, root: &Path) -> Json {
        let selected = self.selected(root);
        let committed = selected.as_ref().is_ok_and(|&n| n != self.confirmed);
        json!({
            "status": if committed { "recovered" } else { "recorded" },
            "selectorError": selected.as_ref().err().map(ToString::to_string),
            "confirmed": selected.unwrap_or(self.confirmed),
            "pending": if committed { None } else { self.pending },
            "recovery": if committed { self.confirmed } else { self.previous },
            "rescue": self.rescue,
            "staging": self.in_progress.as_ref().map(|(n, _)| n),
        })
    }

    fn source(&self, root: &Path, system: &str) -> Result<Generation> {
        crate::native::parse_store_path(system)?;
        anyhow::ensure!(
            system
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/+-._?=".contains(&c)),
            "invalid system path"
        );
        crate::purity::check_activation(root, system, None)?;
        let bytes = fs::read(
            root.join(system.trim_start_matches('/'))
                .join("manifest.json"),
        )?;
        let manifest: Json = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(
            manifest["backend"] == "freebsd"
                && manifest["os"] == "freebsd"
                && manifest["rebootDeployment"] == 1,
            "{system} does not support the FreeBSD reboot-based boot handoff"
        );
        let closure = inspect_closure(root, system)?;
        for path in ["init", "libexec/ld-elf.so.1"] {
            read_artifact(root, &closure, system, path, false)?;
        }
        Ok(Generation {
            system: system.into(),
            manifest_sha256: sha256_hex(&bytes),
            handoff_sha256: sha256_hex(&read_artifact(
                root,
                &closure,
                system,
                "enewald-boot-init",
                true,
            )?),
            closure,
            boot_files: BTreeMap::new(),
        })
    }

    fn boot_files(
        &self,
        root: &Path,
        n: u32,
        generation: &Generation,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        let system = &generation.system;
        let mut files = BTreeMap::new();
        let kernel_dir = root.join(system.trim_start_matches('/')).join("kernel");
        for entry in fs::read_dir(kernel_dir)? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid kernel module name"))?;
            let bytes = read_artifact(
                root,
                &generation.closure,
                system,
                &format!("kernel/{name}"),
                true,
            )?;
            files.insert(name, bytes);
        }
        anyhow::ensure!(
            files.get("kernel").is_some_and(|kernel| !kernel.is_empty()),
            "FreeBSD kernel is missing"
        );
        let mut conf = read_artifact(root, &generation.closure, system, "loader.conf", true)?;
        // The installation owns selection and handoff settings. The generation supplies
        // its kernel tunables, console, module settings and root filesystem.
        write!(
            conf,
            "\nloader_conf_files=\"\"\nnextboot_enable=\"NO\"\nkernel=\"/{}\"\nkernels=\"/{}\"\nkernels_autodetect=\"NO\"\nbootfile=\"kernel\"\ninit_path=\"{system}/enewald-boot-init\"\nenewald.generation=\"{n}\"\nenewald.installation=\"{}\"\n",
            boot_dir(n),
            boot_dir(n),
            self.installation
        )?;
        files.insert("loader.conf".into(), conf);
        Ok(files)
    }

    fn verify(&self, root: &Path, n: u32) -> Result<&Generation> {
        let record = self
            .generations
            .get(&n)
            .context("FreeBSD generation is not staged")?;
        let current = self.source(root, &record.system)?;
        let link = fs::read_link(root.join(GENERATIONS).join(n.to_string()))?;
        anyhow::ensure!(
            link == Path::new(&record.system)
                && current.manifest_sha256 == record.manifest_sha256
                && current.handoff_sha256 == record.handoff_sha256
                && current.closure == record.closure,
            "FreeBSD generation {n} has changed since staging"
        );
        self.verify_boot_files(root, n, &record.boot_files)?;
        Ok(record)
    }

    fn verify_boot_files(
        &self,
        root: &Path,
        n: u32,
        hashes: &BTreeMap<String, String>,
    ) -> Result<()> {
        let actual: BTreeMap<_, _> = fs::read_dir(root.join(boot_dir(n)))?
            .map(|entry| {
                let entry = entry?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid staged boot file name"))?;
                anyhow::ensure!(entry.file_type()?.is_file(), "invalid boot file {name}");
                Ok((name, sha256_hex(&fs::read(entry.path())?)))
            })
            .collect::<Result<_>>()?;
        anyhow::ensure!(
            &actual == hashes,
            "FreeBSD generation {n} boot files failed read-back"
        );
        Ok(())
    }

    fn stage(&mut self, root: &Path, system: &str) -> Result<u32> {
        self.reconcile(root)?;
        if self.confirmed.is_none() {
            anyhow::ensure!(
                local_generations(root)
                    .get(&self.rescue)
                    .is_some_and(|rescue| rescue == system),
                "confirm the FreeBSD enrollment trial before deploying a different generation"
            );
        }
        if let Some((&n, _)) = self
            .generations
            .iter()
            .find(|(_, record)| record.system == system)
        {
            self.verify(root, n)?;
            return Ok(n);
        }
        let mut record = self.source(root, system)?;
        let links = local_generations(root);
        let n = match &self.in_progress {
            Some((n, staged)) if staged == system => *n,
            Some((_, staged)) => bail!("finish staging {staged} before deploying another system"),
            None => match links.iter().rev().find(|(_, linked)| *linked == system) {
                Some((&n, _)) => n,
                None => links
                    .keys()
                    .chain(self.generations.keys())
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .checked_add(1)
                    .context("no FreeBSD generation numbers remain")?,
            },
        };
        let files = self.boot_files(root, n, &record)?;
        self.in_progress = Some((n, system.into()));
        self.save(root)?;
        flush_closure(root, &record)?;
        let dest = root.join(boot_dir(n));
        let parent = dest.parent().context("missing FreeBSD boot directory")?;
        fs::create_dir_all(parent)?;
        flush_dir(&root.join("boot"))?;
        let tmp = parent.join(format!(".gen-{n}.new"));
        if !dest.exists() {
            if tmp.exists() {
                fs::remove_dir_all(&tmp)?;
            }
            fs::create_dir(&tmp)?;
            for (name, bytes) in &files {
                let mut file = File::create(tmp.join(name))?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
            flush_dir(&tmp)?;
            fs::rename(&tmp, &dest)?;
        }
        flush_dir(parent)?;
        record.boot_files = files
            .iter()
            .map(|(name, bytes)| (name.clone(), sha256_hex(bytes)))
            .collect();
        self.verify_boot_files(root, n, &record.boot_files)?;
        if !links.contains_key(&n) {
            std::os::unix::fs::symlink(system, root.join(GENERATIONS).join(n.to_string()))?;
        }
        flush_dir(&root.join(GENERATIONS))?;
        self.generations.insert(n, record);
        self.in_progress = None;
        self.save(root)?;
        Ok(n)
    }

    fn trial(&mut self, root: &Path, n: u32, json_out: bool) -> Result<()> {
        self.reconcile(root)?;
        anyhow::ensure!(
            self.confirmed.is_some() || n == self.rescue,
            "confirm the FreeBSD enrollment trial before deploying a different generation"
        );
        self.verify(root, n)?;
        self.pending = Some(n);
        self.requested_at_boot = if root == Path::new("/") {
            Some(sysctl("kern.boottime")?)
        } else {
            None
        };
        self.promotion = None;
        self.save(root)?;
        if json_out {
            println!(
                "{}",
                json!({ "status": "staged", "target": "freebsd", "generation": n, "loaderCommand": format!("enewald-trial {n}") })
            );
        } else {
            println!(
                "FreeBSD generation {n} staged. Escape to the loader prompt and run enewald-trial {n}"
            );
        }
        Ok(())
    }

    pub(super) fn rollback(
        &mut self,
        root: &Path,
        generation: Option<u32>,
        json_out: bool,
    ) -> Result<()> {
        self.reconcile(root)?;
        let n = generation
            .or(self.previous)
            .context("no previous FreeBSD generation; specify a retained generation")?;
        if !self.generations.contains_key(&n) {
            let sys = local_generations(root)
                .remove(&n)
                .context("FreeBSD generation is not retained")?;
            anyhow::ensure!(
                self.stage(root, &sys)? == n,
                "retained system has a different generation number"
            );
        }
        self.trial(root, n, json_out)
    }

    pub(super) fn confirm(&mut self, root: &Path, json_out: bool) -> Result<()> {
        check_host(root)?;
        anyhow::ensure!(
            root == Path::new("/"),
            "run confirmation from the booted FreeBSD installation"
        );
        let recovered = self.reconcile(root)?;
        let n: u32 = read_trimmed(root, "system/generation")?.parse()?;
        let record = self.verify(root, n)?;
        anyhow::ensure!(
            read_trimmed(root, INSTALLATION)? == self.installation
                && read_trimmed(root, "system/deployment")? == self.installation
                && read_trimmed(root, "system/target")? == "freebsd"
                && read_trimmed(root, "system/boot-complete")?.parse::<u32>()? == n
                && fs::canonicalize(root.join("system/current"))? == Path::new(&record.system),
            "FreeBSD stage 1 and completed userspace do not identify generation {n} on this installation"
        );
        anyhow::ensure!(
            sysctl("kern.bootfile")? == format!("/{}/kernel", boot_dir(n)),
            "FreeBSD kernel does not match generation {n}"
        );
        check_services(root)?;
        if self.confirmed != Some(n) {
            anyhow::ensure!(
                self.pending == Some(n)
                    && self.requested_at_boot.as_ref() != Some(&sysctl("kern.boottime")?),
                "the booted FreeBSD generation is not a fresh pending trial"
            );
            self.promotion = Some(n);
            self.save(root)?;
            write_durable(&root.join(SELECTOR), selector(n).as_bytes())?;
            if self.confirmed.is_none() {
                // Initial enrollment keeps the legacy selector active until the staged handoff
                // has been booted successfully from the loader prompt.
                write_durable(&root.join(LOADER_CONF), BOOTSTRAP.as_bytes())?;
            }
            self.reconcile(root)?;
        }
        // A confirmed FreeBSD installation remains eligible for the explicit
        // cross-OS boot-default command. This does not participate in the UFS commit.
        let efi = EfiStore::open();
        if efi.is_available() {
            let mut trials = ConfirmedTrials::load(&efi);
            if !trials.freebsd {
                trials.freebsd = true;
                if let Err(error) = trials.save(&efi) {
                    eprintln!(
                        "FreeBSD confirmation is durable. Updating cross-OS EFI eligibility failed ({error})."
                    );
                }
            }
        }
        if json_out {
            println!(
                "{}",
                json!({ "status": if recovered { "recovered" } else { "confirmed" }, "confirmed": "freebsd", "generation": n, "recoveryGeneration": self.previous })
            );
        } else {
            println!("confirmed FreeBSD generation {n}");
        }
        Ok(())
    }

    pub(super) fn gc(
        &mut self,
        root: &Path,
        keep_newest: usize,
        dry_run: bool,
    ) -> Result<Vec<u32>> {
        if !dry_run {
            self.reconcile(root)?;
        }
        let running = read_trimmed(root, "system/generation")
            .ok()
            .and_then(|n| n.parse().ok());
        let pins = [
            self.selected(root)?,
            self.confirmed,
            self.previous,
            Some(self.rescue),
            self.pending,
            running,
            self.promotion,
            self.in_progress.as_ref().map(|(n, _)| *n),
        ];
        let dropped: Vec<_> = self
            .generations
            .keys()
            .rev()
            .skip(keep_newest)
            .copied()
            .filter(|n| !pins.contains(&Some(*n)))
            .collect();
        if !dry_run {
            for n in &dropped {
                let dir = root.join(boot_dir(*n));
                if dir.exists() {
                    fs::remove_dir_all(&dir)?;
                    flush_dir(dir.parent().context("missing FreeBSD boot directory")?)?;
                }
                super::deployment::remove_file(&root.join(GENERATIONS).join(n.to_string()))?;
                self.generations.remove(n);
            }
            if !dropped.is_empty() {
                self.save(root)?;
            }
        }
        Ok(dropped)
    }
}

pub fn enroll() -> Result<()> {
    require_admin("enroll")?;
    let root = state_root();
    check_host(&root)?;
    anyhow::ensure!(
        root == Path::new("/"),
        "enroll from the booted FreeBSD installation"
    );
    let _lock = BootLock::acquire(&root)?;
    if let Some(mut state) = load(&root)? {
        state.reconcile(&root)?;
        if state.confirmed.is_some() {
            println!("already enrolled in FreeBSD reboot-based deployment");
            return Ok(());
        }
        let system = local_generations(&root)
            .remove(&state.rescue)
            .context("missing original FreeBSD generation")?;
        let n = state.stage(&root, &system)?;
        return state.trial(&root, n, false);
    }

    let n: u32 = read_trimmed(&root, "system/generation")?.parse()?;
    let old_selector = fs::read_to_string(root.join("boot/loader.conf.local"))?;
    anyhow::ensure!(
        old_selector
            .lines()
            .any(|line| line == format!("kernel=\"gen-{n}\"")),
        "boot the legacy default before preparing FreeBSD enrollment"
    );
    let system = local_generations(&root)
        .remove(&n)
        .context("missing running FreeBSD generation")?;
    let legacy = fs::read_to_string(root.join(LOADER_CONF))?;
    let defaults = fs::read_to_string(root.join("boot/defaults/loader.conf"))?;
    let trial_defaults = defaults
        .replace("/boot/device.hints /boot/loader.conf", "/boot/device.hints")
        .replace(
            "local_loader_conf_files=\"/boot/loader.conf.local\"",
            "local_loader_conf_files=\"\"",
        );
    anyhow::ensure!(
        trial_defaults != defaults && !trial_defaults.contains("/boot/loader.conf\""),
        "unsupported FreeBSD loader defaults"
    );
    let local_lua = root.join("boot/lua/local.lua");
    if local_lua.exists() {
        anyhow::ensure!(
            fs::read_to_string(&local_lua)? == LOADER_COMMANDS,
            "existing FreeBSD loader local.lua must be preserved"
        );
    }
    let installation = match fs::read_to_string(root.join(INSTALLATION)) {
        Ok(id) => id,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut random = [0; 32];
            File::open("/dev/urandom")?.read_exact(&mut random)?;
            let id = sha256_hex(&random);
            write_durable(&root.join(INSTALLATION), id.as_bytes())?;
            id
        }
        Err(err) => return Err(err.into()),
    };
    anyhow::ensure!(
        installation.len() == 64 && installation.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid FreeBSD installation ID"
    );
    let mut state = Deployment {
        installation,
        confirmed: None,
        previous: None,
        rescue: n,
        pending: None,
        requested_at_boot: None,
        promotion: None,
        in_progress: None,
        generations: BTreeMap::new(),
    };
    state.source(&root, &system)?;
    write_durable(&root.join("boot/enewald-legacy.conf"), legacy.as_bytes())?;
    let trial_defaults = trial_defaults + "\nloader_conf_dirs=\"\"\nnextboot_enable=\"NO\"\n";
    write_durable(
        &root.join("boot/enewald-trial-defaults.conf"),
        trial_defaults.as_bytes(),
    )?;
    write_durable(&local_lua, LOADER_COMMANDS.as_bytes())?;
    state.save(&root)?;
    let staged = state.stage(&root, &system)?;
    state.trial(&root, staged, false)
}

pub fn stage(root: &Path, system: &str, json_out: bool) -> Result<()> {
    require_admin("stage-freebsd")?;
    check_host(root)?;
    let _lock = BootLock::acquire(root)?;
    let mut state = load(root)?
        .context("use enewald boot enroll --target freebsd to prepare reboot-based deployments")?;
    let n = state.stage(root, system)?;
    state.trial(root, n, json_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_reconciles_before_and_after_enrollment_and_promotion() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("enewald-ufs-selector-{}", std::process::id()));
        fs::create_dir_all(root.join("boot"))?;
        fs::create_dir_all(root.join("nix/var/enewald"))?;
        let mut state = Deployment {
            installation: "fixture".into(),
            confirmed: None,
            previous: None,
            rescue: 1,
            pending: Some(1),
            requested_at_boot: Some("initial boot".into()),
            promotion: Some(1),
            in_progress: None,
            generations: BTreeMap::new(),
        };
        write_durable(&root.join(LOADER_CONF), b"legacy configuration\n")?;
        write_durable(&root.join(SELECTOR), selector(1).as_bytes())?;
        assert_eq!(state.selected(&root)?, None);
        write_durable(&root.join(LOADER_CONF), BOOTSTRAP.as_bytes())?;
        assert!(state.reconcile(&root)?);
        assert_eq!(state.confirmed, Some(1));

        state.pending = Some(2);
        state.promotion = Some(2);
        state.save(&root)?;
        assert!(!state.reconcile(&root)?);
        assert_eq!(state.selected(&root)?, Some(1));
        write_durable(&root.join(SELECTOR), selector(2).as_bytes())?;
        let mut restarted = load(&root)?.unwrap();
        assert!(restarted.reconcile(&root)?);
        assert_eq!(restarted.confirmed, Some(2));
        assert_eq!(restarted.previous, Some(1));
        assert_eq!(restarted.pending, None);
        assert_eq!(restarted.rescue, 1);
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}
