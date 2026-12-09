//! Reboot-based Linux deployments. The stable EFI entry is the commit point.
//! The journal is written before any selector can reference a new generation.

use super::*;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::time::{Duration, Instant};

const JOURNAL: &str = "nix/var/enewald/deployment.json";
const GENERATIONS: &str = "nix/var/enewald/generations";
const RESCUE: &str = "EFI/BOOT/BOOTAA64.EFI";

#[derive(Serialize, Deserialize)]
pub(super) struct Deployment {
    pub(super) primary: u16,
    esp_uuid: String,
    root_uuid: String,
    confirmed: u32,
    previous: Option<u32>,
    rescue: u32,
    highest: u32,
    failed_trial: Option<u32>,
    pending: Option<Trial>,
    promotion: Option<u32>,
    in_progress: Option<(u32, String)>,
    pub(super) generations: BTreeMap<u32, Generation>,
}

#[derive(Serialize, Deserialize)]
struct Trial {
    generation: u32,
    entry: Option<u16>,
    scheduling_boot: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Generation {
    system: String,
    manifest_sha256: String,
    uki_sha256: String,
    stage1_sha256: String,
    closure: BTreeSet<String>,
    entry: Option<u16>,
}

pub(super) fn load(root: &Path) -> Result<Option<Deployment>> {
    match fs::read(root.join(JOURNAL)) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("parsing deployment journal")?,
        )),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).context("reading deployment journal"),
    }
}

pub(super) fn flush_dir(dir: &Path) -> Result<()> {
    File::open(dir)?
        .sync_all()
        .with_context(|| format!("flushing directory {}", dir.display()))
}

pub(super) fn write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    write_and_publish(path, bytes, false)
}

fn write_and_publish(path: &Path, bytes: &[u8], simulate_uki_faults: bool) -> Result<()> {
    let parent = path
        .parent()
        .context("durable file has no parent directory")?;
    let name = path
        .file_name()
        .context("durable file has no name")?
        .to_string_lossy();
    let tmp = parent.join(format!(".{name}.new"));
    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    if simulate_uki_faults {
        failpoint("stage-flush")?;
    }
    file.sync_all()?;
    if simulate_uki_faults {
        failpoint("stage-file-flushed")?;
    }
    fs::rename(&tmp, path)?;
    if simulate_uki_faults {
        failpoint("stage-file-renamed")?;
    }
    flush_dir(parent)
}

fn require_running_installation(root: &Path) -> Result<()> {
    anyhow::ensure!(
        root == Path::new("/") || std::env::var_os("ENEWALD_EFIVARS_DIR").is_some(),
        "run this command from the booted installation"
    );
    Ok(())
}

fn boot_id(root: &Path) -> Result<String> {
    let id = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id"))?;
    let id = id.trim();
    if id.is_empty() {
        bail!("missing Linux boot ID");
    }
    Ok(id.into())
}

fn check_cmdline(cmdline: &str, generation: u32, system: &str, root_uuid: &str) -> Result<()> {
    check_booted_linux(cmdline, generation, Path::new(system))?;
    let mut roots = cmdline
        .split_whitespace()
        .filter_map(|arg| arg.strip_prefix("root="));
    if roots.next() != Some(format!("PARTUUID={root_uuid}").as_str()) || roots.next().is_some() {
        bail!("the kernel command line does not identify this installation");
    }
    Ok(())
}

fn check_running(root: &Path, generation: u32, system: &str, root_uuid: &str) -> Result<()> {
    if fs::read_to_string(root.join("system/target"))?.trim() != "linux"
        || fs::read_to_string(root.join("system/generation"))?
            .trim()
            .parse::<u32>()?
            != generation
        || fs::canonicalize(root.join("system/current"))?
            != fs::canonicalize(root.join(system.trim_start_matches('/')))?
    {
        bail!("stage 1 and /system/current do not identify Linux generation {generation}");
    }
    check_cmdline(
        &fs::read_to_string(root.join("proc/cmdline"))?,
        generation,
        system,
        root_uuid,
    )?;
    let id = boot_id(root)?;
    if fs::read_to_string(root.join("system/boot-complete"))?.trim() != id {
        bail!("Linux generation {generation} has not completed boot");
    }

    check_services(root)
}

pub(super) fn check_services(root: &Path) -> Result<()> {
    let checks = match fs::read_to_string(root.join("var/db/enewald/required-services")) {
        Ok(checks) => checks,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).context("reading required OpenRC services"),
    };
    for service in checks.split_whitespace() {
        if service.starts_with('-')
            || !service
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        {
            bail!("invalid required OpenRC service {service:?}");
        }
        let mut check = std::process::Command::new("rc-service")
            .args([service, "status"])
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = check.try_wait()? {
                if !status.success() {
                    bail!("required OpenRC service {service} failed its health check");
                }
                break;
            }
            if Instant::now() >= deadline {
                let _ = check.kill();
                check.wait()?;
                bail!("required OpenRC service {service} timed out");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

fn inspect_system(root: &Path, system: &str) -> Result<Generation> {
    crate::native::parse_store_path(system)?;
    if system.bytes().any(|c| !c.is_ascii_graphic()) {
        bail!("invalid system path {system}");
    }
    crate::purity::check_activation(root, system, None)?;
    let system_dir = root.join(system.trim_start_matches('/'));
    let bytes = fs::read(system_dir.join("manifest.json"))?;
    let manifest: Json = serde_json::from_slice(&bytes)?;
    if manifest["backend"] != "linux"
        || manifest["os"] != "linux"
        || manifest["rebootDeployment"] != 1
    {
        bail!("{system} does not support the Linux reboot-based boot handoff");
    }
    let closure = inspect_closure(root, system)?;
    let stage1_sha256 = sha256_hex(&read_artifact(
        root,
        &closure,
        system,
        "enewald-stage1",
        true,
    )?);
    Ok(Generation {
        system: system.into(),
        manifest_sha256: sha256_hex(&bytes),
        uki_sha256: String::new(),
        stage1_sha256,
        closure,
        entry: None,
    })
}

pub(super) fn inspect_closure(root: &Path, system: &str) -> Result<BTreeSet<String>> {
    let closure_file = root
        .join("nix/var/enewald/closures")
        .join(crate::store::basename(system));
    let closure: BTreeSet<String> = fs::read_to_string(&closure_file)?
        .lines()
        .map(str::to_owned)
        .collect();
    if !closure.contains(system) {
        bail!("{system} is missing from its closure");
    }
    let store = crate::native::Store::new(root);
    for path in &closure {
        crate::native::parse_store_path(path)?;
        if !fs::symlink_metadata(store.real(path))
            .with_context(|| format!("missing closure object {path}"))?
            .file_type()
            .is_symlink()
        {
            continue;
        }
        read_artifact(root, &closure, path, "", false)?;
    }
    if std::env::var_os("ENEWALD_EFIVARS_DIR").is_none() && store.closure([system])? != closure {
        bail!("{system}: recorded boot closure differs from store references");
    }
    Ok(closure)
}

// Translate absolute store symlinks inside a mounted installation's namespace.
pub(super) fn read_artifact(
    root: &Path,
    closure: &BTreeSet<String>,
    system: &str,
    file: &str,
    read: bool,
) -> Result<Vec<u8>> {
    use std::path::Component;
    let mut path = Path::new(system).join(file);
    for _ in 0..40 {
        anyhow::ensure!(
            path.starts_with("/nix/store"),
            "boot artifact resolves outside the store: {}",
            path.display()
        );
        let mut prefix = PathBuf::new();
        let mut parts = path.components();
        let mut followed = false;
        while let Some(part) = parts.next() {
            match part {
                Component::RootDir | Component::CurDir => continue,
                Component::ParentDir => {
                    anyhow::ensure!(
                        prefix.components().count() > 2,
                        "boot artifact escapes the store: {}",
                        path.display()
                    );
                    prefix.pop();
                }
                Component::Normal(part) => prefix.push(part),
                _ => bail!("invalid boot artifact path {}", path.display()),
            }
            if prefix.components().count() == 3 {
                let object = format!("/{}", prefix.display());
                if !closure.contains(&object) {
                    bail!("boot artifact references {object} outside the recorded closure");
                }
            }
            let real = root.join(&prefix);
            if let Ok(link) = fs::read_link(&real) {
                prefix.pop();
                path = Path::new("/")
                    .join(&prefix)
                    .join(link)
                    .join(parts.as_path());
                followed = true;
                break;
            }
        }
        if !followed {
            let real = root.join(prefix);
            return if read {
                Ok(fs::read(real)?)
            } else {
                fs::metadata(real)?;
                Ok(Vec::new())
            };
        }
    }
    bail!("too many symlinks resolving boot artifact {system}/{file}")
}

fn artifact(root: &Path, generation: &Generation, file: &str) -> Result<Vec<u8>> {
    read_artifact(root, &generation.closure, &generation.system, file, true)
        .with_context(|| format!("reading {}/{file}", generation.system))
}

fn verify_uki(
    bytes: &[u8],
    n: u32,
    generation: &Generation,
    root: &Path,
    root_uuid: &str,
) -> Result<()> {
    let section = |name| -> Result<&[u8]> {
        uki::read_section(bytes, name)?.with_context(|| format!("UKI missing {name}"))
    };
    let cmdline = std::str::from_utf8(section(".cmdline")?)?.trim_end_matches('\0');
    check_cmdline(cmdline, n, &generation.system, root_uuid)?;
    for (name, file) in [(".linux", "kernel/Image"), (".initrd", "kernel/initrd")] {
        if section(name)? != artifact(root, generation, file)? {
            bail!("UKI {name} differs from generation {n}");
        }
    }
    read_artifact(
        root,
        &generation.closure,
        &generation.system,
        "enewald-stage1",
        false,
    )?;
    read_artifact(
        root,
        &generation.closure,
        &generation.system,
        "sbin/init",
        false,
    )?;
    Ok(())
}

fn failpoint(step: &str) -> Result<()> {
    if std::env::var_os("ENEWALD_EFIVARS_DIR").is_some()
        && std::env::var("ENEWALD_DEPLOYMENT_FAIL").as_deref() == Ok(step)
    {
        bail!("simulated deployment interruption at {step}");
    }
    Ok(())
}

fn set_checked(efi: &EfiStore, name: &str, data: &[u8]) -> Result<()> {
    efi.set_var(name, &EFI_GLOBAL_GUID, EFI_ATTR_NV_BS_RT, data)?;
    if efi
        .get_var(name, &EFI_GLOBAL_GUID)?
        .as_ref()
        .map(|(_, bytes)| bytes.as_slice())
        != Some(data)
    {
        bail!("firmware read-back failed for {name}");
    }
    Ok(())
}

fn option(efi: &EfiStore, number: u16) -> Result<LoadOption> {
    let (_, bytes) = efi
        .get_var(&format!("Boot{number:04X}"), &EFI_GLOBAL_GUID)?
        .with_context(|| format!("firmware entry Boot{number:04X} is missing"))?;
    decode_load_option(number, &bytes)
}

fn matching_entry(entry: &LoadOption, esp_uuid: &str, path: &str) -> bool {
    entry.attributes & LOAD_OPTION_ACTIVE != 0
        && entry.part_guid.as_ref().map(gpt::guid_to_string).as_deref() == Some(esp_uuid)
        && entry
            .efi_path
            .as_ref()
            .is_some_and(|p| p.eq_ignore_ascii_case(path))
}

fn read_setting(root: &Path, path: &str) -> Result<String> {
    Ok(fs::read_to_string(root.join(path))?.trim().to_owned())
}

fn same_filesystem(a: &Path, b: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(a)?.dev() == fs::metadata(b)?.dev())
}

fn check_esp(root: &Path, esp: &Path, expected: &str) -> Result<()> {
    if std::env::var_os("ENEWALD_EFIVARS_DIR").is_some() {
        return Ok(());
    }
    anyhow::ensure!(
        !same_filesystem(root, esp)?,
        "{} is not a mounted ESP",
        esp.display()
    );
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let dev = fs::metadata(esp)?.dev();
        let sys = format!(
            "/sys/dev/block/{}:{}/uevent",
            libc::major(dev),
            libc::minor(dev)
        );
        let info = fs::read_to_string(sys).context("identifying mounted ESP block device")?;
        let name = info
            .lines()
            .find_map(|line| line.strip_prefix("DEVNAME="))
            .context("missing ESP block device name")?;
        let output = std::process::Command::new("blkid")
            .args(["-s", "PARTUUID", "-o", "value", &format!("/dev/{name}")])
            .output()?;
        anyhow::ensure!(
            output.status.success() && std::str::from_utf8(&output.stdout)?.trim() == expected,
            "mounted ESP does not belong to this installation"
        );
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    bail!("cannot identify ESP {expected} on this host")
}

impl Deployment {
    fn save(&self, root: &Path) -> Result<()> {
        write_durable(&root.join(JOURNAL), &serde_json::to_vec_pretty(self)?)
    }

    fn selected(&self, efi: &EfiStore) -> Result<u32> {
        efi.require_available()?;
        let entry = option(efi, self.primary)?;
        if !entry.is_primary_linux() || !read_boot_order(efi)?.contains(&self.primary) {
            bail!("the stable Linux entry is missing from BootOrder");
        }
        [Some(self.confirmed), self.promotion]
            .into_iter()
            .flatten()
            .find(|n| matching_entry(&entry, &self.esp_uuid, &linux_uki_efi_path(*n)))
            .context(
                "the stable Linux selector changed outside deployment; use the EFI rescue path",
            )
    }

    fn failed_pending(&self, root: &Path, efi: &EfiStore) -> Result<Option<u32>> {
        let Some(trial) = &self.pending else {
            return Ok(None);
        };
        let Some(entry) = trial.entry else {
            return Ok(None);
        };
        if read_u16_var(efi, "BootNext")? == Some(entry)
            || read_u16_var(efi, "BootCurrent")? == Some(entry)
            || boot_id(root)
                .ok()
                .zip(trial.scheduling_boot.as_ref())
                .is_none_or(|(current, scheduled)| &current == scheduled)
        {
            return Ok(None);
        }
        Ok(Some(trial.generation))
    }

    pub(super) fn status(&self, root: &Path, efi: &EfiStore) -> Json {
        let failed_pending = self.failed_pending(root, efi).ok().flatten();
        let selected = self.selected(efi);
        let committed = selected.as_ref().is_ok_and(|&n| n != self.confirmed);
        json!({
            "status": if committed || failed_pending.is_some() { "recovered" } else { "recorded" },
            "selectorError": selected.as_ref().err().map(ToString::to_string),
            "confirmed": selected.unwrap_or(self.confirmed),
            "pending": (!committed && failed_pending.is_none()).then(|| self.pending.as_ref().map(|p| p.generation)).flatten(),
            "failedTrial": failed_pending.or(self.failed_trial),
            "trialEntry": self.pending.as_ref().and_then(|p| p.entry),
            "recovery": if committed { Some(self.confirmed) } else { self.previous },
            "rescue": self.rescue,
            "staging": self.in_progress.as_ref().map(|(n, _)| n),
        })
    }

    pub(super) fn reconcile(&mut self, root: &Path, efi: &EfiStore) -> Result<bool> {
        let selected = self.selected(efi)?;
        if selected == self.confirmed {
            if let Some(n) = self.failed_pending(root, efi)? {
                self.failed_trial = Some(n);
                self.pending = None;
                self.promotion = None;
                self.save(root)?;
                return Ok(true);
            }
            return Ok(false);
        }
        self.previous = Some(self.confirmed);
        self.failed_trial = None;
        self.confirmed = selected;
        self.pending = None;
        self.promotion = None;
        self.save(root)?;
        Ok(true)
    }

    pub(super) fn cancel(&mut self, root: &Path) -> Result<()> {
        self.pending = None;
        self.promotion = None;
        self.save(root)
    }

    fn verified_generation(&self, root: &Path, esp: &Path, n: u32) -> Result<&Generation> {
        check_esp(root, esp, &self.esp_uuid)?;
        let record = self
            .generations
            .get(&n)
            .context("generation is not staged")?;
        if fs::read_link(root.join(GENERATIONS).join(n.to_string()))? != Path::new(&record.system) {
            bail!("generation {n} has a different system link");
        }
        let actual = inspect_system(root, &record.system)?;
        let bytes =
            fs::read(esp.join(linux_uki_rel(n))).context("missing generation UKI on ESP")?;
        if record.manifest_sha256 != actual.manifest_sha256
            || record.stage1_sha256 != actual.stage1_sha256
            || record.closure != actual.closure
            || record.uki_sha256 != sha256_hex(&bytes)
        {
            bail!("generation {n} differs from the staged manifest, closure, or UKI");
        }
        verify_uki(&bytes, n, &actual, root, &self.root_uuid)?;
        Ok(record)
    }

    pub(super) fn stage(&mut self, opts: &StageOpts<'_>) -> Result<StagedResult> {
        let root = opts.root;
        let esp = opts.esp_mount;
        anyhow::ensure!(
            !opts.confirm_initial,
            "enrolled installations require a successful trial and boot confirm"
        );
        anyhow::ensure!(
            opts.root_partuuid == self.root_uuid,
            "root PARTUUID does not match the enrolled installation"
        );
        anyhow::ensure!(
            !opts.console.is_empty()
                && opts
                    .console
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b",_-".contains(&c)),
            "invalid kernel console"
        );
        check_esp(root, esp, &self.esp_uuid)?;
        let efi = EfiStore::open();
        // Mounted-root staging cannot infer which installation owns host firmware entries.
        let firmware = efi.is_available() && (root == Path::new("/") || opts.esp_disk.is_some());
        if firmware {
            self.reconcile(root, &efi)?;
        }
        if let Some(disk) = opts.esp_disk {
            anyhow::ensure!(
                gpt::find_esp(disk, opts.esp_part)?.partuuid() == self.esp_uuid,
                "ESP PARTUUID does not match the enrolled installation"
            );
        }
        let mut record = inspect_system(root, opts.system)?;
        let gens = local_generations(root);
        let n = if let Some((&n, _)) = self
            .generations
            .iter()
            .find(|(_, g)| g.system == opts.system)
        {
            self.verified_generation(root, esp, n)?;
            n
        } else {
            let n = if let Some((n, system)) = &self.in_progress {
                anyhow::ensure!(
                    system == opts.system,
                    "finish staging {system} before deploying another system"
                );
                *n
            } else {
                let n = gens
                    .keys()
                    .chain(self.generations.keys())
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .max(self.highest)
                    .checked_add(1)
                    .context("no generation numbers remain")?;
                n
            };

            let stub = artifact(root, &record, "kernel/linuxaa64.efi.stub")?;
            let linux = artifact(root, &record, "kernel/Image")?;
            let initrd = artifact(root, &record, "kernel/initrd")?;
            let uname = artifact(root, &record, "kernel/version")?;
            let os_release = artifact(root, &record, "etc/os-release")?;
            let cmdline = format!(
                "root=PARTUUID={} enewald.gen={n} enewald.system={} console={} rw",
                self.root_uuid, opts.system, opts.console
            );
            let bytes = uki::build(&uki::UkiInput {
                stub: &stub,
                os_release: &os_release,
                uname: uname.trim_ascii(),
                cmdline: cmdline.as_bytes(),
                linux: &linux,
                initrd: &initrd,
            })?;
            verify_uki(&bytes, n, &record, root, &self.root_uuid)?;
            self.in_progress = Some((n, opts.system.into()));
            self.save(root)?;
            failpoint("stage-intent")?;
            let path = esp.join(linux_uki_rel(n));
            let dir = path.parent().context("missing UKI directory")?;
            fs::create_dir_all(dir)?;
            flush_dir(esp)?;
            flush_dir(&esp.join("EFI"))?;
            failpoint("stage-write")?;
            write_and_publish(&path, &bytes, true)?;
            failpoint("stage-uki")?;
            record.uki_sha256 = sha256_hex(&bytes);
            anyhow::ensure!(
                sha256_hex(&fs::read(&path)?) == record.uki_sha256,
                "UKI failed read-back"
            );

            let link = root.join(GENERATIONS).join(n.to_string());
            match fs::read_link(&link) {
                Ok(target) if target == Path::new(opts.system) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    std::os::unix::fs::symlink(opts.system, &link)?
                }
                result => bail!(
                    "unexpected existing generation link {}: {result:?}",
                    link.display()
                ),
            }
            flush_dir(&root.join(GENERATIONS))?;
            failpoint("stage-link")?;
            self.generations.insert(n, record);
            self.highest = self.highest.max(n);
            self.in_progress = None;
            self.save(root)?;
            failpoint("stage-record")?;
            n
        };

        // Sync both filesystems before firmware can select a staged generation.
        flush_installation(root, esp)?;
        let boot_num = if opts.set_boot_next && firmware {
            Some(self.schedule(root, esp, &efi, n)?)
        } else {
            if opts.set_boot_next && self.pending.as_ref().is_none_or(|p| p.entry.is_none()) {
                self.pending = Some(Trial {
                    generation: n,
                    entry: None,
                    scheduling_boot: None,
                });
                self.save(root)?;
            }
            None
        };
        Ok(StagedResult {
            generation: n,
            uki_path: esp.join(linux_uki_rel(n)),
            uki_sha256: self.generations[&n].uki_sha256.clone(),
            boot_num,
            boot_next_set: boot_num.is_some(),
        })
    }

    fn schedule(&mut self, root: &Path, esp: &Path, efi: &EfiStore, n: u32) -> Result<u16> {
        self.reconcile(root, efi)?;
        if !self.generations.contains_key(&n) {
            let legacy = BootState::load(root)?
                .generations
                .remove(&n)
                .context("generation is not retained")?;
            let mut record = inspect_system(root, &legacy.system)?;
            let bytes = fs::read(esp.join(linux_uki_rel(n)))?;
            record.uki_sha256 = sha256_hex(&bytes);
            anyhow::ensure!(
                record.uki_sha256 == legacy.sha256,
                "retained generation UKI differs from its record"
            );
            verify_uki(&bytes, n, &record, root, &self.root_uuid)?;
            self.generations.insert(n, record);
            self.save(root)?;
        }
        self.verified_generation(root, esp, n)?;
        verify_rescue(esp, &self.generations[&self.rescue])?;
        let order = read_boot_order(efi)?;
        let primary = option(efi, self.primary)?;
        let label = format!("enewaldOS Linux trial (gen {n})");
        let path = linux_uki_efi_path(n);
        let mut entry = None;
        if let Some(num) = self.generations[&n].entry {
            if !order.contains(&num) {
                let found = efi.get_var(&format!("Boot{num:04X}"), &EFI_GLOBAL_GUID)?;
                if found.is_none()
                    || found.is_some_and(|(_, bytes)| {
                        decode_load_option(num, &bytes).is_ok_and(|o| {
                            o.description == label && matching_entry(&o, &self.esp_uuid, &path)
                        })
                    })
                {
                    entry = Some(num);
                }
            }
        }
        let num = match entry {
            Some(num) => num,
            None => {
                let used: BTreeSet<_> = efi.list_boot_nums()?.into_iter().chain(order).collect();
                (0x0010u16..0xffff)
                    .find(|n| !used.contains(n))
                    .context("no free EFI trial entry")?
            }
        };
        let scheduling_boot =
            if root == Path::new("/") || root.join("proc/sys/kernel/random/boot_id").exists() {
                Some(boot_id(root)?)
            } else {
                boot_id(Path::new("/")).ok()
            };
        self.pending = Some(Trial {
            generation: n,
            entry: Some(num),
            scheduling_boot,
        });
        self.promotion = None;
        self.generations.get_mut(&n).unwrap().entry = Some(num);
        self.save(root)?;
        failpoint("trial-intent")?;
        set_checked(
            efi,
            &format!("Boot{num:04X}"),
            &entry_for_path(&primary, &label, &path)?,
        )?;
        failpoint("trial-entry")?;
        set_checked(efi, "BootNext", &num.to_le_bytes())?;
        failpoint("trial-selector")?;
        Ok(num)
    }

    pub(super) fn schedule_command(
        &mut self,
        root: &Path,
        esp: &Path,
        efi: &EfiStore,
        generation: Option<u32>,
        rollback: bool,
        json_out: bool,
    ) -> Result<()> {
        self.reconcile(root, efi)?;
        let n = if rollback {
            generation
                .or(self.previous)
                .context("no previous confirmed generation; specify a retained generation")?
        } else {
            generation
                .or_else(|| self.pending.as_ref().map(|p| p.generation))
                .or_else(|| self.generations.keys().next_back().copied())
                .context("no staged generation")?
        };
        let num = self.schedule(root, esp, efi, n)?;
        if json_out {
            println!(
                "{}",
                json!({ "status": "trial-scheduled", "target": "linux", "generation": n, "bootNext": format!("{num:04X}") })
            );
        } else {
            println!(
                "scheduled Linux generation {n} for one boot (Boot{num:04X}); reboot and run enewald boot confirm"
            );
        }
        Ok(())
    }

    pub(super) fn confirm(
        &mut self,
        root: &Path,
        esp: &Path,
        efi: &EfiStore,
        json_out: bool,
    ) -> Result<()> {
        require_running_installation(root)?;
        let recovered = self.reconcile(root, efi)?;
        let n = read_setting(root, "system/generation")?.parse()?;
        let generation = self.verified_generation(root, esp, n)?;
        check_running(root, n, &generation.system, &self.root_uuid)?;
        verify_rescue(esp, &self.generations[&self.rescue])?;
        if self.confirmed != n {
            let trial = self
                .pending
                .as_ref()
                .filter(|p| p.generation == n)
                .context("the booted generation is not the pending trial")?;
            let entry = trial
                .entry
                .context("the pending generation was staged without firmware access")?;
            if read_u16_var(efi, "BootCurrent")? != Some(entry)
                || read_u16_var(efi, "BootNext")? == Some(entry)
                || trial.scheduling_boot.as_ref() == Some(&boot_id(root)?)
                || !matching_entry(&option(efi, entry)?, &self.esp_uuid, &linux_uki_efi_path(n))
            {
                bail!("this boot did not consume the pending EFI trial");
            }
            let primary = option(efi, self.primary)?;
            self.promotion = Some(n);
            self.save(root)?;
            failpoint("confirm-intent")?;
            set_checked(
                efi,
                &format!("Boot{:04X}", self.primary),
                &entry_for_path(&primary, LINUX_LABEL, &linux_uki_efi_path(n))?,
            )?;
            failpoint("confirm-selector")?;
            self.reconcile(root, efi)?;
        }
        if json_out {
            println!(
                "{}",
                json!({
                    "status": if recovered { "recovered" } else { "confirmed" },
                    "confirmed": "linux", "generation": n, "recoveryGeneration": self.previous,
                })
            );
        } else {
            let status = if recovered {
                "recovered confirmation for"
            } else {
                "confirmed"
            };
            println!("{status} Linux generation {n}");
        }
        Ok(())
    }

    pub(super) fn gc(
        &mut self,
        root: &Path,
        esp: &Path,
        efi: &EfiStore,
        keep_newest: usize,
        dry_run: bool,
    ) -> Result<Vec<u32>> {
        check_esp(root, esp, &self.esp_uuid)?;
        let selected = self.selected(efi)?;
        if !dry_run {
            self.reconcile(root, efi)?;
        }
        let options = load_all_options(efi)?;
        let mut pins: BTreeSet<_> = [
            Some(selected),
            Some(self.confirmed),
            self.previous,
            Some(self.rescue),
            self.promotion,
            self.pending.as_ref().map(|p| p.generation),
            self.in_progress.as_ref().map(|(n, _)| *n),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Ok(n) = read_setting(root, "system/generation").and_then(|n| Ok(n.parse::<u32>()?)) {
            pins.insert(n);
            // Legacy live switches can change /system/current while the old kernel is still running.
            if let Ok(cmdline) = read_setting(root, "proc/cmdline") {
                pins.extend(
                    cmdline
                        .split_whitespace()
                        .filter_map(|arg| arg.strip_prefix("enewald.gen=")?.parse::<u32>().ok()),
                );
            }
        } else if root == Path::new("/") {
            bail!("cannot identify the running generation");
        }
        let order = read_boot_order(efi)?;
        for num in order
            .iter()
            .copied()
            .chain(read_u16_var(efi, "BootNext")?)
            .chain(read_u16_var(efi, "BootCurrent")?)
        {
            if let Some(entry) = options.get(&num)
                && entry.part_guid.as_ref().map(gpt::guid_to_string).as_deref()
                    == Some(&self.esp_uuid)
            {
                pins.extend(entry.linux_generation());
            }
        }
        let dropped: Vec<_> = self
            .generations
            .keys()
            .rev()
            .skip(keep_newest)
            .copied()
            .filter(|n| !pins.contains(n))
            .collect();
        if !dry_run {
            for n in &dropped {
                if let Some(num) = self.generations[n].entry
                    && options
                        .get(&num)
                        .is_some_and(|o| matching_entry(o, &self.esp_uuid, &linux_uki_efi_path(*n)))
                {
                    efi.delete_var(&format!("Boot{num:04X}"), &EFI_GLOBAL_GUID)?;
                }
                remove_file(&esp.join(linux_uki_rel(*n)))?;
                remove_file(&root.join(GENERATIONS).join(n.to_string()))?;
                self.generations.remove(n);
            }
            if !dropped.is_empty() {
                self.save(root)?;
            }
        }
        Ok(dropped)
    }
}

pub(super) fn remove_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => flush_dir(path.parent().context("missing parent directory")?),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("removing {}", path.display())),
    }
}

// Reuse the enrolled EFI hard drive device path, including any controller prefix.
fn entry_for_path(source: &LoadOption, label: &str, path: &str) -> Result<Vec<u8>> {
    let dp = &source.raw_device_path;
    let mut offset = 0;
    while let Some(header) = dp.get(offset..offset + 4) {
        let len = u16::from_le_bytes([header[2], header[3]]) as usize;
        if len < 4 || offset + len > dp.len() {
            break;
        }
        if header[..2] == [4, 4] && dp.get(offset + len..) == Some(&[0x7f, 0xff, 4, 0]) {
            let name: Vec<_> = path
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            let node_len = u16::try_from(name.len() + 4)?;
            let device_len = u16::try_from(offset + usize::from(node_len) + 4)?;
            let mut out = LOAD_OPTION_ACTIVE.to_le_bytes().to_vec();
            out.extend(device_len.to_le_bytes());
            out.extend(label.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
            out.extend_from_slice(&dp[..offset]);
            out.extend([4, 4]);
            out.extend(node_len.to_le_bytes());
            out.extend(name);
            out.extend([0x7f, 0xff, 4, 0]);
            return Ok(out);
        }
        offset += len;
    }
    bail!("stable Linux selector requires a single EFI file device path");
}

fn verify_rescue(esp: &Path, generation: &Generation) -> Result<()> {
    if sha256_hex(&fs::read(esp.join(RESCUE)).context("reading stable EFI rescue UKI")?)
        != generation.uki_sha256
    {
        bail!("EFI rescue UKI differs from the enrolled rescue generation");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn flush_installation(root: &Path, esp: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    for dir in [root, esp] {
        let file = File::open(dir)?;
        if unsafe { libc::syncfs(file.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("flushing filesystem {}", dir.display()));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn flush_installation(_root: &Path, _esp: &Path) -> Result<()> {
    // Disk simulation can run on a development host. Real mounted-root deployments
    // require a backend with a verified filesystem-wide flush.
    if std::env::var_os("ENEWALD_EFIVARS_DIR").is_none() {
        bail!("Linux deployment filesystem flush requires a Linux host");
    }
    Ok(())
}

pub fn enroll_linux(esp_mount: Option<&Path>, disk: &Path, part: Option<u32>) -> Result<()> {
    require_admin("enroll")?;
    let root = state_root();
    require_running_installation(&root)?;
    anyhow::ensure!(
        root.join("enewald-installed").is_file(),
        "not an installed enewaldOS root"
    );
    let _lock = BootLock::acquire(&root)?;
    let efi = EfiStore::open();
    efi.require_available()?;
    if let Some(mut state) = load(&root)? {
        state.reconcile(&root, &efi)?;
        println!("already enrolled in Linux reboot-based deployment");
        return Ok(());
    }

    let esp = esp_mount
        .map(Path::to_path_buf)
        .unwrap_or_else(default_esp_mount);
    let partition = gpt::find_esp(disk, part)?;
    let esp_uuid = partition.partuuid();
    check_esp(&root, &esp, &esp_uuid)?;
    anyhow::ensure!(
        esp_uuid == read_setting(&root, "var/db/enewald/esp-partuuid")?,
        "disk does not contain this installation's ESP"
    );
    let root_uuid = read_setting(&root, "var/db/enewald/root-partuuid")?;
    let n: u32 = read_setting(&root, "system/generation")?.parse()?;
    let system = fs::read_link(root.join(GENERATIONS).join(n.to_string()))?;
    let mut record = inspect_system(&root, system.to_str().context("invalid system path")?)?;
    check_running(&root, n, &record.system, &root_uuid)?;
    let bytes = fs::read(esp.join(linux_uki_rel(n)))?;
    verify_uki(&bytes, n, &record, &root, &root_uuid)?;
    record.uki_sha256 = sha256_hex(&bytes);
    verify_rescue(&esp, &record)?;
    flush_installation(&root, &esp)?;

    let options = load_all_options(&efi)?;
    let mut order = read_boot_order(&efi)?;
    let mut matching_primaries = options
        .values()
        .filter(|o| o.is_primary_linux() && o.part_guid == Some(partition.unique_guid));
    let primary = if let Some(existing) = matching_primaries.next() {
        anyhow::ensure!(
            matching_primaries.next().is_none(),
            "multiple primary Linux entries for this installation"
        );
        anyhow::ensure!(
            matching_entry(existing, &esp_uuid, &linux_uki_efi_path(n)),
            "confirm the healthy boot and synchronize the legacy Linux default before enrolling"
        );
        existing.num
    } else {
        let used: BTreeSet<_> = efi
            .list_boot_nums()?
            .into_iter()
            .chain(order.iter().copied())
            .collect();
        let num = (0x0010u16..0xffff)
            .find(|n| !used.contains(n))
            .context("no free EFI entry for enrollment")?;
        set_checked(
            &efi,
            &format!("Boot{num:04X}"),
            &encode_load_option(LINUX_LABEL, &partition, &linux_uki_efi_path(n)),
        )?;
        num
    };

    let legacy_entries: BTreeSet<_> = options
        .values()
        .filter(|o| {
            o.part_guid == Some(partition.unique_guid)
                && o.linux_generation()
                    .is_some_and(|n| o.description == linux_gen_label(n))
        })
        .map(|o| o.num)
        .collect();
    let index = order
        .iter()
        .position(|num| *num == primary || legacy_entries.contains(num))
        .unwrap_or(order.len());
    order.retain(|num| *num != primary && !legacy_entries.contains(num));
    order.insert(index, primary);
    let order_bytes: Vec<_> = order.iter().flat_map(|num| num.to_le_bytes()).collect();
    if read_boot_order(&efi)? != order {
        set_checked(&efi, "BootOrder", &order_bytes)?;
    }

    // Keep cross-OS boot-default eligibility available from other installations.
    // The generation itself is always read from the stable primary entry.
    let mut trials = ConfirmedTrials::load(&efi);
    trials.linux_generation = Some(n);
    trials.save(&efi)?;

    let state = Deployment {
        primary,
        esp_uuid,
        root_uuid,
        confirmed: n,
        previous: None,
        rescue: n,
        highest: local_generations(&root).keys().copied().max().unwrap_or(n),
        failed_trial: None,
        pending: None,
        promotion: None,
        in_progress: None,
        generations: BTreeMap::from([(n, record)]),
    };
    state.save(&root)?;
    println!(
        "enrolled Linux generation {n} with stable firmware entry Boot{primary:04X} and EFI rescue"
    );
    Ok(())
}

pub fn activate_enrolled(root: &Path, system: &str) -> Result<bool> {
    let Some(state) = load(root)? else {
        return Ok(false);
    };
    let esp = if root == Path::new("/") {
        default_esp_mount()
    } else {
        root.join("boot/efi")
    };
    let console = read_setting(
        root,
        &format!("{}/etc/enewald/console", system.trim_start_matches('/')),
    )?;
    let result = stage_linux_generation(&StageOpts {
        root,
        system,
        esp_mount: &esp,
        esp_disk: None,
        esp_part: None,
        root_partuuid: &state.root_uuid,
        console: &console,
        set_boot_next: true,
        confirm_initial: false,
    })?;
    println!("Linux generation {} {}", result.generation, result.status());
    Ok(true)
}

pub fn rollback_enrolled(generation: Option<u32>, json_out: bool) -> Result<()> {
    require_admin("rollback")?;
    let root = state_root();
    let _lock = BootLock::acquire(&root)?;
    let mut state =
        load(&root)?.context("this installation is not enrolled in reboot-based deployment")?;
    state.schedule_command(
        &root,
        &default_esp_mount(),
        &EfiStore::open(),
        generation,
        true,
        json_out,
    )
}

pub(super) fn in_progress_system(root: &Path) -> Result<Option<String>> {
    Ok(load(root)?.and_then(|state| state.in_progress.map(|(_, system)| system)))
}

/// Recreate a lost stable selector from the tested rescue boot and the durable journal.
pub fn repair_linux(esp_mount: Option<&Path>, disk: &Path, part: Option<u32>) -> Result<()> {
    require_admin("repair-linux")?;
    let root = state_root();
    require_running_installation(&root)?;
    let _lock = BootLock::acquire(&root)?;
    let mut state = load(&root)?.context("this installation is not enrolled")?;
    let esp = esp_mount
        .map(Path::to_path_buf)
        .unwrap_or_else(default_esp_mount);
    let efi = EfiStore::open();
    efi.require_available()?;
    let partition = gpt::find_esp(disk, part)?;
    anyhow::ensure!(
        partition.partuuid() == state.esp_uuid,
        "disk does not contain the enrolled ESP"
    );
    verify_rescue(&esp, &state.generations[&state.rescue])?;
    state.verified_generation(&root, &esp, state.confirmed)?;
    let rescue = &state.generations[&state.rescue];
    check_running(&root, state.rescue, &rescue.system, &state.root_uuid)?;
    let name = format!("Boot{:04X}", state.primary);
    if let Some((_, bytes)) = efi.get_var(&name, &EFI_GLOBAL_GUID)? {
        let existing = decode_load_option(state.primary, &bytes)?;
        anyhow::ensure!(
            existing.is_primary_linux()
                && [Some(state.confirmed), state.promotion]
                    .into_iter()
                    .flatten()
                    .any(|n| matching_entry(&existing, &state.esp_uuid, &linux_uki_efi_path(n))),
            "{name} belongs to another EFI entry"
        );
    } else {
        set_checked(
            &efi,
            &name,
            &encode_load_option(
                LINUX_LABEL,
                &partition,
                &linux_uki_efi_path(state.confirmed),
            ),
        )?;
    }
    let mut order = read_boot_order(&efi)?;
    if !order.contains(&state.primary) {
        order.push(state.primary);
        let bytes: Vec<_> = order.iter().flat_map(|num| num.to_le_bytes()).collect();
        set_checked(&efi, "BootOrder", &bytes)?;
    }
    state.reconcile(&root, &efi)?;
    println!("restored {name} for Linux generation {}", state.confirmed);
    Ok(())
}
