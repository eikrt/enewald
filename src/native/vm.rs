//! Shared derivation and QEMU support for native builds in an offline VM.

use super::{Store, nar};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

pub struct Package {
    name: String,
    pub program: String,
    pub out_path: String,
    pub drv_path: String,
    text: String,
    deps: Vec<Package>,
}

impl Package {
    pub(super) fn from_plan(builder: &str, name: &str, program: &str, plan: Json) -> Result<Self> {
        Self::from_plan_with_deps(builder, name, program, plan, Vec::new())
    }

    pub(super) fn from_plan_with_deps(
        builder: &str,
        name: &str,
        program: &str,
        plan: Json,
        deps: Vec<Package>,
    ) -> Result<Self> {
        let plan = plan.to_string();
        let inner = Sha256::digest(format!("{builder}\n{plan}").as_bytes()).into();
        let out_path = super::make_store_path("output:out", &inner, name);
        let mut input_drvs = std::collections::BTreeSet::new();
        fn collect_drvs<'a>(deps: &'a [Package], out: &mut std::collections::BTreeSet<&'a str>) {
            for dep in deps {
                if out.insert(dep.drv_path.as_str()) {
                    collect_drvs(&dep.deps, out);
                }
            }
        }
        collect_drvs(&deps, &mut input_drvs);
        let inputs = input_drvs
            .into_iter()
            .map(|drv| format!("(\"{drv}\",[\"out\"])"))
            .collect::<Vec<_>>()
            .join(",");
        // Keep the build request opaque: seeds are fetched only to build the package.
        let request = crate::lock::base64(plan.as_bytes());
        let text = format!(
            "Derive([(\"out\",\"{out_path}\",\"\",\"\")],[{inputs}],[],\"builtin\",\"{builder}\",[],[(\"name\",\"{name}\"),(\"request\",\"{request}\")])"
        );
        let drv_name = format!("{name}.drv");
        // add_tree stores a single file as a recursive fixed-output object.
        let mut nar_hash = nar::HashingWriter::default();
        nar::dump_regular(text.as_bytes(), &mut nar_hash)?;
        let drv_path = super::source_path(&nar_hash.finish(), &drv_name);
        Ok(Self {
            name: drv_name,
            program: program.to_owned(),
            out_path,
            drv_path,
            text,
            deps,
        })
    }

    pub fn register(&self, store: &Store) -> Result<()> {
        for dep in &self.deps {
            dep.register(store)?;
        }
        if store.is_valid(&self.drv_path) {
            return Ok(());
        }
        let tmp = store.temp_path("vm-drv")?;
        fs::write(&tmp, &self.text)?;
        let added = store.add_tree(&tmp, &self.name);
        let cleanup = nar::remove_tree(&tmp);
        ensure!(
            added? == self.drv_path,
            "native VM derivation hash mismatch"
        );
        Ok(cleanup?)
    }

    pub fn output_closure(&self) -> Vec<String> {
        fn collect(pkg: &Package, seen: &mut std::collections::BTreeSet<String>, out: &mut Vec<String>) {
            for dep in &pkg.deps {
                collect(dep, seen, out);
            }
            if seen.insert(pkg.out_path.clone()) {
                out.push(pkg.out_path.clone());
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        collect(self, &mut seen, &mut out);
        out
    }

    pub fn deps(&self) -> &[Package] {
        &self.deps
    }
}

pub(super) fn file_name<'a>(value: &'a Json, field: &str) -> Result<&'a str> {
    let name = value
        .as_str()
        .with_context(|| format!("expected {field}"))?;
    ensure!(
        !name.is_empty()
            && name.len() <= 80
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.+".contains(&c)),
        "{field} must be a simple file name"
    );
    Ok(name)
}

pub(super) fn hex_hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub(super) fn validate_static_aarch64(
    bytes: &[u8],
    osabi: Option<object::elf::OsAbi>,
) -> Result<()> {
    use object::elf::{EM_AARCH64, ET_DYN, ET_EXEC, PT_INTERP};
    use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};
    let elf =
        ElfFile64::<object::LittleEndian>::parse(bytes).context("expected an ELF executable")?;
    let header = elf.elf_header();
    let endian = elf.endian();
    let segments = elf.elf_program_headers();
    ensure!(
        osabi.is_none_or(|osabi| header.e_ident().os_abi == osabi)
            && header.e_machine(endian) == EM_AARCH64
            && matches!(header.e_type(endian), ET_EXEC | ET_DYN)
            && header.e_entry(endian) != 0
            && !segments.iter().any(|p| p.p_type(endian) == PT_INTERP),
        "native image programs must be statically linked aarch64 executables"
    );
    Ok(())
}

pub(super) fn validate_freebsd_elf_aarch64(bytes: &[u8]) -> Result<()> {
    use object::elf::{ELFOSABI_FREEBSD, ELFOSABI_NONE, EM_AARCH64, ET_DYN, ET_EXEC, ET_REL};
    use object::read::elf::{ElfFile64, FileHeader};
    let elf =
        ElfFile64::<object::LittleEndian>::parse(bytes).context("expected an ELF binary")?;
    let header = elf.elf_header();
    let endian = elf.endian();
    ensure!(
        matches!(header.e_ident().os_abi, ELFOSABI_FREEBSD | ELFOSABI_NONE)
            && header.e_machine(endian) == EM_AARCH64
            && matches!(header.e_type(endian), ET_EXEC | ET_DYN | ET_REL),
        "expected an aarch64 FreeBSD ELF64 binary or shared library"
    );
    Ok(())
}

pub(super) fn validate_archive_aarch64(bytes: &[u8]) -> Result<()> {
    use object::elf::{ELFOSABI_FREEBSD, ELFOSABI_NONE, EM_AARCH64, ET_REL};
    use object::read::archive::ArchiveFile;
    use object::read::elf::{ElfFile64, FileHeader};
    let archive = ArchiveFile::parse(bytes).context("expected a static library archive")?;
    let mut objects = 0usize;
    for member in archive.members() {
        let member = member.context("reading archive member")?;
        let data = member.data(bytes).context("reading archive member bytes")?;
        if !data.starts_with(b"\x7fELF") {
            continue;
        }
        let elf = ElfFile64::<object::LittleEndian>::parse(data)
            .context("expected an ELF relocatable object in archive")?;
        let header = elf.elf_header();
        let endian = elf.endian();
        let os_abi = header.e_ident().os_abi;
        ensure!(
            matches!(os_abi, ELFOSABI_FREEBSD | ELFOSABI_NONE)
                && header.e_machine(endian) == EM_AARCH64
                && header.e_type(endian) == ET_REL,
            "static library archive members must be aarch64 ELF relocatable objects"
        );
        objects += 1;
    }
    ensure!(objects > 0, "static library archive has no object members");
    Ok(())
}

pub(super) fn validate_efi_aarch64(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() >= 0x40 && &bytes[0..2] == b"MZ",
        "expected a PE32+ EFI executable (missing MZ header)"
    );
    let pe_offset = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe_offset
        .checked_add(24)
        .context("PE header offset overflow")?;
    ensure!(
        bytes.get(pe_offset..pe_offset + 4) == Some(b"PE\0\0")
            && bytes.get(pe_offset + 4..pe_offset + 6) == Some(&0xaa64u16.to_le_bytes())
            && bytes.get(opt..opt + 2) == Some(&0x020bu16.to_le_bytes())
            && bytes.get(opt + 68..opt + 70) == Some(&0x000au16.to_le_bytes()),
        "expected an aarch64 PE32+ UEFI application"
    );
    Ok(())
}

pub(super) fn validate_kernel_aarch64(bytes: &[u8]) -> Result<()> {
    use object::elf::{ELFOSABI_FREEBSD, ELFOSABI_NONE, EM_AARCH64, ET_EXEC, PT_INTERP, PT_LOAD};
    use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};
    let elf =
        ElfFile64::<object::LittleEndian>::parse(bytes).context("expected a kernel ELF image")?;
    let header = elf.elf_header();
    let endian = elf.endian();
    let segments = elf.elf_program_headers();
    ensure!(
        matches!(header.e_ident().os_abi, ELFOSABI_NONE | ELFOSABI_FREEBSD)
            && header.e_machine(endian) == EM_AARCH64
            && header.e_type(endian) == ET_EXEC
            && header.e_entry(endian) != 0
            && segments.iter().any(|p| p.p_type(endian) == PT_LOAD),
        "expected an aarch64 ELF64 kernel executable"
    );
    for seg in segments.iter().filter(|p| p.p_type(endian) == PT_INTERP) {
        let data = seg
            .data(endian, bytes)
            .ok()
            .context("reading kernel PT_INTERP")?;
        ensure!(
            data == b"/red/herring\0",
            "unexpected kernel ELF interpreter"
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct VmOpts {
    pub mem_mb: u32,
    pub cpus: u32,
    pub timeout_secs: u64,
}

impl Default for VmOpts {
    fn default() -> Self {
        Self {
            mem_mb: 1024,
            cpus: 2,
            timeout_secs: 600,
        }
    }
}

pub(super) fn run_builder(
    work: &Path,
    kernel: &Path,
    initrd: &Path,
    seed: &Path,
    job: &Path,
) -> Result<()> {
    run_builder_with(work, kernel, initrd, seed, job, VmOpts::default())
}

pub(super) fn run_builder_with(
    work: &Path,
    kernel: &Path,
    initrd: &Path,
    seed: &Path,
    job: &Path,
    opts: VmOpts,
) -> Result<()> {
    let qemu = std::env::var_os("QEMU").unwrap_or_else(|| "qemu-system-aarch64".into());
    // Mount only the toolchain disk and the job directory. Compilation is
    // offline, with a scratch root and no shared host environment.
    let qemu_path = |path: &Path| path.to_string_lossy().replace(',', ",,");
    let disk = format!(
        "file={},format=raw,if=none,id=seed,readonly=on",
        qemu_path(seed)
    );
    let share = format!(
        "local,path={},mount_tag=job,security_model=none",
        qemu_path(job)
    );
    let (accel, cpu) = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => ("hvf", "host"),
        ("linux", "aarch64")
            if fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/kvm")
                .is_ok() =>
        {
            ("kvm", "host")
        }
        _ => ("tcg", "cortex-a72"),
    };
    let mem = format!("{}M", opts.mem_mb);
    let smp = opts.cpus.to_string();
    let log = work.join("build.log");
    let out = File::create(&log)?;
    let mut child = std::process::Command::new(qemu)
        .args([
            "-M", "virt", "-accel", accel, "-cpu", cpu, "-m", &mem, "-smp", &smp,
        ])
        .args([
            "-nodefaults",
            "-nic",
            "none",
            "-nographic",
            "-serial",
            "stdio",
            "-no-reboot",
        ])
        .arg("-kernel")
        .arg(kernel)
        .arg("-initrd")
        .arg(initrd)
        .args(["-append", "console=ttyAMA0 rdinit=/init quiet panic=1"])
        .args(["-drive", &disk, "-device", "virtio-blk-device,drive=seed"])
        .args(["-virtfs", &share])
        .stdin(Stdio::null())
        .stderr(out.try_clone()?)
        .stdout(out)
        .spawn()
        .context("starting the aarch64 build VM")?;
    let deadline = Instant::now() + Duration::from_secs(opts.timeout_secs);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status.to_string();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            break "timed out".to_string();
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let marker = job.join("result");
    if fs::symlink_metadata(&marker).is_ok_and(|m| m.is_file() && m.len() == 3)
        && fs::read(&marker)? == b"ok\n"
    {
        return Ok(());
    }
    let mut tail = std::collections::VecDeque::with_capacity(30);
    for line in BufReader::new(File::open(log)?).lines() {
        if tail.len() == 30 {
            tail.pop_front();
        }
        tail.push_back(line.unwrap_or_default());
    }
    bail!(
        "build VM exited ({status}):\n{}",
        tail.into_iter().collect::<Vec<_>>().join("\n")
    );
}
