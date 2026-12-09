//! UEFI boot management (`enewald boot`) and safe Linux generation staging.
//!
//! Works across both installed enewaldOS targets:
//! - Linux: `/sys/firmware/efi/efivars` (efivarfs)
//! - FreeBSD: `/dev/efi` (`EFIIOC_VAR_GET` / `EFIIOC_VAR_SET` / `EFIIOC_VAR_NEXT`)
//! - Tests: `ENEWALD_EFIVARS_DIR=<dir>` (efivarfs-compatible files)

mod deployment;
mod freebsd;

pub use deployment::{enroll_linux, repair_linux};
pub use freebsd::{enroll as enroll_freebsd, stage as stage_freebsd};

pub fn activate_enrolled(root: &Path, system: &str) -> Result<bool> {
    if freebsd::load(root)?.is_some() {
        return stage_freebsd(root, system, false).map(|()| true);
    }
    deployment::activate_enrolled(root, system)
}

pub fn rollback_enrolled(generation: Option<u32>, json_out: bool) -> Result<()> {
    require_admin("rollback")?;
    let root = state_root();
    {
        let _lock = BootLock::acquire(&root)?;
        if let Some(mut state) = freebsd::load(&root)? {
            return state.rollback(&root, generation, json_out);
        }
    }
    deployment::rollback_enrolled(generation, json_out)
}

pub(crate) fn in_progress_system(root: &Path) -> Result<Option<String>> {
    Ok(deployment::in_progress_system(root)?.or(freebsd::in_progress_system(root)?))
}

use crate::{gpt, uki};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value as Json, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Standard UEFI `EFI_GLOBAL_VARIABLE` GUID (`8be4df61-93ca-11d2-aa0d-00e098032b8c`).
pub const EFI_GLOBAL_GUID_STR: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
pub const EFI_GLOBAL_GUID: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];

/// Enewald vendor UEFI variable GUID (`e7e3a1d0-5a2e-4f88-9c31-656e6577616c`).
pub const ENEWALD_GUID: [u8; 16] = [
    0xd0, 0xa1, 0xe3, 0xe7, 0x2e, 0x5a, 0x88, 0x4f, 0x9c, 0x31, 0x65, 0x6e, 0x65, 0x77, 0x61, 0x6c,
];

/// NV | BS | RT attributes for persistent UEFI boot variables.
pub const EFI_ATTR_NV_BS_RT: u32 = 0x0000_0007;
/// `LOAD_OPTION_ACTIVE` flag in `EFI_LOAD_OPTION`.
pub const LOAD_OPTION_ACTIVE: u32 = 0x0000_0001;

pub const FREEBSD_LABEL: &str = "enewaldOS FreeBSD";
pub const LINUX_LABEL: &str = "enewaldOS Linux";

pub fn linux_gen_label(gen_n: u32) -> String {
    format!("enewaldOS Linux (gen {gen_n})")
}

pub fn linux_uki_rel(gen_n: u32) -> String {
    format!("EFI/enewald/linux-gen-{gen_n}.efi")
}

pub fn linux_uki_efi_path(gen_n: u32) -> String {
    format!("\\EFI\\enewald\\linux-gen-{gen_n}.efi")
}

/// GRUB's menu (`image.bootloader = "grub"`, src/nix/image/grub.nix). When an
/// ESP has it, GRUB owns the fallback path `EFI/BOOT/BOOT<ARCH>.EFI`.
pub const GRUB_CFG_REL: &str = "EFI/enewald/grub.cfg";
pub const GRUB_LABEL: &str = "enewaldOS (GRUB menu)";
const LINUX_FALLBACK_REL: &str = "EFI/BOOT/BOOTAA64.EFI";
const LINUX_RESCUE_GRUB_REL: &str = "EFI/enewald/linux-rescue.efi";

/// Where this ESP keeps the confirmed Linux generation's UKI copy (the
/// rescue boot): the fallback path, or, when GRUB owns that, the vendor
/// path GRUB's "enewaldOS Linux" entry chainloads.
pub fn linux_rescue_rel(esp: &Path) -> &'static str {
    if esp.join(GRUB_CFG_REL).is_file() { LINUX_RESCUE_GRUB_REL } else { LINUX_FALLBACK_REL }
}

/// GRUB's image name for the CPU enewald runs on (grub.nix: `arch.file`).
pub fn grub_efi_path() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "\\EFI\\enewald\\grubx64.efi"
    } else if cfg!(target_arch = "riscv64") {
        "\\EFI\\enewald\\grubriscv64.efi"
    } else {
        "\\EFI\\enewald\\grubaa64.efi"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    FreeBSD,
    Linux,
}

impl Target {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "freebsd" => Ok(Self::FreeBSD),
            "linux" => Ok(Self::Linux),
            other => bail!("unknown boot target '{other}' (expected 'freebsd' or 'linux')"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FreeBSD => "freebsd",
            Self::Linux => "linux",
        }
    }
}

pub fn running_target() -> Option<Target> {
    if let Ok(v) = std::env::var("ENEWALD_RUNNING_TARGET") {
        return Target::parse(&v).ok();
    }
    if let Ok(s) = std::fs::read_to_string(state_root().join("system/target"))
        && let Ok(t) = Target::parse(s.trim())
    {
        return Some(t);
    }
    match std::env::consts::OS {
        "freebsd" => Some(Target::FreeBSD),
        "linux" => Some(Target::Linux),
        _ => None,
    }
}

pub fn running_generation() -> Option<u32> {
    if let Ok(v) = std::env::var("ENEWALD_RUNNING_GENERATION") {
        return v.trim().parse().ok();
    }
    std::fs::read_to_string(state_root().join("system/generation")).ok()?.trim().parse().ok()
}

fn state_root() -> PathBuf {
    std::env::var_os("ENEWALD_BOOT_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn default_esp_mount() -> PathBuf {
    std::env::var_os("ENEWALD_ESP_MOUNT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/boot/efi"))
}

fn require_admin(action: &str) -> Result<()> {
    if std::env::var_os("ENEWALD_EFIVARS_DIR").is_some() || std::env::var_os("ENEWALD_ALLOW_NONROOT_BOOT").is_some() {
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("enewald boot {action} changes firmware state: run it as root (e.g. `doas enewald boot {action} ...`)");
    }
    Ok(())
}

/// Exclusive lock serializing staging and boot selection.
pub struct BootLock {
    _file: File,
}

impl BootLock {
    pub fn acquire(root: &Path) -> Result<Self> {
        let dir = root.join("nix/var/enewald");
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join("boot.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        use std::os::fd::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("locking {}", path.display()));
        }
        Ok(Self { _file: file })
    }
}

// ---------------------------------------------------------------------------
// UEFI variable store abstraction

#[derive(Clone, Debug)]
pub enum EfiStore {
    Dir(PathBuf),
    #[cfg(target_os = "freebsd")]
    FreeBsdDevEfi,
    Unavailable(String),
}

impl EfiStore {
    pub fn open() -> Self {
        if std::env::var_os("ENEWALD_EFI_UNAVAILABLE").is_some_and(|v| v != "0" && !v.is_empty()) {
            return Self::Unavailable("disabled by ENEWALD_EFI_UNAVAILABLE".into());
        }
        if let Some(dir) = std::env::var_os("ENEWALD_EFIVARS_DIR") {
            let p = PathBuf::from(dir);
            if p.is_dir() {
                return Self::Dir(p);
            }
            return Self::Unavailable(format!("ENEWALD_EFIVARS_DIR {} does not exist", p.display()));
        }
        #[cfg(target_os = "freebsd")]
        {
            if Path::new("/dev/efi").exists() {
                return Self::FreeBsdDevEfi;
            }
            return Self::Unavailable("/dev/efi is not present (no UEFI runtime services)".into());
        }
        #[cfg(target_os = "linux")]
        {
            let p = PathBuf::from("/sys/firmware/efi/efivars");
            if p.is_dir() {
                return Self::Dir(p);
            }
            return Self::Unavailable("/sys/firmware/efi/efivars is not mounted (no UEFI runtime services)".into());
        }
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        {
            Self::Unavailable("UEFI firmware variables are unavailable on this host OS".into())
        }
    }

    pub fn is_available(&self) -> bool {
        !matches!(self, Self::Unavailable(_))
    }

    fn require_available(&self) -> Result<()> {
        if let Self::Unavailable(why) = self {
            bail!(
                "UEFI firmware variables are unavailable ({why}); select an entry in the firmware boot picker instead"
            );
        }
        Ok(())
    }

    pub fn get_var(&self, name: &str, guid: &[u8; 16]) -> Result<Option<(u32, Vec<u8>)>> {
        match self {
            Self::Unavailable(why) => bail!("UEFI firmware variables are unavailable ({why})"),
            Self::Dir(dir) => {
                let path = dir.join(format!("{name}-{}", gpt::guid_to_string(guid)));
                let bytes = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e).with_context(|| format!("reading UEFI variable {}", path.display())),
                };
                if bytes.len() < 4 {
                    bail!("malformed UEFI variable {} (fewer than 4 bytes)", path.display());
                }
                let attr = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
                Ok(Some((attr, bytes[4..].to_vec())))
            }
            #[cfg(target_os = "freebsd")]
            Self::FreeBsdDevEfi => freebsd_efi::get_var(name, guid),
        }
    }

    pub fn set_var(&self, name: &str, guid: &[u8; 16], attr: u32, data: &[u8]) -> Result<()> {
        self.require_available()?;
        match self {
            Self::Unavailable(_) => unreachable!(),
            Self::Dir(dir) => {
                let path = dir.join(format!("{name}-{}", gpt::guid_to_string(guid)));
                clear_immutable(&path);
                let mut payload = Vec::with_capacity(4 + data.len());
                payload.extend_from_slice(&attr.to_le_bytes());
                payload.extend_from_slice(data);
                if dir != Path::new("/sys/firmware/efi/efivars") {
                    deployment::write_durable(&path, &payload)?;
                    return Ok(());
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&path)
                    .with_context(|| format!("opening UEFI variable {}", path.display()))?;
                // efivarfs requires a single write containing attributes + data.
                let n = f.write(&payload).with_context(|| format!("writing UEFI variable {}", path.display()))?;
                if n != payload.len() {
                    bail!("short write to UEFI variable {} ({n} of {} bytes)", path.display(), payload.len());
                }
                Ok(())
            }
            #[cfg(target_os = "freebsd")]
            Self::FreeBsdDevEfi => freebsd_efi::set_var(name, guid, attr, data),
        }
    }

    pub fn delete_var(&self, name: &str, guid: &[u8; 16]) -> Result<()> {
        self.require_available()?;
        match self {
            Self::Unavailable(_) => unreachable!(),
            Self::Dir(dir) => {
                let path = dir.join(format!("{name}-{}", gpt::guid_to_string(guid)));
                if !path.exists() {
                    return Ok(());
                }
                clear_immutable(&path);
                match std::fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e).with_context(|| format!("deleting UEFI variable {}", path.display())),
                }
            }
            #[cfg(target_os = "freebsd")]
            Self::FreeBsdDevEfi => freebsd_efi::delete_var(name, guid),
        }
    }

    /// List all `BootXXXX` variable numbers present under `EFI_GLOBAL_VARIABLE`.
    pub fn list_boot_nums(&self) -> Result<Vec<u16>> {
        match self {
            Self::Unavailable(why) => bail!("UEFI firmware variables are unavailable ({why})"),
            Self::Dir(dir) => {
                let suffix = format!("-{EFI_GLOBAL_GUID_STR}");
                let mut nums = Vec::new();
                for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if let Some(stem) = fname.strip_suffix(&suffix)
                        && let Some(hex) = stem.strip_prefix("Boot")
                        && hex.len() == 4
                        && let Ok(n) = u16::from_str_radix(hex, 16)
                    {
                        nums.push(n);
                    }
                }
                nums.sort();
                Ok(nums)
            }
            #[cfg(target_os = "freebsd")]
            Self::FreeBsdDevEfi => freebsd_efi::list_boot_nums(),
        }
    }
}

#[cfg(target_os = "linux")]
fn clear_immutable(path: &Path) {
    // Linux efivarfs sets FS_IMMUTABLE_FL on variables to guard against accidental rm.
    // On 64-bit Linux, FS_IOC_GETFLAGS = _IOR('f', 1, long) and FS_IOC_SETFLAGS = _IOW('f', 2, long).
    const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
    const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
    const FS_IMMUTABLE_FL: libc::c_long = 0x0000_0010;
    if let Ok(f) = OpenOptions::new().read(true).open(path) {
        use std::os::fd::AsRawFd;
        let mut flags: libc::c_long = 0;
        if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_GETFLAGS as _, &mut flags) } == 0 && (flags & FS_IMMUTABLE_FL) != 0 {
            flags &= !FS_IMMUTABLE_FL;
            let _ = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_SETFLAGS as _, &flags) };
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn clear_immutable(_path: &Path) {}

#[cfg(target_os = "freebsd")]
mod freebsd_efi {
    use super::*;
    use std::os::fd::AsRawFd;

    #[repr(C)]
    struct EfiVarIoctl {
        name: *mut u16,
        namesize: usize,
        vendor: [u8; 16],
        attrib: u32,
        data: *mut u8,
        datasize: usize,
    }

    const _: () = assert!(std::mem::size_of::<EfiVarIoctl>() == 56);
    // _IOWR('E', 4..6, struct efi_var_ioctl) on FreeBSD: IOC_INOUT (0xc0000000) | (56 << 16) | ('E' << 8) | n
    const EFIIOC_VAR_GET: libc::c_ulong = 0xc038_4504;
    const EFIIOC_VAR_NEXT: libc::c_ulong = 0xc038_4505;
    const EFIIOC_VAR_SET: libc::c_ulong = 0xc038_4506;

    fn open_dev(write: bool) -> Result<File> {
        OpenOptions::new()
            .read(true)
            .write(write)
            .open("/dev/efi")
            .context("opening /dev/efi (requires root and UEFI runtime services)")
    }

    fn to_utf16_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn get_var(name: &str, guid: &[u8; 16]) -> Result<Option<(u32, Vec<u8>)>> {
        let f = open_dev(false)?;
        let mut name_u16 = to_utf16_nul(name);
        let mut buf = vec![0u8; 4096];
        for _ in 0..2 {
            let mut ev = EfiVarIoctl {
                name: name_u16.as_mut_ptr(),
                namesize: name_u16.len() * 2,
                vendor: *guid,
                attrib: 0,
                data: buf.as_mut_ptr(),
                datasize: buf.len(),
            };
            let rc = unsafe { libc::ioctl(f.as_raw_fd(), EFIIOC_VAR_GET, &mut ev) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(None);
                }
                return Err(err).with_context(|| format!("EFIIOC_VAR_GET {name}"));
            }
            if ev.data.is_null() {
                buf.resize(ev.datasize, 0);
                continue;
            }
            buf.truncate(ev.datasize);
            return Ok(Some((ev.attrib, buf)));
        }
        bail!("EFIIOC_VAR_GET {name}: buffer size changed repeatedly")
    }

    pub fn set_var(name: &str, guid: &[u8; 16], attr: u32, data: &[u8]) -> Result<()> {
        let f = open_dev(true)?;
        let mut name_u16 = to_utf16_nul(name);
        let mut copy = data.to_vec();
        let mut ev = EfiVarIoctl {
            name: name_u16.as_mut_ptr(),
            namesize: name_u16.len() * 2,
            vendor: *guid,
            attrib: attr,
            data: if copy.is_empty() { std::ptr::null_mut() } else { copy.as_mut_ptr() },
            datasize: copy.len(),
        };
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), EFIIOC_VAR_SET, &mut ev) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("EFIIOC_VAR_SET {name}"));
        }
        Ok(())
    }

    pub fn delete_var(name: &str, guid: &[u8; 16]) -> Result<()> {
        let f = open_dev(true)?;
        let mut name_u16 = to_utf16_nul(name);
        let mut ev = EfiVarIoctl {
            name: name_u16.as_mut_ptr(),
            namesize: name_u16.len() * 2,
            vendor: *guid,
            attrib: 0,
            data: std::ptr::null_mut(),
            datasize: 0,
        };
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), EFIIOC_VAR_SET, &mut ev) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err).with_context(|| format!("deleting UEFI variable {name}"));
        }
        Ok(())
    }

    pub fn list_boot_nums() -> Result<Vec<u16>> {
        let f = open_dev(false)?;
        let mut name_buf = vec![0u16; 512];
        let mut vendor = [0u8; 16];
        let mut nums = Vec::new();
        loop {
            let mut ev = EfiVarIoctl {
                name: name_buf.as_mut_ptr(),
                namesize: name_buf.len() * 2,
                vendor,
                attrib: 0,
                data: std::ptr::null_mut(),
                datasize: 0,
            };
            let rc = unsafe { libc::ioctl(f.as_raw_fd(), EFIIOC_VAR_NEXT, &mut ev) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    break;
                }
                return Err(err).context("EFIIOC_VAR_NEXT");
            }
            if ev.name.is_null() {
                name_buf.resize((ev.namesize / 2).max(name_buf.len() * 2), 0);
                continue;
            }
            vendor = ev.vendor;
            let nul = name_buf.iter().position(|&c| c == 0).unwrap_or(name_buf.len());
            let name = String::from_utf16_lossy(&name_buf[..nul]);
            if vendor == EFI_GLOBAL_GUID
                && let Some(hex) = name.strip_prefix("Boot")
                && hex.len() == 4
                && let Ok(n) = u16::from_str_radix(hex, 16)
            {
                nums.push(n);
            }
        }
        nums.sort();
        Ok(nums)
    }
}

// ---------------------------------------------------------------------------
// UEFI EFI_LOAD_OPTION & BootOrder / BootNext / BootCurrent encoding

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadOption {
    pub num: u16,
    pub attributes: u32,
    pub description: String,
    pub part_guid: Option<[u8; 16]>,
    pub efi_path: Option<String>,
    pub raw_device_path: Vec<u8>,
}

impl LoadOption {
    pub fn target(&self) -> Option<Target> {
        let d = self.description.to_ascii_lowercase();
        if d.contains("freebsd") {
            return Some(Target::FreeBSD);
        }
        if d.contains("linux") {
            return Some(Target::Linux);
        }
        if let Some(p) = &self.efi_path {
            let p = p.to_ascii_lowercase();
            if p.contains("linux-gen-") {
                return Some(Target::Linux);
            }
            if p.contains("freebsd") || p.contains("loader.efi") {
                return Some(Target::FreeBSD);
            }
        }
        None
    }

    pub fn linux_generation(&self) -> Option<u32> {
        if let Some(p) = &self.efi_path {
            let lower = p.to_ascii_lowercase();
            if let Some(rest) = lower.split("linux-gen-").nth(1)
                && let Some(num) = rest.strip_suffix(".efi")
                && let Ok(n) = num.parse::<u32>()
            {
                return Some(n);
            }
        }
        if let Some(rest) = self.description.split("(gen ").nth(1)
            && let Some(num) = rest.strip_suffix(')')
            && let Ok(n) = num.parse::<u32>()
        {
            return Some(n);
        }
        None
    }

    pub fn is_primary_linux(&self) -> bool {
        self.description == LINUX_LABEL
    }

    pub fn is_primary_freebsd(&self) -> bool {
        self.description == FREEBSD_LABEL
    }
}

/// Encode a UEFI Short-Form Hard Drive + File Path `EFI_LOAD_OPTION`.
pub fn encode_load_option(description: &str, esp: &gpt::Partition, efi_path: &str) -> Vec<u8> {
    let mut dp = Vec::new();
    // Node 1: Media Device Path (0x04), Hard Drive (0x01), Length = 42
    dp.push(0x04);
    dp.push(0x01);
    dp.extend_from_slice(&42u16.to_le_bytes());
    dp.extend_from_slice(&esp.number.to_le_bytes());
    dp.extend_from_slice(&esp.starting_lba.to_le_bytes());
    dp.extend_from_slice(&esp.size_lbas().to_le_bytes());
    dp.extend_from_slice(&esp.unique_guid);
    dp.push(0x02); // GPT
    dp.push(0x02); // GUID signature

    // Node 2: Media Device Path (0x04), File Path (0x04)
    let normalized = efi_path.replace('/', "\\");
    let normalized = if normalized.starts_with('\\') { normalized } else { format!("\\{normalized}") };
    let path_u16: Vec<u16> = normalized.encode_utf16().chain(std::iter::once(0)).collect();
    let fp_len = (4 + path_u16.len() * 2) as u16;
    dp.push(0x04);
    dp.push(0x04);
    dp.extend_from_slice(&fp_len.to_le_bytes());
    for c in path_u16 {
        dp.extend_from_slice(&c.to_le_bytes());
    }

    // Node 3: End of Hardware Device Path (0x7F, 0xFF, Length = 4)
    dp.extend_from_slice(&[0x7f, 0xff, 0x04, 0x00]);

    let desc_u16: Vec<u16> = description.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = Vec::with_capacity(6 + desc_u16.len() * 2 + dp.len());
    out.extend_from_slice(&LOAD_OPTION_ACTIVE.to_le_bytes());
    out.extend_from_slice(&(dp.len() as u16).to_le_bytes());
    for c in desc_u16 {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out.extend_from_slice(&dp);
    out
}

pub fn decode_load_option(num: u16, bytes: &[u8]) -> Result<LoadOption> {
    if bytes.len() < 8 {
        bail!("Boot{num:04X}: truncated EFI_LOAD_OPTION");
    }
    let attributes = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let fp_len = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
    let mut off = 6usize;
    let mut desc_u16 = Vec::new();
    while off + 2 <= bytes.len() {
        let c = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        off += 2;
        if c == 0 {
            break;
        }
        desc_u16.push(c);
    }
    let description = String::from_utf16_lossy(&desc_u16);
    let dp_end = (off + fp_len).min(bytes.len());
    let raw_device_path = bytes[off..dp_end].to_vec();

    let mut part_guid = None;
    let mut efi_path = None;
    let mut pos = 0usize;
    while pos + 4 <= raw_device_path.len() {
        let ty = raw_device_path[pos];
        let sub = raw_device_path[pos + 1];
        let len = u16::from_le_bytes([raw_device_path[pos + 2], raw_device_path[pos + 3]]) as usize;
        if len < 4 || pos + len > raw_device_path.len() {
            break;
        }
        if ty == 0x7f && sub == 0xff {
            break;
        }
        if ty == 0x04 && sub == 0x01 && len >= 42 && raw_device_path[pos + 40] == 0x02 && raw_device_path[pos + 41] == 0x02 {
            part_guid = Some(raw_device_path[pos + 24..pos + 40].try_into().unwrap());
        } else if ty == 0x04 && sub == 0x04 {
            let mut u16s = Vec::new();
            for ch in raw_device_path[pos + 4..pos + len].chunks_exact(2) {
                let c = u16::from_le_bytes([ch[0], ch[1]]);
                if c == 0 {
                    break;
                }
                u16s.push(c);
            }
            efi_path = Some(String::from_utf16_lossy(&u16s));
        }
        pos += len;
    }

    Ok(LoadOption { num, attributes, description, part_guid, efi_path, raw_device_path })
}

fn read_u16_var(efi: &EfiStore, name: &str) -> Result<Option<u16>> {
    match efi.get_var(name, &EFI_GLOBAL_GUID)? {
        Some((_, b)) if b.len() == 2 => Ok(Some(u16::from_le_bytes([b[0], b[1]]))),
        Some(_) => bail!("malformed EFI variable {name}"),
        None => Ok(None),
    }
}

fn read_boot_order(efi: &EfiStore) -> Result<Vec<u16>> {
    match efi.get_var("BootOrder", &EFI_GLOBAL_GUID)? {
        Some((_, b)) if b.len() % 2 == 0 => Ok(b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()),
        Some(_) => bail!("malformed EFI variable BootOrder"),
        None => Ok(Vec::new()),
    }
}

fn write_boot_order(efi: &EfiStore, order: &[u16]) -> Result<()> {
    let mut b = Vec::with_capacity(order.len() * 2);
    for n in order {
        b.extend_from_slice(&n.to_le_bytes());
    }
    efi.set_var("BootOrder", &EFI_GLOBAL_GUID, EFI_ATTR_NV_BS_RT, &b)
}

fn load_all_options(efi: &EfiStore) -> Result<BTreeMap<u16, LoadOption>> {
    let mut out = BTreeMap::new();
    for num in efi.list_boot_nums()? {
        if let Some((_, bytes)) = efi.get_var(&format!("Boot{num:04X}"), &EFI_GLOBAL_GUID)?
            && let Ok(opt) = decode_load_option(num, &bytes)
        {
            out.insert(num, opt);
        }
    }
    Ok(out)
}

fn allocate_boot_num(existing: &BTreeMap<u16, LoadOption>) -> Result<u16> {
    for n in 0x0010u16..0xFFFF {
        if !existing.contains_key(&n) {
            return Ok(n);
        }
    }
    bail!("no free UEFI BootXXXX slot available")
}

// ---------------------------------------------------------------------------
// Persistent boot state & cross-OS confirmation tracking

#[derive(Clone, Debug, Default)]
pub struct BootState {
    pub confirmed_generation: Option<u32>,
    pub recovery_generation: Option<u32>,
    pub generations: BTreeMap<u32, StagedGen>,
}

#[derive(Clone, Debug)]
pub struct StagedGen {
    pub system: String,
    pub uki: String,
    pub sha256: String,
    pub boot_num: Option<u16>,
}

impl BootState {
    pub fn path(root: &Path) -> PathBuf {
        root.join("nix/var/enewald/boot-state.json")
    }

    pub fn load(root: &Path) -> Result<Self> {
        let p = Self::path(root);
        let bytes = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", p.display())),
        };
        let v: Json = serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", p.display()))?;
        let mut gens = BTreeMap::new();
        if let Some(obj) = v["generations"].as_object() {
            for (k, g) in obj {
                if let Ok(n) = k.parse::<u32>() {
                    gens.insert(
                        n,
                        StagedGen {
                            system: g["system"].as_str().unwrap_or_default().to_string(),
                            uki: g["uki"].as_str().unwrap_or_default().to_string(),
                            sha256: g["sha256"].as_str().unwrap_or_default().to_string(),
                            boot_num: g["boot_num"].as_u64().map(|x| x as u16),
                        },
                    );
                }
            }
        }
        Ok(Self {
            confirmed_generation: v["confirmed_generation"].as_u64().map(|x| x as u32),
            recovery_generation: v["recovery_generation"].as_u64().map(|x| x as u32),
            generations: gens,
        })
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let p = Self::path(root);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut gens = Map::new();
        for (n, g) in &self.generations {
            gens.insert(
                n.to_string(),
                json!({
                    "system": g.system,
                    "uki": g.uki,
                    "sha256": g.sha256,
                    "boot_num": g.boot_num,
                }),
            );
        }
        let doc = json!({
            "confirmed_generation": self.confirmed_generation,
            "recovery_generation": self.recovery_generation,
            "generations": gens,
        });
        let tmp = p.with_extension("json.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all((serde_json::to_string_pretty(&doc)? + "\n").as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &p)?;
        deployment::flush_dir(p.parent().context("missing boot state directory")?)
    }
}

/// Cross-OS confirmed trial state stored in UEFI `EnewaldConfirmed`.
#[derive(Clone, Debug, Default)]
pub struct ConfirmedTrials {
    pub freebsd: bool,
    pub linux_generation: Option<u32>,
}

impl ConfirmedTrials {
    pub fn load(efi: &EfiStore) -> Self {
        let Ok(Some((_, b))) = efi.get_var("EnewaldConfirmed", &ENEWALD_GUID) else {
            return Self::default();
        };
        let Ok(v) = serde_json::from_slice::<Json>(&b) else {
            return Self::default();
        };
        Self {
            freebsd: v["freebsd"].as_bool().unwrap_or(false),
            linux_generation: v["linux_generation"].as_u64().map(|x| x as u32),
        }
    }

    pub fn save(&self, efi: &EfiStore) -> Result<()> {
        let bytes = serde_json::to_vec(&json!({
            "freebsd": self.freebsd,
            "linux_generation": self.linux_generation,
        }))?;
        efi.set_var("EnewaldConfirmed", &ENEWALD_GUID, EFI_ATTR_NV_BS_RT, &bytes)
    }

    pub fn is_confirmed(&self, target: Target) -> bool {
        match target {
            Target::FreeBSD => self.freebsd,
            Target::Linux => self.linux_generation.is_some(),
        }
    }
}

/// Scan local `/nix/var/enewald/generations` symlinks.
fn local_generations(root: &Path) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    let dir = root.join("nix/var/enewald/generations");
    let Ok(rd) = std::fs::read_dir(&dir) else { return out };
    for e in rd.flatten() {
        if let Some(name) = e.file_name().to_str()
            && let Ok(n) = name.parse::<u32>()
            && let Ok(target) = std::fs::read_link(e.path())
        {
            out.insert(n, target.display().to_string());
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn sync_dir(dir: &Path) -> Result<()> {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// High-level operations for `enewald boot ...`

pub fn list(json_out: bool) -> Result<()> {
    let root = state_root();
    let efi = EfiStore::open();
    let running = running_target();
    let running_gen = running_generation();
    let state = BootState::load(&root)?;
    let managed = deployment::load(&root)?;
    let freebsd_deployment = freebsd::load(&root)?;
    let deployment = if let Some(state) = &freebsd_deployment {
        Some(state.status(&root))
    } else {
        managed.as_ref().map(|state| state.status(&root, &efi))
    };
    let local_gens = local_generations(&root);

    let (efi_available, efi_error, boot_order, boot_next, boot_current, options, confirmed) = if efi.is_available() {
        let order = read_boot_order(&efi).unwrap_or_default();
        let next = read_u16_var(&efi, "BootNext").ok().flatten();
        let cur = read_u16_var(&efi, "BootCurrent").ok().flatten();
        let opts = load_all_options(&efi).unwrap_or_default();
        let conf = ConfirmedTrials::load(&efi);
        (true, None, order, next, cur, opts, conf)
    } else {
        let why = match &efi {
            EfiStore::Unavailable(w) => Some(w.clone()),
            _ => None,
        };
        (false, why, Vec::new(), None, None, BTreeMap::new(), ConfirmedTrials::default())
    };

    let confirmed_generation = deployment.as_ref().map_or(state.confirmed_generation, |d| {
        d["confirmed"].as_u64().map(|n| n as u32)
    });
    let recovery_generation = deployment.as_ref().map_or(state.recovery_generation, |d| {
        d["recovery"].as_u64().map(|n| n as u32)
    });
    let default_entry = boot_order.first().and_then(|n| options.get(n));
    let next_entry = boot_next.and_then(|n| options.get(&n));
    let firmware_linux = confirmed.linux_generation.and_then(|_| {
        options.values().find(|entry| entry.is_primary_linux()).and_then(LoadOption::linux_generation)
    });

    if json_out {
        let entries: Vec<Json> = options
            .values()
            .map(|o| {
                json!({
                    "bootNum": format!("{:04X}", o.num),
                    "description": o.description,
                    "target": o.target().map(Target::as_str),
                    "generation": o.linux_generation(),
                    "efiPath": o.efi_path,
                    "partUuid": o.part_guid.as_ref().map(gpt::guid_to_string),
                    "inBootOrder": boot_order.contains(&o.num),
                })
            })
            .collect();
        let local: Vec<Json> = local_gens
            .iter()
            .map(|(n, sys)| {
                let st = state.generations.get(n);
                json!({
                    "n": n,
                    "system": sys,
                    "running": running_gen == Some(*n),
                    "confirmed": confirmed_generation == Some(*n),
                    "recovery": recovery_generation == Some(*n),
                    "pending": deployment.as_ref().is_some_and(|d| d["pending"] == *n),
                    "staged": managed.as_ref().is_some_and(|d| d.generations.contains_key(n))
                        || freebsd_deployment.as_ref().is_some_and(|d| d.is_staged(*n)),
                    "rescue": deployment.as_ref().is_some_and(|d| d["rescue"] == *n),
                    "uki": if managed.as_ref().is_some_and(|d| d.generations.contains_key(n)) { Some(linux_uki_rel(*n)) } else { st.map(|g| g.uki.clone()) },
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "running": {
                    "target": running.map(Target::as_str),
                    "generation": running_gen,
                },
                "deployment": deployment,
                "efiAvailable": efi_available,
                "efiError": efi_error,
                "default": default_entry.map(|o| json!({
                    "bootNum": format!("{:04X}", o.num),
                    "description": o.description,
                    "target": o.target().map(Target::as_str),
                    "generation": o.linux_generation(),
                })),
                "next": next_entry.map(|o| json!({
                    "bootNum": format!("{:04X}", o.num),
                    "description": o.description,
                    "target": o.target().map(Target::as_str),
                    "generation": o.linux_generation(),
                })),
                "bootCurrent": boot_current.map(|n| format!("{n:04X}")),
                "bootOrder": boot_order.iter().map(|n| format!("{n:04X}")).collect::<Vec<_>>(),
                "confirmed": {
                    "freebsd": confirmed.freebsd || (freebsd_deployment.is_some() && confirmed_generation.is_some()),
                    "linuxGeneration": if managed.is_some() { confirmed_generation } else { firmware_linux.or(confirmed.linux_generation).or(state.confirmed_generation) },
                },
                "entries": entries,
                "localGenerations": local,
            })
        );
        return Ok(());
    }

    println!(
        "running: {} (generation {})",
        running.map(Target::as_str).unwrap_or("unknown"),
        running_gen.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
    );
    if !efi_available {
        println!("firmware: unavailable ({})", efi_error.as_deref().unwrap_or("unknown"));
        println!("  select an entry in the UEFI firmware picker at boot");
    } else {
        match default_entry {
            Some(o) => println!("default: Boot{:04X}  {} ({})", o.num, o.description, o.efi_path.as_deref().unwrap_or("?")),
            None => println!("default: (none in BootOrder)"),
        }
        match next_entry {
            Some(o) => println!("next:    Boot{:04X}  {} ({})", o.num, o.description, o.efi_path.as_deref().unwrap_or("?")),
            None => println!("next:    (none scheduled)"),
        }
        println!("firmware entries:");
        let mut shown = false;
        for o in options.values() {
            if o.target().is_none() {
                continue;
            }
            shown = true;
            let mut tags = Vec::new();
            if boot_order.first() == Some(&o.num) {
                tags.push("default");
            }
            if boot_next == Some(o.num) {
                tags.push("next");
            }
            if boot_current == Some(o.num) {
                tags.push("current");
            }
            let suffix = if tags.is_empty() { String::new() } else { format!("  [{}]", tags.join(", ")) };
            println!("  Boot{:04X}  {:<28} {}{suffix}", o.num, o.description, o.efi_path.as_deref().unwrap_or(""));
        }
        if !shown {
            println!("  (no enewaldOS firmware entries registered)");
        }
    }
    if let Some(deployment) = &deployment {
        if let Some(error) = deployment["selectorError"].as_str() {
            println!("deployment selector unavailable ({error})");
        }
        if let Some(n) = deployment["failedTrial"].as_u64() {
            println!("recovered after unconfirmed trial of generation {n}");
        }
        if let Some(n) = deployment["staging"].as_u64() {
            println!("staging generation {n} is incomplete");
        }
    }
    if !local_gens.is_empty() {
        println!("local generations ({}):", running.map(Target::as_str).unwrap_or("unknown"));
        for (n, sys) in &local_gens {
            let mut tags = Vec::new();
            if running_gen == Some(*n) {
                tags.push("running");
            }
            if confirmed_generation == Some(*n) {
                tags.push("confirmed");
            }
            if recovery_generation == Some(*n) {
                tags.push("recovery");
            }
            if let Some(deployment) = &deployment {
                if deployment["pending"] == *n { tags.push("pending"); }
                if deployment["rescue"] == *n { tags.push("rescue"); }
            }
            let suffix = if tags.is_empty() { String::new() } else { format!("  ({})", tags.join(", ")) };
            println!("  {n:>3}  {sys}{suffix}");
        }
    }
    Ok(())
}

/// Register (or update) a named UEFI boot entry without changing BootOrder unless `prepend_order` is set.
pub fn register_entry(
    efi: &EfiStore,
    description: &str,
    esp: &gpt::Partition,
    efi_path: &str,
    ensure_in_order: bool,
) -> Result<u16> {
    let options = load_all_options(efi)?;
    let num = options
        .values()
        .find(|o| o.description == description)
        .map(|o| o.num)
        .unwrap_or(allocate_boot_num(&options)?);
    let data = encode_load_option(description, esp, efi_path);
    efi.set_var(&format!("Boot{num:04X}"), &EFI_GLOBAL_GUID, EFI_ATTR_NV_BS_RT, &data)?;
    if ensure_in_order {
        let mut order = read_boot_order(efi)?;
        if !order.contains(&num) {
            order.push(num);
            write_boot_order(efi, &order)?;
        }
    }
    Ok(num)
}

pub fn register_cmd(
    target: Target,
    disk: &Path,
    generation: Option<u32>,
    label: Option<&str>,
    esp_part: Option<u32>,
    efi_path: Option<&str>,
    json_out: bool,
) -> Result<()> {
    require_admin("register")?;
    let root = state_root();
    let _lock = BootLock::acquire(&root)?;
    let efi = EfiStore::open();
    efi.require_available()?;
    let esp = gpt::find_esp(disk, esp_part)?;
    let (desc, path) = match target {
        Target::FreeBSD => (
            label.unwrap_or(FREEBSD_LABEL).to_string(),
            efi_path.unwrap_or("\\EFI\\BOOT\\BOOTAA64.EFI").to_string(),
        ),
        Target::Linux => {
            let desc = match (label, generation) {
                (Some(l), _) => l.to_string(),
                (None, Some(n)) => linux_gen_label(n),
                (None, None) => LINUX_LABEL.to_string(),
            };
            let path = match (efi_path, generation) {
                (Some(p), _) => p.to_string(),
                (None, Some(n)) => linux_uki_efi_path(n),
                (None, None) => linux_uki_efi_path(1),
            };
            (desc, path)
        }
    };
    if target == Target::Linux && deployment::load(&root)?.is_some() {
        bail!("this installation manages its Linux EFI entries through enewald boot stage");
    }
    let num = register_entry(&efi, &desc, &esp, &path, true)?;
    if json_out {
        println!(
            "{}",
            json!({
                "bootNum": format!("{num:04X}"),
                "description": desc,
                "target": target.as_str(),
                "efiPath": path,
                "espPartUuid": esp.partuuid(),
            })
        );
    } else {
        println!("registered Boot{num:04X}: {desc} ({path} on ESP {})", esp.partuuid());
    }
    Ok(())
}

/// `enewald boot register grub`: a firmware entry for GRUB's menu at its
/// vendor path (it also owns the fallback path, which needs no entry). It's
/// not a target: BootNext/BootOrder for FreeBSD and Linux keep pointing at
/// their own loaders, so trials and defaults don't depend on the menu.
pub fn register_menu(
    disk: &Path,
    label: Option<&str>,
    esp_part: Option<u32>,
    efi_path: Option<&str>,
    json_out: bool,
) -> Result<()> {
    require_admin("register")?;
    let root = state_root();
    let _lock = BootLock::acquire(&root)?;
    let efi = EfiStore::open();
    efi.require_available()?;
    let esp = gpt::find_esp(disk, esp_part)?;
    let desc = label.unwrap_or(GRUB_LABEL);
    let path = efi_path.unwrap_or(grub_efi_path());
    let lower = desc.to_ascii_lowercase();
    anyhow::ensure!(
        !lower.contains("linux") && !lower.contains("freebsd"),
        "the GRUB entry's label must not name linux or freebsd: enewald would take it for that target's entry"
    );
    // appended to BootOrder (so firmware pickers list it); the default stays
    let num = register_entry(&efi, desc, &esp, path, true)?;
    if json_out {
        println!(
            "{}",
            json!({
                "bootNum": format!("{num:04X}"),
                "description": desc,
                "target": "grub",
                "efiPath": path,
                "espPartUuid": esp.partuuid(),
            })
        );
    } else {
        println!("registered Boot{num:04X}: {desc} ({path} on ESP {})", esp.partuuid());
    }
    Ok(())
}

pub fn next_clear(json_out: bool) -> Result<()> {
    require_admin("next --clear")?;
    let root = state_root();
    let _lock = BootLock::acquire(&root)?;
    let efi = EfiStore::open();
    efi.require_available()?;
    efi.delete_var("BootNext", &EFI_GLOBAL_GUID)?;
    if read_u16_var(&efi, "BootNext")?.is_some() {
        bail!("firmware kept BootNext after clearing it");
    }
    if let Some(mut deployment) = deployment::load(&root)? {
        deployment.reconcile(&root, &efi)?;
        deployment.cancel(&root)?;
    }
    if json_out {
        println!("{}", json!({ "cleared": true }));
    } else {
        println!("cleared scheduled one-time boot (BootNext)");
    }
    Ok(())
}

pub fn next_target(target: Target, generation: Option<u32>, esp_mount: Option<&Path>, json_out: bool) -> Result<()> {
    require_admin("next")?;
    if target == Target::FreeBSD && generation.is_some() {
        bail!("--generation is only for Linux (FreeBSD's loader selects FreeBSD generations)");
    }
    let root = state_root();
    let _lock = BootLock::acquire(&root)?;
    let efi = EfiStore::open();
    efi.require_available()?;
    if target == Target::Linux && let Some(mut deployment) = deployment::load(&root)? {
        let esp = esp_mount.map(Path::to_path_buf).unwrap_or_else(default_esp_mount);
        return deployment.schedule_command(&root, &esp, &efi, generation, false, json_out);
    }
    let options = load_all_options(&efi)?;

    let chosen: LoadOption = match target {
        Target::FreeBSD => options
            .values()
            .find(|o| o.is_primary_freebsd())
            .or_else(|| options.values().find(|o| o.target() == Some(Target::FreeBSD)))
            .cloned()
            .context("no enewaldOS FreeBSD UEFI boot entry is registered")?,
        Target::Linux => {
            // If running on Linux (or if an ESP mount is provided), verify the UKI exists on the ESP!
            let esp_dir = esp_mount.map(Path::to_path_buf).or_else(|| {
                let d = default_esp_mount();
                (running_target() == Some(Target::Linux) && d.is_dir()).then_some(d)
            });
            let pick = if let Some(gen_n) = generation {
                options
                    .values()
                    .find(|o| o.target() == Some(Target::Linux) && o.linux_generation() == Some(gen_n))
                    .cloned()
                    .with_context(|| format!("no UEFI boot entry registered for Linux generation {gen_n}"))?
            } else {
                // Pick the highest staged Linux generation entry, else the primary enewaldOS Linux entry.
                options
                    .values()
                    .filter(|o| o.target() == Some(Target::Linux) && o.linux_generation().is_some())
                    .max_by_key(|o| o.linux_generation().unwrap_or(0))
                    .or_else(|| options.values().find(|o| o.is_primary_linux()))
                    .cloned()
                    .context("no enewaldOS Linux UEFI boot entry is registered")?
            };
            if let Some(esp) = esp_dir
                && let Some(efi_path) = &pick.efi_path
            {
                let rel = efi_path.trim_start_matches(['\\', '/']).replace('\\', "/");
                let uki_file = esp.join(&rel);
                let meta = std::fs::metadata(&uki_file)
                    .with_context(|| format!("missing Linux UKI on ESP: {}", uki_file.display()))?;
                if meta.len() == 0 {
                    bail!("Linux UKI on ESP is empty: {}", uki_file.display());
                }
            }
            pick
        }
    };

    if target == Target::FreeBSD && let Some(mut deployment) = deployment::load(&root)? {
        deployment.reconcile(&root, &efi)?;
        deployment.cancel(&root)?;
    }
    efi.set_var("BootNext", &EFI_GLOBAL_GUID, EFI_ATTR_NV_BS_RT, &chosen.num.to_le_bytes())?;
    if json_out {
        println!(
            "{}",
            json!({
                "bootNext": format!("{:04X}", chosen.num),
                "description": chosen.description,
                "target": target.as_str(),
                "generation": chosen.linux_generation(),
                "efiPath": chosen.efi_path,
            })
        );
    } else {
        println!(
            "scheduled one-time boot (BootNext): Boot{:04X}  {} ({})",
            chosen.num,
            chosen.description,
            chosen.efi_path.as_deref().unwrap_or("?")
        );
        println!("reboot when ready; UEFI consumes BootNext before handoff");
    }
    Ok(())
}

/// Confirm the currently running target and generation after checking login and networking.
pub fn confirm_running(esp_mount: Option<&Path>, esp_disk: Option<&Path>, esp_part: Option<u32>, json_out: bool) -> Result<()> {
    require_admin("confirm")?;
    let root = state_root();
    let _lock = BootLock::acquire(&root)?;
    let running = running_target().context("cannot determine running target (freebsd or linux)")?;
    let gen_n = running_generation();
    if running == Target::FreeBSD && let Some(mut deployment) = freebsd::load(&root)? {
        return deployment.confirm(&root, json_out);
    }
    let efi = EfiStore::open();
    efi.require_available()?;

    if running == Target::Linux && let Some(mut deployment) = deployment::load(&root)? {
        let esp = esp_mount.map(Path::to_path_buf).unwrap_or_else(default_esp_mount);
        return deployment.confirm(&root, &esp, &efi, json_out);
    }

    let mut trials = ConfirmedTrials::load(&efi);
    match running {
        Target::FreeBSD => {
            trials.freebsd = true;
            trials.save(&efi)?;
            if json_out {
                println!("{}", json!({ "confirmed": "freebsd", "generation": gen_n }));
            } else {
                println!(
                    "confirmed running target: freebsd (generation {})",
                    gen_n.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
                );
            }
        }
        Target::Linux => {
            let gen_n = gen_n.context("cannot determine running Linux generation (/system/generation missing)")?;
            // The test EFI backend has no running UKI. On a real boot, the
            // live userspace generation marker can move ahead of the kernel.
            if std::env::var_os("ENEWALD_EFIVARS_DIR").is_none() {
                let cmdline = std::fs::read_to_string("/proc/cmdline").context("reading the booted Linux generation")?;
                let system = std::fs::read_link(root.join("nix/var/enewald/generations").join(gen_n.to_string()))?;
                check_booted_linux(&cmdline, gen_n, &system)?;
                crate::purity::check_activation(&root, system.to_str().context("invalid booted system path")?, None)?;
            }
            let mut state = BootState::load(&root)?;
            if let Some(prev) = state.confirmed_generation
                && prev != gen_n
            {
                state.recovery_generation = Some(prev);
            }
            state.confirmed_generation = Some(gen_n);

            // Verify the running generation's UKI exists on the ESP if mounted, and keep primary entry + fallback in sync.
            let esp_dir = esp_mount.map(Path::to_path_buf).unwrap_or_else(default_esp_mount);
            let uki_rel = linux_uki_rel(gen_n);
            let uki_path = esp_dir.join(&uki_rel);
            if esp_dir.is_dir() {
                if !uki_path.is_file() {
                    bail!("cannot confirm Linux generation {gen_n}: UKI {} is missing from ESP", uki_path.display());
                }
                // Update the rescue copy (the fallback EFI/BOOT/BOOTAA64.EFI, or
                // EFI/enewald/linux-rescue.efi under GRUB) atomically if it differs,
                // so standalone disk boot matches the confirmed generation.
                let fallback = esp_dir.join(linux_rescue_rel(&esp_dir));
                let fallback_dir = fallback.parent().context("rescue path has no directory")?.to_path_buf();
                std::fs::create_dir_all(&fallback_dir)?;
                let bytes = std::fs::read(&uki_path)?;
                let src_hash = sha256_hex(&bytes);
                let already_same = std::fs::read(&fallback).ok().map(|b| sha256_hex(&b)) == Some(src_hash);
                if !already_same {
                    let fallback_tmp = fallback_dir.join(format!(
                        ".{}.tmp",
                        fallback.file_name().and_then(|n| n.to_str()).unwrap_or("rescue.efi")
                    ));
                    let write_res = (|| -> Result<()> {
                        let mut f = File::create(&fallback_tmp)?;
                        f.write_all(&bytes)?;
                        f.sync_all()?;
                        Ok(())
                    })();
                    if let Err(e) = write_res {
                        let _ = std::fs::remove_file(&fallback_tmp);
                        return Err(e).with_context(|| format!("updating fallback {}", fallback.display()));
                    }
                    std::fs::rename(&fallback_tmp, &fallback)?;
                    sync_dir(&fallback_dir)?;
                }
            }

            // Update the primary "enewaldOS Linux" UEFI entry to point to the confirmed generation's UKI.
            let options = load_all_options(&efi)?;
            let gen_efi_path = linux_uki_efi_path(gen_n);
            if let Some(disk) = esp_disk {
                let esp = gpt::find_esp(disk, esp_part)?;
                register_entry(&efi, LINUX_LABEL, &esp, &gen_efi_path, true)?;
            } else if let Some(gen_opt) = options
                .values()
                .find(|o| o.target() == Some(Target::Linux) && o.linux_generation() == Some(gen_n))
            {
                // Rewrite the primary "enewaldOS Linux" entry using the same Hard Drive device path as the gen entry.
                let primary_num = options
                    .values()
                    .find(|o| o.is_primary_linux())
                    .map(|o| o.num)
                    .unwrap_or(allocate_boot_num(&options)?);
                let mut out = Vec::new();
                out.extend_from_slice(&LOAD_OPTION_ACTIVE.to_le_bytes());
                out.extend_from_slice(&(gen_opt.raw_device_path.len() as u16).to_le_bytes());
                for c in LINUX_LABEL.encode_utf16().chain(std::iter::once(0)) {
                    out.extend_from_slice(&c.to_le_bytes());
                }
                out.extend_from_slice(&gen_opt.raw_device_path);
                efi.set_var(&format!("Boot{primary_num:04X}"), &EFI_GLOBAL_GUID, EFI_ATTR_NV_BS_RT, &out)?;
                let mut order = read_boot_order(&efi)?;
                if !order.contains(&primary_num) {
                    order.push(primary_num);
                    write_boot_order(&efi, &order)?;
                }
            }

            state.save(&root)?;
            trials.linux_generation = Some(gen_n);
            trials.save(&efi)?;
            if json_out {
                println!(
                    "{}",
                    json!({
                        "confirmed": "linux",
                        "generation": gen_n,
                        "recoveryGeneration": state.recovery_generation,
                    })
                );
            } else {
                println!("confirmed running target: linux (generation {gen_n})");
                if let Some(rec) = state.recovery_generation {
                    println!("retained prior confirmed generation {rec} for recovery");
                }
            }
        }
    }
    Ok(())
}

fn check_booted_linux(cmdline: &str, generation: u32, system: &Path) -> Result<()> {
    let mut gens = cmdline.split_whitespace().filter_map(|arg| arg.strip_prefix("enewald.gen="));
    let mut systems = cmdline.split_whitespace().filter_map(|arg| arg.strip_prefix("enewald.system="));
    if gens.next().and_then(|n| n.parse().ok()) != Some(generation) || gens.next().is_some()
        || systems.next().map(Path::new) != Some(system) || systems.next().is_some() {
        bail!("generation {generation} is not the booted Linux generation; reboot into it before confirming");
    }
    Ok(())
}

/// Put the confirmed FreeBSD or Linux entry first in UEFI `BootOrder`.
pub fn set_default(target: Target, json_out: bool) -> Result<()> {
    require_admin("default")?;
    let root = state_root();
    let _lock = BootLock::acquire(&root)?;
    let efi = EfiStore::open();
    efi.require_available()?;

    let trials = ConfirmedTrials::load(&efi);
    let running = running_target();
    // FreeBSD is allowed if confirmed OR if it's currently running; any target
    // that has never been confirmed by a successful trial boot is refused.
    let managed = deployment::load(&root)?;
    let managed_linux = if target == Target::Linux && let Some(mut state) = managed {
        state.reconcile(&root, &efi)?;
        Some(state.primary)
    } else {
        None
    };
    let confirmed = managed_linux.is_some() || trials.is_confirmed(target)
        || (target == Target::FreeBSD && running == Some(Target::FreeBSD));
    if !confirmed {
        bail!(
            "target '{}' has not been confirmed by a successful trial boot yet; boot it first (`enewald boot next {}`) and run `enewald boot confirm`",
            target.as_str(),
            target.as_str()
        );
    }

    let options = load_all_options(&efi)?;
    let chosen = match target {
        Target::FreeBSD => options
            .values()
            .find(|o| o.is_primary_freebsd())
            .or_else(|| options.values().find(|o| o.target() == Some(Target::FreeBSD)))
            .cloned()
            .context("no enewaldOS FreeBSD UEFI boot entry is registered")?,
        Target::Linux => managed_linux.and_then(|num| options.get(&num)).or_else(|| options
            .values()
            .find(|o| o.is_primary_linux()))
            .or_else(|| {
                trials
                    .linux_generation
                    .and_then(|n| options.values().find(|o| o.target() == Some(Target::Linux) && o.linux_generation() == Some(n)))
            })
            .cloned()
            .context("no confirmed enewaldOS Linux UEFI boot entry is registered")?,
    };

    let mut order = read_boot_order(&efi)?;
    order.retain(|&n| n != chosen.num);
    order.insert(0, chosen.num);
    write_boot_order(&efi, &order)?;

    if json_out {
        println!(
            "{}",
            json!({
                "default": format!("{:04X}", chosen.num),
                "description": chosen.description,
                "target": target.as_str(),
                "bootOrder": order.iter().map(|n| format!("{n:04X}")).collect::<Vec<_>>(),
            })
        );
    } else {
        println!(
            "default boot entry set to Boot{:04X}: {} ({})",
            chosen.num,
            chosen.description,
            chosen.efi_path.as_deref().unwrap_or("?")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Safe atomic Linux generation staging & retention

pub struct StageOpts<'a> {
    pub root: &'a Path,
    pub system: &'a str,
    pub esp_mount: &'a Path,
    pub esp_disk: Option<&'a Path>,
    pub esp_part: Option<u32>,
    pub root_partuuid: &'a str,
    pub console: &'a str,
    pub set_boot_next: bool,
    pub confirm_initial: bool,
}

#[derive(Debug)]
pub struct StagedResult {
    pub generation: u32,
    pub uki_path: PathBuf,
    pub uki_sha256: String,
    pub boot_num: Option<u16>,
    pub boot_next_set: bool,
}

impl StagedResult {
    pub fn status(&self) -> &str {
        if self.boot_next_set { "trial-scheduled" } else { "staged" }
    }
}

/// Stage a Linux generation safely and atomically:
/// 1. Acquire `boot.lock`
/// 2. Verify `manifest.json` target ABI (`backend = linux`, `os = linux`)
/// 3. Verify closure store paths exist under `<root>/nix/store`
/// 4. Allocate/reuse generation ID and pin store paths
/// 5. Assemble UKI, write to `.tmp`, flush (`sync_all`), atomic rename, sync dir
/// 6. Read UKI back from ESP and verify SHA-256 matches
/// 7. Register UEFI boot entry (`enewaldOS Linux (gen N)`)
/// 8. Only after all steps succeed, update `BootNext`
pub fn stage_linux_generation(opts: &StageOpts<'_>) -> Result<StagedResult> {
    if !cfg!(test) { require_admin("stage")?; }
    let _lock = BootLock::acquire(opts.root)?;
    if let Some(mut deployment) = deployment::load(opts.root)? {
        return deployment.stage(opts);
    }
    crate::purity::check_activation(opts.root, opts.system, None)?;

    let sys_real = opts.root.join(opts.system.trim_start_matches('/'));
    let manifest_path = sys_real.join("manifest.json");
    let manifest: Json = serde_json::from_slice(
        &std::fs::read(&manifest_path).with_context(|| format!("reading {}", manifest_path.display()))?,
    )
    .with_context(|| format!("parsing {}", manifest_path.display()))?;
    if manifest["backend"].as_str() != Some("linux") || manifest["os"].as_str() != Some("linux") {
        bail!(
            "{}: target manifest is not an installed Linux system (backend={:?}, os={:?})",
            opts.system,
            manifest["backend"].as_str(),
            manifest["os"].as_str()
        );
    }

    // Verify closure exists and every path in it is present in the target store.
    let sys_base = crate::store::basename(opts.system);
    let closure_file = opts.root.join("nix/var/enewald/closures").join(sys_base);
    if closure_file.is_file() {
        let text = std::fs::read_to_string(&closure_file)?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let p = opts.root.join(line.trim().trim_start_matches('/'));
            if std::fs::symlink_metadata(&p).is_err() {
                bail!("staging {}: closure path missing from store: {line}", opts.system);
            }
        }
    } else if !sys_real.is_dir() {
        bail!("staging {}: system path not in store", opts.system);
    }

    let mut state = BootState::load(opts.root)?;
    let gens_dir = opts.root.join("nix/var/enewald/generations");
    std::fs::create_dir_all(&gens_dir)?;
    let existing_gens = local_generations(opts.root);

    // Reuse generation ID if this exact system was already staged (safe retry).
    let (gen_n, newly_linked) = match existing_gens.iter().find(|(_, s)| s.as_str() == opts.system) {
        Some((&n, _)) => (n, false),
        None => {
            let max_dir = existing_gens.keys().copied().max().unwrap_or(0);
            let max_state = state.generations.keys().copied().max().unwrap_or(0);
            let next = max_dir.max(max_state) + 1;
            let link = gens_dir.join(next.to_string());
            std::os::unix::fs::symlink(opts.system, &link)
                .with_context(|| format!("pinning generation {next} at {}", link.display()))?;
            (next, true)
        }
    };

    let cleanup_new_gen = |newly: bool| {
        if newly {
            let _ = std::fs::remove_file(gens_dir.join(gen_n.to_string()));
        }
    };

    // Assemble generation-specific UKI.
    let stub = std::fs::read(sys_real.join("kernel/linuxaa64.efi.stub"))
        .context("reading kernel/linuxaa64.efi.stub from Linux system")?;
    let linux = std::fs::read(sys_real.join("kernel/Image")).context("reading kernel/Image from Linux system")?;
    let initrd = std::fs::read(sys_real.join("kernel/initrd")).context("reading kernel/initrd from Linux system")?;
    let uname = std::fs::read(sys_real.join("kernel/version")).unwrap_or_else(|_| b"linux".to_vec());
    let os_release = std::fs::read(sys_real.join("etc/os-release")).unwrap_or_else(|_| b"NAME=enewaldOS\n".to_vec());
    let cmdline = format!(
        "root=PARTUUID={} enewald.gen={} enewald.system={} console={} rw",
        opts.root_partuuid, gen_n, opts.system, opts.console
    );

    let uki_bytes = match uki::build(&uki::UkiInput {
        stub: &stub,
        os_release: &os_release,
        uname: uname.trim_ascii(),
        cmdline: cmdline.as_bytes(),
        linux: &linux,
        initrd: &initrd,
    }) {
        Ok(b) => b,
        Err(e) => {
            cleanup_new_gen(newly_linked);
            return Err(e);
        }
    };
    let expected_hash = sha256_hex(&uki_bytes);

    let uki_rel = linux_uki_rel(gen_n);
    let uki_dest = opts.esp_mount.join(&uki_rel);
    let uki_dir = uki_dest.parent().context("UKI path has no parent")?;
    if let Err(e) = std::fs::create_dir_all(uki_dir) {
        cleanup_new_gen(newly_linked);
        return Err(e).with_context(|| format!("creating {}", uki_dir.display()));
    }
    let uki_tmp = uki_dir.join(format!(".linux-gen-{gen_n}.efi.tmp"));

    // Write, flush, atomic rename, sync dir, then read back and verify SHA-256.
    let write_res: Result<()> = (|| {
        let mut f = File::create(&uki_tmp).with_context(|| format!("creating {}", uki_tmp.display()))?;
        f.write_all(&uki_bytes).with_context(|| format!("writing UKI to {} (is the ESP full?)", uki_tmp.display()))?;
        f.sync_all().with_context(|| format!("flushing {}", uki_tmp.display()))?;
        drop(f);
        std::fs::rename(&uki_tmp, &uki_dest)
            .with_context(|| format!("renaming {} -> {}", uki_tmp.display(), uki_dest.display()))?;
        sync_dir(uki_dir)?;
        // Read back and verify full SHA-256 before registering any firmware entry.
        let mut rb = Vec::new();
        File::open(&uki_dest)
            .with_context(|| format!("re-opening {} for verification", uki_dest.display()))?
            .read_to_end(&mut rb)?;
        let got_hash = sha256_hex(&rb);
        if got_hash != expected_hash {
            let _ = std::fs::remove_file(&uki_dest);
            bail!(
                "UKI read-back verification failed for {} (expected {expected_hash}, got {got_hash})",
                uki_dest.display()
            );
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&uki_tmp);
        cleanup_new_gen(newly_linked);
        return Err(e);
    }

    // Register UEFI boot entry and (if requested) set BootNext ONLY after verified UKI write.
    let efi = EfiStore::open();
    let mut boot_num = None;
    let mut boot_next_set = false;
    if efi.is_available() {
        let esp_part_info = match opts.esp_disk {
            Some(d) => Some(gpt::find_esp(d, opts.esp_part)?),
            None => None,
        };
        if let Some(esp) = &esp_part_info {
            let gen_efi_path = linux_uki_efi_path(gen_n);
            let num = register_entry(&efi, &linux_gen_label(gen_n), esp, &gen_efi_path, true)?;
            boot_num = Some(num);
            if opts.confirm_initial {
                register_entry(&efi, LINUX_LABEL, esp, &gen_efi_path, true)?;
            }
        }
    }

    state.generations.insert(
        gen_n,
        StagedGen {
            system: opts.system.to_string(),
            uki: uki_rel,
            sha256: expected_hash.clone(),
            boot_num,
        },
    );
    if opts.confirm_initial && state.confirmed_generation.is_none() {
        state.confirmed_generation = Some(gen_n);
    }
    state.save(opts.root)?;
    if opts.set_boot_next && let Some(num) = boot_num {
        efi.set_var("BootNext", &EFI_GLOBAL_GUID, EFI_ATTR_NV_BS_RT, &num.to_le_bytes())?;
        boot_next_set = true;
    }

    Ok(StagedResult {
        generation: gen_n,
        uki_path: uki_dest,
        uki_sha256: expected_hash,
        boot_num,
        boot_next_set,
    })
}

/// Compute which Linux generations MUST be retained by garbage collection:
/// running, default/confirmed, pending (BootNext), and last confirmed recovery.
pub fn gc_protected_generations(root: &Path, efi: &EfiStore) -> Result<BTreeSet<u32>> {
    let mut keep = BTreeSet::new();
    if let Some(cur) = running_generation() {
        keep.insert(cur);
    }
    let state = BootState::load(root)?;
    if let Some(def) = state.confirmed_generation {
        keep.insert(def);
    }
    if let Some(rec) = state.recovery_generation {
        keep.insert(rec);
    }
    if efi.is_available()
        && let Ok(opts) = load_all_options(efi)
    {
        if let Ok(Some(next_num)) = read_u16_var(efi, "BootNext")
            && let Some(opt) = opts.get(&next_num)
            && let Some(n) = opt.linux_generation()
        {
            keep.insert(n);
        }
        if let Ok(order) = read_boot_order(efi)
            && let Some(first) = order.first()
            && let Some(opt) = opts.get(first)
            && let Some(n) = opt.linux_generation()
        {
            keep.insert(n);
        }
    }
    Ok(keep)
}

/// Prune old Linux generations beyond `keep_newest`, ALWAYS retaining running,
/// default, pending, and last confirmed recovery generations and their UKIs.
pub fn gc_linux_generations(root: &Path, esp_mount: &Path, keep_newest: usize, dry_run: bool) -> Result<Vec<u32>> {
    let _lock = BootLock::acquire(root)?;
    if let Some(mut deployment) = freebsd::load(root)? {
        return deployment.gc(root, keep_newest, dry_run);
    }
    let efi = EfiStore::open();
    if let Some(mut deployment) = deployment::load(root)? {
        return deployment.gc(root, esp_mount, &efi, keep_newest, dry_run);
    }
    let protected = gc_protected_generations(root, &efi)?;
    let gens = local_generations(root);
    let mut all_nums: Vec<u32> = gens.keys().copied().collect();
    all_nums.sort();
    let total = all_nums.len();
    let mut dropped = Vec::new();
    let mut state = BootState::load(root)?;
    for (idx, n) in all_nums.iter().copied().enumerate() {
        let rank_from_newest = total - 1 - idx;
        if rank_from_newest >= keep_newest && !protected.contains(&n) {
            dropped.push(n);
            if !dry_run {
                let _ = std::fs::remove_file(root.join("nix/var/enewald/generations").join(n.to_string()));
                let uki = esp_mount.join(linux_uki_rel(n));
                let _ = std::fs::remove_file(&uki);
                if let Some(st) = state.generations.remove(&n)
                    && let Some(bnum) = st.boot_num
                    && efi.is_available()
                {
                    let _ = efi.delete_var(&format!("Boot{bnum:04X}"), &EFI_GLOBAL_GUID);
                    if let Ok(mut order) = read_boot_order(&efi) {
                        order.retain(|&x| x != bnum);
                        let _ = write_boot_order(&efi, &order);
                    }
                }
            }
        }
    }
    if !dry_run && !dropped.is_empty() {
        state.save(root)?;
    }
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_confirmation_matches_the_booted_kernel_and_system() {
        let system = Path::new("/nix/store/example-system");
        let cmdline = "console=ttyAMA0 enewald.gen=1 enewald.system=/nix/store/example-system";
        check_booted_linux(cmdline, 1, system).unwrap();
        assert!(check_booted_linux(cmdline, 2, system).is_err());
        assert!(check_booted_linux(cmdline, 1, Path::new("/nix/store/other-system")).is_err());
        assert!(check_booted_linux(&format!("{cmdline} enewald.gen=2"), 1, system).is_err());
    }

    fn fake_stub() -> Vec<u8> {
        let mut b = vec![0u8; 0x2000];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        b[0x44..0x46].copy_from_slice(&0xaa64u16.to_le_bytes());
        b[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        b[0x54..0x56].copy_from_slice(&0xf0u16.to_le_bytes());
        let opt = 0x58;
        b[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        b[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        b[opt + 60..opt + 64].copy_from_slice(&0x1000u32.to_le_bytes());
        let sec = opt + 0xf0;
        b[sec..sec + 5].copy_from_slice(b".text");
        b[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x1000u32.to_le_bytes());
        b
    }

    fn make_gpt_disk(path: &Path, esp_uuid: &str) {
        let mut img = vec![0u8; 34 * 512];
        let hdr = &mut img[512..1024];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        let e0 = &mut img[1024..1152];
        e0[0..16].copy_from_slice(&gpt::EFI_SYSTEM_PARTITION);
        e0[16..32].copy_from_slice(&gpt::parse_guid(esp_uuid).unwrap());
        e0[32..40].copy_from_slice(&2048u64.to_le_bytes());
        e0[40..48].copy_from_slice(&526335u64.to_le_bytes());
        std::fs::write(path, img).unwrap();
    }

    fn make_fake_linux_system(root: &Path, sys: &str, kernel_bytes: &[u8]) {
        let d = root.join(sys.trim_start_matches('/'));
        std::fs::create_dir_all(d.join("kernel")).unwrap();
        std::fs::create_dir_all(d.join("etc")).unwrap();
        std::fs::write(d.join("kernel/linuxaa64.efi.stub"), fake_stub()).unwrap();
        std::fs::write(d.join("kernel/Image"), kernel_bytes).unwrap();
        std::fs::write(d.join("kernel/initrd"), b"INITRD").unwrap();
        std::fs::write(d.join("kernel/version"), b"6.18.55").unwrap();
        std::fs::write(d.join("etc/os-release"), b"NAME=enewaldOS\n").unwrap();
        std::fs::write(
            d.join("manifest.json"),
            serde_json::to_vec(&json!({ "backend": "linux", "os": "linux", "arch": "aarch64" })).unwrap(),
        )
        .unwrap();
        let cl_dir = root.join("nix/var/enewald/closures");
        std::fs::create_dir_all(&cl_dir).unwrap();
        std::fs::write(cl_dir.join(crate::store::basename(sys)), format!("{sys}\n")).unwrap();
    }

    #[test]
    fn load_option_encode_decode_round_trip() {
        let esp = gpt::Partition {
            number: 1,
            type_guid: gpt::EFI_SYSTEM_PARTITION,
            unique_guid: gpt::parse_guid("11111111-2222-3333-4444-555555555555").unwrap(),
            starting_lba: 2048,
            ending_lba: 526335,
            name: "enewald-efi".into(),
        };
        let encoded = encode_load_option("enewaldOS Linux (gen 2)", &esp, "\\EFI\\enewald\\linux-gen-2.efi");
        let decoded = decode_load_option(0x0012, &encoded).unwrap();
        assert_eq!(decoded.num, 0x0012);
        assert_eq!(decoded.description, "enewaldOS Linux (gen 2)");
        assert_eq!(decoded.target(), Some(Target::Linux));
        assert_eq!(decoded.linux_generation(), Some(2));
        assert_eq!(decoded.efi_path.as_deref(), Some("\\EFI\\enewald\\linux-gen-2.efi"));
        assert_eq!(decoded.part_guid, Some(esp.unique_guid));
    }

    #[test]
    fn staging_boot_selection_confirmation_and_gc_retention() {
        let base = std::env::temp_dir().join(format!("enewald-boot-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        let esp_mnt = base.join("esp");
        let efivars = base.join("efivars");
        let disk = base.join("linux.img");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&esp_mnt).unwrap();
        std::fs::create_dir_all(&efivars).unwrap();
        make_gpt_disk(&disk, "aaaaaaaa-1111-2222-3333-444444444444");

        // Use local EfiStore directly (no process env mutation races).
        let efi = EfiStore::Dir(efivars.clone());
        let esp = gpt::find_esp(&disk, None).unwrap();
        let fbsd_num = register_entry(&efi, FREEBSD_LABEL, &esp, "\\EFI\\BOOT\\BOOTAA64.EFI", true).unwrap();

        let sys1 = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-enewaldOS-linux-system-aarch64";
        let sys2 = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-enewaldOS-linux-system-aarch64";
        let sys3 = "/nix/store/cccccccccccccccccccccccccccccccc-enewaldOS-linux-system-aarch64";
        make_fake_linux_system(&root, sys1, b"KERNEL1");
        make_fake_linux_system(&root, sys2, b"KERNEL2");
        make_fake_linux_system(&root, sys3, b"KERNEL3");

        // Stage gen 1 with confirm_initial, verify UKI cmdline.
        let r1 = stage_linux_generation(&StageOpts {
            root: &root,
            system: sys1,
            esp_mount: &esp_mnt,
            esp_disk: Some(&disk),
            esp_part: None,
            root_partuuid: "99999999-8888-7777-6666-555555555555",
            console: "ttyAMA0",
            set_boot_next: false,
            confirm_initial: true,
        })
        .unwrap();
        assert_eq!(r1.generation, 1);
        assert!(r1.uki_path.is_file());
        let uki1 = std::fs::read(&r1.uki_path).unwrap();
        let cmdline1 = String::from_utf8(uki::read_section(&uki1, ".cmdline").unwrap().unwrap().to_vec()).unwrap();
        assert!(cmdline1.contains("root=PARTUUID=99999999-8888-7777-6666-555555555555"), "{cmdline1}");
        assert!(cmdline1.contains("enewald.gen=1"), "{cmdline1}");

        // Stage gen 2 & 3.
        let r2 = stage_linux_generation(&StageOpts {
            root: &root,
            system: sys2,
            esp_mount: &esp_mnt,
            esp_disk: Some(&disk),
            esp_part: None,
            root_partuuid: "99999999-8888-7777-6666-555555555555",
            console: "ttyAMA0",
            set_boot_next: false,
            confirm_initial: false,
        })
        .unwrap();
        assert_eq!(r2.generation, 2);
        let r3 = stage_linux_generation(&StageOpts {
            root: &root,
            system: sys3,
            esp_mount: &esp_mnt,
            esp_disk: Some(&disk),
            esp_part: None,
            root_partuuid: "99999999-8888-7777-6666-555555555555",
            console: "ttyAMA0",
            set_boot_next: false,
            confirm_initial: false,
        })
        .unwrap();
        assert_eq!(r3.generation, 3);

        // Mark gen 2 as confirmed (so gen 1 becomes recovery), set BootNext to gen 3 (pending).
        let mut st = BootState::load(&root).unwrap();
        st.recovery_generation = Some(1);
        st.confirmed_generation = Some(2);
        st.save(&root).unwrap();
        let b3 = register_entry(&efi, &linux_gen_label(3), &esp, &linux_uki_efi_path(3), true).unwrap();
        efi.set_var("BootNext", &EFI_GLOBAL_GUID, EFI_ATTR_NV_BS_RT, &b3.to_le_bytes()).unwrap();

        // Protected set MUST include recovery (1), confirmed default (2), and pending BootNext (3).
        let protected = gc_protected_generations(&root, &efi).unwrap();
        assert!(protected.contains(&1), "recovery gen 1 must be protected: {protected:?}");
        assert!(protected.contains(&2), "confirmed gen 2 must be protected: {protected:?}");
        assert!(protected.contains(&3), "pending BootNext gen 3 must be protected: {protected:?}");

        // Stage a 4th gen (neither running, confirmed, recovery, nor pending) and check GC drops only unprotected old gens.
        let sys4 = "/nix/store/dddddddddddddddddddddddddddddddd-enewaldOS-linux-system-aarch64";
        make_fake_linux_system(&root, sys4, b"KERNEL4");
        let r4 = stage_linux_generation(&StageOpts {
            root: &root,
            system: sys4,
            esp_mount: &esp_mnt,
            esp_disk: Some(&disk),
            esp_part: None,
            root_partuuid: "99999999-8888-7777-6666-555555555555",
            console: "ttyAMA0",
            set_boot_next: false,
            confirm_initial: false,
        })
        .unwrap();
        assert_eq!(r4.generation, 4);
        assert_eq!(read_boot_order(&efi).unwrap()[0], fbsd_num);

        // Retrying staging of an already-staged system is idempotent and keeps its gen ID.
        let retry = stage_linux_generation(&StageOpts {
            root: &root,
            system: sys2,
            esp_mount: &esp_mnt,
            esp_disk: Some(&disk),
            esp_part: None,
            root_partuuid: "99999999-8888-7777-6666-555555555555",
            console: "ttyAMA0",
            set_boot_next: false,
            confirm_initial: false,
        })
        .unwrap();
        assert_eq!(retry.generation, 2);

        // Staging a FreeBSD manifest on the Linux backend MUST fail cleanly without leaving partial state.
        let bad_sys = "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-enewaldOS-freebsd-system-aarch64";
        let bad_dir = root.join(bad_sys.trim_start_matches('/'));
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(
            bad_dir.join("manifest.json"),
            serde_json::to_vec(&json!({ "backend": "freebsd", "os": "freebsd", "arch": "aarch64" })).unwrap(),
        )
        .unwrap();
        let err = stage_linux_generation(&StageOpts {
            root: &root,
            system: bad_sys,
            esp_mount: &esp_mnt,
            esp_disk: Some(&disk),
            esp_part: None,
            root_partuuid: "99999999-8888-7777-6666-555555555555",
            console: "ttyAMA0",
            set_boot_next: false,
            confirm_initial: false,
        })
        .unwrap_err();
        assert!(err.to_string().contains("not an installed Linux system"), "{err:#}");
        assert!(!root.join("nix/var/enewald/generations/5").exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
