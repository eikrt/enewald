//! A small Linux boot image assembled directly from locked native inputs.

use super::{
    Store, nar,
    substitute::{self, Substituter},
};
use crate::lock::{Lock, SeedPin};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value as Json, json};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub const APPLETS: &[&str] = &[
    "sh", "mount", "setsid", "cttyhack", "poweroff", "ls", "cat", "uname",
];

const INIT: &[u8] = br#"#!/bin/busybox sh
set -eu
export PATH=/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
echo 'enewald initramfs ready'
setsid cttyhack sh -i
poweroff -f
"#;

const RUNNER: &str = r#"#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
qemu=${QEMU:-qemu-system-aarch64}
case "$(uname -sm)" in
  'Darwin arm64') set -- -accel hvf -cpu host "$@" ;;
  'Linux aarch64')
    if [ -w /dev/kvm ]; then set -- -accel kvm -cpu host "$@"
    else set -- -accel tcg -cpu cortex-a72 "$@"
    fi ;;
  *) set -- -accel tcg -cpu cortex-a72 "$@" ;;
esac
exec "$qemu" -M virt -m "${MEM:-512M}" -nodefaults -nographic -serial mon:stdio \
  -kernel "$here/Image" -initrd "$here/initramfs.cpio.gz" \
  -append 'console=ttyAMA0 rdinit=/init quiet panic=-1' "$@"
"#;

pub struct Input<'a> {
    pub pin: &'a SeedPin,
    file: &'a Path,
}

impl<'a> Input<'a> {
    pub fn from_ref(reference: &'a Json, field: &str, lock: &'a Lock) -> Result<Self> {
        let recipe = &reference["recipe"];
        let name = recipe["seed"]
            .as_str()
            .with_context(|| format!("{field}: expected a std.seed package"))?;
        ensure!(
            reference["ops"].as_array().is_some_and(Vec::is_empty)
                && reference["realise"] != "source",
            "{field}: a seed does not support overrides or a source build"
        );
        let file = Path::new(recipe["file"].as_str().context("missing seed file")?);
        ensure!(
            !file.as_os_str().is_empty()
                && file.components().all(|c| matches!(c, Component::Normal(_))),
            "{field}: expected a relative file inside the seed"
        );
        let pin = lock
            .seeds
            .get(name)
            .with_context(|| format!("{field}: no seed named '{name}' in enewald.lock"))?;
        super::parse_store_path(&pin.path)?;
        Ok(Self { pin, file })
    }

    pub fn to_json(&self) -> Json {
        json!({"path": self.pin.path, "narHash": self.pin.nar_hash, "file": self.file})
    }

    fn realise(&self, store: &Store, sub: &Substituter) -> Result<PathBuf> {
        file_in_seed(store, sub, self.pin, self.file)
    }
}

pub fn pin_from_json(value: &Json) -> Result<SeedPin> {
    Ok(SeedPin {
        path: value["path"]
            .as_str()
            .context("missing seed path")?
            .to_owned(),
        nar_hash: value["narHash"]
            .as_str()
            .context("missing seed NAR hash")?
            .to_owned(),
    })
}

pub fn realise_seed(store: &Store, sub: &Substituter, pin: &SeedPin) -> Result<PathBuf> {
    super::parse_store_path(&pin.path)?;
    if !store.is_valid(&pin.path) {
        sub.substitute(store, &pin.path)?;
    }
    let root = store.real(&pin.path);
    let expected = substitute::normalize_hash(&pin.nar_hash)?;
    let got = match store.record(&pin.path)? {
        Some(record) => substitute::normalize_hash(&record.nar_hash)?,
        None => {
            let (hash, _) = nar::hash(&root)?;
            super::sha256_nix32(&hash)
        }
    };
    ensure!(
        got == expected,
        "seed {} does not match its pinned NAR hash",
        pin.path
    );
    root.canonicalize().map_err(Into::into)
}

fn file_in_seed(store: &Store, sub: &Substituter, pin: &SeedPin, file: &Path) -> Result<PathBuf> {
    let root = realise_seed(store, sub, pin)?;
    resolve_seed_file(&root, file)
}

pub fn resolve_seed_file(root: &Path, file: &Path) -> Result<PathBuf> {
    let file = root
        .join(file)
        .canonicalize()
        .with_context(|| format!("reading {} in {}", file.display(), root.display()))?;
    ensure!(
        file.starts_with(root) && file.is_file(),
        "{} is not a file inside {}",
        file.display(),
        root.display()
    );
    Ok(file)
}

pub fn seed_file(store: &Store, sub: &Substituter, value: &Json) -> Result<PathBuf> {
    let file = value["file"]
        .as_str()
        .context("missing file name in seed")?;
    file_in_seed(store, sub, &pin_from_json(value)?, Path::new(file))
}

pub fn assemble(
    store: &Store,
    sub: &Substituter,
    kernel: &Input<'_>,
    busybox: &Input<'_>,
    programs: &[(&str, PathBuf)],
) -> Result<String> {
    let kernel = kernel.realise(store, sub)?;
    let busybox = busybox.realise(store, sub)?;
    let tmp = store.temp_path("initramfs")?;
    let result = (|| -> Result<String> {
        std::fs::create_dir_all(tmp.join("bin"))?;
        std::fs::copy(kernel, tmp.join("Image"))?;

        write_initrd(&tmp.join("initramfs.cpio.gz"), &busybox, INIT, programs)?;
        let runner = tmp.join("bin/run-enewald-vm");
        std::fs::write(&runner, RUNNER)?;
        std::fs::set_permissions(runner, std::fs::Permissions::from_mode(0o755))?;
        store.add_tree(&tmp, "enewald-initramfs-aarch64-linux")
    })();
    let cleanup = nar::remove_tree(&tmp);
    let path = result?;
    cleanup?;
    Ok(path)
}

pub fn write_initrd(
    file: &Path,
    busybox: &Path,
    init: &[u8],
    programs: &[(&str, PathBuf)],
) -> Result<()> {
    let initrd = std::fs::File::create(file)?;
    let mut archive = Newc {
        out: GzEncoder::new(initrd, Compression::default()),
        inode: 0,
    };
    for dir in ["bin", "dev", "proc", "sys", "tmp"] {
        archive.entry(dir, 0o040755, (0, 0), b"")?;
    }
    archive.entry("dev/console", 0o020600, (5, 1), b"")?;
    archive.entry("bin/busybox", 0o100755, (0, 0), &std::fs::read(busybox)?)?;
    for applet in APPLETS {
        archive.entry(&format!("bin/{applet}"), 0o120777, (0, 0), b"busybox")?;
    }
    for (name, path) in programs {
        archive.entry(
            &format!("bin/{name}"),
            0o100755,
            (0, 0),
            &std::fs::read(path)?,
        )?;
    }
    archive.entry("init", 0o100755, (0, 0), init)?;
    archive.entry("TRAILER!!!", 0, (0, 0), b"")?;
    archive.out.finish()?;
    Ok(())
}

struct Newc<W> {
    out: W,
    inode: u32,
}

impl<W: Write> Newc<W> {
    fn entry(
        &mut self,
        name: &str,
        mode: u32,
        (major, minor): (u32, u32),
        data: &[u8],
    ) -> Result<()> {
        self.inode += 1;
        let size =
            u32::try_from(data.len()).context("initramfs entry exceeds the cpio size limit")?;
        let namesize = u32::try_from(name.len() + 1)?;
        write!(self.out, "070701")?;
        for field in [
            self.inode, mode, 0, 0, 1, 0, size, 0, 0, major, minor, namesize, 0,
        ] {
            write!(self.out, "{field:08x}")?;
        }
        self.out.write_all(name.as_bytes())?;
        self.out.write_all(&[0; 4][..1 + padding(110 + namesize)])?;
        self.out.write_all(data)?;
        self.out.write_all(&[0; 3][..padding(size)])?;
        Ok(())
    }
}

fn padding(size: u32) -> usize {
    ((4 - size % 4) % 4) as usize
}
