//! Minimal pure-Rust GPT partition table reader.
//!
//! Reads GPT headers and partition entries directly from a disk device or raw
//! image file, yielding the exact 1-based partition number, LBA start/size,
//! and UEFI mixed-endian UniquePartitionGUID needed to construct UEFI Hard
//! Drive Media Device Paths without platform-specific libraries.

use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// GPT Type GUID for EFI System Partition (`c12a7328-f81f-11d2-ba4b-00a0c93ec93b`).
pub const EFI_SYSTEM_PARTITION: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

/// GPT Type GUID for Linux filesystem data (`0fc63daf-8483-4772-8e79-3d69d8477de4`).
#[cfg_attr(not(test), allow(dead_code))]
pub const LINUX_FILESYSTEM: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];

/// GPT Type GUID for FreeBSD UFS (`516e7cb6-6ecf-11d6-8ff8-00022d09712b`).
#[cfg_attr(not(test), allow(dead_code))]
pub const FREEBSD_UFS: [u8; 16] = [
    0xb6, 0x7c, 0x6e, 0x51, 0xcf, 0x6e, 0xd6, 0x11, 0x8f, 0xf8, 0x00, 0x02, 0x2d, 0x09, 0x71, 0x2b,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    /// 1-based GPT partition number.
    pub number: u32,
    /// Partition type GUID in UEFI mixed-endian byte order.
    pub type_guid: [u8; 16],
    /// Unique partition GUID in UEFI mixed-endian byte order.
    pub unique_guid: [u8; 16],
    /// First LBA of the partition.
    pub starting_lba: u64,
    /// Last LBA of the partition (inclusive).
    pub ending_lba: u64,
    /// UTF-16LE decoded partition label.
    pub name: String,
}

impl Partition {
    pub fn size_lbas(&self) -> u64 {
        self.ending_lba.saturating_sub(self.starting_lba).saturating_add(1)
    }

    pub fn partuuid(&self) -> String {
        guid_to_string(&self.unique_guid)
    }

    pub fn is_esp(&self) -> bool {
        self.type_guid == EFI_SYSTEM_PARTITION
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_linux_fs(&self) -> bool {
        self.type_guid == LINUX_FILESYSTEM
    }

    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(dead_code)]
    pub fn is_freebsd_ufs(&self) -> bool {
        self.type_guid == FREEBSD_UFS
    }
}

/// Format a 16-byte UEFI mixed-endian GUID as canonical lowercase UUID text.
pub fn guid_to_string(b: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Parse a canonical UUID string into UEFI mixed-endian bytes.
#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_guid(s: &str) -> Result<[u8; 16]> {
    let parts: Vec<&str> = s.trim().split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        bail!("invalid GUID '{s}'");
    }
    let d1 = u32::from_str_radix(parts[0], 16).with_context(|| format!("invalid GUID '{s}'"))?;
    let d2 = u16::from_str_radix(parts[1], 16).with_context(|| format!("invalid GUID '{s}'"))?;
    let d3 = u16::from_str_radix(parts[2], 16).with_context(|| format!("invalid GUID '{s}'"))?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    let tail = format!("{}{}", parts[3], parts[4]);
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(&tail[2 * i..2 * i + 2], 16).with_context(|| format!("invalid GUID '{s}'"))?;
    }
    Ok(out)
}

/// Read all active GPT partitions from `disk` (block device or raw image file).
pub fn read_partitions(disk: &Path) -> Result<Vec<Partition>> {
    let mut f = File::open(disk).with_context(|| format!("opening {}", disk.display()))?;
    // Try 512-byte sectors first, then 4096-byte sectors.
    // FreeBSD GEOM disk character devices require sector-aligned offsets and sizes.
    for lba_size in [512u64, 4096u64] {
        let mut hdr = vec![0u8; lba_size as usize];
        if f.seek(SeekFrom::Start(lba_size)).is_err() || f.read_exact(&mut hdr).is_err() {
            continue;
        }
        if &hdr[0..8] != b"EFI PART" {
            continue;
        }
        let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
        let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap());
        let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap());
        if entry_size < 128 || entry_size > 4096 || num_entries > 4096 {
            bail!("{}: implausible GPT entry layout (count={num_entries}, size={entry_size})", disk.display());
        }
        let table_bytes = (num_entries as usize) * (entry_size as usize);
        let read_bytes = table_bytes.div_ceil(lba_size as usize) * (lba_size as usize);
        let mut buf = vec![0u8; read_bytes];
        f.seek(SeekFrom::Start(entries_lba * lba_size))?;
        f.read_exact(&mut buf).with_context(|| format!("reading GPT entries from {}", disk.display()))?;
        let mut out = Vec::new();
        for idx in 0..num_entries as usize {
            let e = &buf[idx * entry_size as usize..(idx + 1) * entry_size as usize];
            let type_guid: [u8; 16] = e[0..16].try_into().unwrap();
            if type_guid == [0u8; 16] {
                continue;
            }
            let unique_guid: [u8; 16] = e[16..32].try_into().unwrap();
            let starting_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
            let ending_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
            let mut u16s = Vec::with_capacity(36);
            for chunk in e[56..128].chunks_exact(2) {
                let v = u16::from_le_bytes([chunk[0], chunk[1]]);
                if v == 0 {
                    break;
                }
                u16s.push(v);
            }
            let name = String::from_utf16_lossy(&u16s);
            out.push(Partition {
                number: (idx as u32) + 1,
                type_guid,
                unique_guid,
                starting_lba,
                ending_lba,
                name,
            });
        }
        return Ok(out);
    }
    bail!("{}: no GPT header found", disk.display())
}

/// Find the EFI System Partition on `disk` (or a specific 1-based partition number).
pub fn find_esp(disk: &Path, part_num: Option<u32>) -> Result<Partition> {
    let parts = read_partitions(disk)?;
    if let Some(n) = part_num {
        parts
            .into_iter()
            .find(|p| p.number == n)
            .with_context(|| format!("{}: no GPT partition #{n}", disk.display()))
    } else {
        parts
            .into_iter()
            .find(|p| p.is_esp())
            .with_context(|| format!("{}: no EFI System Partition in GPT", disk.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn guid_round_trip_and_esp_constant() {
        assert_eq!(guid_to_string(&EFI_SYSTEM_PARTITION), "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
        assert_eq!(guid_to_string(&LINUX_FILESYSTEM), "0fc63daf-8483-4772-8e79-3d69d8477de4");
        assert_eq!(guid_to_string(&FREEBSD_UFS), "516e7cb6-6ecf-11d6-8ff8-00022d09712b");
        let parsed = parse_guid("12345678-9abc-def0-1234-56789abcdef0").unwrap();
        assert_eq!(guid_to_string(&parsed), "12345678-9abc-def0-1234-56789abcdef0");
        assert!(parse_guid("not-a-guid").is_err());
    }

    #[test]
    fn parses_synthetic_gpt_image() {
        let path = std::env::temp_dir().join(format!("enewald-gpt-test-{}.img", std::process::id()));
        let mut img = vec![0u8; 34 * 512];
        // LBA 1: GPT header
        let hdr = &mut img[512..1024];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // entries LBA = 2
        hdr[80..84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes()); // 128 bytes each
        // Entry 0 (partition 1): ESP
        let e0 = &mut img[1024..1152];
        e0[0..16].copy_from_slice(&EFI_SYSTEM_PARTITION);
        let esp_guid = parse_guid("11111111-2222-3333-4444-555555555555").unwrap();
        e0[16..32].copy_from_slice(&esp_guid);
        e0[32..40].copy_from_slice(&2048u64.to_le_bytes());
        e0[40..48].copy_from_slice(&526335u64.to_le_bytes());
        for (i, c) in "enewald-efi".encode_utf16().enumerate() {
            e0[56 + 2 * i..56 + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
        }
        // Entry 1 (partition 2): Linux root
        let e1 = &mut img[1152..1280];
        e1[0..16].copy_from_slice(&LINUX_FILESYSTEM);
        let root_guid = parse_guid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        e1[16..32].copy_from_slice(&root_guid);
        e1[32..40].copy_from_slice(&526336u64.to_le_bytes());
        e1[40..48].copy_from_slice(&2097151u64.to_le_bytes());
        for (i, c) in "enewald-linux".encode_utf16().enumerate() {
            e1[56 + 2 * i..56 + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
        }
        File::create(&path).unwrap().write_all(&img).unwrap();

        let parts = read_partitions(&path).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].number, 1);
        assert!(parts[0].is_esp());
        assert_eq!(parts[0].partuuid(), "11111111-2222-3333-4444-555555555555");
        assert_eq!(parts[0].starting_lba, 2048);
        assert_eq!(parts[0].size_lbas(), 524288);
        assert_eq!(parts[0].name, "enewald-efi");
        assert_eq!(parts[1].number, 2);
        assert!(parts[1].is_linux_fs());
        assert_eq!(parts[1].name, "enewald-linux");
        let esp = find_esp(&path, None).unwrap();
        assert_eq!(esp.number, 1);
        let _ = std::fs::remove_file(&path);
    }
}
