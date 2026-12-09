//! UAPI Unified Kernel Image (UKI) PE32+ assembler.
//!
//! Takes a systemd UEFI stub (`linuxaa64.efi.stub`) and appends standard UAPI
//! UKI PE sections (`.osrel`, `.uname`, `.cmdline`, `.linux`, `.initrd`)
//! without needing Python, systemd, or binutils objcopy at run time.
//! Reference: https://uapi-group.org/specifications/specs/unified_kernel_image/

use anyhow::{Context, Result, bail};

const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const SECTION_FLAGS: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

pub struct UkiInput<'a> {
    pub stub: &'a [u8],
    pub os_release: &'a [u8],
    pub uname: &'a [u8],
    pub cmdline: &'a [u8],
    pub linux: &'a [u8],
    pub initrd: &'a [u8],
}

fn align_up(v: u32, align: u32) -> Result<u32> {
    if align == 0 {
        return Ok(v);
    }
    let rem = v % align;
    if rem == 0 {
        Ok(v)
    } else {
        v.checked_add(align - rem).context("PE alignment overflow")
    }
}

fn rd_u16(b: &[u8], off: usize) -> Result<u16> {
    let s = b.get(off..off + 2).context("PE header truncated")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(b: &[u8], off: usize) -> Result<u32> {
    let s = b.get(off..off + 4).context("PE header truncated")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn wr_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Assemble a UAPI-compliant Unified Kernel Image in memory.
pub fn build(input: &UkiInput<'_>) -> Result<Vec<u8>> {
    let stub = input.stub;
    if stub.len() < 0x40 || &stub[0..2] != b"MZ" {
        bail!("UKI stub is not a PE image (missing MZ header)");
    }
    let pe_off = rd_u32(stub, 0x3c)? as usize;
    if stub.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        bail!("UKI stub missing PE signature");
    }
    let coff_off = pe_off + 4;
    let orig_nsec = rd_u16(stub, coff_off + 2)?;
    let opt_size = rd_u16(stub, coff_off + 16)? as usize;
    let opt_off = coff_off + 20;
    let opt_magic = rd_u16(stub, opt_off)?;
    if opt_magic != 0x020b {
        bail!("UKI stub is not PE32+ (magic {opt_magic:#x})");
    }
    let sec_align = rd_u32(stub, opt_off + 32)?;
    let file_align = rd_u32(stub, opt_off + 36)?;
    let orig_size_of_image = rd_u32(stub, opt_off + 56)?;
    let size_of_headers = rd_u32(stub, opt_off + 60)? as usize;
    if sec_align == 0 || file_align == 0 {
        bail!("UKI stub has zero PE alignment");
    }

    let sections: Vec<(&str, &[u8])> = [
        (".osrel", input.os_release),
        (".uname", input.uname),
        (".cmdline", input.cmdline),
        (".linux", input.linux),
        (".initrd", input.initrd),
    ]
    .into_iter()
    .filter(|(_, data)| !data.is_empty())
    .collect();

    if sections.iter().all(|(n, _)| *n != ".linux") {
        bail!("UKI requires a non-empty .linux kernel payload");
    }

    let sec_table_off = opt_off + opt_size;
    let new_nsec = orig_nsec.checked_add(sections.len() as u16).context("too many PE sections")?;
    let needed_hdr_end = sec_table_off + (new_nsec as usize) * 40;
    if needed_hdr_end > size_of_headers {
        bail!(
            "UKI stub header ({size_of_headers} bytes) lacks room for {} new sections (need {needed_hdr_end})",
            sections.len()
        );
    }

    // Track highest existing VA + VSize and raw file end.
    let mut next_va = orig_size_of_image;
    let mut next_raw = u32::try_from(stub.len()).context("UKI stub exceeds 4 GiB")?;
    for i in 0..orig_nsec as usize {
        let o = sec_table_off + i * 40;
        let vsz = rd_u32(stub, o + 8)?;
        let va = rd_u32(stub, o + 12)?;
        let rsz = rd_u32(stub, o + 16)?;
        let ra = rd_u32(stub, o + 20)?;
        next_va = next_va.max(va.checked_add(vsz).context("section VA overflow")?);
        next_raw = next_raw.max(ra.checked_add(rsz).context("section raw offset overflow")?);
    }
    next_va = align_up(next_va, sec_align)?;
    next_raw = align_up(next_raw, file_align)?;

    let mut out = Vec::with_capacity(
        next_raw as usize + sections.iter().map(|(_, d)| d.len() + file_align as usize).sum::<usize>(),
    );
    out.extend_from_slice(stub);
    out.resize(next_raw as usize, 0);

    for (idx, (name, data)) in sections.iter().enumerate() {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > 8 {
            bail!("PE section name '{name}' exceeds 8 bytes");
        }
        let vsz = u32::try_from(data.len()).context("section payload exceeds 4 GiB")?;
        let rsz = align_up(vsz, file_align)?;
        let va = align_up(next_va, sec_align)?;
        let ra = align_up(u32::try_from(out.len()).context("UKI exceeds 4 GiB")?, file_align)?;
        out.resize(ra as usize, 0);
        out.extend_from_slice(data);
        out.resize((ra + rsz) as usize, 0);

        let hdr_off = sec_table_off + (orig_nsec as usize + idx) * 40;
        let mut hdr = [0u8; 40];
        hdr[0..name_bytes.len()].copy_from_slice(name_bytes);
        hdr[8..12].copy_from_slice(&vsz.to_le_bytes());
        hdr[12..16].copy_from_slice(&va.to_le_bytes());
        hdr[16..20].copy_from_slice(&rsz.to_le_bytes());
        hdr[20..24].copy_from_slice(&ra.to_le_bytes());
        hdr[36..40].copy_from_slice(&SECTION_FLAGS.to_le_bytes());
        out[hdr_off..hdr_off + 40].copy_from_slice(&hdr);

        next_va = align_up(va.checked_add(vsz).context("UKI VA overflow")?, sec_align)?;
    }

    wr_u16(&mut out, coff_off + 2, new_nsec);
    wr_u32(&mut out, opt_off + 56, next_va); // SizeOfImage
    wr_u32(&mut out, opt_off + 64, 0); // CheckSum (unsigned UEFI PE)
    Ok(out)
}

/// Read the exact VirtualSize payload of a named PE section (e.g. `.cmdline`).
#[cfg_attr(not(test), allow(dead_code))]
pub fn read_section<'a>(pe: &'a [u8], want: &str) -> Result<Option<&'a [u8]>> {
    if pe.len() < 0x40 || &pe[0..2] != b"MZ" {
        bail!("not a PE image");
    }
    let pe_off = rd_u32(pe, 0x3c)? as usize;
    if pe.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        bail!("missing PE signature");
    }
    let coff_off = pe_off + 4;
    let nsec = rd_u16(pe, coff_off + 2)? as usize;
    let opt_size = rd_u16(pe, coff_off + 16)? as usize;
    let sec_table_off = coff_off + 20 + opt_size;
    for i in 0..nsec {
        let o = sec_table_off + i * 40;
        let name_raw = pe.get(o..o + 8).context("PE section table truncated")?;
        let end = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let name = std::str::from_utf8(&name_raw[..end]).unwrap_or("");
        if name == want {
            let vsz = rd_u32(pe, o + 8)? as usize;
            let rsz = rd_u32(pe, o + 16)? as usize;
            let ra = rd_u32(pe, o + 20)? as usize;
            let len = vsz.min(rsz);
            let slice = pe.get(ra..ra + len).context("PE section payload out of bounds")?;
            return Ok(Some(slice));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_stub() -> Vec<u8> {
        let mut b = vec![0u8; 0x2000];
        b[0..2].copy_from_slice(b"MZ");
        wr_u32(&mut b, 0x3c, 0x40);
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        wr_u16(&mut b, coff, 0xaa64); // AArch64
        wr_u16(&mut b, coff + 2, 1); // 1 section
        wr_u16(&mut b, coff + 16, 0xf0); // opt header size
        let opt = coff + 20;
        wr_u16(&mut b, opt, 0x020b); // PE32+
        wr_u32(&mut b, opt + 32, 0x1000); // SectionAlignment
        wr_u32(&mut b, opt + 36, 0x200); // FileAlignment
        wr_u32(&mut b, opt + 56, 0x2000); // SizeOfImage
        wr_u32(&mut b, opt + 60, 0x1000); // SizeOfHeaders
        let sec0 = opt + 0xf0;
        b[sec0..sec0 + 5].copy_from_slice(b".text");
        wr_u32(&mut b, sec0 + 8, 0x100); // VSize
        wr_u32(&mut b, sec0 + 12, 0x1000); // VA
        wr_u32(&mut b, sec0 + 16, 0x200); // RawSize
        wr_u32(&mut b, sec0 + 20, 0x1000); // RawPtr
        b
    }

    #[test]
    fn builds_and_reads_uki_sections() {
        let stub = fake_stub();
        let uki = build(&UkiInput {
            stub: &stub,
            os_release: b"NAME=enewaldOS\n",
            uname: b"6.18.55",
            cmdline: b"root=PARTUUID=1111-2222 enewald.gen=1 console=ttyAMA0",
            linux: b"KERNEL_BYTES_HERE",
            initrd: b"INITRD_BYTES_HERE",
        })
        .unwrap();
        assert_eq!(read_section(&uki, ".osrel").unwrap(), Some(&b"NAME=enewaldOS\n"[..]));
        assert_eq!(read_section(&uki, ".uname").unwrap(), Some(&b"6.18.55"[..]));
        assert_eq!(
            read_section(&uki, ".cmdline").unwrap(),
            Some(&b"root=PARTUUID=1111-2222 enewald.gen=1 console=ttyAMA0"[..])
        );
        assert_eq!(read_section(&uki, ".linux").unwrap(), Some(&b"KERNEL_BYTES_HERE"[..]));
        assert_eq!(read_section(&uki, ".initrd").unwrap(), Some(&b"INITRD_BYTES_HERE"[..]));
        assert_eq!(read_section(&uki, ".missing").unwrap(), None);
        // SizeOfImage should be aligned to 0x1000 and larger than original 0x2000.
        let soi = rd_u32(&uki, 0x44 + 20 + 56).unwrap();
        assert_eq!(soi % 0x1000, 0);
        assert!(soi >= 0x7000, "SizeOfImage={soi:#x}");
    }
}
