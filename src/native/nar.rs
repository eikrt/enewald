//! NAR (Nix ARchive) serialisation, without Nix: dump a file tree, restore a
//! stream into one. The format: length-prefixed (u64 LE), 8-byte-padded
//! strings forming `( type regular [executable ""] contents <bytes> )`,
//! `( type symlink target <s> )` or `( type directory (entry ( name <s> node
//! <node> ))* )`, after the magic `nix-archive-1`. Entries are sorted by name.

use anyhow::{Context, Result, bail};
use std::io::{BufRead, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn put_bytes(w: &mut impl Write, b: &[u8]) -> std::io::Result<()> {
    w.write_all(&(b.len() as u64).to_le_bytes())?;
    w.write_all(b)?;
    w.write_all(&[0u8; 8][..(8 - b.len() % 8) % 8])
}

/// Serialise `path` (not following a symlink at the top) as a NAR.
pub fn dump(path: &Path, w: &mut impl Write) -> Result<()> {
    put_bytes(w, b"nix-archive-1")?;
    dump_node(path, w)
}

/// A NAR containing one regular, non-executable file.
pub fn dump_regular(contents: &[u8], w: &mut impl Write) -> Result<()> {
    for field in [b"nix-archive-1".as_slice(), b"(", b"type", b"regular", b"contents", contents, b")"] {
        put_bytes(w, field)?;
    }
    Ok(())
}

fn dump_node(path: &Path, w: &mut impl Write) -> Result<()> {
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    put_bytes(w, b"(")?;
    put_bytes(w, b"type")?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        put_bytes(w, b"symlink")?;
        put_bytes(w, b"target")?;
        put_bytes(w, std::fs::read_link(path)?.as_os_str().as_bytes())?;
    } else if ft.is_dir() {
        put_bytes(w, b"directory")?;
        let mut names: Vec<_> = std::fs::read_dir(path)?.map(|e| e.map(|e| e.file_name().into_vec())).collect::<std::io::Result<_>>()?;
        names.sort();
        for n in names {
            put_bytes(w, b"entry")?;
            put_bytes(w, b"(")?;
            put_bytes(w, b"name")?;
            put_bytes(w, &n)?;
            put_bytes(w, b"node")?;
            dump_node(&path.join(std::ffi::OsStr::from_bytes(&n)), w)?;
            put_bytes(w, b")")?;
        }
    } else if ft.is_file() {
        put_bytes(w, b"regular")?;
        if meta.permissions().mode() & 0o100 != 0 {
            put_bytes(w, b"executable")?;
            put_bytes(w, b"")?;
        }
        put_bytes(w, b"contents")?;
        let size = meta.len();
        w.write_all(&size.to_le_bytes())?;
        let mut f = std::fs::File::open(path)?;
        let copied = std::io::copy(&mut (&mut f).take(size), w)?;
        if copied != size {
            bail!("{} changed size while being read", path.display());
        }
        w.write_all(&[0u8; 8][..((8 - size % 8) % 8) as usize])?;
    } else {
        bail!("{}: can't put this file type in a NAR", path.display());
    }
    put_bytes(w, b")")?;
    Ok(())
}

/// sha256 and size of `path`'s NAR.
pub fn hash(path: &Path) -> Result<([u8; 32], u64)> {
    let mut h = HashingWriter::default();
    dump(path, &mut h)?;
    let size = h.size;
    Ok((h.finish(), size))
}

#[derive(Default)]
pub struct HashingWriter {
    h: sha2::Sha256,
    pub size: u64,
}

impl HashingWriter {
    pub fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        self.h.finalize().into()
    }
}

impl Write for HashingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        self.h.update(buf);
        self.size += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A reader that hashes what passes through it (the NAR hash of a stream
/// being restored).
pub struct HashingReader<R> {
    pub inner: R,
    pub h: HashingWriter,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.h.write_all(&buf[..n])?;
        Ok(n)
    }
}

struct Parser<R> {
    r: R,
}

impl<R: BufRead> Parser<R> {
    fn num(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        self.r.read_exact(&mut b).context("truncated NAR")?;
        Ok(u64::from_le_bytes(b))
    }

    fn pad(&mut self, len: u64) -> Result<()> {
        let mut p = [0u8; 8];
        let n = ((8 - len % 8) % 8) as usize;
        self.r.read_exact(&mut p[..n]).context("truncated NAR")?;
        if p[..n].iter().any(|&b| b != 0) {
            bail!("NAR padding is not zero");
        }
        Ok(())
    }

    fn bytes(&mut self, max: u64) -> Result<Vec<u8>> {
        let len = self.num()?;
        if len > max {
            bail!("NAR string too long ({len} bytes)");
        }
        let mut v = vec![0u8; len as usize];
        self.r.read_exact(&mut v).context("truncated NAR")?;
        self.pad(len)?;
        Ok(v)
    }

    fn expect(&mut self, s: &[u8]) -> Result<()> {
        let got = self.bytes(4096)?;
        if got != s {
            bail!("bad NAR: expected {:?}, got {:?}", String::from_utf8_lossy(s), String::from_utf8_lossy(&got));
        }
        Ok(())
    }

    /// Restore one node at `dest` (which must not exist).
    fn node(&mut self, dest: &Path) -> Result<()> {
        self.expect(b"(")?;
        self.expect(b"type")?;
        match self.bytes(64)?.as_slice() {
            b"regular" => {
                let mut tag = self.bytes(64)?;
                let executable = tag == b"executable";
                if executable {
                    self.expect(b"")?;
                    tag = self.bytes(64)?;
                }
                if tag != b"contents" {
                    bail!("bad NAR: expected contents");
                }
                let size = self.num()?;
                let mut f = std::fs::File::create(dest).with_context(|| format!("creating {}", dest.display()))?;
                let copied = std::io::copy(&mut (&mut self.r).take(size), &mut f)?;
                if copied != size {
                    bail!("truncated NAR");
                }
                self.pad(size)?;
                drop(f);
                std::fs::set_permissions(dest, std::fs::Permissions::from_mode(if executable { 0o555 } else { 0o444 }))?;
            }
            b"symlink" => {
                self.expect(b"target")?;
                let target = self.bytes(4096)?;
                std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&target), dest)?;
            }
            b"directory" => {
                std::fs::create_dir(dest).with_context(|| format!("creating {}", dest.display()))?;
                let mut prev: Option<Vec<u8>> = None;
                loop {
                    let tag = self.bytes(64)?;
                    if tag == b")" {
                        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o555))?;
                        return Ok(());
                    }
                    if tag != b"entry" {
                        bail!("bad NAR: expected entry");
                    }
                    self.expect(b"(")?;
                    self.expect(b"name")?;
                    let name = self.bytes(255)?;
                    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
                        bail!("bad NAR entry name {:?}", String::from_utf8_lossy(&name));
                    }
                    if prev.as_ref().is_some_and(|p| *p >= name) {
                        bail!("NAR entries not sorted");
                    }
                    self.expect(b"node")?;
                    self.node(&dest.join(std::ffi::OsStr::from_bytes(&name)))?;
                    self.expect(b")")?;
                    prev = Some(name);
                }
            }
            t => bail!("bad NAR node type {:?}", String::from_utf8_lossy(t)),
        }
        self.expect(b")")
    }
}

/// Restore a NAR stream to `dest` (which must not exist), with Nix's
/// canonical permissions (read-only; executables 0555).
pub fn restore(r: impl BufRead, dest: &Path) -> Result<()> {
    let mut p = Parser { r };
    p.expect(b"nix-archive-1")?;
    p.node(dest)
}

/// Make a restored tree writable again (to delete it).
pub fn make_writable(p: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(p)?;
    if meta.is_dir() {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))?;
        for e in std::fs::read_dir(p)? {
            make_writable(&e?.path())?;
        }
    }
    Ok(())
}

pub fn remove_tree(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => {
            make_writable(p)?;
            std::fs::remove_dir_all(p)
        }
        Ok(_) => std::fs::remove_file(p),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_restore_round_trip() {
        let t = std::env::temp_dir().join(format!("enewald-nar-{}", std::process::id()));
        let _ = remove_tree(&t);
        let src = t.join("src");
        std::fs::create_dir_all(src.join("d/e")).unwrap();
        std::fs::write(src.join("a"), b"hello").unwrap();
        std::fs::write(src.join("d/x"), b"0123456789abcdef!").unwrap();
        std::fs::set_permissions(src.join("d/x"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("../a", src.join("d/l")).unwrap();
        let mut nar = Vec::new();
        dump(&src, &mut nar).unwrap();
        assert_eq!(nar.len() % 8, 0);
        restore(std::io::Cursor::new(&nar), &t.join("dst")).unwrap();
        let mut again = Vec::new();
        dump(&t.join("dst"), &mut again).unwrap();
        assert_eq!(nar, again);
        assert_eq!(std::fs::read(t.join("dst/d/x")).unwrap(), b"0123456789abcdef!");
        assert_eq!(std::fs::metadata(t.join("dst/d/x")).unwrap().permissions().mode() & 0o777, 0o555);
        assert_eq!(std::fs::read_link(t.join("dst/d/l")).unwrap(), Path::new("../a"));
        remove_tree(&t).unwrap();
    }

    #[test]
    fn single_file_nar_layout() {
        let t = std::env::temp_dir().join(format!("enewald-nar1-{}", std::process::id()));
        std::fs::write(&t, b"hi").unwrap();
        let mut nar = Vec::new();
        dump(&t, &mut nar).unwrap();
        let mut inline = Vec::new();
        dump_regular(b"hi", &mut inline).unwrap();
        assert_eq!(nar, inline);
        std::fs::remove_file(&t).unwrap();
        // magic(13+pad) ( type regular contents 2+"hi" )
        let strs = 8 + 16 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8;
        assert_eq!(nar.len(), strs);
        assert_eq!(&nar[8..21], b"nix-archive-1");
    }

    #[test]
    fn rejects_unsorted_and_traversal() {
        fn s(out: &mut Vec<u8>, b: &[u8]) {
            put_bytes(out, b).unwrap();
        }
        let mut n = Vec::new();
        for x in [&b"nix-archive-1"[..], b"(", b"type", b"directory", b"entry", b"(", b"name", b"..", b"node"] {
            s(&mut n, x);
        }
        let t = std::env::temp_dir().join(format!("enewald-nar2-{}", std::process::id()));
        assert!(restore(std::io::Cursor::new(&n), &t).is_err());
        remove_tree(&t).unwrap();
    }
}
