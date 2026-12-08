//! ABI fingerprints of library outputs, and the compatibility check that drives
//! the rebuild-cascade cutoff.
//!
//! A fingerprint has two parts:
//! - **Shared libraries** (ELF `ET_DYN` and Mach-O dylibs), keyed by soname or
//!   install name: the exported dynamic symbols, with their kind and, for data
//!   objects on ELF, their size.
//! - **Public headers** (`include/**`): normalized lines, with comments, whitespace
//!   and store-path hashes removed. `#define` lines for version macros are kept
//!   separately and don't count as ABI changes.
//!
//! The check is conservative. Removing or changing anything is breaking, and so is
//! any header change other than pure insertions, because inline functions, macros
//! and struct layouts live in headers. Purely additive changes (new symbols, new
//! header lines) are compatible: dependents built against the old version only use
//! the old subset.
//!
//! ELF symbols carry their version (`SSL_new@@OPENSSL_3.0.0`), so moving a symbol
//! to another version node is a removal plus an addition.
//!
//! Known gaps: no DWARF type checks (nixpkgs strips debug info), and static
//! archives are ignored. Code that linked the old library
//! statically never sees a graft.

use anyhow::{Context, Result};
use object::read::elf::{Dyn as _, FileHeader};
use object::{Object, ObjectKind, ObjectSymbol, SymbolKind, SymbolScope};
use rayon::prelude::*;
use serde_json::{Value as Json, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Library {
    /// Where the library was found, relative to its output.
    pub file: String,
    /// symbol name -> (kind, size). Size is only recorded for ELF data objects.
    pub symbols: BTreeMap<String, (String, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub lines: Vec<String>,
    pub version_lines: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fingerprint {
    pub libraries: BTreeMap<String, Library>,
    pub headers: BTreeMap<String, Header>,
}

impl Fingerprint {
    /// Content hash of the ABI-relevant parts (version macros excluded).
    pub fn hash(&self) -> String {
        let mut h = blake3::Hasher::new();
        for (name, lib) in &self.libraries {
            h.update(b"L\0");
            h.update(name.as_bytes());
            for (s, (k, sz)) in &lib.symbols {
                h.update(format!("\0{s}\0{k}\0{sz}").as_bytes());
            }
        }
        for (name, hd) in &self.headers {
            h.update(b"\0H\0");
            h.update(name.as_bytes());
            for l in &hd.lines {
                h.update(b"\0");
                h.update(l.as_bytes());
            }
        }
        h.finalize().to_hex().to_string()
    }

    pub fn summary(&self) -> Json {
        json!({
            "hash": self.hash(),
            "libraries": self.libraries.iter().map(|(k, l)| (k.clone(), json!({ "file": l.file, "symbols": l.symbols.len() }))).collect::<serde_json::Map<_, _>>(),
            "headers": self.headers.len(),
        })
    }
}

/// Fingerprint one or more outputs of a package (e.g. zlib's `out` and `dev`).
/// Files are walked once and parsed in parallel.
pub fn fingerprint(outputs: &[PathBuf]) -> Result<Fingerprint> {
    let mut files = Vec::new();
    for out in outputs {
        walk(out, out, &mut files).with_context(|| format!("walking {}", out.display()))?;
    }

    enum Item {
        Lib(String, Library),
        Header(String, Header),
    }
    let items: Vec<Item> = files
        .par_iter()
        .filter_map(|(root, path)| {
            let rel = path.strip_prefix(root).ok()?.to_string_lossy().into_owned();
            if let Some(h) = rel.strip_prefix("include/") {
                let text = std::fs::read(path).ok()?;
                return Some(Item::Header(h.to_string(), normalize_header(&String::from_utf8_lossy(&text))));
            }
            let data = std::fs::read(path).ok()?;
            library(&data, &rel).map(|(name, lib)| Item::Lib(name, lib))
        })
        .collect();

    let mut fp = Fingerprint::default();
    for it in items {
        match it {
            Item::Lib(name, lib) => {
                fp.libraries.insert(name, lib);
            }
            Item::Header(name, h) => {
                fp.headers.insert(name, h);
            }
        }
    }
    Ok(fp)
}

/// Regular files only: symlinks (libz.so -> libz.so.1.3.2) would double-count.
fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, PathBuf)>) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.is_file() {
        out.push((root.to_path_buf(), dir.to_path_buf()));
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let ft = e.file_type()?;
        if ft.is_dir() {
            // Split debug info (a `debug` output: lib/debug/.build-id/xx/<id>.debug)
            // isn't loaded at run time, and its file names change every build.
            if e.file_name() == ".build-id" || (e.file_name() == "debug" && dir.ends_with("lib")) {
                continue;
            }
            walk(root, &e.path(), out)?;
        } else if ft.is_file() && e.path().extension().is_none_or(|x| x != "debug") {
            out.push((root.to_path_buf(), e.path()));
        }
    }
    Ok(())
}

/// Parse a shared library; `None` for anything else (executables, objects, data).
fn library(data: &[u8], rel: &str) -> Option<(String, Library)> {
    let file = object::File::parse(data).ok()?;
    if file.kind() != ObjectKind::Dynamic {
        return None;
    }
    let is_elf = matches!(file.format(), object::BinaryFormat::Elf);
    let name = match &file {
        object::File::Elf64(f) => elf_soname(f),
        object::File::Elf32(f) => elf_soname(f),
        object::File::MachO64(f) => macho_install_name(f),
        object::File::MachO32(f) => macho_install_name(f),
        _ => None,
    }
    .map(|n| mask_store_paths(&n))
    .map(|n| n.rsplit('/').next().unwrap_or(&n).to_string())
    .unwrap_or_else(|| rel.to_string());

    // ELF symbol versions: symbol index -> "@@VER" (default) / "@VER" (hidden).
    let versions = match &file {
        object::File::Elf64(f) => elf_versions(f),
        object::File::Elf32(f) => elf_versions(f),
        _ => Default::default(),
    };
    let syms: Vec<_> = if is_elf { file.dynamic_symbols().collect() } else { file.symbols().collect() };
    let mut symbols = BTreeMap::new();
    for s in syms {
        if !s.is_definition() || s.scope() != SymbolScope::Dynamic {
            continue;
        }
        let Ok(n) = s.name() else { continue };
        if n.is_empty() {
            continue;
        }
        let (kind, size) = match s.kind() {
            SymbolKind::Text => ("func", 0),
            SymbolKind::Data => ("data", if is_elf { s.size() } else { 0 }),
            SymbolKind::Tls => ("tls", if is_elf { s.size() } else { 0 }),
            _ => ("other", 0),
        };
        let name = match versions.get(&s.index().0) {
            Some(v) => format!("{n}{v}"),
            None => n.to_string(),
        };
        symbols.insert(name, (kind.to_string(), size));
    }
    Some((name, Library { file: rel.to_string(), symbols }))
}

fn elf_soname<'d, E: FileHeader<Endian = object::Endianness>>(f: &object::read::elf::ElfFile<'d, E, &'d [u8]>) -> Option<String> {
    let endian = f.endian();
    let sections = f.elf_section_table();
    let (dyns, link) = sections.dynamic(endian, f.data()).ok()??;
    let strings = sections.strings(endian, f.data(), link).ok()?;
    for d in dyns {
        if d.d_tag(endian) == object::elf::DT_SONAME {
            let off: u64 = d.d_val(endian).into();
            return strings.get(off as u32).ok().map(|b| String::from_utf8_lossy(b).into_owned());
        }
    }
    None
}

fn elf_versions<'d, E: FileHeader<Endian = object::Endianness>>(
    f: &object::read::elf::ElfFile<'d, E, &'d [u8]>,
) -> std::collections::HashMap<usize, String> {
    let mut out = std::collections::HashMap::new();
    let endian = f.endian();
    let Ok(Some(table)) = f.elf_section_table().versions(endian, f.data()) else { return out };
    let n = f.elf_dynamic_symbol_table().len();
    for i in 0..n {
        let vi = table.version_index(endian, object::SymbolIndex(i));
        if let Ok(Some(v)) = table.version(vi.index()) {
            let sep = if vi.is_hidden() { "@" } else { "@@" };
            out.insert(i, format!("{sep}{}", String::from_utf8_lossy(v.name())));
        }
    }
    out
}

fn macho_install_name<'d, M: object::read::macho::MachHeader<Endian = object::Endianness>>(
    f: &object::read::macho::MachOFile<'d, M, &'d [u8]>,
) -> Option<String> {
    let endian = f.endian();
    let mut cmds = f.macho_load_commands().ok()?;
    while let Ok(Some(cmd)) = cmds.next() {
        if let Ok(object::read::macho::LoadCommandVariant::IdDylib(d)) = cmd.variant() {
            return cmd.string(endian, d.dylib.name).ok().map(|b| String::from_utf8_lossy(b).into_owned());
        }
    }
    None
}

/// `/nix/store/<32-char hash>-` -> `/nix/store/HASH-`, so the hash of a dependency
/// doesn't make headers or install names look different.
pub fn mask_store_paths(s: &str) -> String {
    const P: &str = "/nix/store/";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(P) {
        out.push_str(&rest[..i + P.len()]);
        rest = &rest[i + P.len()..];
        let b = rest.as_bytes();
        if b.len() > 32 && b[32] == b'-' && b[..32].iter().all(u8::is_ascii_alphanumeric) {
            out.push_str("HASH");
            rest = &rest[32..];
        }
    }
    out.push_str(rest);
    out
}

fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let b = src.as_bytes();
    let mut i = 0;
    let mut in_str: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = in_str {
            out.push(c as char);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1] as char);
                i += 2;
                continue;
            }
            if c == q || c == b'\n' {
                in_str = None;
            }
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let end = src[i + 2..].find("*/").map(|e| i + 2 + e + 2).unwrap_or(b.len());
            // keep line structure
            out.extend(src[i..end].chars().filter(|&c| c == '\n'));
            out.push(' ');
            i = end;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            i = src[i..].find('\n').map(|e| i + e).unwrap_or(b.len());
        } else {
            if c == b'"' || c == b'\'' {
                in_str = Some(c);
            }
            out.push(c as char);
            i += 1;
        }
    }
    out
}

fn is_version_macro(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("#define ").or_else(|| line.strip_prefix("# define ")) else {
        return false;
    };
    let name = rest.split(|c: char| c.is_whitespace() || c == '(').next().unwrap_or("").to_ascii_uppercase();
    name.contains("VERSION") || name.contains("VERNUM") || name.ends_with("_VER") || name.contains("_VER_")
}

pub fn normalize_header(src: &str) -> Header {
    // Work on bytes as chars: headers are ASCII in practice; non-ASCII only
    // appears in comments, which are dropped.
    let src: String = src.chars().map(|c| if c.is_ascii() { c } else { '?' }).collect();
    let mut h = Header::default();
    for line in strip_comments(&src).lines() {
        let norm = mask_store_paths(&line.split_whitespace().collect::<Vec<_>>().join(" "));
        if norm.is_empty() {
            continue;
        }
        if is_version_macro(&norm) {
            h.version_lines.push(norm);
        } else {
            h.lines.push(norm);
        }
    }
    h
}

/// Result of comparing an old and a new fingerprint.
#[derive(Debug, Default)]
pub struct AbiDiff {
    /// Changes that can break dependents built against the old version.
    pub breaking: Vec<String>,
    /// Compatible additions.
    pub additive: Vec<String>,
    /// Changes deliberately ignored (version macros).
    pub ignored: Vec<String>,
}

impl AbiDiff {
    pub fn compatible(&self) -> bool {
        self.breaking.is_empty()
    }

    pub fn to_json(&self) -> Json {
        json!({ "compatible": self.compatible(), "breaking": self.breaking, "additive": self.additive, "ignored": self.ignored })
    }
}

/// Is `old` a subsequence of `new` (i.e. `new` only inserts lines)? Returns the
/// first old line that is missing or out of order.
fn first_non_inserted<'a>(old: &'a [String], new: &[String]) -> Option<&'a str> {
    let mut j = 0;
    for l in old {
        while j < new.len() && &new[j] != l {
            j += 1;
        }
        if j == new.len() {
            return Some(l);
        }
        j += 1;
    }
    None
}

pub fn diff(old: &Fingerprint, new: &Fingerprint) -> AbiDiff {
    let mut d = AbiDiff::default();
    for (name, ol) in &old.libraries {
        let Some(nl) = new.libraries.get(name) else {
            d.breaking.push(format!("library {name} removed"));
            continue;
        };
        let mut added = 0;
        for (sym, (k, sz)) in &ol.symbols {
            match nl.symbols.get(sym) {
                None => d.breaking.push(format!("{name}: symbol {sym} removed")),
                Some((nk, _)) if nk != k => d.breaking.push(format!("{name}: symbol {sym} changed kind {k} -> {nk}")),
                Some((_, nsz)) if nsz != sz => {
                    d.breaking.push(format!("{name}: data symbol {sym} changed size {sz} -> {nsz}"))
                }
                _ => {}
            }
        }
        for sym in nl.symbols.keys() {
            if !ol.symbols.contains_key(sym) {
                added += 1;
                if added <= 5 {
                    d.additive.push(format!("{name}: symbol {sym} added"));
                }
            }
        }
        if added > 5 {
            d.additive.push(format!("{name}: ... {} more symbols added", added - 5));
        }
    }
    for name in new.libraries.keys() {
        if !old.libraries.contains_key(name) {
            d.additive.push(format!("library {name} added"));
        }
    }
    for (name, oh) in &old.headers {
        let Some(nh) = new.headers.get(name) else {
            d.breaking.push(format!("header {name} removed"));
            continue;
        };
        if let Some(line) = first_non_inserted(&oh.lines, &nh.lines) {
            d.breaking.push(format!("header {name}: changed or removed: `{line}`"));
        } else if nh.lines.len() > oh.lines.len() {
            d.additive.push(format!("header {name}: {} lines added", nh.lines.len() - oh.lines.len()));
        }
        if oh.version_lines != nh.version_lines {
            d.ignored.push(format!("header {name}: version macros changed"));
        }
    }
    for name in new.headers.keys() {
        if !old.headers.contains_key(name) {
            d.additive.push(format!("header {name} added"));
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    type Syms<'a> = &'a [(&'a str, &'a str, u64)];

    fn fp(libs: &[(&str, Syms)], headers: &[(&str, &str)]) -> Fingerprint {
        Fingerprint {
            libraries: libs
                .iter()
                .map(|(n, syms)| {
                    (n.to_string(), Library {
                        file: format!("lib/{n}"),
                        symbols: syms.iter().map(|(s, k, z)| (s.to_string(), (k.to_string(), *z))).collect(),
                    })
                })
                .collect(),
            headers: headers.iter().map(|(n, t)| (n.to_string(), normalize_header(t))).collect(),
        }
    }

    const H: &str = "/* zlib.h */\n#define ZLIB_VERSION \"1.3.1\"\n#define ZLIB_VERNUM 0x1310\nint deflate(z_streamp strm, int flush); // compress\n";

    #[test]
    fn identical_is_compatible() {
        let a = fp(&[("libz.so.1", &[("deflate", "func", 0)])], &[("zlib.h", H)]);
        let d = diff(&a, &a.clone());
        assert!(d.compatible() && d.additive.is_empty() && d.ignored.is_empty());
        assert_eq!(a.hash(), a.clone().hash());
    }

    #[test]
    fn split_debug_files_are_not_libraries() {
        let dir = std::env::temp_dir().join(format!("enewald-abi-debug-{}", std::process::id()));
        let bid = dir.join("lib/debug/.build-id/13");
        std::fs::create_dir_all(&bid).unwrap();
        std::fs::write(bid.join("989bab.debug"), b"x").unwrap();
        std::fs::write(dir.join("lib/libfoo.so.1"), b"x").unwrap();
        let mut files = Vec::new();
        walk(&dir, &dir, &mut files).unwrap();
        let names: Vec<_> = files.iter().map(|(_, f)| f.strip_prefix(&dir).unwrap().to_path_buf()).collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(names, [PathBuf::from("lib/libfoo.so.1")]);
    }

    #[test]
    fn version_macros_and_comments_are_ignored() {
        let a = fp(&[], &[("zlib.h", H)]);
        let b = fp(&[], &[("zlib.h", &H.replace("1.3.1", "1.3.2").replace("0x1310", "0x1320").replace("compress", "squash"))]);
        let d = diff(&a, &b);
        assert!(d.compatible(), "{d:?}");
        assert_eq!(d.ignored.len(), 1);
        assert_eq!(a.hash(), b.hash());
    }

    #[test]
    fn additions_are_compatible() {
        let a = fp(&[("libz.so.1", &[("deflate", "func", 0)])], &[("zlib.h", H)]);
        let b = fp(
            &[("libz.so.1", &[("deflate", "func", 0), ("deflateNew", "func", 0)])],
            &[("zlib.h", &format!("{H}int deflateNew(void);\n")), ("zextra.h", "int x;")],
        );
        let d = diff(&a, &b);
        assert!(d.compatible(), "{d:?}");
        assert_eq!(d.additive.len(), 3, "{d:?}");
    }

    #[test]
    fn removals_and_changes_break() {
        let a = fp(&[("libz.so.1", &[("deflate", "func", 0), ("z_errmsg", "data", 80)])], &[("zlib.h", H)]);
        let b = fp(
            &[("libz.so.1", &[("z_errmsg", "data", 88)])],
            &[("zlib.h", &H.replace("int flush", "long flush"))],
        );
        let d = diff(&a, &b);
        assert!(!d.compatible());
        assert_eq!(d.breaking.len(), 3, "{d:?}");
        let c = fp(&[("libz.so.2", &[("deflate", "func", 0)])], &[]);
        assert!(diff(&a, &c).breaking.iter().any(|b| b.contains("libz.so.1 removed")));
    }

    #[test]
    fn reordered_header_lines_break() {
        let a = fp(&[], &[("s.h", "struct s {\nint a;\nint b;\n};")]);
        let b = fp(&[], &[("s.h", "struct s {\nint b;\nint a;\n};")]);
        assert!(!diff(&a, &b).compatible());
    }

    #[test]
    fn store_paths_are_masked() {
        let p = "#include \"/nix/store/0123456789abcdfghijklmnpqrsvwxyz-zlib-1.3.1-dev/include/zconf.h\"";
        assert_eq!(
            mask_store_paths(p),
            "#include \"/nix/store/HASH-zlib-1.3.1-dev/include/zconf.h\""
        );
        assert_eq!(mask_store_paths("/nix/store/short"), "/nix/store/short");
    }

    #[test]
    fn comment_stripping_respects_strings() {
        let h = normalize_header("char *s = \"/* not a comment */\"; /* real */ int x; // tail\n");
        assert_eq!(h.lines, vec!["char *s = \"/* not a comment */\"; int x;"]);
    }
}
