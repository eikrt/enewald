//! Store operations for the executor: realising single derivations, reading
//! path metadata, and *graft-import*: registering an existing output, with its
//! store references rewritten, under another derivation's output path.
//!
//! Graft-import is how a dependent of an ABI-compatible library is "built"
//! without building it: its upstream twin is substituted, its NAR is rewritten
//! (twin path -> own path, old inputs -> new inputs; all names of equal length,
//! so the NAR's length prefixes stay valid), and the result is imported as the
//! dependent's own output. Nix then treats that output as valid, so anything
//! downstream that does need a rebuild uses it instead of building it.
//! Importing unsigned paths needs a trusted Nix user.
use anyhow::{bail, Context, Result};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};

/// `nix-store --realise` one derivation (or store paths, to substitute them).
/// Returns the output paths; Err with the tail of the build log on failure.
pub fn realise<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<Vec<String>> {
    let paths: Vec<&str> = paths.into_iter().collect();
    if paths.is_empty() {
        return Ok(vec![]);
    }
    if let Some(store) = crate::native::active() {
        let (drvs, plain): (Vec<&str>, Vec<&str>) = paths.iter().partition(|p| p.ends_with(".drv"));
        let missing: Vec<&&str> = plain.iter().filter(|p| !store.is_valid(p)).collect();
        if let Some(mut c) = crate::native::daemon::Client::for_store(&store) {
            if !missing.is_empty() {
                c.call(serde_json::json!({ "op": "substitute", "paths": missing }), None)?;
            }
        } else {
            let sub = crate::native::substitute::Substituter::from_lock();
            for p in missing {
                sub.substitute(&store, p)?;
            }
        }
        let mut out: Vec<String> = plain.iter().map(|p| p.to_string()).collect();
        if !drvs.is_empty() {
            out.extend(crate::native::realise::realise_outputs(&store, &drvs, None, false)?);
        }
        return Ok(out);
    }
    prebuild_trees(paths.iter().copied())?;
    let out = crate::lock::nix("nix-store")
        .arg("--realise")
        .args(&paths)
        .stdin(Stdio::null())
        .output()
        .context("running nix-store --realise")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.lines().rev().take(15).collect();
        bail!("nix-store --realise {} failed:\n{}", paths.join(" "), tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect())
}

/// Nix can't build enewald's own builtins (`builtin:enewald-tree-v1`, see
/// `native/tree.rs`): build the ones `roots` need here, before Nix needs
/// their outputs, and import them as the derivations' outputs (unsigned,
/// with their deriver; needs a trusted Nix user, like graft-import). The
/// native store builds them itself.
pub fn prebuild_trees<'a>(roots: impl IntoIterator<Item = &'a str>) -> Result<()> {
    if crate::native::active().is_some() {
        return Ok(());
    }
    let roots: Vec<&str> = roots.into_iter().map(|p| p.split('!').next().unwrap_or(p)).filter(|p| p.ends_with(".drv")).collect();
    if roots.is_empty() {
        return Ok(());
    }
    let g = crate::drv::load_graph(roots.iter().copied())?;
    for t in crate::drv::topo_order(&g) {
        let d = &g[&t];
        if !crate::native::tree::is_tree(&d.builder) {
            continue;
        }
        let out = d.outputs.get("out").with_context(|| format!("{t}: a tree without `out`"))?.clone();
        if !valid([out.as_str()])?.is_empty() {
            continue;
        }
        let (nar, references) = build_tree(&t, d)?;
        eprintln!("enewald: built {} (an enewald tree)", basename(&out));
        import(&[ImportPath { path: out, nar, references, deriver: t.clone() }])?;
    }
    Ok(())
}

/// Build a tree derivation (its inputs realised with Nix) into a NAR, with
/// its references; nothing is registered.
pub fn build_tree(drv_path: &str, d: &crate::drv::Drv) -> Result<(Vec<u8>, BTreeSet<String>)> {
    let out = d.outputs.get("out").with_context(|| format!("{drv_path}: a tree without `out`"))?;
    // its inputs: the wanted outputs of input derivations, and sources
    let mut wanted: Vec<String> = Vec::new();
    let mut inputs: Vec<String> = d.input_srcs.iter().cloned().collect();
    for (p, outs) in &d.input_drvs {
        wanted.push(format!("{p}!{}", outs.iter().cloned().collect::<Vec<_>>().join(",")));
        let id = crate::drv::read(p)?;
        inputs.extend(outs.iter().filter_map(|o| id.outputs.get(o).cloned()));
    }
    realise(wanted.iter().map(String::as_str))?;
    let closure = crate::lock::nix("nix-store").arg("-qR").args(&inputs).output().context("nix-store -qR")?;
    if !closure.status.success() {
        bail!("nix-store -qR (the inputs of {drv_path}): {}", String::from_utf8_lossy(&closure.stderr));
    }
    let closure = String::from_utf8_lossy(&closure.stdout).into_owned();
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("enewald-tree-{}-{n}-{}", std::process::id(), basename(out)));
    let _ = crate::native::nar::remove_tree(&tmp);
    let spec = d.env.get("spec").with_context(|| format!("{drv_path}: a tree without a spec"))?;
    let res = crate::native::tree::build(spec, out, &tmp, &|p: &str| std::path::PathBuf::from(p))
        .with_context(|| format!("building {drv_path}"))
        .and_then(|()| crate::native::build::nar_with_refs(&tmp, out, closure.lines()));
    let _ = crate::native::nar::remove_tree(&tmp);
    res
}

/// Which of `paths` are valid in the local store.
pub fn valid<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<BTreeSet<String>> {
    let paths: Vec<&str> = paths.into_iter().collect();
    if paths.is_empty() {
        return Ok(BTreeSet::new());
    }
    if let Some(store) = crate::native::active() {
        return Ok(paths.into_iter().filter(|p| store.is_valid(p)).map(str::to_string).collect());
    }
    let out = crate::lock::nix("nix-store")
        .args(["--check-validity", "--print-invalid"])
        .args(&paths)
        .output()
        .context("running nix-store --check-validity")?;
    if !out.status.success() {
        bail!("nix-store --check-validity failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let invalid: BTreeSet<&str> = std::str::from_utf8(&out.stdout)?.lines().collect();
    Ok(paths.into_iter().filter(|p| !invalid.contains(p)).map(str::to_string).collect())
}

/// Direct references of valid store paths (not their closure).
pub fn references<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let paths: Vec<&str> = paths.into_iter().collect();
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    if let Some(store) = crate::native::active() {
        let mut m = BTreeMap::new();
        for p in paths {
            let r = store.record(p)?.with_context(|| format!("{p} is not valid"))?;
            m.insert(p.to_string(), r.references.into_iter().filter(|x| x != p).collect());
        }
        return Ok(m);
    }
    let out = crate::lock::nix("nix")
        .args(["--extra-experimental-features", "nix-command", "path-info", "--json"])
        .args(&paths)
        .output()
        .context("running nix path-info")?;
    if !out.status.success() {
        bail!("nix path-info failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let v: Json = serde_json::from_slice(&out.stdout)?;
    crate::graft::parse_path_info(&v)
}

pub fn nar_dump(path: &str) -> Result<Vec<u8>> {
    if let Some(store) = crate::native::active() {
        let mut v = Vec::new();
        crate::native::nar::dump(&store.real(path), &mut v)?;
        return Ok(v);
    }
    let out = crate::lock::nix("nix-store").args(["--dump", path]).output().context("running nix-store --dump")?;
    if !out.status.success() {
        bail!("nix-store --dump {path} failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(out.stdout)
}

/// Replace store path basenames (`<hash>-<name>`) in place. Every pair must
/// have equal length, so length-prefixed formats (NAR, ELF string tables)
/// stay valid. Returns how many occurrences were replaced.
pub fn rewrite(bytes: &mut [u8], map: &BTreeMap<String, String>) -> Result<usize> {
    // Basenames are `<32-char hash>-<name>`: index them by hash and do one pass
    // over the `-` bytes (a memmem per entry is too slow for big maps and NARs).
    type Pairs<'a> = Vec<(&'a [u8], &'a [u8])>;
    let mut by_hash: std::collections::HashMap<&[u8], Pairs> = Default::default();
    let mut other: Vec<(&String, &String)> = Vec::new();
    for (from, to) in map {
        if from.len() != to.len() {
            bail!("cannot rewrite {from} to {to}: length differs");
        }
        if from == to {
            continue;
        }
        if from.len() > 32 && from.as_bytes()[32] == b'-' {
            by_hash.entry(&from.as_bytes()[..32]).or_default().push((from.as_bytes(), to.as_bytes()));
        } else {
            other.push((from, to));
        }
    }
    let mut n = 0;
    if !by_hash.is_empty() {
        let mut j = 32;
        while j < bytes.len() {
            let Some(k) = memchr::memchr(b'-', &bytes[j..]) else { break };
            let dash = j + k;
            j = dash + 1;
            if let Some(cands) = by_hash.get(&bytes[dash - 32..dash]) {
                let at = dash - 32;
                if let Some((from, to)) = cands.iter().find(|(f, _)| bytes[at..].starts_with(f)) {
                    bytes[at..at + to.len()].copy_from_slice(to);
                    n += 1;
                    j = at + from.len();
                }
            }
        }
    }
    for (from, to) in other {
        let finder = memchr::memmem::Finder::new(from.as_bytes());
        let mut at = 0;
        while let Some(i) = finder.find(&bytes[at..]) {
            let i = at + i;
            bytes[i..i + to.len()].copy_from_slice(to.as_bytes());
            at = i + to.len();
            n += 1;
        }
    }
    Ok(n)
}

/// Replace store path basenames in text, where lengths may change (a
/// derivation's environment and arguments: nothing there is length-prefixed).
pub fn replace_names(s: &str, map: &BTreeMap<String, String>) -> String {
    let by_hash: std::collections::HashMap<&str, Vec<(&str, &str)>> = map.iter().filter(|(f, _)| f.len() > 32 && f.as_bytes()[32] == b'-').fold(
        Default::default(),
        |mut m, (f, t)| {
            m.entry(&f[..32]).or_default().push((f.as_str(), t.as_str()));
            m
        },
    );
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut j = 32;
    let b = s.as_bytes();
    while j < b.len() {
        let Some(k) = memchr::memchr(b'-', &b[j..]) else { break };
        let dash = j + k;
        j = dash + 1;
        let at = dash - 32;
        if at < last || !s.is_char_boundary(at) {
            continue;
        }
        if let Some((from, to)) = by_hash.get(&s[at..dash]).and_then(|c| c.iter().find(|(f, _)| s[at..].starts_with(f))) {
            out.push_str(&s[last..at]);
            out.push_str(to);
            last = at + from.len();
            j = last;
        }
    }
    out.push_str(&s[last..]);
    // anything not shaped like a basename: a plain search
    for (f, t) in map.iter().filter(|(f, _)| !(f.len() > 32 && f.as_bytes()[32] == b'-')) {
        if !f.is_empty() && out.contains(f.as_str()) {
            out = out.replace(f.as_str(), t);
        }
    }
    out
}

pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A store name of exactly `len` characters for `name`, for an alias that
/// stands in for an old path of that length: padded with `_`, or shortened
/// at the end of the package name (`openssl-3.5.10` in 13: `openss-3.5.10`),
/// else cut. bridge.nix (`fitName`) does the same.
pub fn fit_name(len: usize, name: &str) -> String {
    let n = name.len();
    if n <= len {
        return format!("{name}{}", "_".repeat(len - n));
    }
    let cut = n - len;
    let b = name.as_bytes();
    // the version starts at the first '-' followed by a digit
    let v = (1..b.len()).find(|&i| b[i - 1] == b'-' && b[i].is_ascii_digit()).map(|i| i - 1);
    match v {
        Some(v) if v > cut => format!("{}{}", &name[..v - cut], &name[v..]),
        _ => name[..len].to_string(),
    }
}

/// The alias for grafting `old` (a basename) onto `new` when their lengths
/// differ: `<hash>-<name>` as long as `old`, a symlink to `new`. Dependents'
/// references are rewritten in place to the alias, and resolve through it.
pub fn alias_basename(old: &str, new: &str) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";
    let h = blake3::hash(format!("enewald-graft-alias\0{old}\0{new}").as_bytes());
    let bits = h.as_bytes();
    let hash: String = (0..32)
        .map(|i| {
            let (byte, shift) = (i * 5 / 8, i * 5 % 8);
            let v = (u16::from(bits[byte]) | u16::from(bits[byte + 1]) << 8) >> shift;
            ALPHABET[(v & 31) as usize] as char
        })
        .collect();
    format!("{hash}-{}", fit_name(old.len().saturating_sub(33), new.get(33..).unwrap_or(new)))
}

/// A NAR holding one symlink.
fn nar_symlink(target: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for s in ["nix-archive-1", "(", "type", "symlink", "target", target, ")"] {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        out.resize(out.len() + (8 - s.len() % 8) % 8, 0);
    }
    out
}

/// Make `alias` (a full store path) a symlink to `target`, registered with
/// `target` as its reference (so a closure holding the alias holds the new
/// output). Needs a trusted Nix user, like graft-import.
pub fn ensure_alias(alias: &str, target: &str) -> Result<()> {
    if !valid([alias])?.is_empty() {
        return Ok(());
    }
    realise([target])?;
    if valid([target])?.is_empty() {
        bail!("alias {alias}: its target {target} isn't in the store");
    }
    import(&[ImportPath { path: alias.to_string(), nar: nar_symlink(target), references: [target.to_string()].into(), deriver: String::new() }])?;
    Ok(())
}

/// One path in a `nix-store --import` stream.
pub struct ImportPath {
    pub path: String,
    pub nar: Vec<u8>,
    pub references: BTreeSet<String>,
    pub deriver: String,
}

/// The `nix-store --export` format: per path `1`, the NAR, the export magic,
/// path, references, deriver and `0` (no signature); `0` ends the stream.
pub fn export_stream(paths: &[ImportPath]) -> Vec<u8> {
    fn num(out: &mut Vec<u8>, n: u64) {
        out.extend_from_slice(&n.to_le_bytes());
    }
    fn string(out: &mut Vec<u8>, s: &str) {
        num(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
        out.resize(out.len() + (8 - s.len() % 8) % 8, 0);
    }
    let mut out = Vec::new();
    for p in paths {
        num(&mut out, 1);
        out.extend_from_slice(&p.nar);
        num(&mut out, 0x4558_494e);
        string(&mut out, &p.path);
        num(&mut out, p.references.len() as u64);
        for r in &p.references {
            string(&mut out, r);
        }
        string(&mut out, &p.deriver);
        num(&mut out, 0);
    }
    num(&mut out, 0);
    out
}

pub fn import(paths: &[ImportPath]) -> Result<Vec<String>> {
    if let Some(store) = crate::native::active() {
        // Unsigned, like `nix-store --import` from a trusted user: these are
        // our own grafts (claims record how they were made).
        let mut out = Vec::new();
        for p in paths {
            let tmp = store.temp_path("import")?;
            crate::native::nar::restore(std::io::Cursor::new(&p.nar), &tmp)?;
            use sha2::Digest;
            let h: [u8; 32] = sha2::Sha256::digest(&p.nar).into();
            let rec = crate::native::Record {
                path: p.path.clone(),
                nar_hash: crate::native::sha256_nix32(&h),
                nar_size: p.nar.len() as u64,
                references: p.references.clone(),
                ca: None,
                deriver: (!p.deriver.is_empty()).then(|| p.deriver.clone()),
                sigs: vec![],
            };
            store.commit(&tmp, &rec)?;
            out.push(p.path.clone());
        }
        return Ok(out);
    }
    let mut child = crate::lock::nix("nix-store")
        .arg("--import")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running nix-store --import")?;
    let stream = export_stream(paths);
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&stream));
    let out = child.wait_with_output()?;
    writer.join().map_err(|_| anyhow::anyhow!("import writer panicked"))??;
    if !out.status.success() {
        bail!("nix-store --import failed (importing unsigned paths needs a trusted Nix user): {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect())
}

/// Graft-import: register `twin`'s outputs (valid in the store) as `own`'s
/// outputs, rewriting basenames with `map` (which must include twin -> own for
/// every output). Outputs are imported in reference order; a reference cycle
/// between outputs is refused (the caller builds instead).
pub fn graft_import(
    twin: &BTreeMap<String, String>,
    own: &BTreeMap<String, String>,
    own_drv: &str,
    map: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    let refs = references(twin.values().map(String::as_str))?;
    let full: BTreeMap<String, String> = map.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
    let map_path = |p: &str| -> String {
        match full.get(basename(p)) {
            Some(b) => format!("/nix/store/{b}"),
            None => p.to_string(),
        }
    };
    let mut items = Vec::new();
    for (out, twin_path) in twin {
        let own_path = own.get(out).with_context(|| format!("no output {out} in {own_drv}"))?;
        let mut nar = nar_dump(twin_path).context("graft-import: dumping the twin")?;
        rewrite(&mut nar, &full)?;
        if cfg!(target_os = "macos") && memchr::memmem::find(&nar, &MH_MAGIC_64).is_some() {
            nar = resign_macho(&nar).with_context(|| format!("re-signing {own_path}"))?;
        }
        let references = refs.get(twin_path).into_iter().flatten().map(|r| map_path(r)).collect::<BTreeSet<_>>();
        // A path also references itself when its contents mention it.
        let references = if nar_mentions(&nar, basename(own_path)) {
            references.into_iter().chain([own_path.clone()]).collect()
        } else {
            references
        };
        items.push(ImportPath { path: own_path.clone(), nar, references, deriver: own_drv.to_string() });
    }
    // Import order: an output's references to sibling outputs must be valid first.
    let siblings: BTreeSet<String> = items.iter().map(|i| i.path.clone()).collect();
    let mut ordered: Vec<ImportPath> = Vec::new();
    let mut done: BTreeSet<String> = BTreeSet::new();
    while !items.is_empty() {
        let pos = items.iter().position(|i| {
            i.references.iter().all(|r| r == &i.path || !siblings.contains(r) || done.contains(r))
        });
        let Some(pos) = pos else { bail!("outputs of {own_drv} reference each other in a cycle") };
        let i = items.remove(pos);
        done.insert(i.path.clone());
        ordered.push(i);
    }
    import(&ordered)
}

static GRAFT_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

const MH_MAGIC_64: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];

/// arm64 macOS kills binaries whose ad-hoc code signature no longer matches
/// their bytes, and rewriting store paths changes the bytes. Restore the NAR,
/// re-sign every 64-bit Mach-O file in it, and dump it again.
fn resign_macho(nar: &[u8]) -> Result<Vec<u8>> {
    // canonical: nix-store refuses paths through symlinks (macOS /var -> /private/var)
    let tmp = std::fs::canonicalize(std::env::temp_dir())?.join(format!("enewald-graft-{}-{}", std::process::id(), GRAFT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&tmp);
    let res = (|| -> Result<Vec<u8>> {
        crate::native::nar::restore(std::io::Cursor::new(nar), &tmp)?;
        crate::native::nar::make_writable(&tmp)?;
        let mut files = Vec::new();
        let mut stack = vec![tmp.clone()];
        while let Some(d) = stack.pop() {
            let meta = std::fs::symlink_metadata(&d)?;
            if meta.is_dir() {
                for e in std::fs::read_dir(&d)? {
                    stack.push(e?.path());
                }
            } else if meta.is_file() {
                let mut head = [0u8; 4];
                use std::io::Read;
                if std::fs::File::open(&d)?.read(&mut head)? == 4 && head == MH_MAGIC_64 {
                    files.push(d);
                }
            }
        }
        for f in &files {
            let mut perm = std::fs::metadata(f)?.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            std::fs::set_permissions(f, perm)?;
            let out = Command::new("/usr/bin/codesign").args(["--force", "--sign", "-"]).arg(f).output()?;
            if !out.status.success() {
                bail!("codesign {}: {}", f.display(), String::from_utf8_lossy(&out.stderr));
            }
        }
        let mut v = Vec::new();
        crate::native::nar::dump(&tmp, &mut v)?;
        Ok(v)
    })();
    let _ = crate::native::nar::remove_tree(&tmp);
    res
}

fn nar_mentions(nar: &[u8], base: &str) -> bool {
    memchr::memmem::find(nar, base.as_bytes()).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_text_change_length() {
        let m: BTreeMap<String, String> = [
            ("0kq1h4b5p0hyf5mjywbzlxg3llv20q8k-openssl-enewald-3.5.8-dev".into(), "fbcdz8ji5w3ghd25zwsw0nffcjbrj7gj-openssl-3.5.8-dev".into()),
            ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-zlib-1.3".into(), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-zlib-1.3".into()),
        ]
        .into();
        let s = "-I/nix/store/0kq1h4b5p0hyf5mjywbzlxg3llv20q8k-openssl-enewald-3.5.8-dev/include /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-zlib-1.3 x-y";
        assert_eq!(
            replace_names(s, &m),
            "-I/nix/store/fbcdz8ji5w3ghd25zwsw0nffcjbrj7gj-openssl-3.5.8-dev/include /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-zlib-1.3 x-y"
        );
        assert_eq!(replace_names("short-x", &m), "short-x");
    }

    #[test]
    fn alias_names_keep_the_length() {
        assert_eq!(fit_name(13, "openssl-3.5.10"), "openss-3.5.10");
        assert_eq!(fit_name(17, "openssl-3.5.10-bin"), "openss-3.5.10-bin");
        assert_eq!(fit_name(15, "openssl-3.5.10"), "openssl-3.5.10_");
        assert_eq!(fit_name(4, "openssl-3.5.10"), "open");
        assert_eq!(fit_name(10, "zlib-enewald-1.3.1"), "zlib-1.3.1");
        let old = "fbcdz8ji5w3ghd25zwsw0nffcjbrj7gj-openssl-3.5.8";
        let new = "0kq1h4b5p0hyf5mjywbzlxg3llv20q8k-openssl-3.5.10";
        let a = alias_basename(old, new);
        assert_eq!(a.len(), old.len());
        assert!(a.ends_with("-openss-3.5.10"), "{a}");
        assert!(a[..32].bytes().all(|c| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&c)));
        assert_ne!(alias_basename(old, "0kq1h4b5p0hyf5mjywbzlxg3llv20q8x-openssl-3.5.10")[..32], a[..32]);
    }

    #[test]
    fn rewrite_is_in_place_and_length_checked() {
        let mut b = b"x /nix/store/aaaa-zlib-1.3/lib and aaaa-zlib-1.3 again".to_vec();
        let m = BTreeMap::from([("aaaa-zlib-1.3".to_string(), "bbbb-zlib-1.3".to_string())]);
        assert_eq!(rewrite(&mut b, &m).unwrap(), 2);
        assert_eq!(&b[..], b"x /nix/store/bbbb-zlib-1.3/lib and bbbb-zlib-1.3 again");
        let h = |c: char| c.to_string().repeat(32);
        let mut b2 = format!("-{}-zlib-1.3/lib {}-zlib-1.3x {}-other", h('a'), h('a'), h('a')).into_bytes();
        let m2 = BTreeMap::from([(format!("{}-zlib-1.3", h('a')), format!("{}-zlib-1.3", h('b')))]);
        assert_eq!(rewrite(&mut b2, &m2).unwrap(), 2);
        assert_eq!(String::from_utf8(b2).unwrap(), format!("-{}-zlib-1.3/lib {}-zlib-1.3x {}-other", h('b'), h('b'), h('a')));
        let bad = BTreeMap::from([("aaaa-zlib-1.3".to_string(), "bbbb-zlib-1.3.1".to_string())]);
        assert!(rewrite(&mut b, &bad).is_err());
    }

    #[test]
    fn export_stream_layout() {
        let s = export_stream(&[ImportPath {
            path: "/nix/store/p".into(),
            nar: b"NARBYTES".to_vec(),
            references: BTreeSet::from(["/nix/store/r".to_string()]),
            deriver: String::new(),
        }]);
        assert_eq!(&s[..8], &1u64.to_le_bytes());
        assert_eq!(&s[8..16], b"NARBYTES");
        assert_eq!(&s[16..24], &0x4558_494eu64.to_le_bytes());
        assert_eq!(&s[24..32], &12u64.to_le_bytes()); // "/nix/store/p", padded to 16
        assert_eq!(s.len(), 8 + 8 + 8 + (8 + 16) + 8 + (8 + 16) + 8 + 8 + 8);
        assert_eq!(&s[s.len() - 8..], &0u64.to_le_bytes());
    }

    /// Graft-import end to end: build A (it mentions its own path), then
    /// register it as the output of a different, unbuilt derivation B.
    #[test]
    #[ignore = "needs nix and a trusted user"]
    fn graft_import_registers_a_rewritten_output() {
        let expr = |salt: &str| {
            format!(
                r#"with import <nixpkgs> {{}}; runCommandLocal "enewald-graft-probe" {{ salt = "{salt}"; }} "mkdir $out; echo $out > $out/self""#
            )
        };
        let inst = |salt: &str| {
            let o = Command::new("nix-instantiate").args(["--expr", &expr(salt)]).output().unwrap();
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        let salt = format!("{:?}", std::time::SystemTime::now());
        let a = crate::drv::read(&inst("a")).unwrap();
        let b_drv = inst(&salt);
        let b = crate::drv::read(&b_drv).unwrap();
        realise([inst("a").as_str()]).unwrap();
        let (ta, tb) = (&a.outputs["out"], &b.outputs["out"]);
        let map = BTreeMap::from([(basename(ta).to_string(), basename(tb).to_string())]);
        let got = graft_import(&a.outputs, &b.outputs, &b_drv, &map).unwrap();
        assert_eq!(got, vec![tb.clone()]);
        assert_eq!(std::fs::read_to_string(format!("{tb}/self")).unwrap().trim(), tb);
        assert!(valid([tb.as_str()]).unwrap().contains(tb));
    }
}
