//! The private binary cache without Nix: keys, signatures and writing Nix's
//! binary-cache format (`<hash>.narinfo` + `nar/<filehash>.nar[.xz|.zst]`)
//! from the native store. Whatever Nix can substitute from, this writes, and
//! [`super::substitute`] reads it back.

use super::{Record, Store, nar};
use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signer as _, SigningKey};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

/// A Nix secret key file: `name:base64(seed ‖ public)`.
pub fn read_secret(file: &Path) -> Result<(String, SigningKey)> {
    let text = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    parse_secret(text.trim()).with_context(|| format!("{}: not a Nix secret key", file.display()))
}

pub fn parse_secret(text: &str) -> Result<(String, SigningKey)> {
    let (name, b64) = text.split_once(':').context("expected name:base64")?;
    let bytes = crate::lock::base64_decode(b64)?;
    let arr: [u8; 64] = bytes.as_slice().try_into().map_err(|_| anyhow::anyhow!("expected 64 key bytes"))?;
    Ok((name.to_string(), SigningKey::from_keypair_bytes(&arr).map_err(|e| anyhow::anyhow!("{e}"))?))
}

/// `nix key generate-secret --key-name name`: (secret text, public text).
pub fn generate_key(name: &str) -> Result<(String, String)> {
    let mut seed = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut seed)?;
    let k = SigningKey::from_bytes(&seed);
    Ok((format!("{name}:{}", crate::lock::base64(&k.to_keypair_bytes())), public_of(name, &k)))
}

pub fn public_of(name: &str, k: &SigningKey) -> String {
    format!("{name}:{}", crate::lock::base64(k.verifying_key().as_bytes()))
}

/// What a key signs for a path: `1;<path>;<narHash>;<narSize>;<refs,...>`.
pub fn fingerprint(r: &Record) -> String {
    let refs: Vec<&str> = r.references.iter().map(String::as_str).collect();
    format!("1;{};{};{};{}", r.path, r.nar_hash, r.nar_size, refs.join(","))
}

/// Sign a fingerprint: `name:base64(signature)`.
pub fn sign_fingerprint(name: &str, k: &SigningKey, fp: &str) -> String {
    format!("{name}:{}", crate::lock::base64(&k.sign(fp.as_bytes()).to_bytes()))
}

/// Add `name`'s signature to each path's record (replacing an older one by
/// the same key), as `nix store sign` does.
pub fn sign_paths(store: &Store, paths: &[String], name: &str, k: &SigningKey) -> Result<()> {
    for p in paths {
        let mut r = store.record(p)?.with_context(|| format!("{p} is not valid"))?;
        let sig = sign_fingerprint(name, k, &fingerprint(&r));
        r.sigs.retain(|s| !s.starts_with(&format!("{name}:")));
        r.sigs.push(sig);
        store.register(&r)?;
    }
    Ok(())
}

/// Which of `paths` a cache (`file://`, `http(s)://`) has a narinfo for.
pub fn present(url: &str, paths: &[String]) -> Result<BTreeSet<String>> {
    let c = super::substitute::Cache::new(url);
    let mut have = BTreeSet::new();
    for p in paths {
        if c.narinfo(p)?.is_some() {
            have.insert(p.clone());
        }
    }
    Ok(have)
}

/// The directory of a `file://` cache URL and its compression (Nix's default
/// is xz; `?compression=zstd|xz|none`).
pub fn file_cache(url: &str) -> Result<(PathBuf, String)> {
    let rest = url.strip_prefix("file://").with_context(|| format!("{url}: only file:// caches can be written natively"))?;
    let (dir, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut comp = "xz".to_string();
    for kv in query.split('&') {
        if let Some(v) = kv.strip_prefix("compression=") {
            comp = v.to_string();
        }
    }
    if !["xz", "zstd", "none"].contains(&comp.as_str()) {
        bail!("{url}: compression {comp} is not supported (xz, zstd, none)");
    }
    Ok((PathBuf::from(dir), comp))
}

fn write_atomic(f: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = f.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, f).with_context(|| format!("writing {}", f.display()))
}

struct CountingWriter<W> {
    inner: W,
    h: nar::HashingWriter,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(b)?;
        self.h.write_all(&b[..n])?;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `nix copy --to file://dir`: write each path (valid, signed as wanted) as a
/// compressed NAR and a narinfo, references before referrers, skipping what
/// the cache has. The narinfo goes last, so a reader never sees one whose
/// NAR isn't there.
pub fn copy_to(store: &Store, url: &str, paths: &[String]) -> Result<Vec<String>> {
    let (dir, comp) = file_cache(url)?;
    std::fs::create_dir_all(dir.join("nar"))?;
    let info = dir.join("nix-cache-info");
    if !info.exists() {
        write_atomic(&info, b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n")?;
    }
    let mut copied = Vec::new();
    for p in topo(store, paths)? {
        let (h, _) = super::parse_store_path(&p)?;
        let ni = dir.join(format!("{h}.narinfo"));
        if ni.exists() {
            continue;
        }
        let r = store.record(&p)?.with_context(|| format!("{p} is not valid"))?;
        let tmp = dir.join("nar").join(format!(".tmp-{}-{h}", std::process::id()));
        let file = std::fs::File::create(&tmp)?;
        let mut cw = CountingWriter { inner: std::io::BufWriter::new(file), h: nar::HashingWriter::default() };
        let mut nh = nar::HashingWriter::default();
        {
            let mut tee = Tee { a: &mut nh, b: Compressor::new(&comp, &mut cw)? };
            nar::dump(&store.real(&p), &mut tee)?;
            tee.b.finish()?;
        }
        cw.flush()?;
        let file_size = cw.h.size;
        let file_hash = cw.h.finish();
        let (nar_size, nar_hash) = (nh.size, super::sha256_nix32(&nh.finish()));
        if nar_hash != r.nar_hash || nar_size != r.nar_size {
            let _ = std::fs::remove_file(&tmp);
            bail!("{p}: contents ({nar_hash}, {nar_size} bytes) don't match its record ({}, {}): store corrupt?", r.nar_hash, r.nar_size);
        }
        let ext = match comp.as_str() {
            "xz" => ".nar.xz",
            "zstd" => ".nar.zst",
            _ => ".nar",
        };
        let fh = crate::lock::nix32_encode(&file_hash);
        let nar_rel = format!("nar/{fh}{ext}");
        std::fs::rename(&tmp, dir.join(&nar_rel))?;
        let base = |x: &str| x.trim_start_matches("/nix/store/").to_string();
        let mut text = format!(
            "StorePath: {p}\nURL: {nar_rel}\nCompression: {comp}\nFileHash: sha256:{fh}\nFileSize: {file_size}\nNarHash: {}\nNarSize: {}\nReferences: {}\n",
            r.nar_hash,
            r.nar_size,
            r.references.iter().map(|x| base(x)).collect::<Vec<_>>().join(" ")
        );
        if let Some(d) = &r.deriver {
            text.push_str(&format!("Deriver: {}\n", base(d)));
        }
        for s in &r.sigs {
            text.push_str(&format!("Sig: {s}\n"));
        }
        if let Some(ca) = &r.ca {
            text.push_str(&format!("CA: {ca}\n"));
        }
        write_atomic(&ni, text.as_bytes())?;
        copied.push(p);
    }
    Ok(copied)
}

/// `paths` ordered so every path comes after its references (among `paths`).
pub fn topo(store: &Store, paths: &[String]) -> Result<Vec<String>> {
    let set: BTreeSet<&String> = paths.iter().collect();
    let mut out = Vec::new();
    let mut state: std::collections::BTreeMap<String, bool> = Default::default();
    fn visit(store: &Store, p: &str, set: &BTreeSet<&String>, state: &mut std::collections::BTreeMap<String, bool>, out: &mut Vec<String>) -> Result<()> {
        match state.get(p) {
            Some(true) => return Ok(()),
            Some(false) => bail!("reference cycle through {p}"),
            None => {}
        }
        state.insert(p.to_string(), false);
        let r = store.record(p)?.with_context(|| format!("{p} is not valid"))?;
        for x in &r.references {
            if x != p && set.contains(x) {
                visit(store, x, set, state, out)?;
            }
        }
        state.insert(p.to_string(), true);
        out.push(p.to_string());
        Ok(())
    }
    for p in paths {
        visit(store, p, &set, &mut state, &mut out)?;
    }
    Ok(out)
}

struct Tee<'a, A: Write, B: Write> {
    a: &'a mut A,
    b: B,
}

impl<A: Write, B: Write> Write for Tee<'_, A, B> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.a.write_all(buf)?;
        self.b.write_all(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.b.flush()
    }
}

enum Compressor<'a, W: Write> {
    None(&'a mut W),
    Xz(liblzma::write::XzEncoder<&'a mut W>),
    Zstd(zstd::stream::write::Encoder<'static, &'a mut W>),
}

impl<'a, W: Write> Compressor<'a, W> {
    fn new(kind: &str, w: &'a mut W) -> Result<Self> {
        Ok(match kind {
            "xz" => Compressor::Xz(liblzma::write::XzEncoder::new(w, 6)),
            "zstd" => Compressor::Zstd(zstd::stream::write::Encoder::new(w, 3)?),
            _ => Compressor::None(w),
        })
    }
    fn finish(&mut self) -> std::io::Result<()> {
        match self {
            Compressor::None(w) => w.flush(),
            Compressor::Xz(e) => e.try_finish(),
            Compressor::Zstd(e) => e.do_finish(),
        }
    }
}

impl<W: Write> Write for Compressor<'_, W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Compressor::None(w) => w.write(b),
            Compressor::Xz(e) => e.write(b),
            Compressor::Zstd(e) => e.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Compressor::None(w) => w.flush(),
            Compressor::Xz(e) => e.flush(),
            Compressor::Zstd(e) => e.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_verify_like_nixs() {
        let (secret, public) = generate_key("test-1").unwrap();
        let (name, k) = parse_secret(&secret).unwrap();
        assert_eq!(public_of(&name, &k), public);
        let r = Record {
            path: "/nix/store/00000000000000000000000000000000-x".into(),
            nar_hash: "sha256:0".into(),
            nar_size: 8,
            references: ["/nix/store/11111111111111111111111111111111-y".to_string()].into(),
            ca: None,
            deriver: None,
            sigs: vec![],
        };
        let ni = super::super::substitute::NarInfo {
            path: r.path.clone(),
            url: String::new(),
            compression: String::new(),
            nar_hash: r.nar_hash.clone(),
            nar_size: r.nar_size,
            file_size: None,
            references: r.references.clone(),
            deriver: None,
            sigs: vec![sign_fingerprint(&name, &k, &fingerprint(&r))],
            ca: None,
        };
        assert!(ni.signed_by(&[public]));
        assert!(!ni.signed_by(&[public_of("test-1", &SigningKey::from_bytes(&[3; 32]))]));
    }

    #[test]
    fn copy_writes_a_cache_the_substituter_reads() {
        let t = std::env::temp_dir().join(format!("enewald-ncache-{}", std::process::id()));
        let _ = nar::remove_tree(&t);
        let src = t.join("src");
        std::fs::create_dir_all(src.join("d")).unwrap();
        std::fs::write(src.join("d/f"), b"hello cache").unwrap();
        let a = Store::new(t.join("a"));
        let p = a.add_tree(&src, "thing").unwrap();
        let (secret, public) = generate_key("t-1").unwrap();
        let (name, k) = parse_secret(&secret).unwrap();
        sign_paths(&a, std::slice::from_ref(&p), &name, &k).unwrap();
        for comp in ["xz", "zstd", "none"] {
            let url = format!("file://{}?compression={comp}", t.join(format!("cache-{comp}")).display());
            assert_eq!(copy_to(&a, &url, std::slice::from_ref(&p)).unwrap(), vec![p.clone()]);
            assert!(copy_to(&a, &url, std::slice::from_ref(&p)).unwrap().is_empty());
            assert_eq!(present(&url, std::slice::from_ref(&p)).unwrap().len(), 1);
            let b = Store::new(t.join(format!("b-{comp}")));
            let sub = super::super::substitute::Substituter { caches: vec![super::super::substitute::Cache::new(&url)], keys: vec![public.clone()] };
            sub.substitute(&b, &p).unwrap();
            assert_eq!(std::fs::read(b.real(&p).join("d/f")).unwrap(), b"hello cache");
            // Another key's cache is refused.
            let c = Store::new(t.join(format!("c-{comp}")));
            let other = super::super::substitute::Substituter {
                caches: vec![super::super::substitute::Cache::new(&url)],
                keys: vec![public_of("t-1", &SigningKey::from_bytes(&[9; 32]))],
            };
            assert!(other.substitute(&c, &p).is_err());
        }
        nar::remove_tree(&t).unwrap();
    }

    fn nix(args: &[&str]) -> String {
        let out = std::process::Command::new("nix").args(["--extra-experimental-features", "nix-command"]).args(args).output().unwrap();
        assert!(out.status.success(), "nix {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The NAR hash in `nix path-info --json` output, normalized.
    fn nix_nar_hash(json: &str) -> String {
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        let info = match &v {
            serde_json::Value::Array(a) => a[0].clone(),
            serde_json::Value::Object(m) => m.values().next().unwrap().clone(),
            _ => panic!("{json}"),
        };
        super::super::substitute::normalize_hash(info["narHash"].as_str().unwrap()).unwrap()
    }

    /// Nix is the oracle both ways: it verifies (signatures, NAR hashes,
    /// references) and copies from a cache enewald wrote, and enewald
    /// substitutes from a cache Nix wrote and signed.
    #[test]
    #[ignore = "needs nix"]
    fn caches_interoperate_with_nix() {
        // Canonical path: macOS chroot stores refuse /tmp's symlink.
        let t = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("enewald-oracle-{}", std::process::id()));
        let _ = nar::remove_tree(&t);
        let (secret, public) = generate_key("oracle-1").unwrap();
        let (name, k) = parse_secret(&secret).unwrap();
        std::fs::create_dir_all(&t).unwrap();
        let key_file = t.join("key.sec");
        std::fs::write(&key_file, &secret).unwrap();

        // enewald -> Nix: two paths, the top one referring to the other.
        let a = Store::new(t.join("a"));
        let mk = |n: &str, body: &[u8]| {
            let d = t.join("src").join(n);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("f"), body).unwrap();
            a.add_tree(&d, n).unwrap()
        };
        let dep = mk("dep", b"dependency");
        let top = mk("top", b"top");
        let mut r = a.record(&top).unwrap().unwrap();
        r.references.insert(dep.clone());
        r.ca = None;
        a.register(&r).unwrap();
        sign_paths(&a, &[dep.clone(), top.clone()], &name, &k).unwrap();
        let url = format!("file://{}?compression=xz", t.join("c1").display());
        copy_to(&a, &url, &[top.clone(), dep.clone()]).unwrap();
        let c1 = format!("file://{}", t.join("c1").display());
        nix(&["store", "verify", "--store", &c1, "--trusted-public-keys", &public, "--recursive", &top]);
        let info = nix(&["path-info", "--store", &c1, "--json", &top]);
        assert!(info.contains(&dep[11..]), "references: {info}");
        assert_eq!(nix_nar_hash(&info), r.nar_hash);
        let chroot = t.join("nixstore");
        let chroot_s = chroot.display().to_string();
        nix(&["copy", "--from", &c1, "--to", &chroot_s, "--trusted-public-keys", &public, &top]);
        assert_eq!(std::fs::read(chroot.join(&top[1..]).join("f")).unwrap(), b"top");
        // A key Nix doesn't trust: refused.
        let (_, other) = generate_key("other-1").unwrap();
        let st = std::process::Command::new("nix")
            .args(["--extra-experimental-features", "nix-command", "store", "verify", "--store", &c1, "--trusted-public-keys", &other, "--sigs-needed", "1", &top])
            .output()
            .unwrap();
        assert!(!st.status.success(), "nix trusted a signature by another key");

        // Nix -> enewald.
        let d = t.join("nsrc");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("sub/g"), b"written by nix").unwrap();
        let nstore = t.join("nstore").display().to_string();
        let np = nix(&["store", "add", "--store", &nstore, "--name", "from-nix", &d.display().to_string()]).trim().to_string();
        nix(&["store", "sign", "--store", &nstore, "--key-file", &key_file.display().to_string(), &np]);
        let c2 = format!("file://{}?compression=zstd", t.join("c2").display());
        nix(&["copy", "--from", &nstore, "--to", &c2, &np]);
        let b = Store::new(t.join("b"));
        let sub = super::super::substitute::Substituter { caches: vec![super::super::substitute::Cache::new(&c2)], keys: vec![public.clone()] };
        sub.substitute(&b, &np).unwrap();
        assert_eq!(std::fs::read(b.real(&np).join("sub/g")).unwrap(), b"written by nix");
        let want = nix_nar_hash(&nix(&["path-info", "--store", &nstore, "--json", &np]));
        assert_eq!(b.record(&np).unwrap().unwrap().nar_hash, want);
        let _ = std::process::Command::new("chmod").args(["-R", "u+w"]).arg(&t).status();
        let _ = nar::remove_tree(&t);
    }
}
