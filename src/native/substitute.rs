//! Substitution without Nix: fetch a path's closure from binary caches
//! (narinfo + NAR, Nix's HTTP/file cache format), check each narinfo's
//! signature against trusted keys, decompress, check the NAR hash and size,
//! restore into the store and register.

use super::{Record, Store, nar, parse_store_path};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};

pub const NIXOS_CACHE: &str = "https://cache.nixos.org";
pub const NIXOS_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

#[derive(Clone, Debug)]
pub struct NarInfo {
    pub path: String,
    pub url: String,
    pub compression: String,
    pub nar_hash: String,
    pub nar_size: u64,
    /// The compressed NAR's size (FileSize), if the cache says.
    pub file_size: Option<u64>,
    pub references: BTreeSet<String>,
    pub deriver: Option<String>,
    pub sigs: Vec<String>,
    pub ca: Option<String>,
}

impl NarInfo {
    pub fn parse(text: &str) -> Result<NarInfo> {
        let mut f: BTreeMap<&str, &str> = BTreeMap::new();
        let mut sigs = Vec::new();
        for line in text.lines() {
            let Some((k, v)) = line.split_once(": ") else { continue };
            if k == "Sig" {
                sigs.push(v.trim().to_string());
            } else {
                f.insert(k, v.trim());
            }
        }
        let get = |k: &str| f.get(k).copied().with_context(|| format!("narinfo without {k}"));
        let path = get("StorePath")?.to_string();
        parse_store_path(&path)?;
        let full = |b: &str| format!("/nix/store/{b}");
        Ok(NarInfo {
            url: get("URL")?.to_string(),
            compression: f.get("Compression").copied().unwrap_or("bzip2").to_string(),
            nar_hash: get("NarHash")?.to_string(),
            nar_size: get("NarSize")?.parse().context("NarSize")?,
            file_size: f.get("FileSize").and_then(|s| s.parse().ok()),
            references: f.get("References").map(|r| r.split_whitespace().map(full).collect()).unwrap_or_default(),
            deriver: f.get("Deriver").filter(|d| !d.is_empty() && **d != "unknown-deriver").map(|d| full(d)),
            ca: f.get("CA").map(|c| c.to_string()),
            sigs,
            path,
        })
    }

    /// What a cache key signs: `1;<path>;<narHash>;<narSize>;<refs,...>`.
    pub fn fingerprint(&self) -> String {
        let refs: Vec<&str> = self.references.iter().map(String::as_str).collect();
        format!("1;{};{};{};{}", self.path, self.nar_hash, self.nar_size, refs.join(","))
    }

    /// Signed by one of `keys` (`name:base64-public-key`)?
    pub fn signed_by(&self, keys: &[String]) -> bool {
        let fp = self.fingerprint();
        self.sigs.iter().any(|sig| {
            let Some((sname, sb64)) = sig.split_once(':') else { return false };
            keys.iter().any(|k| {
                let Some((kname, kb64)) = k.split_once(':') else { return false };
                kname == sname && verify(kb64, sb64, fp.as_bytes())
            })
        })
    }
}

fn verify(key_b64: &str, sig_b64: &str, msg: &[u8]) -> bool {
    let (Ok(k), Ok(s)) = (crate::lock::base64_decode(key_b64), crate::lock::base64_decode(sig_b64)) else { return false };
    let (Ok(k), Ok(s)) = (<[u8; 32]>::try_from(k.as_slice()), <[u8; 64]>::try_from(s.as_slice())) else { return false };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&k) else { return false };
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&s)).is_ok()
}

/// A binary cache: `https://...`, `http://...` or `file:///dir` (a query
/// string like `?compression=zstd` is a publishing option and ignored).
#[derive(Clone, Debug)]
pub struct Cache {
    pub url: String,
}

impl Cache {
    pub fn new(url: &str) -> Cache {
        let base = url.split('?').next().unwrap_or(url).trim_end_matches('/');
        Cache { url: base.to_string() }
    }

    /// `rel` from the cache, or `None` when it doesn't have it.
    fn open(&self, rel: &str) -> Result<Option<Box<dyn Read + Send>>> {
        if let Some(dir) = self.url.strip_prefix("file://") {
            let p = std::path::Path::new(dir).join(rel);
            return match std::fs::File::open(&p) {
                Ok(f) => Ok(Some(Box::new(f))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
            };
        }
        let url = format!("{}/{rel}", self.url);
        let resp = agent().get(&url).call().with_context(|| format!("GET {url}"))?;
        match resp.status().as_u16() {
            200 => Ok(Some(Box::new(resp.into_body().into_reader()))),
            404 | 403 => Ok(None),
            s => bail!("GET {url}: HTTP {s}"),
        }
    }

    pub fn narinfo(&self, path: &str) -> Result<Option<NarInfo>> {
        let (h, _) = parse_store_path(path)?;
        let Some(mut r) = self.open(&format!("{h}.narinfo"))? else { return Ok(None) };
        let mut text = String::new();
        r.read_to_string(&mut text)?;
        let ni = NarInfo::parse(&text).with_context(|| format!("{}/{h}.narinfo", self.url))?;
        if ni.path != path {
            bail!("{}/{h}.narinfo is for {}", self.url, ni.path);
        }
        Ok(Some(ni))
    }
}

/// Open `url` (http, https or file) for reading; a non-200 answer is an error.
pub fn get(url: &str) -> Result<Box<dyn Read + Send>> {
    if let Some(p) = url.strip_prefix("file://") {
        return Ok(Box::new(std::fs::File::open(p).with_context(|| format!("opening {p}"))?));
    }
    let resp = agent().get(url).call().with_context(|| format!("GET {url}"))?;
    if resp.status().as_u16() != 200 {
        bail!("GET {url}: HTTP {}", resp.status());
    }
    Ok(Box::new(resp.into_body().into_reader()))
}

fn agent() -> &'static ureq::Agent {
    static A: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    A.get_or_init(|| ureq::Agent::config_builder().http_status_as_error(false).user_agent("enewald").build().into())
}

fn decompress<'a>(kind: &str, r: Box<dyn Read + Send + 'a>) -> Result<Box<dyn Read + Send + 'a>> {
    Ok(match kind {
        "none" | "" => r,
        "xz" => Box::new(liblzma::read::XzDecoder::new(r)),
        "zstd" => Box::new(zstd::stream::read::Decoder::new(r)?),
        k => bail!("unsupported NAR compression {k}"),
    })
}

pub struct Substituter {
    pub caches: Vec<Cache>,
    pub keys: Vec<String>,
}

impl Substituter {
    pub fn pinned(lock: Option<&crate::lock::CachePin>) -> Self {
        let mut caches = Vec::new();
        let mut keys = vec![NIXOS_KEY.to_string()];
        if let Some(lock) = lock {
            caches.push(Cache::new(&lock.url));
            keys.extend(lock.public_keys.iter().cloned());
        }
        caches.push(Cache::new(NIXOS_CACHE));
        Self { caches, keys }
    }

    pub fn substitute_independent(&self, store: &Store, path: &str, hash: &str) -> Result<()> {
        let (info, cache) = self.query(path)?.with_context(|| format!("pinned input {path} is unavailable"))?;
        if normalize_hash(&info.nar_hash)? != hash || info.references.iter().any(|reference| reference != path) {
            bail!("{path}: pinned input requires matching bytes and no unpinned references");
        }
        fetch(store, &info, cache)
    }
    /// cache.nixos.org plus the lock's private cache (if any).
    /// `ENEWALD_SUBSTITUTERS="URL..."` (else `/etc/enewald/substituters`)
    /// replaces the lock's cache URL (its keys stay trusted): a machine that can't open the lock's `file://` cache
    /// reaches the same signed paths elsewhere (enewaldOS: the builder's
    /// harmonia through QEMU, `http://10.0.2.2:31180`).
    pub fn from_lock() -> Substituter {
        let mut caches = Vec::new();
        let mut keys = vec![NIXOS_KEY.to_string()];
        let lock = crate::lock::cache();
        // enewaldOS writes image.substituters to /etc/enewald/substituters
        let urls = std::env::var("ENEWALD_SUBSTITUTERS")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .or_else(|| std::fs::read_to_string("/etc/enewald/substituters").ok());
        match urls {
            Some(urls) if !urls.trim().is_empty() => caches.extend(urls.split_whitespace().map(Cache::new)),
            _ => caches.extend(lock.iter().map(|c| Cache::new(&c.url))),
        }
        if let Some(c) = lock {
            keys.extend(c.public_keys.iter().cloned());
        }
        caches.push(Cache::new(NIXOS_CACHE));
        Substituter { caches, keys }
    }

    /// The first trusted narinfo for `path`, and the cache it came from.
    pub fn query(&self, path: &str) -> Result<Option<(NarInfo, &Cache)>> {
        for c in &self.caches {
            match c.narinfo(path) {
                Ok(Some(ni)) if ni.signed_by(&self.keys) => return Ok(Some((ni, c))),
                Ok(Some(_)) => eprintln!("warning: {} has {path} without a trusted signature", c.url),
                Ok(None) => {}
                Err(e) => eprintln!("warning: {}: {e:#}", c.url),
            }
        }
        Ok(None)
    }

    /// Make `path` and its closure valid in `store`, fetching what's missing.
    /// Fails if some path of the closure isn't on any cache.
    /// The paths of `roots`' closures that `store` lacks, with their
    /// narinfos: what substituting them would fetch.
    pub fn missing<'a>(&self, store: &Store, roots: impl IntoIterator<Item = &'a str>) -> Result<BTreeMap<String, (NarInfo, &Cache)>> {
        let mut infos: BTreeMap<String, (NarInfo, &Cache)> = BTreeMap::new();
        let mut todo: Vec<String> = roots.into_iter().map(str::to_string).collect();
        while let Some(p) = todo.pop() {
            if infos.contains_key(&p) || store.is_valid(&p) {
                continue;
            }
            let (ni, c) = self.query(&p)?.with_context(|| format!("{p} is not on any trusted cache"))?;
            todo.extend(ni.references.iter().filter(|r| **r != p).cloned());
            infos.insert(p, (ni, c));
        }
        Ok(infos)
    }

    pub fn substitute(&self, store: &Store, path: &str) -> Result<()> {
        // Plan the missing closure first (narinfos), then fetch dependencies
        // before dependents, so every registration finds its references.
        let infos = self.missing(store, [path])?;
        let mut done: BTreeSet<String> = BTreeSet::new();
        while done.len() < infos.len() {
            let ready: Vec<String> = infos
                .iter()
                .filter(|(p, (ni, _))| {
                    !done.contains(*p) && ni.references.iter().all(|r| r == *p || done.contains(r) || !infos.contains_key(r))
                })
                .map(|(p, _)| p.clone())
                .collect();
            if ready.is_empty() {
                bail!("reference cycle among substitutes of {path}");
            }
            use rayon::prelude::*;
            ready.par_iter().try_for_each(|p| {
                let (ni, c) = &infos[p];
                fetch(store, ni, c).with_context(|| format!("fetching {p} from {}", c.url))?;
                super::progress(&format!("fetched {} {p}", ni.file_size.unwrap_or(ni.nar_size)));
                Ok::<_, anyhow::Error>(())
            })?;
            done.extend(ready);
        }
        Ok(())
    }
}

fn fetch(store: &Store, ni: &NarInfo, cache: &Cache) -> Result<()> {
    let raw = cache.open(&ni.url)?.with_context(|| format!("{} lists {} but has no {}", cache.url, ni.path, ni.url))?;
    let mut hr = nar::HashingReader { inner: decompress(&ni.compression, raw)?, h: Default::default() };
    let (_, name) = parse_store_path(&ni.path)?;
    let tmp = store.temp_path(name)?;
    let res = (|| -> Result<()> {
        let mut br = BufReader::with_capacity(1 << 20, &mut hr);
        nar::restore(&mut br, &tmp)?;
        let mut rest = Vec::new();
        br.read_to_end(&mut rest)?;
        if !rest.is_empty() {
            bail!("trailing data after the NAR");
        }
        Ok(())
    })();
    if let Err(e) = res {
        nar::remove_tree(&tmp)?;
        return Err(e);
    }
    let size = hr.h.size;
    let got = super::sha256_nix32(&hr.h.finish());
    let want = normalize_hash(&ni.nar_hash)?;
    if got != want || size != ni.nar_size {
        nar::remove_tree(&tmp)?;
        bail!("NAR hash mismatch: got {got} ({size} bytes), narinfo says {want} ({} bytes)", ni.nar_size);
    }
    store.commit(
        &tmp,
        &Record {
            path: ni.path.clone(),
            nar_hash: got,
            nar_size: size,
            references: ni.references.clone(),
            ca: ni.ca.clone(),
            deriver: ni.deriver.clone(),
            sigs: ni.sigs.clone(),
        },
    )
}

/// `sha256:<nix32>` (narinfo) or `sha256-<base64>` (SRI) as `sha256:<nix32>`.
pub fn normalize_hash(h: &str) -> Result<String> {
    if let Some(b) = h.strip_prefix("sha256-") {
        let d = crate::lock::base64_decode(b)?;
        return Ok(format!("sha256:{}", crate::lock::nix32_encode(&d)));
    }
    if let Some(x) = h.strip_prefix("sha256:") {
        if x.len() == 64 {
            let d: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&x[2 * i..2 * i + 2], 16)).collect::<Result<_, _>>()?;
            return Ok(format!("sha256:{}", crate::lock::nix32_encode(&d)));
        }
        return Ok(h.to_string());
    }
    bail!("unsupported hash {h}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &str = "StorePath: /nix/store/abcdabcdabcdabcdabcdabcdabcdabcd-hello-2.12
URL: nar/1x.nar.xz
Compression: xz
FileHash: sha256:1x
FileSize: 10
NarHash: sha256:0000000000000000000000000000000000000000000000000000
NarSize: 226552
References: abcdabcdabcdabcdabcdabcdabcdabcd-hello-2.12 bcdabcdabcdabcdabcdabcdabcdabcda-glibc-2.40
Deriver: cdabcdabcdabcdabcdabcdabcdabcdab-hello-2.12.drv
";

    #[test]
    fn narinfo_parses_and_signatures_verify() {
        use ed25519_dalek::Signer;
        let mut ni = NarInfo::parse(HELLO).unwrap();
        assert_eq!(ni.references.len(), 2);
        assert!(ni.references.contains("/nix/store/bcdabcdabcdabcdabcdabcdabcdabcda-glibc-2.40"));
        assert_eq!(ni.deriver.as_deref(), Some("/nix/store/cdabcdabcdabcdabcdabcdabcdabcdab-hello-2.12.drv"));
        assert!(ni.fingerprint().starts_with("1;/nix/store/abcd"));
        assert!(ni.fingerprint().ends_with(";226552;/nix/store/abcdabcdabcdabcdabcdabcdabcdabcd-hello-2.12,/nix/store/bcdabcdabcdabcdabcdabcdabcdabcda-glibc-2.40"));

        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let b64 = |b: &[u8]| crate::lock::base64(b);
        let key = format!("test-1:{}", b64(sk.verifying_key().as_bytes()));
        assert!(!ni.signed_by(std::slice::from_ref(&key)));
        ni.sigs.push(format!("test-1:{}", b64(&sk.sign(ni.fingerprint().as_bytes()).to_bytes())));
        assert!(ni.signed_by(std::slice::from_ref(&key)));
        assert!(!ni.signed_by(&[format!("other-1:{}", b64(sk.verifying_key().as_bytes()))]));
        ni.nar_size += 1;
        assert!(!ni.signed_by(&[key]), "a changed narinfo must not verify");
    }

    #[test]
    fn hashes_normalize() {
        let z = normalize_hash("sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        assert_eq!(z, format!("sha256:{}", "0".repeat(52)));
        assert_eq!(normalize_hash(&format!("sha256:{}", "0".repeat(64))).unwrap(), z);
    }
}
