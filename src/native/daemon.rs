//! A multi-user native store: `enewald daemon` runs as the store's owner and
//! does the writing for everyone else, over a Unix socket
//! (`<root>/nix/var/enewald/daemon.sock`).
//!
//! An enewald that can't write the store's `nix/store` uses it when the
//! socket exists ([`Client::for_store`]). Requests are one JSON line each,
//! answered with one JSON line (`{"ok": true, "result": ...}` or
//! `{"ok": false, "error": "..."}`):
//! - `realise {drvs, jobs, keep_going}`: substitute or build (the daemon's
//!   sandbox, caches and keys: a client can't bring its own);
//! - `substitute {paths}`, `fetch-tarball {url, name}`;
//! - `add {record, narSize}` followed by the NAR's bytes: only
//!   content-addressed objects (`.drv` and other text, sources, flat fixed
//!   outputs). The daemon recomputes the store path from the bytes, so a
//!   client can't plant contents under a path that names something else;
//! - `add-root {link, path}`, `gc {dryRun}`.

use super::{Record, Store, nar};
use anyhow::{Context, Result, bail};
use serde_json::{Value as Json, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

pub fn socket(store: &Store) -> PathBuf {
    store.root.join("nix/var/enewald/daemon.sock")
}

/// Serve `store` until killed.
pub fn serve(store: Store, jobs: usize) -> Result<()> {
    let sock = socket(&store);
    std::fs::create_dir_all(sock.parent().unwrap())?;
    let _ = std::fs::remove_file(&sock);
    let l = UnixListener::bind(&sock).with_context(|| format!("binding {}", sock.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666))?;
    super::gc::hold_shared(&store);
    eprintln!("enewald daemon: serving {} on {}", store.root.display(), sock.display());
    for conn in l.incoming() {
        let Ok(conn) = conn else { continue };
        let store = store.clone();
        std::thread::spawn(move || {
            let uid = peer_uid(&conn);
            if let Err(e) = handle(&store, conn, jobs, uid) {
                eprintln!("enewald daemon: uid {uid:?}: {e:#}");
            }
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_uid(s: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut _, &mut len) };
    (r == 0).then_some(cred.uid)
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(_: &UnixStream) -> Option<u32> {
    None
}

fn handle(store: &Store, conn: UnixStream, jobs: usize, uid: Option<u32>) -> Result<()> {
    let mut r = BufReader::new(conn.try_clone()?);
    let mut w = conn;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let req: Json = serde_json::from_str(&line).context("request is not JSON")?;
        let op = req["op"].as_str().unwrap_or_default().to_string();
        eprintln!("enewald daemon: uid {} {op}", uid.map_or("?".into(), |u| u.to_string()));
        let res = run(store, &req, &mut r, jobs);
        let reply = match res {
            Ok(v) => json!({ "ok": true, "result": v }),
            Err(e) => json!({ "ok": false, "error": format!("{e:#}") }),
        };
        writeln!(w, "{reply}")?;
    }
}

fn strings(v: &Json) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// GC excludes every other request (they may hold paths not rooted yet).
static BUSY: std::sync::RwLock<()> = std::sync::RwLock::new(());

fn run(store: &Store, req: &Json, r: &mut impl Read, jobs: usize) -> Result<Json> {
    let op = req["op"].as_str().unwrap_or_default();
    let _guard_r;
    let _guard_w;
    if op == "gc" {
        _guard_w = BUSY.write().unwrap_or_else(|e| e.into_inner());
    } else {
        _guard_r = BUSY.read().unwrap_or_else(|e| e.into_inner());
    }
    match op {
        "realise" => {
            let drvs = strings(&req["drvs"]);
            let refs: Vec<&str> = drvs.iter().map(String::as_str).collect();
            let jobs = req["jobs"].as_u64().map(|j| j as usize).unwrap_or(jobs);
            let roots = refs.iter().map(|d| (d.to_string(), Default::default())).collect();
            let sub = super::substitute::Substituter::from_lock();
            super::realise::realise_with(store, &roots, &sub, &super::build::BuildOpts::from_env(), jobs, req["keepGoing"] == json!(true))?;
            let mut outs = Vec::new();
            for d in &refs {
                outs.extend(crate::drv::parse(&std::fs::read_to_string(store.real(d))?)?.outputs.into_values());
            }
            Ok(json!(outs))
        }
        "substitute" => {
            let sub = super::substitute::Substituter::from_lock();
            for p in strings(&req["paths"]) {
                if !store.is_valid(&p) {
                    sub.substitute(store, &p)?;
                }
            }
            Ok(Json::Null)
        }
        "fetch-tarball" => {
            let (Some(url), Some(name)) = (req["url"].as_str(), req["name"].as_str()) else { bail!("fetch-tarball needs url and name") };
            Ok(json!(store.fetch_tarball(url, name)?))
        }
        "add" => {
            let size = req["narSize"].as_u64().context("add without narSize")?;
            let rec = record_from(&req["record"])?;
            let mut nar_bytes = Vec::new();
            r.take(size).read_to_end(&mut nar_bytes)?;
            if nar_bytes.len() as u64 != size {
                bail!("add: truncated NAR");
            }
            add_verified(store, &rec, &nar_bytes)?;
            Ok(Json::Null)
        }
        "add-root" => {
            let (Some(link), Some(path)) = (req["link"].as_str(), req["path"].as_str()) else { bail!("add-root needs link and path") };
            // The client made the link; record it as an indirect root only.
            let link = Path::new(link);
            let t = std::fs::read_link(link).with_context(|| format!("{} is not a symlink", link.display()))?;
            if t != Path::new(path) && t != store.real(path) {
                bail!("{} doesn't point at {path}", link.display());
            }
            store.add_root(link, path)?;
            Ok(Json::Null)
        }
        "gc" => {
            let (dead, freed) = store.gc(req["dryRun"] == json!(true))?;
            Ok(json!({ "deleted": dead, "freed": freed }))
        }
        op => bail!("unknown request {op:?}"),
    }
}

fn record_from(v: &Json) -> Result<Record> {
    let s = |k: &str| v[k].as_str().map(str::to_string);
    Ok(Record {
        path: s("path").context("record without path")?,
        nar_hash: s("narHash").context("record without narHash")?,
        nar_size: v["narSize"].as_u64().context("record without narSize")?,
        references: strings(&v["references"]).into_iter().collect(),
        ca: s("ca"),
        deriver: None,
        sigs: vec![],
    })
}

/// Accept a content-addressed object: its NAR must have the record's hash,
/// and its path must follow from its contents, `ca`, name and references.
pub fn add_verified(store: &Store, rec: &Record, nar_bytes: &[u8]) -> Result<()> {
    use sha2::Digest;
    let nh: [u8; 32] = sha2::Sha256::digest(nar_bytes).into();
    if super::sha256_nix32(&nh) != rec.nar_hash || nar_bytes.len() as u64 != rec.nar_size {
        bail!("{}: NAR doesn't match its record", rec.path);
    }
    if store.is_valid(&rec.path) {
        return Ok(());
    }
    let (_, name) = super::parse_store_path(&rec.path)?;
    let ca = rec.ca.as_deref().with_context(|| format!("{}: not content-addressed; only the daemon builds", rec.path))?;
    let refs: Vec<&str> = rec.references.iter().map(String::as_str).filter(|x| *x != rec.path).collect();
    let self_ref = rec.references.contains(&rec.path);
    let tmp = store.temp_path("add")?;
    nar::restore(std::io::Cursor::new(nar_bytes), &tmp)?;
    let res = (|| -> Result<()> {
        let expect = if let Some(h) = ca.strip_prefix("text:sha256:") {
            if self_ref {
                bail!("text can't refer to itself");
            }
            let got: [u8; 32] = sha2::Sha256::digest(std::fs::read(&tmp).context("text must be a regular file")?).into();
            if crate::lock::nix32_encode(&got) != h {
                bail!("text hash differs");
            }
            let mut ty = "text".to_string();
            for x in &refs {
                ty.push_str(&format!(":{x}"));
            }
            super::make_store_path(&ty, &got, name)
        } else if let Some(h) = ca.strip_prefix("fixed:r:sha256:") {
            if crate::lock::nix32_encode(&nh) != h {
                bail!("recursive hash differs");
            }
            let mut ty = "source".to_string();
            for x in &refs {
                ty.push_str(&format!(":{x}"));
            }
            if self_ref {
                ty.push_str(":self");
            }
            super::make_store_path(&ty, &nh, name)
        } else if let Some(h) = ca.strip_prefix("fixed:sha256:") {
            if !rec.references.is_empty() {
                bail!("a flat fixed output has no references");
            }
            let got: [u8; 32] = sha2::Sha256::digest(std::fs::read(&tmp).context("flat output must be a regular file")?).into();
            if crate::lock::nix32_encode(&got) != h {
                bail!("flat hash differs");
            }
            let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
            let inner: [u8; 32] = sha2::Sha256::digest(format!("fixed:out:sha256:{hex}:").as_bytes()).into();
            super::make_store_path("output:out", &inner, name)
        } else {
            bail!("content address {ca} is not supported");
        };
        if expect != rec.path {
            bail!("contents belong at {expect}, not {}", rec.path);
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = nar::remove_tree(&tmp);
        return Err(e.context(format!("refusing {}", rec.path)));
    }
    store.commit(&tmp, rec)
}

/// A connection to a store's daemon.
pub struct Client {
    conn: UnixStream,
    r: BufReader<UnixStream>,
}

impl Client {
    /// The daemon of `store`, when this process can't write the store itself.
    pub fn for_store(store: &Store) -> Option<Client> {
        if writable(&store.root.join("nix/store")) {
            return None;
        }
        Self::connect(store)
    }

    /// The daemon of `store`, if one answers.
    pub fn connect(store: &Store) -> Option<Client> {
        let conn = UnixStream::connect(socket(store)).ok()?;
        let r = BufReader::new(conn.try_clone().ok()?);
        Some(Client { conn, r })
    }

    pub fn call(&mut self, req: Json, payload: Option<&[u8]>) -> Result<Json> {
        writeln!(self.conn, "{req}")?;
        if let Some(p) = payload {
            self.conn.write_all(p)?;
        }
        let mut line = String::new();
        if self.r.read_line(&mut line)? == 0 {
            bail!("the daemon closed the connection");
        }
        let v: Json = serde_json::from_str(&line)?;
        if v["ok"] != json!(true) {
            bail!("daemon: {}", v["error"].as_str().unwrap_or("failed"));
        }
        Ok(v["result"].clone())
    }

    /// Send what a private store (an evaluation's staging root) has and the
    /// daemon's store lacks, references first.
    pub fn sync_from(&mut self, staging: &Store, main: &Store) -> Result<usize> {
        let mut paths = Vec::new();
        if let Ok(rd) = std::fs::read_dir(staging.root.join("nix/var/enewald/db")) {
            for e in rd.flatten() {
                if let Ok(Some(r)) = std::fs::read(e.path()).map(|b| serde_json::from_slice::<Json>(&b).ok())
                    && let Some(p) = r["path"].as_str()
                    && !main.is_valid(p)
                {
                    paths.push(p.to_string());
                }
            }
        }
        let order = super::cache::topo(staging, &paths)?;
        for p in &order {
            let rec = staging.record(p)?.context("vanished")?;
            let mut bytes = Vec::new();
            nar::dump(&staging.real(p), &mut bytes)?;
            let r = json!({ "path": rec.path, "narHash": rec.nar_hash, "narSize": rec.nar_size, "references": rec.references, "ca": rec.ca });
            self.call(json!({ "op": "add", "record": r, "narSize": bytes.len() }), Some(&bytes))?;
        }
        Ok(order.len())
    }
}

pub fn writable(p: &Path) -> bool {
    let Some(c) = p.to_str().and_then(|s| std::ffi::CString::new(s).ok()) else { return false };
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_accepts_content_addressed_objects_only() {
        let t = std::env::temp_dir().join(format!("enewald-daemon-{}", std::process::id()));
        let _ = nar::remove_tree(&t);
        let staging = Store::new(t.join("staging"));
        let main = Store::new(t.join("main"));
        let d = t.join("src");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("f"), b"source").unwrap();
        let p = staging.add_tree(&d, "src").unwrap();
        let rec = staging.record(&p).unwrap().unwrap();
        let mut bytes = Vec::new();
        nar::dump(&staging.real(&p), &mut bytes).unwrap();
        add_verified(&main, &rec, &bytes).unwrap();
        assert!(main.is_valid(&p));
        // The same bytes under another name are refused.
        let mut fake = rec.clone();
        fake.path = p.replace("-src", "-srd");
        let main2 = Store::new(t.join("main2"));
        assert!(add_verified(&main2, &fake, &bytes).is_err());
        // Tampered bytes are refused.
        let mut bad = bytes.clone();
        let n = bad.len();
        bad[n - 20] ^= 1;
        assert!(add_verified(&main2, &rec, &bad).is_err());
        // No content address: refused.
        let mut ia = rec.clone();
        ia.ca = None;
        assert!(add_verified(&main2, &ia, &bytes).is_err());
        nar::remove_tree(&t).unwrap();
    }

    #[test]
    fn text_paths_are_recomputed() {
        use sha2::Digest;
        let t = std::env::temp_dir().join(format!("enewald-daemon-t-{}", std::process::id()));
        let _ = nar::remove_tree(&t);
        let s = Store::new(t.join("s"));
        let body = b"Derive(...)";
        let h: [u8; 32] = sha2::Sha256::digest(body).into();
        let path = super::super::make_store_path("text", &h, "x.drv");
        let f = t.join("x.drv");
        std::fs::create_dir_all(&t).unwrap();
        std::fs::write(&f, body).unwrap();
        let mut bytes = Vec::new();
        nar::dump(&f, &mut bytes).unwrap();
        let nh: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let rec = Record {
            path: path.clone(),
            nar_hash: super::super::sha256_nix32(&nh),
            nar_size: bytes.len() as u64,
            references: Default::default(),
            ca: Some(format!("text:sha256:{}", crate::lock::nix32_encode(&h))),
            deriver: None,
            sigs: vec![],
        };
        add_verified(&s, &rec, &bytes).unwrap();
        assert_eq!(std::fs::read(s.real(&path)).unwrap(), body);
        nar::remove_tree(&t).unwrap();
    }
}
