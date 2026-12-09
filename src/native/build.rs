//! Building a derivation without Nix (self-hosting.md, Phase 4).
//!
//! On Linux the builder uses rootless namespaces. On FreeBSD root creates a
//! jail, using the Linuxulator for Linux derivations. The builder runs as
//! uid 1000 / gid 100 and sees only its read-only input closure, `/build`, a minimal
//! `/dev`, `/proc`, `/etc/{passwd,group,hosts}` and optionally `/bin/sh`.
//! Outputs are written to the chroot's `/nix/store`, then canonicalised
//! (read-only, mtime 1), scanned for references, hashed and moved into the
//! store. The namespace setup runs in a helper process (`enewald __sandbox
//! <spec>`), so the caller can stay multi-threaded. FreeBSD uses a jail.

use super::{Record, Store, nar, parse_store_path, sha256_nix32};
use crate::drv::Drv;
use anyhow::{Context, Result, bail};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub const SANDBOX_UID: u32 = 1000;
pub const SANDBOX_GID: u32 = 100;
const HOME: &str = "/homeless-shelter";

#[derive(Clone, Debug, Default)]
pub struct BuildOpts {
    pub strict: bool,
    /// `NIX_BUILD_CORES`.
    pub cores: usize,
    /// A static shell to provide as `/bin/sh` (Nix's `sandbox-paths`).
    pub sandbox_shell: Option<PathBuf>,
    /// Print the build log as it happens (otherwise only its tail on failure).
    pub verbose: bool,
}

impl BuildOpts {
    pub fn from_env() -> BuildOpts {
        BuildOpts {
            strict: false,
            cores: std::env::var("ENEWALD_BUILD_CORES").ok().and_then(|c| c.parse().ok()).unwrap_or_else(|| {
                std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
            }),
            // Like Nix's `sandbox-paths = /bin/sh=...`: the environment, else
            // the machine's choice (a selfhost image links a static busybox).
            sandbox_shell: std::env::var_os("ENEWALD_SANDBOX_SHELL").map(PathBuf::from).or_else(|| {
                std::fs::canonicalize("/etc/enewald/sandbox-shell").ok()
            }),
            verbose: std::env::var_os("ENEWALD_BUILD_VERBOSE").is_some(),
        }
    }
}

/// Nix's base-32 sha256 of a string (`.attr-<hash>` file names for
/// `passAsFile`).
fn sha256_nix32_of(s: &str) -> String {
    use sha2::Digest;
    let d: [u8; 32] = sha2::Sha256::digest(s.as_bytes()).into();
    crate::lock::nix32_encode(&d)
}

/// `builtins.placeholder name`: `/` + base-32 sha256 of `nix-output:<name>`.
pub fn hash_placeholder(name: &str) -> String {
    format!("/{}", sha256_nix32_of(&format!("nix-output:{name}")))
}

/// Replace every key of `map` in `s` (Nix's `rewriteStrings`).
fn rewrite(s: &str, map: &BTreeMap<String, String>) -> String {
    let mut s = s.to_string();
    for (from, to) in map {
        if s.contains(from.as_str()) {
            s = s.replace(from.as_str(), to);
        }
    }
    s
}

/// Nix's `shellEscape`: single-quoted.
pub(super) fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A JSON value as a shell word, when it is a "simple" one (Nix's
/// `handleSimpleType`).
fn sh_simple(v: &Json) -> Option<String> {
    match v {
        Json::String(s) => Some(shell_escape(s)),
        Json::Number(n) => {
            let f = n.as_f64()?;
            (f.ceil() == f).then(|| (f as i64).to_string())
        }
        Json::Null => Some("''".into()),
        Json::Bool(b) => Some(if *b { "1".into() } else { String::new() }),
        _ => None,
    }
}

/// `.attrs.sh` from the structured attributes (Nix's `writeShell`): simple
/// values as `declare`, lists and attribute sets of simple values as arrays;
/// anything else, and keys that aren't shell names, left out.
pub fn structured_attrs_sh(json: &serde_json::Map<String, Json>) -> String {
    let is_name = |k: &str| {
        let mut c = k.chars();
        c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_') && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
    };
    let mut out = String::new();
    for (k, v) in json {
        if !is_name(k) {
            continue;
        }
        if let Some(s) = sh_simple(v) {
            out.push_str(&format!("declare {k}={s}\n"));
        } else if let Json::Array(a) = v {
            if let Some(words) = a.iter().map(sh_simple).collect::<Option<Vec<_>>>() {
                let body: String = words.iter().map(|w| format!("{w} ")).collect();
                out.push_str(&format!("declare -a {k}=({body})\n"));
            }
        } else if let Json::Object(o) = v
            && let Some(words) = o.iter().map(|(k2, v2)| sh_simple(v2).map(|w| format!("[{}]={w} ", shell_escape(k2)))).collect::<Option<Vec<_>>>() {
                out.push_str(&format!("declare -A {k}=({})\n", words.concat()));
            }
    }
    out
}

/// The builder's environment and arguments, as Nix sets them (`initEnv`):
/// placeholders for the outputs are replaced by their paths everywhere.
/// Nix's `exportReferencesGraph`: the closure of `paths`, sorted.
fn export_closure(store: &Store, paths: &[String]) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    for p in store.closure(paths.iter().map(String::as_str))? {
        out.push(store.record(&p)?.with_context(|| format!("{p} is not valid"))?);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// The registration format (`nix-store --register-validity`, no hashes, no
/// derivers): `path`, an empty line, the reference count, the references.
fn registration(recs: &[Record]) -> String {
    let mut s = String::new();
    for r in recs {
        s.push_str(&format!("{}\n\n{}\n", r.path, r.references.len()));
        for x in &r.references {
            s.push_str(&format!("{x}\n"));
        }
    }
    s
}

/// Store paths named by an `exportReferencesGraph` value (paths inside a
/// store path count as that path).
fn graph_roots(v: &[String]) -> Result<Vec<String>> {
    v.iter()
        .map(|p| {
            let base = p.strip_prefix("/nix/store/").with_context(|| format!("exportReferencesGraph: {p} is not a store path"))?;
            Ok(format!("/nix/store/{}", base.split('/').next().unwrap_or(base)))
        })
        .collect()
}

fn build_env(store: &Store, drv: &Drv, opts: &BuildOpts, build_dir: &Path) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    let rewrites: BTreeMap<String, String> = drv.outputs.iter().map(|(n, p)| (hash_placeholder(n), p.clone())).collect();
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "/path-not-set".into());
    env.insert("HOME".into(), HOME.into());
    env.insert("NIX_STORE".into(), "/nix/store".into());
    env.insert("NIX_BUILD_CORES".into(), opts.cores.max(1).to_string());
    if let Some(j) = drv.env.get("__json") {
        // Structured attributes: no plain environment, the attributes come as
        // files (with `outputs` mapped to the output paths).
        let mut json: serde_json::Map<String, Json> = serde_json::from_str(j).context("parsing __json")?;
        // exportReferencesGraph = { name = [ paths ]; }: each name becomes a
        // top-level attribute holding the closure's path infos.
        if let Some(Json::Object(g)) = json.get("exportReferencesGraph").cloned() {
            for (name, v) in g {
                let paths: Vec<String> = match &v {
                    Json::String(s) => vec![s.clone()],
                    Json::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
                    _ => bail!("{}: exportReferencesGraph.{name} must be a list of paths", drv.name),
                };
                let infos: Vec<Json> = export_closure(store, &graph_roots(&paths)?)?
                    .into_iter()
                    .map(|r| json!({ "path": r.path, "narHash": r.nar_hash, "narSize": r.nar_size, "references": r.references }))
                    .collect();
                json.insert(name, Json::Array(infos));
            }
        }
        json.insert("outputs".into(), Json::Object(drv.outputs.keys().map(|n| (n.clone(), Json::String(hash_placeholder(n)))).collect()));
        let rewritten: serde_json::Map<String, Json> = json
            .iter()
            .map(|(k, v)| (k.clone(), if let Json::String(s) = v { Json::String(rewrite(s, &rewrites)) } else { v.clone() }))
            .collect();
        std::fs::write(build_dir.join(".attrs.sh"), rewrite(&structured_attrs_sh(&rewritten), &rewrites))?;
        std::fs::write(build_dir.join(".attrs.json"), rewrite(&Json::Object(json.clone()).to_string(), &rewrites))?;
        env.insert("NIX_ATTRS_SH_FILE".into(), "/build/.attrs.sh".into());
        env.insert("NIX_ATTRS_JSON_FILE".into(), "/build/.attrs.json".into());
    } else {
        // exportReferencesGraph = "name1 path1 name2 path2 ...": a file per name.
        if let Some(g) = drv.env.get("exportReferencesGraph") {
            let words: Vec<&str> = g.split_whitespace().collect();
            if !words.len().is_multiple_of(2) {
                bail!("{}: exportReferencesGraph must have an even number of words", drv.name);
            }
            for pair in words.chunks(2) {
                let name = pair[0];
                if name.is_empty() || name.contains('/') || name.starts_with('.') {
                    bail!("{}: exportReferencesGraph: bad file name {name:?}", drv.name);
                }
                let recs = export_closure(store, &graph_roots(&[pair[1].to_string()])?)?;
                std::fs::write(build_dir.join(name), registration(&recs))?;
            }
        }
        let pass_as_file: BTreeSet<&str> = drv.env.get("passAsFile").map(|s| s.split_whitespace().collect()).unwrap_or_default();
        for (k, v) in &drv.env {
            if pass_as_file.contains(k.as_str()) {
                let f = format!(".attr-{}", sha256_nix32_of(k));
                std::fs::write(build_dir.join(&f), rewrite(v, &rewrites))?;
                env.insert(format!("{k}Path"), format!("/build/{f}"));
            } else {
                env.insert(k.clone(), v.clone());
            }
        }
    }
    for v in ["NIX_BUILD_TOP", "TMPDIR", "TEMPDIR", "TMP", "TEMP", "PWD"] {
        env.insert(v.into(), "/build".into());
    }
    if drv.fixed_output {
        env.insert("NIX_OUTPUT_CHECKED".into(), "1".into());
        // Nix passes these through for fetchers (proxies, certificates).
        let impure: Vec<String> = match drv.env.get("__json") {
            Some(j) => serde_json::from_str::<Json>(j)?["impureEnvVars"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default(),
            None => drv.env.get("impureEnvVars").map(|s| s.split_whitespace().map(str::to_string).collect()).unwrap_or_default(),
        };
        for k in impure {
            if let Ok(v) = std::env::var(&k) {
                env.insert(k, v);
            }
        }
    }
    env.insert("NIX_LOG_FD".into(), "2".into());
    env.insert("TERM".into(), "xterm-256color".into());
    let env = env.into_iter().map(|(k, v)| (k, rewrite(&v, &rewrites))).collect();
    let args = drv.args.iter().map(|a| rewrite(a, &rewrites)).collect();
    Ok((env, args))
}

/// Finds store path hash parts in a byte stream (a NAR), across write
/// boundaries: Nix's reference scanner.
pub struct RefScanner {
    hashes: HashSet<[u8; 32]>,
    found: HashSet<[u8; 32]>,
    /// The base-32 run at the end of the last chunk (at most 31 bytes).
    tail: Vec<u8>,
}

fn is_nix32(c: u8) -> bool {
    matches!(c, b'0'..=b'9' | b'a'..=b'd' | b'f'..=b'n' | b'p'..=b's' | b'v'..=b'z')
}

impl RefScanner {
    pub fn new<'a>(candidates: impl IntoIterator<Item = &'a str>) -> RefScanner {
        let hashes = candidates
            .into_iter()
            .filter_map(|p| parse_store_path(p).ok())
            .filter_map(|(h, _)| <[u8; 32]>::try_from(h.as_bytes()).ok())
            .collect();
        RefScanner { hashes, found: HashSet::new(), tail: Vec::new() }
    }

    fn scan(&mut self, buf: &[u8]) {
        let mut window = std::mem::take(&mut self.tail);
        for &c in buf {
            if is_nix32(c) {
                window.push(c);
                if window.len() >= 32 {
                    let w: [u8; 32] = window[window.len() - 32..].try_into().unwrap();
                    if self.hashes.contains(&w) {
                        self.found.insert(w);
                    }
                    if window.len() > 64 {
                        window.drain(..window.len() - 31);
                    }
                }
            } else {
                window.clear();
            }
        }
        let keep = window.len().min(31);
        self.tail = window[window.len() - keep..].to_vec();
    }

    pub fn found(&self) -> &HashSet<[u8; 32]> {
        &self.found
    }
}

/// NAR hash, size and references of a tree, in one pass.
struct Scan<'a> {
    refs: &'a mut RefScanner,
    hash: nar::HashingWriter,
}

impl Write for Scan<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.refs.scan(buf);
        self.hash.write_all(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Nix's canonical form for store contents: no write bits, no setuid/setgid,
/// mtime 1.
fn canonicalise(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(p)?;
    if meta.is_dir() {
        for e in std::fs::read_dir(p)? {
            canonicalise(&e?.path())?;
        }
    }
    #[cfg(target_os = "freebsd")]
    if unsafe { libc::geteuid() } == 0 {
        super::jail::chown(p, 0, 0)?;
    }
    if !meta.file_type().is_symlink() {
        let exec = meta.permissions().mode() & 0o100 != 0 || meta.is_dir();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(if exec { 0o555 } else { 0o444 }))?;
    }
    set_mtime_one(p)
}

#[cfg(unix)]
fn set_mtime_one(p: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())?;
    let t = [libc::timespec { tv_sec: 1, tv_nsec: 0 }, libc::timespec { tv_sec: 1, tv_nsec: 0 }];
    if unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), t.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("setting the mtime of {}", p.display()));
    }
    Ok(())
}

/// Build `drv_path` (whose inputs are all valid) and register its outputs.
pub fn build(store: &Store, drv_path: &str, drv: &Drv, opts: &BuildOpts) -> Result<()> {
    run(store, drv_path, drv, opts, true).map(|_| ())
}

/// Build `drv` again without registering anything (its outputs may be
/// valid already): the records the rebuild would have, for a
/// reproducibility check (Nix's `--check`).
pub fn rebuild_records(store: &Store, drv_path: &str, drv: &Drv, opts: &BuildOpts) -> Result<Vec<Record>> {
    run(store, drv_path, drv, opts, false)
}

/// Why this machine can't build `drv`, if it can't.
pub fn cannot_build(drv: &Drv) -> Option<String> {
    if drv.builder.starts_with("builtin:") {
        return None;
    }
    let here = crate::lua::host_system();
    #[cfg(target_os = "freebsd")]
    return freebsd_refusal(&drv.system, &here, || unsafe { libc::geteuid() == 0 }, super::jail::linux_available);
    #[cfg(not(target_os = "freebsd"))]
    if cfg!(target_os = "linux") {
        (drv.system != here).then(|| format!("it builds on {}, this machine is {here}", drv.system))
    } else {
        Some(format!("native builds need Linux or FreeBSD (this machine is {here})"))
    }
}

#[cfg(any(test, target_os = "freebsd"))]
fn freebsd_refusal(system: &str, here: &str, root: impl FnOnce() -> bool, linux_available: impl FnOnce() -> bool) -> Option<String> {
    let linux = here.strip_suffix("-freebsd").is_some_and(|cpu| system == format!("{cpu}-linux"));
    if system != here && !linux {
        return Some(format!("it builds on {system}, this machine is {here}"));
    }
    if linux && !linux_available() {
        return Some("needs the Linuxulator (start the `linux` service; the machine's config needs `image.linux`)".into());
    }
    (!root()).then(|| "builds in a jail: run as root".into())
}

fn run(store: &Store, drv_path: &str, drv: &Drv, opts: &BuildOpts, commit: bool) -> Result<Vec<Record>> {
    if opts.strict {
        strict_builder(drv).with_context(|| format!("{drv_path}: strict build policy"))?;
    }
    if drv.builder.starts_with("builtin:") && !(opts.strict && super::tree::is_tree(&drv.builder)) {
        return builtin(store, drv_path, drv, commit);
    }
    if let Some(reason) = cannot_build(drv) {
        bail!("{drv_path}: {reason}");
    }
    // The input closure: sources plus the requested outputs of input derivations.
    let mut inputs: BTreeSet<String> = drv.input_srcs.clone();
    for (d, outs) in &drv.input_drvs {
        let id = crate::drv::parse(&std::fs::read_to_string(store.real(d)).with_context(|| format!("reading {d}"))?)?;
        for o in outs {
            inputs.insert(id.outputs.get(o).with_context(|| format!("{d} has no output {o}"))?.clone());
        }
    }
    let closure = store.closure(inputs.iter().map(String::as_str))?;

    let (dh, dname) = parse_store_path(drv_path)?;
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let work = store.root.join("nix/var/enewald/builds").join(format!("{dh}-{}-{seq}-{}", std::process::id(), dname));
    #[cfg(target_os = "freebsd")]
    let work = {
        use std::os::unix::fs::DirBuilderExt;
        let parent = work.parent().unwrap();
        std::fs::create_dir_all(parent)?;
        let work = parent.canonicalize()?.join(work.file_name().unwrap());
        std::fs::DirBuilder::new().mode(0o700).create(&work)?;
        work
    };
    #[cfg(not(target_os = "freebsd"))]
    nar::remove_tree(&work)?;
    let chroot = work.join("root");
    let build_dir = chroot.join("build");
    std::fs::create_dir_all(&build_dir)?;
    std::fs::create_dir_all(chroot.join("nix/store"))?;
    std::fs::create_dir_all(chroot.join("etc"))?;
    std::fs::write(
        chroot.join("etc/passwd"),
        format!(
            "root:x:0:0:Nix build user:{HOME}:/noshell\nnixbld:x:{SANDBOX_UID}:{SANDBOX_GID}:Nix build user:{HOME}:/noshell\nnobody:x:65534:65534:Nobody:/:/noshell\n"
        ),
    )?;
    std::fs::write(chroot.join("etc/group"), format!("root:x:0:\nnixbld:!:{SANDBOX_GID}:\nnogroup:x:65534:\n"))?;
    let network = drv.fixed_output;
    if network {
        for f in ["resolv.conf", "services", "hosts"] {
            if let Ok(b) = std::fs::read(Path::new("/etc").join(f)) {
                std::fs::write(chroot.join("etc").join(f), b)?;
            }
        }
    } else {
        std::fs::write(chroot.join("etc/hosts"), "127.0.0.1 localhost\n::1 localhost\n")?;
    }
    let (env, args) = build_env(store, drv, opts, &build_dir)?;
    let spec = json!({
        "chroot": chroot,
        "inputs": closure.iter().map(|p| json!([p, store.real(p)])).collect::<Vec<_>>(),
        "network": network,
        "system": drv.system,
        "strict": opts.strict,
        "builder": drv.builder,
        "args": args,
        "env": env,
        "shell": if opts.strict { None } else { opts.sandbox_shell.as_ref() },
        "tree": (opts.strict && super::tree::is_tree(&drv.builder)).then(|| json!({ "spec": drv.env.get("spec"), "out": drv.outputs.get("out") })),
    });
    let spec_file = work.join("spec.json");
    std::fs::write(&spec_file, spec.to_string())?;

    let log_dir = store.root.join("nix/var/log/enewald");
    std::fs::create_dir_all(&log_dir)?;
    let log = log_dir.join(format!("{dh}-{dname}.log"));
    let status = (|| -> Result<_> {
        let mut cmd = std::process::Command::new(std::env::current_exe()?);
        cmd.arg("__sandbox").arg(&spec_file);
        if opts.strict {
            cmd.env_clear().stdin(Stdio::null());
        }
        if opts.verbose {
            Ok(cmd.status()?)
        } else {
            let f = std::fs::File::create(&log)?;
            Ok(cmd.stdout(f.try_clone()?).stderr(f).status()?)
        }
    })();
    #[cfg(target_os = "freebsd")]
    super::jail::cleanup(&chroot, &work)?;
    let status = status.inspect_err(|_| {
        let _ = nar::remove_tree(&work);
    })?;
    if !status.success() {
        let tail = std::fs::read_to_string(&log).unwrap_or_default();
        let lines: Vec<&str> = tail.lines().collect();
        let tail = lines[lines.len().saturating_sub(25)..].join("\n");
        let _ = nar::remove_tree(&work);
        bail!("builder for {drv_path} failed ({status}); last lines of {}:\n{tail}", log.display());
    }

    let res = register_outputs(store, drv_path, drv, &chroot, &closure, commit);
    nar::remove_tree(&work)?;
    res
}

pub fn strict_builder(drv: &Drv) -> Result<()> {
    if drv.outputs.is_empty() || drv.outputs.values().any(|out| parse_store_path(out).is_err()) {
        bail!("strict builds require known store output paths");
    }
    if drv.fixed_output && (drv.outputs.len() != 1 || drv.output_hash.as_ref().is_none_or(|(algo, hash)| {
        !matches!(algo.as_str(), "sha256" | "r:sha256") || hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit())
    })) {
        bail!("strict builds require a single verifiable SHA-256 fixed output");
    }
    if drv.builder == "builtin:fetchurl" {
        if !drv.fixed_output || !drv.input_drvs.is_empty() || !drv.input_srcs.is_empty() {
            bail!("the strict fetcher requires a fixed hash and no build inputs");
        }
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        bail!("strict build isolation requires the local Linux namespace executor");
    }
    if super::tree::is_tree(&drv.builder) && !drv.fixed_output {
        return Ok(());
    }
    if !drv.builder.starts_with("/nix/store/") {
        bail!("unsupported strict builder {}", drv.builder);
    }
    if let Some(reason) = cannot_build(drv) {
        bail!("{reason}");
    }
    Ok(())
}

fn register_outputs(store: &Store, drv_path: &str, drv: &Drv, chroot: &Path, closure: &BTreeSet<String>, commit: bool) -> Result<Vec<Record>> {
    let outs: Vec<&String> = drv.outputs.values().collect();
    let mut candidates: Vec<&str> = closure.iter().map(String::as_str).collect();
    candidates.extend(outs.iter().map(|s| s.as_str()));
    let by_hash: BTreeMap<[u8; 32], &str> =
        candidates.iter().filter_map(|p| parse_store_path(p).ok().map(|(h, _)| (h.as_bytes().try_into().unwrap(), *p))).collect();
    let mut recs: BTreeMap<String, (PathBuf, Record)> = BTreeMap::new();
    for out in &outs {
        let built = chroot.join(out.trim_start_matches('/'));
        if std::fs::symlink_metadata(&built).is_err() {
            bail!("builder for {drv_path} didn't produce {out}");
        }
        canonicalise(&built)?;
        let mut refs = RefScanner::new(candidates.iter().copied());
        let mut scan = Scan { refs: &mut refs, hash: Default::default() };
        nar::dump(&built, &mut scan)?;
        let size = scan.hash.size;
        let nar_sha: [u8; 32] = std::mem::take(&mut scan.hash).finish();
        drop(scan);
        let references: BTreeSet<String> = refs.found().iter().map(|h| by_hash[h].to_string()).collect();
        let mut ca = None;
        if let Some((algo, hex)) = &drv.output_hash {
            let (recursive, algo) = match algo.strip_prefix("r:") {
                Some(a) => (true, a),
                None => (false, algo.as_str()),
            };
            if algo != "sha256" {
                bail!("{drv_path}: fixed-output hash algorithm {algo} not supported yet");
            }
            let got: [u8; 32] = if recursive {
                nar_sha
            } else {
                use sha2::Digest;
                sha2::Sha256::digest(std::fs::read(&built).with_context(|| format!("{out} must be a regular file"))?).into()
            };
            let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
            if &got_hex != hex {
                bail!("hash mismatch in fixed-output derivation {drv_path}:\n  specified: sha256:{hex}\n  got:       sha256:{got_hex}");
            }
            if !references.is_empty() {
                bail!("fixed-output derivation {drv_path} refers to store paths: {references:?}");
            }
            ca = Some(format!("fixed:{}sha256:{}", if recursive { "r:" } else { "" }, crate::lock::nix32_encode(&got)));
        }
        recs.insert(
            out.to_string(),
            (
                built,
                Record {
                    path: out.to_string(),
                    nar_hash: sha256_nix32(&nar_sha),
                    nar_size: size,
                    references,
                    ca,
                    deriver: Some(drv_path.to_string()),
                    sigs: vec![],
                },
            ),
        );
    }
    if !commit {
        return Ok(recs.into_values().map(|(_, r)| r).collect());
    }
    let all: Vec<Record> = recs.values().map(|(_, r)| r.clone()).collect();
    // Register outputs in an order where each one's references are valid.
    while !recs.is_empty() {
        let ready: Vec<String> = recs
            .iter()
            .filter(|(p, (_, r))| r.references.iter().all(|x| x == *p || !recs.contains_key(x)))
            .map(|(p, _)| p.clone())
            .collect();
        if ready.is_empty() {
            bail!("{drv_path}: its outputs refer to each other in a cycle");
        }
        for p in ready {
            let (built, rec) = recs.remove(&p).unwrap();
            store.commit(&built, &rec)?;
        }
    }
    Ok(all)
}

/// `builtin:fetchurl`: download `url` (no sandbox; the result is checked
/// against the fixed output hash).
fn builtin(store: &Store, drv_path: &str, drv: &Drv, commit: bool) -> Result<Vec<Record>> {
    let vm_build: Option<fn(&Store, &Drv, &Path) -> Result<BTreeSet<String>>> = match drv.builder.as_str() {
        super::autotools::BUILDER => Some(super::autotools::build),
        super::freebsd::BUILDER => Some(super::freebsd::build),
        super::freebsd_cross::BUILDER => Some(super::freebsd_cross::build),
        _ => None,
    };
    if let Some(build) = vm_build {
        let work = store.temp_path("build-vm")?;
        let result = build(store, drv, &work)
            .and_then(|closure| register_outputs(store, drv_path, drv, &work, &closure, commit));
        let cleanup = nar::remove_tree(&work);
        let records = result?;
        cleanup?;
        return Ok(records);
    }
    if super::tree::is_tree(&drv.builder) {
        return tree(store, drv_path, drv, commit);
    }
    if drv.builder != "builtin:fetchurl" {
        bail!("{drv_path}: builder {} is not supported", drv.builder);
    }
    let out = drv.outputs.get("out").context("builtin:fetchurl without an `out` output")?;
    let url = drv.env.get("url").context("builtin:fetchurl without a url")?;
    let (_, name) = parse_store_path(out)?;
    let tmp = store.temp_path(name)?;
    let resp = super::substitute::get(url)?;
    let unpack = drv.env.get("unpack").is_some_and(|v| v == "1");
    if unpack {
        // A (compressed) NAR, e.g. the bootstrap tools.
        let r = if url.ends_with(".xz") {
            Box::new(liblzma::read::XzDecoder::new(resp)) as Box<dyn std::io::Read>
        } else {
            resp
        };
        nar::restore(std::io::BufReader::new(r), &tmp)?;
    } else {
        let mut f = std::fs::File::create(&tmp)?;
        std::io::copy(&mut { resp }, &mut f)?;
        if drv.env.get("executable").is_some_and(|v| v == "1") {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    // Reuse the output checks (canonical form, hash, no references).
    let staged = tmp.with_file_name(format!("{}-staged", tmp.file_name().unwrap().to_string_lossy()));
    let fake_root = staged.join(out.trim_start_matches('/'));
    std::fs::create_dir_all(fake_root.parent().unwrap())?;
    std::fs::rename(&tmp, &fake_root)?;
    let res = register_outputs(store, drv_path, drv, &staged, &BTreeSet::new(), commit);
    nar::remove_tree(&staged)?;
    res
}

/// `builtin:enewald-tree-v1` (see `tree.rs`): written here, from the inputs
/// in the store.
fn tree(store: &Store, drv_path: &str, drv: &Drv, commit: bool) -> Result<Vec<Record>> {
    let out = drv.outputs.get("out").context("a tree derivation without an `out` output")?;
    let spec = drv.env.get("spec").context("a tree derivation without a spec")?;
    let mut inputs: BTreeSet<String> = drv.input_srcs.clone();
    for (d, outs) in &drv.input_drvs {
        let id = crate::drv::parse(&std::fs::read_to_string(store.real(d)).with_context(|| format!("reading {d}"))?)?;
        for o in outs {
            inputs.insert(id.outputs.get(o).with_context(|| format!("{d} has no output {o}"))?.clone());
        }
    }
    let closure = store.closure(inputs.iter().map(String::as_str))?;
    let (_, name) = parse_store_path(out)?;
    let staged = store.temp_path(name)?;
    let dest = staged.join(out.trim_start_matches('/'));
    let res = super::tree::build(spec, out, &dest, &|p| store.real(p))
        .with_context(|| format!("building {drv_path}"))
        .and_then(|()| register_outputs(store, drv_path, drv, &staged, &closure, commit));
    nar::remove_tree(&staged)?;
    res
}

/// A tree's NAR and references (among `candidates` and itself), for
/// importing it into another store.
pub fn nar_with_refs<'a>(tree: &Path, out: &str, candidates: impl IntoIterator<Item = &'a str>) -> Result<(Vec<u8>, BTreeSet<String>)> {
    canonicalise(tree)?;
    let mut all: Vec<&str> = candidates.into_iter().collect();
    all.push(out);
    let by_hash: BTreeMap<[u8; 32], &str> =
        all.iter().filter_map(|p| parse_store_path(p).ok().map(|(h, _)| (h.as_bytes().try_into().unwrap(), *p))).collect();
    let mut refs = RefScanner::new(all.iter().copied());
    let mut nar = Vec::new();
    nar::dump(tree, &mut nar)?;
    refs.scan(&nar);
    let found = refs.found().iter().map(|h| by_hash[h].to_string()).collect();
    Ok((nar, found))
}

/// Every input path of the sandbox, bind-mounted from where it really is.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn sandbox_main(spec_file: &Path) -> ! {
    #[cfg(target_os = "freebsd")]
    use super::jail::sandbox;
    match sandbox(spec_file) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("enewald sandbox: {e:#}");
            std::process::exit(101);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub fn sandbox_main(_: &Path) -> ! {
    eprintln!("enewald sandbox: requires Linux or FreeBSD");
    std::process::exit(101);
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn cstr(s: impl AsRef<std::ffi::OsStr>) -> std::ffi::CString {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(s.as_ref().as_bytes()).expect("NUL in a path or argument")
}

#[cfg(target_os = "linux")]
fn check(r: libc::c_int, what: impl FnOnce() -> String) -> Result<()> {
    if r != 0 {
        return Err(std::io::Error::last_os_error()).with_context(what);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount(src: Option<&Path>, dst: &Path, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Result<()> {
    let src_c = src.map(cstr);
    let dst_c = cstr(dst);
    let fs_c = fstype.map(cstr);
    let data_c = data.map(cstr);
    let r = unsafe {
        libc::mount(
            src_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            dst_c.as_ptr(),
            fs_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            flags,
            data_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr() as *const libc::c_void),
        )
    };
    check(r, || format!("mount {src:?} on {} ({fstype:?})", dst.display()))
}

/// Bind `src` on `dst` (created as a file or directory to match), read-only.
#[cfg(target_os = "linux")]
fn bind_ro(src: &Path, dst: &Path) -> Result<()> {
    let meta = std::fs::metadata(src).with_context(|| format!("{}", src.display()))?;
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
    } else {
        std::fs::create_dir_all(dst.parent().unwrap())?;
        std::fs::File::create(dst)?;
    }
    mount(Some(src), dst, None, libc::MS_BIND | libc::MS_REC, None)?;
    // A remount inside a user namespace must keep the flags the original
    // mount locked (nosuid, nodev, noexec, atime).
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    check(unsafe { libc::statvfs(cstr(src).as_ptr(), &mut st) }, || format!("statvfs {}", src.display()))?;
    let mut flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_REC;
    for (st_flag, ms) in [
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        // ST_RELATIME (Linux's value; musl's libc crate lacks the name)
        (4096, libc::MS_RELATIME),
    ] {
        if st.f_flag & st_flag != 0 {
            flags |= ms;
        }
    }
    mount(None, dst, None, flags, None)
}

#[cfg(target_os = "linux")]
fn sandbox(spec_file: &Path) -> Result<i32> {
    let spec: Json = serde_json::from_slice(&std::fs::read(spec_file)?)?;
    let network = spec["network"].as_bool().unwrap_or(false);
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
    if !network {
        flags |= libc::CLONE_NEWNET;
    }
    check(unsafe { libc::unshare(flags) }, || "unshare (are unprivileged user namespaces enabled?)".into())?;
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("{SANDBOX_UID} {uid} 1"))?;
    std::fs::write("/proc/self/gid_map", format!("{SANDBOX_GID} {gid} 1"))?;
    // The pid namespace applies to children: the builder is its pid 1.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }
    if pid == 0 {
        if let Err(e) = child(&spec, network) {
            eprintln!("enewald sandbox: {e:#}");
            unsafe { libc::_exit(101) };
        }
        unreachable!();
    }
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    Ok(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) })
}

#[cfg(target_os = "linux")]
fn child(spec: &Json, network: bool) -> Result<()> {
    let root = PathBuf::from(spec["chroot"].as_str().context("spec: chroot")?);
    mount(None, Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    // The chroot must be a mount point of its own for the bind mounts below.
    mount(Some(&root), &root, None, libc::MS_BIND | libc::MS_REC, None)?;
    for pair in spec["inputs"].as_array().context("spec: inputs")? {
        let (store_path, real) = (pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
        bind_ro(Path::new(real), &root.join(store_path.trim_start_matches('/')))?;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(root.join("nix/store"), std::fs::Permissions::from_mode(0o1775))?;
    if let Some(sh) = spec["shell"].as_str() {
        bind_ro(Path::new(sh), &root.join("bin/sh"))?;
    }
    // /dev: the usual devices, shm, a private devpts.
    let dev = root.join("dev");
    std::fs::create_dir_all(&dev)?;
    for d in ["null", "zero", "full", "random", "urandom", "tty"] {
        let dst = dev.join(d);
        std::fs::File::create(&dst)?;
        mount(Some(&Path::new("/dev").join(d)), &dst, None, libc::MS_BIND, None)?;
    }
    std::fs::create_dir_all(dev.join("shm"))?;
    mount(None, &dev.join("shm"), Some("tmpfs"), 0, Some("size=50%"))?;
    std::fs::create_dir_all(dev.join("pts"))?;
    if mount(None, &dev.join("pts"), Some("devpts"), 0, Some("newinstance,mode=0620")).is_ok() {
        std::os::unix::fs::symlink("pts/ptmx", dev.join("ptmx"))?;
    }
    for (l, t) in [("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")] {
        std::os::unix::fs::symlink(t, dev.join(l))?;
    }
    std::fs::create_dir_all(root.join("proc"))?;
    mount(None, &root.join("proc"), Some("proc"), 0, None)?;
    let host = cstr("localhost");
    unsafe {
        libc::sethostname(host.as_ptr(), 9);
        let dom = cstr("(none)");
        libc::setdomainname(dom.as_ptr(), 6);
    }
    if !network {
        loopback_up()?;
    }
    check(unsafe { libc::chroot(cstr(&root).as_ptr()) }, || "chroot".into())?;
    check(unsafe { libc::chdir(cstr("/build").as_ptr()) }, || "chdir /build".into())?;

    if spec["strict"].as_bool() == Some(true) {
        drop_privileges()?;
    }

    if let Some(tree) = spec["tree"].as_object() {
        let out = tree["out"].as_str().context("missing tree output")?;
        let spec = tree["spec"].as_str().context("missing tree spec")?;
        super::tree::build(spec, out, Path::new(out), &|p| Path::new(p).to_path_buf())?;
        unsafe { libc::_exit(0) };
    }

    exec_builder(&spec).map(|_| ())
}

#[cfg(target_os = "linux")]
fn drop_privileges() -> Result<()> {
    #[repr(C)]
    struct Header { version: u32, pid: i32 }
    #[repr(C)]
    struct Capabilities { effective: u32, permitted: u32, inheritable: u32 }
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }, || "setting no_new_privs".into())?;
    let header = Header { version: 0x2008_0522, pid: 0 };
    let caps = [const { Capabilities { effective: 0, permitted: 0, inheritable: 0 } }; 2];
    check(unsafe { libc::syscall(libc::SYS_capset, &header, caps.as_ptr()) } as libc::c_int, || "dropping sandbox capabilities".into())?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(super) fn exec_builder(spec: &Json) -> Result<i32> {
    let builder = cstr(spec["builder"].as_str().context("spec: builder")?);
    let mut argv = vec![builder.clone()];
    for a in spec["args"].as_array().context("spec: args")? {
        argv.push(cstr(a.as_str().unwrap_or_default()));
    }
    let envp: Vec<std::ffi::CString> = spec["env"]
        .as_object()
        .context("spec: env")?
        .iter()
        .map(|(k, v)| cstr(format!("{k}={}", v.as_str().unwrap_or_default())))
        .collect();
    let mut argv_p: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let mut envp_p: Vec<*const libc::c_char> = envp.iter().map(|c| c.as_ptr()).collect();
    envp_p.push(std::ptr::null());
    unsafe { libc::execve(builder.as_ptr(), argv_p.as_ptr(), envp_p.as_ptr()) };
    bail!("executing {}: {}", spec["builder"], std::io::Error::last_os_error())
}

/// Bring up `lo` in the new network namespace (tests use localhost).
#[cfg(target_os = "linux")]
fn loopback_up() -> Result<()> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            bail!("socket: {}", std::io::Error::last_os_error());
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (i, b) in b"lo".iter().enumerate() {
            ifr.ifr_name[i] = *b as libc::c_char;
        }
        ifr.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_LOOPBACK | libc::IFF_RUNNING) as libc::c_short;
        let r = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr);
        libc::close(fd);
        if r != 0 {
            bail!("bringing up lo: {}", std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freebsd_build_requirements() {
        let here = "aarch64-freebsd";
        let linux = "aarch64-linux";
        assert_eq!(freebsd_refusal(here, here, || true, || unreachable!()), None);
        assert_eq!(freebsd_refusal(linux, here, || true, || true), None);
        assert!(freebsd_refusal(linux, here, || unreachable!(), || false).unwrap().contains("needs the Linuxulator"));
        assert_eq!(freebsd_refusal(linux, here, || false, || true).as_deref(), Some("builds in a jail: run as root"));
        assert_eq!(freebsd_refusal(here, here, || false, || unreachable!()).as_deref(), Some("builds in a jail: run as root"));
        assert_eq!(
            freebsd_refusal("x86_64-linux", here, || unreachable!(), || unreachable!()).as_deref(),
            Some("it builds on x86_64-linux, this machine is aarch64-freebsd")
        );
    }

    #[test]
    fn scanner_finds_hashes_across_chunks() {
        let a = "/nix/store/0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c-a";
        let b = "/nix/store/1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d-b";
        let mut s = RefScanner::new([a, b]);
        let text = b"xx/nix/store/0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c-a/bin yy";
        for chunk in text.chunks(5) {
            s.scan(chunk);
        }
        assert_eq!(s.found().len(), 1);
        // A hash inside a longer base-32 run still counts (as in Nix).
        let mut s = RefScanner::new([b]);
        s.scan(b"zz1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1dzz");
        assert_eq!(s.found().len(), 1);
        let mut s = RefScanner::new([b]);
        s.scan(b"1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"); // 31 chars
        assert!(s.found().is_empty());
    }

    #[test]
    fn placeholders_and_structured_attrs_match_nix() {
        // `builtins.placeholder "out"` in Nix.
        assert_eq!(hash_placeholder("out"), "/1rz4g4znpzjwh1xymhjpm42vipw92pr73vdgl6xs1hycac8kf2n9");
        let j: serde_json::Map<String, Json> = serde_json::from_str(
            r#"{"a":"it's","b":3,"c":true,"d":false,"e":null,"f":["x",1],"g":{"k":"v"},"h":[{"no":1}],"bad-name":"x","i":1.5}"#,
        )
        .unwrap();
        let want = [
            r"declare a='it'\''s'",
            "declare b=3",
            "declare c=1",
            "declare d=",
            "declare e=''",
            "declare -a f=('x' 1 )",
            "declare -A g=(['k']='v' )",
        ];
        assert_eq!(structured_attrs_sh(&j), want.map(|l| format!("{l}\n")).concat()        );
    }

    #[test]
    fn pass_as_file_names_match_nix() {
        // Nix: ".attr-" + hashString(sha256, name) in base-32.
        assert_eq!(sha256_nix32_of("buildCommand").len(), 52);
    }
}
