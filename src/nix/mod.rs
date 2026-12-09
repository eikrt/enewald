//! Running the Nix side of the bridge. For now this shells out to CppNix
//! (`nix-instantiate`, `nix-store`); Snix eval is the intended in-process
//! replacement once its nixpkgs coverage is verified.

use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const BRIDGE: &str = include_str!("bridge.nix");

#[derive(Clone, Debug, Default)]
pub struct NixOpts {
    /// nixpkgs source tree; `None` means `<nixpkgs>` from NIX_PATH.
    pub nixpkgs: Option<PathBuf>,
    /// Skip the evaluation cache (`--no-eval-cache`).
    pub no_cache: bool,
}

/// Evaluation-cache counters for this process: (hits, misses).
pub static CACHE_HITS: AtomicUsize = AtomicUsize::new(0);
pub static CACHE_MISSES: AtomicUsize = AtomicUsize::new(0);

/// The nixpkgs source as a store path (content-addressed, so cacheable), or
/// `None` for a mutable checkout outside the store.
fn resolve_nixpkgs(opts: &NixOpts) -> Result<(PathBuf, bool)> {
    let p = match &opts.nixpkgs {
        Some(p) => p.canonicalize().with_context(|| format!("nixpkgs path {}", p.display()))?,
        None => {
            let out = Command::new("nix-instantiate").args(["--find-file", "nixpkgs"]).output()?;
            if !out.status.success() {
                bail!("cannot find <nixpkgs> in NIX_PATH; pass --nixpkgs");
            }
            PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
        }
    };
    let in_store = p.starts_with("/nix/store/") && p.components().count() == 4;
    Ok((p, in_store))
}

fn cache_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(base.join("enewald").join("nix-eval"))
}

/// Every `/nix/store/...drv` path mentioned in a result: a cached result is only
/// usable while they all still exist (the GC may have removed them).
fn drv_paths(v: &Json, out: &mut Vec<String>) {
    match v {
        Json::String(s) if s.starts_with("/nix/store/") && s.ends_with(".drv") => out.push(s.clone()),
        Json::Array(a) => a.iter().for_each(|x| drv_paths(x, out)),
        Json::Object(o) => o.values().for_each(|x| drv_paths(x, out)),
        _ => {}
    }
}

#[derive(Clone, Debug)]
pub struct Instantiated {
    pub drv_path: String,
    pub out_path: String,
    pub name: String,
    /// With `useFlags`: { applied: { arg: { flag, value } }, unmapped: [arg] }.
    pub flags: Option<Json>,
    /// The unmodified nixpkgs derivation for the same attribute (packages phase).
    pub upstream_drv: Option<String>,
}

impl Instantiated {
    /// Same derivation as plain nixpkgs, so it substitutes from the binary cache.
    pub fn is_upstream(&self) -> bool {
        self.upstream_drv.as_deref() == Some(self.drv_path.as_str())
    }
}

/// Run one phase of bridge.nix. The result is a pure function of (bridge.nix,
/// phase, spec, nixpkgs store path), so it is cached on disk under that key.
fn run_bridge(spec: &Json, phase: &str, opts: &NixOpts) -> Result<serde_json::Map<String, Json>> {
    let (nixpkgs, cacheable) = resolve_nixpkgs(opts)?;
    let cache_file = (cacheable && !opts.no_cache).then(cache_dir).flatten().map(|dir| {
        let mut h = blake3::Hasher::new();
        for part in [BRIDGE, &enewald_nix(), phase, &spec.to_string(), &nixpkgs.to_string_lossy()] {
            h.update(part.as_bytes());
            h.update(&[0]);
        }
        dir.join(format!("{}.json", h.finalize().to_hex()))
    });
    if let Some(Json::Object(m)) =
        cache_file.as_ref().and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice::<Json>(&b).ok())
    {
        let mut drvs = Vec::new();
        drv_paths(&Json::Object(m.clone()), &mut drvs);
        if drvs.iter().all(|d| crate::native::exists(d)) {
            CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(m);
        }
    }
    CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
    let result = run_bridge_uncached(spec, phase, &nixpkgs)?;
    if let Some(f) = &cache_file {
        // Best effort: a cache that can't be written just stays cold.
        if let Some(dir) = f.parent() {
            let _ = std::fs::create_dir_all(dir);
            let tmp = f.with_extension(format!("tmp{}", std::process::id()));
            if std::fs::write(&tmp, Json::Object(result.clone()).to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, f);
            }
        }
    }
    Ok(result)
}

fn tempdir() -> Result<PathBuf> {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("enewald-attr-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// Build a top-level attribute of a nixpkgs tree for this machine (`nix-build
/// <np> -A attr`), with Nix or natively; returns its `out` path.
pub fn build_attr(np: &Path, attr: &str) -> Result<String> {
    if let (Some(store), Some(eval)) = (crate::native::active(), evaluator()) {
        let dir = tempdir()?;
        let f = dir.join("attr.nix");
        std::fs::write(&f, "{ np, attr }: let p = (import (/. + np) { }).${attr}; in { drv = p.drvPath; out = p.outPath; }")?;
        let er = eval_root()?;
        let out = Command::new(&eval)
            .arg(&f)
            .args(["--argstr", "np"])
            .arg(np)
            .args(["--argstr", "attr", attr, "--store-root"])
            .arg(er.as_ref().map(|r| r.root.clone()).unwrap_or_else(|| store.root.clone()))
            .output()
            .context("running enewald-eval")?;
        let _ = std::fs::remove_dir_all(&dir);
        if !out.status.success() {
            bail!("enewald-eval ({attr}): {}", String::from_utf8_lossy(&out.stderr).trim_end());
        }
        finish_eval_root(er)?;
        let v: Json = serde_json::from_slice(&out.stdout)?;
        let drv = v["drv"].as_str().context("no drvPath")?;
        crate::native::realise::realise_outputs(&store, &[drv], None, false)?;
        return Ok(store.real(v["out"].as_str().context("no outPath")?).display().to_string());
    }
    let out = crate::lock::nix("nix-build").arg(np).args(["-A", attr, "--no-out-link"]).output()?;
    if !out.status.success() {
        bail!("nix-build -A {attr} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The `enewald-eval` binary to evaluate with instead of CppNix:
/// `ENEWALD_EVAL`, or with a native store active, the one installed next to
/// this binary.
fn evaluator() -> Option<PathBuf> {
    if let Some(e) = std::env::var_os("ENEWALD_EVAL") {
        return Some(PathBuf::from(e));
    }
    crate::native::active()?;
    let sibling = std::env::current_exe().ok()?.with_file_name("enewald-eval");
    sibling.exists().then_some(sibling)
}

/// Evaluate with `enewald-eval` (eval/: Snix plus our store glue) instead of
/// CppNix: evaluation without a Nix installation (self-hosting.md). Selected by
/// `ENEWALD_EVAL=<path to enewald-eval>`; `ENEWALD_STORE_ROOT=<dir>` makes it
/// write the derivations and sources it creates into that store (`/` for the
/// real one), otherwise it only computes their paths.
/// Where `enewald-eval` writes: the active store, or, for a client of the
/// store's daemon, a private staging root whose new objects are sent to the
/// daemon afterwards ([`finish_eval_root`]).
struct EvalRoot {
    root: PathBuf,
    staging: Option<(crate::native::Store, crate::native::daemon::Client)>,
}

fn eval_root() -> Result<Option<EvalRoot>> {
    let Some(store) = crate::native::active() else { return Ok(None) };
    match crate::native::daemon::Client::for_store(&store) {
        None => Ok(Some(EvalRoot { root: store.root, staging: None })),
        Some(c) => {
            let dir = tempdir()?.join("staging");
            Ok(Some(EvalRoot { root: dir.clone(), staging: Some((crate::native::Store::new(dir), c)) }))
        }
    }
}

fn finish_eval_root(r: Option<EvalRoot>) -> Result<()> {
    if let Some(EvalRoot { staging: Some((st, mut c)), .. }) = r {
        let main = crate::native::active().context("no store")?;
        let res = c.sync_from(&st, &main);
        let _ = crate::native::nar::remove_tree(st.root.parent().unwrap_or(&st.root));
        res?;
    }
    Ok(())
}

fn run_bridge_enewald_eval(eval: &Path, spec: &Json, phase: &str, nixpkgs: &Path, strict: Option<(&Path, &Path)>) -> Result<serde_json::Map<String, Json>> {
    let dir = match strict {
        Some((root, _)) => {
            let dir = root.parent().context("missing private evaluation directory")?.join("evaluator");
            std::fs::create_dir(&dir)?;
            dir
        }
        None => {
            let dir = std::env::temp_dir().join(format!("enewald-eval-{}-{}", std::process::id(), CACHE_MISSES.load(Ordering::Relaxed)));
            std::fs::create_dir_all(&dir)?;
            dir
        }
    };
    let bridge = dir.join("bridge.nix");
    std::fs::write(&bridge, BRIDGE)?;
    let mut cmd = Command::new(eval);
    cmd.arg(&bridge);
    if strict.is_some() {
        for (name, value) in [("spec", spec.to_string()), ("enewaldNix", enewald_nix())] {
            let file = dir.join(name);
            std::fs::write(&file, value)?;
            cmd.arg("--argstr-file").arg(name).arg(file);
        }
    } else {
        cmd.args(["--argstr", "spec", &spec.to_string(), "--argstr", "enewaldNix", &enewald_nix()]);
    }
    cmd
        .arg("--argstr")
        .arg("nixpkgsPath")
        .arg(nixpkgs.as_os_str())
        .args(["--argstr", "phase", phase]);
    let er = if strict.is_none() { eval_root()? } else { None };
    if let Some(r) = &er {
        cmd.arg("--store-root").arg(&r.root);
    }
    if let Some((root, config)) = strict {
        cmd.env_clear().arg("--store-root").arg(root).arg("--read-root").arg(config);
    }
    let out = cmd.output().with_context(|| format!("running {}", eval.display()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = out?;
    if !out.status.success() {
        bail!("enewald-eval failed:\n{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    finish_eval_root(er)?;
    let v: Json = serde_json::from_slice(&out.stdout).context("parsing enewald-eval output")?;
    let Json::Object(map) = v else { bail!("unexpected enewald-eval output: {v}") };
    Ok(map)
}

fn run_bridge_uncached(spec: &Json, phase: &str, nixpkgs: &Path) -> Result<serde_json::Map<String, Json>> {
    if let Some(eval) = evaluator() {
        return run_bridge_enewald_eval(&eval, spec, phase, nixpkgs, None);
    }
    let out = Command::new("nix-instantiate")
        .args(["--eval", "--strict", "--json", "--read-write-mode", "--show-trace", "--expr", BRIDGE])
        .arg("--argstr")
        .arg("spec")
        .arg(spec.to_string())
        .arg("--argstr")
        .arg("nixpkgsPath")
        .arg(nixpkgs.as_os_str())
        .args(["--argstr", "phase", phase])
        .arg("--argstr")
        .arg("enewaldNix")
        .arg(enewald_nix())
        .output()
        .context("running nix-instantiate (is Nix installed?)")?;
    if !out.status.success() {
        bail!("nix-instantiate failed:\n{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    let v: Json = serde_json::from_slice(&out.stdout).context("parsing nix-instantiate output")?;
    let Json::Object(map) = v else { bail!("unexpected nix-instantiate output: {v}") };
    Ok(map)
}

/// Our own Nix files (packages, image builders), embedded in the binary and
/// passed to bridge.nix as one JSON map: name -> source.
const ENEWALD_NIX: &[(&str, &str)] = &[
    ("enewald.nix", include_str!("pkgs/enewald.nix")),
    ("freebsd-iso.nix", include_str!("image/freebsd-iso.nix")),
    ("linux-installed.nix", include_str!("image/linux-installed.nix")),
    ("linux-builder.nix", include_str!("image/linux-builder.nix")),
    ("selfhost.nix", include_str!("image/selfhost.nix")),
    ("grub.nix", include_str!("image/grub.nix")),
    // not Nix, but freebsd-iso.nix compiles it (a relative path wouldn't
    // resolve once the file is materialized with builtins.toFile)
    ("freebsd-stage1.c", include_str!("image/freebsd-stage1.c")),
];

fn enewald_nix() -> String {
    Json::Object(ENEWALD_NIX.iter().map(|(k, v)| (k.to_string(), Json::String(v.to_string()))).collect()).to_string()
}

/// Instantiate the bootable image described by `spec.image`; also returns
/// the image's system (one generation), when the builder has one.
pub fn image(spec: &Json, opts: &NixOpts) -> Result<(Instantiated, Option<Instantiated>)> {
    let m = run_bridge(spec, "image", opts)?;
    let image = parse_instantiated(m.get("image").context("bridge returned no image")?);
    Ok((image, m.get("system").map(parse_instantiated)))
}

pub fn parse_instantiated(p: &Json) -> Instantiated {
    let field = |k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    Instantiated { drv_path: field("drv"), out_path: field("out"), name: field("name"), flags: p.get("flags").cloned(),
        upstream_drv: p.get("upstream").and_then(|x| x.as_str()).map(str::to_string) }
}

pub fn strict_bridge(spec: &Json, phase: &str, nixpkgs: &Path, root: &Path, config: &Path) -> Result<serde_json::Map<String, Json>> {
    let eval = std::env::current_exe()?.with_file_name("enewald-eval");
    run_bridge_enewald_eval(&eval, spec, phase, nixpkgs, Some((root, config)))
}

/// Instantiate every package in `spec`, writing the .drv files to the store.
pub fn instantiate(spec: &Json, opts: &NixOpts) -> Result<BTreeMap<String, Instantiated>> {
    Ok(run_bridge(spec, "packages", opts)?.iter().map(|(n, p)| (n.clone(), parse_instantiated(p))).collect())
}

/// What the spec's platform resolves to: build system, host triple, endianness, ...
pub fn platform(spec: &Json, opts: &NixOpts) -> Result<Json> {
    Ok(Json::Object(run_bridge(spec, "platform", opts)?))
}

/// Smoke-test derivations (run each binary under the target's emulator).
pub fn smoke(spec: &Json, opts: &NixOpts) -> Result<BTreeMap<String, Instantiated>> {
    Ok(run_bridge(spec, "smoke", opts)?.iter().map(|(n, p)| (n.clone(), parse_instantiated(p))).collect())
}

/// Scan all of nixpkgs for feature switches (see the `harvest` phase in bridge.nix).
pub fn harvest(opts: &NixOpts) -> Result<Json> {
    Ok(Json::Object(run_bridge(&serde_json::json!({ "packages": {} }), "harvest", opts)?))
}

/// One side (old or new) of a system-wide replacement.
#[derive(Clone, Debug)]
pub struct Side {
    pub drv: Instantiated,
    /// output name -> store path
    pub outputs: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct Replacement {
    pub old: Side,
    pub new: Side,
}

/// Instantiate the old (nixpkgs) and new versions of every `replace` entry.
pub fn replacements(spec: &Json, opts: &NixOpts) -> Result<BTreeMap<String, Replacement>> {
    let side = |p: &Json| Side {
        drv: parse_instantiated(p),
        outputs: p
            .get("outputs")
            .and_then(|o| o.as_object())
            .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect())
            .unwrap_or_default(),
    };
    Ok(run_bridge(spec, "replacements", opts)?
        .iter()
        .map(|(n, r)| (n.clone(), Replacement { old: side(&r["old"]), new: side(&r["new"]) }))
        .collect())
}

/// What realising some derivations would do: how many builds, how many downloads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub builds: usize,
    pub fetches: usize,
    /// Native store only: every path the fetches download (with their
    /// missing closures) and their size in bytes.
    pub download: Option<(usize, u64)>,
    /// Native store only: why the builds can't happen on this machine.
    pub refusal: Option<String>,
}

/// `nix-store --realise --dry-run`, parsed. Nix prints e.g.
/// "these 3 derivations will be built:" / "this path will be fetched (...)".
pub fn dry_run<'a>(drvs: impl IntoIterator<Item = &'a str>) -> Result<Plan> {
    let drvs: Vec<&str> = drvs.into_iter().collect();
    if drvs.is_empty() {
        return Ok(Plan::default());
    }
    if let Some(store) = crate::native::active() {
        let roots = drvs.iter().map(|d| (d.to_string(), Default::default())).collect();
        let (p, _) = crate::native::realise::plan(&store, &roots, &crate::native::substitute::Substituter::from_lock())?;
        return Ok(Plan { builds: p.build.len(), fetches: p.fetch.len(), download: Some((p.download_paths, p.download_bytes)), refusal: p.refusal() });
    }
    let out = crate::lock::nix("nix-store").arg("--realise").arg("--dry-run").args(&drvs).output()?;
    if !out.status.success() {
        bail!("nix-store --dry-run failed:\n{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    Ok(parse_plan(&String::from_utf8_lossy(&out.stderr)))
}

/// The paths `nix-store --realise --dry-run` lists: derivations to build and
/// store paths to fetch.
#[derive(Debug, Default)]
pub struct PlanPaths {
    pub builds: Vec<String>,
    pub fetches: Vec<String>,
}

pub fn dry_run_paths<'a>(drvs: impl IntoIterator<Item = &'a str>) -> Result<PlanPaths> {
    let drvs: Vec<&str> = drvs.into_iter().collect();
    if drvs.is_empty() {
        return Ok(PlanPaths::default());
    }
    let out = crate::lock::nix("nix-store").arg("--realise").arg("--dry-run").args(&drvs).output()?;
    if !out.status.success() {
        bail!("nix-store --dry-run failed:\n{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    Ok(parse_plan_paths(&String::from_utf8_lossy(&out.stderr)))
}

fn parse_plan_paths(text: &str) -> PlanPaths {
    let mut plan = PlanPaths::default();
    let mut section = 0; // 1: builds, 2: fetches
    for line in text.lines() {
        let l = line.trim();
        if l.contains("will be built") {
            section = 1;
        } else if l.contains("will be fetched") {
            section = 2;
        } else if l.starts_with("/nix/store/") {
            match section {
                1 => plan.builds.push(l.to_string()),
                2 => plan.fetches.push(l.to_string()),
                _ => {}
            }
        } else {
            section = 0;
        }
    }
    plan
}

fn parse_plan(text: &str) -> Plan {
    let mut plan = Plan::default();
    for line in text.lines() {
        let l = line.trim();
        let count = |l: &str| -> usize {
            if l.starts_with("this ") { 1 } else { l.split_whitespace().nth(1).and_then(|n| n.parse().ok()).unwrap_or(0) }
        };
        if l.contains("will be built") {
            plan.builds += count(l);
        } else if l.contains("will be fetched") {
            plan.fetches += count(l);
        }
    }
    plan
}

/// Build (or substitute) all derivations in one `nix-store` call, so Nix can
/// schedule them together. With `out_link`, creates GC roots (`<out_link>`,
/// `<out_link>-2`, ...). Returns every realised output path.
pub fn realise<'a>(drvs: impl IntoIterator<Item = &'a str>, out_link: Option<&Path>) -> Result<Vec<String>> {
    realise_with(drvs, out_link, false)
}

/// With `keep_going`, failures don't stop other builds and aren't an error here:
/// check which outputs exist afterwards.
pub fn realise_with<'a>(
    drvs: impl IntoIterator<Item = &'a str>,
    out_link: Option<&Path>,
    keep_going: bool,
) -> Result<Vec<String>> {
    let drvs: Vec<&str> = drvs.into_iter().collect();
    if drvs.is_empty() {
        return Ok(vec![]);
    }
    if let Some(store) = crate::native::active() {
        return crate::native::realise::realise_outputs(&store, &drvs, out_link, keep_going);
    }
    crate::store::prebuild_trees(drvs.iter().copied())?;
    let mut cmd = crate::lock::nix("nix-store");
    cmd.arg("--realise");
    if keep_going {
        cmd.arg("--keep-going");
    }
    if let Some(link) = out_link {
        cmd.arg("--add-root").arg(link);
    }
    cmd.args(&drvs);
    let out = cmd.stderr(std::process::Stdio::inherit()).output().context("running nix-store")?;
    if !out.status.success() && !keep_going {
        bail!("nix-store --realise failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect())
}

#[cfg(test)]
mod tests {
    //! Need a working `nix-instantiate` and `<nixpkgs>`: `cargo test -- --ignored`.
    use super::*;
    use serde_json::json;

    fn upstream_drv(attr: &str) -> String {
        let out = Command::new("nix-instantiate")
            .args(["--eval", "--json", "--read-write-mode", "--expr"])
            .arg(format!("(import <nixpkgs> {{}}).{attr}.drvPath"))
            .output()
            .unwrap();
        serde_json::from_slice::<String>(&out.stdout).unwrap()
    }

    #[test]
    #[ignore = "needs nix"]
    fn untouched_packages_match_upstream_store_paths() {
        let spec = json!({ "nixpkgs": {}, "packages": {
            "hello": { "path": ["hello"], "ops": [] },
            "jq": { "path": ["jq"], "ops": [] },
        }});
        let got = instantiate(&spec, &NixOpts::default()).unwrap();
        assert_eq!(got["hello"].drv_path, upstream_drv("hello"));
        assert_eq!(got["jq"].drv_path, upstream_drv("jq"));
    }

    #[test]
    #[ignore = "needs nix"]
    fn overrides_change_the_derivation() {
        let spec = json!({ "nixpkgs": {}, "packages": {
            "a": { "path": ["hello"], "ops": [ { "kind": "appendAttrs", "args": { "configureFlags": ["--disable-nls"] } } ] },
            "b": { "path": ["hello"], "ops": [ { "kind": "override", "args": { "stdenv": { "__pkg": { "path": ["gccStdenv"], "ops": [] } } } } ] },
        }});
        let got = instantiate(&spec, &NixOpts::default()).unwrap();
        let up = upstream_drv("hello");
        assert_ne!(got["a"].drv_path, up);
        assert_ne!(got["b"].drv_path, up);
        assert_ne!(got["a"].drv_path, got["b"].drv_path);
    }

    #[test]
    fn cached_results_are_validated_by_their_drv_paths() {
        let v = json!({ "a": { "drv": "/nix/store/x-a.drv", "out": "/nix/store/x-a" },
                        "b": [ "/nix/store/y-b.drv", "not/a.drv" ] });
        let mut drvs = Vec::new();
        drv_paths(&v, &mut drvs);
        drvs.sort();
        assert_eq!(drvs, ["/nix/store/x-a.drv", "/nix/store/y-b.drv"]);
    }

    #[test]
    fn dry_run_paths_are_parsed() {
        let text = "these 2 derivations will be built:\n  /nix/store/a-x.drv\n  /nix/store/b-y.drv\nthis path will be fetched (1.0 MiB download):\n  /nix/store/c-z\n";
        let p = parse_plan_paths(text);
        assert_eq!(p.builds, ["/nix/store/a-x.drv", "/nix/store/b-y.drv"]);
        assert_eq!(p.fetches, ["/nix/store/c-z"]);
    }

    #[test]
    fn dry_run_output_is_parsed() {
        let text = "these 3 derivations will be built:\n  /nix/store/a.drv\nthese 12 paths will be fetched (4.5 MiB download, 20 MiB unpacked):\n  /nix/store/b\n";
        assert_eq!(parse_plan(text), Plan { builds: 3, fetches: 12, download: None, refusal: None });
        let text = "this derivation will be built:\n  /nix/store/a.drv\nthis path will be fetched (0.1 MiB download):\n";
        assert_eq!(parse_plan(text), Plan { builds: 1, fetches: 1, download: None, refusal: None });
        assert_eq!(parse_plan(""), Plan::default());
    }

    #[test]
    #[ignore = "needs nix"]
    fn use_flags_map_to_package_arguments() {
        let spec = json!({ "nixpkgs": {}, "packages": { "git": { "path": ["git"], "ops": [] } },
            "useFlags": { "nls": { "value": false, "args": [] }, "keychain": { "value": false, "args": ["osxkeychainSupport"] } } });
        // (applied entries are { flag, value }; value is negated for without*/disable*/no*)
        let got = instantiate(&spec, &NixOpts::default()).unwrap();
        let f = got["git"].flags.clone().unwrap();
        assert_eq!(f["applied"]["nlsSupport"], json!({ "flag": "nls", "value": false }));
        assert_eq!(f["applied"]["osxkeychainSupport"], json!({ "flag": "keychain", "value": false }));
        assert!(f["unmapped"].as_array().unwrap().contains(&json!("perlSupport")));
        assert!(!got["git"].is_upstream(), "nls=false must change git");

        // A flag equal to the nixpkgs default keeps the upstream derivation.
        let spec = json!({ "nixpkgs": {}, "packages": { "libxml2": { "path": ["libxml2"], "ops": [] } },
            "useFlags": { "python": { "value": false, "args": [] } } });
        let got = instantiate(&spec, &NixOpts::default()).unwrap();
        assert!(got["libxml2"].flags.as_ref().unwrap()["applied"].get("pythonSupport").is_some());
        assert!(got["libxml2"].is_upstream());
    }

    #[test]
    #[ignore = "needs nix"]
    fn aliases_and_inverted_switches() {
        // ffmpeg has withPulse (alias key "pulse"); some package has noGui / disableDocs.
        let spec = json!({ "nixpkgs": {}, "packages": { "ffmpeg": { "path": ["ffmpeg"], "ops": [] } },
            "useFlags": { "pulseaudio": { "value": false, "args": [], "keys": ["pulse", "libpulseaudio"] } } });
        let f = instantiate(&spec, &NixOpts::default()).unwrap()["ffmpeg"].flags.clone().unwrap();
        assert_eq!(f["applied"]["withPulse"], json!({ "flag": "pulseaudio", "value": false }), "{f}");

        // emacs has noGui: gui = true must set noGui = false.
        let spec = json!({ "nixpkgs": {}, "packages": { "emacs": { "path": ["emacs"], "ops": [] } },
            "useFlags": { "gui": { "value": true, "args": [], "keys": [] } } });
        let f = instantiate(&spec, &NixOpts::default()).unwrap()["emacs"].flags.clone().unwrap();
        assert_eq!(f["applied"]["noGui"], json!({ "flag": "gui", "value": false }), "{f}");
    }

    #[test]
    #[ignore = "needs nix"]
    fn platforms_resolve_from_examples_and_triples() {
        let spec = |p: Json| json!({ "nixpkgs": {}, "packages": {}, "platform": p });
        let s390x = platform(&spec(json!({ "system": "aarch64-linux", "cross": "s390x" })), &NixOpts::default()).unwrap();
        assert_eq!(s390x["host"], "s390x-unknown-linux-gnu");
        assert_eq!(s390x["isBigEndian"], true);
        assert_eq!(s390x["cross"], true);
        assert_eq!(s390x["build"], "aarch64-linux");
        let triple = platform(&spec(json!({ "system": "aarch64-linux", "cross": "riscv64-unknown-linux-musl" })), &NixOpts::default()).unwrap();
        assert_eq!(triple["libc"], "musl");
        assert_eq!(triple["isBigEndian"], false);
        let native = platform(&spec(json!({ "system": "aarch64-linux" })), &NixOpts::default()).unwrap();
        assert_eq!(native["cross"], false);
    }

    #[test]
    #[ignore = "needs nix"]
    fn missing_attribute_is_reported() {
        let spec = json!({ "nixpkgs": {}, "packages": { "x": { "path": ["noSuchPackage"], "ops": [] } } });
        let e = instantiate(&spec, &NixOpts::default()).unwrap_err().to_string();
        assert!(e.contains("nixpkgs has no attribute 'noSuchPackage'"), "{e}");
    }
}
