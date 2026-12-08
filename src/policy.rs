//! Realisation policies of `packages` entries (`source.md`).
//!
//! A package reference may carry a policy from its source root:
//! `nixpkgs_bin.x` / `enewald_bin.x` are `binary` (substituted from a trusted
//! binary cache, never built here) and `enewald_source.x` is `source` (built
//! here even when a cache has it). `nixpkgs.x` / `enewald.x` are auto. The
//! policy is not part of the derivation: `enewald.hello` and
//! `enewald_bin.hello` are the same store path, so policies are combined per
//! derivation: auto yields to the other, and `binary` against `source` is an
//! error.
//!
//! Enforced here, before the build proper: every binary entry is checked
//! (refused before any download if a build would be needed) and substituted;
//! every source entry is built here. The rest of the build then finds them
//! valid. A policy only covers the entry's own derivation: its dependencies
//! are realised as usual.

use crate::nix::Instantiated;
use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Realise {
    Binary,
    Source,
}

impl Realise {
    fn parse(s: &str) -> Result<Realise> {
        match s {
            "binary" => Ok(Realise::Binary),
            "source" => Ok(Realise::Source),
            _ => bail!("unknown realisation policy '{s}'"),
        }
    }

    fn meaning(self) -> &'static str {
        match self {
            Realise::Binary => "binary: only from a binary cache, never built here",
            Realise::Source => "source: always built here",
        }
    }
}

/// One derivation with a policy: the packages entries that name it, and
/// which of its outputs to realise.
#[derive(Debug)]
pub struct Entry {
    pub realise: Realise,
    pub names: Vec<String>,
    pub drv: String,
    /// Output paths to realise (all of them, or only the default one with
    /// an image: see `outputs`).
    pub outputs: BTreeMap<String, String>,
}

/// The policy of each `packages` entry, from the spec.
pub fn of_spec(spec: &Json) -> BTreeMap<String, Realise> {
    spec["packages"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(n, r)| Some((n.clone(), Realise::parse(r.get("realise")?.as_str()?).ok()?)))
        .collect()
}

/// Combine the entries' policies per derivation. With `default_only`, only
/// each derivation's default output is realised (with an image, the other
/// outputs, dev/man/debug, may be on no cache; see `system` in main.rs).
pub fn collect(spec: &Json, drvs: &BTreeMap<String, Instantiated>, default_only: bool) -> Result<Vec<Entry>> {
    let policies = of_spec(spec);
    let mut by_drv: BTreeMap<&str, Vec<(&str, Realise)>> = BTreeMap::new();
    for (name, d) in drvs {
        if let Some(&p) = policies.get(name) {
            by_drv.entry(d.drv_path.as_str()).or_default().push((name, p));
        }
    }
    // Auto entries for the same derivation don't change anything (auto yields),
    // but a binary and a source one can't both hold.
    let mut out = Vec::new();
    for (drv, uses) in by_drv {
        let realise = combine(drv, &uses)?;
        let first = uses[0];
        let text = std::fs::read_to_string(crate::native::real_path(drv)).with_context(|| format!("reading {drv}"))?;
        let parsed = crate::drv::parse(&text).with_context(|| format!("parsing {drv}"))?;
        let default = &drvs[first.0].out_path;
        let outputs = parsed
            .outputs
            .into_iter()
            .filter(|(_, p)| !default_only || p == default)
            .collect();
        out.push(Entry { realise, names: uses.iter().map(|(n, _)| n.to_string()).collect(), drv: drv.to_string(), outputs });
    }
    Ok(out)
}

/// The policy of one derivation that several entries with a policy name.
/// (Auto entries don't take part: auto yields to either.)
fn combine(drv: &str, uses: &[(&str, Realise)]) -> Result<Realise> {
    let first = uses[0];
    if let Some(other) = uses.iter().find(|(_, p)| *p != first.1) {
        bail!(
            "packages.{} and packages.{} are the same derivation ({drv}), with policies that can't both hold: {} ({}) and {} ({})",
            first.0,
            other.0,
            first.0,
            first.1.meaning(),
            other.0,
            other.1.meaning()
        );
    }
    Ok(first.1)
}

/// `drv!out1,out2` (what `nix-store --realise` takes for some outputs).
fn spec_of(e: &Entry) -> String {
    format!("{}!{}", e.drv, e.outputs.keys().cloned().collect::<Vec<_>>().join(","))
}

fn names(e: &Entry) -> String {
    e.names.iter().map(|n| format!("packages.{n}")).collect::<Vec<_>>().join(", ")
}

/// Refuse, before anything is downloaded, binary entries that a trusted cache
/// doesn't have (realising them would build them).
pub fn check_binary(entries: &[Entry]) -> Result<()> {
    let bin: Vec<&Entry> = entries.iter().filter(|e| e.realise == Realise::Binary).collect();
    if bin.is_empty() {
        return Ok(());
    }
    let would_build: BTreeSet<String> = if let Some(store) = crate::native::active() {
        let roots = bin.iter().map(|e| (e.drv.clone(), e.outputs.keys().cloned().collect())).collect();
        let sub = crate::native::substitute::Substituter::from_lock();
        crate::native::realise::plan(&store, &roots, &sub)?.0.build.into_iter().collect()
    } else {
        let specs: Vec<String> = bin.iter().map(|e| spec_of(e)).collect();
        crate::nix::dry_run_paths(specs.iter().map(String::as_str))?.builds.into_iter().collect()
    };
    let missing: Vec<&&Entry> = bin.iter().filter(|e| would_build.contains(&e.drv)).collect();
    if missing.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = missing
        .iter()
        .map(|e| format!("  {}: {}", names(e), e.outputs.values().cloned().collect::<Vec<_>>().join(" ")))
        .collect();
    bail!(
        "{} binary-only package{} not on any trusted binary cache, and binary packages are never built here:\n{}\n\
         Build {} where building is allowed (e.g. enewald.<name> instead of enewald_bin.<name>) and publish {} (`enewald publish`), \
         or drop the _bin",
        missing.len(),
        if missing.len() == 1 { " is" } else { "s are" },
        lines.join("\n"),
        if missing.len() == 1 { "it" } else { "them" },
        if missing.len() == 1 { "it" } else { "them" },
    )
}

/// Substitute the binary entries (after [`check_binary`]) and build the source
/// entries here. Returns a line per entry for the output.
pub fn realise(entries: &[Entry]) -> Result<Vec<String>> {
    let mut report = Vec::new();
    for e in entries {
        let line = match e.realise {
            Realise::Binary => format!("{}: {} (binary)", names(e), realise_binary(e)?),
            Realise::Source => format!("{}: {} (source)", names(e), realise_source(e)?),
        };
        report.push(line);
    }
    Ok(report)
}

fn realise_binary(e: &Entry) -> Result<&'static str> {
    let outs: Vec<&str> = e.outputs.values().map(String::as_str).collect();
    let present = match crate::native::active() {
        Some(store) => outs.iter().all(|o| store.is_valid(o)),
        None => crate::store::valid(outs.iter().copied())?.len() == outs.len(),
    };
    if present {
        return Ok("already in the store");
    }
    if let Some(store) = crate::native::active() {
        // The plan was checked: it fetches, it doesn't build.
        let roots = [(e.drv.clone(), e.outputs.keys().cloned().collect())].into_iter().collect();
        let sub = crate::native::substitute::Substituter::from_lock();
        let (plan, _) = crate::native::realise::plan(&store, &roots, &sub)?;
        if plan.build.iter().any(|d| *d == e.drv) {
            bail!("{}: no longer on any trusted binary cache (binary packages are never built here)", names(e));
        }
        crate::native::realise::realise(&store, &roots, &sub, &crate::native::build::BuildOpts::from_env(), 1)?;
        return Ok("substituted");
    }
    // No local builds and no remote builders: if the cache lost the path since
    // the check, this fails instead of building.
    let out = crate::lock::nix("nix-store")
        .args(["--realise", "--option", "max-jobs", "0", "--option", "builders", ""])
        .arg(spec_of(e))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .status()
        .context("running nix-store")?;
    if !out.success() {
        bail!("{}: substituting {} failed (binary packages are never built here)", names(e), e.drv);
    }
    Ok("substituted")
}

/// Build `e` here. Already valid: fine if it was built here; if it was
/// substituted, Nix rebuilds it and compares (`--check`), the native store
/// refuses (it has no check mode).
fn realise_source(e: &Entry) -> Result<&'static str> {
    let outs: Vec<&str> = e.outputs.values().map(String::as_str).collect();
    if let Some(store) = crate::native::active() {
        if outs.iter().all(|o| store.is_valid(o)) {
            for o in &outs {
                if store.record(o)?.is_some_and(|r| !r.sigs.is_empty()) {
                    bail!(
                        "{}: {o} is in the store from a binary cache, and a source package must be built here. \
                         Remove it (drop its roots, `enewald gc`) and build again",
                        names(e)
                    );
                }
            }
            return Ok("already built here");
        }
        if crate::native::daemon::Client::for_store(&store).is_some() {
            bail!("{}: source packages can't be built through the store's daemon yet; run as the store's owner", names(e));
        }
        let roots = [(e.drv.clone(), e.outputs.keys().cloned().collect())].into_iter().collect();
        let local = [e.drv.clone()].into_iter().collect();
        let jobs = std::env::var("ENEWALD_JOBS").ok().and_then(|j| j.parse().ok()).unwrap_or(2);
        crate::native::realise::realise_local(
            &store,
            &roots,
            &crate::native::substitute::Substituter::from_lock(),
            &crate::native::build::BuildOpts::from_env(),
            jobs,
            false,
            &local,
        )?;
        return Ok("built here");
    }
    let valid = crate::store::valid(outs.iter().copied())?;
    if valid.len() == outs.len() {
        if built_here(&outs)? {
            return Ok("already built here");
        }
        // Substituted earlier: rebuild it here and compare with what we have.
        let ok = crate::lock::nix("nix-store")
            .args(["--realise", "--check"])
            .arg(&e.drv)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .status()
            .context("running nix-store --check")?;
        if !ok.success() {
            bail!("{}: rebuilding {} here gave a different output than the binary cache's (or failed)", names(e), e.drv);
        }
        return Ok("rebuilt here, identical to the cached binary");
    }
    // Inputs as usual (substituted where possible), then the derivation
    // itself without substitution.
    let text = std::fs::read_to_string(&e.drv).with_context(|| format!("reading {}", e.drv))?;
    let d = crate::drv::parse(&text)?;
    let inputs: Vec<String> =
        d.input_drvs.iter().map(|(i, o)| format!("{i}!{}", o.iter().cloned().collect::<Vec<_>>().join(","))).collect();
    if !inputs.is_empty() {
        crate::nix::realise(inputs.iter().map(String::as_str), None)?;
    }
    crate::store::prebuild_trees([e.drv.as_str()])?;
    let ok = crate::lock::nix("nix-store")
        .args(["--realise", "--option", "substitute", "false"])
        .arg(spec_of(e))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .status()
        .context("running nix-store")?;
    if !ok.success() {
        bail!("{}: building {} failed", names(e), e.drv);
    }
    Ok("built here")
}

/// Whether every path in `outs` was built on this machine (Nix's `ultimate`).
fn built_here(outs: &[&str]) -> Result<bool> {
    let run = |extra: &[&str]| crate::lock::nix("nix").args(["path-info", "--json"]).args(extra).args(outs).output();
    let mut out = run(&[]).context("running nix path-info")?;
    if !out.status.success() {
        // Newer Nix deprecates a bare --json (and will refuse it).
        out = run(&["--json-format", "1"]).context("running nix path-info")?;
    }
    if !out.status.success() {
        bail!("nix path-info failed:\n{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    let v: Json = serde_json::from_slice(&out.stdout)?;
    // An array of infos (older Nix) or an object keyed by path (newer).
    let infos: Vec<&Json> = match &v {
        Json::Array(a) => a.iter().collect(),
        Json::Object(o) => o.values().collect(),
        _ => vec![],
    };
    Ok(!infos.is_empty() && infos.iter().all(|i| i["ultimate"] == Json::Bool(true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policies_come_from_the_spec() {
        let spec = json!({ "packages": {
            "a": { "path": ["hello"], "ops": [], "realise": "binary" },
            "b": { "recipe": {}, "ops": [], "realise": "source" },
            "c": { "path": ["hello"], "ops": [] },
        }});
        let p = of_spec(&spec);
        assert_eq!(p.get("a"), Some(&Realise::Binary));
        assert_eq!(p.get("b"), Some(&Realise::Source));
        assert_eq!(p.get("c"), None);
    }

    #[test]
    fn binary_and_source_on_one_derivation_conflict() {
        assert_eq!(combine("d", &[("a", Realise::Binary), ("b", Realise::Binary)]).unwrap(), Realise::Binary);
        let e = combine("d", &[("hello_bin", Realise::Binary), ("hello_src", Realise::Source)]).unwrap_err().to_string();
        assert!(e.contains("packages.hello_bin and packages.hello_src are the same derivation"), "{e}");
        assert!(e.contains("never built here") && e.contains("always built here"), "{e}");
    }
}
