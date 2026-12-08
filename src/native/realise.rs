//! Realising derivations without Nix: every requested output ends up valid in
//! the store, substituted when a trusted cache has it, built otherwise (inputs
//! first, up to `jobs` builds at once, longest remaining chain first).

use super::build::{self, BuildOpts};
use super::substitute::Substituter;
use super::Store;
use crate::drv::{self, Drv};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};

/// What realising a set of derivations takes.
#[derive(Debug, Default)]
pub struct Plan {
    /// Output paths to fetch (with their closures).
    pub fetch: BTreeSet<String>,
    /// Derivations to build, in dependency order.
    pub build: Vec<String>,
    /// Every path the fetches download (their missing closures), and how
    /// many bytes (compressed, where the cache says).
    pub download_paths: usize,
    pub download_bytes: u64,
    /// Builds this machine can't do (drv path, why); the realise refuses
    /// before fetching anything.
    pub unbuildable: Vec<(String, String)>,
}

impl Plan {
    /// Why the plan can't be carried out here, if it can't.
    pub fn refusal(&self) -> Option<String> {
        let (_, why) = self.unbuildable.first()?;
        let names: Vec<&str> = self.unbuildable.iter().take(4).map(|(d, _)| drv::store_name(d).trim_end_matches(".drv")).collect();
        let more = self.unbuildable.len().saturating_sub(names.len());
        Some(format!(
            "{} derivation{} must be built, and this machine can't build ({why}): {}{}. Build and publish {} where it can be built (`enewald publish`), then try again",
            self.unbuildable.len(),
            if self.unbuildable.len() == 1 { "" } else { "s" },
            names.join(", "),
            if more > 0 { format!(" and {more} more") } else { String::new() },
            if self.unbuildable.len() == 1 { "it" } else { "them" },
        ))
    }
}

fn read_drv(store: &Store, path: &str) -> Result<Drv> {
    let text = std::fs::read_to_string(store.real(path)).with_context(|| format!("reading {path}"))?;
    let mut d = drv::parse(&text).with_context(|| format!("parsing {path}"))?;
    if d.name.is_empty() {
        d.name = drv::store_name(path).to_string();
    }
    Ok(d)
}

/// Decide, top-down from `roots` (`drv path -> wanted outputs`, empty for all),
/// what to fetch and what to build. Only derivations that must be built have
/// their inputs looked at.
pub fn plan(store: &Store, roots: &BTreeMap<String, BTreeSet<String>>, sub: &Substituter) -> Result<(Plan, BTreeMap<String, Drv>)> {
    plan_local(store, roots, sub, &BTreeSet::new())
}

/// [`plan`], except that the derivations in `local` are never substituted:
/// their missing outputs are built here (a package's `source` policy).
pub fn plan_local(
    store: &Store,
    roots: &BTreeMap<String, BTreeSet<String>>,
    sub: &Substituter,
    local: &BTreeSet<String>,
) -> Result<(Plan, BTreeMap<String, Drv>)> {
    let mut drvs: BTreeMap<String, Drv> = BTreeMap::new();
    let mut plan = Plan::default();
    let mut to_build: BTreeSet<String> = BTreeSet::new();
    let mut todo: Vec<(String, BTreeSet<String>)> = roots.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let mut seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    while let Some((dp, want)) = todo.pop() {
        if !store.is_valid(&dp) {
            bail!("{dp} is not in the store (evaluate with a store root first)");
        }
        let d = match drvs.get(&dp) {
            Some(d) => d.clone(),
            None => {
                let d = read_drv(store, &dp)?;
                drvs.insert(dp.clone(), d.clone());
                d
            }
        };
        let want: BTreeSet<String> = if want.is_empty() { d.outputs.keys().cloned().collect() } else { want };
        let prev = seen.entry(dp.clone()).or_default();
        let new: BTreeSet<String> = want.difference(prev).cloned().collect();
        if new.is_empty() {
            continue;
        }
        prev.extend(new.iter().cloned());
        if to_build.contains(&dp) {
            continue;
        }
        let missing: Vec<&String> = new.iter().map(|o| &d.outputs[o]).filter(|p| !store.is_valid(p)).collect();
        if missing.is_empty() {
            continue;
        }
        // Substitutable? (Fixed-output fetches are cheap to redo, but a cache
        // hit avoids the network fetch's flakiness too.)
        use rayon::prelude::*;
        let found: Vec<bool> = if local.contains(&dp) {
            vec![false]
        } else {
            missing.par_iter().map(|p| sub.query(p).map(|r| r.is_some())).collect::<Result<_>>()?
        };
        if found.iter().all(|&f| f) {
            plan.fetch.extend(missing.into_iter().cloned());
            continue;
        }
        to_build.insert(dp.clone());
        for s in &d.input_srcs {
            if !store.is_valid(s) {
                plan.fetch.insert(s.clone());
            }
        }
        for (i, outs) in &d.input_drvs {
            todo.push((i.clone(), outs.clone()));
        }
    }
    // Dependency order among the builds.
    let graph: drv::Graph = to_build.iter().map(|p| (p.clone(), drvs[p].clone())).collect();
    plan.build = drv::topo_order(&graph);
    plan.unbuildable = plan.build.iter().filter_map(|p| build::cannot_build(&drvs[p]).map(|why| (p.clone(), why))).collect();
    let missing = sub.missing(store, plan.fetch.iter().map(String::as_str))?;
    plan.download_paths = missing.len();
    plan.download_bytes = missing.values().map(|(ni, _)| ni.file_size.unwrap_or(ni.nar_size)).sum();
    Ok((plan, drvs))
}

/// Realise `roots`; returns how many paths were fetched and built.
pub fn realise(store: &Store, roots: &BTreeMap<String, BTreeSet<String>>, sub: &Substituter, opts: &BuildOpts, jobs: usize) -> Result<Plan> {
    realise_with(store, roots, sub, opts, jobs, false)
}

/// With `keep_going`, a failed build only blocks what depends on it; the
/// error lists every failure at the end.
pub fn realise_with(
    store: &Store,
    roots: &BTreeMap<String, BTreeSet<String>>,
    sub: &Substituter,
    opts: &BuildOpts,
    jobs: usize,
    keep_going: bool,
) -> Result<Plan> {
    realise_local(store, roots, sub, opts, jobs, keep_going, &BTreeSet::new())
}

/// [`realise_with`], building the derivations in `local` here instead of
/// substituting them ([`plan_local`]).
pub fn realise_local(
    store: &Store,
    roots: &BTreeMap<String, BTreeSet<String>>,
    sub: &Substituter,
    opts: &BuildOpts,
    jobs: usize,
    keep_going: bool,
    local: &BTreeSet<String>,
) -> Result<Plan> {
    let (plan, drvs) = plan_local(store, roots, sub, local)?;
    eprintln!("native: {} paths to fetch, {} derivations to build", plan.fetch.len(), plan.build.len());
    // before fetching: a build that can't happen here would only fail after
    // the downloads (its inputs can be GBs)
    if let Some(why) = plan.refusal() {
        bail!("{why}");
    }
    super::progress(&format!("plan {} {} {}", plan.download_paths, plan.download_bytes, plan.build.len()));
    let errs: Vec<String> = {
        use rayon::prelude::*;
        let errs: Vec<String> = plan
            .fetch
            .par_iter()
            .filter_map(|p| sub.substitute(store, p).err().map(|e| format!("fetching {p}: {e:#}")))
            .collect();
        if !errs.is_empty() && !keep_going {
            bail!("{}", errs.join("\n"));
        }
        for e in &errs {
            eprintln!("error: {e}");
        }
        errs
    };
    if plan.build.is_empty() {
        if !errs.is_empty() {
            bail!("{} fetch(es) failed", errs.len());
        }
        return Ok(plan);
    }
    // Critical path first: the longest chain of builds still ahead of each.
    let set: BTreeSet<&str> = plan.build.iter().map(String::as_str).collect();
    let mut depth: BTreeMap<&str, usize> = BTreeMap::new();
    for p in plan.build.iter().rev() {
        let d = 1 + drvs
            .iter()
            .filter(|(q, qd)| set.contains(q.as_str()) && qd.input_drvs.contains_key(p))
            .map(|(q, _)| depth.get(q.as_str()).copied().unwrap_or(0))
            .max()
            .unwrap_or(0);
        depth.insert(p, d);
    }
    let deps: BTreeMap<&str, Vec<&str>> = plan
        .build
        .iter()
        .map(|p| (p.as_str(), drvs[p].input_drvs.keys().map(String::as_str).filter(|i| set.contains(i)).collect()))
        .collect();
    let jobs = jobs.max(1);
    let opts = BuildOpts { cores: (opts.cores / jobs).max(1), ..opts.clone() };
    let mut done: BTreeSet<&str> = BTreeSet::new();
    let mut failed: Vec<String> = Vec::new();
    // Failed, or blocked by a failure: never started.
    let mut dead: BTreeSet<&str> = BTreeSet::new();
    let mut running: BTreeSet<&str> = BTreeSet::new();
    let (tx, rx) = std::sync::mpsc::channel::<(String, Result<()>)>();
    std::thread::scope(|s| -> Result<()> {
        loop {
            // Blocked: anything with a dead input.
            for p in &plan.build {
                if !dead.contains(p.as_str()) && deps[p.as_str()].iter().any(|i| dead.contains(i)) {
                    dead.insert(p.as_str());
                }
            }
            if done.len() + dead.len() >= plan.build.len() && running.is_empty() {
                break;
            }
            let mut ready: Vec<&str> = plan
                .build
                .iter()
                .map(String::as_str)
                .filter(|p| {
                    !done.contains(p) && !dead.contains(p) && !running.contains(p) && deps[p].iter().all(|i| done.contains(i))
                })
                .collect();
            ready.sort_by_key(|p| std::cmp::Reverse(depth[p]));
            for p in ready.into_iter().take(jobs - running.len().min(jobs)) {
                running.insert(p);
                let (tx, d, opts) = (tx.clone(), &drvs[p], &opts);
                eprintln!("building {p}");
                super::progress(&format!("build {p}"));
                s.spawn(move || {
                    let r = build::build(store, p, d, opts);
                    if r.is_ok() {
                        super::progress(&format!("built {p}"));
                    }
                    let _ = tx.send((p.to_string(), r));
                });
            }
            if running.is_empty() {
                break;
            }
            let (p, r) = rx.recv().context("build thread vanished")?;
            let p = plan.build.iter().find(|x| **x == p).unwrap().as_str();
            running.remove(p);
            match r {
                Ok(()) => {
                    done.insert(p);
                }
                Err(e) => {
                    let msg = format!("building {p}: {e:#}");
                    if !keep_going {
                        // Let running builds finish (their threads are scoped).
                        while !running.is_empty() {
                            if let Ok((q, _)) = rx.recv() {
                                running.retain(|x| *x != q);
                            }
                        }
                        bail!("{msg}");
                    }
                    eprintln!("error: {msg}");
                    failed.push(msg);
                    dead.insert(p);
                }
            }
        }
        Ok(())
    })?;
    if !failed.is_empty() || !errs.is_empty() {
        let blocked = dead.len() - failed.len();
        bail!("{} build(s) failed, {blocked} blocked, {} fetch(es) failed", failed.len(), errs.len());
    }
    Ok(plan)
}

/// `nix-store --realise [--add-root LINK] DRV...` natively: realise every
/// output of `drvs` and return the output paths (one per line, as Nix
/// prints). `out_link` gets a symlink to each output (`LINK`, `LINK-2`, ...).
pub fn realise_outputs(store: &Store, drvs: &[&str], out_link: Option<&std::path::Path>, keep_going: bool) -> Result<Vec<String>> {
    if let Some(mut c) = super::daemon::Client::for_store(store) {
        let jobs = std::env::var("ENEWALD_JOBS").ok().and_then(|j| j.parse::<u64>().ok());
        let outs: Vec<String> = serde_json::from_value(c.call(
            serde_json::json!({ "op": "realise", "drvs": drvs, "keepGoing": keep_going, "jobs": jobs }),
            None,
        )?)?;
        if let Some(link) = out_link {
            for (i, o) in outs.iter().enumerate() {
                let l = if i == 0 { link.to_path_buf() } else { std::path::PathBuf::from(format!("{}-{}", link.display(), i + 1)) };
                let _ = std::fs::remove_file(&l);
                std::os::unix::fs::symlink(store.real(o), &l)?;
                let abs = std::fs::canonicalize(l.parent().unwrap_or(std::path::Path::new(".")))?.join(l.file_name().unwrap());
                c.call(serde_json::json!({ "op": "add-root", "link": abs, "path": o }), None)?;
            }
        }
        return Ok(outs);
    }
    let roots: BTreeMap<String, BTreeSet<String>> = drvs.iter().map(|d| (d.to_string(), BTreeSet::new())).collect();
    let jobs = std::env::var("ENEWALD_JOBS").ok().and_then(|j| j.parse().ok()).unwrap_or(2);
    let r = realise_with(store, &roots, &Substituter::from_lock(), &BuildOpts::from_env(), jobs, keep_going);
    match r {
        Err(e) if keep_going => eprintln!("error: {e:#}"),
        r => {
            r?;
        }
    }
    let mut outs = Vec::new();
    for d in drvs {
        outs.extend(read_drv(store, d)?.outputs.into_values());
    }
    if let Some(link) = out_link {
        for (i, o) in outs.iter().enumerate() {
            let l = if i == 0 { link.to_path_buf() } else { std::path::PathBuf::from(format!("{}-{}", link.display(), i + 1)) };
            if store.is_valid(o) {
                store.add_root(&l, o)?;
            }
        }
    }
    Ok(outs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drv(system: &str, builder: &str) -> Drv {
        Drv {
            outputs: BTreeMap::new(),
            input_drvs: BTreeMap::new(),
            input_srcs: BTreeSet::new(),
            system: system.into(),
            builder: builder.into(),
            args: vec![],
            env: BTreeMap::new(),
            name: String::new(),
            fixed_output: false,
            output_hash: None,
        }
    }

    #[test]
    fn builds_this_machine_cant_do_are_refused() {
        let here = crate::lua::host_system();
        assert_eq!(build::cannot_build(&drv("builtin", "builtin:fetchurl")), None, "builtins run anywhere");
        let other = build::cannot_build(&drv("riscv64-linux", "/bin/sh")).expect("another system");
        assert!(other.contains("this machine is"), "{other}");
        let same = build::cannot_build(&drv(&here, "/bin/sh"));
        assert_eq!(same.is_none(), cfg!(target_os = "linux") || (cfg!(target_os = "freebsd") && unsafe { libc::geteuid() } == 0), "{same:?}");
        let mut p = Plan::default();
        assert_eq!(p.refusal(), None);
        p.unbuildable = (1..=6)
            .map(|i| (format!("/nix/store/{i}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-sys-{i}.drv"), "native builds need Linux".to_string()))
            .collect();
        let r = p.refusal().unwrap();
        assert!(r.starts_with("6 derivations must be built, and this machine can't build (native builds need Linux): sys-1, sys-2, sys-3, sys-4 and 2 more"), "{r}");
    }
}
