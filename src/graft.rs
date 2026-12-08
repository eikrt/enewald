//! Graft planning: which store paths must be rewritten when ABI-compatible
//! replacements stand in for old dependencies, and how each one's references
//! map.
//!
//! This replaces nixpkgs' `replaceDependencies`, which discovers the closure
//! with import-from-derivation (builds during evaluation). Here the host reads
//! the real reference graph (`nix path-info --recursive --json`), walks it
//! backwards from the old outputs, and gives Nix an explicit plan. Nix then only
//! has to make one input-addressed rewrite derivation per affected path:
//! - no IFD, so evaluation stays pure and cacheable;
//! - only paths that actually (transitively) reference an old output are
//!   rewritten; everything else is reused as-is.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value as Json, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Store path -> its references (excluding itself).
pub type Graph = BTreeMap<String, BTreeSet<String>>;

/// Read the reference graph of `roots`' closures from the local store.
pub fn closure_graph(roots: &[String]) -> Result<Graph> {
    if roots.is_empty() {
        return Ok(Graph::new());
    }
    if let Some(store) = crate::native::active() {
        let mut g = Graph::new();
        for p in store.closure(roots.iter().map(String::as_str))? {
            let r = store.record(&p)?.with_context(|| format!("{p} is not valid"))?;
            g.insert(p.clone(), r.references.into_iter().filter(|x| *x != p).collect());
        }
        return Ok(g);
    }
    let out = crate::lock::nix("nix")
        .args(["--extra-experimental-features", "nix-command", "path-info", "--json", "--recursive"])
        .args(roots)
        .output()
        .context("running nix path-info")?;
    if !out.status.success() {
        bail!("nix path-info failed:\n{}", String::from_utf8_lossy(&out.stderr).trim_end());
    }
    parse_path_info(&serde_json::from_slice(&out.stdout)?)
}

/// Accepts both the object form (`{ path: { references } }`) and the older list
/// form (`[ { path, references } ]`); references may be full paths or base names.
pub fn parse_path_info(v: &Json) -> Result<Graph> {
    let full = |p: &str| if p.starts_with('/') { p.to_string() } else { format!("/nix/store/{p}") };
    let mut g = Graph::new();
    let mut add = |path: &str, info: &Json| {
        let path = full(path);
        let refs = info["references"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str())
            .map(full)
            .filter(|r| *r != path)
            .collect();
        g.insert(path, refs);
    };
    match v {
        Json::Object(o) => o.iter().for_each(|(p, info)| add(p, info)),
        Json::Array(a) => a.iter().for_each(|info| add(info["path"].as_str().unwrap_or_default(), info)),
        _ => bail!("unexpected nix path-info output"),
    }
    Ok(g)
}

/// The plan handed to bridge.nix.
#[derive(Debug, Default, PartialEq)]
pub struct Plan {
    /// Affected path -> (reference -> target): `{"replace": old}` for a replaced
    /// output (Nix maps it to the new output), `{"graft": path}` for another
    /// affected path.
    pub grafts: BTreeMap<String, BTreeMap<String, Json>>,
    /// Package root path -> whether it is affected (else reused unchanged).
    pub roots: BTreeMap<String, bool>,
}

impl Plan {
    pub fn to_json(&self) -> Json {
        let grafts: Map<String, Json> = self
            .grafts
            .iter()
            .map(|(p, refs)| (p.clone(), json!({ "refs": refs.clone().into_iter().collect::<Map<_, _>>() })))
            .collect();
        json!(grafts)
    }
}

/// Plan grafts for `roots`, given the old outputs being replaced. A path is
/// affected if any old output is reachable from it; old outputs themselves are
/// replaced, not grafted.
pub fn plan(graph: &Graph, roots: &[String], old_outputs: &BTreeSet<String>) -> Plan {
    // Reverse edges, then BFS from the old outputs.
    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (p, refs) in graph {
        for r in refs {
            rev.entry(r.as_str()).or_default().push(p.as_str());
        }
    }
    let mut affected: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<&str> = old_outputs.iter().map(String::as_str).collect();
    while let Some(n) = queue.pop_front() {
        for &dependent in rev.get(n).map(Vec::as_slice).unwrap_or_default() {
            if !old_outputs.contains(dependent) && affected.insert(dependent) {
                queue.push_back(dependent);
            }
        }
    }

    let mut plan = Plan::default();
    for &p in &affected {
        let mut refs = BTreeMap::new();
        for r in graph.get(p).into_iter().flatten() {
            if old_outputs.contains(r) {
                refs.insert(r.clone(), json!({ "replace": r }));
            } else if affected.contains(r.as_str()) {
                refs.insert(r.clone(), json!({ "graft": r }));
            }
        }
        plan.grafts.insert(p.to_string(), refs);
    }
    for r in roots {
        plan.roots.insert(r.clone(), affected.contains(r.as_str()));
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(edges: &[(&str, &[&str])]) -> Graph {
        edges.iter().map(|(p, rs)| (p.to_string(), rs.iter().map(|r| r.to_string()).collect())).collect()
    }

    #[test]
    fn only_paths_reaching_old_outputs_are_grafted() {
        // curl -> libssh2 -> openssl ; curl -> zstd (unaffected) ; openssl -> glibc
        let graph = g(&[
            ("curl", &["libssh2", "zstd", "openssl", "glibc"]),
            ("libssh2", &["openssl", "glibc"]),
            ("openssl", &["glibc"]),
            ("zstd", &["glibc"]),
            ("glibc", &[]),
            ("hello", &["glibc"]),
        ]);
        let old: BTreeSet<String> = ["openssl".to_string()].into();
        let p = plan(&graph, &["curl".into(), "hello".into()], &old);
        assert_eq!(p.grafts.keys().collect::<Vec<_>>(), ["curl", "libssh2"]);
        assert_eq!(
            p.grafts["curl"],
            BTreeMap::from([("libssh2".to_string(), json!({ "graft": "libssh2" })), ("openssl".to_string(), json!({ "replace": "openssl" }))])
        );
        assert_eq!(p.grafts["libssh2"], BTreeMap::from([("openssl".to_string(), json!({ "replace": "openssl" }))]));
        assert_eq!(p.roots, BTreeMap::from([("curl".to_string(), true), ("hello".to_string(), false)]));
    }

    #[test]
    fn multiple_outputs_and_cycles_through_old_outputs() {
        // zlib.dev -> zlib ; app -> zlib.dev (e.g. a pkg-config reference)
        let graph = g(&[("app", &["zlib-dev"]), ("zlib-dev", &["zlib"]), ("zlib", &[])]);
        let old: BTreeSet<String> = ["zlib".to_string(), "zlib-dev".to_string()].into();
        let p = plan(&graph, &["app".into()], &old);
        assert_eq!(p.grafts.keys().collect::<Vec<_>>(), ["app"]);
        assert_eq!(p.grafts["app"]["zlib-dev"], json!({ "replace": "zlib-dev" }));
    }

    #[test]
    fn path_info_formats() {
        let obj = json!({ "/nix/store/a-x": { "references": ["/nix/store/b-y", "/nix/store/a-x"] } });
        let list = json!([{ "path": "/nix/store/a-x", "references": ["b-y"] }]);
        let want: Graph = [("/nix/store/a-x".to_string(), ["/nix/store/b-y".to_string()].into())].into();
        assert_eq!(parse_path_info(&obj).unwrap(), want);
        assert_eq!(parse_path_info(&list).unwrap(), want);
    }
}
