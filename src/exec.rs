//! enewald's build executor: walks the derivation graph itself and decides, per
//! derivation, whether to build it or to *graft-import* its upstream twin.
//!
//! Two instantiations of the same config are compared: *new* (with the
//! config's replacements applied as a nixpkgs overlay, i.e. the full rebuild
//! cascade) and *old* (plain nixpkgs). Each changed derivation in the new graph
//! is paired with its twin in the old graph. Going through the graph in
//! dependency order, a changed derivation is:
//!
//! - **grafted** when every input that changed is *equivalent* to its twin:
//!   byte-identical modulo store paths (usable anywhere, even as a build tool),
//!   or ABI-compatible *and* referenced by the twin's outputs at run time (a
//!   linked library). The twin is substituted and imported under the new
//!   output path with its references rewritten (see `store::graft_import`).
//! - **built** otherwise (nix-daemon does the build). Afterwards it is compared
//!   with its twin to decide what its dependents may do: identical modulo store
//!   paths, ABI-compatible (exported symbols and headers), or changed.
//!
//! So a breaking change rebuilds only the layer that sees the break; the
//! cascade stops at the first layer whose own output or ABI is unchanged.
use crate::drv::{self, Drv, Graph};
use crate::store;
use anyhow::{Context, Result};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Same output as the twin, modulo store paths: safe anywhere.
    Identical,
    /// Same ABI as the twin: safe where it is linked at run time.
    Abi,
    /// Different (or no twin to compare with).
    Changed,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Identical => "identical",
            Level::Abi => "abi",
            Level::Changed => "changed",
        }
    }
    fn parse(s: &str) -> Option<Level> {
        Some(match s {
            "identical" => Level::Identical,
            "abi" => Level::Abi,
            "changed" => Level::Changed,
            _ => return None,
        })
    }
}

pub struct Opts {
    pub jobs: usize,
    pub keep_going: bool,
    pub dry_run: bool,
    /// false: plain scheduler, build everything that is missing (`--cutoff rebuild`)
    pub cutoff: bool,
    /// which build tools (inputs used only at build time) may change
    /// ABI-compatibly without their dependents being rebuilt
    pub trust_abi_tools: TrustTools,
}

/// Which ABI-compatible changes of build-time-only inputs are trusted, i.e.
/// let their dependents be grafted. A tool's behaviour can change without its
/// ABI changing, so this is a policy, not a fact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum TrustTools {
    /// rebuild the dependents of every such change
    None,
    /// trust curated build tools (interpreters, build systems, text tools):
    /// they change ABI-compatibly because a library they link changed (python3
    /// links openssl), and what they produce doesn't depend on it
    #[default]
    Known,
    /// trust every build-time input
    All,
}

/// Build tools trusted by `TrustTools::Known`, by pname. Compilers, linkers
/// and code generators are deliberately absent: their output is code.
const KNOWN_TOOLS: &[&str] = &[
    "python3", "python3-minimal", "perl", "cmake", "cmake-minimal", "meson", "ninja", "pkg-config",
    "pkg-config-wrapper", "pkgconf", "pkgconf-wrapper", "gnumake", "autoconf", "automake", "libtool",
    "gettext", "texinfo", "help2man", "bash", "bash-interactive", "coreutils", "gnused", "gnugrep",
    "gawk", "findutils", "diffutils", "patch", "file", "which", "gnutar", "gzip", "xz", "bzip2", "zstd",
    "unzip", "util-linux", "util-linux-minimal", "groff", "man-db", "xmlto", "docbook-xsl-nons",
    "libxslt", "asciidoc", "asciidoctor", "doxygen", "gtk-doc", "w3m", "git", "git-minimal", "curl", "curl-minimal",
    // meson cross files: data
    "crossfile.ini",
    // test frameworks: they run the check phase, they aren't in the output
    "cmocka", "CUnit", "gtest", "check",
];

/// Families of build tools: Python and Perl modules (setuptools, wheel,
/// sphinx, XML::Parser, ...) used to build, not linked.
const KNOWN_TOOL_PREFIXES: &[&str] = &["python3.", "perl5."];

/// Setup hooks (`wrap-python-hook`, `pytest-check-hook`, `udev-check-hook.sh`):
/// scripts that exist only to run during builds.
const KNOWN_TOOL_SUFFIXES: &[&str] = &["-hook", "-hook.sh"];

/// `name-1.2.3` -> `name` (up to the first `-` followed by a digit).
pub fn pname(name: &str) -> &str {
    let b = name.as_bytes();
    (0..b.len().saturating_sub(1))
        .find(|&i| b[i] == b'-' && b[i + 1].is_ascii_digit())
        .map_or(name, |i| &name[..i])
}

impl TrustTools {
    pub fn trusts(self, input_drv: &str) -> bool {
        match self {
            TrustTools::None => false,
            TrustTools::All => true,
            TrustTools::Known => {
                let p = pname(drv::store_name(input_drv));
                KNOWN_TOOLS.contains(&p)
                    || KNOWN_TOOL_PREFIXES.iter().any(|f| p.starts_with(f))
                    || KNOWN_TOOL_SUFFIXES.iter().any(|f| p.ends_with(f))
            }
        }
    }
}

/// What the executor did with one derivation.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub drv: String,
    pub action: &'static str, // "built" | "grafted" | "failed" | "blocked"
    pub level: Option<Level>,
    pub reason: String,
    pub seconds: f64,
}

pub struct Report {
    pub outcomes: Vec<Outcome>,
    pub todo: usize,
    pub twins: usize,
    pub seconds: f64,
}

impl Report {
    pub fn count(&self, action: &str) -> usize {
        self.outcomes.iter().filter(|o| o.action == action).count()
    }
    pub fn to_json(&self) -> Json {
        json!({
            "todo": self.todo,
            "twins": self.twins,
            "built": self.count("built"),
            "grafted": self.count("grafted"),
            "failed": self.count("failed"),
            "blocked": self.count("blocked"),
            "seconds": self.seconds,
            "derivations": self.outcomes.iter().map(|o| json!({
                "drv": o.drv, "action": o.action, "level": o.level.map(Level::as_str),
                "reason": o.reason, "seconds": o.seconds,
            })).collect::<Vec<_>>(),
        })
    }
}

// ---------------------------------------------------------------------------
// Twin matching (pure)

/// Pair each changed derivation of `new` with its twin in `old`, starting from
/// `pairs` (roots by package name, plus the replacements) and recursing into
/// inputs: an input of a changed derivation that is not among its twin's
/// inputs is paired with the unique twin input of the same name and requested
/// outputs. Unchanged derivations (present in both graphs) need no pairing.
pub fn match_twins(new: &Graph, old: &Graph, pairs: &[(String, String)]) -> BTreeMap<String, String> {
    let mut twins = BTreeMap::new();
    let mut todo: VecDeque<(String, String)> = pairs.iter().cloned().collect();
    // A replacement may carry another name (openssl-enewald-3.5.8 for
    // openssl-3.5.8): variants built from it (overrides elsewhere in nixpkgs)
    // and their recipes mention the new name. Compare names and skeletons
    // with the old names put back.
    let renames: Vec<(String, String)> = pairs
        .iter()
        .map(|(n, o)| (drv::store_name(n).to_string(), drv::store_name(o).to_string()))
        .filter(|(a, b)| a != b)
        .collect();
    let canon = |s: &str| -> String { renames.iter().fold(s.to_string(), |s, (a, b)| s.replace(a.as_str(), b)) };
    let skeleton_new = |d: &Drv| canon(&skeleton(d));
    while let Some((n, o)) = todo.pop_front() {
        // Unchanged derivations (in both graphs) need no twin, and each old
        // derivation is the twin of one new derivation at most. An old one
        // may still be in the new graph: deep flags change `curl`, while the
        // fetchers keep the plain one, which is then both the changed curl's
        // twin and an unchanged input elsewhere (see `rewrites_for`).
        if n == o || twins.contains_key(&n) || old.contains_key(&n) || twins.values().any(|v| *v == o) {
            continue;
        }
        let (Some(nd), Some(od)) = (new.get(&n), old.get(&o)) else { continue };
        twins.insert(n.clone(), o.clone());
        let extra_old: Vec<(&String, &BTreeSet<String>)> =
            od.input_drvs.iter().filter(|(k, _)| !nd.input_drvs.contains_key(*k)).collect();
        for (i, outs) in nd.input_drvs.iter().filter(|(k, _)| !od.input_drvs.contains_key(*k)) {
            let name = canon(drv::store_name(i));
            let cands: Vec<&String> =
                extra_old.iter().filter(|(k, o)| drv::store_name(k) == name && *o == outs).map(|(k, _)| *k).collect();
            // Ambiguous by name (cc-wrapper scripts, setup hooks): keep the
            // candidates whose recipe matches with store hashes masked out.
            let cands: Vec<&String> = if cands.len() > 1 {
                let sk = skeleton_new(&new[i]);
                cands.into_iter().filter(|c| old.get(*c).is_some_and(|d| skeleton(d) == sk)).collect()
            } else {
                cands
            };
            if let [c] = cands[..] {
                todo.push_back((i.clone(), c.clone()));
            }
        }
        if todo.is_empty() {
            // Global fallback for derivations reached some other way (hooks,
            // wrappers): a unique old-only derivation of the same name, broken
            // by masked recipe when ambiguous.
            let taken: BTreeSet<&String> = twins.values().collect();
            let mut by_name: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
            for k in old.keys().filter(|k| !new.contains_key(*k) && !taken.contains(k)) {
                by_name.entry(drv::store_name(k)).or_default().push(k);
            }
            for n in new.keys().filter(|n| !old.contains_key(*n) && !twins.contains_key(*n)) {
                let Some(cands) = by_name.get(canon(drv::store_name(n)).as_str()) else { continue };
                let cands: Vec<&String> = if cands.len() > 1 {
                    let sk = skeleton_new(&new[n]);
                    cands.iter().copied().filter(|c| skeleton(&old[*c]) == sk).collect()
                } else {
                    cands.clone()
                };
                if let [c] = cands[..] {
                    todo.push_back((n.clone(), c.clone()));
                }
            }
        }
    }
    twins
}

/// The old -> new rewrites for one derivation: all of `global` except the
/// outputs of inputs it uses unchanged (an old derivation can be a twin and
/// still be used as is elsewhere in the new graph).
pub fn rewrites_for(nd: &Drv, new: &Graph, old: &Graph, global: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let kept = kept_outputs(nd, new, old);
    global.iter().filter(|(k, _)| !kept.contains(k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Basenames of the outputs of `nd`'s inputs that are in both graphs.
fn kept_outputs<'a>(nd: &Drv, new: &'a Graph, old: &Graph) -> BTreeSet<&'a str> {
    nd.input_drvs
        .keys()
        .filter(|i| old.contains_key(*i))
        .filter_map(|i| new.get(i))
        .flat_map(|d| d.outputs.values().map(|p| store::basename(p)))
        .collect()
}

/// Blank the digests in Python `RECORD` lines (`<path>,sha256=<43 chars>,<size>`).
pub fn mask_record_digests(bytes: &mut [u8]) {
    const P: &[u8] = b",sha256=";
    let finder = memchr::memmem::Finder::new(P);
    let mut at = 0;
    while let Some(i) = finder.find(&bytes[at..]) {
        let start = at + i + P.len();
        let end = start + 43;
        if end < bytes.len()
            && bytes[end] == b','
            && bytes[start..end].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        {
            bytes[start..end].fill(b'_');
        }
        at = start;
    }
}

/// A derivation's recipe with every store hash masked: equal for twins whose
/// only differences are store paths.
pub fn skeleton(d: &Drv) -> String {
    let mut s = format!("{}\0{}\0{}", d.system, d.builder, d.args.join("\0"));
    for (k, v) in &d.env {
        s.push_str(&format!("\0{k}={v}"));
    }
    for i in &d.input_srcs {
        s.push_str(&format!("\0src={i}"));
    }
    for (i, o) in &d.input_drvs {
        s.push_str(&format!("\0in={}:{}", drv::store_name(i), o.iter().cloned().collect::<Vec<_>>().join(",")));
    }
    mask_hashes(&s)
}

fn mask_hashes(s: &str) -> String {
    const P: &str = "/nix/store/";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(P) {
        let after = &rest[i + P.len()..];
        out.push_str(&rest[..i + P.len()]);
        if after.len() >= 32 && after.as_bytes()[..32].iter().all(u8::is_ascii_alphanumeric) {
            out.push('*');
            rest = &after[32..];
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Graft decision (pure)

/// Does `n` differ from its twin `t` only through store paths (inputs and
/// outputs)? `to_old` maps new basenames to old ones. A patched source, a
/// changed flag or build script means different code: never graftable.
pub fn same_recipe(n: &Drv, t: &Drv, to_old: &BTreeMap<String, String>) -> bool {
    // (lengths may change: a replacement with a longer version string)
    let map = |s: &str| -> String { store::replace_names(s, to_old) };
    let inputs: BTreeMap<String, &BTreeSet<String>> = n.input_drvs.iter().map(|(k, v)| (map(k), v)).collect();
    n.system == t.system
        && n.input_srcs == t.input_srcs
        && map(&n.builder) == t.builder
        && n.args.len() == t.args.len()
        && n.args.iter().zip(&t.args).all(|(a, b)| &map(a) == b)
        && n.env.len() == t.env.len()
        && n.env.iter().all(|(k, v)| t.env.get(k).is_some_and(|tv| &map(v) == tv))
        && inputs.len() == t.input_drvs.len()
        && inputs.iter().all(|(k, v)| t.input_drvs.get(k) == Some(*v))
}

/// old output path -> (its derivation in the old graph, level of its new counterpart)
pub type RefOwner<'a> = dyn Fn(&str) -> Option<(String, Option<Level>)> + 'a;

/// Everything the graft decision needs to know about one changed derivation.
pub struct GraftCheck<'a> {
    pub n: &'a Drv,
    pub t: &'a Drv,
    /// twin of each changed input of `n` (None: no twin)
    pub changed_inputs: Vec<(String, Option<String>, Level)>,
    /// run-time references of the twin's outputs
    pub t_refs: &'a BTreeSet<String>,
    /// old output path -> (owner in the old graph, its new counterpart, level)
    pub ref_owner: &'a RefOwner<'a>,
    /// basename rewrites that are possible (equal lengths)
    pub mappable: &'a dyn Fn(&str) -> bool,
    /// which ABI-compatible changes of inputs used only at build time to accept
    pub trust_abi_tools: TrustTools,
}

/// Ok(level of the graft) or Err(why it must be built).
pub fn graft_decision(c: &GraftCheck) -> std::result::Result<Level, String> {
    if c.n.outputs.keys().ne(c.t.outputs.keys()) {
        return Err("outputs differ from the twin".into());
    }
    for (o, p) in &c.n.outputs {
        if !(c.mappable)(&c.t.outputs[o]) || p.is_empty() {
            return Err(format!("output {o}: store name length differs from the twin"));
        }
    }
    let mut level = Level::Identical;
    for (input, twin, l) in &c.changed_inputs {
        let Some(twin) = twin else { return Err(format!("input {} has no twin", drv::store_name(input))) };
        if !c.t.input_drvs.contains_key(twin) {
            return Err(format!("input {} is not an input of the twin", drv::store_name(input)));
        }
        match l {
            Level::Identical => {}
            Level::Abi => {
                // Only safe where the library is linked: one of its outputs must
                // be a run-time reference of the twin, and nothing static.
                if c.n.outputs.contains_key("static") {
                    return Err("has a static output".into());
                }
                let linked = c.t_refs.iter().any(|r| (c.ref_owner)(r).is_some_and(|(owner, _)| &owner == twin));
                if !linked && !c.trust_abi_tools.trusts(input) {
                    let hint = match c.trust_abi_tools {
                        TrustTools::Known => " (not a known build tool; --trust-abi-tools all)",
                        _ => "",
                    };
                    return Err(format!("{} changed ABI-compatibly but is only used at build time{hint}", drv::store_name(input)));
                }
                // A linked library makes the graft ABI-level. A trusted tool
                // doesn't: by the trust, the output is the twin's, so it stays
                // identical (modulo paths), and its own dependents can trust
                // it as such instead of rebuilding.
                if linked {
                    level = Level::Abi;
                }
            }
            Level::Changed => return Err(format!("input {} changed", drv::store_name(input))),
        }
    }
    // Every run-time reference into the changed part of the graph must point at
    // something equivalent, and be rewritable.
    for r in c.t_refs {
        if c.t.outputs.values().any(|o| o == r) {
            continue;
        }
        if let Some((owner, l)) = (c.ref_owner)(r) {
            match l {
                None => {} // unchanged
                Some(Level::Changed) => return Err(format!("references {} which changed", drv::store_name(&owner))),
                Some(l) => {
                    if !(c.mappable)(r) {
                        return Err(format!("reference {} can't be rewritten (name length)", store::basename(r)));
                    }
                    level = level.max(l);
                }
            }
        }
    }
    let n_inputs = c.n.input_drvs.len();
    if n_inputs != c.t.input_drvs.len() {
        return Err("different number of inputs than the twin".into());
    }
    Ok(level)
}

// ---------------------------------------------------------------------------
// Scheduler

struct State {
    new: Graph,
    old: Graph,
    twins: BTreeMap<String, String>,
    /// old output basename -> new output basename, or an alias of the new
    /// output when the lengths differ
    rewrites: BTreeMap<String, String>,
    /// alias basename -> the new output path it links to (store::ensure_alias)
    aliases: BTreeMap<String, String>,
    /// old output path -> old derivation
    old_owner: BTreeMap<String, String>,
    /// old drv -> new drv
    paired: BTreeMap<String, String>,
    /// new basename -> old basename, for derivations and their outputs
    to_old: BTreeMap<String, String>,
    trust_abi_tools: TrustTools,
    levels: BTreeMap<String, Level>,
    cache: BTreeMap<String, String>,
}

fn cache_path(name: &str) -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache"));
    base.join("enewald").join(name)
}

fn load_json_map(name: &str) -> BTreeMap<String, Json> {
    std::fs::read(cache_path(name))
        .ok()
        .and_then(|b| serde_json::from_slice::<BTreeMap<String, Json>>(&b).ok())
        .unwrap_or_default()
}

fn save_json_map(name: &str, m: &BTreeMap<String, Json>) {
    let p = cache_path(name);
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = p.with_extension("tmp");
    if std::fs::write(&tmp, serde_json::to_vec(m).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
}

/// Compare a realised derivation `n` with its twin `t` (substituting the
/// twin, or building it when it isn't cached). `rewrites` maps old to new
/// basenames. Runs on a worker thread: it only reads.
fn compare(n: &str, nd: &Drv, t: &str, td: &Drv, rewrites: &BTreeMap<String, String>) -> Result<Level> {
    if nd.fixed_output {
        return Ok(Level::Identical);
    }
    // Build the twin if it can't be substituted (bootstrap intermediates
    // aren't cached): one extra build keeps the cutoff working.
    let twin_outs: Vec<&str> = td.outputs.values().map(String::as_str).collect();
    let _ = store::realise(twin_outs.iter().copied());
    if store::valid(twin_outs.iter().copied())?.len() != twin_outs.len() {
        store::realise([t]).context("building the twin")?;
        let ok = store::valid(twin_outs.iter().copied())?;
        if ok.len() != twin_outs.len() {
            anyhow::bail!(
                "twin {} outputs still missing after realising it: {:?}",
                drv::store_name(t),
                twin_outs.iter().filter(|o| !ok.contains(**o)).collect::<Vec<_>>()
            );
        }
    }
    let mut identical = nd.outputs.keys().eq(td.outputs.keys());
    for (o, p) in &nd.outputs {
        if !identical {
            break;
        }
        let Some(tp) = td.outputs.get(o) else { break };
        let mut tn = store::nar_dump(tp).with_context(|| format!("compare {}: dumping the twin", drv::store_name(n)))?;
        // the twin with every known old -> new rewrite applied
        if store::rewrite(&mut tn, rewrites).is_err() {
            identical = false;
            break;
        }
        let mut own = store::nar_dump(p)?;
        identical = tn == own || {
            // Python wheels list sha256 digests of their files in
            // `*.dist-info/RECORD`; files with store paths in them make
            // those digests differ even when nothing else does.
            mask_record_digests(&mut tn);
            mask_record_digests(&mut own);
            tn == own
        };
    }
    if identical {
        return Ok(Level::Identical);
    }
    let outs = |d: &Drv| -> Vec<PathBuf> {
        d.outputs.iter().filter(|(o, _)| o.as_str() != "static").map(|(_, p)| PathBuf::from(p)).collect()
    };
    let (fo, fnew) = rayon::join(|| crate::abi::fingerprint(&outs(td)), || crate::abi::fingerprint(&outs(nd)));
    let (fo, fnew) = (fo?, fnew?);
    if fo.libraries.is_empty() && fo.headers.is_empty() {
        return Ok(Level::Changed); // a program: no ABI to compare
    }
    Ok(if crate::abi::diff(&fo, &fnew).compatible() { Level::Abi } else { Level::Changed })
}

impl State {
    /// Level of a derivation's output relative to its twin; None = unchanged.
    fn level(&mut self, n: &str) -> Result<Option<Level>> {
        if self.old.contains_key(n) || !self.new.contains_key(n) {
            return Ok(None);
        }
        if let Some(l) = self.levels.get(n) {
            return Ok(Some(*l));
        }
        // A fixed-output derivation's output is pinned by its hash: whatever
        // changed in how it's fetched, the result is the same path.
        if self.new[n].fixed_output {
            return Ok(Some(Level::Identical));
        }
        let Some(t) = self.twins.get(n).cloned() else {
            self.levels.insert(n.to_string(), Level::Changed);
            return Ok(Some(Level::Changed));
        };
        let key = format!("{n}|{t}");
        if let Some(l) = self.cache.get(&key).and_then(|s| Level::parse(s)) {
            self.levels.insert(n.to_string(), l);
            return Ok(Some(l));
        }
        // Valid already (an earlier run built or grafted it, or substitutable:
        // Nix fetches what it doesn't build, often only some outputs): compare
        // now. Realising output paths only substitutes, it never builds.
        // Not built yet: nothing to compare, treat as changed.
        let outs: Vec<String> = self.new[n].outputs.values().cloned().collect();
        let valid = store::valid(outs.iter().map(String::as_str))?;
        if valid.len() != outs.len() {
            let missing = outs.iter().filter(|o| !valid.contains(*o)).map(String::as_str);
            let _ = store::realise(missing);
            if store::valid(outs.iter().map(String::as_str))?.len() != outs.len() {
                return Ok(Some(Level::Changed));
            }
        }
        let l = self.compare(n, &t)?;
        self.levels.insert(n.to_string(), l);
        self.cache.insert(key, l.as_str().into());
        Ok(Some(l))
    }

    fn compare(&self, n: &str, t: &str) -> Result<Level> {
        compare(n, &self.new[n], t, &self.old[t], &rewrites_for(&self.new[n], &self.new, &self.old, &self.rewrites))
    }

    fn try_graft(&mut self, n: &str) -> Result<std::result::Result<Level, String>> {
        let Some(t) = self.twins.get(n).cloned() else { return Ok(Err("no twin".into())) };
        let nd = self.new[n].clone();
        let td = self.old[&t].clone();
        if nd.fixed_output {
            return Ok(Err("fixed-output".into()));
        }
        if !same_recipe(&nd, &td, &self.to_old) {
            return Ok(Err("recipe differs from the twin (sources, flags or build script)".into()));
        }
        // Levels of changed inputs (computing them for inputs valid from earlier runs).
        let mut changed_inputs = Vec::new();
        for i in nd.input_drvs.keys().filter(|i| !td.input_drvs.contains_key(*i)) {
            let l = self.level(i)?.unwrap_or(Level::Identical);
            changed_inputs.push((i.clone(), self.twins.get(i).cloned(), l));
        }
        let claim_inputs: Json = changed_inputs
            .iter()
            .map(|(i, t, l)| json!({ "drv": i, "twin": t, "level": l.as_str() }))
            .collect::<Vec<_>>()
            .into();
        if let Some((i, _, _)) = changed_inputs.iter().find(|(_, _, l)| *l == Level::Changed) {
            return Ok(Err(format!("input {} changed", drv::store_name(i))));
        }
        let twin_outs: Vec<&str> = td.outputs.values().map(String::as_str).collect();
        let _ = store::realise(twin_outs.iter().copied());
        if store::valid(twin_outs.iter().copied())?.len() != twin_outs.len() {
            return Ok(Err("the twin is not in the binary cache".into()));
        }
        let refs = store::references(td.outputs.values().map(String::as_str))?;
        let t_refs: BTreeSet<String> = refs.values().flatten().cloned().collect();
        // levels of everything the twin references (owners in the old graph)
        let mut owner_level: BTreeMap<String, (String, Option<Level>)> = BTreeMap::new();
        let rewrites = rewrites_for(&nd, &self.new, &self.old, &self.rewrites);
        let kept: BTreeSet<String> = kept_outputs(&nd, &self.new, &self.old).into_iter().map(String::from).collect();
        for r in &t_refs {
            if td.outputs.values().any(|o| o == r) {
                continue; // the twin's own outputs (dev -> out): the graft itself
            }
            if let Some(owner) = self.old_owner.get(r).cloned() {
                // an input this derivation also uses unchanged
                let l = if kept.contains(store::basename(r)) { None } else { match self.paired.get(&owner).cloned() {
                    Some(newd) => self.level(&newd)?,
                    None => None,
                } };
                owner_level.insert(r.clone(), (owner, l));
            }
        }
        let decision = graft_decision(&GraftCheck {
            n: &nd,
            t: &td,
            changed_inputs,
            t_refs: &t_refs,
            ref_owner: &|r| owner_level.get(r).cloned(),
            mappable: &|p| rewrites.contains_key(store::basename(p)),
            trust_abi_tools: self.trust_abi_tools,
        });
        let level = match decision {
            Ok(l) => l,
            Err(e) => return Ok(Err(e)),
        };
        // Aliases the rewritten references go through must exist first.
        for r in &t_refs {
            if let Some(target) = rewrites.get(store::basename(r)).and_then(|a| self.aliases.get(a).map(|t| (a, t))) {
                store::ensure_alias(&format!("/nix/store/{}", target.0), target.1)?;
            }
        }
        store::graft_import(&td.outputs, &nd.outputs, n, &rewrites)?;
        // The output was never built: record why it's trusted (src/claims.rs).
        for (o, path) in &nd.outputs {
            if let Some(tp) = td.outputs.get(o) {
                crate::claims::record(crate::claims::graft_claim(
                    path, o, n, (&t, tp), level.as_str(), claim_inputs.clone(),
                    json!(rewrites),
                ));
            }
        }
        Ok(Ok(level))
    }
}

/// Build `roots` (derivation paths of the new graph). `pairs` are (new, old)
/// derivations known to be twins: the packages by name and the replacements.
/// `seeds` are the replaced derivations themselves (always built).
pub fn run(
    roots: &[String],
    old_roots: &[String],
    pairs: &[(String, String)],
    seeds: &BTreeSet<String>,
    opts: &Opts,
) -> Result<Report> {
    let start = Instant::now();
    let new = drv::load_graph(roots.iter().map(String::as_str))?;
    let old = drv::load_graph(old_roots.iter().chain(pairs.iter().map(|(_, o)| o)).map(String::as_str))?;
    let twins = if opts.cutoff { match_twins(&new, &old, pairs) } else { BTreeMap::new() };
    let mut rewrites = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    let mut paired = BTreeMap::new();
    let mut to_old = BTreeMap::new();
    for (n, o) in &twins {
        paired.insert(o.clone(), n.clone());
        to_old.insert(store::basename(n).to_string(), store::basename(o).to_string());
        for (out, np) in &new[n].outputs {
            if let Some(op) = old[o].outputs.get(out) {
                to_old.insert(store::basename(np).to_string(), store::basename(op).to_string());
            }
        }
        for (out, op) in &old[o].outputs {
            if let Some(np) = new[n].outputs.get(out) {
                let (a, b) = (store::basename(op), store::basename(np));
                if a.is_empty() || b.is_empty() {
                    continue;
                }
                if a.len() == b.len() {
                    rewrites.insert(a.to_string(), b.to_string());
                } else {
                    // A version string of another length: rewrite to an alias
                    // of the old length that links to the new output.
                    let alias = store::alias_basename(a, b);
                    aliases.insert(alias.clone(), np.clone());
                    rewrites.insert(a.to_string(), alias);
                }
            }
        }
    }
    let old_owner: BTreeMap<String, String> =
        old.iter().flat_map(|(d, x)| x.outputs.values().map(move |p| (p.clone(), d.clone()))).collect();

    // What needs work: derivations whose outputs are neither valid nor substitutable.
    let todo: BTreeSet<String> = crate::nix::dry_run_paths(roots.iter().map(String::as_str))?.builds.into_iter().collect();
    let durations = load_json_map("durations.json");
    let estimate = |d: &str| -> f64 {
        durations.get(drv::store_name(d)).and_then(Json::as_f64).unwrap_or(if twins.contains_key(d) { 30.0 } else { 60.0 })
    };
    // Critical path: a derivation's priority is its duration plus the longest
    // chain of to-do dependents after it.
    let order = drv::topo_order(&new);
    let mut rdeps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, d) in &new {
        for i in d.input_drvs.keys() {
            rdeps.entry(i.clone()).or_default().push(k.clone());
        }
    }
    let mut prio: BTreeMap<String, f64> = BTreeMap::new();
    for k in order.iter().rev() {
        let after = rdeps.get(k).into_iter().flatten().filter_map(|r| prio.get(r)).fold(0.0f64, |a, b| a.max(*b));
        prio.insert(k.clone(), if todo.contains(k) { estimate(k) } else { 0.0 } + after);
    }

    let mut st = State {
        new,
        old,
        twins,
        rewrites,
        aliases,
        old_owner,
        paired,
        to_old,
        trust_abi_tools: opts.trust_abi_tools,
        levels: BTreeMap::new(),
        cache: load_json_map("equivalence.json").into_iter().filter_map(|(k, v)| Some((k, v.as_str()?.to_string()))).collect(),
    };
    let twins_in_todo = todo.iter().filter(|d| st.twins.contains_key(*d)).count();
    if opts.dry_run {
        return Ok(Report { outcomes: vec![], todo: todo.len(), twins: twins_in_todo, seconds: start.elapsed().as_secs_f64() });
    }

    let mut waiting: BTreeMap<String, BTreeSet<String>> = todo
        .iter()
        .map(|d| (d.clone(), st.new[d].input_drvs.keys().filter(|i| todo.contains(*i)).cloned().collect()))
        .collect();
    let mut outcomes: Vec<Outcome> = Vec::new();
    let mut new_durations = durations.clone();
    // (derivation, build result, seconds, comparison with the twin)
    type Done = (String, Result<()>, f64, Option<Result<Level>>);
    let (tx, rx) = mpsc::channel::<Done>();
    let rewrites = std::sync::Arc::new(st.rewrites.clone());
    let mut running = 0usize;
    let mut failed: BTreeSet<String> = BTreeSet::new();
    let mut build_reason: BTreeMap<String, String> = BTreeMap::new();

    loop {
        // Blocked by failures: drop them (with --keep-going), or stop.
        let blocked: Vec<String> =
            waiting.iter().filter(|(_, deps)| deps.iter().any(|d| failed.contains(d))).map(|(k, _)| k.clone()).collect();
        for b in blocked {
            waiting.remove(&b);
            failed.insert(b.clone());
            outcomes.push(Outcome { drv: b, action: "blocked", level: None, reason: "an input failed".into(), seconds: 0.0 });
        }
        // Ready derivations by priority: graft (locally, no slot needed) or
        // hand to a build slot. Grafts unblock more derivations: repeat.
        let mut progressed = true;
        while progressed {
            progressed = false;
            let mut ready: Vec<String> =
                waiting.iter().filter(|(_, deps)| deps.is_empty()).map(|(k, _)| k.clone()).collect();
            ready.sort_by(|a, b| prio[b].total_cmp(&prio[a]));
            for d in ready {
                if !build_reason.contains_key(&d) {
                    let t0 = Instant::now();
                    let reason = if seeds.contains(&d) {
                        "replaced package".to_string()
                    } else if !opts.cutoff {
                        "missing".to_string()
                    } else if !st.twins.contains_key(&d) {
                        "no twin".to_string()
                    } else {
                        match st.try_graft(&d) {
                            Ok(Ok(level)) => {
                                eprintln!("enewald: grafted {} [{}]", drv::store_name(&d), level.as_str());
                                st.levels.insert(d.clone(), level);
                                outcomes.push(Outcome {
                                    drv: d.clone(),
                                    action: "grafted",
                                    level: Some(level),
                                    reason: "inputs equivalent to the twin's".into(),
                                    seconds: t0.elapsed().as_secs_f64(),
                                });
                                waiting.remove(&d);
                                for deps in waiting.values_mut() {
                                    deps.remove(&d);
                                }
                                progressed = true;
                                continue;
                            }
                            Ok(Err(why)) => why,
                            Err(e) => format!("graft failed: {e:#}"),
                        }
                    };
                    build_reason.insert(d.clone(), reason);
                }
                if running >= opts.jobs {
                    continue;
                }
                waiting.remove(&d);
                let reason = build_reason[&d].clone();
                outcomes.push(Outcome { drv: d.clone(), action: "built", level: None, reason, seconds: 0.0 });
                let tx = tx.clone();
                running += 1;
                eprintln!("enewald: building {} ({})", drv::store_name(&d), outcomes.last().map(|o| o.reason.as_str()).unwrap_or(""));
                // Compare with the twin afterwards only if a derivation still to
                // do depends on the answer (it decides whether that one can be
                // grafted); the comparison may build the twin, so it runs in
                // this build's slot, off the scheduler thread.
                let needed = opts.cutoff
                    && rdeps.get(&d).is_some_and(|rs| rs.iter().any(|r| waiting.contains_key(r)));
                let cmp = st.twins.get(&d).filter(|_| needed).map(|t| {
                    let rw = rewrites_for(&st.new[&d], &st.new, &st.old, &rewrites);
                    (st.new[&d].clone(), t.clone(), st.old[t].clone(), rw)
                });
                std::thread::spawn(move || {
                    let t0 = Instant::now();
                    let r = store::realise([d.as_str()]).map(drop);
                    let secs = t0.elapsed().as_secs_f64();
                    let level = match (&r, cmp) {
                        (Ok(()), Some((nd, t, td, rw))) => Some(compare(&d, &nd, &t, &td, &rw)),
                        _ => None,
                    };
                    let _ = tx.send((d, r, secs, level));
                });
            }
        }
        if running == 0 {
            break;
        }
        let (d, r, secs, cmp) = rx.recv().expect("worker channel");
        running -= 1;
        let o = outcomes.iter_mut().rev().find(|o| o.drv == d).expect("outcome recorded at dispatch");
        o.seconds = secs;
        match r {
            Ok(()) => {
                new_durations.insert(drv::store_name(&d).to_string(), json!(secs));
                match cmp {
                    Some(c) => {
                        let l = c.unwrap_or_else(|e| {
                            eprintln!("enewald: comparing {} with its twin: {e:#}", drv::store_name(&d));
                            Level::Changed
                        });
                        if let Some(t) = st.twins.get(&d) {
                            st.cache.insert(format!("{d}|{t}"), l.as_str().into());
                        }
                        st.levels.insert(d.clone(), l);
                        o.level = Some(l);
                        eprintln!("enewald: built {} in {secs:.0}s: {} vs its twin", drv::store_name(&d), l.as_str());
                        save_json_map("equivalence.json", &st.cache.iter().map(|(k, v)| (k.clone(), json!(v))).collect());
                    }
                    None => {
                        // Not compared (no twin, or nothing left depends on it).
                        st.levels.insert(d.clone(), Level::Changed);
                        eprintln!("enewald: built {} in {secs:.0}s", drv::store_name(&d));
                    }
                }
                for deps in waiting.values_mut() {
                    deps.remove(&d);
                }
            }
            Err(e) => {
                o.action = "failed";
                o.reason = format!("{e:#}");
                failed.insert(d.clone());
                if !opts.keep_going {
                    eprintln!("enewald: {} failed; waiting for running builds", drv::store_name(&d));
                    waiting.clear();
                }
            }
        }
    }
    save_json_map("durations.json", &new_durations);
    save_json_map("equivalence.json", &st.cache.iter().map(|(k, v)| (k.clone(), json!(v))).collect());
    Ok(Report { outcomes, todo: todo.len(), twins: twins_in_todo, seconds: start.elapsed().as_secs_f64() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str, inputs: &[&str], outs: &[&str]) -> Drv {
        Drv {
            outputs: outs.iter().map(|o| (o.to_string(), format!("/nix/store/{:0>32}-{name}-{o}", name.len()))).collect(),
            input_drvs: inputs.iter().map(|i| (i.to_string(), BTreeSet::from(["out".to_string()]))).collect(),
            input_srcs: BTreeSet::new(),
            system: String::new(),
            builder: String::new(),
            args: vec![],
            env: BTreeMap::new(),
            name: name.into(),
            fixed_output: false,
            output_hash: None,
        }
    }
    fn p(h: char, name: &str) -> String {
        format!("/nix/store/{}-{name}.drv", h.to_string().repeat(32))
    }

    #[test]
    fn twins_follow_changed_inputs_by_name() {
        // new: app -> lib' -> zlib'   old: app0 -> lib -> zlib ; cc unchanged
        let (zn, zo, ln, lo, an, ao, cc) = (p('a', "zlib"), p('b', "zlib"), p('c', "lib"), p('d', "lib"), p('e', "app"), p('f', "app"), p('g', "cc"));
        let new: Graph = [(zn.clone(), d("zlib", &[&cc], &["out"])), (ln.clone(), d("lib", &[&zn, &cc], &["out"])), (an.clone(), d("app", &[&ln, &cc], &["out"])), (cc.clone(), d("cc", &[], &["out"]))].into_iter().collect();
        let old: Graph = [(zo.clone(), d("zlib", &[&cc], &["out"])), (lo.clone(), d("lib", &[&zo, &cc], &["out"])), (ao.clone(), d("app", &[&lo, &cc], &["out"])), (cc.clone(), d("cc", &[], &["out"]))].into_iter().collect();
        let t = match_twins(&new, &old, &[(an.clone(), ao.clone())]);
        assert_eq!(t[&an], ao);
        assert_eq!(t[&ln], lo);
        assert_eq!(t[&zn], zo);
        assert!(!t.contains_key(&cc), "unchanged derivations need no twin");
    }

    #[test]
    fn ambiguous_names_are_broken_by_recipe() {
        let (a1, a2, b1, b2, rn, ro) = (p('a', "x"), p('b', "x"), p('c', "x"), p('d', "x"), p('e', "r"), p('f', "r"));
        let x = |h: char, body: &str| {
            let mut v = d("x", &[], &["out"]);
            v.env.insert("text".into(), format!("{body} /nix/store/{}-dep", h.to_string().repeat(32)));
            v
        };
        let new: Graph = [(rn.clone(), d("r", &[&a1, &a2], &["out"])), (a1.clone(), x('1', "one")), (a2.clone(), x('2', "two"))].into_iter().collect();
        let old: Graph = [(ro.clone(), d("r", &[&b1, &b2], &["out"])), (b1.clone(), x('3', "two")), (b2.clone(), x('4', "one"))].into_iter().collect();
        let t = match_twins(&new, &old, &[(rn, ro)]);
        assert_eq!(t[&a1], b2);
        assert_eq!(t[&a2], b1);
    }

    #[test]
    fn a_twin_may_also_be_used_unchanged() {
        // deep flags: git' -> curl' (gnutls), while fetcher -> curl (plain)
        // stays in the new graph; old: git -> curl.
        let (gn, go, cn, co, f) = (p('a', "git"), p('b', "git"), p('c', "curl"), p('d', "curl"), p('e', "fetcher"));
        let mut curl_new = d("curl", &[], &["out"]);
        curl_new.outputs.insert("out".into(), format!("/nix/store/{}-curl-out", "9".repeat(32)));
        let curl_old = d("curl", &[], &["out"]);
        let old_out = store::basename(&curl_old.outputs["out"]).to_string();
        let new: Graph = [
            (gn.clone(), d("git", &[&cn, &f], &["out"])),
            (cn.clone(), curl_new.clone()),
            (co.clone(), curl_old.clone()),
            (f.clone(), d("fetcher", &[&co], &["out"])),
        ]
        .into_iter()
        .collect();
        let old: Graph = [(go.clone(), d("git", &[&co, &f], &["out"])), (co.clone(), curl_old), (f.clone(), d("fetcher", &[&co], &["out"]))]
            .into_iter()
            .collect();
        let t = match_twins(&new, &old, &[(gn.clone(), go.clone())]);
        assert_eq!(t[&cn], co, "the changed curl pairs with the plain one");
        assert_eq!(t.len(), 2);
        let global: BTreeMap<String, String> =
            [(old_out.clone(), store::basename(&curl_new.outputs["out"]).to_string())].into_iter().collect();
        // git' uses curl' only: the rewrite applies; a derivation that still
        // uses the plain curl keeps it.
        assert!(rewrites_for(&new[&gn], &new, &old, &global).contains_key(&old_out));
        let user = d("user", &[&co], &["out"]);
        assert!(rewrites_for(&user, &new, &old, &global).is_empty());
    }

    #[test]
    fn unreached_derivations_pair_globally() {
        // hook' is only an input of app', but app's twin uses no hook at all
        let (hn, ho, an, ao) = (p('a', "hook"), p('b', "hook"), p('c', "app"), p('d', "app"));
        let new: Graph = [(an.clone(), d("app", &[&hn], &["out"])), (hn.clone(), d("hook", &[], &["out"]))].into_iter().collect();
        let old: Graph = [(ao.clone(), d("app", &[], &["out"])), (ho.clone(), d("hook", &[], &["out"]))].into_iter().collect();
        let t = match_twins(&new, &old, &[(an, ao)]);
        assert_eq!(t[&hn], ho);
    }

    #[test]
    fn ambiguous_names_are_not_paired() {
        let (a1, a2, b1, b2, rn, ro) = (p('a', "x"), p('b', "x"), p('c', "x"), p('d', "x"), p('e', "r"), p('f', "r"));
        let new: Graph = [(rn.clone(), d("r", &[&a1, &a2], &["out"])), (a1.clone(), d("x", &[], &["out"])), (a2.clone(), d("x", &[], &["out"]))].into_iter().collect();
        let old: Graph = [(ro.clone(), d("r", &[&b1, &b2], &["out"])), (b1.clone(), d("x", &[], &["out"])), (b2.clone(), d("x", &[], &["out"]))].into_iter().collect();
        let t = match_twins(&new, &old, &[(rn.clone(), ro)]);
        assert_eq!(t.len(), 1);
    }

    fn check(changed: Level, linked: bool, ref_level: Option<Level>) -> std::result::Result<Level, String> {
        let n = d("app", &["/new-zlib.drv"], &["out"]);
        let mut t = d("app", &["/old-zlib.drv"], &["out"]);
        t.outputs.insert("out".into(), "/nix/store/old-app".into());
        let refs: BTreeSet<String> = if linked { BTreeSet::from(["/nix/store/old-zlib".to_string()]) } else { BTreeSet::new() };
        let owner = move |r: &str| (r == "/nix/store/old-zlib").then(|| ("/old-zlib.drv".to_string(), ref_level));
        graft_decision(&GraftCheck {
            n: &n,
            t: &t,
            changed_inputs: vec![("/new-zlib.drv".into(), Some("/old-zlib.drv".into()), changed)],
            t_refs: &refs,
            ref_owner: &owner,
            mappable: &|_| true,
            trust_abi_tools: TrustTools::None,
        })
    }

    #[test]
    fn recipes_must_match_modulo_paths() {
        let mut n = d("app", &["/nix/store/new-zlib.drv"], &["out"]);
        let mut t = d("app", &["/nix/store/old-zlib.drv"], &["out"]);
        n.env.insert("buildInputs".into(), "/nix/store/new-zlib-out".into());
        t.env.insert("buildInputs".into(), "/nix/store/old-zlib-out".into());
        let to_old = BTreeMap::from([
            ("new-zlib.drv".to_string(), "old-zlib.drv".to_string()),
            ("new-zlib-out".to_string(), "old-zlib-out".to_string()),
        ]);
        assert!(same_recipe(&n, &t, &to_old));
        // a patch (input source) or a flag: different code
        n.input_srcs.insert("/nix/store/x-fix.patch".into());
        assert!(!same_recipe(&n, &t, &to_old));
        n.input_srcs.clear();
        n.env.insert("withFoo".into(), "1".into());
        assert!(!same_recipe(&n, &t, &to_old));
    }

    #[test]
    fn record_digests_are_masked() {
        let line = |d: &str| format!("../../../bin/wheel,sha256={d},271\n").into_bytes();
        let (mut a, mut b) = (line(&"a".repeat(43)), line(&"b".repeat(43)));
        mask_record_digests(&mut a);
        mask_record_digests(&mut b);
        assert_eq!(a, b);
        let mut short = b"x,sha256=abc,1".to_vec();
        mask_record_digests(&mut short);
        assert_eq!(&short, b"x,sha256=abc,1");
    }

    #[test]
    fn pnames() {
        assert_eq!(pname("python3-3.13.7"), "python3");
        assert_eq!(pname("python3.13-setuptools-80.9.0"), "python3.13-setuptools");
        assert_eq!(pname("pkg-config-wrapper-0.29.2"), "pkg-config-wrapper");
        assert_eq!(pname("bootstrap-tools"), "bootstrap-tools");
        assert_eq!(pname("openssl-3.5.8-dev"), "openssl");
    }

    #[test]
    fn graft_decisions() {
        // ABI-compatible library linked at run time: graft.
        assert_eq!(check(Level::Abi, true, Some(Level::Abi)), Ok(Level::Abi));
        // ABI-compatible but only a build-time input: build.
        assert!(check(Level::Abi, false, None).unwrap_err().contains("build time"));
        // Byte-identical tool, even at build time: graft as identical.
        assert_eq!(check(Level::Identical, false, None), Ok(Level::Identical));
        // ...unless build tools are trusted (opt-in).
        let trusted = {
            let n = d("app", &["/new-zlib.drv"], &["out"]);
            let t = d("app", &["/old-zlib.drv"], &["out"]);
            let refs = BTreeSet::new();
            graft_decision(&GraftCheck {
                n: &n,
                t: &t,
                changed_inputs: vec![("/new-zlib.drv".into(), Some("/old-zlib.drv".into()), Level::Abi)],
                t_refs: &refs,
                ref_owner: &|_| None,
                mappable: &|_| true,
                trust_abi_tools: TrustTools::All,
            })
        };
        assert_eq!(trusted, Ok(Level::Identical));
        // The default trusts known build tools only.
        let known = |input: &str, twin: &str| {
            let n = d("app", &[input], &["out"]);
            let t = d("app", &[twin], &["out"]);
            let refs = BTreeSet::new();
            graft_decision(&GraftCheck {
                n: &n,
                t: &t,
                changed_inputs: vec![(input.into(), Some(twin.into()), Level::Abi)],
                t_refs: &refs,
                ref_owner: &|_| None,
                mappable: &|_| true,
                trust_abi_tools: TrustTools::Known,
            })
        };
        let h = "0".repeat(32);
        assert_eq!(known(&format!("/nix/store/{h}-python3-3.13.7.drv"), &format!("/nix/store/{}-python3-3.13.7.drv", "1".repeat(32))), Ok(Level::Identical));
        assert_eq!(known(&format!("/nix/store/{h}-python3.13-setuptools-80.9.0.drv"), &format!("/nix/store/{}-python3.13-setuptools-80.9.0.drv", "1".repeat(32))), Ok(Level::Identical));
        assert_eq!(known(&format!("/nix/store/{h}-wrap-python-hook.drv"), &format!("/nix/store/{}-wrap-python-hook.drv", "1".repeat(32))), Ok(Level::Identical));
        let e = known(&format!("/nix/store/{h}-gcc-15.2.0.drv"), &format!("/nix/store/{}-gcc-15.2.0.drv", "1".repeat(32))).unwrap_err();
        assert!(e.contains("not a known build tool"), "{e}");
        // Breaking change: build.
        assert!(check(Level::Changed, true, Some(Level::Changed)).unwrap_err().contains("changed"));
        // A run-time reference that changed (transitively): build.
        assert!(check(Level::Identical, true, Some(Level::Changed)).unwrap_err().contains("references"));
    }
}
