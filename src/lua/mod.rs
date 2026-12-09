//! Sandboxed evaluation of the restricted Lua configuration language.
//!
//! The sandbox is stock PUC Lua 5.4 (via mlua) with only the base, table, string,
//! math and utf8 libraries loaded, and a trusted prelude (`prelude.lua`) that
//! builds the restricted environment user modules run in. See CLAUDE.md,
//! "Configuration language", for the subset's rules.

use crate::bridge::{self, PathRef, PkgRef, Unwrap};
use anyhow::{Context, Result, anyhow, bail};
use mlua::{Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value, VmState};
use serde_json::{Map, Value as Json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

const PRELUDE: &str = include_str!("prelude.lua");

/// Where config modules are read from.
#[derive(Clone, Debug)]
pub enum Source {
    /// A directory on disk: module `profiles/base` is `<dir>/profiles/base.lua`.
    Dir(PathBuf),
    Snapshot { root: PathBuf, tracked: BTreeSet<PathBuf> },
    /// In-memory modules (tests): module name -> source text.
    #[cfg_attr(not(test), allow(dead_code))]
    Mem(BTreeMap<String, String>),
}

impl Source {
    fn dir(&self) -> Option<&Path> {
        match self {
            Source::Dir(root) | Source::Snapshot { root, .. } => Some(root),
            Source::Mem(_) => None,
        }
    }

    /// Whether module `name` exists (without reading it into the inputs).
    fn has_module(&self, name: &str) -> bool {
        match self {
            Source::Dir(root) | Source::Snapshot { root, .. } => root.join(format!("{name}.lua")).is_file(),
            Source::Mem(m) => m.contains_key(name),
        }
    }

    /// Whether a directory `rel` exists inside this source tree.
    fn has_dir(&self, rel: &str) -> bool {
        match self {
            Source::Dir(root) | Source::Snapshot { root, .. } => root.join(rel).is_dir(),
            Source::Mem(m) => {
                let prefix = format!("{rel}/");
                m.keys().any(|k| k.starts_with(&prefix))
            }
        }
    }

    fn read_module(&self, name: &str) -> Result<(String, String)> {
        match self {
            Source::Dir(root) | Source::Snapshot { root, .. } => {
                let rel = format!("{name}.lua");
                let p = root.join(&rel);
                if matches!(self, Source::Snapshot { .. }) && !p.canonicalize()?.starts_with(root) {
                    bail!("module '{name}': resolves outside the captured source");
                }
                let text = std::fs::read_to_string(&p).with_context(|| format!("module '{name}': cannot read {}", p.display()))?;
                Ok((rel, text))
            }
            Source::Mem(m) => {
                let text = m.get(name).ok_or_else(|| anyhow!("module '{name}' not found"))?.clone();
                Ok((format!("{name}.lua"), text))
            }
        }
    }

    fn resolve_path(&self, rel: &str) -> Result<(PathBuf, Vec<u8>)> {
        self.resolve_path_in("", rel)
    }

    fn resolve_path_in(&self, base: &str, rel: &str) -> Result<(PathBuf, Vec<u8>)> {
        match self {
            Source::Dir(root) | Source::Snapshot { root, .. } => {
                let root_dir = if base.is_empty() { root.clone() } else { root.join(base) };
                let p = root_dir.join(rel);
                let abs = p.canonicalize()?;
                let root_canon = root_dir.canonicalize()?;
                if !abs.starts_with(&root_canon) {
                    bail!("std.path(\"{rel}\"): resolves outside the config root");
                }
                let bytes = std::fs::read(&abs).with_context(|| format!("std.path: cannot read {}", abs.display()))?;
                Ok((abs, bytes))
            }
            Source::Mem(m) => {
                let key = if base.is_empty() { rel.to_string() } else { format!("{base}/{rel}") };
                let text = m.get(&key).ok_or_else(|| anyhow!("std.path: '{rel}' not found"))?;
                Ok((PathBuf::from("/").join(key), text.as_bytes().to_vec()))
            }
        }
    }
}

impl Source {
    /// A directory of a git working tree, under the config root: it, a hash over its
    /// tracked files (names and contents, as they are on disk now), and their
    /// names. Untracked files never count, so build outputs and scratch files
    /// stay out. The names cross to Nix, which needs no `builtins.fetchGit`
    /// (Snix has none) to select them.
    fn resolve_tree(&self, rel: &str) -> Result<(PathBuf, String, Vec<String>)> {
        let (root, tracked) = match self {
            Source::Dir(root) => (root, None),
            Source::Snapshot { root, tracked } => (root, Some(tracked)),
            Source::Mem(_) => bail!("std.source(\"{rel}\"): only for configs read from a directory"),
        };
        let root = root.canonicalize()?;
        let abs = root.join(rel).canonicalize().with_context(|| format!("std.source(\"{rel}\")"))?;
        if !abs.starts_with(&root) {
            bail!("std.source(\"{rel}\"): resolves outside the config root");
        }
        let names = match tracked {
            Some(tracked) => {
                let prefix = abs.strip_prefix(&root)?;
                tracked.iter().filter_map(|path| path.strip_prefix(prefix).ok())
                    .map(|path| path.to_str().context("non-UTF-8 tracked file").map(str::to_owned))
                    .collect::<Result<BTreeSet<_>>>()?
            }
            None => tracked_files(&abs)?,
        };
        let mut h = blake3::Hasher::new();
        let mut files = Vec::new();
        for name in names {
            // A tracked file deleted from the working tree isn't part of it.
            let Ok(bytes) = std::fs::read(abs.join(&name)) else { continue };
            h.update(name.as_bytes());
            h.update(&[0]);
            h.update(blake3::hash(&bytes).as_bytes());
            files.push(name);
        }
        Ok((abs, h.finalize().to_hex().to_string(), files))
    }
}

pub fn tracked_files(dir: &Path) -> Result<BTreeSet<String>> {
    let out = std::process::Command::new("git").arg("-C").arg(dir)
        .args(["ls-files", "-z", "--cached"]).output().context("running git ls-files")?;
    if !out.status.success() {
        bail!("{}: git ls-files: {}", dir.display(), String::from_utf8_lossy(&out.stderr).trim_end());
    }
    out.stdout.split(|&b| b == 0).filter(|n| !n.is_empty())
        .map(|n| String::from_utf8(n.to_vec()).context("a tracked file name is not UTF-8"))
        .collect()
}

/// Module names and `std.path` arguments: relative, `/`-separated, no `..`.
fn check_rel(what: &str, s: &str) -> Result<()> {
    let ok_chars = s.chars().all(|c| c.is_ascii_alphanumeric() || "_-./".contains(c));
    let p = Path::new(s);
    let ok_parts = p.components().all(|c| matches!(c, Component::Normal(_)));
    if s.is_empty() || !ok_chars || !ok_parts || s.ends_with('/') {
        bail!("{what} '{s}': must be a relative path of [A-Za-z0-9_-.] segments without '..'");
    }
    Ok(())
}

/// NixOS/nixpkgs RFC 140 shard prefix: first two lowercase ASCII characters of
/// the package name (or one character for single-character names).
pub fn recipe_shard(name: &str) -> String {
    name.to_ascii_lowercase().chars().take(2).collect()
}

/// Where the `enewald`, `enewald_bin` and `enewald_source` roots load native
/// recipes (`pkgs/by-name/<xx>/<name>/package.lua`) from.
#[derive(Clone, Debug)]
pub enum RecipeCollection {
    /// Already materialized on disk (`--recipes PATH`) or in memory (tests).
    Ready(Source),
    Verified { source: Source, hash: String },
    /// Pinned in `enewald.lock`; realised lazily on first access to `enewald.*`.
    Locked { pin: crate::lock::SourcePin, lock_file: PathBuf },
}

enum ModState {
    Loading,
    Loaded(Value),
}

#[derive(Clone)]
struct EvalScope {
    in_recipes: bool,
    path_base: String,
}

struct Host {
    source: Source,
    recipes: Option<RecipeCollection>,
    env: Option<Table>,
    freeze: Option<Function>,
    modules: BTreeMap<String, ModState>,
    recipe_modules: BTreeMap<String, ModState>,
    scopes: Vec<EvalScope>,
    /// Every file the evaluation read, with its BLAKE3 hash: the evaluation cache key.
    inputs: BTreeMap<String, String>,
}

impl Host {
    fn in_recipes(&self) -> bool {
        self.scopes.last().is_some_and(|s| s.in_recipes)
    }

    fn path_base(&self) -> &str {
        self.scopes.last().map(|s| s.path_base.as_str()).unwrap_or("")
    }

    /// Return the materialized recipe collection, realising a locked pin on first use.
    fn ensure_recipes(&mut self) -> Result<Option<Source>> {
        match &self.recipes {
            None => Ok(None),
            Some(RecipeCollection::Ready(s)) => Ok(Some(s.clone())),
            Some(RecipeCollection::Verified { source, hash }) => {
                self.inputs.insert("<recipes>".into(), hash.clone());
                Ok(Some(source.clone()))
            }
            Some(RecipeCollection::Locked { pin, lock_file }) => {
                let pin = pin.clone();
                let lock_file = lock_file.clone();
                let real = crate::lock::realise_recipes(&pin, &lock_file)?;
                self.inputs.insert("<recipes>".into(), pin.nar_hash);
                let src = Source::Dir(real);
                self.recipes = Some(RecipeCollection::Ready(src.clone()));
                Ok(Some(src))
            }
        }
    }
}

fn freebsd_bootstrap(root: &Path) -> Result<Option<(PathBuf, String)>> {
    let Some(dir) = [root.join("freebsd-bootstrap"), root.join("pkgs/freebsd-bootstrap")]
        .into_iter()
        .find(|dir| dir.join("default.nix").is_file())
    else {
        return Ok(None);
    };

    fn hash_tree(dir: &Path, hash: &mut blake3::Hasher) -> Result<()> {
        let mut entries = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let name = entry.file_name();
            let path = entry.path();
            let kind = entry.file_type()?;
            hash.update(name.as_encoded_bytes());
            if kind.is_dir() {
                hash.update(b"\0dir\0");
                hash_tree(&path, hash)?;
                hash.update(b"\0end\0");
            } else if kind.is_file() {
                hash.update(b"\0file\0");
                hash.update(blake3::hash(&std::fs::read(&path)?).as_bytes());
            } else {
                bail!("unexpected entry in FreeBSD bootstrap recipes: {}", path.display());
            }
        }
        Ok(())
    }

    let mut hash = blake3::Hasher::new();
    hash_tree(&dir, &mut hash)?;
    Ok(Some((dir, hash.finalize().to_hex().to_string())))
}

/// Resource limits for one evaluation.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub memory_bytes: usize,
    pub instructions: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { memory_bytes: 1 << 30, instructions: 2_000_000_000 }
    }
}

/// The result of evaluating a system config.
#[derive(Debug)]
pub struct Evaluation {
    /// Final flag values (sorted by name).
    pub flags: BTreeMap<String, Json>,
    /// Which layer set each flag ("default", a profile module, or the entry's `flags`).
    pub origins: BTreeMap<String, String>,
    /// The entry and the modules it imports, imports first (`<name>.lua`).
    pub modules: Vec<String>,
    /// What the Nix side needs: `{ "nixpkgs": {...}, "packages": { name: {path, ops} } }`.
    pub spec: Json,
    /// Files read, with BLAKE3 hashes.
    pub inputs: BTreeMap<String, String>,
    /// Smoke-test results to disregard: package (or "*") -> binary names.
    pub smoke_ignore: BTreeMap<String, Vec<String>>,
}

impl Evaluation {
    /// Hash over all evaluation inputs (sorted): the future evaluation-cache key.
    pub fn input_hash(&self) -> String {
        let mut h = blake3::Hasher::new();
        for (k, v) in &self.inputs {
            h.update(k.as_bytes());
            h.update(&[0]);
            h.update(v.as_bytes());
            h.update(&[0]);
        }
        h.finalize().to_hex().to_string()
    }
}

/// Evaluate `entry` (a module name in `source`) as a system config.
#[cfg_attr(not(test), allow(dead_code))]
pub fn evaluate(source: Source, entry: &str, limits: Limits) -> Result<Evaluation> {
    evaluate_with(source, entry, limits, &EvalArgs::default())
}

/// Command-line inputs to an evaluation.
#[derive(Clone, Debug, Default)]
pub struct EvalArgs {
    pub initial_system: Option<String>,
    /// Highest-precedence flag layer (`--set flag=value`).
    pub flags: BTreeMap<String, Json>,
    /// Platform overrides: `system` (`--system`) and `cross` (`--target`).
    pub platform: BTreeMap<String, String>,
    /// Native recipe collection (`--recipes PATH` or `enewald.lock`'s `recipes`).
    /// When `None`, `enewald.*` falls back to config-local `recipes/<name>.lua`.
    pub recipes: Option<RecipeCollection>,
}

/// The Nix system string of the machine running the evaluation (the default
/// `platform.system`). Recorded as an evaluation input.
pub fn host_system() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        o => o,
    };
    format!("{}-{os}", std::env::consts::ARCH)
}

/// Like [`evaluate`], with command-line flag and platform overrides.
pub fn evaluate_with(source: Source, entry: &str, limits: Limits, args: &EvalArgs) -> Result<Evaluation> {
    check_rel("module", entry)?;
    evaluate_inner(source, entry, limits, args).map_err(lua_error)
}

/// JSON -> Lua data (for command-line flag overrides).
fn json_to_lua(lua: &Lua, v: &Json) -> mlua::Result<Value> {
    Ok(match v {
        Json::Null => Value::Nil,
        Json::Bool(b) => Value::Boolean(*b),
        Json::Number(n) => match n.as_i64() {
            Some(i) => Value::Integer(i),
            None => Value::Number(n.as_f64().unwrap_or(f64::NAN)),
        },
        Json::String(s) => Value::String(lua.create_string(s)?),
        Json::Array(a) => {
            let t = lua.create_table()?;
            for (i, x) in a.iter().enumerate() {
                t.raw_set(i + 1, json_to_lua(lua, x)?)?;
            }
            Value::Table(t)
        }
        Json::Object(o) => {
            let t = lua.create_table()?;
            for (k, x) in o {
                t.raw_set(k.as_str(), json_to_lua(lua, x)?)?;
            }
            Value::Table(t)
        }
    })
}

/// The realisation policy of a package reference nested anywhere in `v`.
fn nested_realise(v: &Json) -> Option<String> {
    match v {
        Json::Object(o) => {
            if let Some(Json::Object(p)) = o.get("__pkg")
                && let Some(r) = p.get("realise")
            {
                return Some(r.as_str().unwrap_or("?").to_string());
            }
            o.values().find_map(nested_realise)
        }
        Json::Array(a) => a.iter().find_map(nested_realise),
        _ => None,
    }
}

fn rt(msg: impl Into<String>) -> mlua::Error {
    mlua::Error::runtime(msg.into())
}

fn evaluate_inner(
    source: Source,
    entry: &str,
    limits: Limits,
    args: &EvalArgs,
) -> mlua::Result<Evaluation> {
    let overrides = &args.flags;
    let libs = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
    let lua = Lua::new_with(libs, LuaOptions::default())?;
    lua.set_memory_limit(limits.memory_bytes)?;
    let budget = Rc::new(Cell::new(0u64));
    {
        const STEP: u32 = 100_000;
        let budget = budget.clone();
        let max = limits.instructions;
        lua.set_hook(HookTriggers::new().every_nth_instruction(STEP), move |_, _| {
            budget.set(budget.get() + STEP as u64);
            if budget.get() > max {
                return Err(mlua::Error::runtime(format!("evaluation exceeded {max} instructions")));
            }
            Ok(VmState::Continue)
        })?;
    }

    let host = Rc::new(RefCell::new(Host {
        source,
        recipes: args.recipes.clone(),
        env: None,
        freeze: None,
        modules: BTreeMap::new(),
        recipe_modules: BTreeMap::new(),
        scopes: Vec::new(),
        inputs: BTreeMap::new(),
    }));

    let h = lua.create_table()?;
    h.set("require", make_require(&lua, host.clone())?)?;
    h.set("recipe", make_recipe(&lua, host.clone())?)?;
    h.set("has_recipe", make_has_recipe(&lua, host.clone())?)?;
    h.set(
        "fninfo",
        lua.create_function(|_, f: Function| {
            let info = f.info();
            Ok(format!(
                "{}:{}",
                info.short_src.unwrap_or_else(|| "?".into()),
                info.line_defined.map(|l| l.to_string()).unwrap_or_else(|| "?".into())
            ))
        })?,
    )?;
    h.set(
        "trace",
        lua.create_function(|_, s: String| {
            eprintln!("trace: {s}");
            Ok(())
        })?,
    )?;
    {
        let host = host.clone();
        h.set(
            "path",
            lua.create_function(move |_, rel: String| {
                check_rel("std.path", &rel).map_err(mlua::Error::external)?;
                let mut hst = host.borrow_mut();
                let in_recipes = hst.in_recipes();
                let base = hst.path_base().to_string();
                let (abs, bytes, input_key) = if in_recipes {
                    let src = hst
                        .ensure_recipes()
                        .map_err(mlua::Error::external)?
                        .ok_or_else(|| mlua::Error::runtime("internal: missing recipe collection"))?;
                    let (abs, bytes) = src.resolve_path_in(&base, &rel).map_err(mlua::Error::external)?;
                    let key = if base.is_empty() { format!("<recipes>/{rel}") } else { format!("<recipes>/{base}/{rel}") };
                    (abs, bytes, key)
                } else {
                    let (abs, bytes) = hst.source.resolve_path(&rel).map_err(mlua::Error::external)?;
                    (abs, bytes, rel.clone())
                };
                let hash = blake3::hash(&bytes).to_hex().to_string();
                hst.inputs.insert(input_key, hash.clone());
                Ok(PathRef { rel, abs, hash, files: None })
            })?,
        )?;
    }
    {
        let host = host.clone();
        h.set(
            "source",
            lua.create_function(move |_, rel: String| {
                if rel != "." {
                    check_rel("std.source", &rel).map_err(mlua::Error::external)?;
                }
                let mut hst = host.borrow_mut();
                let (abs, hash, files) = hst.source.resolve_tree(&rel).map_err(mlua::Error::external)?;
                hst.inputs.insert(format!("{rel}/"), hash.clone());
                Ok(PathRef { rel, abs, hash, files: Some(files) })
            })?,
        )?;
    }
    h.set("nixpkgs", PkgRef::default())?;
    h.set("nixpkgs_bin", PkgRef::root_with("binary"))?;
    h.set("package", lua.create_function(PkgRef::from_recipe)?)?;
    h.set("realise", lua.create_function(PkgRef::with_realise)?)?;
    h.set("currentSystem", args.initial_system.clone().unwrap_or_else(host_system))?;
    h.set(
        "refkey",
        lua.create_function(|_, u: mlua::AnyUserData| {
            if let Ok(p) = u.borrow::<PkgRef>() {
                return Ok(Some(format!("pkg:{}", p.to_json())));
            }
            if let Ok(p) = u.borrow::<PathRef>() {
                return Ok(Some(format!("path:{}:{}:{}", p.files.is_some(), p.rel, p.hash)));
            }
            Ok(None)
        })?,
    )?;

    let prelude: Table = lua.load(PRELUDE).set_name("=prelude").call(h.clone())?;
    let evaluate_fn: Function = prelude.get("evaluate")?;
    lua.set_app_data(Unwrap(prelude.get("unwrap")?));
    {
        let mut hst = host.borrow_mut();
        hst.env = Some(prelude.get("env")?);
        hst.freeze = Some(prelude.get("freeze")?);
    }

    let run = || -> mlua::Result<Table> {
        let require: Function = h.get("require")?;
        let sys: Value = require.call(entry)?;
        let ov = if overrides.is_empty() {
            Value::Nil
        } else {
            json_to_lua(&lua, &Json::Object(overrides.clone().into_iter().collect()))?
        };
        let plat = lua.create_table()?;
        for (k, v) in &args.platform {
            plat.raw_set(k.as_str(), v.as_str())?;
        }
        evaluate_fn.call((sys, format!("{entry}.lua"), ov, plat))
    };
    let result = run()?;

    let unwrap_val = |v: Value, at: &str| bridge::to_json(&lua, &v, at);

    let flags = match unwrap_val(result.get::<Value>("flags")?, "flags")? {
        Json::Object(o) => o.into_iter().collect(),
        Json::Array(a) if a.is_empty() => BTreeMap::new(),
        _ => return Err(rt("internal: flags is not a table")),
    };
    let modules = match unwrap_val(result.get::<Value>("modules")?, "modules")? {
        Json::Array(a) => a.into_iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    };
    let origins = match unwrap_val(result.get::<Value>("origins")?, "origins")? {
        Json::Object(o) => o.into_iter().map(|(k, v)| (k, v.as_str().unwrap_or("?").to_string())).collect(),
        _ => BTreeMap::new(),
    };

    // packages / replace: name -> PkgRef
    let refs = |field: &str, what: &str| -> mlua::Result<Map<String, Json>> {
        let mut out = Map::new();
        match result.get::<Value>(field)? {
            Value::Nil => {}
            v => match unwrap_val(v, field)? {
                Json::Object(o) => {
                    for (name, v) in o {
                        match v {
                            Json::Object(mut m) if m.contains_key("__pkg") => {
                                out.insert(name, m.remove("__pkg").unwrap());
                            }
                            _ => {
                                return Err(rt(format!(
                                    "{field}.{name}: expected a package reference (e.g. nixpkgs.hello)"
                                )));
                            }
                        }
                    }
                }
                Json::Array(a) if a.is_empty() => {}
                _ => return Err(rt(format!("{field} must be a table of name -> {what}"))),
            },
        }
        Ok(out)
    };
    let pkgs = refs("packages", "package")?;
    let replace = refs("replace", "replacement package")?;
    // Realisation policies (nixpkgs_bin, enewald_bin, enewald_source) are
    // enforced per `packages` entry; anywhere else they'd be silently ignored.
    for (field, refs, top_ok) in [("packages", &pkgs, true), ("replace", &replace, false)] {
        for (name, r) in refs {
            if !top_ok && r.get("realise").is_some() {
                return Err(rt(format!("{field}.{name}: a realisation policy ({}) applies to packages entries only", r["realise"])));
            }
            let mut inner = r.clone();
            if let Some(o) = inner.as_object_mut() {
                o.remove("realise");
            }
            if let Some(p) = nested_realise(&inner) {
                return Err(rt(format!(
                    "{field}.{name}: a dependency has a realisation policy ({p}); only packages entries take one (for now): use the plain source (nixpkgs, enewald) there"
                )));
            }
        }
    }
    let nixpkgs_args = match result.get::<Value>("nixpkgs")? {
        Value::Nil => Json::Object(Map::new()),
        v => match unwrap_val(v, "nixpkgs")? {
            Json::Array(a) if a.is_empty() => Json::Object(Map::new()),
            o @ Json::Object(_) => o,
            _ => return Err(rt("nixpkgs: expected a table of arguments for import <nixpkgs> { ... }")),
        },
    };

    let platform = unwrap_val(result.get::<Value>("platform")?, "platform")?;
    let mut spec = Map::new();
    spec.insert("nixpkgs".into(), nixpkgs_args);
    spec.insert("platform".into(), platform.clone());
    spec.insert("packages".into(), Json::Object(pkgs));
    for field in ["purity", "reproducibility"] {
        if let Some(value) = result.get::<Option<String>>(field)? {
            spec.insert(field.into(), Json::String(value));
        }
    }
    if let v @ Value::Table(_) = result.get::<Value>("repositories")? {
        spec.insert("repositories".into(), unwrap_val(v, "repositories")?);
    }
    if !replace.is_empty() {
        spec.insert("replace".into(), Json::Object(replace));
    }
    if let v @ Value::Table(_) = result.get::<Value>("useFlags")? {
        let mut j = unwrap_val(v, "useFlags")?;
        if j == Json::Array(vec![]) {
            j = Json::Object(Map::new());
        }
        spec.insert("useFlags".into(), j);
        if result.get::<bool>("useFlagsDeep")? {
            spec.insert("useFlagsDeep".into(), Json::Bool(true));
        }
    }

    if let v @ Value::Table(_) = result.get::<Value>("priority")? {
        spec.insert("priority".into(), unwrap_val(v, "priority")?);
    }
    if let v @ Value::Table(_) = result.get::<Value>("image")? {
        spec.insert("image".into(), unwrap_val(v, "image")?);
    }
    let image_pkgs = refs("imagePkgs", "image package")?;
    if !image_pkgs.is_empty() {
        spec.insert("imagePkgs".into(), Json::Object(image_pkgs));
    }
    // First-class packages: the flags each one got (a report; the bridge
    // ignores it, the ops are already in `packages`).
    // baseFlags = "deep": first-class packages' args, system-wide (an overlay).
    if let v @ Value::Table(_) = result.get::<Value>("baseDeep")? {
        spec.insert("baseDeep".into(), unwrap_val(v, "baseDeep")?);
    }
    if let v @ Value::Table(_) = result.get::<Value>("base")? {
        spec.insert("base".into(), unwrap_val(v, "base")?);
    }
    if let Some(repos) = spec.get("repositories").and_then(Json::as_array) {
        for field in ["packages", "replace", "imagePkgs"] {
            if let Some(refs) = spec.get(field).and_then(Json::as_object) {
                for (name, reference) in refs {
                    validate_repository(reference, repos, &format!("{field}.{name}"))?;
                }
            }
        }
        if let Some(image) = spec.get("image") {
            validate_package_dependencies(image, repos, "image")?;
        }
    }

    let smoke_ignore = match result.get::<Value>("smokeIgnore")? {
        Value::Nil => BTreeMap::new(),
        v => match unwrap_val(v, "smokeIgnore")? {
            Json::Object(o) => o
                .into_iter()
                .map(|(k, v)| {
                    let bins = v.as_array().map(|a| a.iter().filter_map(|b| b.as_str().map(str::to_string)).collect());
                    bins.map(|b| (k.clone(), b)).ok_or_else(|| rt(format!("smokeIgnore.{k}: expected a list of binary names")))
                })
                .collect::<mlua::Result<_>>()?,
            _ => BTreeMap::new(),
        },
    };
    let mut host = host.borrow_mut();
    let use_enewald = spec.get("repositories").and_then(Json::as_array)
        .is_none_or(|repos| repos.iter().any(|repo| repo == "enewald"));
    let targets_freebsd = platform.get("cross").or_else(|| platform.get("system"))
        .and_then(Json::as_str).is_some_and(|target| target.ends_with("-freebsd"));
    if use_enewald && (targets_freebsd || matches!(host.recipes, Some(RecipeCollection::Ready(_) | RecipeCollection::Verified { .. })))
        && let Some(source) = host.ensure_recipes().map_err(mlua::Error::external)?
        && let Some(root) = source.dir()
        && let Some((dir, hash)) = freebsd_bootstrap(root).map_err(mlua::Error::external)?
    {
        host.inputs.insert("<freebsd-bootstrap>".into(), hash.clone());
        spec.insert("freebsdBootstrap".into(), serde_json::json!({ "path": dir, "hash": hash }));
    }
    let mut inputs = std::mem::take(&mut host.inputs);
    // The platform is an input too (the default system is the host's).
    inputs.insert("<platform>".into(), platform.to_string());
    Ok(Evaluation { flags, origins, modules, spec: Json::Object(spec), inputs, smoke_ignore })
}

fn validate_repository(reference: &Json, repos: &[Json], at: &str) -> mlua::Result<()> {
    let repo = if reference.get("recipe").is_some() { "enewald" } else { "nixpkgs" };
    if !repos.iter().any(|r| r == repo) {
        let package = if let Some(parts) = reference["path"].as_array() {
            parts.iter().filter_map(Json::as_str).collect::<Vec<_>>().join(".")
        } else {
            reference["recipe"]["pname"].as_str().unwrap_or("?").to_string()
        };
        return Err(rt(format!("{at}: {repo}.{package} requires repository '{repo}'")));
    }
    validate_package_dependencies(reference, repos, at)
}

fn validate_package_dependencies(value: &Json, repos: &[Json], at: &str) -> mlua::Result<()> {
    match value {
        Json::Object(fields) => {
            if let Some(reference) = fields.get("__pkg") {
                return validate_repository(reference, repos, at);
            }
            for (key, value) in fields {
                validate_package_dependencies(value, repos, &format!("{at}.{key}"))?;
            }
        }
        Json::Array(values) => {
            for (i, value) in values.iter().enumerate() {
                validate_package_dependencies(value, repos, &format!("{at}[{}]", i + 1))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The curated first-class base (std.baseTable()): package -> { attr, flags =
/// { flag -> { kind, type, args } } }.
pub fn base_table() -> Result<Json> {
    let run = || -> mlua::Result<Json> {
        let libs = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
        let lua = Lua::new_with(libs, LuaOptions::default())?;
        let h = lua.create_table()?;
        let unavailable = lua.create_function(|_, _: mlua::MultiValue| -> mlua::Result<()> {
            Err(mlua::Error::runtime("not available here"))
        })?;
        h.set("require", unavailable.clone())?;
        h.set("path", unavailable.clone())?;
        h.set("trace", unavailable)?;
        h.set("fninfo", lua.create_function(|_, _: Function| Ok("?".to_string()))?)?;
        h.set("nixpkgs", PkgRef::default())?;
        h.set("currentSystem", host_system())?;
        let prelude: Table = lua.load(PRELUDE).set_name("=prelude").call(h)?;
        lua.set_app_data(Unwrap(prelude.get("unwrap")?));
        let env: Table = prelude.get("env")?;
        let std: Table = env.get("std")?;
        let f: Function = std.get("baseTable")?;
        let v: Value = f.call(())?;
        bridge::to_json(&lua, &v, "base")
    };
    run().map_err(lua_error)
}

/// Load, hash, evaluate in the sandbox env, freeze and cache a module from
/// either the config tree (`in_recipes = false`) or the recipe collection
/// (`in_recipes = true`).
fn load_module(
    lua: &Lua,
    host: &Rc<RefCell<Host>>,
    name: &str,
    in_recipes: bool,
    path_base: &str,
) -> mlua::Result<Value> {
    check_rel("module", name).map_err(mlua::Error::external)?;
    {
        let hst = host.borrow();
        let table = if in_recipes { &hst.recipe_modules } else { &hst.modules };
        if let Some(st) = table.get(name) {
            return match st {
                ModState::Loaded(v) => Ok(v.clone()),
                ModState::Loading => Err(mlua::Error::runtime(format!("require cycle through module '{name}'"))),
            };
        }
    }
    let (env, freeze, (rel, text)) = {
        let mut hst = host.borrow_mut();
        let src = if in_recipes {
            let rsrc = hst
                .ensure_recipes()
                .map_err(mlua::Error::external)?
                .ok_or_else(|| mlua::Error::runtime("internal: missing recipe collection"))?;
            rsrc.read_module(name).map_err(mlua::Error::external)?
        } else {
            hst.source.read_module(name).map_err(mlua::Error::external)?
        };
        let input_key = if in_recipes { format!("<recipes>/{}", src.0) } else { src.0.clone() };
        hst.inputs.insert(input_key, blake3::hash(src.1.as_bytes()).to_hex().to_string());
        if in_recipes {
            hst.recipe_modules.insert(name.to_string(), ModState::Loading);
        } else {
            hst.modules.insert(name.to_string(), ModState::Loading);
        }
        hst.scopes.push(EvalScope { in_recipes, path_base: path_base.to_string() });
        (hst.env.clone().unwrap(), hst.freeze.clone().unwrap(), src)
    };
    let result = lua
        .load(text)
        .set_name(format!("@{rel}"))
        .set_mode(mlua::chunk::ChunkMode::Text) // never load precompiled bytecode
        .set_environment(env)
        .call::<Value>(())
        .and_then(|v| freeze.call::<Value>(v));
    let mut hst = host.borrow_mut();
    hst.scopes.pop();
    match result {
        Ok(v) => {
            if in_recipes {
                hst.recipe_modules.insert(name.to_string(), ModState::Loaded(v.clone()));
            } else {
                hst.modules.insert(name.to_string(), ModState::Loaded(v.clone()));
            }
            Ok(v)
        }
        Err(e) => {
            if in_recipes {
                hst.recipe_modules.remove(name);
            } else {
                hst.modules.remove(name);
            }
            Err(e)
        }
    }
}

/// The host side of `require`: resolve, hash, load in the sandbox env, freeze, cache.
fn make_require(lua: &Lua, host: Rc<RefCell<Host>>) -> mlua::Result<Function> {
    lua.create_function(move |lua, name: String| {
        let in_recipes = host.borrow().in_recipes();
        load_module(lua, &host, &name, in_recipes, "")
    })
}

/// Whether a native recipe `name` exists in the active recipe collection (or in
/// config-local `recipes/` when unpinned), without failing when absent.
fn make_has_recipe(lua: &Lua, host: Rc<RefCell<Host>>) -> mlua::Result<Function> {
    lua.create_function(move |_, name: String| {
        if check_rel("recipe", &name).is_err() {
            return Ok(false);
        }
        let recipes = host.borrow_mut().ensure_recipes().map_err(mlua::Error::external)?;
        Ok(match recipes {
            Some(rsrc) => {
                let shard = recipe_shard(&name);
                let prefix = if rsrc.has_dir("pkgs/by-name") {
                    "pkgs/by-name"
                } else if rsrc.has_dir("by-name") {
                    "by-name"
                } else {
                    "pkgs/by-name"
                };
                rsrc.has_module(&format!("{prefix}/{shard}/{name}/package"))
            }
            None => host.borrow().source.has_module(&format!("recipes/{name}")),
        })
    })
}

/// The host side of `enewald.<name>` / `enewald_bin.<name>` / `enewald_source.<name>`:
/// resolves `pkgs/by-name/<xx>/<name>/package.lua` (or `by-name/...`) from the
/// pinned / `--recipes` collection when present, falling back to config-local
/// `recipes/<name>.lua` when unpinned.
fn make_recipe(lua: &Lua, host: Rc<RefCell<Host>>) -> mlua::Result<Function> {
    lua.create_function(move |lua, (src, name, platform): (String, String, Value)| {
        let recipes = host.borrow_mut().ensure_recipes().map_err(mlua::Error::external)?;
        let (v, where_str, in_recipes, pkg_dir) = match recipes {
            Some(rsrc) => {
                let shard = recipe_shard(&name);
                let prefix = if rsrc.has_dir("pkgs/by-name") {
                    "pkgs/by-name"
                } else if rsrc.has_dir("by-name") {
                    "by-name"
                } else {
                    "pkgs/by-name"
                };
                let pkg_dir = format!("{prefix}/{shard}/{name}");
                let mod_name = format!("{pkg_dir}/package");
                if !rsrc.has_module(&mod_name) {
                    return Err(mlua::Error::runtime(format!(
                        "{src}.{name}: no recipe {mod_name}.lua in the recipe collection"
                    )));
                }
                let v = load_module(lua, &host, &mod_name, true, &pkg_dir)?;
                (v, format!("{mod_name}.lua"), true, pkg_dir)
            }
            None => {
                let mod_name = format!("recipes/{name}");
                if !host.borrow().source.has_module(&mod_name) {
                    return Err(mlua::Error::runtime(format!(
                        "{src}.{name}: no recipe {mod_name}.lua in the config's default collection"
                    )));
                }
                let v = load_module(lua, &host, &mod_name, false, "")?;
                (v, format!("{mod_name}.lua"), false, String::new())
            }
        };
        let v = if let Value::Function(f) = v {
            host.borrow_mut().scopes.push(EvalScope { in_recipes, path_base: pkg_dir });
            let res = f.call::<Value>(platform);
            host.borrow_mut().scopes.pop();
            res?
        } else {
            v
        };
        Ok((v, where_str))
    })
}

/// Turn a Lua error into a readable message without the Rust-side wrapping noise.
fn lua_error(e: mlua::Error) -> anyhow::Error {
    fn root(e: &mlua::Error) -> String {
        match e {
            mlua::Error::CallbackError { cause, .. } => root(cause),
            mlua::Error::RuntimeError(m) => m.clone(),
            mlua::Error::SyntaxError { message, .. } => message.clone(),
            mlua::Error::ExternalError(x) => x.to_string(),
            mlua::Error::WithContext { cause, .. } => root(cause),
            other => other.to_string(),
        }
    }
    let msg = root(&e);
    let msg = msg.split("\nstack traceback:").next().unwrap_or(&msg).trim_end();
    anyhow!(msg.to_string())
}

#[cfg(test)]
mod tests;
