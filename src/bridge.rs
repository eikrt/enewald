//! The Lua→Nix bridge: package references and Lua→JSON conversion.
//!
//! Values cross the bridge as data only. A Lua config never holds a Nix value; it
//! holds a [`PkgRef`] (a nixpkgs attribute path or a native recipe, plus
//! override operations), which the Nix side resolves against the package set.

use mlua::{AnyUserData, Function, Lua, MetaMethod, Table, UserData, UserDataMethods, Value};
use serde_json::{Map, Value as Json, json};
use std::path::PathBuf;

/// Operations a Lua config can apply to a nixpkgs package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    /// `pkg.override { ... }`: change `callPackage` arguments (feature switches, deps).
    Override,
    /// `pkg.overrideAttrs { ... }`: replace derivation attributes.
    OverrideAttrs,
    /// Like `overrideAttrs`, but lists are appended to the old value instead of replacing it.
    AppendAttrs,
}

impl OpKind {
    fn name(self) -> &'static str {
        match self {
            OpKind::Override => "override",
            OpKind::OverrideAttrs => "overrideAttrs",
            OpKind::AppendAttrs => "appendAttrs",
        }
    }
}

/// A reference to a (possibly overridden) package.
#[derive(Clone, Debug, Default)]
pub struct PkgRef {
    path: Vec<String>,
    recipe: Option<Json>,
    ops: Vec<(OpKind, Json)>,
    /// How the package's own derivation may be realised: `binary` (substitute
    /// only, never build here) or `source` (always build here); `None` is
    /// auto. Set by the source roots (`nixpkgs_bin`, `enewald_bin`, ...); it
    /// isn't part of the derivation.
    realise: Option<String>,
}

/// The realisation policies a package reference can carry.
pub const REALISE: [&str; 2] = ["binary", "source"];

impl PkgRef {
    pub fn from_recipe(lua: &Lua, def: Value) -> mlua::Result<Self> {
        Ok(Self {
            recipe: Some(to_json(lua, &def, "std.package")?),
            ..Self::default()
        })
    }

    /// The root of a nixpkgs source with a realisation policy (`nixpkgs_bin`).
    pub fn root_with(realise: &str) -> Self {
        Self { realise: Some(realise.to_string()), ..Self::default() }
    }

    /// `ref` with the realisation policy `realise` (`H.realise` in the prelude).
    pub fn with_realise(_: &Lua, (ud, realise): (AnyUserData, String)) -> mlua::Result<Self> {
        let p = ud.borrow::<PkgRef>()?;
        if !REALISE.contains(&realise.as_str()) {
            return Err(mlua::Error::runtime(format!("unknown realisation policy '{realise}'")));
        }
        match &p.realise {
            Some(r) if *r != realise => {
                Err(mlua::Error::runtime(format!("{} is already '{r}', can't make it '{realise}'", p.display())))
            }
            _ => Ok(Self { realise: Some(realise), ..p.clone() }),
        }
    }

    fn is_root(&self) -> bool {
        self.path.is_empty() && self.recipe.is_none()
    }

    pub fn to_json(&self) -> Json {
        let mut r = if let Some(recipe) = &self.recipe {
            json!({ "recipe": recipe })
        } else {
            json!({ "path": self.path })
        };
        r["ops"] = Json::Array(self.ops.iter().map(|(k, a)| json!({"kind": k.name(), "args": a})).collect());
        if let Some(p) = &self.realise {
            r["realise"] = json!(p);
        }
        r
    }

    fn display(&self) -> String {
        let mut s = match &self.recipe {
            Some(recipe) => format!(
                "std.package({}-{})",
                recipe["pname"].as_str().unwrap_or_default(),
                recipe["version"].as_str().unwrap_or_default()
            ),
            None if self.path.is_empty() => "nixpkgs".into(),
            None => format!("nixpkgs.{}", self.path.join(".")),
        };
        if let Some(p) = &self.realise {
            s.push_str(&format!(" [{p}]"));
        }
        for (k, _) in &self.ops {
            s.push(':');
            s.push_str(k.name());
            s.push_str("{...}");
        }
        s
    }

    fn with_op(&self, lua: &Lua, kind: OpKind, args: Value) -> mlua::Result<PkgRef> {
        if self.is_root() {
            return Err(mlua::Error::runtime(format!("cannot {} the nixpkgs root", kind.name())));
        }
        if self.recipe.is_some() && kind == OpKind::Override {
            return Err(mlua::Error::runtime(format!("{} has no :override; use :overrideAttrs", self.display())));
        }
        let at = format!("{}:{}", self.display(), kind.name());
        let args = match args {
            Value::Table(_) => to_json(lua, &args, &at)?,
            other => {
                return Err(mlua::Error::runtime(format!(
                    "{at}: expected a table of arguments, got {}",
                    other.type_name()
                )));
            }
        };
        // `override {}` / `overrideAttrs {}` always take an attribute set.
        let args = match args {
            Json::Array(a) if a.is_empty() => Json::Object(Map::new()),
            Json::Object(o) => Json::Object(o),
            _ => {
                return Err(mlua::Error::runtime(format!("{at}: expected a table with string keys")));
            }
        };
        let mut next = self.clone();
        next.ops.push((kind, args));
        Ok(next)
    }
}

impl UserData for PkgRef {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("override", |lua, this, args: Value| this.with_op(lua, OpKind::Override, args));
        m.add_method("overrideAttrs", |lua, this, args: Value| {
            this.with_op(lua, OpKind::OverrideAttrs, args)
        });
        m.add_method("appendAttrs", |lua, this, args: Value| this.with_op(lua, OpKind::AppendAttrs, args));
        // Any other key selects a nixpkgs attribute: nixpkgs.python3Packages.requests
        m.add_meta_method(MetaMethod::Index, |_, this, key: Value| {
            let Value::String(key) = key else {
                return Err(mlua::Error::runtime("nixpkgs attribute names must be strings"));
            };
            if this.recipe.is_some() {
                return Err(mlua::Error::runtime(format!(
                    "cannot select attribute '{}' of {}",
                    key.to_string_lossy(),
                    this.display()
                )));
            }
            if !this.ops.is_empty() {
                return Err(mlua::Error::runtime(format!(
                    "cannot select attribute '{}' of {} after an override",
                    key.to_string_lossy(),
                    this.display()
                )));
            }
            let mut next = this.clone();
            next.path.push(key.to_str()?.to_string());
            Ok(next)
        });
        m.add_meta_method(MetaMethod::NewIndex, |_, this, _: Value| -> mlua::Result<()> {
            Err(mlua::Error::runtime(format!("{} is immutable", this.display())))
        });
        m.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.display()));
    }
}

/// A file under the config root, made by `std.path("patches/fix.patch")`, or a
/// git working tree (its tracked files only), made by `std.source(".")`.
/// Userdata, so a config cannot forge a reference to an arbitrary host path.
#[derive(Clone, Debug)]
pub struct PathRef {
    pub rel: String,
    pub abs: PathBuf,
    /// blake3 of the contents. It crosses to Nix (which ignores it) so the
    /// spec, and with it the evaluation-cache key, changes when they do.
    pub hash: String,
    /// For a tree: the tracked files, relative to `abs`.
    pub files: Option<Vec<String>>,
}

impl UserData for PathRef {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            Ok(format!("std.{}(\"{}\")", if this.files.is_some() { "source" } else { "path" }, this.rel))
        });
    }
}

/// The prelude's `unwrap` function (frozen proxy -> backing store), stored as app data.
pub struct Unwrap(pub Function);

/// Convert a Lua value into JSON for the Nix side.
///
/// - tables with keys exactly `1..n` become lists; tables with string keys become
///   attribute sets (keys sorted); an empty table becomes an empty list
/// - `PkgRef` becomes `{"__pkg": ...}` and `PathRef` becomes `{"__path": ...}`
/// - functions, threads, and non-finite floats are rejected
pub fn to_json(lua: &Lua, v: &Value, at: &str) -> mlua::Result<Json> {
    Ok(match v {
        Value::Nil => Json::Null,
        Value::Boolean(b) => Json::Bool(*b),
        Value::Integer(i) => Json::from(*i),
        Value::Number(n) => serde_json::Number::from_f64(*n)
            .map(Json::Number)
            .ok_or_else(|| mlua::Error::runtime(format!("{at}: {n} cannot cross the Lua→Nix bridge")))?,
        Value::String(s) => Json::String(
            s.to_str()
                .map_err(|_| mlua::Error::runtime(format!("{at}: string is not valid UTF-8")))?
                .to_string(),
        ),
        Value::Table(t) => table_to_json(lua, t, at)?,
        Value::UserData(ud) => userdata_to_json(ud, at)?,
        other => {
            return Err(mlua::Error::runtime(format!(
                "{at}: a {} cannot cross the Lua→Nix bridge (only data and package references can)",
                other.type_name()
            )));
        }
    })
}

fn userdata_to_json(ud: &AnyUserData, at: &str) -> mlua::Result<Json> {
    if let Ok(p) = ud.borrow::<PkgRef>() {
        if p.is_root() {
            return Err(mlua::Error::runtime(format!("{at}: the nixpkgs root is not a package")));
        }
        return Ok(json!({ "__pkg": p.to_json() }));
    }
    if let Ok(p) = ud.borrow::<PathRef>() {
        let mut j = json!({ "__path": p.abs.to_string_lossy(), "__hash": p.hash });
        if let Some(files) = &p.files {
            j["__tree"] = json!(true);
            j["__files"] = json!(files);
        }
        return Ok(j);
    }
    Err(mlua::Error::runtime(format!("{at}: unsupported userdata")))
}

fn table_to_json(lua: &Lua, t: &Table, at: &str) -> mlua::Result<Json> {
    let store: Table = {
        let unwrap = lua
            .app_data_ref::<Unwrap>()
            .ok_or_else(|| mlua::Error::runtime("internal: prelude not initialised"))?
            .0
            .clone();
        unwrap.call::<Option<Table>>(t.clone())?.unwrap_or_else(|| t.clone())
    };
    let mut ints: Vec<(i64, Value)> = Vec::new();
    let mut strs: Vec<(String, Value)> = Vec::new();
    for pair in store.pairs::<Value, Value>() {
        let (k, v) = pair?;
        match k {
            Value::Integer(i) => ints.push((i, v)),
            Value::String(s) => {
                let k = s.to_str()?.to_string();
                // `__pkg` / `__path` mark references on the Nix side; data must not forge them.
                if k.starts_with("__") {
                    return Err(mlua::Error::runtime(format!(
                        "{at}: key '{k}' is reserved (keys starting with '__' cannot cross the bridge)"
                    )));
                }
                strs.push((k, v))
            }
            other => {
                return Err(mlua::Error::runtime(format!(
                    "{at}: table keys must be strings or list indices, got a {}",
                    other.type_name()
                )));
            }
        }
    }
    match (ints.is_empty(), strs.is_empty()) {
        (true, true) => Ok(Json::Array(vec![])),
        (false, true) => {
            ints.sort_by_key(|(i, _)| *i);
            if ints.iter().enumerate().any(|(n, (i, _))| *i != n as i64 + 1) {
                return Err(mlua::Error::runtime(format!("{at}: list has holes (keys must be 1..n)")));
            }
            ints.iter()
                .map(|(i, v)| to_json(lua, v, &format!("{at}[{i}]")))
                .collect::<mlua::Result<Vec<_>>>()
                .map(Json::Array)
        }
        (true, false) => {
            let mut obj = Map::new();
            for (k, v) in strs {
                let j = to_json(lua, &v, &format!("{at}.{k}"))?;
                obj.insert(k, j);
            }
            Ok(Json::Object(obj))
        }
        (false, false) => Err(mlua::Error::runtime(format!(
            "{at}: table mixes list entries and named keys"
        ))),
    }
}
