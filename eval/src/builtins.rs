//! The store-facing builtins: `derivation`, `derivationStrict`, `<nix/fetchurl.nix>`
//! (`__fetchurl`), `placeholder`, `toFile`, `path`, `filterSource`, `storePath`.
//!
//! Store builtins are ported from `snix-glue` (Snix, GPL-3.0-only), modified in 2026
//! by Eino Korte to run on [Store] instead of Snix's castore/tokio services.
//! Licensed under the GNU General Public License v3.0 only; see `eval/LICENSE`.

use crate::store::{STORE_DIR, Store, Tree};
use bstr::{BString, ByteSlice};
use nix_compat::derivation::{DerivationBuilder, OutputHash, OutputName, OutputsBuilder};
use nix_compat::nixhash::{HashAlgo, NixHash};
use nix_compat::store_path::{StorePath, StorePathName, StorePathNameBuf, hash_placeholder};
use snix_eval::builtin_macros::builtins;
use snix_eval::generators::{self, Gen, GenCo};
use snix_eval::{
    AddContext, Builtin, CatchableErrorKind, CoercionKind, ErrorKind, NixAttrs, NixContext, NixContextElement, NixString, Value,
};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub struct BuiltinState {
    store: Rc<Store>,
    /// `builtins.map` from snix-eval, used to construct lazy thunks via suspended calls.
    map: Value,
}

impl BuiltinState {
    pub fn new(store: Rc<Store>) -> Rc<Self> {
        let map = snix_eval::builtins::pure_builtins()
            .into_iter()
            .find_map(|(name, val)| (name == "map").then_some(val))
            .expect("snix-eval pure_builtins always provides `map`");
        Rc::new(Self { store, map })
    }
}

pub fn all(store: Rc<Store>) -> Vec<(&'static str, Value)> {
    store_builtins::builtins(BuiltinState::new(store))
}

/// Create a genuine memoised Snix thunk that runs `f` the first time it is forced.
async fn suspend<F, Fut>(co: &GenCo, map: &Value, name: &'static str, f: F) -> Result<Value, ErrorKind>
where
    F: Fn(GenCo) -> Fut + 'static,
    Fut: Future<Output = Result<Value, ErrorKind>> + 'static,
{
    let f = Rc::new(f);
    let thunk_fn = Builtin::new(name, None, 1, move |_args| {
        let f = f.clone();
        Gen::new(move |co| generators::pin_generator(async move { f(co).await }))
    });
    let list =
        generators::request_call_with(co, map.clone(), [Value::Builtin(thunk_fn), Value::List(vec![Value::Null].into())]).await;
    Ok(list.to_list()?.into_inner().pop().expect("map over 1-element list returns 1 element"))
}

fn err(msg: impl Into<String>) -> ErrorKind {
    ErrorKind::Abort(msg.into())
}

fn store_err(e: anyhow::Error) -> ErrorKind {
    ErrorKind::Abort(format!("{e:#}"))
}

async fn coerce_strong(co: &GenCo, val: Value) -> Result<NixString, CatchableErrorKind> {
    let val = generators::request_force(co, val).await;
    generators::request_string_coerce(co, val, CoercionKind { strong: true, import_paths: true }).await
}

async fn select_string(co: &GenCo, attrs: &NixAttrs, key: &str) -> Result<Result<Option<String>, CatchableErrorKind>, ErrorKind> {
    if let Some(attr) = attrs.select(key) {
        let s = match coerce_strong(co, attr.clone()).await {
            Ok(s) => s,
            Err(c) => return Ok(Err(c)),
        };
        return Ok(Ok(Some(s.to_str()?.to_owned())));
    }
    Ok(Ok(None))
}

fn store_name(name: &[u8]) -> Result<StorePathNameBuf, ErrorKind> {
    StorePathName::from_slice(name)
        .map(|n| n.to_owned())
        .map_err(|e| err(format!("invalid store path name '{}': {e}", name.to_str_lossy())))
}

/// Read `root` for import, calling `filter` on every entry below it (not on
/// the root itself, as Nix does). A filtered-out directory's contents are
/// never visited.
async fn read_filtered(co: &GenCo, root: &Path, filter: Option<&Value>) -> Result<Tree, ErrorKind> {
    let io = |e: std::io::Error, p: &Path| ErrorKind::IO { path: Some(p.to_path_buf()), error: Rc::new(e) };
    let meta = std::fs::symlink_metadata(root).map_err(|e| io(e, root))?;
    let Some(filter) = filter.filter(|_| meta.is_dir()) else {
        return Tree::read(root).map_err(|e| io(e, root));
    };
    // Preorder walk: a directory is decided before its entries.
    let mut kept: Vec<(Vec<Vec<u8>>, Tree)> = Vec::new();
    let mut stack: Vec<(PathBuf, Vec<Vec<u8>>)> = vec![(root.to_path_buf(), vec![])];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir).map_err(|e| io(e, &dir))?.collect::<Result<_, _>>().map_err(|e| io(e, &dir))?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            use std::os::unix::ffi::OsStrExt;
            let path = e.path();
            let ft = e.file_type().map_err(|err| io(err, &path))?;
            let kind = if ft.is_dir() {
                "directory"
            } else if ft.is_file() {
                "regular"
            } else if ft.is_symlink() {
                "symlink"
            } else {
                "unknown"
            };
            let keep = generators::request_force(
                co,
                generators::request_call_with(
                    co,
                    filter.clone(),
                    [Value::String(path.as_os_str().as_bytes().into()), Value::String(kind.into())],
                )
                .await,
            )
            .await
            .as_bool()?;
            if !keep {
                continue;
            }
            let mut r = rel.clone();
            r.push(e.file_name().as_bytes().to_vec());
            if ft.is_dir() {
                kept.push((r.clone(), Tree::Dir(BTreeMap::new())));
                stack.push((path, r));
            } else {
                kept.push((r, Tree::read(&path).map_err(|err| io(err, &path))?));
            }
        }
    }
    let mut top = Tree::Dir(BTreeMap::new());
    for (rel, node) in kept {
        let mut cur = &mut top;
        for c in &rel[..rel.len() - 1] {
            let Tree::Dir(m) = cur else { unreachable!() };
            cur = m.get_mut(c).expect("parent directory kept before its entries");
        }
        let Tree::Dir(m) = cur else { unreachable!() };
        m.insert(rel.last().unwrap().clone(), node);
    }
    Ok(top)
}

async fn import_helper(
    store: Rc<Store>,
    co: GenCo,
    path: PathBuf,
    name: Option<&Value>,
    filter: Option<&Value>,
    recursive: bool,
    expected: Option<[u8; 32]>,
) -> Result<Value, ErrorKind> {
    let name = match name {
        Some(n) => store_name(&generators::request_force(&co, n.clone()).await.to_str()?)?,
        None => {
            use std::os::unix::ffi::OsStrExt;
            let f = path.file_name().ok_or_else(|| err(format!("{}: path without a basename", path.display())))?;
            store_name(f.as_bytes())?
        }
    };
    let real = store.readable(&path)?;
    if std::fs::symlink_metadata(&real).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(err(format!("{}: importing a symlink is ill-defined", path.display())));
    }
    let tree = read_filtered(&co, &real, filter).await?;
    let out = store.add_tree(&name, &tree, recursive, expected).map_err(store_err)?;
    Ok(NixString::new_context_from(NixContextElement::Plain(out.clone()).into(), out).into())
}

/// Store paths, derivations and outputs a derivation's inputs refer to.
fn populate_inputs(store: &Store, drv: &mut DerivationBuilder, ctx: NixContext) -> Result<(), ErrorKind> {
    let parse = |s: &str| -> Result<StorePath, ErrorKind> {
        StorePath::from_absolute_path(s.as_bytes()).map_err(|e| err(format!("invalid store path in context '{s}': {e}")))
    };
    for element in ctx.iter() {
        match element {
            NixContextElement::Plain(p) => {
                drv.input_sources.insert(parse(p)?);
            }
            NixContextElement::Single { name, derivation } => {
                let name: OutputName = name.parse().map_err(|e| err(format!("output name {name}: {e}")))?;
                drv.input_derivations.entry(parse(derivation)?).or_default().insert(name);
            }
            NixContextElement::Derivation(drv_path) => {
                let names = store
                    .drv_output_names(drv_path)
                    .ok_or_else(|| err(format!("unknown derivation in context: {drv_path}")))?;
                let e = drv.input_derivations.entry(parse(drv_path)?).or_default();
                for n in names {
                    e.insert(n.parse().map_err(|e| err(format!("output name {n}: {e}")))?);
                }
                drv.input_sources.insert(parse(drv_path)?);
            }
        }
    }
    Ok(())
}

const IGNORE_NULLS: &str = "__ignoreNulls";
const STRUCTURED_ATTRS: &str = "__structuredAttrs";
const STRUCTURED_ATTRS_JSON: &str = "__json";

async fn derivation_strict_impl(store: Rc<Store>, co: GenCo, input: Value) -> Result<Value, ErrorKind> {
    if input.is_catchable() {
        return Ok(input);
    }
    let input = input.to_attrs()?;
    let name = generators::request_force(&co, input.select_required("name")?.clone()).await;
    if name.is_catchable() {
        return Ok(name);
    }
    let name = name.to_str().context("determining derivation name")?;
    let drv_name = store_name(&name)?;

    let mut drv = DerivationBuilder::default();
    let mut ctx = NixContext::new();
    fn insert_env(drv: &mut DerivationBuilder, k: &str, v: BString) -> Result<(), ErrorKind> {
        if drv.environment.insert(k.into(), v).is_some() {
            return Err(err(format!("duplicate environment variable '{k}'")));
        }
        Ok(())
    }

    let ignore_nulls = match input.select(IGNORE_NULLS) {
        Some(b) => generators::request_force(&co, b.clone()).await.as_bool()?,
        None => false,
    };
    let mut structured: Option<BTreeMap<&str, serde_json::Value>> = match input.select(STRUCTURED_ATTRS) {
        Some(b) => generators::request_force(&co, b.clone()).await.as_bool()?.then_some(Default::default()),
        None => None,
    };

    for (arg_name, arg_value) in input.iter_sorted() {
        let arg_name = arg_name.to_str()?;
        let value = generators::request_force(&co, arg_value.clone()).await;
        if ignore_nulls && matches!(value, Value::Null) {
            continue;
        }
        match arg_name {
            "args" => {
                for arg in value.to_list()? {
                    let s = match coerce_strong(&co, arg).await {
                        Ok(s) => s,
                        Err(c) => return Ok(Value::from(c)),
                    };
                    ctx.mimic(&s);
                    drv.arguments.push(s.to_str()?.to_owned());
                }
            }
            "outputs" => {
                let outputs = value.to_list().context("looking at the `outputs` parameter of the derivation")?;
                let mut names = Vec::new();
                for o in outputs {
                    let o = generators::request_force(&co, o).await.to_str().context("determining output name")?;
                    ctx.mimic(&o);
                    let n: OutputName = o.to_str()?.parse().map_err(|e| err(format!("output name: {e}")))?;
                    names.push(n);
                }
                let set: BTreeSet<_> = names.iter().cloned().collect();
                if set.len() != names.len() {
                    return Err(err("duplicate derivation output"));
                }
                drv.outputs = OutputsBuilder::InputAddressed(set);
                match structured.as_mut() {
                    Some(s) => {
                        s.insert(arg_name, names.iter().map(|n| n.to_string()).collect());
                    }
                    None => {
                        let joined = names.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(" ");
                        insert_env(&mut drv, arg_name, joined.into())?;
                    }
                }
            }
            "builder" | "system" => {
                let s = match coerce_strong(&co, value).await {
                    Ok(s) => s,
                    Err(c) => return Ok(Value::from(c)),
                };
                ctx.mimic(&s);
                if arg_name == "builder" {
                    s.to_str()?.clone_into(&mut drv.command);
                } else {
                    s.to_str()?.clone_into(&mut drv.system);
                }
                if let Some(st) = structured.as_mut() {
                    st.insert(arg_name, s.to_str()?.to_owned().into());
                } else {
                    insert_env(&mut drv, arg_name, s.as_bytes().into())?;
                }
            }
            STRUCTURED_ATTRS if structured.is_some() => continue,
            IGNORE_NULLS => continue,
            _ => {
                if arg_name == STRUCTURED_ATTRS_JSON {
                    return Err(err("__json must not be set by a derivation"));
                }
                match structured.as_mut() {
                    Some(st) => {
                        let val = generators::request_force(&co, value).await;
                        if val.is_catchable() {
                            return Ok(val);
                        }
                        let (json, c) = val.into_contextful_json(&co).await?;
                        ctx.extend(c);
                        st.insert(arg_name, json);
                    }
                    None => {
                        let s = match coerce_strong(&co, value).await {
                            Ok(s) => s,
                            Err(c) => return Ok(Value::from(c)),
                        };
                        ctx.mimic(&s);
                        insert_env(&mut drv, arg_name, s.as_bytes().into())?;
                    }
                }
            }
        }
    }

    // Fixed-output derivations.
    let get = |r: Result<Result<Option<String>, CatchableErrorKind>, ErrorKind>| r;
    let hash_str = match get(select_string(&co, &input, "outputHash").await)? {
        Ok(v) => v.filter(|s| !s.is_empty()),
        Err(c) => return Ok(Value::from(c)),
    };
    let hash_algo = match get(select_string(&co, &input, "outputHashAlgo").await)? {
        Ok(v) => v.filter(|s| !s.is_empty()),
        Err(c) => return Ok(Value::from(c)),
    };
    let hash_mode = match get(select_string(&co, &input, "outputHashMode").await)? {
        Ok(v) => v.filter(|s| !s.is_empty()),
        Err(c) => return Ok(Value::from(c)),
    };
    if let Some(hash_str) = hash_str {
        if !drv.outputs.is_single() && !drv.outputs.contains(&OutputName::out()) {
            return Err(err("a fixed-output derivation must have a single output, 'out'"));
        }
        let mode = hash_mode
            .map(|s| s.parse().map_err(|e| err(format!("outputHashMode: {e}"))))
            .transpose()?
            .unwrap_or_default();
        let algo: Option<HashAlgo> =
            hash_algo.map(|s| s.parse()).transpose().map_err(|e| err(format!("outputHashAlgo: {e}")))?;
        let hash = NixHash::from_str(&hash_str, algo).map_err(|e| err(format!("outputHash: {e}")))?;
        drv.outputs = OutputsBuilder::Fixed(OutputHash { mode, hash });
    }

    // Output names are set by the builder; drop variables that shadow them.
    let names: Vec<String> = drv.outputs.names().map(|n| n.to_string()).collect();
    for n in &names {
        drv.environment.remove(n.as_str());
    }
    if let Some(st) = structured {
        drv.environment.insert(STRUCTURED_ATTRS_JSON.to_string(), BString::from(serde_json::to_string(&st)?));
    }

    populate_inputs(&store, &mut drv, ctx)?;
    let (drv_path, outs) = store.add_derivation(&drv_name, drv).map_err(store_err)?;
    let drv_attr = (
        "drvPath".to_owned(),
        NixString::new_context_from(NixContextElement::Derivation(drv_path.clone()).into(), drv_path.as_str()),
    );
    Ok(Value::Attrs(NixAttrs::from_iter(
        outs.into_iter()
            .map(|(n, p)| {
                let c = NixContextElement::Single { name: n.clone(), derivation: drv_path.clone() };
                (n, NixString::new_context_from(c.into(), p))
            })
            .chain(std::iter::once(drv_attr)),
    )))
}

/// Native implementation of the `derivation` builtin: wraps `derivationStrict`
/// lazily so accessing non-path attributes (`type`, `name`, `drvAttrs`, `meta`,
/// `outputName`, etc.) does not instantiate the derivation.
async fn derivation_impl(state: Rc<BuiltinState>, co: GenCo, input: Value) -> Result<Value, ErrorKind> {
    if input.is_catchable() {
        return Ok(input);
    }
    let drv_attrs = input.to_attrs()?;

    let outputs: Vec<NixString> = match drv_attrs.select("outputs") {
        Some(v) => {
            let forced = generators::request_force(&co, v.clone()).await;
            if forced.is_catchable() {
                return Ok(forced);
            }
            let mut names = Vec::new();
            for elem in forced.to_list()? {
                let elem = generators::request_force(&co, elem).await;
                if elem.is_catchable() {
                    return Ok(elem);
                }
                names.push(elem.to_contextful_str()?);
            }
            names
        }
        None => vec![NixString::from("out")],
    };
    if outputs.is_empty() {
        return Err(err("'head' called on an empty list"));
    }

    let strict_store = state.store.clone();
    let strict_input = Value::Attrs(drv_attrs.clone());
    let strict_thunk = suspend(&co, &state.map, "derivationStrict", move |co| {
        derivation_strict_impl(strict_store.clone(), co, strict_input.clone())
    })
    .await?;

    let strict_for_drv = strict_thunk.clone();
    let drv_path_thunk = suspend(&co, &state.map, "derivation.drvPath", move |co| {
        let strict_for_drv = strict_for_drv.clone();
        async move {
            let strict_val = generators::request_force(&co, strict_for_drv).await;
            if strict_val.is_catchable() {
                return Ok(strict_val);
            }
            Ok(strict_val.to_attrs()?.select_required("drvPath")?.clone())
        }
    })
    .await?;

    // Each output attrset references every output (including itself) via a
    // shared thunk so `deepForce` terminates on the pointer cycle.
    let outputs_cell: Rc<OnceCell<Vec<Value>>> = Rc::new(OnceCell::new());
    let mut output_thunks = Vec::with_capacity(outputs.len());
    for idx in 0..outputs.len() {
        let cell = outputs_cell.clone();
        let thunk = suspend(&co, &state.map, "derivation.output", move |_co| {
            let cell = cell.clone();
            async move { Ok(cell.get().expect("derivation outputs initialized")[idx].clone()) }
        })
        .await?;
        output_thunks.push(thunk);
    }

    let mut common_overlay: BTreeMap<NixString, Value> = BTreeMap::new();
    for (name, thunk) in outputs.iter().zip(output_thunks.iter()) {
        common_overlay.entry(name.clone()).or_insert_with(|| thunk.clone());
    }
    common_overlay.insert(NixString::from("all"), Value::List(output_thunks.clone().into()));
    common_overlay.insert(NixString::from("drvAttrs"), Value::Attrs(drv_attrs.clone()));
    let common_attrs = drv_attrs.update(NixAttrs::from_iter(common_overlay));

    let mut output_values = Vec::with_capacity(outputs.len());
    for name in outputs {
        let strict_for_out = strict_thunk.clone();
        let key = name.clone();
        let out_path_thunk = suspend(&co, &state.map, "derivation.outPath", move |co| {
            let strict_for_out = strict_for_out.clone();
            let key = key.clone();
            async move {
                let strict_val = generators::request_force(&co, strict_for_out).await;
                if strict_val.is_catchable() {
                    return Ok(strict_val);
                }
                Ok(strict_val.to_attrs()?.select_required(&key)?.clone())
            }
        })
        .await?;

        let per_output = NixAttrs::from_iter([
            (NixString::from("outPath"), out_path_thunk),
            (NixString::from("drvPath"), drv_path_thunk.clone()),
            (NixString::from("type"), Value::from("derivation")),
            (NixString::from("outputName"), Value::String(name)),
        ]);
        output_values.push(Value::Attrs(common_attrs.clone().update(per_output)));
    }

    let first = output_values[0].clone();
    outputs_cell.set(output_values).ok().expect("outputs_cell set once");
    Ok(first)
}

#[builtins(state = "Rc<BuiltinState>")]
pub mod store_builtins {
    use super::*;
    use snix_eval::generators::Gen;

    #[builtin("placeholder")]
    async fn builtin_placeholder(co: GenCo, input: Value) -> Result<Value, ErrorKind> {
        if input.is_catchable() {
            return Ok(input);
        }
        let s = input.to_str().context("looking at output name in builtins.placeholder")?;
        Ok(hash_placeholder(s.to_str()?).into())
    }

    #[builtin("derivation")]
    async fn builtin_derivation(state: Rc<BuiltinState>, co: GenCo, input: Value) -> Result<Value, ErrorKind> {
        derivation_impl(state, co, input).await
    }

    #[builtin("derivationStrict")]
    async fn builtin_derivation_strict(state: Rc<BuiltinState>, co: GenCo, input: Value) -> Result<Value, ErrorKind> {
        derivation_strict_impl(state.store.clone(), co, input).await
    }

    /// Backing builtin for `<nix/fetchurl.nix>`: constructs a fixed-output
    /// `builtin:fetchurl` derivation from the documented Nix fetchurl parameters.
    #[builtin("__fetchurl")]
    async fn builtin_corepkgs_fetchurl(state: Rc<BuiltinState>, co: GenCo, input: Value) -> Result<Value, ErrorKind> {
        if input.is_catchable() {
            return Ok(input);
        }
        let args = input.to_attrs()?;
        const ALLOWED: &[&str] = &[
            "system",
            "url",
            "hash",
            "md5",
            "sha1",
            "sha256",
            "sha512",
            "outputHash",
            "outputHashAlgo",
            "executable",
            "unpack",
            "name",
        ];
        for (k, _) in args.iter() {
            let name = k.to_str()?;
            if !ALLOWED.contains(&name) {
                return Err(err(format!("unexpected argument '{name}' passed to <nix/fetchurl.nix>")));
            }
        }

        let url = args.select_required("url")?.clone();
        let name = match args.select("name") {
            Some(v) => v.clone(),
            None => {
                let forced = generators::request_force(&co, url.clone()).await;
                if forced.is_catchable() {
                    return Ok(forced);
                }
                let url_str = match generators::request_string_coerce(
                    &co,
                    forced,
                    CoercionKind { strong: true, import_paths: false },
                )
                .await
                {
                    Ok(s) => s,
                    Err(c) => return Ok(c.into()),
                };
                let bytes = url_str.as_bytes();
                let base = match bytes.iter().rposition(|&b| b == b'/') {
                    Some(i) => &bytes[i + 1..],
                    None => bytes,
                };
                Value::String(NixString::new_inherit_context_from(&url_str, base))
            }
        };

        let executable = match args.select("executable") {
            Some(v) => {
                let forced = generators::request_force(&co, v.clone()).await;
                if forced.is_catchable() {
                    return Ok(forced);
                }
                forced.as_bool()?
            }
            None => false,
        };
        let unpack = match args.select("unpack") {
            Some(v) => {
                let forced = generators::request_force(&co, v.clone()).await;
                if forced.is_catchable() {
                    return Ok(forced);
                }
                forced.as_bool()?
            }
            None => false,
        };

        let explicit_hash = args.select("outputHash").cloned();
        let explicit_algo = args.select("outputHashAlgo").cloned();
        let (output_hash, output_hash_algo) = if let (Some(h), Some(a)) = (explicit_hash.clone(), explicit_algo.clone()) {
            (h, a)
        } else {
            let mut chosen: Option<(Value, &'static str)> = None;
            for (param, algo) in [("hash", ""), ("sha512", "sha512"), ("sha1", "sha1"), ("md5", "md5")] {
                if let Some(v) = args.select(param) {
                    let forced = generators::request_force(&co, v.clone()).await;
                    if forced.is_catchable() {
                        return Ok(forced);
                    }
                    let s = forced.to_contextful_str()?;
                    if !s.as_bytes().is_empty() {
                        chosen = Some((Value::String(s), algo));
                        break;
                    }
                }
            }
            let (default_hash, default_algo) = match chosen {
                Some(pair) => pair,
                None => (args.select("sha256").cloned().unwrap_or_else(|| Value::from("")), "sha256"),
            };
            (
                explicit_hash.unwrap_or(default_hash),
                explicit_algo.unwrap_or_else(|| Value::from(default_algo)),
            )
        };

        let impure_env_vars = Value::List(
            ["http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy"]
                .into_iter()
                .map(Value::from)
                .collect::<Vec<_>>()
                .into(),
        );
        let drv_attrs = NixAttrs::from_iter([
            (NixString::from("builder"), Value::from("builtin:fetchurl")),
            (NixString::from("system"), Value::from("builtin")),
            (NixString::from("name"), name),
            (NixString::from("url"), url.clone()),
            (NixString::from("urls"), Value::List(vec![url].into())),
            (NixString::from("executable"), Value::Bool(executable)),
            (NixString::from("unpack"), Value::Bool(unpack)),
            (NixString::from("outputHash"), output_hash),
            (NixString::from("outputHashAlgo"), output_hash_algo),
            (NixString::from("outputHashMode"), Value::from(if unpack || executable { "recursive" } else { "flat" })),
            (NixString::from("preferLocalBuild"), Value::Bool(true)),
            (NixString::from("impureEnvVars"), impure_env_vars),
        ]);
        derivation_impl(state, co, Value::Attrs(drv_attrs)).await
    }

    #[builtin("toFile")]
    async fn builtin_to_file(state: Rc<BuiltinState>, co: GenCo, name: Value, content: Value) -> Result<Value, ErrorKind> {
        if name.is_catchable() {
            return Ok(name);
        }
        if content.is_catchable() {
            return Ok(content);
        }
        let name = name.to_str().context("evaluating the `name` parameter of builtins.toFile")?;
        let name = store_name(&name)?;
        let content = content.to_contextful_str().context("evaluating the `content` parameter of builtins.toFile")?;
        if content.iter_ctx_derivation().count() > 0 || content.iter_ctx_single_outputs().count() > 0 {
            return Err(ErrorKind::UnexpectedContext);
        }
        let refs = content.iter_ctx_plain().map(|s| s.to_string()).collect();
        let path = state.store.add_text(&name, content.as_bytes(), refs).map_err(store_err)?;
        Ok(NixString::new_context_from(NixContextElement::Plain(path.clone()).into(), path).into())
    }

    #[builtin("path")]
    async fn builtin_path(state: Rc<BuiltinState>, co: GenCo, args: Value) -> Result<Value, ErrorKind> {
        let args = args.to_attrs()?;
        let path = match snix_eval::builtins::coerce_value_to_path(
            &co,
            generators::request_force(&co, args.select_required("path")?.clone()).await,
        )
        .await?
        {
            Ok(p) => p,
            Err(c) => return Ok(c.into()),
        };
        let filter = args.select("filter");
        let recursive = args.select("recursive").map(|r| r.as_bool()).transpose()?.unwrap_or(true);
        let expected = args
            .select("sha256")
            .map(|h| {
                h.to_str().and_then(|s| match NixHash::from_str(s.to_str()?, Some(HashAlgo::Sha256)) {
                    Ok(NixHash::Sha256(d)) => Ok(d),
                    Ok(_) => unreachable!(),
                    Err(e) => Err(ErrorKind::InvalidHash(e.to_string())),
                })
            })
            .transpose()?;
        import_helper(state.store.clone(), co, path, args.select("name"), filter, recursive, expected).await
    }

    #[builtin("filterSource")]
    async fn builtin_filter_source(
        state: Rc<BuiltinState>,
        co: GenCo,
        #[lazy] filter: Value,
        path: Value,
    ) -> Result<Value, ErrorKind> {
        let path = match snix_eval::builtins::coerce_value_to_path(&co, generators::request_force(&co, path).await).await? {
            Ok(p) => p,
            Err(c) => return Ok(c.into()),
        };
        import_helper(state.store.clone(), co, path, None, Some(&filter), true, None).await
    }

    // Evaluation-time fetchers. nixpkgs names them (so they must exist: Snix
    // checks names when compiling) but enewald's evaluations don't call them;
    // sources come from the lock and fixed-output derivations.
    #[builtin("fetchGit")]
    async fn builtin_fetch_git(co: GenCo, args: Value) -> Result<Value, ErrorKind> {
        let _ = args;
        Err(err("builtins.fetchGit is not supported by enewald-eval (use a fixed-output fetcher)"))
    }

    #[builtin("fetchTarball")]
    async fn builtin_fetch_tarball(co: GenCo, args: Value) -> Result<Value, ErrorKind> {
        let _ = args;
        Err(err("builtins.fetchTarball is not supported by enewald-eval (use a fixed-output fetcher)"))
    }

    #[builtin("fetchurl")]
    async fn builtin_fetchurl(co: GenCo, args: Value) -> Result<Value, ErrorKind> {
        let _ = args;
        Err(err("builtins.fetchurl is not supported by enewald-eval (use a fixed-output fetcher)"))
    }

    #[builtin("storePath")]
    async fn builtin_store_path(state: Rc<BuiltinState>, co: GenCo, path: Value) -> Result<Value, ErrorKind> {
        let p = match &path {
            Value::String(s) => PathBuf::from(s.to_str()?),
            Value::Path(p) => p.to_path_buf(),
            _ => return Err(ErrorKind::TypeError { expected: "string or path", actual: path.type_of() }),
        };
        let s = p.to_string_lossy().to_string();
        let (sp, _) = StorePath::from_absolute_path_full(&s).map_err(|e| err(format!("{s}: not in {STORE_DIR}: {e}")))?;
        if !state.store.readable(&p)?.exists() {
            return Err(ErrorKind::IO { path: Some(p), error: Rc::new(std::io::ErrorKind::NotFound.into()) });
        }
        Ok(NixString::new_context_from(NixContextElement::Plain(sp.to_absolute_path()).into(), s.as_str()).into())
    }
}
