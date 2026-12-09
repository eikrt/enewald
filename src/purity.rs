//! Strict evaluation and realisation use a private store. Only pinned bytes and
//! objects produced by the restricted evaluator or executor enter that store.

use crate::{BuildOpts, Common, Executor, SystemImage, drv, lock, lua, native, nix};
use anyhow::{Context, Result, bail};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Seek};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const VERSION: u32 = 1;
mod activation;

pub use activation::{check_activation, check_candidate_policy, receive, send};

pub fn requested(spec: &Json) -> bool {
    spec.get("purity").is_some() || spec.get("reproducibility").is_some()
}

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Result<Self> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let parent = std::env::temp_dir().canonicalize()?;
        loop {
            let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("enewald-purity-{}-{n}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).context("creating strict workspace"),
            }
        }
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = native::nar::remove_tree(&self.0);
    }
}

fn copy_config_file(root: &Path, snapshot: &Path, rel: &Path) -> Result<()> {
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        bail!("invalid config path {}", rel.display());
    }
    let source = root.join(rel);
    let real = source
        .canonicalize()
        .with_context(|| format!("capturing {}", source.display()))?;
    if real != source || !real.is_file() {
        bail!(
            "strict input {} must be a regular file without symbolic links",
            source.display()
        );
    }
    let dest = snapshot.join(rel);
    fs::create_dir_all(dest.parent().unwrap())?;
    fs::copy(real, dest)?;
    Ok(())
}

fn capture(
    root: &Path,
    snapshot: &Path,
    preliminary: &lua::Evaluation,
) -> Result<BTreeSet<PathBuf>> {
    let root = root.canonicalize()?;
    fs::create_dir_all(snapshot)?;
    let mut tracked = BTreeSet::new();
    let mut files = BTreeSet::new();
    for key in preliminary
        .inputs
        .keys()
        .filter(|key| !key.starts_with('<'))
    {
        if let Some(tree) = key.strip_suffix('/') {
            let dir = root.join(tree).canonicalize()?;
            let prefix = dir.strip_prefix(&root)?;
            fs::create_dir_all(snapshot.join(prefix))?;
            for name in lua::tracked_files(&dir)? {
                let rel = prefix.join(name);
                match fs::symlink_metadata(root.join(&rel)) {
                    Ok(_) => {
                        tracked.insert(rel);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        } else {
            files.insert(PathBuf::from(key));
        }
    }
    files.extend(tracked.iter().cloned());
    for rel in files {
        copy_config_file(&root, snapshot, &rel)?;
    }
    Ok(tracked)
}

fn hash(path: &Path) -> Result<(String, u64)> {
    let (digest, size) =
        native::nar::hash(path).with_context(|| format!("hashing {}", path.display()))?;
    Ok((native::sha256_nix32(&digest), size))
}

/// Transfer exactly the bytes checked by the caller, including when a path
/// already exists in the destination. The staged NAR is streamed via disk.
fn copy_verified(source: &Path, store: &native::Store, record: &native::Record) -> Result<()> {
    let dest = store.real(&record.path);
    let expected = (&record.nar_hash, record.nar_size);
    let check = |path: &Path| -> Result<()> {
        let (digest, size) = hash(path)?;
        if (&digest, size) != expected {
            bail!(
                "{}: contents differ from verified {}",
                path.display(),
                record.path
            );
        }
        Ok(())
    };
    if store.is_valid(&record.path) {
        check(&dest)?;
        let old = store
            .record(&record.path)?
            .context("store record disappeared")?;
        if old.references != record.references {
            bail!(
                "{}: existing store references differ from the verified closure",
                record.path
            );
        }
        return Ok(());
    }
    let tmp = store.temp_path("strict-copy")?;
    let archive = store.temp_path("strict-nar")?;
    let result = (|| {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&archive)?;
        native::nar::dump(source, &mut file)?;
        file.rewind()?;
        native::nar::restore(BufReader::new(file), &tmp)?;
        check(&tmp)?;
        store.commit(&tmp, record)?;
        check(&dest)
    })();
    let _ = fs::remove_file(archive);
    let _ = native::nar::remove_tree(&tmp);
    result
}

fn pinned_input(
    store: &native::Store,
    path: &str,
    digest: &str,
    url: Option<&str>,
    sub: &native::substitute::Substituter,
) -> Result<PathBuf> {
    native::parse_store_path(path)?;
    let want = native::substitute::normalize_hash(digest)?;
    if !store.is_valid(path) {
        let existing = native::selected()
            .map(|s| s.real(path))
            .filter(|p| p.exists())
            .or_else(|| Path::new(path).exists().then(|| PathBuf::from(path)));
        if let Some(existing) = existing {
            let (nar_hash, nar_size) = hash(&existing)?;
            if nar_hash != want {
                bail!("{path}: NAR hash differs from the lock pin");
            }
            copy_verified(
                &existing,
                store,
                &native::Record {
                    path: path.to_owned(),
                    nar_hash,
                    nar_size,
                    references: BTreeSet::new(),
                    ca: None,
                    deriver: None,
                    sigs: Vec::new(),
                },
            )?;
        } else if let Some(url) = url {
            let got = store.fetch_tarball(url, "source")?;
            if got != path {
                bail!("{url}: expected pinned store path {path}, got {got}");
            }
        } else {
            // Substitution is available only for an explicitly pinned blob. Its
            // metadata cannot be used to bring other inputs into the build.
            sub.substitute_independent(store, path, &want)?;
        }
    }
    let real = store.real(path);
    if hash(&real)?.0 != want {
        bail!("{path}: NAR hash differs from the lock pin");
    }
    Ok(real)
}

fn package_repo_used(value: &Json, repo: &str) -> bool {
    match value {
        Json::Object(fields) => {
            let is_ref =
                fields.contains_key("ops") && fields.get("path").is_some_and(Json::is_array);
            (is_ref && fields.contains_key("recipe") == (repo == "enewald"))
                || fields.values().any(|v| package_repo_used(v, repo))
        }
        Json::Array(values) => values.iter().any(|v| package_repo_used(v, repo)),
        _ => false,
    }
}

fn resolve_seeds(
    spec: &mut Json,
    pins: &lock::Lock,
    store: &native::Store,
    sub: &native::substitute::Substituter,
) -> Result<()> {
    if spec["image"]["enewald"] == "locked" {
        let target = spec["platform"]["target"]
            .as_str()
            .context("missing target")?;
        let os = spec["platform"]["os"]
            .as_str()
            .context("missing target OS")?;
        let system = format!("{}-{os}", target.split('-').next().unwrap_or_default());
        let seed = pins
            .seeds
            .get(&system)
            .with_context(|| format!("enewald.lock has no enewald seed for {system}"))?;
        pinned_input(store, &seed.path, &seed.nar_hash, None, sub)?;
        spec["image"]["enewaldPath"] = json!(seed.path);
    }
    if spec["image"]["selfhost"]["seed"] == "locked" {
        bail!("strict builds do not support the self-host VM seed path");
    }
    Ok(())
}

fn build_graph(
    store: &native::Store,
    graph: &drv::Graph,
    order: &[String],
    reproducible: bool,
) -> Result<BTreeMap<String, String>> {
    let opts = native::build::BuildOpts {
        strict: true,
        cores: 1,
        ..Default::default()
    };
    let mut verified = BTreeMap::new();
    for path in order {
        let d = &graph[path];
        for output in d.outputs.values() {
            if store.is_valid(output) {
                bail!("{output}: strict executor found an output it did not build for {path}");
            }
        }
        eprintln!("building {path} (strict)");
        native::build::build(store, path, d, &opts)?;
        if reproducible {
            for rebuilt in native::build::rebuild_records(store, path, d, &opts)? {
                let (digest, size) = hash(&store.real(&rebuilt.path))?;
                if (digest.as_str(), size) != (rebuilt.nar_hash.as_str(), rebuilt.nar_size) {
                    bail!("{}: output differs on independent rebuild", rebuilt.path);
                }
                verified.insert(rebuilt.path, digest);
            }
            for output in d.outputs.values() {
                if !verified.contains_key(output) {
                    bail!("{output}: no independent rebuild result");
                }
            }
        }
    }
    Ok(verified)
}

pub fn system(
    root: &Path,
    entry: &str,
    common: &Common,
    preliminary: &lua::Evaluation,
    mut args: lua::EvalArgs,
    lua_only: bool,
    build: Option<&BuildOpts>,
) -> Result<Option<SystemImage>> {
    if common.nixpkgs.is_some() || common.recipes.is_some() {
        bail!(
            "strict build policy requires lockfile pins instead of --nixpkgs or --recipes overrides"
        );
    }
    let temp = Workspace::new()?;
    let config = temp.0.join("config");
    let store = native::Store::new(temp.0.join("store"));
    fs::create_dir_all(store.root.join("nix/store"))?;
    let tracked = capture(root, &config, preliminary)?;
    let lock_file = lock::find(root);
    let lock_text = lock_file.as_ref().map(fs::read_to_string).transpose()?;
    let pins = lock_text
        .as_ref()
        .map(|text| lock::Lock::parse(text, &config.join(lock::FILE)))
        .transpose()?;
    if let Some(text) = &lock_text {
        fs::write(config.join(lock::FILE), text)?;
    }
    let sub = native::substitute::Substituter::pinned(pins.as_ref().and_then(|l| l.cache.as_ref()));
    args.recipes = match pins.as_ref().and_then(|l| l.recipes.as_ref()) {
        Some(pin) if preliminary.inputs.contains_key("<recipes>") => {
            let real = pinned_input(&store, &pin.path, &pin.nar_hash, pin.url.as_deref(), &sub)?;
            Some(lua::RecipeCollection::Verified {
                source: lua::Source::Snapshot {
                    root: real,
                    tracked: BTreeSet::new(),
                },
                hash: pin.nar_hash.clone(),
            })
        }
        _ if preliminary.inputs.contains_key("<recipes>") => {
            bail!("enewald.lock has no native recipes pin")
        }
        _ => None,
    };
    args.initial_system = preliminary.spec["platform"]["system"]
        .as_str()
        .map(str::to_owned);
    let ev = lua::evaluate_with(
        lua::Source::Snapshot {
            root: config.clone(),
            tracked: tracked.clone(),
        },
        entry,
        lua::Limits::default(),
        &args,
    )?;
    for attr in ["purity", "reproducibility", "platform"] {
        if ev.spec[attr] != preliminary.spec[attr] {
            bail!("{attr} changed while capturing strict inputs");
        }
    }
    if ev.inputs != preliminary.inputs {
        bail!("config or recipe inputs changed while capturing strict inputs");
    }
    let mut spec = ev.spec.clone();
    let requires_nixpkgs = package_repo_used(&spec, "nixpkgs")
        || (spec.get("image").is_some() && spec["repositories"] != json!(["enewald"]));
    if (requires_nixpkgs || !lua_only)
        && spec["repositories"] != json!(["enewald"])
        && pins.as_ref().and_then(|p| p.nixpkgs.as_ref()).is_none()
    {
        bail!("strict evaluation requires a nixpkgs pin in enewald.lock");
    }
    let snapshot = store.add_tree(&config, "enewald-config")?;
    let declaration = json!({
        "version": VERSION, "purity": "strict", "reproducibility": spec["reproducibility"],
        "entry": format!("{entry}.lua"), "configStorePath": snapshot, "tracked": tracked,
        "lockDigest": lock_text.as_ref().map(|s| blake3::hash(s.as_bytes()).to_hex().to_string()),
        "inputs": ev.inputs, "flags": ev.flags, "platform": spec["platform"],
        "overrides": { "flags": args.flags, "platform": args.platform },
    });
    if lua_only {
        println!(
            "{}",
            json!({ "spec": spec, "flags": ev.flags, "inputs": ev.inputs, "origins": ev.origins,
            "modules": ev.modules, "inputHash": ev.input_hash(), "purity": declaration })
        );
        return Ok(None);
    }
    if spec["repositories"] == json!(["enewald"]) {
        bail!("strict realisation is unavailable for the native-only image and package backends");
    }
    let pins = pins.context("strict evaluation needs enewald.lock")?;
    let pin = pins
        .nixpkgs
        .as_ref()
        .context("enewald.lock has no nixpkgs pin")?;
    let np = pinned_input(&store, &pin.path, &pin.nar_hash, pin.url.as_deref(), &sub)?;
    if spec.get("replace").is_some() {
        // Force declared rebuilds for every replacement, including transitive ones.
        spec["modes"] = Json::Object(
            spec["replace"]
                .as_object()
                .unwrap()
                .keys()
                .map(|k| (k.clone(), json!("rebuild")))
                .collect(),
        );
    }
    if build.is_some_and(|b| {
        b.executor == Executor::Nix
            || b.generations.profile.is_some()
            || b.publish
            || b.smoke
            || b.keep_going
            || b.report.is_some()
    }) {
        bail!(
            "strict realisation requires the local native executor and does not support --profile, --publish, --smoke, --report or --keep-going"
        );
    }
    if spec["packages"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(_, pkg)| pkg["realise"] == "binary")
    {
        bail!("strict realisation cannot use binary-only packages without verified build evidence");
    }
    spec["purityInputs"] = declaration.clone();
    let packages = nix::strict_bridge(&spec, "packages", &np, &store.root, &config)?;
    let mut drvs = Vec::new();
    let image = if spec.get("image").is_some() {
        resolve_seeds(&mut spec, &pins, &store, &sub)?;
        crate::own_config(&mut spec, entry, common);
        let result = nix::strict_bridge(&spec, "image", &np, &store.root, &config)?;
        let i = if build.is_some_and(|b| b.system_only) {
            "system"
        } else {
            "image"
        };
        let artifact = result
            .get(i)
            .context("image backend has no requested strict artifact")?;
        let derivation = nix::parse_instantiated(artifact);
        drvs.push(derivation.drv_path);
        Some(derivation.out_path)
    } else {
        drvs.extend(
            packages
                .values()
                .map(|p| nix::parse_instantiated(p).drv_path),
        );
        None
    };
    let finish = |paths: &[String], outputs: Vec<String>, evidence: Option<&Json>| {
        if common.json || build.is_none_or(|b| b.dry_run) {
            println!(
                "{}",
                json!({ "flags": ev.flags, "platform": spec["platform"], "purity": declaration,
                "packages": packages, "image": image, "builds": paths, "outputs": outputs, "evidence": evidence })
            );
        } else {
            for output in outputs {
                println!("{output}");
            }
        }
    };
    let Some(build) = build else {
        finish(&drvs, Vec::new(), None);
        return Ok(None);
    };
    let graph = drv::load_graph_with(drvs.iter().map(String::as_str), |path| {
        native::parse_store_path(path)?;
        if !store.is_valid(path) {
            bail!("unverified derivation {path}");
        }
        let d = drv::parse_with(&fs::read_to_string(store.real(path))?, true)?;
        native::build::strict_builder(&d)
            .with_context(|| format!("{path}: strict build policy"))?;
        for input in &d.input_srcs {
            if !store.is_valid(input) {
                bail!("{path}: no verified source for {input}");
            }
        }
        Ok(d)
    })?;
    let order = drv::topo_order(&graph);
    if order.len() != graph.len() {
        bail!("strict build graph contains a cycle");
    }
    if build.dry_run {
        finish(&order, Vec::new(), None);
        return Ok(None);
    }
    let destination = native::active().context(
        "strict builds need a writable native destination store (set ENEWALD_STORE_ROOT)",
    )?;
    if native::daemon::Client::for_store(&destination).is_some() {
        bail!("strict builds need direct access to the destination store");
    }
    let reproducible = spec["reproducibility"] == "required";
    let verified = build_graph(&store, &graph, &order, reproducible)?;
    let outputs = if let Some(image) = &image {
        vec![image.clone()]
    } else {
        drvs.iter()
            .flat_map(|d| graph[d].outputs.values().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let closure = store.closure(outputs.iter().map(String::as_str))?;
    let graph_hashes = order
        .iter()
        .map(|path| Ok((path.clone(), hash(&store.real(path))?.0)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let graph_digest = blake3::hash(&serde_json::to_vec(&graph_hashes)?)
        .to_hex()
        .to_string();
    let artifacts: BTreeMap<_, _> = closure
        .iter()
        .map(|p| {
            let record = store.record(p)?.context("missing closure record")?;
            let (digest, size) = hash(&store.real(p))?;
            Ok((
                p.clone(),
                json!({ "narHash": digest, "narSize": size, "references": record.references }),
            ))
        })
        .collect::<Result<_>>()?;
    let mut evidence = json!({ "kind": "enewald-purity", "version": VERSION, "policy": declaration,
        "build": { "executor": "enewald-native", "rootDerivations": drvs, "graphDigest": graph_digest },
        "outputs": outputs, "closure": artifacts, "rebuilds": verified });
    if let Some(key) = std::env::var_os("ENEWALD_PURITY_SIGNING_KEY") {
        evidence = crate::claims::sign(&evidence, Path::new(&key))?;
    }
    let mut export = closure;
    export.insert(snapshot);
    for path in native::cache::topo(&store, &export.into_iter().collect::<Vec<_>>())? {
        let record = store
            .record(&path)?
            .context("missing verified store record")?;
        // Derivations remain in the private store. Only the artifacts and their closure are exported.
        let record = native::Record {
            deriver: None,
            ..record
        };
        copy_verified(&store.real(&path), &destination, &record)?;
    }
    for (i, path) in outputs.iter().enumerate() {
        if let Some(link) = &build.out_link {
            let link = if i == 0 {
                link.clone()
            } else {
                PathBuf::from(format!("{}-{}", link.display(), i + 1))
            };
            destination.add_root(&link, path)?;
        }
    }
    finish(&order, outputs, Some(&evidence));
    Ok(image.map(|out_path| SystemImage {
        out_path,
        native: true,
        purity: Some(evidence),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"return std.system {
      purity = "strict", platform = { system = "aarch64-linux", cross = "native" },
      options = {}, packages = function() return {} end,
    }"#;

    #[test]
    fn snapshot_keeps_edits_out_after_capture() -> Result<()> {
        let tmp = Workspace::new()?;
        let config = tmp.0.join("config.lua");
        fs::write(&config, CONFIG)?;
        let ev = lua::evaluate(
            lua::Source::Dir(tmp.0.clone()),
            "config",
            lua::Limits::default(),
        )?;
        let root = tmp.0.join("snapshot");
        let tracked = capture(&tmp.0, &root, &ev)?;
        fs::write(config, CONFIG.replace("strict", "changed"))?;
        let after = lua::evaluate(
            lua::Source::Snapshot { root, tracked },
            "config",
            lua::Limits::default(),
        )?;
        assert_eq!(ev.inputs, after.inputs);
        assert_eq!(after.spec["purity"], "strict");
        assert_eq!(after.spec["platform"]["target"], "aarch64-linux");
        Ok(())
    }

    #[test]
    fn strict_policy_requires_explicit_platform_and_lock_pins() -> Result<()> {
        let tmp = Workspace::new()?;
        let config = tmp.0.join("config.lua");
        let eval = || {
            lua::evaluate(
                lua::Source::Dir(tmp.0.clone()),
                "config",
                lua::Limits::default(),
            )
        };
        fs::write(&config, CONFIG.replace(", cross = \"native\"", ""))?;
        assert!(
            eval()
                .unwrap_err()
                .to_string()
                .contains("explicit platform.cross")
        );
        fs::write(
            &config,
            CONFIG.replace("return {} end", "return { hello = nixpkgs.hello } end"),
        )?;
        let ev = eval()?;
        let common = Common {
            config: Some(config),
            nixpkgs: None,
            recipes: None,
            json: true,
            set: Vec::new(),
            system: None,
            no_eval_cache: false,
            target: None,
        };
        assert!(
            matches!(system(&tmp.0, "config", &common, &ev, lua::EvalArgs::default(), true, None),
            Err(e) if e.to_string().contains("requires a nixpkgs pin"))
        );
        Ok(())
    }

    #[test]
    fn fixed_fetch_requires_the_pinned_bytes_even_when_output_exists() -> Result<()> {
        use sha2::Digest;
        let tmp = Workspace::new()?;
        let source = tmp.0.join("input");
        fs::write(&source, "original")?;
        let store = native::Store::new(tmp.0.join("store"));
        let drv_path = "/nix/store/00000000000000000000000000000000-fetch.drv".to_string();
        let output = "/nix/store/11111111111111111111111111111111-fetch".to_string();
        let drv = drv::Drv {
            name: "fetch".into(),
            builder: "builtin:fetchurl".into(),
            system: "builtin".into(),
            args: Vec::new(),
            input_srcs: BTreeSet::new(),
            input_drvs: BTreeMap::new(),
            fixed_output: true,
            output_hash: Some((
                "sha256".into(),
                format!("{:x}", sha2::Sha256::digest(b"original")),
            )),
            outputs: [("out".into(), output.clone())].into(),
            env: [("url".into(), format!("file://{}", source.display()))].into(),
        };
        let graph = [(drv_path.clone(), drv.clone())].into();
        assert!(build_graph(&store, &graph, &[drv_path.clone()], true)?.contains_key(&output));
        fs::write(&source, "changed")?;
        let opts = native::build::BuildOpts {
            strict: true,
            ..Default::default()
        };
        let error = native::build::rebuild_records(&store, &drv_path, &drv, &opts).unwrap_err();
        assert!(error.to_string().contains("hash mismatch"), "{error:#}");
        Ok(())
    }
}
