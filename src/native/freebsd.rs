//! Build FreeBSD libraries and commands in the native aarch64 build VM.

use super::{
    Store,
    build::shell_escape,
    initramfs, source_path,
    substitute::{Substituter, normalize_hash},
    vm::{
        Package, VmOpts, file_name, hex_hash, run_builder_with, validate_archive_aarch64,
        validate_efi_aarch64, validate_freebsd_elf_aarch64, validate_kernel_aarch64,
        validate_static_aarch64,
    },
};
use crate::{drv::Drv, lock::Lock};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value as Json, json};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

pub const BUILDER: &str = "builtin:enewald-freebsd-v1";
const SCRIPT: &[u8] = include_bytes!("freebsd-program.sh");

pub fn lower(
    reference: &Json,
    field: &str,
    lock: &Lock,
    bootstrap_patches: Option<&Path>,
) -> Result<Package> {
    lower_any(reference, field, lock, bootstrap_patches)
}

pub(super) fn lower_any(
    reference: &Json,
    field: &str,
    lock: &Lock,
    bootstrap_patches: Option<&Path>,
) -> Result<Package> {
    let recipe = &reference["recipe"];
    if recipe["buildSystem"] != "freebsd" {
        return super::freebsd_cross::lower(reference, field, lock, bootstrap_patches);
    }
    lower_freebsd(reference, field, lock, bootstrap_patches)
}

fn lower_freebsd(
    reference: &Json,
    field: &str,
    lock: &Lock,
    bootstrap_patches: Option<&Path>,
) -> Result<Package> {
    let recipe = &reference["recipe"];
    ensure!(
        recipe["buildSystem"] == "freebsd",
        "{field}: the native FreeBSD builder requires a buildSystem = \"freebsd\" recipe"
    );
    for key in recipe.as_object().context("missing FreeBSD recipe")?.keys() {
        ensure!(
            [
                "pname",
                "version",
                "src",
                "buildSystem",
                "meta",
                "freebsd",
                "env",
                "buildInputs",
                "nativeBuildInputs",
                "depsBuildBuild",
                "makeFlags",
                "installTargets",
                "hardeningDisable",
                "patches",
                "postPatch",
                "configurePhase",
                "preBuild",
                "postInstall",
            ]
            .contains(&key.as_str()),
            "{field}: the native FreeBSD builder does not support recipe field '{key}'"
        );
    }
    let freebsd = recipe["freebsd"]
        .as_object()
        .context("missing FreeBSD recipe options")?;
    for key in freebsd.keys() {
        ensure!(
            [
                "component",
                "manualSection",
                "extraPaths",
                "aliases",
                "outputs",
                "noLibc",
                "skipIncludes",
                "keepStatic",
            ]
            .contains(&key.as_str()),
            "{field}: the native FreeBSD builder does not support FreeBSD option '{key}'"
        );
    }
    let mut env = validate_env(recipe.get("env"), field)?;
    let mut deps = Vec::new();
    super::freebsd_cross::apply_env_ops(
        &reference["ops"],
        field,
        lock,
        bootstrap_patches,
        &mut env,
        &mut deps,
    )?;
    let make_flags = validate_string_list(recipe.get("makeFlags"), &format!("{field}.makeFlags"))?;
    let install_targets =
        validate_string_list(recipe.get("installTargets"), &format!("{field}.installTargets"))?;
    let hardening_disable = validate_string_list(
        recipe.get("hardeningDisable"),
        &format!("{field}.hardeningDisable"),
    )?;
    let mut host_tools = validate_native_inputs(recipe.get("nativeBuildInputs"), field, "nativeBuildInputs")?;
    let build_build_tools = validate_native_inputs(recipe.get("depsBuildBuild"), field, "depsBuildBuild")?;
    host_tools.extend(build_build_tools);
    host_tools.sort();
    host_tools.dedup();
    let post_patch = validate_optional_string(recipe.get("postPatch"), &format!("{field}.postPatch"))?;
    let configure_phase =
        validate_optional_string(recipe.get("configurePhase"), &format!("{field}.configurePhase"))?;
    let pre_build = validate_optional_string(recipe.get("preBuild"), &format!("{field}.preBuild"))?;
    let post_install =
        validate_optional_string(recipe.get("postInstall"), &format!("{field}.postInstall"))?;

    let pname = file_name(&recipe["pname"], "pname")?;
    let version = file_name(&recipe["version"], "version")?;
    let component = source_subpath(&recipe["freebsd"]["component"])?;
    let extra_paths = recipe["freebsd"]
        .get("extraPaths")
        .cloned()
        .unwrap_or(json!([]));
    let mut staged_paths = vec![component];
    for path in extra_paths
        .as_array()
        .context("freebsd.extraPaths must be a list")?
    {
        staged_paths.push(source_subpath(path)?);
    }
    let source = &recipe["src"];
    source_url(source)?;

    let mut patches = match bootstrap_patches {
        Some(dir) if dir.is_dir() => select_bootstrap_patches(dir, &staged_paths)?,
        _ => Vec::new(),
    };
    if let Some(explicit) = recipe.get("patches")
        && !explicit.is_null()
    {
        let arr = explicit
            .as_array()
            .with_context(|| format!("{field}.patches must be a list"))?;
        for (i, item) in arr.iter().enumerate() {
            let path = item
                .get("__path")
                .and_then(Json::as_str)
                .with_context(|| format!("{field}.patches[{i}]: native FreeBSD builder requires std.path patches"))?;
            patches.push(
                fs::read_to_string(path)
                    .with_context(|| format!("{field}.patches[{i}]: reading {path}"))?,
            );
        }
    }

    if let Some(build_inputs) = recipe.get("buildInputs") {
        let items = build_inputs
            .as_array()
            .with_context(|| format!("{field}.buildInputs must be a list"))?;
        for (i, item) in items.iter().enumerate() {
            let dep_ref = item
                .get("__pkg")
                .with_context(|| format!("{field}.buildInputs[{i}]: expected a package reference"))?;
            if dep_ref["recipe"]
                .get("freebsdBootstrap")
                .and_then(Json::as_str)
                == Some("include")
            {
                ensure!(
                    dep_ref["ops"].as_array().is_some_and(Vec::is_empty),
                    "{field}.buildInputs[{i}]: overrides on freebsdBootstrap include are not supported"
                );
                continue;
            }
            deps.push(lower_any(
                dep_ref,
                &format!("{field}.buildInputs[{i}]"),
                lock,
                bootstrap_patches,
            )?);
        }
    }
    let mut input_paths = Vec::new();
    let mut seen_inputs = BTreeSet::new();
    fn collect_inputs(deps: &[Package], seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        for dep in deps {
            if seen.insert(dep.out_path.clone()) {
                out.push(dep.out_path.clone());
            }
            collect_inputs(dep.deps(), seen, out);
        }
    }
    collect_inputs(&deps, &mut seen_inputs, &mut input_paths);

    let is_program = recipe["freebsd"].get("manualSection").is_some_and(Json::is_string);
    let (kind, program, section, aliases) = if is_program {
        ensure!(
            install_targets.is_empty(),
            "{field}: installTargets is only supported for FreeBSD library recipes"
        );
        let program = file_name(&recipe["meta"]["mainProgram"], "meta.mainProgram")?;
        let section = file_name(&recipe["freebsd"]["manualSection"], "freebsd.manualSection")?;
        let aliases = validate_aliases(recipe["freebsd"].get("aliases"), program, field)?;
        ("program", program, Some(section), aliases)
    } else {
        ensure!(
            recipe["freebsd"].get("aliases").is_none(),
            "{field}: freebsd.aliases is only supported for FreeBSD programs"
        );
        let kind = if component == Path::new("bin") {
            "bundle"
        } else if component == Path::new("stand/efi") {
            "stand"
        } else if component == Path::new("sys") {
            "kernel"
        } else {
            "library"
        };
        let prog = if kind == "bundle" {
            recipe["meta"]["mainProgram"].as_str().unwrap_or("")
        } else {
            ""
        };
        (kind, prog, None, Vec::new())
    };
    let skip_includes = recipe["freebsd"].get("skipIncludes") == Some(&json!(true));

    let seed = |name| {
        lock.seeds
            .get(name)
            .with_context(|| format!("enewald.lock needs the {name} seed"))
    };
    let kernel = seed("linux-kernel-aarch64-linux")?;
    let busybox = seed("busybox-aarch64-linux")?;
    let toolchain = seed("freebsd-sdk-aarch64-linux")?;
    Package::from_plan_with_deps(
        BUILDER,
        &format!("{pname}-{version}-aarch64-freebsd"),
        program,
        json!({
            "kind": kind,
            "source": source,
            "component": component,
            "extraPaths": extra_paths,
            "inputs": input_paths,
            "hostTools": host_tools,
            "env": env,
            "makeFlags": make_flags,
            "installTargets": install_targets,
            "hardeningDisable": hardening_disable,
            "patches": patches,
            "postPatch": post_patch,
            "configurePhase": configure_phase,
            "preBuild": pre_build,
            "postInstall": post_install,
            "program": program,
            "section": section,
            "aliases": aliases,
            "skipIncludes": skip_includes,
            "scriptHash": hex_hash(SCRIPT),
            "kernel": {"path": kernel.path, "narHash": kernel.nar_hash, "file": "Image"},
            "busybox": {"path": busybox.path, "narHash": busybox.nar_hash, "file": "bin/busybox"},
            "toolchain": {"path": toolchain.path, "narHash": toolchain.nar_hash},
        }),
        deps,
    )
}

fn validate_native_inputs(value: Option<&Json>, field: &str, attr: &str) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_array()
        .with_context(|| format!("{field}.{attr} must be a list"))?;
    let mut tools = BTreeSet::new();
    for (i, item) in items.iter().enumerate() {
        let pkg = item
            .get("__pkg")
            .with_context(|| format!("{field}.{attr}[{i}]: expected a package reference"))?;
        ensure!(
            pkg["ops"].as_array().is_some_and(Vec::is_empty),
            "{field}.{attr}[{i}]: host tool overrides are not supported"
        );
        let recipe = &pkg["recipe"];
        if let Some(tool) = recipe.get("hostTool").and_then(Json::as_str) {
            ensure!(
                ["cc", "m4", "byacc", "flex", "lua", "gawk", "gnused", "dtc"].contains(&tool),
                "{field}.{attr}[{i}]: unsupported hostTool '{tool}'"
            );
            tools.insert(format!("host:{tool}"));
        } else if let Some(tool) = recipe.get("freebsdBootstrap").and_then(Json::as_str) {
            ensure!(
                [
                    "makeMinimal",
                    "install",
                    "gencat",
                    "tsort",
                    "lorder",
                    "vtfontcvt",
                    "elfcopy",
                    "config",
                    "rpcgen",
                    "file2c",
                    "bintrans",
                    "xargs-j",
                    "kldxref",
                    "ctfconvert",
                    "ctfmerge",
                ]
                .contains(&tool),
                "{field}.{attr}[{i}]: unsupported freebsdBootstrap tool '{tool}'"
            );
            tools.insert(format!("freebsd:{tool}"));
        } else {
            bail!(
                "{field}.{attr}[{i}]: native FreeBSD builder only supports std.hostTool or std.freebsdBootstrap tools"
            );
        }
    }
    Ok(tools.into_iter().collect())
}

fn select_bootstrap_patches(patches_dir: &Path, staged_paths: &[&Path]) -> Result<Vec<String>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                walk(&path, out)?;
            } else if meta.is_file() {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(patches_dir, &mut files)?;
    let mut selected = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file)
            .with_context(|| format!("reading FreeBSD patch {}", file.display()))?;
        let mut hunks: Vec<Vec<&str>> = Vec::new();
        for line in text.lines() {
            if line.starts_with("diff --git ") || line.starts_with("index ") {
                continue;
            }
            if line.starts_with("--- ") {
                hunks.push(vec![line]);
            } else if let Some(cur) = hunks.last_mut() {
                cur.push(line);
            }
        }
        for hunk in hunks {
            let Some(plus_line) = hunk.get(1) else {
                continue;
            };
            let Some(rest) = plus_line.strip_prefix("+++ ") else {
                continue;
            };
            let raw_path = rest.split([' ', '\t']).next().unwrap_or("");
            let mut comps = Path::new(raw_path).components();
            comps.next();
            let rel = comps.as_path();
            if rel.as_os_str().is_empty() {
                continue;
            }
            if staged_paths.iter().any(|inc| rel.starts_with(inc)) {
                let mut joined = hunk.join("\n");
                joined.push('\n');
                selected.push(joined);
            }
        }
    }
    Ok(selected)
}

pub(super) fn validate_env(value: Option<&Json>, field: &str) -> Result<Map<String, Json>> {
    let Some(value) = value else {
        return Ok(Map::new());
    };
    if value.is_null() {
        return Ok(Map::new());
    }
    let map = value
        .as_object()
        .with_context(|| format!("{field}.env must be a table of string -> string"))?;
    let mut out = Map::new();
    for (k, v) in map {
        let mut chars = k.chars();
        ensure!(
            chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "{field}.env: invalid environment variable name '{k}'"
        );
        let s = v
            .as_str()
            .with_context(|| format!("{field}.env.{k}: expected a string"))?;
        out.insert(k.clone(), Json::String(s.to_owned()));
    }
    Ok(out)
}

pub(super) fn validate_string_list(value: Option<&Json>, field: &str) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let arr = value
        .as_array()
        .with_context(|| format!("{field} must be a list of strings"))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .with_context(|| format!("{field} must contain only strings"))
        })
        .collect()
}

pub(super) fn validate_optional_string(value: Option<&Json>, field: &str) -> Result<Option<String>> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("{field} must be a string"),
    }
}

fn validate_aliases(value: Option<&Json>, program: &str, field: &str) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let arr = value
        .as_array()
        .with_context(|| format!("{field}.freebsd.aliases must be a list"))?;
    let mut seen = BTreeSet::new();
    seen.insert(program.to_owned());
    let mut out = Vec::new();
    for item in arr {
        let alias = file_name(item, "freebsd.aliases entry")?;
        ensure!(
            seen.insert(alias.to_owned()),
            "{field}: duplicate alias '{alias}'"
        );
        out.push(alias.to_owned());
    }
    Ok(out)
}

fn source_subpath(value: &Json) -> Result<&Path> {
    let path = Path::new(value.as_str().context("missing FreeBSD source path")?);
    ensure!(
        !path.as_os_str().is_empty()
            && path.components().all(|c| matches!(c, Component::Normal(_))),
        "expected a relative path inside the FreeBSD source"
    );
    Ok(path)
}

fn source_url(source: &Json) -> Result<String> {
    let owner = file_name(&source["owner"], "GitHub owner")?;
    let repo = file_name(&source["repo"], "GitHub repository")?;
    let rev = file_name(
        source.get("rev").unwrap_or(&source["tag"]),
        "GitHub revision",
    )?;
    Ok(format!(
        "https://codeload.github.com/{owner}/{repo}/tar.gz/{rev}"
    ))
}

pub(super) fn realised_github_source(store: &Store, sub: &Substituter, source: &Json) -> Result<String> {
    let hash = normalize_hash(
        source["hash"]
            .as_str()
            .context("missing FreeBSD source hash")?,
    )?;
    let nix32 = hash
        .strip_prefix("sha256:")
        .context("invalid FreeBSD source hash")?;
    let digest: [u8; 32] = crate::lock::nix32_decode(nix32, 32)?
        .try_into()
        .ok()
        .context("invalid FreeBSD source hash")?;
    let path = source_path(&digest, "source");
    if !store.is_valid(&path) && sub.substitute(store, &path).is_err() {
        let url = source_url(source)?;
        eprintln!("fetching FreeBSD source {url}");
        let fetched = store.fetch_tarball(&url, "source")?;
        ensure!(
            fetched == path,
            "FreeBSD source NAR hash does not match the recipe"
        );
    }
    let record = store
        .record(&path)?
        .context("missing verified FreeBSD source")?;
    ensure!(
        normalize_hash(&record.nar_hash)? == hash,
        "FreeBSD source NAR hash does not match the recipe"
    );
    Ok(path)
}

pub(super) fn append_tree_dedup<W: Write>(
    archive: &mut tar::Builder<W>,
    src: &Path,
    dst: &Path,
    seen: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.is_dir() {
        if seen.insert(dst.to_path_buf()) {
            archive.append_dir(dst, src)?;
        }
        let mut entries: Vec<_> = fs::read_dir(src)?.collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            append_tree_dedup(archive, &entry.path(), &dst.join(entry.file_name()), seen)?;
        }
    } else if seen.insert(dst.to_path_buf()) {
        archive.append_path_with_name(src, dst)?;
    }
    Ok(())
}

fn unpack_component_output(tar_path: &Path, dest: &Path, kind: &str) -> Result<()> {
    fs::create_dir_all(dest)?;
    let mut archive = tar::Archive::new(File::open(tar_path)?);
    let mut files = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        let mut clean = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(c) => clean.push(c),
                _ => bail!("component output path escapes output directory: {}", rel.display()),
            }
        }
        if clean.as_os_str().is_empty() {
            continue;
        }
        let target = dest.join(&clean);
        let entry_kind = entry.header().entry_type();
        if entry_kind.is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry_kind.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = fs::remove_file(&target);
            entry.unpack(&target)?;
            files += 1;
        } else if entry_kind.is_symlink() {
            let link_target = entry
                .link_name()?
                .context("component output symlink missing target")?
                .into_owned();
            ensure!(
                !link_target.is_absolute() || link_target.starts_with("/nix/store/"),
                "component output symlink must be relative or point inside /nix/store/: {}",
                link_target.display()
            );
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = fs::remove_file(&target);
            symlink(&link_target, &target)?;
            files += 1;
        } else if entry_kind.is_hard_link() {
            let link_target = entry
                .link_name()?
                .context("component output hardlink missing target")?
                .into_owned();
            let mut clean_target = PathBuf::new();
            for comp in link_target.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(c) => clean_target.push(c),
                    _ => bail!(
                        "component output hardlink escapes output directory: {}",
                        link_target.display()
                    ),
                }
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = fs::remove_file(&target);
            fs::hard_link(dest.join(&clean_target), &target)?;
            files += 1;
        } else {
            bail!(
                "unsupported entry type {:?} in FreeBSD component output at {}",
                entry_kind,
                clean.display()
            );
        }
    }
    ensure!(files > 0, "FreeBSD component build produced no files");
    match kind {
        "program" => {}
        "bundle" => validate_bundle_tree(dest)?,
        "stand" => validate_stand_tree(dest)?,
        "kernel" => validate_kernel_tree(dest)?,
        _ => validate_library_tree(dest)?,
    }
    Ok(())
}

fn validate_stand_tree(root: &Path) -> Result<()> {
    let bin_dir = root.join("bin");
    ensure!(bin_dir.is_dir(), "FreeBSD EFI loader output must contain bin/");
    let mut efi_bins = 0usize;
    let mut has_loader = false;
    for entry in fs::read_dir(&bin_dir)? {
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".efi") && name != "loader.help.efi" {
            let bytes = fs::read(&path)?;
            validate_efi_aarch64(&bytes)
                .with_context(|| format!("validating {}", path.display()))?;
            efi_bins += 1;
            if matches!(name, "loader.efi" | "loader_lua.efi") {
                has_loader = true;
            }
        }
    }
    ensure!(
        efi_bins > 0 && has_loader,
        "FreeBSD EFI loader output is missing loader.efi / loader_lua.efi"
    );
    let lua_dir = bin_dir.join("lua");
    ensure!(lua_dir.is_dir(), "FreeBSD EFI loader output must contain bin/lua/");
    let has_lua = fs::read_dir(&lua_dir)?.any(|e| {
        e.ok()
            .and_then(|e| e.file_name().into_string().ok())
            .is_some_and(|n| n.ends_with(".lua"))
    });
    ensure!(has_lua, "FreeBSD EFI loader output has no Lua scripts in bin/lua/");
    ensure!(
        bin_dir.join("defaults/loader.conf").is_file(),
        "FreeBSD EFI loader output is missing bin/defaults/loader.conf"
    );
    Ok(())
}

fn validate_kernel_tree(root: &Path) -> Result<()> {
    let kernel = root.join("kernel/kernel");
    ensure!(
        fs::symlink_metadata(&kernel).is_ok_and(|m| m.is_file()),
        "FreeBSD kernel build did not produce kernel/kernel"
    );
    let bytes = fs::read(&kernel)?;
    validate_kernel_aarch64(&bytes).with_context(|| format!("validating {}", kernel.display()))?;
    Ok(())
}

fn validate_bundle_tree(root: &Path) -> Result<()> {
    let bin_dir = root.join("bin");
    ensure!(bin_dir.is_dir(), "FreeBSD command bundle must contain bin/");
    let mut executables = 0usize;
    for entry in fs::read_dir(&bin_dir)? {
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() {
            continue;
        }
        let bytes = fs::read(&path)?;
        if bytes.starts_with(b"\x7fELF") {
            validate_static_aarch64(&bytes, Some(object::elf::ELFOSABI_FREEBSD))
                .with_context(|| format!("validating {}", path.display()))?;
        }
        executables += 1;
    }
    ensure!(executables > 0, "FreeBSD command bundle produced no executables in bin/");
    Ok(())
}

fn validate_library_tree(root: &Path) -> Result<()> {
    let lib_dir = root.join("lib");
    let inc_dir = root.join("include");
    ensure!(
        lib_dir.is_dir() || inc_dir.is_dir(),
        "FreeBSD library output must contain lib/ or include/"
    );
    if lib_dir.is_dir() {
        let mut archives = 0usize;
        let mut scripts = 0usize;
        let mut stack = vec![lib_dir];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir)? {
                let path = entry?.path();
                let meta = fs::symlink_metadata(&path)?;
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file() && path.extension().is_some_and(|e| e == "a") {
                    let bytes = fs::read(&path)?;
                    if bytes.starts_with(b"!<arch>\n") {
                        validate_archive_aarch64(&bytes)
                            .with_context(|| format!("validating {}", path.display()))?;
                        archives += 1;
                    } else if let Ok(text) = std::str::from_utf8(&bytes)
                        && (text.trim_start().starts_with("INPUT(")
                            || text.trim_start().starts_with("GROUP("))
                    {
                        scripts += 1;
                    } else {
                        bail!(
                            "validating {}: expected a static library archive or linker script",
                            path.display()
                        );
                    }
                } else if meta.is_file() {
                    let bytes = fs::read(&path)?;
                    if bytes.starts_with(b"\x7fELF") {
                        validate_freebsd_elf_aarch64(&bytes)
                            .with_context(|| format!("validating {}", path.display()))?;
                    }
                }
            }
        }
        if scripts > 0 {
            ensure!(
                archives > 0,
                "FreeBSD library linker script has no accompanying static archive"
            );
        }
    }
    Ok(())
}

pub fn build(store: &Store, drv: &Drv, work: &Path) -> Result<BTreeSet<String>> {
    let encoded = drv
        .env
        .get("request")
        .context("FreeBSD derivation is missing its build request")?;
    let plan: Json = serde_json::from_slice(&crate::lock::base64_decode(encoded)?)?;
    ensure!(
        plan["scriptHash"] == hex_hash(SCRIPT),
        "FreeBSD derivation uses a different build backend. Re-evaluate the config with this enewald."
    );
    let kind = plan["kind"].as_str().context("missing FreeBSD build kind")?;
    ensure!(
        matches!(kind, "program" | "library" | "bundle" | "stand" | "kernel"),
        "unsupported FreeBSD build kind '{kind}'"
    );
    let component = source_subpath(&plan["component"])?;
    let sub = Substituter::from_lock();
    // Concurrent builds share the SDK, VM boot files and source tree.
    let lock_dir = store.root.join("nix/var/enewald");
    fs::create_dir_all(&lock_dir)?;
    let inputs_lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_dir.join("freebsd-build-inputs.lock"))?;
    inputs_lock.lock()?;
    let kernel = initramfs::seed_file(store, &sub, &plan["kernel"])?;
    let busybox = initramfs::seed_file(store, &sub, &plan["busybox"])?;
    let sdk = initramfs::realise_seed(store, &sub, &initramfs::pin_from_json(&plan["toolchain"])?)?;
    let seed_image = initramfs::resolve_seed_file(&sdk, Path::new("store.squashfs"))?;
    let toolchain_name =
        fs::read_to_string(initramfs::resolve_seed_file(&sdk, Path::new("toolchain"))?)?;
    let tools = format!("/nix/store/{}", toolchain_name.trim());
    super::parse_store_path(&tools)?;
    let host_cc = match initramfs::resolve_seed_file(&sdk, Path::new("host-cc")) {
        Ok(file) => {
            let name = fs::read_to_string(file)?;
            let path = format!("/nix/store/{}", name.trim());
            super::parse_store_path(&path)?;
            Some(path)
        }
        Err(_) => None,
    };
    let source = store
        .real(&realised_github_source(store, &sub, &plan["source"])?)
        .canonicalize()?;
    drop(inputs_lock);

    let job = work.join("job");
    fs::create_dir_all(&job)?;
    let mut archive = tar::Builder::new(BufWriter::with_capacity(
        1 << 20,
        File::create(job.join("source.tar"))?,
    ));
    archive.follow_symlinks(false);
    let extra_paths = plan["extraPaths"]
        .as_array()
        .context("missing FreeBSD source paths")?;
    let paths = extra_paths
        .iter()
        .map(source_subpath)
        .collect::<Result<Vec<_>>>()?;
    let mut seen_src = BTreeSet::new();
    for path in [Path::new("share/mk"), component].into_iter().chain(paths) {
        let input = source.join(path).canonicalize()?;
        ensure!(
            input.starts_with(&source),
            "FreeBSD source path escapes the source tree"
        );
        append_tree_dedup(&mut archive, &input, path, &mut seen_src)?;
    }
    archive.into_inner()?.flush()?;

    let mut input_closure = BTreeSet::new();
    let mut dep_paths = Vec::new();
    let inputs = plan["inputs"]
        .as_array()
        .context("missing FreeBSD inputs list")?;
    if !inputs.is_empty() {
        let mut deps_archive = tar::Builder::new(BufWriter::with_capacity(
            1 << 20,
            File::create(job.join("deps.tar"))?,
        ));
        deps_archive.follow_symlinks(false);
        let mut seen_deps = BTreeSet::new();
        for item in inputs {
            let store_path = item.as_str().context("FreeBSD input path must be a string")?;
            super::parse_store_path(store_path)?;
            ensure!(
                store.is_valid(store_path),
                "FreeBSD dependency {store_path} is not valid in the native store"
            );
            input_closure.insert(store_path.to_owned());
            dep_paths.push(store_path.to_owned());
            let base = store_path
                .strip_prefix("/nix/store/")
                .context("FreeBSD dependency must be in /nix/store")?;
            append_tree_dedup(&mut deps_archive, &store.real(store_path), Path::new(base), &mut seen_deps)?;
        }
        deps_archive.into_inner()?.flush()?;
    }

    let out = drv
        .outputs
        .get("out")
        .context("missing FreeBSD output path")?;
    super::parse_store_path(out)?;

    let (vm_opts, build_tmpfs_mb) = if matches!(kind, "stand" | "kernel") {
        (
            VmOpts {
                mem_mb: 6144,
                cpus: 4,
                timeout_secs: 1800,
            },
            Some(3500u32),
        )
    } else {
        (VmOpts::default(), None)
    };

    let program = if kind == "program" {
        file_name(&plan["program"], "program")?
    } else {
        ""
    };
    let mut settings = format!(
        "kind={}\ntoolchain={}\nhost_cc={}\ncomponent={}\nprogram={}\nout={}\ndep_paths={}\nskip_includes={}\nbuild_jobs={}\nbuild_tmpfs_mb={}\n",
        shell_escape(kind),
        shell_escape(&tools),
        shell_escape(host_cc.as_deref().unwrap_or("")),
        shell_escape(component.to_str().context("invalid component path")?),
        shell_escape(program),
        shell_escape(out),
        shell_escape(&dep_paths.join(" ")),
        u8::from(plan["skipIncludes"] == true),
        vm_opts.cpus,
        build_tmpfs_mb.map_or_else(String::new, |mb| mb.to_string()),
    );
    if let Some(env) = plan["env"].as_object() {
        for (k, v) in env {
            let v = v.as_str().context("FreeBSD env value must be a string")?;
            settings.push_str(&format!("export {k}={}\n", shell_escape(v)));
        }
    }
    fs::write(job.join("settings"), settings)?;

    if let Some(flags) = plan["makeFlags"].as_array()
        && !flags.is_empty()
    {
        let mut script = String::from("set -- \"$@\"");
        for flag in flags {
            let flag = flag.as_str().context("FreeBSD makeFlag must be a string")?;
            script.push(' ');
            script.push_str(&shell_escape(flag));
        }
        script.push('\n');
        fs::write(job.join("make-flags.sh"), script)?;
    }
    if let Some(targets) = plan["installTargets"].as_array()
        && !targets.is_empty()
    {
        let mut script = String::from("set -- \"$@\"");
        for target in targets {
            let target = target
                .as_str()
                .context("FreeBSD installTarget must be a string")?;
            script.push(' ');
            script.push_str(&shell_escape(target));
        }
        script.push('\n');
        fs::write(job.join("install-targets.sh"), script)?;
    }
    if let Some(patches) = plan["patches"].as_array()
        && !patches.is_empty()
    {
        let pdir = job.join("patches");
        fs::create_dir_all(&pdir)?;
        for (i, patch) in patches.iter().enumerate() {
            let text = patch.as_str().context("FreeBSD patch must be a string")?;
            fs::write(pdir.join(format!("{i:04}.patch")), text)?;
        }
    }
    let bash_helper = r#"runHook() { :; }
_sh_quote() {
  local s="$1"
  printf "'%s'" "${s//\'/\'\\\'\'}"
}
concatTo() {
  local target="$1"; shift
  local var
  for var in "$@"; do
    eval "local -n _ref=\"\$var\"" 2>/dev/null || continue
    eval "$target+=(\"\${_ref[@]}\")"
  done
}
substituteInPlace() {
  local file="$1"; shift
  while [ $# -gt 0 ]; do
    local mode="$1" from="$2" to="$3"
    shift 3
    local status=0
    _SUB_FROM="$from" _SUB_TO="$to" gawk '
      BEGIN { RS="^$"; ORS=""; from=ENVIRON["_SUB_FROM"]; to=ENVIRON["_SUB_TO"]; found=0 }
      {
        s = $0
        out = ""
        fl = length(from)
        while ((i = index(s, from)) > 0) {
          out = out substr(s, 1, i - 1) to
          s = substr(s, i + fl)
          found = 1
        }
        print out s
      }
      END { if (!found) exit 42 }
    ' "$file" > "$file.subtmp" || status=$?
    if [ "$status" -eq 0 ]; then
      chmod --reference="$file" "$file.subtmp"
      mv "$file.subtmp" "$file"
    elif [ "$status" -eq 42 ]; then
      rm -f "$file.subtmp"
      if [ "$mode" = "--replace-fail" ]; then
        echo "substituteInPlace: $file does not contain: $from" >&2
        return 1
      fi
    else
      rm -f "$file.subtmp"
      return "$status"
    fi
  done
}
makeFlags=()
makeFlagsArray=()
"#;
    if let Some(post_patch) = plan["postPatch"].as_str() {
        fs::write(job.join("post-patch.sh"), format!("{bash_helper}{post_patch}\n"))?;
    }
    if let Some(configure_phase) = plan["configurePhase"].as_str() {
        let save_env = r#"
{
  printf 'build_dir=%s\n' "$(_sh_quote "$PWD")"
  printf 'export NIX_CFLAGS_COMPILE=%s\n' "$(_sh_quote "$NIX_CFLAGS_COMPILE")"
  if [ "${#makeFlagsArray[@]}" -gt 0 ]; then
    printf 'set -- "$@"'
    for _f in "${makeFlagsArray[@]}"; do
      printf ' %s' "$(_sh_quote "$_f")"
    done
    printf '\n'
  fi
} > /tmp/bb/configure-env.sh
"#;
        fs::write(
            job.join("configure.sh"),
            format!("{bash_helper}{configure_phase}{save_env}"),
        )?;
    }
    if let Some(pre_build) = plan["preBuild"].as_str() {
        let save_env = r#"
{
  printf 'export NIX_CFLAGS_COMPILE=%s\n' "$(_sh_quote "$NIX_CFLAGS_COMPILE")"
  if [ "${#makeFlagsArray[@]}" -gt 0 ]; then
    printf 'set -- "$@"'
    for _f in "${makeFlagsArray[@]}"; do
      printf ' %s' "$(_sh_quote "$_f")"
    done
    printf '\n'
  fi
} > /tmp/bb/prebuild-env.sh
"#;
        fs::write(job.join("pre-build.sh"), format!("{bash_helper}{pre_build}{save_env}"))?;
    }
    if let Some(post_install) = plan["postInstall"].as_str() {
        fs::write(job.join("post-install.sh"), format!("{bash_helper}{post_install}\n"))?;
    }

    let initrd = work.join("build-initramfs.cpio.gz");
    initramfs::write_initrd(&initrd, &busybox, SCRIPT, &[])?;
    run_builder_with(work, &kernel, &initrd, &seed_image, &job, vm_opts)?;

    let output = work.join(out.trim_start_matches('/'));
    let out_tar = job.join("out.tar");
    ensure!(
        fs::symlink_metadata(&out_tar)?.is_file(),
        "builder did not return component output archive"
    );
    unpack_component_output(&out_tar, &output, kind)?;

    if kind == "program" {
        let section = file_name(&plan["section"], "manual section")?;
        let bin = output.join("bin");
        let prog_path = bin.join(program);
        ensure!(
            fs::symlink_metadata(&prog_path).is_ok_and(|m| m.is_file()),
            "builder did not produce bin/{program}"
        );
        let bytes = fs::read(&prog_path)?;
        validate_freebsd_elf_aarch64(&bytes)?;
        fs::set_permissions(&prog_path, fs::Permissions::from_mode(0o755))?;
        let manual = format!("{program}.{section}");
        let man = output.join("share/man").join(format!("man{section}"));
        fs::create_dir_all(&man)?;
        fs::copy(
            initramfs::resolve_seed_file(&source, &component.join(&manual))?,
            man.join(&manual),
        )?;
        if let Some(aliases) = plan["aliases"].as_array() {
            for alias in aliases {
                let alias = file_name(alias, "alias")?;
                symlink(program, bin.join(alias))?;
                symlink(&manual, man.join(format!("{alias}.{section}")))?;
            }
        }
    }

    Ok(input_closure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::SeedPin;
    use std::collections::BTreeMap;

    fn test_lock() -> Lock {
        let pin = |name: &str| SeedPin {
            path: format!("/nix/store/00000000000000000000000000000000-{name}"),
            nar_hash: "sha256:0000000000000000000000000000000000000000000000000000".into(),
        };
        Lock {
            nixpkgs: None,
            recipes: None,
            cache: None,
            seeds: BTreeMap::from([
                ("linux-kernel-aarch64-linux".into(), pin("kernel")),
                ("busybox-aarch64-linux".into(), pin("busybox")),
                ("freebsd-sdk-aarch64-linux".into(), pin("freebsd-sdk")),
            ]),
        }
    }

    fn base_src() -> Json {
        json!({
            "owner": "freebsd",
            "repo": "freebsd-src",
            "rev": "7aedc8de6446ad5a10d553b926423c689f0a3363",
            "hash": "sha256-rr/NWV+oIidsYy4e/zW3Kqtyryt1YdCV2MBarfLJYOM=",
        })
    }

    fn lib_ref(pname: &str, component: &str, deps: Vec<Json>) -> Json {
        json!({
            "ops": [],
            "recipe": {
                "pname": pname,
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": { "component": component },
                "env": { "MK_TESTS": "no" },
                "buildInputs": deps.into_iter().map(|d| json!({"__pkg": d})).collect::<Vec<_>>(),
            }
        })
    }

    #[test]
    fn lowers_transitive_library_and_program_graph() {
        let lock = test_lock();
        let sbuf = lib_ref("freebsd-libsbuf", "lib/libsbuf", vec![]);
        let bsdxml = lib_ref("freebsd-libbsdxml", "lib/libexpat", vec![]);
        let geom = lib_ref("freebsd-libgeom", "lib/libgeom", vec![bsdxml, sbuf]);
        let prog = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-swapon",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": {
                    "component": "sbin/swapon",
                    "manualSection": "8",
                    "aliases": ["swapoff", "swapctl"],
                },
                "buildInputs": [{ "__pkg": geom }],
                "makeFlags": ["LIBGEOM="],
                "meta": { "mainProgram": "swapon" },
            }
        });

        let pkg = lower(&prog, "packages.swapon", &lock, None).unwrap();
        // Output closure includes all transitive libraries before the program.
        let closure = pkg.output_closure();
        assert_eq!(closure.len(), 4);
        assert_eq!(closure.last().unwrap(), &pkg.out_path);

        // Registering writes all 4 derivations and parses transitive input_drvs.
        let root = std::env::temp_dir().join(format!("enewald-fbsd-test-{}", std::process::id()));
        let store = Store::new(&root);
        pkg.register(&store).unwrap();
        let drv = crate::drv::parse(&fs::read_to_string(store.real(&pkg.drv_path)).unwrap()).unwrap();
        assert_eq!(drv.builder, BUILDER);
        assert_eq!(drv.input_drvs.len(), 3, "expected direct + transitive input_drvs");
        for dep_drv in drv.input_drvs.keys() {
            assert!(store.is_valid(dep_drv), "missing registered dep {dep_drv}");
        }
        super::super::nar::remove_tree(&root).unwrap();
    }

    #[test]
    fn rejects_invalid_aliases_and_env() {
        let lock = test_lock();
        let dup_alias = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-swapon",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": {
                    "component": "sbin/swapon",
                    "manualSection": "8",
                    "aliases": ["swapon"],
                },
                "meta": { "mainProgram": "swapon" },
            }
        });
        assert!(lower(&dup_alias, "packages.swapon", &lock, None).is_err());

        let lib_alias = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-libutil",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": { "component": "lib/libutil", "aliases": ["x"] },
            }
        });
        assert!(lower(&lib_alias, "packages.libutil", &lock, None).is_err());

        let bad_env = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-libutil",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": { "component": "lib/libutil" },
                "env": { "BAD-NAME": "1" },
            }
        });
        assert!(lower(&bad_env, "packages.libutil", &lock, None).is_err());
    }

    #[test]
    fn validates_aarch64_static_archive() {
        assert!(validate_archive_aarch64(b"not an archive").is_err());
        assert!(validate_archive_aarch64(b"!<arch>\n").is_err());

        // Minimal 64-byte little-endian ELF64 ET_REL header for EM_AARCH64 / ELFOSABI_FREEBSD.
        let mut elf = [0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[7] = object::elf::ELFOSABI_FREEBSD.0;
        elf[16..18].copy_from_slice(&object::elf::ET_REL.0.to_le_bytes());
        elf[18..20].copy_from_slice(&object::elf::EM_AARCH64.0.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());

        let mut ar = Vec::from(&b"!<arch>\n"[..]);
        let hdr = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "test.o/", "0", "0", "0", "100644", elf.len());
        ar.extend_from_slice(hdr.as_bytes());
        ar.extend_from_slice(&elf);
        validate_archive_aarch64(&ar).unwrap();
    }

    #[test]
    fn validates_host_tools_and_selects_bootstrap_patches() {
        let lock = test_lock();
        let patches_dir = std::env::temp_dir().join(format!("enewald-fbsd-patches-{}", std::process::id()));
        fs::create_dir_all(&patches_dir).unwrap();
        fs::write(
            patches_dir.join("sample.patch"),
            "diff --git a/lib/libifconfig/Makefile b/lib/libifconfig/Makefile\n\
             index 111..222 100644\n\
             --- a/lib/libifconfig/Makefile\n\
             +++ b/lib/libifconfig/Makefile\n\
             @@ -1 +1 @@\n\
             -old\n\
             +new\n\
             diff --git a/sbin/other/foo.c b/sbin/other/foo.c\n\
             --- a/sbin/other/foo.c\n\
             +++ b/sbin/other/foo.c\n\
             @@ -1 +1 @@\n\
             -a\n\
             +b\n",
        )
        .unwrap();

        let matched = select_bootstrap_patches(&patches_dir, &[Path::new("lib/libifconfig")]).unwrap();
        assert_eq!(matched.len(), 1);
        assert!(matched[0].contains("+++ b/lib/libifconfig/Makefile"));
        assert!(!matched[0].contains("sbin/other/foo.c"));

        let ok = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-libifconfig",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": { "component": "lib/libifconfig" },
                "nativeBuildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-lua", "hostTool": "lua" } } },
                    { "__pkg": { "ops": [], "recipe": { "pname": "freebsd-install", "freebsdBootstrap": "install" } } },
                ],
            }
        });
        let pkg = lower(&ok, "packages.libifconfig", &lock, Some(&patches_dir)).unwrap();
        assert!(pkg.drv_path.ends_with(".drv"));

        let bad_tool = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-libifconfig",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": { "component": "lib/libifconfig" },
                "nativeBuildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-nope", "hostTool": "nope" } } },
                ],
            }
        });
        assert!(lower(&bad_tool, "packages.libifconfig", &lock, None).is_err());

        let bundle = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-bin",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": { "component": "bin", "skipIncludes": true },
                "depsBuildBuild": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-cc", "hostTool": "cc" } } },
                ],
                "nativeBuildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-byacc", "hostTool": "byacc" } } },
                ],
                "meta": { "mainProgram": "sh" },
            }
        });
        let bundle_pkg = lower(&bundle, "packages.bin", &lock, None).unwrap();
        assert_eq!(bundle_pkg.program, "sh");

        super::super::nar::remove_tree(&patches_dir).unwrap();
    }

    #[test]
    fn lowers_stand_efi_and_kernel_and_validates_headers() {
        let lock = test_lock();
        let stand = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-stand-efi",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": {
                    "component": "stand/efi",
                    "extraPaths": ["stand", "sys", "include"],
                },
                "buildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "freebsd-include", "freebsdBootstrap": "include" } } },
                ],
                "nativeBuildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "freebsd-vtfontcvt", "freebsdBootstrap": "vtfontcvt" } } },
                    { "__pkg": { "ops": [], "recipe": { "pname": "freebsd-elfcopy", "freebsdBootstrap": "elfcopy" } } },
                ],
                "hardeningDisable": ["stackprotector", "fortify"],
                "makeFlags": ["STRIP=-s", "MK_MAN=no"],
                "postPatch": "true",
                "preBuild": "true",
                "postInstall": "true",
            }
        });
        let stand_pkg = lower(&stand, "packages.stand_efi", &lock, None).unwrap();
        assert!(stand_pkg.deps().is_empty());

        let kernel = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-kernel",
                "version": "15.0.0",
                "src": base_src(),
                "buildSystem": "freebsd",
                "freebsd": {
                    "component": "sys",
                    "extraPaths": ["include"],
                    "outputs": ["out", "debug"],
                    "skipIncludes": true,
                },
                "nativeBuildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-gawk", "hostTool": "gawk" } } },
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-dtc", "hostTool": "dtc" } } },
                    { "__pkg": { "ops": [], "recipe": { "pname": "freebsd-config", "freebsdBootstrap": "config" } } },
                ],
                "hardeningDisable": ["pic", "stackprotector"],
                "env": { "FREEBSD_KERNEL_CONFIG": "GENERIC" },
                "configurePhase": "true",
            }
        });
        let kernel_pkg = lower(&kernel, "packages.kernel", &lock, None).unwrap();
        assert!(kernel_pkg.deps().is_empty());

        // Minimal valid PE32+ ARM64 UEFI application header.
        let mut pe = vec![0u8; 0x100];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44..0x46].copy_from_slice(&0xaa64u16.to_le_bytes());
        pe[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x58 + 68..0x58 + 70].copy_from_slice(&0x000au16.to_le_bytes());
        validate_efi_aarch64(&pe).unwrap();
        pe[0x44] = 0;
        assert!(validate_efi_aarch64(&pe).is_err());

        // Minimal ELF64 aarch64 kernel executable with PT_LOAD and /red/herring PT_INTERP.
        let mut elf = vec![0u8; 64 + 2 * 56 + 16];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[7] = object::elf::ELFOSABI_NONE.0;
        elf[16..18].copy_from_slice(&object::elf::ET_EXEC.0.to_le_bytes());
        elf[18..20].copy_from_slice(&object::elf::EM_AARCH64.0.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0xffff000000000800u64.to_le_bytes()); // e_entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        // Program header 0: PT_LOAD
        elf[64..68].copy_from_slice(&object::elf::PT_LOAD.0.to_le_bytes());
        // Program header 1: PT_INTERP -> "/red/herring\0"
        let ph1 = 64 + 56;
        let interp_off = (64 + 2 * 56) as u64;
        let interp = b"/red/herring\0";
        elf[ph1..ph1 + 4].copy_from_slice(&object::elf::PT_INTERP.0.to_le_bytes());
        elf[ph1 + 8..ph1 + 16].copy_from_slice(&interp_off.to_le_bytes());
        elf[ph1 + 32..ph1 + 40].copy_from_slice(&(interp.len() as u64).to_le_bytes());
        elf[interp_off as usize..interp_off as usize + interp.len()].copy_from_slice(interp);
        validate_kernel_aarch64(&elf).unwrap();
        elf[interp_off as usize] = b'X';
        assert!(validate_kernel_aarch64(&elf).is_err());
    }
}
