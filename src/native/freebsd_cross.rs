//! Cross-build Autotools, Make, CMake, Meson, and custom recipes targeting
//! aarch64-unknown-freebsd inside the offline aarch64 Linux build VM.

use super::{
    Store,
    build::shell_escape,
    freebsd::{append_tree_dedup, lower_any, realised_github_source, validate_env, validate_optional_string, validate_string_list},
    initramfs,
    substitute::{self, Substituter, normalize_hash},
    vm::{
        Package, VmOpts, file_name, hex_hash, run_builder_with, validate_archive_aarch64,
        validate_freebsd_elf_aarch64,
    },
};
use crate::{drv::Drv, lock::Lock};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value as Json, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};

pub const BUILDER: &str = "builtin:enewald-freebsd-cross-v1";
const SCRIPT: &[u8] = include_bytes!("freebsd-cross.sh");

const ALLOWED_FIELDS: &[&str] = &[
    "pname",
    "version",
    "src",
    "buildSystem",
    "meta",
    "env",
    "buildInputs",
    "propagatedBuildInputs",
    "nativeBuildInputs",
    "depsBuildBuild",
    "patches",
    "patchFlags",
    "sourceRoot",
    "configureScript",
    "configurePlatforms",
    "configureFlags",
    "cmakeDir",
    "cmakeBuildDir",
    "dontUseCmakeBuildDir",
    "cmakeFlags",
    "mesonFlags",
    "makeFlags",
    "buildFlags",
    "installFlags",
    "installTargets",
    "hardeningDisable",
    "dontConfigure",
    "dontBuild",
    "dontStrip",
    "dontDisableStatic",
    "dontAddStaticConfigureFlags",
    "enableParallelBuilding",
    "enableParallelInstalling",
    "doCheck",
    "postPatch",
    "preConfigure",
    "configurePhase",
    "postConfigure",
    "preBuild",
    "buildPhase",
    "postBuild",
    "preCheck",
    "checkPhase",
    "postCheck",
    "preInstall",
    "installPhase",
    "postInstall",
    "preFixup",
    "postFixup",
];

const ALLOWED_HOST_TOOLS: &[&str] = &[
    "cc",
    "m4",
    "byacc",
    "bison",
    "flex",
    "lua",
    "gawk",
    "gnused",
    "dtc",
    "perl",
    "pkg-config",
    "xz",
    "bzip2",
    "gzip",
    "gnutar",
    "cmake",
    "meson",
    "ninja",
    "python3",
    "autoconf",
    "automake",
    "libtool",
    "autoreconfHook",
    "updateAutotoolsGnuConfigScriptsHook",
    "makeBinaryWrapper",
    "makeWrapper",
    "file",
];

pub fn lower(
    reference: &Json,
    field: &str,
    lock: &Lock,
    bootstrap_patches: Option<&Path>,
) -> Result<Package> {
    let recipe = &reference["recipe"];
    let bs = recipe["buildSystem"]
        .as_str()
        .context("missing buildSystem")?;
    ensure!(
        matches!(bs, "autotools" | "make" | "cmake" | "meson" | "custom"),
        "{field}: unsupported cross buildSystem '{bs}'"
    );
    for key in recipe.as_object().context("missing recipe")?.keys() {
        ensure!(
            ALLOWED_FIELDS.contains(&key.as_str()),
            "{field}: the native FreeBSD cross builder does not support recipe field '{key}'"
        );
    }

    let mut env = validate_env(recipe.get("env"), field)?;
    let mut deps = Vec::new();
    apply_env_ops(&reference["ops"], field, lock, bootstrap_patches, &mut env, &mut deps)?;

    let mut host_tools = validate_cross_native_inputs(recipe.get("nativeBuildInputs"), field, "nativeBuildInputs")?;
    host_tools.extend(validate_cross_native_inputs(recipe.get("depsBuildBuild"), field, "depsBuildBuild")?);
    host_tools.sort();
    host_tools.dedup();

    for attr in ["buildInputs", "propagatedBuildInputs"] {
        if let Some(items) = recipe.get(attr).and_then(Json::as_array) {
            for (i, item) in items.iter().enumerate() {
                let dep_ref = item
                    .get("__pkg")
                    .with_context(|| format!("{field}.{attr}[{i}]: expected a package reference"))?;
                if dep_ref["recipe"]
                    .get("freebsdBootstrap")
                    .and_then(Json::as_str)
                    == Some("include")
                {
                    ensure!(
                        dep_ref["ops"].as_array().is_some_and(Vec::is_empty),
                        "{field}.{attr}[{i}]: overrides on freebsdBootstrap include are not supported"
                    );
                    continue;
                }
                deps.push(lower_any(
                    dep_ref,
                    &format!("{field}.{attr}[{i}]"),
                    lock,
                    bootstrap_patches,
                )?);
            }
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

    let pname = file_name(&recipe["pname"], "pname")?;
    let version = file_name(&recipe["version"], "version")?;
    let program = recipe
        .get("meta")
        .and_then(|m| m.get("mainProgram"))
        .and_then(Json::as_str)
        .unwrap_or("");
    if !program.is_empty() {
        file_name(&json!(program), "meta.mainProgram")?;
    }

    let source = &recipe["src"];
    validate_cross_source(source, field)?;

    let mut patches = Vec::new();
    if let Some(arr) = recipe.get("patches").and_then(Json::as_array) {
        for (i, item) in arr.iter().enumerate() {
            if let Some(path) = item.get("__path").and_then(Json::as_str) {
                let text = fs::read_to_string(path)
                    .with_context(|| format!("{field}.patches[{i}]: reading {path}"))?;
                patches.push(json!({ "inline": text }));
            } else if let Some(url) = item.get("url").and_then(Json::as_str) {
                let hash = item
                    .get("hash")
                    .and_then(Json::as_str)
                    .with_context(|| format!("{field}.patches[{i}]: missing patch hash"))?;
                normalize_hash(hash)?;
                patches.push(json!({ "url": url, "hash": hash }));
            } else {
                bail!("{field}.patches[{i}]: unsupported patch entry");
            }
        }
    }

    let patch_flags = validate_string_list(recipe.get("patchFlags"), &format!("{field}.patchFlags"))?;
    let configure_flags = validate_string_list(recipe.get("configureFlags"), &format!("{field}.configureFlags"))?;
    let cmake_flags = validate_string_list(recipe.get("cmakeFlags"), &format!("{field}.cmakeFlags"))?;
    let meson_flags = validate_string_list(recipe.get("mesonFlags"), &format!("{field}.mesonFlags"))?;
    let make_flags = validate_string_list(recipe.get("makeFlags"), &format!("{field}.makeFlags"))?;
    let build_flags = validate_string_list(recipe.get("buildFlags"), &format!("{field}.buildFlags"))?;
    let install_flags = validate_string_list(recipe.get("installFlags"), &format!("{field}.installFlags"))?;
    let install_targets = validate_string_list(recipe.get("installTargets"), &format!("{field}.installTargets"))?;

    let configure_platforms = match recipe.get("configurePlatforms") {
        None | Some(Json::Null) => None,
        Some(v) => Some(validate_string_list(Some(v), &format!("{field}.configurePlatforms"))?),
    };

    let opt_str = |k: &str| validate_optional_string(recipe.get(k), &format!("{field}.{k}"));
    let seed = |name| {
        lock.seeds
            .get(name)
            .with_context(|| format!("enewald.lock needs the {name} seed"))
    };
    let kernel = seed("linux-kernel-aarch64-linux")?;
    let busybox = seed("busybox-aarch64-linux")?;
    let toolchain = seed("freebsd-sdk-aarch64-linux")?;

    let mut plan = json!({
        "buildSystem": bs,
        "pname": pname,
        "source": source,
        "inputs": input_paths,
        "hostTools": host_tools,
        "env": env,
        "patches": patches,
        "patchFlags": patch_flags,
        "sourceRoot": opt_str("sourceRoot")?,
        "configureScript": opt_str("configureScript")?,
        "configurePlatforms": configure_platforms,
        "configureFlags": configure_flags,
        "cmakeDir": opt_str("cmakeDir")?,
        "cmakeBuildDir": opt_str("cmakeBuildDir")?,
        "dontUseCmakeBuildDir": recipe.get("dontUseCmakeBuildDir") == Some(&json!(true)),
        "cmakeFlags": cmake_flags,
        "mesonFlags": meson_flags,
        "makeFlags": make_flags,
        "buildFlags": build_flags,
        "installFlags": install_flags,
        "installTargets": install_targets,
        "dontConfigure": recipe.get("dontConfigure") == Some(&json!(true)),
        "dontBuild": recipe.get("dontBuild") == Some(&json!(true)),
        "postPatch": opt_str("postPatch")?,
        "preConfigure": opt_str("preConfigure")?,
        "configurePhase": opt_str("configurePhase")?,
        "postConfigure": opt_str("postConfigure")?,
        "preBuild": opt_str("preBuild")?,
        "buildPhase": opt_str("buildPhase")?,
        "postBuild": opt_str("postBuild")?,
        "preInstall": opt_str("preInstall")?,
        "installPhase": opt_str("installPhase")?,
        "postInstall": opt_str("postInstall")?,
        "preFixup": opt_str("preFixup")?,
        "postFixup": opt_str("postFixup")?,
        "scriptHash": hex_hash(SCRIPT),
        "kernel": {"path": kernel.path, "narHash": kernel.nar_hash, "file": "Image"},
        "busybox": {"path": busybox.path, "narHash": busybox.nar_hash, "file": "bin/busybox"},
        "toolchain": {"path": toolchain.path, "narHash": toolchain.nar_hash},
    });
    if bs == "meson" {
        plan.as_object_mut()
            .unwrap()
            .insert("mesonDirs".into(), json!(true));
    }

    Package::from_plan_with_deps(
        BUILDER,
        &format!("{pname}-{version}-aarch64-freebsd"),
        program,
        plan,
        deps,
    )
}

pub(super) fn apply_env_ops(
    ops: &Json,
    field: &str,
    lock: &Lock,
    bootstrap_patches: Option<&Path>,
    env: &mut Map<String, Json>,
    deps: &mut Vec<Package>,
) -> Result<()> {
    let ops = ops.as_array().context("missing ops array")?;
    for (i, op) in ops.iter().enumerate() {
        ensure!(
            op["kind"] == "appendAttrs",
            "{field}.ops[{i}]: native FreeBSD builder only supports appendAttrs overrides"
        );
        let args = op["args"]
            .as_object()
            .with_context(|| format!("{field}.ops[{i}]: expected args object"))?;
        for (k, v) in args {
            ensure!(
                k == "env",
                "{field}.ops[{i}]: native FreeBSD appendAttrs only supports 'env', not '{k}'"
            );
            let map = v
                .as_object()
                .with_context(|| format!("{field}.ops[{i}].env must be a table"))?;
            for (ek, ev) in map {
                let mut chars = ek.chars();
                ensure!(
                    chars
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
                    "{field}.ops[{i}].env: invalid variable name '{ek}'"
                );
                if let Some(s) = ev.as_str() {
                    env.insert(ek.clone(), Json::String(s.to_owned()));
                } else if let Some(pkg_ref) = ev.get("__pkg") {
                    let dep = lower_any(
                        pkg_ref,
                        &format!("{field}.ops[{i}].env.{ek}"),
                        lock,
                        bootstrap_patches,
                    )?;
                    env.insert(ek.clone(), Json::String(dep.out_path.clone()));
                    deps.push(dep);
                } else {
                    bail!("{field}.ops[{i}].env.{ek}: expected a string or package reference");
                }
            }
        }
    }
    Ok(())
}

fn validate_cross_native_inputs(value: Option<&Json>, field: &str, attr: &str) -> Result<Vec<String>> {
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
                ALLOWED_HOST_TOOLS.contains(&tool),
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
        } else if let Some(pname) = recipe.get("pname").and_then(Json::as_str)
            && ["file", "ncurses"].contains(&pname)
        {
            // Host build tools from std.forBuild(...) already provided by the cross SDK.
            tools.insert(format!("sdk-host:{pname}"));
        } else {
            bail!(
                "{field}.{attr}[{i}]: native FreeBSD cross builder requires std.hostTool or std.freebsdBootstrap tools"
            );
        }
    }
    Ok(tools.into_iter().collect())
}

fn validate_cross_source(source: &Json, field: &str) -> Result<()> {
    let hash = source["hash"]
        .as_str()
        .with_context(|| format!("{field}: missing source hash"))?;
    normalize_hash(hash)?;
    if let Some(url) = source.get("url").and_then(Json::as_str) {
        ensure!(
            url.starts_with("https://")
                || url.starts_with("http://")
                || url.starts_with("mirror://gnu/")
                || url.starts_with("mirror://openbsd/"),
            "{field}: unsupported source URL '{url}'"
        );
        Ok(())
    } else if source.get("owner").is_some() && source.get("repo").is_some() {
        file_name(&source["owner"], "owner")?;
        file_name(&source["repo"], "repo")?;
        file_name(source.get("rev").unwrap_or(&source["tag"]), "rev")?;
        Ok(())
    } else {
        bail!("{field}: unsupported source fetcher");
    }
}

fn expand_mirror_url(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("mirror://gnu/") {
        format!("https://ftp.gnu.org/gnu/{rest}")
    } else if let Some(rest) = url.strip_prefix("mirror://openbsd/") {
        format!("https://cdn.openbsd.org/pub/OpenBSD/{rest}")
    } else {
        url.to_owned()
    }
}

fn fetch_verified_file(store: &Store, url: &str, expected_hash: &str) -> Result<PathBuf> {
    let normalized = normalize_hash(expected_hash)?;
    let nix32 = normalized
        .strip_prefix("sha256:")
        .context("expected sha256 hash")?;
    let digest = crate::lock::nix32_decode(nix32, 32)?;
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let cache_dir = store.root.join("nix/var/enewald/downloads");
    fs::create_dir_all(&cache_dir)?;
    let dest = cache_dir.join(&hex);
    if dest.is_file() {
        let got: [u8; 32] = Sha256::digest(fs::read(&dest)?).into();
        if super::sha256_nix32(&got) == normalized {
            return Ok(dest);
        }
        let _ = fs::remove_file(&dest);
    }
    let resolved = expand_mirror_url(url);
    eprintln!("fetching {resolved}");
    let tmp = cache_dir.join(format!(".tmp-{}-{hex}", std::process::id()));
    let mut out = File::create(&tmp)?;
    std::io::copy(&mut substitute::get(&resolved)?, &mut out)?;
    drop(out);
    let got: [u8; 32] = Sha256::digest(fs::read(&tmp)?).into();
    let got_nix32 = super::sha256_nix32(&got);
    if got_nix32 != normalized {
        let _ = fs::remove_file(&tmp);
        bail!("source {resolved} has SHA-256 {got_nix32}, expected {normalized}");
    }
    fs::rename(&tmp, &dest)?;
    Ok(dest)
}

/// A GitLab or Codeberg archive, checked against the recipe's NAR hash (so
/// the forge regenerating its tarball doesn't matter).
fn realised_forge_source(store: &Store, sub: &Substituter, source: &Json) -> Result<String> {
    let codeberg = source.get("fetcher").and_then(Json::as_str) == Some("codeberg");
    let forge = if codeberg { "Codeberg" } else { "GitLab" };
    let owner = file_name(&source["owner"], &format!("{forge} owner"))?;
    let repo = file_name(&source["repo"], &format!("{forge} repository"))?;
    let rev = file_name(source.get("rev").unwrap_or(&source["tag"]), &format!("{forge} revision"))?;
    let url = if codeberg {
        format!("https://codeberg.org/{owner}/{repo}/archive/{rev}.tar.gz")
    } else {
        let domain = source
            .get("domain")
            .and_then(Json::as_str)
            .unwrap_or("gitlab.com");
        format!("https://{domain}/{owner}/{repo}/-/archive/{rev}/{repo}-{rev}.tar.gz")
    };
    let hash = normalize_hash(source["hash"].as_str().with_context(|| format!("missing {forge} source hash"))?)?;
    let nix32 = hash.strip_prefix("sha256:").with_context(|| format!("invalid {forge} hash"))?;
    let digest: [u8; 32] = crate::lock::nix32_decode(nix32, 32)?
        .try_into()
        .ok()
        .with_context(|| format!("invalid {forge} hash"))?;
    let path = super::source_path(&digest, "source");
    if !store.is_valid(&path) && sub.substitute(store, &path).is_err() {
        eprintln!("fetching {forge} source {url}");
        let fetched = store.fetch_tarball(&url, "source")?;
        ensure!(fetched == path, "{forge} source NAR hash does not match the recipe");
    }
    let record = store.record(&path)?.with_context(|| format!("missing verified {forge} source"))?;
    ensure!(
        normalize_hash(&record.nar_hash)? == hash,
        "{forge} source NAR hash does not match the recipe"
    );
    Ok(path)
}

fn push_array_def(buf: &mut String, name: &str, values: Option<&Vec<Json>>) -> Result<()> {
    buf.push_str(&format!("{name}=("));
    if let Some(arr) = values {
        for v in arr {
            let s = v.as_str().with_context(|| format!("{name} entry must be a string"))?;
            buf.push(' ');
            buf.push_str(&shell_escape(s));
        }
    }
    buf.push_str(" )\n");
    Ok(())
}

fn generate_build_script(plan: &Json, is_tar_dir: bool) -> Result<String> {
    let mut s = String::from(
        r#"set -eu
runHook() { :; }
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
patchShebangs() {
  local path f line interp rest cmd resolved
  for path in "$@"; do
    while IFS= read -r -d '' f; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      IFS= read -r line < "$f" || continue
      case "$line" in
        '#!'*) ;;
        *) continue ;;
      esac
      interp="${line#\#!}"
      interp="${interp#"${interp%%[![:space:]]*}"}"
      cmd="${interp%%[[:space:]]*}"
      rest="${interp#"$cmd"}"
      if [ "$cmd" = "/usr/bin/env" ]; then
        rest="${rest#"${rest%%[![:space:]]*}"}"
        cmd="${rest%%[[:space:]]*}"
        rest="${rest#"$cmd"}"
      else
        cmd="$(basename "$cmd")"
      fi
      resolved="$(type -P "$cmd" 2>/dev/null || true)"
      [ -n "$resolved" ] || continue
      {
        printf '#!%s%s\n' "$resolved" "$rest"
        tail -n +2 "$f"
      } > "$f.shebangtmp"
      chmod --reference="$f" "$f.shebangtmp"
      mv "$f.shebangtmp" "$f"
    done < <(find "$path" -type f -print0)
  done
}
makeWrapper() {
  local target="$1" wrapper="$2"
  shift 2
  local add_flags=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --add-flags) add_flags+=("$2"); shift 2 ;;
      *) shift ;;
    esac
  done
  mkdir -p "$(dirname "$wrapper")"
  {
    printf '#!/bin/sh\nexec "%s"' "$target"
    for f in "${add_flags[@]}"; do
      printf ' %s' "$f"
    done
    printf ' "$@"\n'
  } > "$wrapper"
  chmod 755 "$wrapper"
}
"#,
    );

    if let Some(env) = plan["env"].as_object() {
        for (k, v) in env {
            let v = v.as_str().context("env value must be a string")?;
            s.push_str(&format!("export {k}={}\n", shell_escape(v)));
        }
    }

    push_array_def(&mut s, "patchFlags", plan["patchFlags"].as_array())?;
    push_array_def(&mut s, "configureFlags", plan["configureFlags"].as_array())?;
    push_array_def(&mut s, "configureFlagsArray", None)?;
    push_array_def(&mut s, "cmakeFlags", plan["cmakeFlags"].as_array())?;
    push_array_def(&mut s, "cmakeFlagsArray", None)?;
    push_array_def(&mut s, "mesonFlags", plan["mesonFlags"].as_array())?;
    push_array_def(&mut s, "mesonFlagsArray", None)?;
    push_array_def(&mut s, "makeFlags", plan["makeFlags"].as_array())?;
    push_array_def(&mut s, "makeFlagsArray", None)?;
    push_array_def(&mut s, "buildFlags", plan["buildFlags"].as_array())?;
    push_array_def(&mut s, "buildFlagsArray", None)?;
    push_array_def(&mut s, "installFlags", plan["installFlags"].as_array())?;
    push_array_def(&mut s, "installFlagsArray", None)?;
    push_array_def(&mut s, "installTargets", plan["installTargets"].as_array())?;

    let dont_unpack = plan["env"].get("dontUnpack") == Some(&json!("1"));
    if is_tar_dir {
        s.push_str(
            r#"
mkdir -p /build/src
tar -xf /job/source.tar -C /build/src
chmod -R u+w /build/src
export src=/build/src
cd /build/src
"#,
        );
    } else if dont_unpack {
        s.push_str(
            r#"
export src=/job/source.archive
cd /build
"#,
        );
    } else {
        s.push_str(
            r#"
mkdir -p /build/src
tar -xf /job/source.archive -C /build/src
chmod -R u+w /build/src
entries=( /build/src/* )
if [ "${#entries[@]}" -eq 1 ] && [ -d "${entries[0]}" ]; then
  export src="${entries[0]}"
  cd "${entries[0]}"
else
  export src=/build/src
  cd /build/src
fi
"#,
        );
    }

    if let Some(sr) = plan["sourceRoot"].as_str() {
        s.push_str(&format!("cd {}\n", shell_escape(sr)));
    }

    s.push_str(
        r#"
if [ -d /job/patches ]; then
  pflags=( "${patchFlags[@]}" )
  if [ "${#pflags[@]}" -eq 0 ]; then
    pflags=( -p1 )
  fi
  for p in /job/patches/*.patch; do
    [ -f "$p" ] || continue
    patch "${pflags[@]}" --batch --forward < "$p"
  done
fi
"#,
    );

    if let Some(post_patch) = plan["postPatch"].as_str() {
        s.push_str("\n# postPatch\n");
        s.push_str(post_patch);
        s.push('\n');
    }

    let host_tools: Vec<&str> = plan["hostTools"]
        .as_array()
        .map(|a| a.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();

    if host_tools.contains(&"host:updateAutotoolsGnuConfigScriptsHook") {
        s.push_str(
            r#"
if [ -n "${gnu_config:-}" ]; then
  find . -name config.guess -exec cp -f "$gnu_config/config.guess" {} \;
  find . -name config.sub -exec cp -f "$gnu_config/config.sub" {} \;
fi
"#,
        );
    }
    if host_tools.contains(&"host:autoreconfHook") {
        s.push_str(
            r#"
autoreconf -fi
if [ -n "${gnu_config:-}" ]; then
  find . -name config.guess -exec cp -f "$gnu_config/config.guess" {} \;
  find . -name config.sub -exec cp -f "$gnu_config/config.sub" {} \;
fi
"#,
        );
    }

    let bs = plan["buildSystem"].as_str().unwrap_or("autotools");
    let dont_configure = plan["dontConfigure"] == true || (bs == "make" && plan["configurePhase"].is_null() && plan["configureFlags"].as_array().is_none_or(Vec::is_empty));
    let dont_build = plan["dontBuild"] == true;

    if let Some(pre_configure) = plan["preConfigure"].as_str() {
        s.push_str("\n# preConfigure\n");
        s.push_str(pre_configure);
        s.push('\n');
    }

    if let Some(configure_phase) = plan["configurePhase"].as_str() {
        s.push_str("\n# configurePhase\n");
        s.push_str(configure_phase);
        s.push('\n');
    } else if !dont_configure {
        match bs {
            "autotools" | "make" => {
                let script = plan["configureScript"].as_str().unwrap_or("./configure");
                let add_platforms = !matches!(
                    plan.get("configurePlatforms"),
                    Some(Json::Array(a)) if a.is_empty()
                );
                s.push_str("\ncfg_flags=()\nconcatTo cfg_flags configureFlags configureFlagsArray\n");
                if add_platforms {
                    s.push_str(&format!(
                        "{script} --prefix=\"$out\" --build=aarch64-unknown-linux-gnu --host=aarch64-unknown-freebsd \"${{cfg_flags[@]}}\"\n"
                    ));
                } else {
                    s.push_str(&format!(
                        "{script} --prefix=\"$out\" \"${{cfg_flags[@]}}\"\n"
                    ));
                }
            }
            "cmake" => {
                s.push_str(
                    r#"
cat > /tmp/bb/freebsd.cmake <<'CEOF'
set(CMAKE_SYSTEM_NAME FreeBSD)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_C_COMPILER /tmp/bb/cross/aarch64-unknown-freebsd-cc)
set(CMAKE_CXX_COMPILER /tmp/bb/cross/aarch64-unknown-freebsd-c++)
set(CMAKE_AR aarch64-unknown-freebsd-ar)
set(CMAKE_RANLIB aarch64-unknown-freebsd-ranlib)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
CEOF
"#,
                );
                let dont_use_dir = plan["dontUseCmakeBuildDir"] == true;
                let build_dir = plan["cmakeBuildDir"].as_str().unwrap_or("build");
                let cmake_dir = plan["cmakeDir"].as_str().unwrap_or("..");
                if !dont_use_dir {
                    s.push_str(&format!(
                        "mkdir -p {} && cd {}\n",
                        shell_escape(build_dir),
                        shell_escape(build_dir)
                    ));
                }
                s.push_str(&format!(
                    r#"cm_flags=()
concatTo cm_flags cmakeFlags cmakeFlagsArray
cmake -DCMAKE_TOOLCHAIN_FILE=/tmp/bb/freebsd.cmake -DCMAKE_INSTALL_PREFIX="$out" -DCMAKE_BUILD_TYPE=Release "${{cm_flags[@]}}" {}
"#,
                    shell_escape(cmake_dir)
                ));
            }
            "meson" => {
                s.push_str(
                    r#"
cat > /tmp/bb/freebsd-meson.cross <<'MEOF'
[binaries]
c = '/tmp/bb/cross/aarch64-unknown-freebsd-cc'
cpp = '/tmp/bb/cross/aarch64-unknown-freebsd-c++'
ar = 'aarch64-unknown-freebsd-ar'
strip = 'aarch64-unknown-freebsd-strip'
pkgconfig = 'pkg-config'
pkg-config = 'pkg-config'

[host_machine]
system = 'freebsd'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'
MEOF
m_flags=()
concatTo m_flags mesonFlags mesonFlagsArray
meson setup build --cross-file /tmp/bb/freebsd-meson.cross \
  --prefix="$out" --libdir="$out/lib" --libexecdir="$out/libexec" \
  --bindir="$out/bin" --sbindir="$out/sbin" --includedir="$out/include" \
  --mandir="$out/share/man" --infodir="$out/share/info" \
  --localedir="$out/share/locale" --buildtype=plain "${m_flags[@]}"
cd build
"#,
                );
            }
            _ => {}
        }
    }

    if let Some(post_configure) = plan["postConfigure"].as_str() {
        s.push_str("\n# postConfigure\n");
        s.push_str(post_configure);
        s.push('\n');
    }

    if let Some(pre_build) = plan["preBuild"].as_str() {
        s.push_str("\n# preBuild\n");
        s.push_str(pre_build);
        s.push('\n');
    }

    if let Some(build_phase) = plan["buildPhase"].as_str() {
        s.push_str("\n# buildPhase\n");
        s.push_str(build_phase);
        s.push('\n');
    } else if !dont_build {
        if bs == "meson" {
            s.push_str("\nninja -j \"$NIX_BUILD_CORES\"\n");
        } else {
            s.push_str(
                r#"
b_flags=()
concatTo b_flags makeFlags makeFlagsArray buildFlags buildFlagsArray
make -j "$NIX_BUILD_CORES" "out=$out" "${b_flags[@]}"
"#,
            );
        }
    }

    if let Some(post_build) = plan["postBuild"].as_str() {
        s.push_str("\n# postBuild\n");
        s.push_str(post_build);
        s.push('\n');
    }

    if let Some(pre_install) = plan["preInstall"].as_str() {
        s.push_str("\n# preInstall\n");
        s.push_str(pre_install);
        s.push('\n');
    }

    if let Some(install_phase) = plan["installPhase"].as_str() {
        s.push_str("\n# installPhase\n");
        s.push_str(install_phase);
        s.push('\n');
    } else if bs == "meson" {
        s.push_str("\nninja install\n");
    } else {
        s.push_str(
            r#"
i_flags=()
concatTo i_flags makeFlags makeFlagsArray installFlags installFlagsArray
targets=( "${installTargets[@]}" )
if [ "${#targets[@]}" -eq 0 ]; then
  targets=( install )
fi
make "out=$out" "${i_flags[@]}" "${targets[@]}"
"#,
        );
    }

    if let Some(post_install) = plan["postInstall"].as_str() {
        s.push_str("\n# postInstall\n");
        s.push_str(post_install);
        s.push('\n');
    }
    if let Some(pre_fixup) = plan["preFixup"].as_str() {
        s.push_str("\n# preFixup\n");
        s.push_str(pre_fixup);
        s.push('\n');
    }
    if let Some(post_fixup) = plan["postFixup"].as_str() {
        s.push_str("\n# postFixup\n");
        s.push_str(post_fixup);
        s.push('\n');
    }

    Ok(s)
}

fn unpack_and_validate_cross_output(tar_path: &Path, dest: &Path) -> Result<()> {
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
                _ => bail!("cross output path escapes output directory: {}", rel.display()),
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
                .context("cross output symlink missing target")?
                .into_owned();
            ensure!(
                !link_target.as_os_str().is_empty(),
                "cross output symlink target is empty"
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
                .context("cross output hardlink missing target")?
                .into_owned();
            let mut clean_target = PathBuf::new();
            for comp in link_target.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(c) => clean_target.push(c),
                    _ => bail!(
                        "cross output hardlink escapes output directory: {}",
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
                "unsupported entry type {:?} in FreeBSD cross output at {}",
                entry_kind,
                clean.display()
            );
        }
    }
    ensure!(files > 0, "FreeBSD cross build produced no files");

    let mut stack = vec![dest.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let bytes = fs::read(&path)?;
                if bytes.starts_with(b"\x7fELF") {
                    validate_freebsd_elf_aarch64(&bytes)
                        .with_context(|| format!("validating {}", path.display()))?;
                } else if path.extension().is_some_and(|e| e == "a")
                    && bytes.starts_with(b"!<arch>\n")
                {
                    validate_archive_aarch64(&bytes)
                        .with_context(|| format!("validating {}", path.display()))?;
                }
            }
        }
    }
    Ok(())
}

pub fn build(store: &Store, drv: &Drv, work: &Path) -> Result<BTreeSet<String>> {
    let encoded = drv
        .env
        .get("request")
        .context("FreeBSD cross derivation is missing its build request")?;
    let plan: Json = serde_json::from_slice(&crate::lock::base64_decode(encoded)?)?;
    ensure!(
        plan["scriptHash"] == hex_hash(SCRIPT),
        "FreeBSD cross derivation uses a different build backend. Re-evaluate the config with this enewald."
    );
    let out = drv
        .outputs
        .get("out")
        .context("missing FreeBSD cross output path")?;
    super::parse_store_path(out)?;

    let sub = Substituter::from_lock();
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
            let path = format!("/nix/store/{}", fs::read_to_string(file)?.trim());
            super::parse_store_path(&path)?;
            Some(path)
        }
        Err(_) => None,
    };
    let gnu_config = match initramfs::resolve_seed_file(&sdk, Path::new("gnu-config")) {
        Ok(file) => {
            let path = format!("/nix/store/{}", fs::read_to_string(file)?.trim());
            super::parse_store_path(&path)?;
            Some(path)
        }
        Err(_) => None,
    };

    let job = work.join("job");
    fs::create_dir_all(&job)?;

    let source = &plan["source"];
    let is_tar_dir = if let Some(url) = source.get("url").and_then(Json::as_str) {
        let hash = source["hash"].as_str().context("missing source hash")?;
        let cached = fetch_verified_file(store, url, hash)?;
        drop(inputs_lock);
        fs::copy(&cached, job.join("source.archive"))?;
        false
    } else {
        let src_store_path = if matches!(source.get("fetcher").and_then(Json::as_str), Some("gitlab" | "codeberg")) {
            realised_forge_source(store, &sub, source)?
        } else {
            realised_github_source(store, &sub, source)?
        };
        let src_real = store.real(&src_store_path).canonicalize()?;
        drop(inputs_lock);
        let mut archive = tar::Builder::new(BufWriter::with_capacity(
            1 << 20,
            File::create(job.join("source.tar"))?,
        ));
        archive.follow_symlinks(false);
        let mut seen = BTreeSet::new();
        let mut entries: Vec<_> = fs::read_dir(&src_real)?.collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            append_tree_dedup(
                &mut archive,
                &entry.path(),
                Path::new(&entry.file_name()),
                &mut seen,
            )?;
        }
        archive.into_inner()?.flush()?;
        true
    };

    if let Some(patches) = plan["patches"].as_array()
        && !patches.is_empty()
    {
        let pdir = job.join("patches");
        fs::create_dir_all(&pdir)?;
        for (i, patch) in patches.iter().enumerate() {
            let dest = pdir.join(format!("{i:04}.patch"));
            if let Some(text) = patch.get("inline").and_then(Json::as_str) {
                fs::write(&dest, text)?;
            } else if let Some(url) = patch.get("url").and_then(Json::as_str) {
                let hash = patch["hash"].as_str().context("missing patch hash")?;
                let cached = fetch_verified_file(store, url, hash)?;
                fs::copy(&cached, &dest)?;
            }
        }
    }

    let mut input_closure = BTreeSet::new();
    let mut dep_paths = Vec::new();
    let inputs = plan["inputs"].as_array().context("missing inputs list")?;
    if !inputs.is_empty() {
        let mut deps_archive = tar::Builder::new(BufWriter::with_capacity(
            1 << 20,
            File::create(job.join("deps.tar"))?,
        ));
        deps_archive.follow_symlinks(false);
        let mut seen_deps = BTreeSet::new();
        for item in inputs {
            let store_path = item.as_str().context("input path must be a string")?;
            super::parse_store_path(store_path)?;
            ensure!(
                store.is_valid(store_path),
                "FreeBSD cross dependency {store_path} is not valid in the native store"
            );
            input_closure.insert(store_path.to_owned());
            dep_paths.push(store_path.to_owned());
            let base = store_path
                .strip_prefix("/nix/store/")
                .context("input must be in /nix/store")?;
            append_tree_dedup(&mut deps_archive, &store.real(store_path), Path::new(base), &mut seen_deps)?;
        }
        deps_archive.into_inner()?.flush()?;
    }

    let is_large = plan["pname"].as_str() == Some("freebsd-geom")
        || plan["pname"].as_str() == Some("openssl");
    let (vm_opts, build_tmpfs_mb) = if is_large {
        (
            VmOpts {
                mem_mb: 4096,
                cpus: 4,
                timeout_secs: 1200,
            },
            2500u32,
        )
    } else {
        (
            VmOpts {
                mem_mb: 2048,
                cpus: 4,
                timeout_secs: 900,
            },
            1500u32,
        )
    };

    let settings = format!(
        "toolchain={}\nhost_cc={}\ngnu_config={}\nout={}\ndep_paths={}\nbuild_jobs={}\nbuild_tmpfs_mb={}\n",
        shell_escape(&tools),
        shell_escape(host_cc.as_deref().unwrap_or("")),
        shell_escape(gnu_config.as_deref().unwrap_or("")),
        shell_escape(out),
        shell_escape(&dep_paths.join(" ")),
        vm_opts.cpus,
        build_tmpfs_mb,
    );
    fs::write(job.join("settings"), settings)?;
    fs::write(job.join("run-build.sh"), generate_build_script(&plan, is_tar_dir)?)?;

    let initrd = work.join("build-initramfs.cpio.gz");
    initramfs::write_initrd(&initrd, &busybox, SCRIPT, &[])?;
    run_builder_with(work, &kernel, &initrd, &seed_image, &job, vm_opts)?;

    let out_tar = job.join("out.tar");
    ensure!(
        fs::symlink_metadata(&out_tar)?.is_file(),
        "builder did not return FreeBSD cross output archive"
    );
    let output = work.join(out.trim_start_matches('/'));
    unpack_and_validate_cross_output(&out_tar, &output)?;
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

    #[test]
    fn lowers_cross_and_freebsd_mixed_dag() {
        let lock = test_lock();
        let openssl = json!({
            "ops": [],
            "recipe": {
                "pname": "openssl",
                "version": "3.5.8",
                "src": {
                    "url": "https://github.com/openssl/openssl/releases/download/openssl-3.5.8/openssl-3.5.8.tar.gz",
                    "hash": "sha256-qPhKOZGOxkFc52XZtCnTE7qXuBQxacFy5zS5UURk9bI=",
                },
                "buildSystem": "autotools",
                "nativeBuildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-perl", "hostTool": "perl" } } },
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-makeBinaryWrapper", "hostTool": "makeBinaryWrapper" } } },
                ],
                "configureScript": "./Configure BSD-generic64",
                "configurePlatforms": [],
                "configureFlags": ["shared"],
            }
        });
        let libradius = json!({
            "ops": [],
            "recipe": {
                "pname": "freebsd-libradius",
                "version": "15.0.0",
                "src": {
                    "owner": "freebsd",
                    "repo": "freebsd-src",
                    "rev": "7aedc8de6446ad5a10d553b926423c689f0a3363",
                    "hash": "sha256-rr/NWV+oIidsYy4e/zW3Kqtyryt1YdCV2MBarfLJYOM=",
                },
                "buildSystem": "freebsd",
                "freebsd": { "component": "lib/libradius" },
                "buildInputs": [{ "__pkg": openssl }],
            }
        });
        let pkg = lower_any(&libradius, "packages.libradius", &lock, None).unwrap();
        assert_eq!(pkg.output_closure().len(), 2);
        assert!(pkg.deps()[0].out_path.ends_with("-openssl-3.5.8-aarch64-freebsd"));

        let openrc = json!({
            "ops": [],
            "recipe": {
                "pname": "openrc",
                "version": "0.64.4",
                "src": {
                    "owner": "OpenRC",
                    "repo": "openrc",
                    "rev": "0.64.4",
                    "hash": "sha256-wgNC93DwjdJe0uBw8esD5r/cRfR5bxoXhBfO1ajGdOw=",
                },
                "buildSystem": "meson",
                "nativeBuildInputs": [
                    { "__pkg": { "ops": [], "recipe": { "pname": "host-pkg-config", "hostTool": "pkg-config" } } },
                ],
                "mesonFlags": ["--sysconfdir=/etc"],
            }
        });
        let rc_pkg = lower_any(&openrc, "packages.openrc", &lock, None).unwrap();
        assert!(rc_pkg.out_path.ends_with("-openrc-0.64.4-aarch64-freebsd"));

        // Minimal ELF64 shared library validation.
        let mut elf = [0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[7] = object::elf::ELFOSABI_FREEBSD.0;
        elf[16..18].copy_from_slice(&object::elf::ET_DYN.0.to_le_bytes());
        elf[18..20].copy_from_slice(&object::elf::EM_AARCH64.0.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        validate_freebsd_elf_aarch64(&elf).unwrap();
    }
}
