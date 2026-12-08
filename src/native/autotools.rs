//! Lower a standalone Autotools recipe and build it in a Linux VM.

use super::{
    Store, initramfs,
    substitute::{self, Substituter},
    vm::{Package, file_name, hex_hash, run_builder, validate_static_aarch64},
};
use crate::drv::Drv;
use crate::lock::{Lock, SeedPin};
use anyhow::{Context, Result, ensure};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const BUILDER: &str = "builtin:enewald-autotools-v1";
const SCRIPT: &[u8] = include_bytes!("autotools-build.sh");

pub fn lower(
    reference: &Json,
    field: &str,
    lock: &Lock,
    kernel: &initramfs::Input<'_>,
    busybox: &initramfs::Input<'_>,
) -> Result<Package> {
    let recipe = &reference["recipe"];
    ensure!(
        recipe["buildSystem"] == "autotools",
        "{field}: the native builder requires an Autotools recipe"
    );
    ensure!(
        reference["ops"].as_array().is_some_and(Vec::is_empty),
        "{field}: native Autotools overrides are not supported"
    );
    if let Some(fields) = recipe.as_object() {
        for key in fields.keys() {
            ensure!(
                [
                    "pname",
                    "version",
                    "src",
                    "buildSystem",
                    "meta",
                    "configureFlags",
                    "doCheck"
                ]
                .contains(&key.as_str()),
                "{field}: the native Autotools builder does not support recipe field '{key}'"
            );
        }
    }
    let pname = file_name(&recipe["pname"], "pname")?;
    let version = file_name(&recipe["version"], "version")?;
    let program = file_name(&recipe["meta"]["mainProgram"], "meta.mainProgram")?.to_owned();
    let name = format!("{pname}-{version}-aarch64-linux");
    let toolchain = lock
        .seeds
        .get("autotools-aarch64-linux")
        .context("enewald.lock needs the autotools-aarch64-linux seed")?;
    let seed = |s: &SeedPin| json!({"path": s.path, "narHash": s.nar_hash});
    let plan = json!({
        "target": "aarch64-linux",
        "source": recipe["src"],
        "flags": recipe.get("configureFlags").cloned().unwrap_or(json!([])),
        "check": recipe["doCheck"] == true,
        "program": program,
        "toolchain": seed(toolchain),
        "kernel": kernel.to_json(),
        "busybox": busybox.to_json(),
        "scriptHash": hex_hash(SCRIPT),
    });
    validate_source(&plan["source"])?;
    Package::from_plan(BUILDER, &name, &program, plan)
}

fn validate_source(source: &Json) -> Result<(&str, String)> {
    let url = source["url"]
        .as_str()
        .context("native Autotools requires std.fetchurl")?;
    let hash = source["hash"].as_str().context("source hash is required")?;
    ensure!(
        url.ends_with(".tar.gz"),
        "native Autotools expects a .tar.gz source"
    );
    Ok((url, substitute::normalize_hash(hash)?))
}

pub fn build(store: &Store, drv: &Drv, work: &Path) -> Result<BTreeSet<String>> {
    let encoded = drv
        .env
        .get("request")
        .context("Autotools derivation is missing its build request")?;
    let plan: Json = serde_json::from_slice(&crate::lock::base64_decode(encoded)?)?;
    ensure!(
        plan["target"] == "aarch64-linux" && plan["scriptHash"] == hex_hash(SCRIPT),
        "Autotools derivation uses a different build backend. Re-evaluate the config with this Enewald."
    );
    let program = file_name(&plan["program"], "program")?;
    let sub = Substituter::from_lock();
    let kernel = initramfs::seed_file(store, &sub, &plan["kernel"])?;
    let busybox = initramfs::seed_file(store, &sub, &plan["busybox"])?;
    let toolchain = initramfs::pin_from_json(&plan["toolchain"])?;
    let toolchain_dir = initramfs::realise_seed(store, &sub, &toolchain)?;
    let seed_image = initramfs::resolve_seed_file(&toolchain_dir, Path::new("store.squashfs"))?;
    let toolchain_name = initramfs::resolve_seed_file(&toolchain_dir, Path::new("toolchain"))?;
    let tools = format!(
        "/nix/store/{}",
        fs::read_to_string(toolchain_name)?.trim()
    );
    super::parse_store_path(&tools)?;
    let job = work.join("job");
    fs::create_dir_all(&job)?;
    let (url, expected) = validate_source(&plan["source"])?;
    let url = url.strip_prefix("mirror://gnu/").map_or_else(
        || url.to_owned(),
        |path| format!("https://ftp.gnu.org/gnu/{path}"),
    );
    eprintln!("fetching source {url}");
    let archive = job.join("source.tar.gz");
    std::io::copy(&mut substitute::get(&url)?, &mut File::create(&archive)?)?;
    let got = super::sha256_nix32(&Sha256::digest(fs::read(&archive)?).into());
    ensure!(
        got == expected,
        "source {url} has SHA-256 {got}, expected {expected}"
    );

    let mut settings = format!(
        "toolchain={}\nprogram={}\ncheck={}\nset --",
        super::build::shell_escape(&tools),
        super::build::shell_escape(program),
        u8::from(plan["check"] == true)
    );
    for flag in plan["flags"]
        .as_array()
        .context("configureFlags must be a list")?
    {
        let flag = flag.as_str().context("expected a configure flag string")?;
        settings.push(' ');
        settings.push_str(&super::build::shell_escape(flag));
    }
    settings.push('\n');
    fs::write(job.join("settings"), settings)?;
    let initrd = work.join("build-initramfs.cpio.gz");
    initramfs::write_initrd(&initrd, &busybox, SCRIPT, &[])?;
    run_builder(work, &kernel, &initrd, &seed_image, &job)?;

    let guest_binary = job.join("program");
    ensure!(
        fs::symlink_metadata(&guest_binary)?.is_file(),
        "builder did not return a regular executable"
    );
    let bytes = fs::read(&guest_binary)?;
    validate_binary(&bytes)?;
    let out = drv
        .outputs
        .get("out")
        .context("missing Autotools output path")?;
    super::parse_store_path(out)?;
    let bin = work.join(out.trim_start_matches('/')).join("bin");
    fs::create_dir_all(&bin)?;
    let binary = bin.join(program);
    fs::write(&binary, bytes)?;
    fs::set_permissions(binary, fs::Permissions::from_mode(0o755))?;
    Ok(BTreeSet::new())
}

fn validate_binary(bytes: &[u8]) -> Result<()> {
    validate_static_aarch64(bytes, None)
}
