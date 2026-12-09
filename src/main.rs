mod abi;
mod boot;
mod bridge;
mod cache;
mod claims;
mod data;
mod drv;
mod exec;
mod gpt;
mod graft;
mod install;
mod install_prompt;
mod install_tui;
mod lock;
mod lua;
mod native;
mod nix;
mod policy;
mod profile;
mod purity;
mod repro;
mod builder;
mod seeds;
mod store;
mod uki;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value as Json, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// enewald: source-based, purely functional OS tooling (prototype).
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct Common {
    /// Entry config file (its directory is the config root). `enewald switch`
    /// on an enewaldOS machine without one rebuilds the machine's own config
    /// (image.config: /etc/enewald/config, with its recorded --set values).
    config: Option<PathBuf>,
    /// nixpkgs source tree to use instead of the one in enewald.lock.
    #[arg(long)]
    nixpkgs: Option<PathBuf>,
    /// Native recipe collection (`pkgs/by-name/` or `by-name/`) to use instead
    /// of the one in enewald.lock.
    #[arg(long)]
    recipes: Option<PathBuf>,
    /// Machine-readable output.
    #[arg(long)]
    json: bool,
    /// Set a flag, overriding every profile: `--set gui=true --set libc=musl`.
    /// Values are parsed as JSON, falling back to a plain string.
    #[arg(long = "set", value_name = "FLAG=VALUE", value_parser = parse_set)]
    set: Vec<(String, Json)>,
    /// Build platform (Nix system), overriding the config's `platform.system`.
    #[arg(long)]
    system: Option<String>,
    /// Don't use or fill the Nix evaluation cache (~/.cache/enewald/nix-eval).
    #[arg(long)]
    no_eval_cache: bool,
    /// Cross target: a nixpkgs `lib.systems.examples` name (s390x, riscv64, m68k,
    /// ...) or a triple. Overrides the config's `platform.cross`.
    #[arg(long)]
    target: Option<String>,
}

impl Common {
    fn config(&self) -> Result<&Path> {
        self.config.as_deref().context("no config given (an entry .lua file)")
    }

    fn eval_args(&self, root: &Path, quiet: bool) -> Result<lua::EvalArgs> {
        let mut platform = std::collections::BTreeMap::new();
        if let Some(s) = &self.system {
            platform.insert("system".to_string(), s.clone());
        }
        if let Some(t) = &self.target {
            platform.insert("cross".to_string(), t.clone());
        }
        let recipes = pin_recipes(root, self.recipes.as_deref(), quiet)?;
        Ok(lua::EvalArgs { flags: self.set.iter().cloned().collect(), platform, recipes, ..Default::default() })
    }
}

fn parse_set(s: &str) -> Result<(String, Json), String> {
    let (k, v) = s.split_once('=').ok_or_else(|| format!("expected FLAG=VALUE, got '{s}'"))?;
    let v = serde_json::from_str(v).unwrap_or_else(|_| Json::String(v.to_string()));
    Ok((k.trim().to_string(), v))
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Cutoff {
    /// Graft dependents when the replacement is ABI-compatible; rebuild otherwise.
    Abi,
    /// Always rebuild everything that depends on a replaced package.
    Rebuild,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Executor {
    /// The enewald executor when a replacement is ABI-breaking (per-derivation
    /// cutoff), otherwise Nix (compatible replacements graft whole closures).
    Auto,
    /// One `nix-store --realise` for everything (Nix schedules).
    Nix,
    /// enewald schedules per derivation: ABI cutoff and grafts at every level.
    Enewald,
}

#[derive(Subcommand)]
enum Cmd {
    /// Evaluate the config: flags, constraint checks, and package derivations.
    Eval {
        #[command(flatten)]
        common: Common,
        /// Only run the Lua side; print the spec that would be sent to Nix.
        #[arg(long)]
        lua_only: bool,
    },
    /// Evaluate, then build (or substitute) every package.
    Build {
        #[command(flatten)]
        common: Common,
        /// Create GC roots at this path (`result`, `result-2`, ...).
        #[arg(long, short = 'o')]
        out_link: Option<PathBuf>,
        /// How to handle `replace` entries.
        #[arg(long, value_enum, default_value = "abi")]
        cutoff: Cutoff,
        /// Stop after reporting what would be built and fetched.
        #[arg(long)]
        dry_run: bool,
        /// Keep building other packages when one fails; report per-package status.
        #[arg(long)]
        keep_going: bool,
        /// Run each package's binaries on the target (QEMU for cross targets).
        #[arg(long)]
        smoke: bool,
        /// Write per-package status (built / runs) for this platform as JSON.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Who schedules the builds.
        #[arg(long, value_enum, default_value = "auto")]
        executor: Executor,
        /// Concurrent builds (enewald executor).
        #[arg(long, default_value_t = 4)]
        jobs: usize,
        /// Enewald executor: graft the dependents of a build tool (an input used
        /// only at build time) that changed ABI-compatibly, instead of
        /// rebuilding them. `known` (default): curated tools such as python3,
        /// perl and cmake; `all` (or the bare flag); `none`.
        #[arg(long, value_enum, default_value = "known", num_args = 0..=1, default_missing_value = "all")]
        trust_abi_tools: exec::TrustTools,
        #[command(flatten)]
        generations: GenArgs,
        /// After building, sign the outputs' closures and copy them to the
        /// lock's private cache.
        #[arg(long)]
        publish: bool,
        /// With --publish: rebuild local builds before signing them (rule 5.2).
        #[arg(long, value_enum, default_value = "sample")]
        check: cache::CheckPolicy,
        /// Only the image's system (what `switch` installs), not the image
        /// (`enewald install` plans with `--dry-run --system-only`).
        #[arg(long, hide = true)]
        system_only: bool,
    },
    /// Build the config's bootable `image`, then boot it in QEMU (console on stdio).
    Run {
        #[command(flatten)]
        common: Common,
        #[command(flatten)]
        generations: GenArgs,
        /// Extra arguments for qemu (after `--`).
        #[arg(last = true)]
        qemu_args: Vec<String>,
    },
    /// Build the config's image system and switch an installed enewaldOS to it
    /// over ssh: copy the missing store paths, then run enewald-activate.
    /// Without `--host`, switch this machine (an enewaldOS running enewald).
    Switch {
        #[command(flatten)]
        common: Common,
        /// The installed system, as `user@host` (root, or a user who may write
        /// /nix/store and run enewald-activate).
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        /// ssh private key.
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Make it the boot default only; keep the running generation.
        #[arg(long)]
        boot: bool,
        /// Install into the enewaldOS root mounted at this directory instead
        /// of switching this machine (enewald-install): the store under it
        /// receives the system, which becomes its boot default. Implies
        /// `--boot`; the config must be given.
        #[arg(long, conflicts_with = "host")]
        root: Option<PathBuf>,
    },
    /// Install enewaldOS (installer-tui.md): ask the installer's questions (or
    /// read an answers file), write the config they make (the template's
    /// base and modules, its enewald.lock, a generated config.lua), check
    /// that it evaluates, then run `enewald-install <disk> <config>`.
    /// Without a disk, only the config.
    Install {
        /// The answers (JSON): hostname, network, timezone, keymap, root,
        /// user, modules, substituters, disk, swap. Without it, the
        /// installer asks: full-screen on a terminal, else (or with
        /// --plain) one line at a time.
        #[arg(long)]
        answers: Option<PathBuf>,
        /// The installer template: a config directory with base.lua and
        /// modules/*.lua (`-- installer: <title>` on the first line).
        #[arg(long, default_value = "/etc/enewald/config")]
        template: PathBuf,
        /// Where to write the config (default: a new directory under /tmp).
        #[arg(long)]
        out: Option<PathBuf>,
        /// The disk to install onto (overrides the answers' disk). ERASED.
        #[arg(long)]
        disk: Option<String>,
        /// Don't ask before erasing the disk.
        #[arg(short = 'y')]
        yes: bool,
        /// Write and check the config; install nothing.
        #[arg(long)]
        dry_run: bool,
        /// Save the answers (passwords as hashes) to this file, for
        /// `--answers` next time.
        #[arg(long)]
        save: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        /// Ask one question per line instead of the full-screen installer.
        #[arg(long)]
        plain: bool,
    },
    /// Manage UEFI boot targets (enewaldOS FreeBSD and enewaldOS Linux),
    /// one-time trials (`BootNext`), confirmed defaults (`BootOrder`), and
    /// atomic Linux generation staging.
    Boot {
        #[command(subcommand)]
        op: BootOp,
    },
    /// Deliberately export or import user files between FreeBSD and Linux
    /// targets with ownership and digest verification.
    Data {
        #[command(subcommand)]
        op: DataOp,
    },
    /// Serve the native store to users who can't write it (run as its owner):
    /// they realise, substitute and add evaluated derivations through it.
    Daemon {
        /// Builds at once.
        #[arg(long, default_value_t = 2)]
        jobs: usize,
    },
    /// Delete store paths no root needs (native store: profiles, `-o` links,
    /// `<root>/nix/var/enewald/gcroots`; with Nix: `nix-store --gc`).
    Gc {
        /// Only list what would be deleted.
        #[arg(long, short = 'n')]
        dry_run: bool,
    },
    /// Pin an enewald binary for its system in enewald.lock: what a machine
    /// without Nix starts from (a static one on Linux, self-hosting.md), and
    /// what `image.enewald = "locked"` puts on enewaldOS. It should be in the
    /// lock's cache (`enewald publish <path> --name enewald-seed`).
    PinSeed {
        /// The static enewald's store path.
        path: String,
        /// The system it runs on (default: from its name, e.g. aarch64-...-musl -> aarch64-linux,
        /// aarch64-unknown-freebsd -> aarch64-freebsd).
        #[arg(long)]
        system: Option<String>,
        /// Where enewald.lock is (default: the nearest above the current directory).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Pin package repository sources in enewald.lock.
    Lock {
        /// Where to write enewald.lock (default: the current directory).
        dir: Option<PathBuf>,
        /// Lock this nixpkgs source tree instead of the flake registry's.
        #[arg(long)]
        nixpkgs: Option<PathBuf>,
        /// Tarball URL to record for nixpkgs (default: GitHub's archive of the
        /// revision). It is checked to unpack to the same tree.
        #[arg(long)]
        url: Option<String>,
        /// Lock this native Enewald recipe collection (a directory containing
        /// `pkgs/by-name/` or `by-name/`).
        #[arg(long)]
        recipes: Option<PathBuf>,
        /// Tarball URL for the native recipe collection (checked to unpack to
        /// the same tree when `--recipes` is given, or fetched directly).
        #[arg(long)]
        recipes_url: Option<String>,
        /// Write a lock for native repositories without a nixpkgs pin.
        #[arg(long, conflicts_with_all = ["nixpkgs", "url"])]
        without_nixpkgs: bool,
        /// Replace an existing lock.
        #[arg(long)]
        update: bool,
    },
    /// Set up the private binary cache: create a signing key (secret in
    /// ~/.config/enewald/keys, never in the repo) and pin the cache's URL and
    /// public key in enewald.lock. Builds then substitute from it.
    CacheInit {
        /// Directory of the enewald.lock to extend (default: the current one).
        dir: Option<PathBuf>,
        /// The cache, as a Nix store URL (default: the lock's cache, else
        /// file://~/.local/share/enewald/cache).
        #[arg(long)]
        url: Option<String>,
        /// Key name (rotate by creating `...-2` and listing both for a while).
        #[arg(long, default_value = "enewald-cache-1")]
        key_name: String,
        /// Create the key on this builder VM (`enewald builder`) instead of
        /// here, and sign there from now on: the secret never leaves the VM.
        #[arg(long)]
        on_builder: Option<String>,
    },
    /// Sign a claim or revocation (JSON on stdin) with a Nix secret key; the
    /// signed JSON goes to stdout. Run on a builder holding the cache's key.
    /// enewald's own store, for machines without Nix (self-hosting.md;
    /// experimental): substitute closures, show records, add trees.
    #[command(hide = true)]
    Native {
        /// Where the store lives (default: `ENEWALD_STORE_ROOT`, else `/`).
        #[arg(long)]
        store_root: Option<PathBuf>,
        #[command(subcommand)]
        op: NativeOp,
    },
    /// The build sandbox's setup (namespaces, mounts), run by the native
    /// builder for each build.
    #[command(hide = true, name = "__sandbox")]
    Sandbox { spec: PathBuf },
    #[command(hide = true, name = "__purity-check")]
    PurityCheck { system: String },
    #[command(hide = true, name = "__purity-receive")]
    PurityReceive { system: String, #[arg(long)] boot: bool },
    /// Sign narinfo fingerprints (one per line on stdin) with a secret key
    /// file; prints one `name:signature` per line. Run in a builder VM.
    #[command(hide = true)]
    SignFingerprints {
        #[arg(long)]
        key_file: PathBuf,
    },
    #[command(hide = true)]
    SignJson {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Sign store paths' closures and copy them to the lock's cache (whole
    /// closures; paths already there are skipped). `build --publish` does this
    /// for a config's outputs.
    Publish {
        paths: Vec<PathBuf>,
        /// Rebuild local builds before signing them (rule 5.2).
        #[arg(long, value_enum, default_value = "sample")]
        check: cache::CheckPolicy,
        /// Root record name: `cache-gc` keeps the newest records per name.
        #[arg(long, default_value = "manual")]
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Withdraw a published path from the cache, with every cached path that
    /// depends on it, and record a signed revocation (its NAR can't be
    /// published again).
    CacheRevoke {
        path: String,
        #[arg(long)]
        reason: String,
    },
    /// Rebuild published paths from their derivations and compare with the
    /// signed NAR hashes the cache serves (the scheduled re-check).
    CacheVerify {
        /// How many paths to sample.
        #[arg(long, default_value_t = 3)]
        sample: usize,
        /// Check this path only.
        #[arg(long)]
        path: Option<String>,
    },
    /// Retention: keep the newest N publish records per name and their
    /// closures; delete everything else from the cache.
    CacheGc {
        #[arg(long, default_value_t = 3)]
        keep: usize,
        /// Only report.
        #[arg(long, short = 'n')]
        dry_run: bool,
    },
    /// Show enewald's Linux builders (builder.lua): up or down, the booted
    /// generation against the profile's default, disk and GC headroom.
    Builder {
        #[arg(long)]
        json: bool,
    },
    /// List the binary seeds the config's packages are built from (stdenv
    /// bootstrap tools, rustc's bootstrap binary, ...), with their pinned hashes.
    Seeds {
        #[command(flatten)]
        common: Common,
        /// Also write the list as JSON to this file (e.g. bootstrap/seeds/<system>.json).
        #[arg(long)]
        write: Option<PathBuf>,
    },
    /// The curated first-class base: packages (std.base.<name>) and their typed flags.
    Base {
        /// Only this package.
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List the generations of an image profile (see `build --profile`).
    Generations {
        /// The profile's name.
        #[arg(long)]
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Scan all of nixpkgs for feature switches (withFoo / enableFoo / fooSupport),
    /// grouped by the flag that would drive them.
    Harvest {
        /// Report how many packages each bool flag of this config would drive.
        config: Option<PathBuf>,
        #[arg(long)]
        nixpkgs: Option<PathBuf>,
        #[arg(long)]
        no_eval_cache: bool,
        /// How many of the most common flag keys to list.
        #[arg(long, default_value_t = 40)]
        top: usize,
        #[arg(long)]
        json: bool,
    },
    /// Print the ABI fingerprint of the given outputs of one package.
    Abi {
        outputs: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
        /// List every exported symbol (with its ELF version, if any).
        #[arg(long)]
        symbols: bool,
    },
    /// Compare the ABI of two versions of a package (repeat --old/--new per output).
    AbiDiff {
        #[arg(long, required = true)]
        old: Vec<PathBuf>,
        #[arg(long, required = true)]
        new: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn split_config(path: &Path) -> Result<(PathBuf, String)> {
    let path = path.canonicalize().with_context(|| format!("config {}", path.display()))?;
    if path.extension().and_then(|e| e.to_str()) != Some("lua") {
        bail!("config must be a .lua file: {}", path.display());
    }
    let root = path.parent().unwrap().to_path_buf();
    let entry = path.file_stem().unwrap().to_string_lossy().into_owned();
    Ok((root, entry))
}

#[derive(Subcommand)]
enum BootOp {
    /// Show available targets and generations, the running system, the default,
    /// and any pending one-time boot.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Schedule a one-time boot (`BootNext`) for Linux or FreeBSD, or cancel it
    /// with `--clear`.
    Next {
        /// Target to schedule: `linux` or `freebsd` (omit with `--clear`).
        target: Option<String>,
        /// Select a specific retained Linux generation.
        #[arg(long)]
        generation: Option<u32>,
        /// Cancel any scheduled one-time boot (`BootNext`).
        #[arg(long, conflicts_with_all = ["target", "generation"])]
        clear: bool,
        /// Optional ESP mount path to verify the Linux UKI exists before scheduling.
        #[arg(long)]
        esp: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Put the confirmed FreeBSD or Linux entry first in the regular firmware
    /// boot order (`BootOrder`).
    Default {
        /// Confirmed target: `freebsd` or `linux`.
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Confirm the currently running target and generation after verifying login
    /// and networking, enabling it as a valid default and updating recovery state.
    Confirm {
        #[arg(long)]
        esp: Option<PathBuf>,
        #[arg(long)]
        esp_disk: Option<PathBuf>,
        #[arg(long)]
        esp_part: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Prepare a booted installation for reboot-based deployments.
    Enroll {
        #[arg(long, default_value = "linux")]
        target: String,
        #[arg(long)]
        esp: Option<PathBuf>,
        #[arg(long)]
        disk: Option<PathBuf>,
        #[arg(long)]
        esp_part: Option<u32>,
    },
    /// Restore the stable Linux EFI entry after booting its rescue UKI.
    RepairLinux {
        #[arg(long)]
        esp: Option<PathBuf>,
        #[arg(long)]
        disk: PathBuf,
        #[arg(long)]
        esp_part: Option<u32>,
    },
    /// Stage a FreeBSD generation for manual selection at the loader prompt.
    StageFreebsd {
        system: String,
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Schedule the previous confirmed generation, or a retained generation.
    Rollback {
        #[arg(long)]
        generation: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Register or update a named UEFI boot entry from a disk's GPT ESP.
    Register {
        /// Target: `freebsd`, `linux`, or `grub` (the GRUB menu of an image
        /// built with `image.bootloader = "grub"`).
        target: String,
        /// Block device or raw GPT disk image containing the ESP.
        #[arg(long)]
        disk: PathBuf,
        #[arg(long)]
        generation: Option<u32>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        esp_part: Option<u32>,
        #[arg(long)]
        efi_path: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Stage a Linux generation safely and atomically onto an ESP (verify
    /// manifest & closure, pin store paths, flush + read-back UKI, register
    /// firmware entry, optionally set `BootNext`).
    Stage {
        /// System store path (`/nix/store/...-linux-system-...`).
        system: String,
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long, default_value = "/boot/efi")]
        esp: PathBuf,
        #[arg(long)]
        esp_disk: Option<PathBuf>,
        #[arg(long)]
        esp_part: Option<u32>,
        #[arg(long)]
        root_partuuid: String,
        #[arg(long, default_value = "ttyAMA0")]
        console: String,
        #[arg(long)]
        boot_next: bool,
        #[arg(long)]
        confirm_initial: bool,
        #[arg(long)]
        json: bool,
    },
    /// Prune old Linux generations and UKIs while retaining running, default,
    /// pending (`BootNext`), and last confirmed recovery generations.
    Gc {
        #[arg(long, default_value_t = 3)]
        keep: usize,
        #[arg(long, short = 'n')]
        dry_run: bool,
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long, default_value = "/boot/efi")]
        esp: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DataOp {
    /// Export selected user files into a verified archive for transfer to the other OS.
    Export {
        #[arg(long)]
        user: String,
        #[arg(long, short = 'o')]
        out: PathBuf,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long, default_value = "/etc/passwd")]
        passwd: PathBuf,
        #[arg(long)]
        no_check_ownership: bool,
        paths: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Import a verified user data archive, checking target account UID/GID and SHA-256 digests.
    Import {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        user: String,
        #[arg(long, default_value = "/etc/passwd")]
        passwd: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn boot_cmd(op: BootOp) -> Result<()> {
    match op {
        BootOp::List { json } => boot::list(json),
        BootOp::Next { target, generation, clear, esp, json } => {
            if clear {
                boot::next_clear(json)
            } else {
                let t = target.as_deref().context("usage: enewald boot next <linux|freebsd> [--generation N] | --clear")?;
                boot::next_target(boot::Target::parse(t)?, generation, esp.as_deref(), json)
            }
        }
        BootOp::Default { target, json } => boot::set_default(boot::Target::parse(&target)?, json),
        BootOp::Confirm { esp, esp_disk, esp_part, json } => {
            boot::confirm_running(esp.as_deref(), esp_disk.as_deref(), esp_part, json)
        }
        BootOp::Enroll { target, esp, disk, esp_part } => match boot::Target::parse(&target)? {
            boot::Target::Linux => boot::enroll_linux(esp.as_deref(), disk.as_deref().context("Linux enrollment needs --disk")?, esp_part),
            boot::Target::FreeBSD => boot::enroll_freebsd(),
        },
        BootOp::RepairLinux { esp, disk, esp_part } => boot::repair_linux(esp.as_deref(), &disk, esp_part),
        BootOp::StageFreebsd { system, root, json } => boot::stage_freebsd(&root, &system, json),
        BootOp::Rollback { generation, json } => boot::rollback_enrolled(generation, json),
        BootOp::Register { target, disk, generation: None, label, esp_part, efi_path, json }
            if target.eq_ignore_ascii_case("grub") =>
        {
            boot::register_menu(&disk, label.as_deref(), esp_part, efi_path.as_deref(), json)
        }
        BootOp::Register { target, disk, generation, label, esp_part, efi_path, json } => boot::register_cmd(
            boot::Target::parse(&target)?,
            &disk,
            generation,
            label.as_deref(),
            esp_part,
            efi_path.as_deref(),
            json,
        ),
        BootOp::Stage { system, root, esp, esp_disk, esp_part, root_partuuid, console, boot_next, confirm_initial, json } => {
            let r = boot::stage_linux_generation(&boot::StageOpts {
                root: &root,
                system: &system,
                esp_mount: &esp,
                esp_disk: esp_disk.as_deref(),
                esp_part,
                root_partuuid: &root_partuuid,
                console: &console,
                set_boot_next: boot_next,
                confirm_initial,
            })?;
            if json {
                println!(
                    "{}",
                    json!({
                        "status": r.status(),
                        "generation": r.generation,
                        "uki": r.uki_path,
                        "sha256": r.uki_sha256,
                        "bootNum": r.boot_num.map(|n| format!("{n:04X}")),
                        "bootNextSet": r.boot_next_set,
                    })
                );
            } else {
                println!(
                    "Linux generation {} {}: {} (sha256 {})",
                    r.generation,
                    r.status(),
                    r.uki_path.display(),
                    &r.uki_sha256[..16]
                );
            }
            Ok(())
        }
        BootOp::Gc { keep, dry_run, root, esp, json } => {
            let dropped = boot::gc_linux_generations(&root, &esp, keep, dry_run)?;
            if json {
                println!("{}", json!({ "dryRun": dry_run, "droppedGenerations": dropped }));
            } else if dropped.is_empty() {
                println!("enewald boot gc: no generations to drop");
            } else {
                let verb = if dry_run { "would drop" } else { "dropped" };
                let list: Vec<String> = dropped.iter().map(|n| n.to_string()).collect();
                println!("enewald boot gc: {verb} generations {}", list.join(", "));
            }
            Ok(())
        }
    }
}

fn data_cmd(op: DataOp) -> Result<()> {
    match op {
        DataOp::Export { user, out, base, passwd, no_check_ownership, paths, json } => {
            if paths.is_empty() {
                bail!("enewald data export requires at least one file or directory path");
            }
            let acct = data::lookup_account(&passwd, &user)?;
            let base_dir = base.unwrap_or_else(|| PathBuf::from(format!("/home/{user}")));
            let rep = data::export(&acct, &base_dir, &paths, &out, !no_check_ownership)?;
            if json {
                println!(
                    "{}",
                    json!({
                        "archive": out,
                        "user": rep.account.name,
                        "uid": rep.account.uid,
                        "gid": rep.account.gid,
                        "files": rep.files,
                        "skipped": rep.skipped,
                    })
                );
            } else {
                println!(
                    "exported {} files for {} ({}:{}) to {} ({} skipped)",
                    rep.files,
                    rep.account.name,
                    rep.account.uid,
                    rep.account.gid,
                    out.display(),
                    rep.skipped.len()
                );
            }
            Ok(())
        }
        DataOp::Import { archive, dest, user, passwd, json } => {
            let acct = data::lookup_account(&passwd, &user)?;
            let rep = data::import(&archive, &dest, &acct)?;
            if json {
                println!(
                    "{}",
                    json!({
                        "archive": archive,
                        "dest": dest,
                        "user": rep.account.name,
                        "uid": rep.account.uid,
                        "gid": rep.account.gid,
                        "files": rep.files,
                    })
                );
            } else {
                println!(
                    "imported {} verified files for {} ({}:{}) into {}",
                    rep.files,
                    rep.account.name,
                    rep.account.uid,
                    rep.account.gid,
                    dest.display()
                );
            }
            Ok(())
        }
    }
}

#[derive(Subcommand)]
enum NativeOp {
    /// Fetch store paths and their closures from the binary caches
    /// (cache.nixos.org and the lock's cache).
    Substitute { paths: Vec<String> },
    /// Print the records of valid paths as JSON.
    PathInfo {
        paths: Vec<String>,
        #[arg(long)]
        recursive: bool,
    },
    /// Realise derivations (already in this store): substitute or build.
    Realise {
        drvs: Vec<String>,
        #[arg(long, default_value_t = 2)]
        jobs: usize,
        /// Only show what would be fetched and built.
        #[arg(long)]
        dry_run: bool,
    },
    /// Add a directory tree as a content-addressed `source`-type path.
    Add {
        dir: PathBuf,
        #[arg(long, default_value = "source")]
        name: String,
    },
}

fn native_op(store_root: Option<PathBuf>, op: NativeOp) -> Result<()> {
    let root = store_root.or_else(|| std::env::var_os("ENEWALD_STORE_ROOT").map(PathBuf::from)).unwrap_or_else(|| PathBuf::from("/"));
    let store = native::Store::new(root);
    if let Some(f) = lock::find(Path::new("."))
        && let Some(c) = lock::Lock::read(&f)?.cache {
            lock::set_cache(c);
        }
    match op {
        NativeOp::Substitute { paths } => {
            let sub = native::substitute::Substituter::from_lock();
            for p in &paths {
                sub.substitute(&store, p)?;
                println!("{p}");
            }
        }
        NativeOp::PathInfo { paths, recursive } => {
            let all = if recursive { store.closure(paths.iter().map(String::as_str))? } else { paths.into_iter().collect() };
            let mut out = serde_json::Map::new();
            for p in all {
                let r = store.record(&p)?.with_context(|| format!("{p} is not valid"))?;
                out.insert(p, json!({ "narHash": r.nar_hash, "narSize": r.nar_size, "references": r.references, "ca": r.ca, "deriver": r.deriver }));
            }
            println!("{}", Json::Object(out));
        }
        NativeOp::Add { dir, name } => println!("{}", store.add_tree(&dir, &name)?),
        NativeOp::Realise { drvs, jobs, dry_run } => {
            let sub = native::substitute::Substituter::from_lock();
            let roots = drvs.iter().map(|d| (d.clone(), Default::default())).collect();
            if dry_run {
                let (plan, _) = native::realise::plan(&store, &roots, &sub)?;
                println!("{}", json!({ "fetch": plan.fetch, "build": plan.build }));
            } else {
                native::realise::realise(&store, &roots, &sub, &native::build::BuildOpts::from_env(), jobs)?;
            }
        }
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Eval { common, lua_only } => system(common, lua_only, None).map(drop),
        Cmd::Build { common, out_link, cutoff, dry_run, keep_going, smoke, report, executor, jobs, trust_abi_tools, generations, publish, check, system_only } => {
            let b = BuildOpts {
                out_link, cutoff, dry_run, keep_going, smoke, report, executor, jobs, trust_abi_tools, generations,
                system_only, publish, check,
            };
            system(common, false, Some(b))
                .map(drop)
        }
        Cmd::Run { common, generations, qemu_args } => run_image(common, generations, qemu_args),
        Cmd::Generations { profile, json } => list_generations(&profile, json),
        Cmd::Base { name, json } => {
            let t = lua::base_table()?;
            let t = match &name {
                Some(n) => json!({ n.clone(): t.get(n).cloned().with_context(|| format!("no first-class package '{n}'"))? }),
                None => t,
            };
            if json {
                println!("{t}");
            } else {
                for (pkg, e) in t.as_object().into_iter().flatten() {
                    println!("{pkg}  (nixpkgs.{})", e["attr"].as_str().unwrap_or("?"));
                    for (f, x) in e["flags"].as_object().into_iter().flatten() {
                        let args: Vec<&str> = x["args"].as_array().into_iter().flatten().filter_map(|a| a.as_str()).collect();
                        println!("  {f:<14} {:<34} -> {}", x["type"].as_str().unwrap_or("?"), args.join(", "));
                    }
                }
            }
            Ok(())
        }
        Cmd::Switch { common, host: Some(host), port, identity, boot, .. } => switch(common, &host, port, identity, boot),
        Cmd::Switch { common, host: None, boot, root, .. } => switch_local(common, boot, root),
        Cmd::Harvest { config, nixpkgs, no_eval_cache, top, json } => {
            let start = config.as_deref().and_then(Path::parent).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
            let nixpkgs = Some(pin_nixpkgs(&start, nixpkgs.as_deref(), json)?);
            harvest(config, nix::NixOpts { nixpkgs, no_cache: no_eval_cache }, top, json)
        }
        Cmd::Lock { dir, nixpkgs, url, recipes, recipes_url, without_nixpkgs, update } => {
            write_lock(dir, nixpkgs, url, recipes, recipes_url, without_nixpkgs, update)
        }
        Cmd::Seeds { common, write } => list_seeds(common, write),
        Cmd::PinSeed { path, system, dir } => pin_seed(&path, system, dir),
        Cmd::Daemon { jobs } => {
            let store = native::active().context("the daemon serves a native store (ENEWALD_STORE_ROOT, ENEWALD_BACKEND=native, or no nix-store on PATH)")?;
            if !native::daemon::writable(&store.root.join("nix/store")) {
                bail!("{} is not writable by this user: run the daemon as the store's owner", store.root.join("nix/store").display());
            }
            native::daemon::serve(store, jobs)
        }
        Cmd::Gc { dry_run } => gc(dry_run),
        Cmd::Install { answers, template, out, disk, yes, dry_run, save, json, plain } => {
            install_cmd(InstallOpts { answers, template, out, disk, yes, dry_run, save, json, plain })
        }
        Cmd::Boot { op } => boot_cmd(op),
        Cmd::Data { op } => data_cmd(op),
        Cmd::Builder { json } => builder::status(json),
        Cmd::CacheInit { dir, url, key_name, on_builder } => cache_init(dir, url, &key_name, on_builder.as_deref()),
        Cmd::Native { store_root, op } => native_op(store_root, op),
        Cmd::Sandbox { spec } => native::build::sandbox_main(&spec),
        Cmd::PurityCheck { system } => purity::check_activation(Path::new("/"), &system, None),
        Cmd::PurityReceive { system, boot } => purity::receive(&system, boot),
        Cmd::SignFingerprints { key_file } => {
            let (name, k) = native::cache::read_secret(&key_file)?;
            for line in std::io::BufRead::lines(std::io::stdin().lock()) {
                println!("{}", native::cache::sign_fingerprint(&name, &k, &line?));
            }
            Ok(())
        }
        Cmd::SignJson { key_file } => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
            let claim: Json = serde_json::from_str(&input).context("sign-json: stdin is not JSON")?;
            println!("{}", serde_json::to_string(&claims::sign(&claim, &key_file)?)?);
            Ok(())
        }
        Cmd::CacheRevoke { path, reason } => {
            let (l, file) = cwd_lock()?;
            let c = l.cache.as_ref().with_context(|| format!("{}: no cache", file.display()))?;
            let signer = cache::signer(c)?;
            let gone = cache::revoke(&c.url, &signer, &path, &reason)?;
            println!("revoked {path}: {} narinfos removed from {}", gone.len(), c.url);
            for g in gone {
                println!("  {g}");
            }
            Ok(())
        }
        Cmd::CacheVerify { sample, path } => {
            let (l, file) = cwd_lock()?;
            let c = l.cache.as_ref().with_context(|| format!("{}: no cache", file.display()))?;
            lock::set_cache(c.clone());
            let res = cache::verify(&c.url, sample, path.as_deref())?;
            let mut bad = 0;
            for v in &res {
                let s = match &v.result {
                    Ok(true) => "reproduces".to_string(),
                    Ok(false) => {
                        bad += 1;
                        "DIFFERS from the published NAR".to_string()
                    }
                    Err(e) => format!("not checked: {e}"),
                };
                println!("  {}  {s}", v.path);
            }
            println!("verified {} published paths, {bad} differ", res.len());
            let (ok, bad_sigs) = cache::audit(&c.url, &c.public_keys)?;
            println!("claims and revocations: {ok} signed by the locked keys, {} not", bad_sigs.len());
            for b in &bad_sigs {
                println!("  {b}");
            }
            if !bad_sigs.is_empty() {
                bail!("{} claims or revocations lack a valid signature", bad_sigs.len());
            }
            if bad > 0 {
                bail!("{bad} published paths don't reproduce; investigate, then `enewald cache-revoke`");
            }
            Ok(())
        }
        Cmd::CacheGc { keep, dry_run } => {
            let (l, file) = cwd_lock()?;
            let c = l.cache.as_ref().with_context(|| format!("{}: no cache", file.display()))?;
            // Records dropped here lose their GC roots on the signing builder too.
            let b = match &c.signer {
                Some(s) if !dry_run => Some(builder::named(&s.builder)?),
                _ => None,
            };
            let r = cache::gc(&c.url, keep, dry_run, b.as_ref())?;
            println!(
                "{} {}: keep {} records ({} dropped), {} live paths; {} paths and {} NAR files {}",
                if dry_run { "would collect" } else { "collected" },
                c.url,
                r.kept_records,
                r.dropped_records,
                r.live,
                r.removed.len(),
                r.nars_removed,
                if dry_run { "to remove" } else { "removed" }
            );
            for p in &r.removed {
                println!("  {p}");
            }
            Ok(())
        }
        Cmd::Publish { paths, check, name, json } => {
            let (l, file) = cwd_lock()?;
            let paths = paths
                .iter()
                .map(|p| p.canonicalize().map(|c| c.to_string_lossy().into_owned()).with_context(|| format!("{}", p.display())))
                .collect::<Result<Vec<_>>>()?;
            publish(&l, &file, &paths, &cache::PublishOpts { check, root: &name }, json)
        }
        Cmd::Abi { outputs, json, symbols } => {
            let fp = abi::fingerprint(&outputs)?;
            if json {
                println!("{}", fp.summary());
            } else {
                println!("abi {}", &fp.hash()[..16]);
                for (name, l) in &fp.libraries {
                    println!("  {name:<24} {:>5} symbols  ({})", l.symbols.len(), l.file);
                    if symbols {
                        for (sym, (kind, size)) in &l.symbols {
                            let size = if *size > 0 { format!(" [{size} bytes]") } else { String::new() };
                            println!("      {kind:<5} {sym}{size}");
                        }
                    }
                }
                println!("  {} public headers", fp.headers.len());
            }
            Ok(())
        }
        Cmd::AbiDiff { old, new, json } => {
            let d = abi_check(&old, &new)?;
            if json {
                println!("{}", d.to_json());
            } else {
                print_diff("", &d);
            }
            if !d.compatible() {
                std::process::exit(2);
            }
            Ok(())
        }
    }
}

/// The nixpkgs to evaluate against: `--nixpkgs` if given, else the nearest
/// enewald.lock above `start` (verified, and fetched if the store lacks it).
fn pin_nixpkgs(start: &Path, explicit: Option<&Path>, quiet: bool) -> Result<PathBuf> {
    let path = match explicit {
        Some(p) => {
            if !quiet {
                eprintln!("note: --nixpkgs {} overrides enewald.lock", p.display());
            }
            p.canonicalize().with_context(|| format!("nixpkgs path {}", p.display()))?
        }
        None => {
            let Some(file) = lock::find(start) else {
                bail!(
                    "no {} in {} or its parents: create one with `enewald lock` (or pass --nixpkgs)",
                    lock::FILE,
                    start.display()
                );
            };
            let l = lock::Lock::read(&file)?;
            if let Some(c) = &l.cache {
                lock::set_cache(c.clone());
            }
            lock::realise_nixpkgs(&l, &file)?
        }
    };
    lock::set_pinned(path.clone());
    Ok(path)
}

/// The native recipe collection for `enewald.*`: `--recipes PATH` if given,
/// else the nearest `enewald.lock`'s `recipes` pin (realised lazily on first
/// access), else `None` (config-local `recipes/<name>.lua` fallback).
fn pin_recipes(start: &Path, explicit: Option<&Path>, quiet: bool) -> Result<Option<lua::RecipeCollection>> {
    if let Some(p) = explicit {
        if !quiet {
            eprintln!("note: --recipes {} overrides enewald.lock", p.display());
        }
        let p = p.canonicalize().with_context(|| format!("recipes path {}", p.display()))?;
        if !lock::is_recipe_collection(&p) {
            bail!(
                "{}: not a recipe collection (expected `pkgs/by-name/` or `by-name/` directory)",
                p.display()
            );
        }
        return Ok(Some(lua::RecipeCollection::Ready(lua::Source::Dir(p))));
    }
    let Some(file) = lock::find(start) else {
        return Ok(None);
    };
    let l = lock::Lock::read(&file)?;
    if let Some(c) = &l.cache {
        lock::set_cache(c.clone());
    }
    Ok(l.recipes.map(|pin| lua::RecipeCollection::Locked { pin, lock_file: file }))
}

fn list_seeds(common: Common, write: Option<PathBuf>) -> Result<()> {
    let (root, entry) = split_config(common.config()?)?;
    let args = common.eval_args(&root, true)?;
    let ev = lua::evaluate_with(lua::Source::Dir(root.clone()), &entry, lua::Limits::default(), &args)?;
    let nixpkgs = pin_nixpkgs(&root, common.nixpkgs.as_deref(), true)?;
    let opts = nix::NixOpts { nixpkgs: Some(nixpkgs.clone()), no_cache: common.no_eval_cache };
    let plat = nix::platform(&ev.spec, &opts)?;
    let pkgs = nix::instantiate(&ev.spec, &opts)?;
    let graph = drv::load_graph(pkgs.values().map(|p| p.drv_path.as_str()))?;
    let seeds = seeds::find(&graph);
    // The binary enewald that starts a machine without Nix (the lock's seed
    // for the build platform), next to the seeds of the build graph.
    let build_sys = plat["build"].as_str().unwrap_or_default().to_string();
    let enewald_seed = lock::find(&root)
        .and_then(|f| lock::Lock::read(&f).ok())
        .and_then(|l| l.seeds.get(&build_sys).cloned());
    let doc = json!({
        "enewald": enewald_seed.as_ref().map(|s| json!({ "path": s.path, "narHash": s.nar_hash })),
        "build": plat["build"], "host": plat["host"],
        "nixpkgs": { "path": nixpkgs.to_string_lossy(), "narHash": lock::nar_hash(&nixpkgs)? },
        "packages": pkgs.keys().collect::<Vec<_>>(),
        "derivations": graph.len(),
        "seeds": seeds.iter().map(seeds::Seed::to_json).collect::<Vec<_>>(),
    });
    if common.json {
        println!("{doc}");
    } else {
        println!("{} -> {}: {} derivations, {} binary seeds", plat["build"].as_str().unwrap_or("?"), plat["host"].as_str().unwrap_or("?"), graph.len(), seeds.len());
        match &enewald_seed {
            Some(s) => println!("  {:<8} {:<48} {}\n  {:<8} (enewald.lock; enewald pin-seed)", "enewald", store::basename(&s.path), s.nar_hash, ""),
            None => println!("  {:<8} none pinned for {build_sys} (enewald pin-seed <static enewald>)", "enewald"),
        }
        for s in &seeds {
            println!("  {:<8} {:<48} {}", s.kind, s.name, s.hash);
            if let Some(u) = &s.url {
                println!("  {:<8} {u}", "");
            }
        }
        if seeds.iter().any(|s| s.kind == "unknown") {
            println!("note: `unknown` seeds look like bootstrap binaries but match no rule in src/seeds.rs");
        }
    }
    if let Some(f) = write {
        if let Some(d) = f.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&f, serde_json::to_string_pretty(&doc)? + "\n").with_context(|| format!("writing {}", f.display()))?;
    }
    Ok(())
}

fn cache_init(dir: Option<PathBuf>, url: Option<String>, key_name: &str, on_builder: Option<&str>) -> Result<()> {
    let file = dir.unwrap_or_else(|| PathBuf::from(".")).join(lock::FILE);
    let mut l = lock::Lock::read(&file).with_context(|| format!("run `enewald lock` first ({})", file.display()))?;
    // Without --url, keep the lock's cache (adding a key is a rotation, not a
    // move); only a lock without one gets the default.
    let url = match url.or_else(|| l.cache.as_ref().map(|c| c.url.clone())) {
        Some(u) => u,
        None => {
            let home = std::env::var("HOME").context("HOME is not set")?;
            format!("file://{home}/.local/share/enewald/cache?compression=zstd")
        }
    };
    let (public, where_, signer) = match on_builder {
        Some(name) => {
            let b = builder::named(name)?;
            let public = b.ensure_key(key_name)?;
            let at = format!("on builder {name}: {}/{key_name}.sec (never leaves the VM; losing it means rotating to a new key)", builder::KEY_DIR);
            (public, at, Some(lock::SignerPin { builder: name.to_string(), key: key_name.to_string() }))
        }
        None => {
            let (secret, public, created) = cache::ensure_key(key_name)?;
            (public, format!("{} ({})", secret.display(), if created { "created; back it up offline" } else { "existing" }), None)
        }
    };
    let mut keys = l.cache.as_ref().map(|c| c.public_keys.clone()).unwrap_or_default();
    if !keys.contains(&public) {
        keys.push(public.clone());
    }
    l.cache = Some(lock::CachePin { url: url.clone(), public_keys: keys, signer });
    l.write(&file)?;
    cache::prepare(&url)?;
    println!("{}: cache {url}", file.display());
    println!("  public key {public}");
    println!("  secret key {where_}");
    Ok(())
}

fn cwd_lock() -> Result<(lock::Lock, PathBuf)> {
    let file = lock::find(Path::new(".")).with_context(|| format!("no {} in . or its parents", lock::FILE))?;
    Ok((lock::Lock::read(&file)?, file))
}

fn published_json(c: &lock::CachePin, r: &cache::Published) -> Json {
    json!({ "cache": c.url, "closure": r.closure, "already": r.already, "copied": r.copied,
            "checked": r.checked.iter().map(|(p, ok, how)| json!({ "path": p, "reproducible": ok, "how": how })).collect::<Vec<_>>(),
            "unchecked": r.unchecked, "claims": r.claims })
}

fn published_line(c: &lock::CachePin, r: &cache::Published) -> String {
    format!(
        "published to {}: {} copied ({} in the closure, {} already there); {} rebuilt to check, {} local builds unchecked; {} claims",
        c.url,
        r.copied.len(),
        r.closure,
        r.already,
        r.checked.len(),
        r.unchecked,
        r.claims
    )
}

fn publish(l: &lock::Lock, file: &Path, paths: &[String], opts: &cache::PublishOpts, json_out: bool) -> Result<()> {
    let Some(c) = &l.cache else { bail!("{}: no cache; set one up with `enewald cache-init`", file.display()) };
    lock::set_cache(c.clone());
    let signer = cache::signer(c)?;
    cache::prepare(&c.url)?;
    let r = cache::publish(paths, &c.url, &signer, opts)?;
    if json_out {
        println!("{}", published_json(c, &r));
    } else {
        println!("{}", published_line(c, &r));
        for p in &r.copied {
            println!("  {p}");
        }
    }
    Ok(())
}

/// `image.config = std.source(".")`: the machine gets the config's tree, and
/// with it what to rebuild: the entry file and this run's --set values (and
/// --target). See enewald-config-sync in image/freebsd-iso.nix.
fn own_config(spec: &mut Json, entry: &str, common: &Common) {
    let Some(src) = spec["image"].get("config").cloned() else { return };
    if src.get("__tree").is_none() {
        return; // already done (the image phase runs more than once)
    }
    let set: Map<String, Json> = common.set.iter().cloned().collect();
    let mut src = src;
    // The lock goes with the config: the machine evaluates with it. It may
    // be above the tree (a machine config in a repo's subdirectory), so it
    // travels apart from the tree's files, and a tracked top-level
    // enewald.lock (the machine's checkout) is left out of them, so both
    // sides give the same store paths.
    let tree = PathBuf::from(src["__path"].as_str().unwrap_or_default());
    if let Some(files) = src.get_mut("__files").and_then(Json::as_array_mut) {
        files.retain(|f| f != lock::FILE);
    }
    let mut c = json!({ "source": src, "entry": format!("{entry}.lua"), "set": set });
    if let Some(lock_file) = lock::find(&tree)
        && let Ok(text) = std::fs::read_to_string(&lock_file)
    {
        if let Ok(l) = lock::Lock::parse(&text, &lock_file)
            && let Some(r) = l.recipes
        {
            c["recipes"] = json!(r.path);
        }
        c["lock"] = json!(text);
    }
    if let Some(t) = &common.target {
        c["target"] = json!(t);
    }
    if purity::requested(spec) && let Some(s) = &common.system {
        c["system"] = json!(s);
    }
    spec["image"]["config"] = c;
}

/// `image.selfhost.seed = "locked"`: the lock's seed for this machine's CPU
/// (the VM runs it natively). `image.enewald = "locked"`: the lock's enewald
/// for the system the image runs (`<cpu>-<os>` of the target, e.g.
/// aarch64-freebsd). Either is made valid (substituted from the lock's cache)
/// and checked against its pinned NAR hash; Nix then takes it as a store path.
fn resolve_locked_seed(spec: &mut Json, root: &Path) -> Result<()> {
    if spec["image"]["selfhost"]["seed"] == json!("locked") {
        let system = format!("{}-linux", std::env::consts::ARCH);
        spec["image"]["selfhost"]["seedPath"] = json!(locked_seed(root, &system)?);
    }
    if spec["image"]["enewald"] == json!("locked") {
        let target = spec["platform"]["target"].as_str().unwrap_or_default();
        let os = spec["platform"]["os"].as_str().unwrap_or("linux");
        let cpu = target.split('-').next().unwrap_or_default();
        let system = format!("{cpu}-{os}");
        spec["image"]["enewaldPath"] = json!(locked_seed(root, &system)?);
    }
    Ok(())
}

/// The lock's seed for `system`, valid in the store and with its pinned NAR hash.
fn locked_seed(root: &Path, system: &str) -> Result<String> {
    let file = lock::find(root).context("a \"locked\" enewald needs enewald.lock")?;
    let l = lock::Lock::read(&file)?;
    let seed = l.seeds.get(system).with_context(|| {
        let have: Vec<&str> = l.seeds.keys().map(String::as_str).collect();
        format!(
            "{}: no enewald pinned for {system} (have: {}). Build one (`enewald build enewald.lua --set static=true` for Linux, \
             `enewald build enewald.lua --system aarch64-linux --target {system}` otherwise), publish it, then `enewald pin-seed <path> --system {system}`",
            file.display(),
            if have.is_empty() { "none".to_string() } else { have.join(", ") }
        )
    })?;
    if !native::exists(&seed.path) {
        store::realise([seed.path.as_str()]).with_context(|| format!("fetching the locked enewald {} (is it in the lock's cache?)", seed.path))?;
    }
    let have = native::local_nar_hash(&seed.path)?;
    if !cache::same_hash(&have, &seed.nar_hash) {
        bail!("the locked enewald {} has NAR hash {have}, the lock says {}", seed.path, seed.nar_hash);
    }
    Ok(seed.path.clone())
}

/// `enewald gc`: native (through the store's daemon when one runs: it holds
/// the store's lock, so even the owner goes through it), or `nix-store --gc`.
fn gc(dry_run: bool) -> Result<()> {
    // Not `active()`: that takes the shared lock, which a GC must not hold.
    let Some(store) = native::selected() else {
        let mut c = lock::nix("nix-store");
        c.arg("--gc");
        if dry_run {
            c.arg("--print-dead");
        }
        if !c.status()?.success() {
            bail!("nix-store --gc failed");
        }
        return Ok(());
    };
    let (dead, freed) = match native::daemon::Client::connect(&store) {
        Some(mut c) => {
            let v = c.call(json!({ "op": "gc", "dryRun": dry_run }), None)?;
            (serde_json::from_value::<Vec<String>>(v["deleted"].clone())?, v["freed"].as_u64().unwrap_or(0))
        }
        None => store.gc(dry_run)?,
    };
    for p in &dead {
        println!("{p}");
    }
    use std::io::Write as _;
    std::io::stdout().flush()?;
    eprintln!(
        "{} {} store paths, {:.1} MiB",
        if dry_run { "would delete" } else { "deleted" },
        dead.len(),
        freed as f64 / (1024.0 * 1024.0)
    );
    Ok(())
}

fn pin_seed(path: &str, system: Option<String>, dir: Option<PathBuf>) -> Result<()> {
    let file = match dir {
        Some(d) => d.join(lock::FILE),
        None => lock::find(Path::new(".")).context("no enewald.lock above the current directory")?,
    };
    let mut l = lock::Lock::read(&file)?;
    let system = match system {
        Some(s) => s,
        None => {
            let name = store::basename(path);
            let cpu = ["aarch64", "x86_64", "riscv64", "powerpc64le", "s390x", "armv7l", "loongarch64"]
                .into_iter()
                .find(|c| name.contains(&format!("-{c}-")))
                .with_context(|| format!("can't tell the system from {name}; pass --system"))?;
            let os = ["freebsd", "darwin", "openbsd", "netbsd"].into_iter().find(|o| name.contains(o)).unwrap_or("linux");
            format!("{cpu}-{os}")
        }
    };
    let nar_hash = native::local_nar_hash(path)?;
    if let Some(c) = &l.cache {
        let have = native::cache::present(&c.url, &[path.to_string()])?;
        if have.is_empty() {
            eprintln!("warning: {path} is not in the lock's cache {} (enewald publish {path} --name enewald-seed)", c.url);
        }
    }
    let new = lock::SeedPin { path: path.to_string(), nar_hash };
    let old = l.seeds.insert(system.clone(), new.clone());
    l.write(&file)?;
    match old {
        Some(o) if o == new => println!("{}: seed for {system} unchanged", file.display()),
        Some(o) => println!("{}: seed for {system}: {} -> {}", file.display(), o.path, new.path),
        None => println!("{}: seed for {system}: {}", file.display(), new.path),
    }
    Ok(())
}

fn write_lock(
    dir: Option<PathBuf>,
    nixpkgs: Option<PathBuf>,
    url: Option<String>,
    recipes: Option<PathBuf>,
    recipes_url: Option<String>,
    without_nixpkgs: bool,
    update: bool,
) -> Result<()> {
    let file = dir.unwrap_or_else(|| PathBuf::from(".")).join(lock::FILE);
    let old = file.exists().then(|| lock::Lock::read(&file)).transpose()?;
    if old.is_some() && !update {
        bail!("{} exists; pass --update to re-lock", file.display());
    }
    let cache = old.as_ref().and_then(|o| o.cache.clone());
    let seeds = old.as_ref().map(|o| o.seeds.clone()).unwrap_or_default();
    let recipes_only = old.is_some()
        && (recipes.is_some() || recipes_url.is_some())
        && nixpkgs.is_none()
        && url.is_none();
    let nixpkgs_pin = if without_nixpkgs {
        None
    } else if recipes_only {
        old.as_ref().unwrap().nixpkgs.clone()
    } else {
        Some(lock::lock_nixpkgs(nixpkgs.as_deref(), url)?)
    };
    let recipes_pin = if recipes.is_some() || recipes_url.is_some() {
        Some(lock::lock_recipes(recipes.as_deref(), recipes_url)?)
    } else {
        old.as_ref().and_then(|o| o.recipes.clone())
    };
    let new = lock::Lock { nixpkgs: nixpkgs_pin, recipes: recipes_pin, cache, seeds };
    let n = &new.nixpkgs;
    match &old {
        Some(o) if o == &new => println!("{}: unchanged", file.display()),
        Some(o) => {
            if o.nixpkgs != new.nixpkgs {
                let before = o.nixpkgs.as_ref().map_or("(none)", |p| p.nar_hash.as_str());
                let after = n.as_ref().map_or("(none)", |p| p.nar_hash.as_str());
                println!("{}: nixpkgs {before} -> {after}", file.display());
            }
            if o.recipes != new.recipes {
                let before = o.recipes.as_ref().map(|r| r.nar_hash.as_str()).unwrap_or("(none)");
                let after = new.recipes.as_ref().map(|r| r.nar_hash.as_str()).unwrap_or("(none)");
                println!("{}: recipes {before} -> {after}", file.display());
            }
        }
        None => println!("{}: created", file.display()),
    }
    if let Some(n) = n {
        println!("  nixpkgs {}  {}", n.rev.as_deref().map_or("(no rev)", |r| &r[..12.min(r.len())]), n.nar_hash);
        println!("  path    {}", n.path);
        println!("  url     {}", n.url.as_deref().unwrap_or("(none)"));
    }
    if let Some(r) = &new.recipes {
        println!("  recipes {}  {}", r.rev.as_deref().map_or("(no rev)", |x| &x[..12.min(x.len())]), r.nar_hash);
        println!("  path    {}", r.path);
        println!("  url     {}", r.url.as_deref().unwrap_or("(none)"));
    }
    new.write(&file)
}

fn harvest(config: Option<PathBuf>, opts: nix::NixOpts, top: usize, json_out: bool) -> Result<()> {
    let t = Instant::now();
    let h = nix::harvest(&opts)?;
    let keys = h["keys"].as_object().cloned().unwrap_or_default();
    let count = |k: &str| keys.get(k).and_then(|v| v["packages"].as_u64()).unwrap_or(0);
    let arg_count = |a: &str| keys.values().filter_map(|v| v["args"][a].as_u64()).sum::<u64>();

    // Declared flags of a config: { flag: { auto: n, explicit: { arg: n } } }
    let mut coverage = Map::new();
    if let Some(cfg) = config {
        let (root, entry) = split_config(&cfg)?;
        let recipes = pin_recipes(&root, None, true)?;
        let eval_args = lua::EvalArgs { recipes, ..Default::default() };
        // Force useFlags on to see every candidate bool flag.
        let ev = lua::evaluate_with(lua::Source::Dir(root), &entry, lua::Limits::default(), &eval_args)?;
        let Some(uf) = ev.spec.get("useFlags").and_then(|u| u.as_object()) else {
            bail!("{}: set `useFlags = true` to map flags to nixpkgs", cfg.display());
        };
        for (flag, v) in uf {
            // Upper bound: a package spelling the same feature two ways counts twice.
            let alias_keys: Vec<&str> = v["keys"].as_array().into_iter().flatten().filter_map(|k| k.as_str()).collect();
            let via_aliases: u64 = alias_keys.iter().map(|k| count(k)).sum();
            let explicit: Map<String, Json> = v["args"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str())
                .map(|a| (a.to_string(), json!(arg_count(a))))
                .collect();
            coverage.insert(
                flag.clone(),
                json!({ "auto": count(&flag.to_lowercase()), "aliases": via_aliases, "aliasKeys": alias_keys, "explicit": explicit }),
            );
        }
    }

    let mut ranked: Vec<(&String, u64)> = keys.iter().map(|(k, v)| (k, v["packages"].as_u64().unwrap_or(0))).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));

    if json_out {
        println!("{}", json!({ "packages": h["packages"], "withSwitches": h["withSwitches"], "keys": keys, "coverage": coverage }));
        return Ok(());
    }
    println!(
        "{} packages scanned, {} with feature switches, {} distinct flag keys ({:.1?})",
        h["packages"], h["withSwitches"], keys.len(), t.elapsed()
    );
    println!("most common flag keys (packages: argument spellings)");
    for (k, n) in ranked.iter().take(top) {
        let mut spellings: Vec<(&String, u64)> =
            keys[*k]["args"].as_object().map(|o| o.iter().map(|(a, c)| (a, c.as_u64().unwrap_or(0))).collect()).unwrap_or_default();
        spellings.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let sp: Vec<String> = spellings.iter().take(4).map(|(a, c)| format!("{a}×{c}")).collect();
        println!("  {k:<16} {n:>4}  {}", sp.join(" "));
    }
    if !coverage.is_empty() {
        println!("config flags -> nixpkgs packages they would drive");
        for (flag, c) in &coverage {
            let ex: Vec<String> = c["explicit"].as_object().unwrap().iter().map(|(a, n)| format!("{a}×{n}")).collect();
            let ex = if ex.is_empty() { String::new() } else { format!("  + explicit {}", ex.join(" ")) };
            let al = match c["aliases"].as_u64() {
                Some(n) if n > 0 => {
                    let keys: Vec<&str> = c["aliasKeys"].as_array().unwrap().iter().filter_map(|k| k.as_str()).collect();
                    format!("  + aliases {n} ({})", keys.join(" "))
                }
                _ => String::new(),
            };
            println!("  {flag:<16} {:>4}{al}{ex}", c["auto"]);
        }
    }
    Ok(())
}

#[derive(Clone)]
struct BuildOpts {
    out_link: Option<PathBuf>,
    cutoff: Cutoff,
    dry_run: bool,
    keep_going: bool,
    smoke: bool,
    report: Option<PathBuf>,
    executor: Executor,
    jobs: usize,
    trust_abi_tools: exec::TrustTools,
    generations: GenArgs,
    /// build only the image's system (one generation), for `enewald switch`
    system_only: bool,
    /// sign and copy what was built to the lock's cache
    publish: bool,
    check: cache::CheckPolicy,
}

/// Image generations (`--profile`), for `build` and `run`.
#[derive(clap::Args, Clone, Default)]
struct GenArgs {
    /// Keep the image's generations in this profile: every build adds the
    /// config's system as a new generation (if it changed) and makes it the
    /// default; the image carries all of them (choose at the loader menu).
    #[arg(long)]
    profile: Option<String>,
    /// Make the generation before the current default the default (no new one).
    #[arg(long, requires = "profile", conflicts_with = "generation")]
    rollback: bool,
    /// Make generation N the default (no new one).
    #[arg(long, requires = "profile")]
    generation: Option<u32>,
}

impl GenArgs {
    fn action(&self) -> profile::Action {
        match (self.rollback, self.generation) {
            (true, _) => profile::Action::Rollback,
            (_, Some(n)) => profile::Action::Select(n),
            _ => profile::Action::Switch,
        }
    }
}

fn abi_check(old: &[PathBuf], new: &[PathBuf]) -> Result<abi::AbiDiff> {
    let (a, b) = rayon::join(|| abi::fingerprint(old), || abi::fingerprint(new));
    Ok(abi::diff(&a?, &b?))
}

fn print_diff(indent: &str, d: &abi::AbiDiff) {
    let verdict = if d.compatible() { "compatible" } else { "BREAKING" };
    println!("{indent}abi: {verdict}");
    for b in &d.breaking {
        println!("{indent}  ✗ {b}");
    }
    for a in &d.additive {
        println!("{indent}  + {a}");
    }
    for i in &d.ignored {
        println!("{indent}  ~ {i} (ignored)");
    }
}

/// Same-length store names rewrite in place; otherwise the graft goes through
/// an alias (bridge.nix `aliasFor`).
fn same_name_lengths(r: &nix::Replacement) -> bool {
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).len();
    r.old.outputs.iter().all(|(o, p)| r.new.outputs.get(o).is_none_or(|q| base(p) == base(q)))
}

/// Build the image, then exec its runner with the host's QEMU on PATH.
/// `enewald switch`: build the image's system, copy what the target lacks,
/// and activate it there (see enewald-activate in image/freebsd-iso.nix).
/// `enewald switch` for a builder VM (image/linux-builder.nix): the new system
/// becomes a generation of the builder's profile (named after it), so the
/// next launch boots it; without `--boot`, the running VM switches to it too
/// (`nix copy`, then `switch-to-configuration switch`; its disk keeps the store).
fn switch_builder(common: Common, mut build: BuildOpts, sys: &str, host: &str, port: Option<u16>, identity: Option<PathBuf>, boot: bool) -> Result<()> {
    let human = !common.json;
    let info: serde_json::Value = serde_json::from_slice(&std::fs::read(Path::new(sys).join("builder.json"))?)?;
    let name = info["name"].as_str().context("builder.json: no name")?.to_string();
    build.system_only = false;
    build.generations.profile = Some(name.clone());
    let image = system(common, false, Some(build))?.context("the config has no `image`")?;
    let toplevel = std::fs::read_link(Path::new(sys).join("toplevel"))?.display().to_string();
    let mut opts: Vec<String> = Vec::new();
    if let Some(p) = port {
        opts.extend(["-p".into(), p.to_string()]);
    }
    if let Some(i) = &identity {
        opts.extend(["-i".into(), i.display().to_string()]);
    }
    opts.extend(["-o".into(), "BatchMode=yes".into()]);
    if let Ok(extra) = std::env::var("ENEWALD_SSH_OPTS") {
        opts.extend(extra.split_whitespace().map(str::to_string));
    }
    if human {
        println!("switch {host} (builder {name}): {toplevel}");
    }
    let out = lock::nix("nix")
        .args(["--extra-experimental-features", "nix-command", "copy", "--no-check-sigs", "--substitute-on-destination", "--to"])
        .arg(format!("ssh-ng://{host}"))
        .arg(&toplevel)
        .env("NIX_SSHOPTS", opts.join(" "))
        .status()
        .context("running nix copy")?;
    if !out.success() {
        bail!("copying {toplevel} to {host} failed");
    }
    // The launcher boots the generation's own kernel and system, so `--boot`
    // needs nothing in the VM but the store paths (rooted by the profile).
    let mut remote = format!("sudo nix-env -p /nix/var/nix/profiles/system --set {toplevel}");
    if !boot {
        remote += &format!(" && sudo {toplevel}/bin/switch-to-configuration switch");
    }
    let st = std::process::Command::new("ssh").args(&opts).arg(host).arg(&remote).status().context("ssh")?;
    if !st.success() {
        bail!("activating on {host} failed");
    }
    if human {
        let how = if boot { "boots at the next launch" } else { "is running; the next launch boots it too" };
        println!("{name}: {} {how} (launcher {})", store::basename(sys), image.out_path);
    }
    Ok(())
}

/// What `enewald switch` builds: only the image's system (one generation).
fn switch_build_opts() -> BuildOpts {
    BuildOpts {
        out_link: None,
        cutoff: Cutoff::Abi,
        dry_run: false,
        keep_going: false,
        smoke: false,
        report: None,
        executor: Executor::Auto,
        jobs: 4,
        trust_abi_tools: exec::TrustTools::Known,
        generations: GenArgs::default(),
        system_only: true, publish: false, check: cache::CheckPolicy::None,
    }
}

/// `enewald switch <config>` with no `--host`: switch the machine enewald runs
/// on (an installed enewaldOS with the native store). Build (substitute) the
/// system, record its closure for enewald-gc, then run its enewald-activate.
/// With `root`, the same for the installed root mounted there (the store
/// under it, the system its boot default): what enewald-install does with a
/// config.
fn switch_local(mut common: Common, boot: bool, root: Option<PathBuf>) -> Result<()> {
    if let Some(r) = &root {
        if common.config.is_none() {
            bail!("enewald switch --root needs the config to install");
        }
        let r = std::fs::canonicalize(r).with_context(|| format!("--root {}", r.display()))?;
        if !r.join("enewald-installed").exists() {
            bail!("{}: not an installed enewaldOS root (no enewald-installed; enewald-install makes the layout)", r.display());
        }
        // Everything below uses the store under it, the evaluator too (a
        // subprocess). Nothing else runs yet that reads the environment.
        unsafe { std::env::set_var("ENEWALD_STORE_ROOT", &r) };
    }
    let store = native::active().context("enewald switch without --host needs the native store (an enewaldOS machine)")?;
    if root.is_none() && !Path::new("/enewald-installed").exists() {
        bail!("enewald switch without --host: this is not an installed enewaldOS (no /enewald-installed)");
    }
    // It writes the store and activates the system; the checkout of the
    // machine's config is root's too (git refuses another user's repo).
    if unsafe { libc::geteuid() } != 0 {
        bail!("enewald switch changes this machine: run it as root (`doas enewald switch ...`; image.switch_users may, without a password)");
    }
    if common.config.is_none() {
        own_config_args(&mut common)?;
    }
    let json = common.json;
    let built = system_with_policy(common, false, Some(switch_build_opts()), Some(&store.root))?.context("the config has no `image`")?;
    let sys = built.out_path;
    let sys_real = store.real(&sys);
    // Keep live activation scoped to the running kernel's target.
    if root.is_none()
        && let Ok(mbytes) = std::fs::read(sys_real.join("manifest.json"))
        && let Ok(m) = serde_json::from_slice::<Json>(&mbytes)
        && let Some(target_os) = m["os"].as_str()
    {
        let running_os = std::env::consts::OS;
        if target_os != running_os {
            bail!(
                "cannot live-activate a {target_os} system on a running {running_os} kernel; stage it onto its own root (`enewald switch --root <dir> ...` or via the installer) and select it with `enewald boot next {target_os}`"
            );
        }
    }
    purity::check_activation(&store.root, &sys, built.purity.as_ref())?;
    let closure = native::cache::topo(&store, &store.closure([sys.as_str()])?.into_iter().collect::<Vec<_>>())?;
    record_system_closure(&store, &sys, &closure)?;
    activate_system(&store, &sys, boot, root.is_some())?;
    if json {
        println!("{}", json!({ "system": sys, "closure": closure.len(), "boot": boot || root.is_some() }));
    }
    Ok(())
}

fn record_system_closure(store: &native::Store, sys: &str, closure: &[String]) -> Result<()> {
    let dir = store.root.join("nix/var/enewald/closures");
    std::fs::create_dir_all(&dir)?;
    let f = dir.join(store::basename(sys));
    let tmp = f.with_extension(format!("{}.new", std::process::id()));
    std::fs::write(&tmp, closure.join("\n") + "\n")?;
    std::fs::rename(tmp, &f)?;
    Ok(())
}

fn activate_system(store: &native::Store, sys: &str, boot: bool, mounted_root: bool) -> Result<()> {
    if boot::activate_enrolled(&store.root, sys)? {
        return Ok(());
    }
    let act = store.real(sys).join("bin/enewald-activate");
    if !act.exists() {
        bail!("{sys} is not an enewaldOS system (no bin/enewald-activate)");
    }
    let mut c = std::process::Command::new(&act);
    if mounted_root {
        // it chroots into the root and runs itself there with --boot
        c.arg("--root").arg(&store.root);
    } else if boot {
        c.arg("--boot");
    }
    let st = c.status().with_context(|| format!("running {}", act.display()))?;
    if !st.success() {
        bail!("{} failed", act.display());
    }
    Ok(())
}

/// `enewald install`: answers (a file, or the questions) -> config ->
/// checked -> confirmed -> enewald-install.
struct InstallOpts {
    answers: Option<PathBuf>,
    template: PathBuf,
    out: Option<PathBuf>,
    disk: Option<String>,
    yes: bool,
    dry_run: bool,
    save: Option<PathBuf>,
    json: bool,
    plain: bool,
}

fn installer_power_action(reboot: bool) -> Result<()> {
    let mut command = std::process::Command::new("shutdown");
    let mode = if reboot { "-r" } else { "-p" };
    let mut status = command.args([mode, "now"]).status();
    // The enewaldOS installer ships these commands in place of shutdown.
    if cfg!(target_os = "freebsd")
        && status.as_ref().is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
    {
        command = std::process::Command::new(if reboot { "/sbin/reboot" } else { "/sbin/poweroff" });
        status = command.status();
    }
    let program = command.get_program().to_string_lossy();
    let status = status.with_context(|| format!("running {program}"))?;
    if !status.success() {
        bail!("{program} failed with {status}");
    }
    Ok(())
}

fn install_cmd(o: InstallOpts) -> Result<()> {
    // The full-screen installer: asking, the config, the confirmation and
    // the install's progress in one. The line-by-line one for scripts,
    // dumb terminals and the options only it has.
    let dumb = std::env::var("TERM").map(|t| t.is_empty() || t == "dumb").unwrap_or(true);
    if o.answers.is_none() && !o.plain && !o.json && !o.dry_run && !o.yes && o.disk.is_none() && install_prompt::stdin_tty() && !dumb {
        let modules = install::template_modules(&o.template)?;
        let out = o.out.unwrap_or_else(|| std::env::temp_dir().join(format!("enewald-install-{}", std::process::id())));
        let mut real = install_tui::Real::new(o.template, out.clone(), o.save);
        let (exit, ok) = install_tui::run(&install_prompt::probe(), &modules, &mut real)?;
        match exit {
            install_tui::Exit::Quit => println!("Not installed. Run `enewald install --plain` for one question per line."),
            install_tui::Exit::Reboot => installer_power_action(true)?,
            install_tui::Exit::Poweroff => installer_power_action(false)?,
            install_tui::Exit::Shell => {}
        }
        return match ok {
            Some(false) => bail!("enewald-install failed: the log is in /tmp/enewald-install.log (the config is in {})", out.display()),
            Some(true) => {
                println!("Installed. The config is in {}; the log in /tmp/enewald-install.log.", out.display());
                Ok(())
            }
            None => Ok(()),
        };
    }
    let stdin = std::io::stdin();
    let mut prompter = install_prompt::Prompter::new(stdin.lock(), std::io::stdout(), install_prompt::stdin_tty());
    let asked = o.answers.is_none();
    let j: Json = match &o.answers {
        Some(f) => serde_json::from_slice(&std::fs::read(f).with_context(|| format!("reading {}", f.display()))?)
            .with_context(|| format!("{}: not JSON", f.display()))?,
        None => {
            if o.json {
                bail!("--json needs --answers (the questions are for people)");
            }
            let modules = install::template_modules(&o.template)?;
            install_prompt::ask(&mut prompter, &install_prompt::probe(), &modules)?
        }
    };
    let mut a = install::Answers::from_json(&j).with_context(|| o.answers.as_ref().map(|f| format!("in {}", f.display())).unwrap_or_default())?;
    if o.disk.is_some() {
        a.disk = o.disk;
    }
    if let Some(f) = &o.save {
        install_prompt::save(f, &a)?;
    }
    let out = o.out.unwrap_or_else(|| std::env::temp_dir().join(format!("enewald-install-{}", std::process::id())));
    let image = install::prepare(&a, &o.template, &out)?;
    if o.json {
        println!("{}", json!({ "config": out, "summary": install::summary(&a), "image": image }));
    } else {
        if asked {
            println!("\nThe config ({}):\n", out.join("config.lua").display());
            print!("{}", std::fs::read_to_string(out.join("config.lua"))?);
            println!();
        } else {
            println!("config: {}", out.join("config.lua").display());
        }
        for (k, v) in install::summary(&a) {
            println!("  {k:<9} {v}");
        }
    }
    let Some(d) = a.disk.clone().filter(|_| !o.dry_run) else {
        if !o.json {
            println!("not installing ({}); to install: enewald-install <disk> {}", if o.dry_run { "--dry-run" } else { "no disk chosen" }, out.display());
        }
        return Ok(());
    };
    if !o.json {
        // installing substitutes what the installer lacks: say now if a
        // cache can't be reached, before the disk is erased
        for (u, r) in install::check_caches(&install::cache_urls(&a, &image)) {
            match r {
                Ok(()) => println!("  cache     {u}  answers"),
                Err(e) => println!("  cache     {u}  UNREACHABLE: {e}"),
            }
        }
    }
    if asked && install::can_plan() {
        println!("Working out what the install downloads and builds...");
        let scratch = std::env::temp_dir().join(format!("enewald-plan-{}", std::process::id()));
        match install::plan(&out, &scratch) {
            Ok(p) => {
                println!("  install   {}", p.describe());
                if let Some(r) = p.refusal {
                    bail!("not installing: {r}. (The config stays in {}.)", out.display());
                }
            }
            Err(e) => println!("  install   unknown ({e:#})"),
        }
    }
    let mut yes = o.yes;
    if !yes && asked {
        if !install_prompt::confirm(&mut prompter, &d)? {
            println!("Not installed. The config stays in {}.", out.display());
            return Ok(());
        }
        yes = true;
    }
    let st = install::install_command(&a, &d, &out, yes, false).status().context("running enewald-install (is this the installer?)")?;
    if !st.success() {
        bail!("enewald-install {d} {} failed", out.display());
    }
    Ok(())
}

/// The machine's own config (image.config): the entry in its checkout
/// (/etc/enewald/config, kept by enewald-config-sync), with the --set values
/// it was built with under the ones given now. Every file in the checkout
/// counts, so new files are added to git first (std.source lists tracked
/// files).
fn own_config_args(common: &mut Common) -> Result<()> {
    let file = Path::new("/etc/enewald/config.json");
    let c: Json = serde_json::from_slice(&std::fs::read(file).map_err(|e| {
        anyhow::anyhow!("no config given, and this system has none of its own ({}: {e}; set image.config = std.source(\".\"))", file.display())
    })?)
    .with_context(|| format!("reading {}", file.display()))?;
    let dir = Path::new("/etc/enewald/config");
    let entry = c["entry"].as_str().with_context(|| format!("{}: no entry", file.display()))?;
    if !dir.join(entry).exists() {
        bail!("{}: no {entry} (the checkout is made at boot and by enewald-activate)", dir.display());
    }
    let st = std::process::Command::new("git").arg("-C").arg(dir).args(["add", "-A"]).status().context("running git")?;
    if !st.success() {
        bail!("git add -A in {} failed", dir.display());
    }
    let mut set: Vec<(String, Json)> = c["set"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect();
    set.append(&mut common.set);
    common.set = set;
    if common.target.is_none() {
        common.target = c["target"].as_str().map(str::to_string);
    }
    if common.system.is_none() {
        common.system = c["system"].as_str().map(str::to_string);
    }
    common.config = Some(dir.join(entry));
    if !common.json {
        println!("config: {} (this machine's own)", dir.join(entry).display());
    }
    Ok(())
}

fn switch(common: Common, host: &str, port: Option<u16>, identity: Option<PathBuf>, boot: bool) -> Result<()> {
    use std::process::{Command, Stdio};
    let human = !common.json;
    let build = switch_build_opts();
    let json = common.json;
    let built = system(common.clone(), false, Some(build.clone()))?.context("the config has no `image`")?;
    let sys = built.out_path;
    if Path::new(&sys).join("builder.json").exists() {
        return switch_builder(common, build, &sys, host, port, identity, boot);
    }
    let target_os = std::fs::read(native::real_path(&sys).join("manifest.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Json>(&b).ok())
        .and_then(|m| m["os"].as_str().map(str::to_string));
    // ssh: -p/-i, BatchMode, plus ENEWALD_SSH_OPTS (e.g. host key options)
    let ssh = |remote_cmd: &str| -> Command {
        let mut c = Command::new("ssh");
        if let Some(p) = port {
            c.args(["-p", &p.to_string()]);
        }
        if let Some(i) = &identity {
            c.arg("-i").arg(i);
        }
        c.args(["-o", "BatchMode=yes"]);
        if let Ok(extra) = std::env::var("ENEWALD_SSH_OPTS") {
            c.args(extra.split_whitespace());
        }
        c.arg(host).arg(remote_cmd);
        c
    };
    if let Some(target_os) = &target_os {
        let u = ssh("uname -s").output().context("ssh (uname -s)")?;
        if u.status.success() {
            let remote_os = String::from_utf8_lossy(&u.stdout).trim().to_ascii_lowercase();
            if !remote_os.is_empty() && remote_os != *target_os {
                bail!(
                    "cannot live-activate a {target_os} system on {host} (running {remote_os}); stage it on its own {target_os} root and select it with `enewald boot next {target_os}`"
                );
            }
        }
    }
    let closure: Vec<String> = if let Some(store) = native::active() {
        native::cache::topo(&store, &store.closure([sys.as_str()])?.into_iter().collect::<Vec<_>>())?
    } else {
        let closure = crate::lock::nix("nix-store").args(["-qR", &sys]).output().context("nix-store -qR")?;
        if !closure.status.success() {
            bail!("nix-store -qR {sys}: {}", String::from_utf8_lossy(&closure.stderr));
        }
        String::from_utf8_lossy(&closure.stdout).lines().map(str::to_string).collect()
    };
    // The target side is /bin/enewald-receive (the running system's): as root
    // directly, as any other user through doas (image.switch_users).
    let user = host.rsplit_once('@').map(|(u, _)| u.to_string()).unwrap_or_else(|| std::env::var("USER").unwrap_or_default());
    let receive = if user == "root" { "/bin/enewald-receive".to_string() } else { "doas /bin/enewald-receive".to_string() };
    if let Some(evidence) = &built.purity {
        let store = native::active().context("missing native store for strict SSH switch")?;
        let activate = format!("{receive} activate-strict {sys}{}", if boot { " --boot" } else { "" });
        let mut child = ssh(&activate).stdin(Stdio::piped()).spawn().context("starting strict SSH switch")?;
        let sent = purity::send(&store, evidence, child.stdin.take().expect("piped"));
        let status = child.wait()?;
        sent?;
        if !status.success() { bail!("strict activation on {host} failed"); }
        if json { println!("{}", json!({ "host": host, "system": sys, "boot": boot })); }
        return Ok(());
    }
    let have = ssh("ls /nix/store").output().context("ssh")?;
    if !have.status.success() {
        bail!("ssh {host}: {}", String::from_utf8_lossy(&have.stderr).trim());
    }
    let have: std::collections::BTreeSet<String> = String::from_utf8_lossy(&have.stdout).lines().map(str::to_string).collect();
    let missing: Vec<&String> = closure.iter().filter(|p| !have.contains(store::basename(p))).collect();
    if human {
        println!("switch {host}: {sys}\n  {} of {} store paths to copy", missing.len(), closure.len());
    }
    if !missing.is_empty() {
        // tar from the host's store (bsdtar or GNU tar), owned by root on the target
        let ver = Command::new("tar").arg("--version").output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
        let owner: &[&str] = if ver.contains("bsdtar") { &["--uid", "0", "--gid", "0"] } else { &["--owner=0", "--group=0", "--numeric-owner"] };
        let mut tar = Command::new("tar")
            .args(["-cf", "-"])
            .args(owner)
            .arg("-C")
            .arg(native::active().map(|s| s.root).unwrap_or_else(|| PathBuf::from("/")))
            .args(missing.iter().map(|p| p.trim_start_matches('/')))
            .stdout(Stdio::piped())
            .spawn()
            .context("running tar")?;
        let st = ssh(&format!("{receive} store")).stdin(tar.stdout.take().expect("piped")).status().context("ssh (copy)")?;
        let tst = tar.wait()?;
        if !st.success() || !tst.success() {
            bail!("copying store paths to {host} failed");
        }
    }
    // the store records, for enewald on the target (its native store sees a
    // path as valid only with a record): `<hash>.json<TAB><record>` lines
    let info = cache::path_info(&closure)?;
    let mut recs = String::new();
    for p in &closure {
        let i = info.get(p).with_context(|| format!("no path info for {p}"))?;
        let h = i["narHash"].as_str().unwrap_or_default();
        let nar_hash = match h.strip_prefix("sha256-") {
            Some(b64) => {
                let d: [u8; 32] = lock::base64_decode(b64)?.try_into().map_err(|_| anyhow::anyhow!("{p}: bad narHash {h}"))?;
                format!("sha256:{}", native::sha256_nix32(&d))
            }
            None => h.to_string(),
        };
        let rec = json!({
            "path": p, "narHash": nar_hash, "narSize": i["narSize"], "references": i["references"],
            "ca": i["ca"], "deriver": Json::Null, "sigs": i["signatures"].as_array().cloned().unwrap_or_default(),
        });
        recs += &format!("{}.json\t{rec}\n", &store::basename(p)[..32]);
    }
    let mut c = ssh(&format!("{receive} register")).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn().context("ssh (register)")?;
    {
        use std::io::Write;
        c.stdin.take().expect("piped").write_all(recs.as_bytes())?;
    }
    let reg = c.wait_with_output()?;
    if !reg.status.success() {
        eprintln!("warning: {host} did not take the store records (an older system?): {}", String::from_utf8_lossy(&reg.stderr).trim());
    }
    // the closure list, for enewald-gc on the target
    let mut c = ssh(&format!("{receive} closure {sys}")).stdin(Stdio::piped()).spawn().context("ssh (closure)")?;
    {
        use std::io::Write;
        let mut w = c.stdin.take().expect("piped");
        w.write_all((closure.join("\n") + "\n").as_bytes())?;
    }
    if !c.wait()?.success() {
        bail!("recording the closure of {sys} on {host} failed");
    }
    let activate = format!("{receive} activate {sys}{}", if boot { " --boot" } else { "" });
    let st = ssh(&activate).status().context("ssh (activate)")?;
    if !st.success() {
        bail!("{activate} failed on {host}");
    }
    if json {
        println!("{}", json!({ "host": host, "system": sys, "copied": missing.len(), "closure": closure.len(), "boot": boot }));
    }
    Ok(())
}

fn list_generations(name: &str, json: bool) -> Result<()> {
    let p = profile::Profile::load(name)?;
    if json {
        let gens: Vec<Json> = p.generations.iter().map(|g| json!({ "n": g.n, "system": g.system, "time": g.time })).collect();
        println!("{}", json!({ "profile": p.dir, "default": p.default, "generations": gens }));
        return Ok(());
    }
    if p.generations.is_empty() {
        println!("profile {}: no generations", p.dir.display());
        return Ok(());
    }
    println!("profile {}", p.dir.display());
    for g in &p.generations {
        let mark = if p.default == Some(g.n) { "  (default)" } else { "" };
        println!("  {:>3}  {}{mark}", g.n, g.system);
    }
    Ok(())
}

fn run_image(common: Common, generations: GenArgs, qemu_args: Vec<String>) -> Result<()> {
    let json = common.json;
    let build = BuildOpts {
        out_link: None,
        cutoff: Cutoff::Abi,
        dry_run: false,
        keep_going: false,
        smoke: false,
        report: None,
        executor: Executor::Auto,
        jobs: 4,
        trust_abi_tools: exec::TrustTools::Known,
        generations,
        system_only: false, publish: false, check: cache::CheckPolicy::None,
    };
    let Some(image) = system(common, false, Some(build))? else { bail!("the config has no `image`") };
    if !json {
        println!("booting {} (quit: Ctrl-A X)", image.out_path);
    }
    use std::os::unix::process::CommandExt;
    let mut command = std::process::Command::new(Path::new(&image.out_path).join("bin/run-enewald-vm"));
    if !image.native {
        let np = lock::pinned().context("no pinned nixpkgs")?;
        let qemu = nix::build_attr(np, "qemu").context("building qemu for this machine")?;
        let path = format!("{qemu}/bin:{}", std::env::var("PATH").unwrap_or_default());
        command.env("PATH", path);
    }
    let err = command.args(qemu_args).exec();
    Err(err).context("starting run-enewald-vm")
}

struct SystemImage {
    out_path: String,
    native: bool,
    purity: Option<Json>,
}

fn check_native_repositories(spec: &Json, common: &Common) -> Result<()> {
    if common.nixpkgs.is_some() || spec["nixpkgs"].as_object().is_some_and(|p| !p.is_empty())
        || spec.get("replace").is_some() || spec.get("useFlags").is_some() || spec.get("baseDeep").is_some()
    {
        bail!("nixpkgs options and replacements require the nixpkgs repository");
    }
    Ok(())
}

type NativeProgram<'a> = (&'a String, Option<&'a str>, native::vm::Package);

fn realise_native_programs<'a>(
    store: &native::Store,
    sub: &native::substitute::Substituter,
    programs: &[NativeProgram<'a>],
    opts: &BuildOpts,
) -> Result<(native::realise::Plan, std::collections::BTreeSet<&'a str>)> {
    let mut roots = BTreeMap::new();
    let mut local = std::collections::BTreeSet::new();
    let mut substituted = std::collections::BTreeSet::new();
    for (name, policy, p) in programs {
        p.register(store)?;
        if *policy == Some("binary") && !store.is_valid(&p.out_path) {
            sub.substitute(store, &p.out_path).with_context(|| format!("packages.{name}: binary-only package"))?;
            substituted.insert(name.as_str());
        }
        if *policy == Some("source") {
            local.insert(p.drv_path.clone());
        }
        roots.insert(p.drv_path.clone(), Default::default());
    }
    let plan = native::realise::realise_local(
        store, &roots, sub, &native::build::BuildOpts::from_env(), opts.jobs, opts.keep_going, &local
    )?;
    Ok((plan, substituted))
}

fn native_program_status(name: &str, pkg: &native::vm::Package, plan: &native::realise::Plan, substituted: &std::collections::BTreeSet<&str>) -> &'static str {
    if plan.build.contains(&pkg.drv_path) {
        "built"
    } else if plan.fetch.contains(&pkg.out_path) || substituted.contains(name) {
        "substituted"
    } else {
        "local"
    }
}

fn native_freebsd_packages(root: &Path, ev: &lua::Evaluation, common: &Common, build: Option<&BuildOpts>) -> Result<()> {
    let spec = &ev.spec;
    check_native_repositories(spec, common)?;
    if let Some(b) = build
        && (b.system_only || b.generations.profile.is_some() || b.smoke || b.executor == Executor::Nix
            || b.report.is_some())
    {
        bail!("the native FreeBSD backend supports package builds and cache publishing");
    }
    let file = lock::find(root).context("native FreeBSD packages require enewald.lock")?;
    let lock = lock::Lock::read(&file)?;
    if let Some(cache) = &lock.cache {
        lock::set_cache(cache.clone());
    }
    let bootstrap_patches = spec["freebsdBootstrap"]["path"]
        .as_str()
        .map(|p| PathBuf::from(p).join("patches"));
    let packages = spec["packages"].as_object().context("missing packages")?;
    let packages = packages.iter().map(|(name, reference)| {
        let p = native::freebsd::lower(reference, &format!("packages.{name}"), &lock, bootstrap_patches.as_deref())?;
        Ok((name, reference["realise"].as_str(), p))
    }).collect::<Result<Vec<_>>>()?;
    let mut report = Map::new();
    let mut plan = None;
    let mut published = Json::Null;
    if let Some(b) = build.filter(|b| !b.dry_run) {
        let store = native::active().context("set ENEWALD_STORE_ROOT to a writable native store directory")?;
        let sub = native::substitute::Substituter::from_lock();
        let built = realise_native_programs(&store, &sub, &packages, b)?;
        for (i, (_, _, p)) in packages.iter().enumerate() {
            if let Some(link) = &b.out_link {
                let link = if i == 0 { link.clone() } else { PathBuf::from(format!("{}-{}", link.display(), i + 1)) };
                store.add_root(&link, &p.out_path)?;
            }
        }
        if b.publish {
            let cache = lock.cache.as_ref().context("publishing native FreeBSD packages requires a cache in enewald.lock")?;
            let signer = cache::signer(cache)?;
            cache::prepare(&cache.url)?;
            let opts = cache::PublishOpts { check: b.check, root: "native-freebsd@aarch64-freebsd" };
            let mut seen = std::collections::BTreeSet::new();
            let mut paths = Vec::new();
            for (_, _, p) in &packages {
                for path in p.output_closure() {
                    if seen.insert(path.clone()) {
                        paths.push(path);
                    }
                }
            }
            let record = cache::publish(&paths, &cache.url, &signer, &opts)?;
            if !common.json {
                println!("{}", published_line(cache, &record));
            }
            published = published_json(cache, &record);
        }
        plan = Some(built);
    }
    for (name, _, p) in packages {
        let status = plan.as_ref().map_or("planned", |(plan, substituted)| native_program_status(name, &p, plan, substituted));
        if !common.json {
            println!("{name} ({status})  {}", p.out_path);
        }
        report.insert(name.clone(), json!({"outPath": p.out_path, "drvPath": p.drv_path, "status": status}));
    }
    if common.json {
        println!("{}", json!({"repositories": spec["repositories"], "platform": spec["platform"], "packages": report, "published": published}));
    }
    Ok(())
}

fn native_initramfs(root: &Path, ev: &lua::Evaluation, common: &Common, build: Option<&BuildOpts>) -> Result<Option<SystemImage>> {
    let spec = &ev.spec;
    if spec["image"]["type"] != "initramfs" || spec["platform"]["target"] != "aarch64-linux" {
        bail!("the enewald-only backend supports aarch64-linux initramfs images and standalone aarch64-freebsd packages");
    }
    check_native_repositories(spec, common)?;
    if let Some(b) = build
        && (b.system_only || b.generations.profile.is_some() || b.smoke || b.report.is_some() || b.executor == Executor::Nix)
    {
        bail!("the native initramfs supports building and booting a standalone image");
    }
    let file = lock::find(root).context("the native initramfs requires enewald.lock")?;
    let lock = lock::Lock::read(&file)?;
    if let Some(c) = &lock.cache {
        lock::set_cache(c.clone());
    }
    let packages = spec["packages"].as_object().context("the initramfs requires packages.busybox")?;
    let kernel = native::initramfs::Input::from_ref(&spec["image"]["kernel"]["__pkg"], "image.kernel", &lock)?;
    let busybox = native::initramfs::Input::from_ref(&packages["busybox"], "packages.busybox", &lock)?;
    let seeds = json!({ "kernel": kernel.pin.path, "busybox": busybox.pin.path });
    let mut programs: std::collections::BTreeSet<&str> = native::initramfs::APPLETS.iter().copied().chain(["busybox"]).collect();
    let sources: Vec<_> = packages.iter().filter(|(name, _)| name.as_str() != "busybox")
        .map(|(name, reference)| {
            let package = native::autotools::lower(reference, &format!("packages.{name}"), &lock, &kernel, &busybox)?;
            Ok((name, reference["realise"].as_str(), package))
        }).collect::<Result<_>>()?;
    for (_, _, package) in &sources {
        if !programs.insert(&package.program) {
            bail!("more than one initramfs package provides /bin/{}", package.program);
        }
    }
    let mut package_report: Map<String, Json> = sources.iter().map(|(name, _, p)| {
        ((*name).clone(), json!({"outPath": p.out_path, "drvPath": p.drv_path, "program": format!("/bin/{}", p.program)}))
    }).collect();
    let mut image = None;
    let mut store_path = None;
    let mut published = Json::Null;
    if let Some(b) = build.filter(|b| !b.dry_run) {
        let store = native::active().context("set ENEWALD_STORE_ROOT to a writable native store directory")?;
        let sub = native::substitute::Substituter::from_lock();
        let (plan, substituted) = realise_native_programs(&store, &sub, &sources, b)?;
        let programs: Vec<_> = sources.iter().map(|(name, _, p)| {
            let report = &mut package_report[*name];
            report["status"] = json!(native_program_status(name, p, &plan, &substituted));
            (p.program.as_str(), store.real(&p.out_path).join("bin").join(&p.program))
        }).collect();
        let path = native::initramfs::assemble(&store, &sub, &kernel, &busybox, &programs)?;
        if let Some(link) = &b.out_link {
            store.add_root(link, &path)?;
        }
        if b.publish {
            let cache = lock.cache.as_ref().context("publishing the initramfs requires a cache in enewald.lock")?;
            let signer = cache::signer(cache)?;
            cache::prepare(&cache.url)?;
            let opts = cache::PublishOpts { check: b.check, root: "native-initramfs@aarch64-linux" };
            let paths: Vec<_> = sources.iter().map(|(_, _, p)| p.out_path.clone()).chain([path.clone()]).collect();
            let record = cache::publish(&paths, &cache.url, &signer, &opts)?;
            if !common.json {
                println!("{}", published_line(cache, &record));
            }
            published = published_json(cache, &record);
        }
        image = Some(SystemImage { out_path: store.real(&path).display().to_string(), native: true, purity: None });
        store_path = Some(path);
    }
    if common.json {
        println!("{}", json!({
            "repositories": spec["repositories"], "platform": spec["platform"],
            "inputs": ev.inputs, "inputHash": ev.input_hash(), "seeds": seeds, "packages": package_report,
            "image": image.as_ref().map(|i| json!({"outPath": i.out_path, "storePath": store_path})),
            "published": published,
        }));
    } else if let Some(i) = &image {
        println!("native initramfs\n  {}\n  boot with {}/bin/run-enewald-vm", i.out_path, i.out_path);
    } else {
        println!("native aarch64-linux initramfs\n  kernel  {}\n  busybox {}", kernel.pin.path, busybox.pin.path);
    }
    if !common.json {
        for (name, package) in package_report {
            let status = package["status"].as_str().unwrap_or("planned");
            println!("  {name} ({status})  {}", package["outPath"].as_str().unwrap_or_default());
        }
    }
    Ok(image)
}

/// Evaluate (and with `build`, build) a system; returns the built image, if any.
fn system(common: Common, lua_only: bool, build: Option<BuildOpts>) -> Result<Option<SystemImage>> {
    system_with_policy(common, lua_only, build, None)
}

fn system_with_policy(common: Common, lua_only: bool, build: Option<BuildOpts>, activation_root: Option<&Path>) -> Result<Option<SystemImage>> {
    let (root, entry) = split_config(common.config()?)?;

    let t0 = Instant::now();
    let eval_args = common.eval_args(&root, common.json)?;
    let ev = lua::evaluate_with(lua::Source::Dir(root.clone()), &entry, lua::Limits::default(), &eval_args)?;
    let lua_time = t0.elapsed();
    if let Some(root) = activation_root {
        purity::check_candidate_policy(root, &ev.spec)?;
    }
    if purity::requested(&ev.spec) {
        return purity::system(&root, &entry, &common, &ev, eval_args, lua_only, build.as_ref());
    }

    if lua_only {
        if common.json {
            println!(
                "{}",
                json!({ "flags": ev.flags, "origins": ev.origins, "modules": ev.modules, "spec": ev.spec, "inputs": ev.inputs, "inputHash": ev.input_hash() })
            );
        } else {
            print_flags(&ev);
            println!("spec\n  {}", serde_json::to_string_pretty(&ev.spec)?.replace('\n', "\n  "));
            println!("lua eval    {lua_time:.1?}");
        }
        return Ok(None);
    }

    if ev.spec["repositories"] == json!(["enewald"]) {
        if ev.spec.get("image").is_none()
            && matches!(ev.spec["platform"]["target"].as_str(), Some("aarch64-freebsd" | "aarch64-unknown-freebsd"))
        {
            native_freebsd_packages(&root, &ev, &common, build.as_ref())?;
            return Ok(None);
        }
        return native_initramfs(&root, &ev, &common, build.as_ref());
    }
    if ev.spec["image"]["type"] == "initramfs" {
        bail!("image.type = \"initramfs\" requires repositories = {{ \"enewald\" }}");
    }
    let nixpkgs = pin_nixpkgs(&root, common.nixpkgs.as_deref(), common.json)?;
    let opts = nix::NixOpts { nixpkgs: Some(nixpkgs), no_cache: common.no_eval_cache };
    let mut spec = ev.spec.clone();
    let human = !common.json;
    if human {
        print_flags(&ev);
    }
    let plat = nix::platform(&spec, &opts)?;
    if build.as_ref().is_some_and(|b| !b.dry_run)
        && let Some(sys) = plat["build"].as_str()
    {
        builder::warn_if_missing(sys);
    }
    if human {
        let endian = if plat["isBigEndian"] == json!(true) { "big-endian" } else { "little-endian" };
        let kind = if plat["cross"] == json!(true) { "cross" } else { "native" };
        println!(
            "platform: {} -> {} ({kind}, {endian}, libc {})",
            plat["build"].as_str().unwrap_or("?"),
            plat["host"].as_str().unwrap_or("?"),
            plat["libc"].as_str().unwrap_or("?")
        );
    }

    // --- replacements: build old and new, compare ABI, choose graft or rebuild ---
    let mut repl_report = Map::new();
    // Old outputs being grafted over (static archives excluded: they're linked in).
    let mut graft_old: std::collections::BTreeSet<String> = Default::default();
    let mut own_exec = build.as_ref().is_some_and(|b| b.executor == Executor::Enewald);
    // Deep flags change packages deep in the graph (a cascade): auto lets the
    // executor cut it off where outputs stop changing.
    if build.as_ref().is_some_and(|b| b.executor == Executor::Auto && b.cutoff == Cutoff::Abi)
        && spec.get("replace").is_none()
        && (spec.get("useFlagsDeep") == Some(&json!(true)) || spec.get("baseDeep").is_some())
    {
        own_exec = true;
    }
    // (new, old) derivations of each replaced package, for the enewald executor
    let mut repl_pairs: Vec<(String, String)> = Vec::new();
    if spec.get("replace").is_some() {
        let t = Instant::now();
        let repls = nix::replacements(&spec, &opts)?;
        let mut modes = Map::new();
        if own_exec {
            // The executor decides per derivation while it builds: instantiate
            // the full rebuild cascade and let it cut off.
            for (name, r) in &repls {
                repl_pairs.push((r.new.drv.drv_path.clone(), r.old.drv.drv_path.clone()));
                modes.insert(name.clone(), json!("rebuild"));
                repl_report.insert(
                    name.clone(),
                    json!({ "old": r.old.drv.out_path, "new": r.new.drv.out_path, "mode": "per-derivation" }),
                );
                if human {
                    println!("replace\n  {name}: {} -> {}  [per-derivation cutoff]", r.old.drv.name, r.new.drv.out_path);
                }
            }
        } else if build.as_ref().is_some_and(|b| b.cutoff == Cutoff::Abi) {
            if human {
                println!("replace: building old and new versions for the ABI check");
            }
            nix::realise(repls.values().flat_map(|r| [r.old.drv.drv_path.as_str(), r.new.drv.drv_path.as_str()]), None)?;
        }
        if human && !own_exec {
            println!("replace");
        }
        for (name, r) in repls.iter().filter(|_| !own_exec) {
            let (mode, diff) = match &build {
                Some(b) if b.cutoff == Cutoff::Abi => {
                    let paths = |s: &nix::Side| s.outputs.values().map(PathBuf::from).collect::<Vec<_>>();
                    let d = abi_check(&paths(&r.old), &paths(&r.new))?;
                    let mode = if d.compatible() { "graft" } else { "rebuild" };
                    (mode, Some(d))
                }
                Some(_) => ("rebuild", None),
                None => ("unchecked", None),
            };
            if human {
                println!("  {name}: {} -> {}  [{mode}]", r.old.drv.name, r.new.drv.out_path);
                if let Some(d) = &diff {
                    print_diff("    ", d);
                    if mode == "graft" && !same_name_lengths(r) {
                        println!("    (store names differ in length: grafted through an alias that links to the new output)");
                    }
                }
            }
            repl_report.insert(
                name.clone(),
                json!({ "old": r.old.drv.out_path, "new": r.new.drv.out_path, "mode": mode,
                        "alias": mode == "graft" && !same_name_lengths(r),
                        "abi": diff.as_ref().map(abi::AbiDiff::to_json) }),
            );
            // `eval` doesn't build, so it can't check: show the rebuild-mode derivations.
            modes.insert(name.clone(), json!(if mode == "graft" { "graft" } else { "rebuild" }));
            if mode == "graft" {
                graft_old.extend(r.old.outputs.iter().filter(|(o, _)| *o != "static").map(|(_, p)| p.clone()));
            }
        }
        // --executor auto: a breaking replacement goes to the per-derivation
        // executor (it stops the cascade where outputs stop changing); a
        // compatible one keeps the closure graft (a handful of rewrites, even
        // for libraries the stdenv bootstrap pins, like zlib).
        let auto = build.as_ref().is_some_and(|b| b.executor == Executor::Auto && b.cutoff == Cutoff::Abi);
        if auto && !own_exec && modes.values().any(|m| m == "rebuild") {
            own_exec = true;
            graft_old.clear();
            for (name, r) in &repls {
                repl_pairs.push((r.new.drv.drv_path.clone(), r.old.drv.drv_path.clone()));
                modes.insert(name.clone(), json!("rebuild"));
                if let Some(e) = repl_report.get_mut(name) {
                    e["mode"] = json!("per-derivation");
                }
            }
            if human {
                println!("  breaking: the enewald executor rebuilds per derivation and cuts off");
            }
        }
        spec["modes"] = Json::Object(modes);
        if human {
            println!("  ({:.1?})", t.elapsed());
        }
    }

    let t1 = Instant::now();
    let mut drvs = nix::instantiate(&spec, &opts)?;
    let mut nix_time = t1.elapsed();

    // --- graft planning: from the real closure graph of the unmodified packages ---
    let mut graft_report = Json::Null;
    if !graft_old.is_empty() {
        let t = Instant::now();
        // The unmodified packages must be in the store to read their closures
        // (usually a download from the binary cache).
        nix::realise(drvs.values().map(|d| d.drv_path.as_str()), None)?;
        let roots: Vec<String> = drvs.values().map(|d| d.out_path.clone()).collect();
        let graph = graft::closure_graph(&roots)?;
        let plan = graft::plan(&graph, &roots, &graft_old);
        if human {
            println!(
                "graft plan: {} of {} store paths in the closures need rewriting ({:.1?})",
                plan.grafts.len(),
                graph.len(),
                t.elapsed()
            );
        }
        graft_report = json!({ "rewritten": plan.grafts.len(), "closure": graph.len(),
                               "paths": plan.grafts.keys().collect::<Vec<_>>() });
        spec["graftPlan"] = plan.to_json();
        let t2 = Instant::now();
        drvs = nix::instantiate(&spec, &opts)?;
        nix_time += t2.elapsed();
    }

    // The bootable image (built from every package above), if the config has one.
    // With a profile, the image carries every generation (see profile.rs).
    let mut prof = match build.as_ref().and_then(|b| b.generations.profile.as_deref()) {
        Some(name) if spec.get("image").is_some() => Some(profile::Profile::load(name)?),
        Some(_) => bail!("--profile needs a config with an `image`"),
        None => None,
    };
    let action = build.as_ref().map_or(profile::Action::Switch, |b| b.generations.action());
    if prof.is_none() && action != profile::Action::Switch {
        bail!("--rollback and --generation need --profile");
    }
    // (generation added by this build, its default)
    let mut prof_change: Option<(Option<String>, u32)> = None;
    let image = if spec.get("image").is_some() {
        let t = Instant::now();
        let set_gens = |spec: &mut Json, g: Json| {
            for (k, v) in g.as_object().into_iter().flatten() {
                spec["image"][k] = v.clone();
            }
        };
        resolve_locked_seed(&mut spec, &root)?;
        own_config(&mut spec, &entry, &common);
        let system_only = build.as_ref().is_some_and(|b| b.system_only);
        let i = match &prof {
            None if system_only => nix::image(&spec, &opts)?.1.context("the image builder reports no system")?,
            None => nix::image(&spec, &opts)?.0,
            Some(p) => {
                let target = p.target(action)?;
                set_gens(&mut spec, p.image_spec(target.is_none(), target));
                let (mut i, sys) = nix::image(&spec, &opts)?;
                let sys = sys.context("the image builder reports no system")?.out_path;
                match target {
                    Some(n) => prof_change = Some((None, n)),
                    // unchanged system: no new generation, the newest becomes the default
                    None if p.newest().is_some_and(|g| g.system == sys) => {
                        let n = p.newest().map(|g| g.n).unwrap_or(1);
                        set_gens(&mut spec, p.image_spec(false, Some(n)));
                        i = nix::image(&spec, &opts)?.0;
                        prof_change = Some((None, n));
                    }
                    None => prof_change = Some((Some(sys), p.next_n())),
                }
                i
            }
        };
        nix_time += t.elapsed();
        Some(i)
    } else {
        None
    };

    let mut plan = None;
    let mut outputs = None;
    let mut exec_report = Json::Null;
    let mut smoke = BTreeMap::new();
    let mut policy_report = Vec::new();
    if let Some(b) = &build {
        // Packages with a realisation policy (nixpkgs_bin, enewald_bin,
        // enewald_source): binary ones are refused here, before anything is
        // downloaded, if a cache lacks them; then they're substituted, and
        // source ones built here, before the rest of the build.
        let entries = policy::collect(&spec, &drvs, image.is_some())?;
        policy::check_binary(&entries)?;
        if !b.dry_run && !entries.is_empty() {
            policy_report = policy::realise(&entries)?;
            if human {
                println!("realisation policies");
                for l in &policy_report {
                    println!("  {l}");
                }
            }
        }
        if b.smoke {
            smoke = nix::smoke(&spec, &opts)?;
            if smoke.is_empty() && human {
                println!("smoke: no emulator for this target; skipping");
            }
        }
        // With an image, its closure holds every package output the system
        // uses; realising the packages' derivations too would also make their
        // other outputs (dev, man, debug) valid, which no cache may have (a
        // machine without a builder then can't switch). Only a smoke run or a
        // per-package report needs them on their own.
        let pkgs_alone = image.is_none() || b.smoke || b.report.is_some();
        let all: Vec<&str> = drvs
            .values()
            .filter(|_| pkgs_alone)
            .chain(smoke.values())
            .chain(&image)
            .map(|d| d.drv_path.as_str())
            .collect();
        let p = nix::dry_run(all.iter().copied())?;
        plan = Some(p);
        if own_exec {
            // The twins. With replacements: the same config without them, so
            // twins differ only by the replacement. Without: plain nixpkgs for
            // the same packages (no ops, flags, deep overlays or -march), so a
            // flag change is built once and its dependents cut off.
            let mut old_spec = spec.clone();
            if let Some(o) = old_spec.as_object_mut() {
                let plain = !o.contains_key("replace");
                for k in ["replace", "modes", "graftPlan"] {
                    o.remove(k);
                }
                if plain {
                    for k in ["useFlags", "useFlagsDeep", "baseDeep"] {
                        o.remove(k);
                    }
                    if let Some(p) = o.get_mut("platform").and_then(|p| p.as_object_mut()) {
                        p.remove("gcc");
                    }
                    if let Some(pk) = o.get_mut("packages").and_then(|p| p.as_object_mut()) {
                        for r in pk.values_mut() {
                            r["ops"] = json!([]);
                        }
                    }
                }
            }
            let t = Instant::now();
            let old = nix::instantiate(&old_spec, &opts)?;
            nix_time += t.elapsed();
            let mut pairs: Vec<(String, String)> =
                drvs.iter().filter_map(|(n, d)| Some((d.drv_path.clone(), old.get(n)?.drv_path.clone()))).collect();
            pairs.extend(repl_pairs.iter().cloned());
            let seeds = repl_pairs.iter().map(|(n, _)| n.clone()).collect();
            let roots: Vec<String> = all.iter().map(|s| s.to_string()).collect();
            let old_roots: Vec<String> = old.values().map(|d| d.drv_path.clone()).collect();
            let r = exec::run(
                &roots,
                &old_roots,
                &pairs,
                &seeds,
                &exec::Opts {
                    jobs: b.jobs.max(1),
                    keep_going: b.keep_going,
                    dry_run: b.dry_run,
                    cutoff: b.cutoff == Cutoff::Abi,
                    trust_abi_tools: b.trust_abi_tools,
                },
            )?;
            if human {
                print_exec_report(&r, b.dry_run);
            }
            exec_report = r.to_json();
            if r.count("failed") > 0 && !b.keep_going {
                bail!("{} derivation(s) failed to build", r.count("failed"));
            }
        }
        if !b.dry_run {
            // With an image, `-o` links the image (the packages are in its closure).
            let pkg_link = if image.is_some() { None } else { b.out_link.as_deref() };
            let pkgs_alone = image.is_none() || b.smoke || b.report.is_some();
            let pkgs: Vec<&str> =
                drvs.values().filter(|_| pkgs_alone).chain(smoke.values()).map(|d| d.drv_path.as_str()).collect();
            let mut out = if pkgs.is_empty() { Vec::new() } else { nix::realise_with(pkgs.iter().copied(), pkg_link, b.keep_going)? };
            if let Some(i) = &image {
                out.extend(nix::realise_with([i.drv_path.as_str()], b.out_link.as_deref(), false)?);
                if let (Some(p), Some((added, n))) = (prof.as_mut(), &prof_change) {
                    p.record(added.as_deref(), *n, &i.out_path)?;
                    if human {
                        let what = if added.is_some() { "new generation" } else { "default generation" };
                        println!("profile {}: {what} {n} (of {})", p.dir.display(), p.generations.len());
                    }
                }
            }
            outputs = Some(out);
        }
    }

    // Per-package status: did it build, and do its binaries run on the target?
    let mut status = Map::new();
    if outputs.is_some() {
        for (name, d) in &drvs {
            let built = native::exists(&d.out_path);
            let smoke_res = smoke
                .get(name)
                .and_then(|s| std::fs::read(&s.out_path).ok().and_then(|b| serde_json::from_slice::<Json>(&b).ok()))
                .map(|r| apply_smoke_ignore(r, name, &ev.smoke_ignore));
            status.insert(name.clone(), json!({ "built": built, "smoke": smoke_res }));
        }
        if let Some(path) = build.as_ref().and_then(|b| b.report.as_ref()) {
            let report = json!({ "platform": plat, "spec_platform": spec["platform"], "packages": status });
            std::fs::write(path, serde_json::to_string_pretty(&report)? + "\n")
                .with_context(|| format!("writing {}", path.display()))?;
        }
    }

    // --publish: what was built (and the image), into the lock's cache.
    let mut published = Json::Null;
    if outputs.is_some() && build.as_ref().is_some_and(|b| b.publish) {
        let file = lock::find(&root).context("--publish needs enewald.lock")?;
        let l = lock::Lock::read(&file)?;
        let Some(c) = &l.cache else { bail!("{}: no cache; set one up with `enewald cache-init`", file.display()) };
        let mut paths: Vec<String> = drvs.values().map(|d| d.out_path.clone()).filter(|p| Path::new(p).exists()).collect();
        paths.extend(image.iter().map(|i| i.out_path.clone()));
        let signer = cache::signer(c)?;
        cache::prepare(&c.url)?;
        // Root name: the config (relative to the lock) and the platform it was built for.
        let config = common.config()?;
        let rel = config.canonicalize().ok().and_then(|p| p.strip_prefix(file.parent()?).ok().map(Path::to_path_buf)).unwrap_or_else(|| config.to_path_buf());
        let root_name = format!("{}@{}", rel.display(), plat["host"].as_str().unwrap_or("?"));
        let check = build.as_ref().map(|b| b.check).unwrap_or(cache::CheckPolicy::Sample);
        let r = cache::publish(&paths, &c.url, &signer, &cache::PublishOpts { check, root: &root_name })?;
        if human {
            println!("{}", published_line(c, &r));
        }
        published = published_json(c, &r);
    }

    if common.json {
        let manifest = image
            .as_ref()
            .and_then(|i| std::fs::read(Path::new(&i.out_path).join("manifest.json")).ok())
            .and_then(|b| serde_json::from_slice::<Json>(&b).ok());
        let pkgs: Map<String, Json> = drvs
            .iter()
            .map(|(n, d)| (n.clone(), json!({ "name": d.name, "drvPath": d.drv_path, "outPath": d.out_path, "flags": d.flags, "upstream": d.is_upstream(),
                                            "realise": spec["packages"][n]["realise"] })))
            .collect();
        println!(
            "{}",
            json!({ "flags": ev.flags, "origins": ev.origins, "modules": ev.modules, "packages": pkgs, "replace": repl_report, "graft": graft_report,
                    "image": image.as_ref().map(|i| json!({ "drvPath": i.drv_path, "outPath": i.out_path, "manifest": manifest })),
                    "platform": plat, "status": status,
                    "inputs": ev.inputs, "inputHash": ev.input_hash(), "outputs": outputs,
                    "plan": plan.map(|p| json!({ "builds": p.builds, "fetches": p.fetches,
                                                 "download": p.download.map(|(n, b)| json!({ "paths": n, "bytes": b })),
                                                 "refusal": p.refusal })),
                    "executor": exec_report, "published": published, "policies": policy_report })
        );
        return Ok(image.map(|i| SystemImage { out_path: i.out_path, native: false, purity: None }));
    }

    println!("packages");
    let w = drvs.keys().map(|k| k.len()).max().unwrap_or(0);
    for (name, d) in &drvs {
        let mut mark = if d.is_upstream() { "  (= nixpkgs: cached)" } else { "" }.to_string();
        if let Some(p) = spec["packages"][name]["realise"].as_str() {
            mark.push_str(&format!("  [{p}]"));
        }
        println!("  {name:<w$}  {}{mark}", d.drv_path);
        if outputs.is_some() {
            println!("  {:<w$}  -> {}", "", d.out_path);
        }
        if let Some(b) = spec.get("base").and_then(|b| b.get(name)).filter(|_| spec.get("baseDeep").is_none()) {
            print_base_flags(w, b);
        }
        if let Some(f) = &d.flags {
            print_flag_report(w, f);
        }
        if let Some(st) = status.get(name) {
            let built = if st["built"] == json!(true) { "built" } else { "FAILED" };
            let runs = match &st["smoke"] {
                Json::Null => String::new(),
                s => {
                    let (ok, n) = (s["ok"].as_u64().unwrap_or(0), s["binaries"].as_u64().unwrap_or(0));
                    let failing: Vec<&str> = s["results"]
                        .as_object()
                        .map(|o| o.iter().filter(|(_, v)| **v == json!(false)).map(|(k, _)| k.as_str()).collect())
                        .unwrap_or_default();
                    let failing = if failing.is_empty() { String::new() } else { format!(" (failing: {})", failing.join(" ")) };
                    if n == 0 { ", no binaries".into() } else { format!(", runs: {ok}/{n} binaries{failing}") }
                }
            };
            println!("  {:<w$}  status: {built}{runs}", "");
        }
    }
    if let Some(i) = &image {
        println!("image\n  {}", i.drv_path);
        if outputs.is_some() {
            let iso = std::fs::read_to_string(format!("{}/iso-name", i.out_path))
                .or_else(|_| std::fs::read_to_string(format!("{}/disk-name", i.out_path)))
                .unwrap_or_default();
            println!("  -> {}/{}", i.out_path, iso.trim());
            println!("  boot it: {}/bin/run-enewald-vm   (or: enewald run <config>)", i.out_path);
        }
    }
    // baseFlags = "deep": every first-class package that got flags, system-wide
    if spec.get("baseDeep").is_some() {
        println!("first-class packages, system-wide (baseFlags = \"deep\")");
        let base = spec.get("base").and_then(|b| b.as_object()).cloned().unwrap_or_default();
        let w = base.keys().map(|k| k.len()).max().unwrap_or(0);
        for (name, b) in &base {
            if b["flags"].as_object().is_some_and(|f| !f.is_empty()) || b["unsupported"].as_object().is_some_and(|u| !u.is_empty()) {
                println!("  {name:<w$}  (nixpkgs.{})", b["attr"].as_str().unwrap_or("?"));
                print_base_flags(w, b);
            }
        }
    }
    let same = drvs.values().filter(|d| d.is_upstream()).count();
    println!("{same}/{} packages identical to nixpkgs (binary cache hits)", drvs.len());
    if let Some(p) = plan {
        match p.download {
            Some((n, b)) => println!(
                "plan: {} derivations to build, {} paths to fetch ({n} paths, {} to download)",
                p.builds,
                p.fetches,
                install::human_bytes(b)
            ),
            None => println!("plan: {} derivations to build, {} paths to fetch", p.builds, p.fetches),
        }
        if let Some(r) = &p.refusal {
            println!("plan: can't be done here: {r}");
        }
    }
    let (hits, misses) = (nix::CACHE_HITS.load(std::sync::atomic::Ordering::Relaxed), nix::CACHE_MISSES.load(std::sync::atomic::Ordering::Relaxed));
    println!("lua eval {lua_time:.1?}, nix instantiate {nix_time:.1?} (nix eval cache: {hits} hits, {misses} misses)");
    Ok(image.map(|i| SystemImage { out_path: i.out_path, native: false, purity: None }))
}

fn print_exec_report(r: &exec::Report, dry_run: bool) {
    if dry_run {
        println!("executor: {} derivations to do, {} with an upstream twin (graft candidates)", r.todo, r.twins);
        return;
    }
    println!("executor");
    for o in &r.outcomes {
        let level = o.level.map(|l| format!(" [{l:?}]").to_lowercase()).unwrap_or_default();
        println!("  {:<8} {:<40} {:>6.1}s{level}  {}", o.action, drv::store_name(&o.drv), o.seconds, o.reason);
    }
    println!(
        "  {} built, {} grafted, {} failed, {} blocked of {} to do ({:.1}s)",
        r.count("built"),
        r.count("grafted"),
        r.count("failed"),
        r.count("blocked"),
        r.todo,
        r.seconds
    );
}

/// Drop ignored binaries (known false negatives: `false`, tools without
/// --version, hardware-only tools) from a smoke result, recounting `ok`/`binaries`.
fn apply_smoke_ignore(mut r: Json, pkg: &str, ignore: &BTreeMap<String, Vec<String>>) -> Json {
    let ignored: Vec<&String> = ignore.get(pkg).into_iter().chain(ignore.get("*")).flatten().collect();
    let Some(results) = r.get_mut("results").and_then(|x| x.as_object_mut()) else { return r };
    let mut dropped = Vec::new();
    for b in ignored {
        if results.remove(b.as_str()).is_some() {
            dropped.push(json!(b));
        }
    }
    let n = results.len();
    let ok = results.values().filter(|v| **v == json!(true)).count();
    r["binaries"] = json!(n);
    r["ok"] = json!(ok);
    r["ignored"] = Json::Array(dropped);
    r
}

/// Which flags drove which nixpkgs arguments, and which switches no flag maps to.
/// A first-class package's applied and unsupported flags.
fn print_base_flags(w: usize, b: &Json) {
    let set: Vec<String> = b["flags"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| match v {
            Json::Bool(true) => format!("+{k}"),
            Json::Bool(false) => format!("-{k}"),
            v => format!("{k}={v}"),
        })
        .collect();
    if !set.is_empty() {
        println!("  {:<w$}  base flags: {}", "", set.join(" "));
    }
    for why in b["unsupported"].as_object().into_iter().flatten().filter_map(|(_, v)| v.as_str()) {
        println!("  {:<w$}  unsupported: {why}", "");
    }
    for (f, why) in b["implied"].as_object().into_iter().flatten() {
        println!("  {:<w$}  implied: {f} ({})", "", why.as_str().unwrap_or(""));
    }
}

fn print_flag_report(w: usize, f: &Json) {
    let applied = f["applied"].as_object().cloned().unwrap_or_default();
    let unmapped: Vec<&str> = f["unmapped"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let set: Vec<String> = applied
        .iter()
        .map(|(arg, v)| {
            let flag = v["flag"].as_str().unwrap_or("?");
            let Some(on) = v["value"].as_bool() else {
                return format!("{flag}={} ({arg})", v["value"]); // a value flag
            };
            let sign = if on { "+" } else { "-" };
            if flag.eq_ignore_ascii_case(arg) { format!("{sign}{arg}") } else { format!("{sign}{flag} ({arg})") }
        })
        .collect();
    if !set.is_empty() {
        println!("  {:<w$}  flags: {}", "", set.join(" "));
    }
    if !unmapped.is_empty() {
        const SHOW: usize = 8;
        let more = if unmapped.len() > SHOW { format!(" … +{}", unmapped.len() - SHOW) } else { String::new() };
        println!("  {:<w$}  unmapped switches: {}{more}", "", unmapped[..unmapped.len().min(SHOW)].join(" "));
    }
}

fn print_flags(ev: &lua::Evaluation) {
    println!("eval inputs {} ({} files)", &ev.input_hash()[..16], ev.inputs.len());
    println!("flags");
    let w = ev.flags.keys().map(|k| k.len()).max().unwrap_or(0);
    for (k, v) in &ev.flags {
        let origin = ev.origins.get(k).map(String::as_str).unwrap_or("?");
        println!("  {k:<w$} = {:<8} {origin}", v.to_string());
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_ignore_recounts() {
        let r = json!({ "binaries": 3, "ok": 1, "results": { "true": true, "false": false, "chmem": false } });
        let ignore: BTreeMap<String, Vec<String>> =
            [("coreutils".to_string(), vec!["false".to_string()]), ("*".to_string(), vec!["chmem".to_string()])].into();
        let got = apply_smoke_ignore(r, "coreutils", &ignore);
        assert_eq!(got, json!({ "binaries": 1, "ok": 1, "results": { "true": true }, "ignored": ["false", "chmem"] }));
    }
}
