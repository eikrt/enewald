//! Builds the enewaldOS ISO (FreeBSD kernel + OpenRC, aarch64) and boots it in
//! QEMU, checking every boot stage on the serial console. Needs Nix, an
//! aarch64-linux builder and a lot of time on a cold store (the FreeBSD kernel
//! and libc are cross-compiled from source).
use std::process::Command;

#[test]
#[ignore = "needs nix + aarch64-linux builder; cross-builds FreeBSD; boots QEMU"]
fn enewaldos_iso_boots_to_openrc() {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let out = Command::new(bin)
        .args(["build", "examples/freebsd-iso/config.lua", "--json"])
        .output()
        .expect("run enewald");
    assert!(out.status.success(), "build failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let image = v["image"]["outPath"].as_str().expect("image in output").to_string();

    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().unwrap();
    assert!(qemu.status.success());
    let qemu = String::from_utf8_lossy(&qemu.stdout).trim().to_string();
    let path = format!("{qemu}/bin:{}", std::env::var("PATH").unwrap_or_default());

    let boot = Command::new("examples/freebsd-iso/boot-test.sh")
        .args([&image, "300"])
        .env("PATH", &path)
        .output()
        .expect("run boot-test.sh");
    let report = String::from_utf8_lossy(&boot.stdout);
    assert!(boot.status.success(), "boot test failed:\n{report}");

    // Console login as the example's demo user (password "enewald"), su to
    // root, root login.
    let login = Command::new("examples/freebsd-iso/login-test.sh")
        .args([&image, "enewald", "enewald", "300"])
        .env("PATH", &path)
        .output()
        .expect("run login-test.sh");
    let report = String::from_utf8_lossy(&login.stdout);
    assert!(login.status.success(), "login test failed:\n{report}");
}

/// Generations and rollback (examples/freebsd-iso/generations-test.sh): two
/// generations in a throwaway profile, the default boots, the loader menu
/// boots the older one, --rollback changes the default. Four image builds
/// (mostly cached) and three boots.
#[test]
#[ignore = "needs nix, an aarch64-linux builder and qemu; slow"]
fn generations_and_rollback() {
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/generations-test.sh")
        .arg(env!("CARGO_BIN_EXE_enewald"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .output()
        .expect("run generations-test.sh");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "generations test failed:\n{report}");
}

/// Install onto a disk and manage it in place (examples/freebsd-iso/
/// install-test.sh): enewald-install from the ISO, boot the disk, `enewald
/// switch` as the non-root demo user (doas) to a generation with another user,
/// lighttpd and a supervised daemon, run-time passwords, reboot, rollback,
/// enewald-gc, reboot. Uses a throwaway ssh key.
#[test]
#[ignore = "needs nix, an aarch64-linux builder and qemu; slow"]
fn install_switch_and_gc() {
    install_test("iso");
}

/// The same on a disk image (`image.type = "disk"`): no install step; the
/// root must grow to fill the disk at first boot. Generation 2 also adds the
/// example's jails (JAILS=1): they start only after the reboot into
/// generation 2's kernel (nullfs, racct), and the rollback stops them.
#[test]
#[ignore = "needs nix, an aarch64-linux builder and qemu; slow"]
fn disk_image_switch_and_gc() {
    install_test("disk");
}

fn install_test(image_type: &str) {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let dir = std::env::temp_dir().join(format!("enewald-install-test-{image_type}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("key");
    assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", ""]).arg("-f").arg(&key).status().unwrap().success());
    let pubkey = std::fs::read_to_string(dir.join("key.pub")).unwrap();
    let set_key = format!("ssh_key={}", pubkey.trim());
    let link = dir.join("iso");
    let out = Command::new(bin)
        .args(["build", "examples/freebsd-iso/config.lua", "--set", &set_key])
        .args(["--set", &format!("image_type={image_type}"), "-o"])
        .arg(&link)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let jails = image_type == "disk";
    let out = Command::new("examples/freebsd-iso/install-test.sh")
        .arg(std::fs::read_link(&link).unwrap())
        .arg(&key)
        .args(["--", "examples/freebsd-iso/config.lua", "--set", &set_key, "--set", "user=alice", "--set", "web=true", "--set", "heartbeat=true"])
        .args(if jails { &["--set", "jails=true"][..] } else { &[][..] })
        .env("JAILS", if jails { "1" } else { "" })
        .env("PATH", path)
        .env("ENEWALD", bin)
        .env("SWITCH_AS", "enewald")
        .env("SWITCH_USER", "alice")
        .env("WEB", "1")
        .env("HEARTBEAT", "1")
        .output()
        .expect("run install-test.sh");
    let log = String::from_utf8_lossy(&out.stdout);
    std::fs::remove_dir_all(&dir).ok();
    assert!(out.status.success(), "{log}");
    assert!(!log.contains("FAIL"), "{log}");
}

/// Declarative jails (examples/freebsd-iso/jail-test.sh): the example's web
/// and tick jails, built with `--set jails=true --set persist=true`; their
/// addresses, mounts, rctl limits, services, restart/stop through OpenRC, and
/// /var persistence across a reboot.
#[test]
#[ignore = "needs nix, an aarch64-linux builder and qemu; slow"]
fn jails_run_and_persist() {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let out = Command::new(bin)
        .args(["build", "examples/freebsd-iso/config.lua", "--set", "jails=true", "--set", "persist=true", "--json"])
        .output()
        .expect("run enewald");
    assert!(out.status.success(), "build failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let image = v["image"]["outPath"].as_str().expect("image in output").to_string();
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/jail-test.sh")
        .args([&image, "300"])
        .env("PATH", path)
        .output()
        .expect("run jail-test.sh");
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "jail test failed:\n{log}");
    assert!(!log.contains("FAIL"), "{log}");
}

/// A vnet jail (examples/freebsd-iso/vnet-test.sh): the example's edge jail,
/// built with `--set vnet_jail=true --set jails=true`; its own interfaces,
/// address and route, the bridge with the uplink, traffic to the host and to
/// an ip4 jail, its page through a port forward, and epairs that come and go
/// with the jail.
#[test]
#[ignore = "needs nix, an aarch64-linux builder and qemu; slow"]
fn vnet_jail_has_its_own_stack() {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let out = Command::new(bin)
        .args(["build", "examples/freebsd-iso/config.lua", "--set", "vnet_jail=true", "--set", "jails=true", "--json"])
        .output()
        .expect("run enewald");
    assert!(out.status.success(), "build failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let image = v["image"]["outPath"].as_str().expect("image in output").to_string();
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/vnet-test.sh")
        .args([&image, "300"])
        .env("PATH", path)
        .output()
        .expect("run vnet-test.sh");
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "vnet test failed:\n{log}");
    assert!(!log.contains("FAIL"), "{log}");
}

/// Linux binaries under the Linuxulator (examples/freebsd-iso/linux-test.sh):
/// plain aarch64-linux nixpkgs packages (hello, jq) run from the shared
/// /nix/store; the `linux` service loads the modules and mounts the Linux
/// /proc, /sys and /dev; redis runs as a host service and in jail `kv`.
#[test]
#[ignore = "needs nix, an aarch64-linux builder and qemu; slow"]
fn linux_binaries_run() {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let out = Command::new(bin)
        .args(["build", "examples/freebsd-iso/config.lua", "--set", "redis=true", "--set", "linux_jail=true", "--json"])
        .output()
        .expect("run enewald");
    assert!(out.status.success(), "build failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let image = v["image"]["outPath"].as_str().expect("image in output").to_string();
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/linux-test.sh")
        .args([&image, "300"])
        .env("PATH", path)
        .output()
        .expect("run linux-test.sh");
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "linux test failed:\n{log}");
    assert!(!log.contains("FAIL"), "{log}");
}

/// Jellyfin (aarch64-linux nixpkgs, .NET) in the Linux jail `media`: health,
/// system info and web UI through a port forward, and an ffmpeg transcode.
/// Needs a 4 GB VM and curl on this machine.
#[test]
#[ignore = "needs nix, an aarch64-linux builder, qemu and curl; slow"]
fn jellyfin_runs() {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let out = Command::new(bin)
        .args(["build", "examples/freebsd-iso/jellyfin.lua", "--json"])
        .output()
        .expect("run enewald");
    assert!(out.status.success(), "build failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let image = v["image"]["outPath"].as_str().expect("image in output").to_string();
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/jellyfin-test.sh")
        .args([&image, "400"])
        .env("PATH", path)
        .output()
        .expect("run jellyfin-test.sh");
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "jellyfin test failed:\n{log}");
    assert!(!log.contains("FAIL"), "{log}");
}

/// enewaldOS with enewald on it and no Nix (machines/enewaldos,
/// enewald-test.sh): this tree's enewald, built for aarch64-freebsd and
/// pinned in a copy of the machine's lock, reaches the machine from the cache;
/// the disk image boots with no nix binaries, every store path has a native
/// store record, and enewald on the machine evaluates its own config,
/// switches to a variant substituted from the builder's harmonia, collects
/// garbage (keeping both generations) and rolls back. Needs the builder up
/// (harmonia on 127.0.0.1:31180) and 8 GB for the VM.
#[test]
#[ignore = "needs nix, the enewald builder (harmonia) and qemu with 8 GB; slow"]
fn enewald_runs_on_enewaldos() {
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/enewald-test.sh")
        .arg(env!("CARGO_BIN_EXE_enewald"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .output()
        .expect("run enewald-test.sh");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "enewald-on-enewaldOS test failed:\n{report}");
}

/// `enewald install --answers`: the installer ISO of machines/enewaldos
/// writes a config from the answers, installs it through enewald-install
/// and `enewald switch --root`, and the disk boots exactly the system the
/// host built from the same answers
/// (examples/freebsd-iso/install-config-test.sh). Needs the enewald builder
/// (harmonia on 127.0.0.1:31180) and 8 GB for the VM.
#[test]
#[ignore = "needs nix, the enewald builder (harmonia) and qemu with 8 GB; slow"]
fn install_from_config() {
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/install-config-test.sh")
        .arg(env!("CARGO_BIN_EXE_enewald"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .output()
        .expect("run install-config-test.sh");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "install-from-config test failed:\n{report}");
}

/// The same install, through `enewald install`'s questions on the ISO's
/// serial console (FRONTEND=plain in install-config-test.sh).
#[test]
#[ignore = "needs nix, the enewald builder (harmonia) and qemu with 8 GB; slow"]
fn install_from_prompts() {
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/install-config-test.sh")
        .arg(env!("CARGO_BIN_EXE_enewald"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .env("FRONTEND", "plain")
        .output()
        .expect("run install-config-test.sh");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "install-from-prompts test failed:\n{report}");
}

/// The same install through the full-screen installer (`enewald install`
/// on a terminal), driven by keys on the serial console (FRONTEND=tui).
#[test]
#[ignore = "needs nix, the enewald builder (harmonia) and qemu with 8 GB; slow"]
fn install_from_tui() {
    let qemu = Command::new("nix-build").args(["<nixpkgs>", "-A", "qemu", "--no-out-link"]).output().expect("nix-build qemu");
    assert!(qemu.status.success());
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let out = Command::new("examples/freebsd-iso/install-config-test.sh")
        .arg(env!("CARGO_BIN_EXE_enewald"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .env("FRONTEND", "tui")
        .output()
        .expect("run install-config-test.sh");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "install-from-tui test failed:\n{report}");
}

/// Build Linux derivations on enewaldOS and check the jail and mount cleanup.
#[test]
#[ignore = "needs Nix, the aarch64-linux builder and Harmonia, and QEMU with 8 GB"]
fn builds_on_enewaldos() {
    let qemu = Command::new("nix-build")
        .args(["<nixpkgs>", "-A", "qemu", "--no-out-link"])
        .output()
        .expect("nix-build qemu");
    assert!(qemu.status.success(), "{}", String::from_utf8_lossy(&qemu.stderr));
    let path = format!("{}/bin:{}", String::from_utf8_lossy(&qemu.stdout).trim(), std::env::var("PATH").unwrap_or_default());
    let status = Command::new("examples/freebsd-iso/build-test.sh")
        .arg(env!("CARGO_BIN_EXE_enewald"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .status()
        .expect("run build-test.sh");
    assert!(status.success(), "on-machine build test failed");
}
