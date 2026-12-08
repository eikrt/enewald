//! The Linux builder VM (bootstrap2.md, Phase 3), end to end, beside any
//! builder already running (own port, profile, data directory and cache):
//! - `enewald build builder.lua --profile` makes generation 1, and its
//!   launcher boots it (QEMU, hvf); the VM runs the enewald built from this
//!   repo;
//! - `publish --check all` runs `nix-store --check` on the builder for
//!   aarch64-linux, and refuses a build that differs;
//! - the cache's key can live on the builder (`cache-init --on-builder`):
//!   publish signs there, the secret never reaches the host, harmonia serves
//!   the signed paths, revocations are signed there, gc drops its roots;
//! - `enewald switch` adds generation 2 and switches the running VM to it;
//! - `--rollback` and a relaunch boot generation 1 again, from the same disk;
//! - raising `disk` grows the image and the root filesystem at the next launch.
//!
//! `cargo test -- --ignored builder` (aarch64-darwin, ~10 minutes cold).

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_enewald");
const PORT: &str = "31198";
const CACHE_PORT: &str = "31199";

#[track_caller]
fn ok(o: Output) -> Output {
    assert!(o.status.success(), "{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    o
}

struct Env {
    dir: PathBuf,
    vm: Option<Child>,
}

impl Env {
    fn cmd(&self, prog: &str) -> Command {
        let mut c = Command::new(prog);
        c.current_dir(env!("CARGO_MANIFEST_DIR"))
            .env("XDG_STATE_HOME", self.dir.join("state"))
            .env("XDG_DATA_HOME", self.dir.join("data"))
            .env("XDG_CONFIG_HOME", self.dir.join("config"))
            .env("XDG_CACHE_HOME", self.dir.join("cache-home"));
        c
    }
    fn work(&self) -> PathBuf {
        self.dir.join("data/enewald/builders/enewald-builder")
    }
    fn ssh_opts(&self) -> Vec<String> {
        let w = self.work();
        ["-p", PORT, "-i", &w.join("ssh/builder_ed25519").display().to_string(), "-o",
         &format!("UserKnownHostsFile={}", w.join("ssh/known_hosts").display()), "-o", "BatchMode=yes", "-o", "ConnectTimeout=3"]
            .map(str::to_string)
            .to_vec()
    }
    fn ssh(&self, cmd: &str) -> Output {
        Command::new("ssh").args(self.ssh_opts()).arg("builder@localhost").arg(cmd).output().unwrap()
    }
    fn launch(&mut self) {
        self.stop();
        let img = std::fs::read_link(self.dir.join("state/enewald/profiles/enewald-builder/image")).unwrap();
        use std::os::unix::process::CommandExt;
        let log = std::fs::File::create(self.dir.join("vm.log")).unwrap();
        let child = self.cmd(&img.join("bin/run-enewald-vm").display().to_string())
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .process_group(0)
            .spawn()
            .unwrap();
        self.vm = Some(child);
        for _ in 0..90 {
            if self.ssh("true").status.success() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        panic!("the builder didn't answer ssh; see {}", self.dir.join("vm.log").display());
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.vm.take() {
            // Cleanly, so the disk keeps what was written; else kill it.
            let _ = self.ssh("sudo systemctl poweroff");
            for _ in 0..60 {
                if c.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            let _ = Command::new("kill").arg("--").arg(format!("-{}", c.id())).status();
            let _ = c.wait();
        }
    }
    fn max_jobs(&self) -> String {
        String::from_utf8_lossy(&ok(self.ssh("nix config show max-jobs")).stdout).trim().to_string()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.stop();
        let _ = Command::new("chmod").arg("-R").arg("u+w").arg(&self.dir).status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
#[ignore = "needs nix as a trusted user, a Linux builder for the first build, QEMU with hvf; boots a VM"]
fn builder_vm_checks_switches_and_rolls_back() {
    let salt = format!("{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
    // Short (unix socket paths) and canonical (chroot-free, but keep it like cache.rs).
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("enw-b-{salt}"));
    std::fs::create_dir_all(&dir).unwrap();
    let mut env = Env { dir, vm: None };
    let port = format!("ssh_port={PORT}");
    let cport = format!("cache_port={CACHE_PORT}");
    let set = ["--set", &port, "--set", &cport, "--set", "memory=3072"];

    // Generation 1, booted.
    ok(env.cmd(BIN).args(["build", "builder.lua", "--profile", "enewald-builder"]).args(set).output().unwrap());
    env.launch();
    let o = ok(env.ssh("enewald --help | head -1; uname -m"));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("enewald") && out.contains("aarch64"), "{out}");
    assert_eq!(env.max_jobs(), "2");
    let b: Value = serde_json::from_slice(&std::fs::read(env.work().join("builder.json")).unwrap()).unwrap();
    assert_eq!((b["system"].as_str(), b["sshPort"].as_u64()), (Some("aarch64-linux"), Some(PORT.parse().unwrap())));

    // The reproduce check runs on it: a throwaway cache, a build that differs.
    let lockdir = env.dir.join("pub");
    std::fs::create_dir_all(&lockdir).unwrap();
    std::fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("enewald.lock"), lockdir.join("enewald.lock")).unwrap();
    let mut l: Value = serde_json::from_slice(&std::fs::read(lockdir.join("enewald.lock")).unwrap()).unwrap();
    l.as_object_mut().unwrap().remove("cache");
    std::fs::write(lockdir.join("enewald.lock"), l.to_string()).unwrap();
    let url = format!("file://{}", env.dir.join("bincache").display());
    ok(env.cmd(BIN).current_dir(&lockdir).args(["cache-init", ".", "--key-name", "test-builder-1", "--url", &url]).output().unwrap());
    let build = |body: &str| {
        let o = ok(Command::new("nix-build")
            .args(["--no-out-link", "-E"])
            .arg(format!("derivation {{ name = \"probe-{salt}\"; system = \"aarch64-linux\"; builder = \"/bin/sh\"; args = [ \"-c\" \"{body}\" ]; }}"))
            .output()
            .unwrap());
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    let nondet = build("read u < /proc/sys/kernel/random/uuid; echo $u > $out");
    let o = env.cmd(BIN).current_dir(&lockdir).args(["publish", &nondet, "--check", "all"]).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && err.contains("not reproducible") && err.contains("on builder enewald-builder"), "{err}");
    let det = build("echo deterministic > $out");
    let o = ok(env.cmd(BIN).current_dir(&lockdir).args(["publish", &det, "--check", "all", "--json"]).output().unwrap());
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["checked"][0]["how"], "nix-store --check on builder enewald-builder", "{v}");
    assert_eq!(v["checked"][0]["reproducible"], true, "{v}");

    // The key on the builder: sign there, serve from there.
    let o = ok(env.cmd(BIN).current_dir(&lockdir).args(["cache-init", ".", "--key-name", "test-builder-2", "--on-builder", "enewald-builder"]).output().unwrap());
    assert!(String::from_utf8_lossy(&o.stdout).contains("on builder enewald-builder"));
    assert!(!env.dir.join("config/enewald/keys/test-builder-2.sec").exists());
    let det2 = build("echo signed-on-the-builder > $out");
    ok(env.cmd(BIN).current_dir(&lockdir).args(["publish", &det2, "--name", "remote"]).output().unwrap());
    let h2 = Path::new(&det2).file_name().unwrap().to_string_lossy()[..32].to_string();
    let narinfo = std::fs::read_to_string(env.dir.join(format!("bincache/{h2}.narinfo"))).unwrap();
    assert!(narinfo.contains("Sig: test-builder-2:"), "{narinfo}");
    let served = String::from_utf8_lossy(&ok(Command::new("curl").args(["-sf", &format!("http://127.0.0.1:{CACHE_PORT}/{h2}.narinfo")]).output().unwrap()).stdout).to_string();
    assert!(served.contains("Sig: test-builder-2:"), "{served}");
    ok(env.ssh(&format!("ls /var/lib/enewald/cache-roots/remote/*/{}", Path::new(&det2).file_name().unwrap().to_string_lossy())));
    // A revocation, signed on the builder; the path leaves its store.
    ok(env.cmd(BIN).current_dir(&lockdir).args(["cache-revoke", &det2, "--reason", "test"]).output().unwrap());
    let o = ok(env.cmd(BIN).current_dir(&lockdir).args(["cache-verify", "--sample", "0"]).output().unwrap());
    assert!(String::from_utf8_lossy(&o.stdout).contains("1 signed by the locked keys, 0 not"), "{}", String::from_utf8_lossy(&o.stdout));
    assert!(!ok(env.ssh(&format!("test -e {det2} && echo still || echo gone"))).stdout.starts_with(b"still"));
    // Retention drops the builder's roots of dropped records.
    let det3 = build("echo kept > $out");
    ok(env.cmd(BIN).current_dir(&lockdir).args(["publish", &det, "--name", "other"]).output().unwrap());
    ok(env.cmd(BIN).current_dir(&lockdir).args(["publish", &det3, "--name", "other"]).output().unwrap());
    ok(env.cmd(BIN).current_dir(&lockdir).args(["cache-gc", "--keep", "1"]).output().unwrap());
    let roots = String::from_utf8_lossy(&ok(env.ssh("ls /var/lib/enewald/cache-roots/other/*/")).stdout).to_string();
    assert!(roots.contains(Path::new(&det3).file_name().unwrap().to_str().unwrap()) && !roots.contains(Path::new(&det).file_name().unwrap().to_str().unwrap()), "{roots}");

    // Switch the running VM: generation 2.
    let key = env.work().join("ssh/builder_ed25519");
    let o = ok(env
        .cmd(BIN)
        .args(["switch", "builder.lua", "--set", "max_jobs=3", "--host", "builder@localhost", "--port", PORT, "--identity"])
        .arg(&key)
        .args(set)
        .env("ENEWALD_SSH_OPTS", format!("-o UserKnownHostsFile={}", env.work().join("ssh/known_hosts").display()))
        .output()
        .unwrap());
    assert!(String::from_utf8_lossy(&o.stdout).contains("is running; the next launch boots it too"));
    assert_eq!(env.max_jobs(), "3");

    // Roll back from the Mac and relaunch: generation 1 again, same disk.
    ok(env.ssh("touch ~/kept"));
    ok(env.cmd(BIN).args(["build", "builder.lua", "--profile", "enewald-builder", "--rollback"]).args(set).output().unwrap());
    env.launch();
    assert_eq!(env.max_jobs(), "2");
    ok(env.ssh("test -e ~/kept"));

    // A bigger disk: the launcher grows the image, the root follows at boot.
    let size = |env: &Env| -> u64 {
        String::from_utf8_lossy(&ok(env.ssh("df -B1M --output=size / | tail -1")).stdout).trim().parse().unwrap()
    };
    let before = size(&env);
    ok(env.cmd(BIN).args(["build", "builder.lua", "--profile", "enewald-builder"]).args(set).args(["--set", "disk=45056"]).output().unwrap());
    env.launch();
    let after = size(&env);
    assert!(after > before + 3000, "root: {before} MiB -> {after} MiB");
    ok(env.ssh("test -e ~/kept"));
}
