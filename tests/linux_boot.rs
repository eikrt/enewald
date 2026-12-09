//! Integration tests for `enewald boot`, safe Linux UKI staging, GC retention,
//! failure resilience, deliberate data export/import, and (ignored) end-to-end
//! dual-boot UEFI QEMU acceptance testing.

use serde_json::{Value as Json, json};
use std::path::Path;
use std::process::Command;

fn fake_stub() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&0xaa64u16.to_le_bytes());
    b[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    b[0x54..0x56].copy_from_slice(&0xf0u16.to_le_bytes());
    let opt = 0x58;
    b[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    b[opt + 60..opt + 64].copy_from_slice(&0x1000u32.to_le_bytes());
    let sec = opt + 0xf0;
    b[sec..sec + 5].copy_from_slice(b".text");
    b[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    b[sec + 20..sec + 24].copy_from_slice(&0x1000u32.to_le_bytes());
    b
}

fn write_gpt_disk(path: &Path, esp_guid_bytes: [u8; 16]) {
    let mut img = vec![0u8; 34 * 512];
    let hdr = &mut img[512..1024];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    let e0 = &mut img[1024..1152];
    // EFI System Partition Type GUID
    e0[0..16].copy_from_slice(&[
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
    ]);
    e0[16..32].copy_from_slice(&esp_guid_bytes);
    e0[32..40].copy_from_slice(&2048u64.to_le_bytes());
    e0[40..48].copy_from_slice(&526335u64.to_le_bytes());
    std::fs::write(path, img).unwrap();
}

fn make_fake_linux_system(root: &Path, sys: &str, kernel_bytes: &[u8]) {
    let d = root.join(sys.trim_start_matches('/'));
    std::fs::create_dir_all(d.join("kernel")).unwrap();
    std::fs::create_dir_all(d.join("etc")).unwrap();
    std::fs::write(d.join("kernel/linuxaa64.efi.stub"), fake_stub()).unwrap();
    std::fs::write(d.join("kernel/Image"), kernel_bytes).unwrap();
    std::fs::write(d.join("kernel/initrd"), b"INITRD_DATA").unwrap();
    std::fs::write(d.join("kernel/version"), b"6.18.55\n").unwrap();
    std::fs::write(d.join("etc/os-release"), b"NAME=enewaldOS\n").unwrap();
    std::fs::write(
        d.join("manifest.json"),
        serde_json::to_vec(&json!({ "backend": "linux", "os": "linux", "arch": "aarch64" })).unwrap(),
    )
    .unwrap();
    let cl_dir = root.join("nix/var/enewald/closures");
    std::fs::create_dir_all(&cl_dir).unwrap();
    let base = sys.rsplit('/').next().unwrap();
    std::fs::write(cl_dir.join(base), format!("{sys}\n")).unwrap();
}

#[test]
fn enewald_boot_cli_workflow_and_failure_modes() {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let base = std::env::temp_dir().join(format!("enewald-boot-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let esp = base.join("esp");
    let efivars = base.join("efivars");
    let fbsd_disk = base.join("freebsd.img");
    let linux_disk = base.join("linux.img");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&esp).unwrap();
    std::fs::create_dir_all(&efivars).unwrap();
    write_gpt_disk(&fbsd_disk, [1; 16]);
    write_gpt_disk(&linux_disk, [2; 16]);

    let run = |args: &[&str], target: &str, gen_n: &str| {
        Command::new(bin)
            .args(args)
            .env("ENEWALD_EFIVARS_DIR", &efivars)
            .env("ENEWALD_BOOT_ROOT", &root)
            .env("ENEWALD_ESP_MOUNT", &esp)
            .env("ENEWALD_RUNNING_TARGET", target)
            .env("ENEWALD_RUNNING_GENERATION", gen_n)
            .output()
            .expect("run enewald boot")
    };

    // 1. Register FreeBSD first (default in BootOrder).
    let out = run(
        &["boot", "register", "freebsd", "--disk", fbsd_disk.to_str().unwrap(), "--json"],
        "freebsd",
        "1",
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // 2. Stage Linux generation 1 safely onto the Linux ESP.
    let sys1 = "/nix/store/11111111111111111111111111111111-enewaldOS-linux-system-aarch64";
    make_fake_linux_system(&root, sys1, b"LINUX_KERNEL_GEN1");
    let out = run(
        &[
            "boot",
            "stage",
            sys1,
            "--root",
            root.to_str().unwrap(),
            "--esp",
            esp.to_str().unwrap(),
            "--esp-disk",
            linux_disk.to_str().unwrap(),
            "--root-partuuid",
            "aaaaaaaa-bbbb-4ccc-addd-eeeeeeeeeeee",
            "--boot-next",
            "--json",
        ],
        "freebsd",
        "1",
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let staged: Json = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(staged["generation"], 1);
    assert_eq!(staged["bootNextSet"], true);

    // 3. Before Linux trial is confirmed, `enewald boot default linux` MUST fail!
    let out = run(&["boot", "default", "linux"], "freebsd", "1");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("has not been confirmed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. `boot list` shows FreeBSD running & default, Linux gen 1 scheduled in BootNext.
    let out = run(&["boot", "list", "--json"], "freebsd", "1");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let list: Json = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list["running"]["target"], "freebsd");
    assert_eq!(list["default"]["target"], "freebsd");
    assert_eq!(list["next"]["target"], "linux");
    assert_eq!(list["next"]["generation"], 1);

    // 5. `boot next --clear` cancels BootNext.
    let out = run(&["boot", "next", "--clear"], "freebsd", "1");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["boot", "list", "--json"], "freebsd", "1");
    let list: Json = serde_json::from_slice(&out.stdout).unwrap();
    assert!(list["next"].is_null());

    // 6. Schedule Linux again, simulate booting Linux gen 1, confirm it, and set default to Linux.
    let out = run(&["boot", "next", "linux", "--generation", "1"], "freebsd", "1");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(
        &["boot", "confirm", "--esp", esp.to_str().unwrap(), "--esp-disk", linux_disk.to_str().unwrap()],
        "linux",
        "1",
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["boot", "default", "linux"], "linux", "1");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["boot", "list", "--json"], "linux", "1");
    let list: Json = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list["default"]["target"], "linux");

    // 7. Schedule FreeBSD as one-time boot while Linux remains default.
    let out = run(&["boot", "next", "freebsd"], "linux", "1");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["boot", "list", "--json"], "linux", "1");
    let list: Json = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list["default"]["target"], "linux");
    assert_eq!(list["next"]["target"], "freebsd");

    // 8. Stage generation 2, confirm it (so gen 1 becomes recovery), stage gen 3 (pending BootNext).
    let sys2 = "/nix/store/22222222222222222222222222222222-enewaldOS-linux-system-aarch64";
    let sys3 = "/nix/store/33333333333333333333333333333333-enewaldOS-linux-system-aarch64";
    make_fake_linux_system(&root, sys2, b"LINUX_KERNEL_GEN2");
    make_fake_linux_system(&root, sys3, b"LINUX_KERNEL_GEN3");
    for sys in [sys2, sys3] {
        let out = run(
            &[
                "boot",
                "stage",
                sys,
                "--root",
                root.to_str().unwrap(),
                "--esp",
                esp.to_str().unwrap(),
                "--esp-disk",
                linux_disk.to_str().unwrap(),
                "--root-partuuid",
                "aaaaaaaa-bbbb-4ccc-addd-eeeeeeeeeeee",
                "--boot-next",
            ],
            "linux",
            "1",
        );
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    // Confirm gen 2 -> gen 1 is recovery, gen 2 is confirmed default, gen 3 is pending BootNext.
    assert!(run(&["boot", "confirm", "--esp", esp.to_str().unwrap()], "linux", "2").status.success());

    // 9. Missing UKI check: removing gen 3's UKI makes `enewald boot next linux --generation 3` fail cleanly!
    std::fs::remove_file(esp.join("EFI/enewald/linux-gen-3.efi")).unwrap();
    let out = run(&["boot", "next", "linux", "--generation", "3", "--esp", esp.to_str().unwrap()], "linux", "2");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("missing Linux UKI"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 10. Simulate staging failure (read-only/unwritable ESP path): default & previous UKIs survive intact!
    let bad_esp = base.join("not-a-dir");
    std::fs::write(&bad_esp, b"file-blocks-mkdir").unwrap();
    let sys4 = "/nix/store/44444444444444444444444444444444-enewaldOS-linux-system-aarch64";
    make_fake_linux_system(&root, sys4, b"LINUX_KERNEL_GEN4");
    let out = run(
        &[
            "boot",
            "stage",
            sys4,
            "--root",
            root.to_str().unwrap(),
            "--esp",
            bad_esp.to_str().unwrap(),
            "--esp-disk",
            linux_disk.to_str().unwrap(),
            "--root-partuuid",
            "aaaaaaaa-bbbb-4ccc-addd-eeeeeeeeeeee",
            "--boot-next",
        ],
        "linux",
        "2",
    );
    assert!(!out.status.success());
    assert!(!root.join("nix/var/enewald/generations/4").exists(), "failed stage must roll back generation link");
    assert!(esp.join("EFI/enewald/linux-gen-1.efi").is_file(), "recovery UKI must survive staging failure");
    assert!(esp.join("EFI/enewald/linux-gen-2.efi").is_file(), "confirmed UKI must survive staging failure");

    // 11. Firmware unavailable fallback: `boot list` still succeeds and informs user; `boot next` fails cleanly.
    let out = Command::new(bin)
        .args(["boot", "list", "--json"])
        .env("ENEWALD_EFI_UNAVAILABLE", "1")
        .env("ENEWALD_BOOT_ROOT", &root)
        .env("ENEWALD_RUNNING_TARGET", "linux")
        .env("ENEWALD_RUNNING_GENERATION", "2")
        .output()
        .unwrap();
    assert!(out.status.success());
    let unavail: Json = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(unavail["efiAvailable"], false);

    let out = Command::new(bin)
        .args(["boot", "next", "freebsd"])
        .env("ENEWALD_EFI_UNAVAILABLE", "1")
        .env("ENEWALD_ALLOW_NONROOT_BOOT", "1")
        .env("ENEWALD_BOOT_ROOT", &root)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("firmware boot picker"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn enewald_data_cli_export_import_verifies_ownership() {
    let bin = env!("CARGO_BIN_EXE_enewald");
    let base = std::env::temp_dir().join(format!("enewald-data-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let src = base.join("freebsd_home");
    let dst = base.join("linux_home");
    let archive = base.join("transfer.tar.gz");
    let passwd_ok = base.join("passwd_ok");
    let passwd_bad = base.join("passwd_bad");
    std::fs::create_dir_all(src.join("work")).unwrap();
    std::fs::write(src.join("work/plan.txt"), "shared across kernels\n").unwrap();
    std::fs::write(&passwd_ok, "enewald:x:1000:1000:enewaldOS user:/home/enewald:/bin/sh\n").unwrap();
    std::fs::write(&passwd_bad, "enewald:x:1005:1005:wrong uid:/home/enewald:/bin/sh\n").unwrap();

    let out = Command::new(bin)
        .args([
            "data",
            "export",
            "--user",
            "enewald",
            "--passwd",
            passwd_ok.to_str().unwrap(),
            "--base",
            src.to_str().unwrap(),
            "--no-check-ownership",
            "--out",
            archive.to_str().unwrap(),
            "work",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // Import with matching UID/GID succeeds.
    let out = Command::new(bin)
        .args([
            "data",
            "import",
            "--archive",
            archive.to_str().unwrap(),
            "--dest",
            dst.to_str().unwrap(),
            "--user",
            "enewald",
            "--passwd",
            passwd_ok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read_to_string(dst.join("work/plan.txt")).unwrap(), "shared across kernels\n");

    // Import with mismatched UID/GID fails.
    let out = Command::new(bin)
        .args([
            "data",
            "import",
            "--archive",
            archive.to_str().unwrap(),
            "--dest",
            dst.to_str().unwrap(),
            "--user",
            "enewald",
            "--passwd",
            passwd_bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ownership mismatch"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
}
