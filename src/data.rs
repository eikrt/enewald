//! Deliberate user data export and import across FreeBSD and Linux targets.
//!
//! Exports selected user files into a gzipped tar archive with a manifest
//! recording username, UID, primary GID, permissions, and SHA-256 digests.
//! Excludes kernel-specific dotfiles, caches, and service/database state by
//! default, and verifies ownership and digests before importing on the target.

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const MANIFEST_NAME: &str = "enewald-export-manifest.json";

/// Subpaths that stay with their respective OS target unless explicitly bypassed.
const EXCLUDED_NAMES: &[&str] = &[
    ".cache",
    ".local/state",
    ".dbus",
    ".config/dconf",
    ".Xauthority",
    ".ICEauthority",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

/// Look up a user in `/etc/passwd` (or a custom passwd file for tests).
pub fn lookup_account(passwd_file: &Path, user: &str) -> Result<AccountInfo> {
    let text = std::fs::read_to_string(passwd_file)
        .with_context(|| format!("reading {}", passwd_file.display()))?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 4 && cols[0] == user {
            let uid: u32 = cols[2].parse().with_context(|| format!("bad uid for {user}"))?;
            let gid: u32 = cols[3].parse().with_context(|| format!("bad gid for {user}"))?;
            return Ok(AccountInfo { name: user.to_string(), uid, gid });
        }
    }
    bail!("user '{user}' not found in {}", passwd_file.display())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn is_excluded_rel(rel: &str) -> bool {
    EXCLUDED_NAMES
        .iter()
        .any(|ex| rel == *ex || rel.starts_with(&format!("{ex}/")) || rel.contains(&format!("/{ex}/")) || rel.ends_with(&format!("/{ex}")))
}

fn check_safe_rel(rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() {
        bail!("archive entry '{rel}' is absolute");
    }
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            _ => bail!("archive entry '{rel}' escapes destination directory"),
        }
    }
    if out.as_os_str().is_empty() {
        bail!("archive entry '{rel}' is empty");
    }
    Ok(out)
}

fn collect_files(base: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>, skipped: &mut Vec<String>) -> Result<()> {
    let meta = std::fs::symlink_metadata(cur).with_context(|| format!("stat {}", cur.display()))?;
    let rel = cur.strip_prefix(base).unwrap_or(cur).to_string_lossy().replace('\\', "/");
    if !rel.is_empty() && is_excluded_rel(&rel) {
        skipped.push(rel);
        return Ok(());
    }
    if meta.file_type().is_symlink() {
        skipped.push(rel);
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(cur)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            collect_files(base, &e.path(), out, skipped)?;
        }
    } else if meta.is_file() {
        out.push((rel, cur.to_path_buf()));
    }
    Ok(())
}

#[derive(Debug)]
pub struct ExportReport {
    pub files: usize,
    pub skipped: Vec<String>,
    pub account: AccountInfo,
}

/// Export selected files under `base_dir` into `archive_path` with ownership metadata.
pub fn export(
    account: &AccountInfo,
    base_dir: &Path,
    selected: &[PathBuf],
    archive_path: &Path,
    check_source_ownership: bool,
) -> Result<ExportReport> {
    let base_canon = base_dir.canonicalize().with_context(|| format!("base dir {}", base_dir.display()))?;
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    for sel in selected {
        let full = if sel.is_absolute() { sel.clone() } else { base_canon.join(sel) };
        let full_canon = full.canonicalize().with_context(|| format!("export path {}", sel.display()))?;
        if !full_canon.starts_with(&base_canon) {
            bail!("export path {} lies outside {}", sel.display(), base_canon.display());
        }
        collect_files(&base_canon, &full_canon, &mut files, &mut skipped)?;
    }

    let mut manifest_files = Vec::new();
    let mut payloads: Vec<(String, Vec<u8>, u32)> = Vec::new();
    for (rel, path) in &files {
        let meta = std::fs::metadata(path)?;
        if check_source_ownership && (meta.uid() != account.uid || meta.gid() != account.gid) {
            bail!(
                "{}: owned by {}:{} instead of declared {} ({}:{})",
                path.display(),
                meta.uid(),
                meta.gid(),
                account.name,
                account.uid,
                account.gid
            );
        }
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let digest = sha256_hex(&bytes);
        let mode = meta.mode() & 0o7777;
        manifest_files.push(json!({
            "path": rel,
            "size": bytes.len(),
            "mode": mode,
            "sha256": digest,
        }));
        payloads.push((rel.clone(), bytes, mode));
    }

    let manifest = json!({
        "version": 1,
        "sourceOs": std::env::consts::OS,
        "user": account.name,
        "uid": account.uid,
        "gid": account.gid,
        "files": manifest_files,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    if let Some(p) = archive_path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = archive_path.with_extension("tar.gz.tmp");
    let f = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let enc = GzEncoder::new(f, Compression::default());
    let mut builder = tar::Builder::new(enc);

    let mut mhdr = tar::Header::new_gnu();
    mhdr.set_size(manifest_bytes.len() as u64);
    mhdr.set_mode(0o644);
    mhdr.set_uid(account.uid as u64);
    mhdr.set_gid(account.gid as u64);
    mhdr.set_cksum();
    builder.append_data(&mut mhdr, MANIFEST_NAME, manifest_bytes.as_slice())?;

    for (rel, bytes, mode) in &payloads {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(bytes.len() as u64);
        hdr.set_mode(*mode);
        hdr.set_uid(account.uid as u64);
        hdr.set_gid(account.gid as u64);
        hdr.set_cksum();
        builder.append_data(&mut hdr, format!("files/{rel}"), bytes.as_slice())?;
    }

    let enc = builder.into_inner()?;
    let f = enc.finish()?;
    f.sync_all()?;
    std::fs::rename(&tmp, archive_path)?;

    Ok(ExportReport { files: payloads.len(), skipped, account: account.clone() })
}

#[derive(Debug)]
pub struct ImportReport {
    pub files: usize,
    pub account: AccountInfo,
}

/// Import an archive created by [`export`] into `dest`, checking ownership and digests.
pub fn import(archive_path: &Path, dest: &Path, expected_account: &AccountInfo) -> Result<ImportReport> {
    let f = File::open(archive_path).with_context(|| format!("opening {}", archive_path.display()))?;
    let mut archive = tar::Archive::new(GzDecoder::new(f));

    let mut manifest: Option<Json> = None;
    let mut extracted_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for entry in archive.entries().context("reading export archive")? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        if path == MANIFEST_NAME {
            manifest = Some(serde_json::from_slice(&buf).context("parsing export manifest")?);
        } else if let Some(rel) = path.strip_prefix("files/") {
            let clean = check_safe_rel(rel)?;
            extracted_bytes.insert(clean.to_string_lossy().replace('\\', "/"), buf);
        } else {
            bail!("unexpected entry '{path}' in export archive");
        }
    }

    let manifest = manifest.context("export archive is missing enewald-export-manifest.json")?;
    let m_user = manifest["user"].as_str().context("manifest missing user")?;
    let m_uid = manifest["uid"].as_u64().context("manifest missing uid")? as u32;
    let m_gid = manifest["gid"].as_u64().context("manifest missing gid")? as u32;
    if m_user != expected_account.name || m_uid != expected_account.uid || m_gid != expected_account.gid {
        bail!(
            "ownership mismatch: archive belongs to {m_user} ({m_uid}:{m_gid}), target account is {} ({}:{})",
            expected_account.name,
            expected_account.uid,
            expected_account.gid
        );
    }

    let files = manifest["files"].as_array().context("manifest missing files array")?;
    std::fs::create_dir_all(dest).with_context(|| format!("creating {}", dest.display()))?;
    let am_root = unsafe { libc::geteuid() } == 0;

    for item in files {
        let rel = item["path"].as_str().context("manifest file missing path")?;
        let want_sha = item["sha256"].as_str().context("manifest file missing sha256")?;
        let mode = item["mode"].as_u64().unwrap_or(0o644) as u32;
        let clean = check_safe_rel(rel)?;
        let key = clean.to_string_lossy().replace('\\', "/");
        let bytes = extracted_bytes
            .get(&key)
            .with_context(|| format!("archive missing file '{rel}' listed in manifest"))?;
        let got_sha = sha256_hex(bytes);
        if got_sha != want_sha {
            bail!("checksum mismatch for '{rel}' (expected {want_sha}, got {got_sha})");
        }
        let target = dest.join(&clean);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, bytes)?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))?;
        if am_root {
            use std::ffi::CString;
            if let Ok(cpath) = CString::new(target.as_os_str().as_encoded_bytes()) {
                unsafe { libc::chown(cpath.as_ptr(), expected_account.uid, expected_account.gid) };
            }
        }
    }

    Ok(ImportReport { files: files.len(), account: expected_account.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_and_import_checks_ownership_and_excludes_caches() {
        let base = std::env::temp_dir().join(format!("enewald-data-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src_home");
        let dst = base.join("dst_home");
        let archive = base.join("user-data.tar.gz");
        std::fs::create_dir_all(src.join("docs")).unwrap();
        std::fs::create_dir_all(src.join(".cache")).unwrap();
        std::fs::write(src.join("docs/notes.txt"), "hello dual boot\n").unwrap();
        std::fs::write(src.join(".cache/junk"), "do not export\n").unwrap();

        let acct = AccountInfo { name: "enewald".into(), uid: 1000, gid: 1000 };
        let rep = export(&acct, &src, &[PathBuf::from(".")], &archive, false).unwrap();
        assert_eq!(rep.files, 1);
        assert!(rep.skipped.iter().any(|s| s == ".cache"), "{:?}", rep.skipped);

        // Matching account imports cleanly.
        let imp = import(&archive, &dst, &acct).unwrap();
        assert_eq!(imp.files, 1);
        assert_eq!(std::fs::read_to_string(dst.join("docs/notes.txt")).unwrap(), "hello dual boot\n");
        assert!(!dst.join(".cache").exists());

        // Mismatched UID/GID MUST be refused.
        let wrong = AccountInfo { name: "enewald".into(), uid: 1001, gid: 1000 };
        let err = import(&archive, &dst, &wrong).unwrap_err();
        assert!(err.to_string().contains("ownership mismatch"), "{err:#}");

        let _ = std::fs::remove_dir_all(&base);
    }
}
