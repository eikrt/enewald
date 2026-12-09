//! Evidence verification and generation transfer on the receiving machine.

use super::{VERSION, Workspace, copy_verified, hash, requested};
use crate::native;
use anyhow::{Context, Result, bail};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const POLICY: &str = "var/db/enewald/purity-policy.json";
const RECEIPTS: &str = "var/db/enewald/purity-evidence";

#[derive(Default)]
struct Minimum {
    strict: bool,
    reproducible: bool,
    trusted_keys: Vec<String>,
}

fn protected(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    if !(meta.is_dir() || meta.is_file()) || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        bail!(
            "{} must be owned by root and writable only by root",
            path.display()
        );
    }
    Ok(())
}

fn minimum(root: &Path) -> Result<Minimum> {
    let f = root.join(POLICY);
    match fs::symlink_metadata(&f) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Minimum::default()),
        result => {
            result?;
        }
    }
    for path in [
        root.join("var"),
        root.join("var/db"),
        root.join("var/db/enewald"),
        f.clone(),
    ] {
        protected(&path)?;
    }
    let policy: Json = serde_json::from_slice(&fs::read(&f)?)
        .with_context(|| format!("reading {}", f.display()))?;
    let fields = policy
        .as_object()
        .context("purity policy must be a JSON object")?;
    for (field, value) in fields {
        match field.as_str() {
            "purity" if value == "strict" => {}
            "reproducibility" if value == "required" => {}
            "trustedKeys" if value.is_array() => {}
            _ => bail!("invalid minimum purity policy field {field}"),
        }
    }
    Ok(Minimum {
        strict: policy["purity"] == "strict",
        reproducible: policy["reproducibility"] == "required",
        trusted_keys: policy
            .get("trustedKeys")
            .map(|keys| serde_json::from_value(keys.clone()))
            .transpose()?
            .unwrap_or_default(),
    })
}

pub fn check_candidate_policy(root: &Path, spec: &Json) -> Result<()> {
    let min = minimum(root)?;
    if min.reproducible && spec["reproducibility"] != "required" {
        bail!("this machine requires reproducibility = 'required'");
    }
    if min.strict && !requested(spec) {
        bail!("this machine requires purity = 'strict'");
    }
    Ok(())
}

fn validate_evidence(system: &str, evidence: &Json, minimum: &Minimum, remote: bool) -> Result<()> {
    native::parse_store_path(system)?;
    if evidence["kind"] != "enewald-purity"
        || evidence["version"] != VERSION
        || evidence["policy"]["purity"] != "strict"
        || !evidence["outputs"]
            .as_array()
            .is_some_and(|out| out.iter().any(|v| v == system))
    {
        bail!("{system}: missing strict build evidence for this generation");
    }
    if remote && minimum.trusted_keys.is_empty() {
        bail!("receiving strict generations requires root-owned trustedKeys in /{POLICY}");
    }
    if remote || !minimum.trusted_keys.is_empty() {
        crate::claims::verify(evidence, &minimum.trusted_keys)
            .context("verifying build evidence signature")?;
    }
    let artifact = evidence["closure"]
        .get(system)
        .context("evidence is missing the system artifact")?;
    let expected_hash = artifact["narHash"]
        .as_str()
        .context("missing system NAR hash")?;
    let declared_repro = evidence["policy"]["reproducibility"] == "required";
    if (declared_repro || minimum.reproducible)
        && (!declared_repro || evidence["rebuilds"][system].as_str() != Some(expected_hash))
    {
        bail!("{system}: independent rebuild evidence is required");
    }
    Ok(())
}

fn check_contents(store: &native::Store, system: &str, evidence: &Json) -> Result<Json> {
    let artifacts = evidence["closure"]
        .as_object()
        .context("missing closure evidence")?;
    let closure = store.closure([system])?;
    if closure.len() != artifacts.len() || !closure.iter().all(|p| artifacts.contains_key(p)) {
        bail!("{system}: store closure differs from build evidence");
    }
    for path in closure {
        let expected = &artifacts[&path];
        let (actual, size) = hash(&store.real(&path))?;
        let references = store
            .record(&path)?
            .context("store record disappeared")?
            .references;
        if expected["narHash"] != actual
            || expected["narSize"] != size
            || expected["references"] != json!(references)
        {
            bail!("{path}: store contents or references differ from build evidence");
        }
    }
    let manifest: Json =
        serde_json::from_slice(&fs::read(store.real(system).join("manifest.json"))?)?;
    if manifest["purity"] != evidence["policy"] {
        bail!("{system}: manifest policy differs from build evidence");
    }
    Ok(manifest)
}

pub fn check_activation(root: &Path, system: &str, local_evidence: Option<&Json>) -> Result<()> {
    let min = minimum(root)?;
    if !min.strict && !min.reproducible && local_evidence.is_none() {
        return Ok(());
    }
    let (_, name) = native::parse_store_path(system)?;
    let dir = root.join(RECEIPTS);
    let file = dir.join(format!("{}.json", crate::store::basename(system)));
    let store = native::Store::new(root);
    if let Some(evidence) = local_evidence {
        validate_evidence(system, evidence, &min, false)?;
        check_contents(&store, system, evidence)?;
        if min.strict || min.reproducible {
            fs::create_dir_all(&dir)?;
            protected(&dir)?;
            let new = dir.join(format!(".{name}-{}.new", std::process::id()));
            use std::io::Write;
            let result = (|| {
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&new)?;
                serde_json::to_writer(&mut out, evidence)?;
                out.flush()?;
                out.sync_all()?;
                fs::rename(&new, &file)?;
                File::open(&dir)?.sync_all()?;
                Ok::<_, anyhow::Error>(())
            })();
            let _ = fs::remove_file(new);
            result?;
        }
    } else {
        protected(&dir).with_context(|| format!("{system}: strict build evidence is required"))?;
        protected(&file).with_context(|| format!("{system}: strict build evidence is required"))?;
        let evidence = serde_json::from_slice(&fs::read(file)?)?;
        validate_evidence(system, &evidence, &min, false)?;
        check_contents(&store, system, &evidence)?;
    }
    Ok(())
}

/// The receiver authenticates the header before restoring any NAR. Imports
/// are staged separately and never replace a different valid store object.
pub fn receive(system: &str, boot: bool) -> Result<()> {
    use std::io::{BufRead, Read};
    if unsafe { libc::geteuid() } != 0 {
        bail!("receiving a strict generation requires root");
    }
    let root = Path::new("/");
    let min = minimum(root)?;
    let mut input = std::io::stdin().lock();
    let mut header = Vec::new();
    (&mut input)
        .take(16 * 1024 * 1024)
        .read_until(b'\n', &mut header)?;
    if header.last() != Some(&b'\n') {
        bail!("missing or oversized purity evidence header");
    }
    let evidence: Json = serde_json::from_slice(&header)?;
    validate_evidence(system, &evidence, &min, true)?;
    let artifacts = evidence["closure"]
        .as_object()
        .context("missing closure evidence")?;
    let workspace = Workspace::new()?;
    let staged = native::Store::new(workspace.0.join("store"));
    let mut pending = BTreeMap::new();
    for (path, artifact) in artifacts {
        native::parse_store_path(path)?;
        let size = artifact["narSize"].as_u64().context("missing NAR size")?;
        let digest = artifact["narHash"].as_str().context("missing NAR hash")?;
        let references: BTreeSet<String> = serde_json::from_value(artifact["references"].clone())?;
        if references.iter().any(|p| !artifacts.contains_key(p)) {
            bail!("{path}: unverified closure reference");
        }
        let dest = staged.temp_path("strict-receive")?;
        let mut nar = (&mut input).take(size);
        native::nar::restore(&mut nar, &dest)?;
        if nar.limit() != 0 || hash(&dest)? != (digest.to_owned(), size) {
            bail!("{path}: received NAR differs from build evidence");
        }
        pending.insert(
            path.clone(),
            (
                dest,
                native::Record {
                    path: path.clone(),
                    nar_hash: digest.into(),
                    nar_size: size,
                    references,
                    ca: None,
                    deriver: None,
                    sigs: Vec::new(),
                },
            ),
        );
    }
    if !input.fill_buf()?.is_empty() {
        bail!("trailing data after the verified closure");
    }
    while !pending.is_empty() {
        let ready: Vec<_> = pending
            .iter()
            .filter(|(p, (_, r))| {
                r.references
                    .iter()
                    .all(|i| i == *p || !pending.contains_key(i))
            })
            .map(|(p, _)| p.clone())
            .collect();
        if ready.is_empty() {
            bail!("verified closure contains a reference cycle");
        }
        for path in ready {
            let (file, record) = pending.remove(&path).unwrap();
            staged.commit(&file, &record)?;
        }
    }
    let manifest = check_contents(&staged, system, &evidence)?;
    if manifest["os"].as_str() != Some(std::env::consts::OS) {
        bail!("{system}: generation targets a different operating system");
    }
    let target = native::Store::new(root);
    native::gc::hold_shared(&target);
    let closure = native::cache::topo(&staged, &artifacts.keys().cloned().collect::<Vec<_>>())?;
    for path in &closure {
        copy_verified(
            &staged.real(path),
            &target,
            &staged.record(path)?.context("missing checked record")?,
        )?;
    }
    check_activation(root, system, Some(&evidence))?;
    crate::record_system_closure(&target, system, &closure)?;
    crate::activate_system(&target, system, boot, false)
}

pub fn send(store: &native::Store, evidence: &Json, mut out: impl std::io::Write) -> Result<()> {
    if evidence["signatures"]
        .as_array()
        .is_none_or(|s| s.is_empty())
    {
        bail!(
            "strict SSH switch needs ENEWALD_PURITY_SIGNING_KEY and a receiver that trusts its public key"
        );
    }
    serde_json::to_writer(&mut out, evidence)?;
    out.write_all(b"\n")?;
    for path in evidence["closure"]
        .as_object()
        .context("missing closure evidence")?
        .keys()
    {
        native::nar::dump(&store.real(path), &mut out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock;

    #[test]
    fn machine_policy_requires_matching_rebuild_and_signature() -> Result<()> {
        let tmp = Workspace::new()?;
        let key = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
        let secret = tmp.0.join("key");
        fs::write(
            &secret,
            format!("test:{}", lock::base64(&key.to_keypair_bytes())),
        )?;
        let minimum = Minimum {
            strict: true,
            reproducible: true,
            trusted_keys: vec![format!(
                "test:{}",
                lock::base64(key.verifying_key().as_bytes())
            )],
        };
        let system = "/nix/store/11111111111111111111111111111111-system";
        let evidence = json!({ "kind": "enewald-purity", "version": VERSION, "outputs": [system],
            "policy": { "purity": "strict", "reproducibility": "required" },
            "closure": { (system): { "narHash": "expected" } }, "rebuilds": { (system): "expected" } });
        assert!(validate_evidence(system, &evidence, &minimum, true).is_err());
        let signed = crate::claims::sign(&evidence, &secret)?;
        validate_evidence(system, &signed, &minimum, true)?;
        let mut bad = evidence;
        bad["rebuilds"][system] = json!("different");
        assert!(
            validate_evidence(system, &crate::claims::sign(&bad, &secret)?, &minimum, true)
                .is_err()
        );
        Ok(())
    }
}
