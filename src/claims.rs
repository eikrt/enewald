//! Claims (bootstrap2.md, Phase 4; binarycache.md, Phase 3). A grafted output
//! was never built: the executor asserted it equals what building would give,
//! from a twin's output and the equivalence of the changed inputs. A claim
//! records that assertion: which derivation, which twin, which level, which
//! inputs, which rewrites. The executor writes one per grafted output to
//! `~/.cache/enewald/claims/<hash>.json`. `publish` signs them with the cache's
//! key and puts them next to the narinfos (`claims/<hash>.json`), so a wrong
//! graft can be found and revoked later. Nix clients never read claims.
//!
//! Signatures are ed25519 with the cache's Nix signing key, over the claim's
//! JSON without `signatures` (serde_json sorts keys, so the bytes are
//! canonical): `"signatures": ["<key name>:<base64>"]`.

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{Map, Value as Json, json};
use std::path::{Path, PathBuf};

fn local_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(base.join("enewald").join("claims"))
}

/// `/nix/store/<hash>-name` -> `<hash>`
pub fn hash_part(path: &str) -> &str {
    let b = crate::store::basename(path);
    &b[..32.min(b.len())]
}

/// Record a claim for one output (best effort: a claim that can't be written
/// only weakens the audit trail; the graft itself is valid).
pub fn record(claim: Json) {
    let (Some(dir), Some(path)) = (local_dir(), claim["path"].as_str()) else { return };
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join(format!("{}.json", hash_part(path))), serde_json::to_vec_pretty(&claim).unwrap_or_default());
}

/// The local claim for a store path, if the executor grafted it here.
pub fn local(path: &str) -> Option<Json> {
    let f = local_dir()?.join(format!("{}.json", hash_part(path)));
    serde_json::from_slice(&std::fs::read(f).ok()?).ok()
}

/// A claim for an executor graft; `twin` is (derivation, output path).
pub fn graft_claim(path: &str, output: &str, drv: &str, twin: (&str, &str), level: &str, inputs: Json, rewrites: Json) -> Json {
    let (twin_drv, twin_path) = twin;
    json!({
        "kind": "graft",
        "path": path, "output": output, "drv": drv,
        "twin": { "drv": twin_drv, "path": twin_path },
        "level": level,
        "changedInputs": inputs,
        "rewrites": rewrites,
        "time": now(),
        "enewald": env!("CARGO_PKG_VERSION"),
    })
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn unsigned_bytes(claim: &Json) -> Vec<u8> {
    let mut c = claim.clone();
    if let Json::Object(m) = &mut c {
        m.remove("signatures");
    }
    serde_json::to_vec(&c).unwrap_or_default()
}

fn read_secret(file: &Path) -> Result<(String, SigningKey)> {
    let text = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let (name, b64) = text.trim().split_once(':').context("secret key: expected name:base64")?;
    let bytes = crate::lock::base64_decode(b64)?;
    let arr: [u8; 64] = bytes.as_slice().try_into().map_err(|_| anyhow::anyhow!("secret key: expected 64 bytes"))?;
    Ok((name.to_string(), SigningKey::from_keypair_bytes(&arr).map_err(|e| anyhow::anyhow!("secret key: {e}"))?))
}

/// Add a signature by the secret key in `file` (replacing one by the same key).
pub fn sign(claim: &Json, file: &Path) -> Result<Json> {
    let (name, key) = read_secret(file)?;
    let sig = key.sign(&unsigned_bytes(claim));
    let mut c = claim.clone();
    let Json::Object(m) = &mut c else { bail!("a claim is a JSON object") };
    let mut sigs: Vec<Json> = m
        .get("signatures")
        .and_then(Json::as_array)
        .map(|a| a.iter().filter(|s| !s.as_str().is_some_and(|s| s.starts_with(&format!("{name}:")))).cloned().collect())
        .unwrap_or_default();
    sigs.push(json!(format!("{name}:{}", crate::lock::base64(&sig.to_bytes()))));
    m.insert("signatures".into(), Json::Array(sigs));
    Ok(c)
}

/// Is the claim signed by one of `public_keys` (`name:base64`)? Names the key.
pub fn verify(claim: &Json, public_keys: &[String]) -> Result<String> {
    let msg = unsigned_bytes(claim);
    for s in claim["signatures"].as_array().into_iter().flatten().filter_map(Json::as_str) {
        let Some((name, sig_b64)) = s.split_once(':') else { continue };
        let Some(pk) = public_keys.iter().find_map(|k| k.strip_prefix(&format!("{name}:"))) else { continue };
        let pk: [u8; 32] = crate::lock::base64_decode(pk)?.as_slice().try_into().map_err(|_| anyhow::anyhow!("public key {name}: expected 32 bytes"))?;
        let sig: [u8; 64] = crate::lock::base64_decode(sig_b64)?.as_slice().try_into().map_err(|_| anyhow::anyhow!("signature: expected 64 bytes"))?;
        let vk = VerifyingKey::from_bytes(&pk).map_err(|e| anyhow::anyhow!("public key {name}: {e}"))?;
        if vk.verify(&msg, &Signature::from_bytes(&sig)).is_ok() {
            return Ok(name.to_string());
        }
    }
    bail!("no valid signature by {}", public_keys.join(", "))
}

/// A signed record that a published path is withdrawn (keyed by its NAR hash,
/// so a rebuilt, different output under the same path can be published again).
pub fn revocation(path: &str, nar_hash: &str, reason: &str, dependents: &[String]) -> Json {
    let mut m = Map::new();
    m.insert("kind".into(), json!("revocation"));
    m.insert("path".into(), json!(path));
    m.insert("narHash".into(), json!(nar_hash));
    m.insert("reason".into(), json!(reason));
    m.insert("dependents".into(), json!(dependents));
    m.insert("time".into(), json!(now()));
    Json::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let dir = std::env::temp_dir().join(format!("enewald-claims-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let seed = [7u8; 32];
        let key = SigningKey::from_bytes(&seed);
        let secret = dir.join("k.sec");
        std::fs::write(&secret, format!("k-1:{}", crate::lock::base64(&key.to_keypair_bytes()))).unwrap();
        let public = format!("k-1:{}", crate::lock::base64(key.verifying_key().as_bytes()));

        let c = graft_claim("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x", "out", "/nix/store/b.drv", ("/nix/store/c.drv", "/nix/store/d"), "abi", json!([]), json!({}));
        let s = sign(&c, &secret).unwrap();
        assert_eq!(verify(&s, std::slice::from_ref(&public)).unwrap(), "k-1");
        // Signing again with the same key replaces its signature.
        assert_eq!(sign(&s, &secret).unwrap()["signatures"].as_array().unwrap().len(), 1);
        // Tampered: rejected.
        let mut t = s.clone();
        t["level"] = json!("identical");
        assert!(verify(&t, std::slice::from_ref(&public)).is_err());
        // Another key: rejected.
        let other = format!("k-1:{}", crate::lock::base64(SigningKey::from_bytes(&[8u8; 32]).verifying_key().as_bytes()));
        assert!(verify(&s, &[other]).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
