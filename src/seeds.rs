//! Binary seeds: the prebuilt binaries a build graph trusts (bootstrap2.md,
//! Phases 0 and 6-7). Everything else in a nixpkgs graph is built from source;
//! sources are fixed-output too, but they're source. The seeds are a function
//! of the nixpkgs pin, so they are recorded as derived data
//! (`bootstrap/seeds/<system>.json`): a nixpkgs bump that changes a seed then
//! shows as a diff.
//!
//! The rule is curated, not a heuristic over every fetch:
//! - `stdenv`: the stdenv bootstrap tools (and busybox / unpack), fetched by
//!   `builtin:fetchurl` from tarballs.nixos.org/stdenv/.
//! - `rust`: rustc's binary bootstrap compiler (`rust-<version>-<triple>.tar.*`;
//!   the source tarball is `rustc-<version>-src`).
//! - `unknown`: any other fetch named like a bootstrap, which needs a look (and
//!   a rule here).

use crate::drv::Graph;
use serde_json::{Value as Json, json};

#[derive(Debug, Clone, PartialEq)]
pub struct Seed {
    pub kind: &'static str,
    pub name: String,
    pub url: Option<String>,
    /// SRI hash of the fetched file (`flat`) or tree (`nar`).
    pub hash: String,
    pub mode: &'static str,
    pub drv: String,
}

impl Seed {
    pub fn to_json(&self) -> Json {
        json!({ "kind": self.kind, "name": self.name, "url": self.url, "hash": self.hash, "mode": self.mode, "drv": self.drv })
    }
}

/// A fetcher's URL: plain env (`url`, `urls`) or structured attrs (`__json`).
fn url_of(env: &std::collections::BTreeMap<String, String>) -> Option<String> {
    if let Some(u) = env.get("url").filter(|u| !u.is_empty()) {
        return Some(u.clone());
    }
    if let Some(u) = env.get("urls").and_then(|u| u.split_whitespace().next()) {
        return Some(u.to_string());
    }
    let j: Json = serde_json::from_str(env.get("__json")?).ok()?;
    match (&j["url"], &j["urls"]) {
        (Json::String(u), _) if !u.is_empty() => Some(u.clone()),
        (_, Json::Array(a)) => a.first().and_then(Json::as_str).map(str::to_string),
        _ => None,
    }
}

/// `rust-1.98.1-aarch64-unknown-linux-gnu.tar.gz`, not `rustc-1.98.1-src.tar.gz`.
fn is_rust_binary(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("rust-") else { return false };
    rest.starts_with(|c: char| c.is_ascii_digit())
        && !rest.contains("-src")
        && [".tar.gz", ".tar.xz"].iter().any(|e| name.ends_with(e))
}

fn kind(name: &str, builder: &str, url: Option<&str>) -> Option<&'static str> {
    let url = url.unwrap_or("");
    if builder == "builtin:fetchurl" && url.contains("tarballs.nixos.org/stdenv/") {
        return Some("stdenv");
    }
    if is_rust_binary(name) {
        return Some("rust");
    }
    // Vendored sources of a tool called *-bootstrap are still source.
    let looks = |s: &str| s.contains("bootstrap") && !s.contains("vendor") && !s.contains("-src");
    // Names only: URLs mention bootstrap for sources too (Apple's bootstrap_cmds).
    if looks(name) {
        return Some("unknown");
    }
    None
}

pub fn find(g: &Graph) -> Vec<Seed> {
    let mut out: Vec<Seed> = g
        .iter()
        .filter_map(|(path, d)| {
            let (algo, hex) = d.output_hash.as_ref()?;
            let url = url_of(&d.env);
            let kind = kind(&d.name, &d.builder, url.as_deref())?;
            let (mode, algo) = match algo.strip_prefix("r:") {
                Some(a) => ("nar", a),
                None => ("flat", algo.as_str()),
            };
            let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
            Some(Seed {
                kind,
                name: d.name.clone(),
                url,
                hash: format!("{algo}-{}", crate::lock::base64(&bytes)),
                mode,
                drv: path.clone(),
            })
        })
        .collect();
    out.sort_by(|a, b| (a.kind, &a.name, &a.hash).cmp(&(b.kind, &b.name, &b.hash)));
    out.dedup_by(|a, b| a.kind == b.kind && a.name == b.name && a.hash == b.hash);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_seeds() {
        let ts = "http://tarballs.nixos.org/stdenv/aarch64-unknown-linux-gnu/a1b/bootstrap-tools.tar.xz";
        assert_eq!(kind("bootstrap-tools.tar.xz", "builtin:fetchurl", Some(ts)), Some("stdenv"));
        assert_eq!(kind("busybox", "builtin:fetchurl", Some(ts)), Some("stdenv"));
        assert_eq!(kind("rust-1.98.1-aarch64-unknown-linux-gnu.tar.gz", "builtin", None), Some("rust"));
        assert_eq!(kind("rustc-1.98.1-src.tar.gz", "builtin", None), None);
        assert_eq!(kind("rust-src-1.98.1.tar.gz", "builtin", None), None);
        assert_eq!(kind("cargo-auditable-bootstrap-0.7.5-vendor-staging", "x", None), None);
        assert_eq!(kind("ghc-9.6.6-bootstrap-aarch64.tar.xz", "x", None), Some("unknown"));
        let apple = "https://github.com/apple-oss-distributions/bootstrap_cmds/archive/bootstrap_cmds-138.tar.gz";
        assert_eq!(kind("source", "builtin:fetchurl", Some(apple)), None);
        assert_eq!(kind("hello-2.12.tar.gz", "builtin:fetchurl", Some("https://ftp.gnu.org/hello.tar.gz")), None);
    }

    #[test]
    fn url_from_structured_attrs() {
        let env = [("__json".to_string(), r#"{"urls":["https://static.rust-lang.org/dist/x.tar.gz"]}"#.to_string())].into();
        assert_eq!(url_of(&env).as_deref(), Some("https://static.rust-lang.org/dist/x.tar.gz"));
    }
}
