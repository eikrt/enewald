//! Nix derivation (`.drv`) files: the ATerm format Nix writes on instantiation.
//!
//! ```text
//! Derive([("out","/nix/store/…-name","","")],          outputs: name, path, hash algo, hash
//!        [("/nix/store/…-dep.drv",["out","dev"])],       input derivations + requested outputs
//!        ["/nix/store/…-source"],                        input sources
//!        "aarch64-linux","/nix/store/…-bash/bin/bash",   system, builder
//!        ["-e","…"],                                     builder args
//!        [("name","value"),…])                           environment
//! ```
//!
//! Only what the executor needs is kept: outputs, input derivations, input
//! sources, system and the `name` from the environment.
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drv {
    /// output name -> store path ("" for floating content-addressed outputs)
    pub outputs: BTreeMap<String, String>,
    /// input derivation path -> requested output names
    pub input_drvs: BTreeMap<String, BTreeSet<String>>,
    pub input_srcs: BTreeSet<String>,
    pub system: String,
    pub builder: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub name: String,
    /// Fixed-output derivation (fetchers): its output never depends on inputs.
    pub fixed_output: bool,
    /// For a fixed-output derivation: (algorithm as in the .drv, e.g.
    /// `r:sha256` for a NAR hash or `sha256` for a flat file; hash in hex).
    pub output_hash: Option<(String, String)>,
}

/// derivation path -> parsed derivation, for a whole build graph
pub type Graph = BTreeMap<String, Drv>;

pub fn parse(text: &str) -> Result<Drv> {
    parse_with(text, false)
}

pub fn parse_with(text: &str, strict: bool) -> Result<Drv> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    p.lit("Derive(")?;
    let mut outputs = BTreeMap::new();
    let mut fixed_output = false;
    let mut output_hash = None;
    p.list(|p| {
        p.lit("(")?;
        let name = p.string()?;
        p.lit(",")?;
        let path = p.string()?;
        p.lit(",")?;
        let algo = p.string()?;
        p.lit(",")?;
        let hash = p.string()?;
        p.lit(")")?;
        if !algo.is_empty() && !hash.is_empty() {
            fixed_output = true;
            output_hash = Some((algo, hash));
        }
        outputs.insert(name, path);
        Ok(())
    })?;
    p.lit(",")?;
    let mut input_drvs = BTreeMap::new();
    p.list(|p| {
        p.lit("(")?;
        let path = p.string()?;
        p.lit(",")?;
        // Plain: ["out"]. Dynamic derivations: (["out"],[…]); keep the outputs.
        let mut outs = BTreeSet::new();
        let dynamic = p.peek() == Some(b'(');
        if dynamic {
            if strict { bail!("strict builds do not support dynamic derivations"); }
            p.lit("(")?;
        }
        p.list(|p| {
            outs.insert(p.string()?);
            Ok(())
        })?;
        if dynamic {
            p.skip_balanced(b'(', b')')?;
            p.lit(")")?;
        }
        p.lit(")")?;
        input_drvs.insert(path, outs);
        Ok(())
    })?;
    p.lit(",")?;
    let mut input_srcs = BTreeSet::new();
    p.list(|p| {
        input_srcs.insert(p.string()?);
        Ok(())
    })?;
    p.lit(",")?;
    let system = p.string()?;
    p.lit(",")?;
    let builder = p.string()?;
    p.lit(",")?;
    let mut args = Vec::new();
    p.list(|p| {
        args.push(p.string()?);
        Ok(())
    })?;
    p.lit(",")?;
    let mut env = BTreeMap::new();
    p.list(|p| {
        p.lit("(")?;
        let k = p.string()?;
        p.lit(",")?;
        let v = p.string()?;
        p.lit(")")?;
        env.insert(k, v);
        Ok(())
    })?;
    p.lit(")")?;
    let name = env.get("name").cloned().unwrap_or_default();
    Ok(Drv { outputs, input_drvs, input_srcs, system, builder, args, env, name, fixed_output, output_hash })
}

pub fn read(path: &str) -> Result<Drv> {
    let text = std::fs::read_to_string(crate::native::real_path(path)).with_context(|| format!("reading {path}"))?;
    let mut d = parse(&text).with_context(|| format!("parsing {path}"))?;
    // __structuredAttrs derivations keep `name` inside a JSON blob: the store
    // name of the .drv is the same string.
    if d.name.is_empty() {
        d.name = store_name(path).to_string();
    }
    Ok(d)
}

/// The derivations reachable from `roots` through input derivations.
pub fn load_graph<'a>(roots: impl IntoIterator<Item = &'a str>) -> Result<Graph> {
    load_graph_with(roots, read)
}

pub fn load_graph_with<'a>(roots: impl IntoIterator<Item = &'a str>, read: impl Fn(&str) -> Result<Drv>) -> Result<Graph> {
    let mut g = Graph::new();
    let mut todo: VecDeque<String> = roots.into_iter().map(str::to_string).collect();
    while let Some(p) = todo.pop_front() {
        if g.contains_key(&p) {
            continue;
        }
        let d = read(&p)?;
        todo.extend(d.input_drvs.keys().filter(|k| !g.contains_key(*k)).cloned());
        g.insert(p, d);
    }
    Ok(g)
}

/// `/nix/store/<32 hash chars>-<name>` -> `<name>` (also strips `.drv`).
pub fn store_name(path: &str) -> &str {
    let base = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or(path);
    let name = base.get(33..).unwrap_or(base);
    name.strip_suffix(".drv").unwrap_or(name)
}

/// Derivations in dependency order (inputs before dependents).
pub fn topo_order(g: &Graph) -> Vec<String> {
    let mut indeg: BTreeMap<&str, usize> = g.keys().map(|k| (k.as_str(), 0)).collect();
    let mut rdeps: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (k, d) in g {
        for i in d.input_drvs.keys().filter(|i| g.contains_key(*i)) {
            *indeg.get_mut(k.as_str()).unwrap() += 1;
            rdeps.entry(i.as_str()).or_default().push(k);
        }
    }
    let mut ready: VecDeque<&str> = indeg.iter().filter(|(_, n)| **n == 0).map(|(k, _)| *k).collect();
    let mut out = Vec::with_capacity(g.len());
    while let Some(k) = ready.pop_front() {
        out.push(k.to_string());
        for r in rdeps.get(k).into_iter().flatten() {
            let n = indeg.get_mut(r).unwrap();
            *n -= 1;
            if *n == 0 {
                ready.push_back(r);
            }
        }
    }
    out
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn lit(&mut self, l: &str) -> Result<()> {
        if self.s[self.i..].starts_with(l.as_bytes()) {
            self.i += l.len();
            Ok(())
        } else {
            bail!("expected {l:?} at byte {}", self.i)
        }
    }
    fn string(&mut self) -> Result<String> {
        self.lit("\"")?;
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => bail!("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    break;
                }
                Some(b'\\') => {
                    let c = *self.s.get(self.i + 1).context("dangling escape")?;
                    out.push(match c {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        c => c,
                    });
                    self.i += 2;
                }
                Some(c) => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        String::from_utf8(out).context("non-UTF-8 string in .drv")
    }
    fn list(&mut self, mut item: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        self.lit("[")?;
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(());
        }
        loop {
            item(self)?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(());
                }
                _ => bail!("expected ',' or ']' at byte {}", self.i),
            }
        }
    }
    /// Skip `,<anything balanced>` up to (not including) the closing paren of
    /// the enclosing tuple (the dynamic-derivation child map).
    fn skip_balanced(&mut self, open: u8, close: u8) -> Result<()> {
        let mut depth = 0usize;
        let mut in_str = false;
        while let Some(c) = self.peek() {
            if in_str {
                if c == b'\\' {
                    self.i += 1;
                } else if c == b'"' {
                    in_str = false;
                }
            } else if c == b'"' {
                in_str = true;
            } else if c == open || c == b'[' {
                depth += 1;
            } else if c == close || c == b']' {
                if depth == 0 {
                    return Ok(());
                }
                depth -= 1;
            }
            self.i += 1;
        }
        bail!("unbalanced input")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &str = r#"Derive([("out","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-2.12","",""),("doc","/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello-2.12-doc","","")],[("/nix/store/cccccccccccccccccccccccccccccccc-bash-5.2.drv",["out"]),("/nix/store/dddddddddddddddddddddddddddddddd-stdenv.drv",["dev","out"])],["/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-builder.sh"],"aarch64-linux","/nix/store/ffffffffffffffffffffffffffffffff-bash/bin/bash",["-e","/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-builder.sh"],[("buildPhase","echo \"hi\"\nmake\\t"),("name","hello-2.12"),("out","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-2.12")])"#;

    #[test]
    fn parses_outputs_inputs_and_escapes() {
        let d = parse(HELLO).unwrap();
        assert_eq!(d.name, "hello-2.12");
        assert_eq!(d.system, "aarch64-linux");
        assert_eq!(d.outputs.len(), 2);
        assert_eq!(d.outputs["doc"], "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello-2.12-doc");
        let stdenv = &d.input_drvs["/nix/store/dddddddddddddddddddddddddddddddd-stdenv.drv"];
        assert_eq!(stdenv.iter().collect::<Vec<_>>(), ["dev", "out"]);
        assert_eq!(d.input_srcs.len(), 1);
        assert!(!d.fixed_output);
    }

    #[test]
    fn fixed_output_and_dynamic_inputs() {
        let fod = r#"Derive([("out","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-src.tar.gz","sha256","abcd")],[("/nix/store/cccccccccccccccccccccccccccccccc-x.drv",(["out"],[("out",["a"])]))],[],"builtin","builtin:fetchurl",[],[("name","src.tar.gz")])"#;
        let d = parse(fod).unwrap();
        assert!(d.fixed_output);
        assert_eq!(d.input_drvs.values().next().unwrap().len(), 1);
    }

    #[test]
    fn store_names_and_topo_order() {
        assert_eq!(store_name("/nix/store/cccccccccccccccccccccccccccccccc-bash-5.2.drv"), "bash-5.2");
        let mk = |inputs: &[&str]| Drv {
            outputs: BTreeMap::new(),
            input_drvs: inputs.iter().map(|i| (i.to_string(), BTreeSet::from(["out".to_string()]))).collect(),
            input_srcs: BTreeSet::new(),
            system: String::new(),
            builder: String::new(),
            args: vec![],
            env: BTreeMap::new(),
            name: String::new(),
            fixed_output: false,
            output_hash: None,
        };
        let g: Graph = [("c", mk(&["a", "b"])), ("b", mk(&["a"])), ("a", mk(&[]))]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        assert_eq!(topo_order(&g), ["a", "b", "c"]);
    }

    #[test]
    #[ignore = "needs nix"]
    fn parses_real_derivations() {
        let out = std::process::Command::new("nix-instantiate")
            .args(["<nixpkgs>", "-A", "hello"])
            .output()
            .unwrap();
        let drv = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let g = load_graph([drv.as_str()]).unwrap();
        assert!(g[&drv].name.starts_with("hello-"));
        assert!(g.len() > 50, "hello's build graph has the whole stdenv");
        assert_eq!(topo_order(&g).last().unwrap(), &drv);
    }
}
