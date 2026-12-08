//! `enewald install`: the installer's front end (installer-tui.md). The
//! answers to an installer's questions become a config: a small, readable
//! `config.lua` that imports the template's `base` and the chosen modules,
//! next to a copy of the template (the live system's own config) and its
//! `enewald.lock`. That config is checked by evaluating it, then
//! `enewald-install <disk> <config>` builds and installs it.
//!
//! Every front end (the answers file now; prompts and a TUI later) fills
//! [`Answers`]; nothing past it knows which one ran.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value as Json};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// What the installer asked. Disk choices are install-time only (`disk`);
/// everything else ends up in the config.
#[derive(Debug, Clone, PartialEq)]
pub struct Answers {
    pub hostname: String,
    pub network: Network,
    /// A zoneinfo name (Europe/Helsinki); `None`: UTC.
    pub timezone: Option<String>,
    /// A vt(4) keymap (fi, us.dvorak), for the screen console.
    pub keymap: Option<String>,
    /// The system locale (fi_FI.UTF-8); `None`: C.
    pub locale: Option<String>,
    /// Keep the clock in time with NTP (default on).
    pub ntp: bool,
    /// The swap partition's size (4G); install-time only.
    pub swap: Option<String>,
    pub root: Root,
    pub user: Option<User>,
    /// Template modules (`modules/<name>.lua`) to import.
    pub modules: Vec<String>,
    /// Binary caches in place of the template's; `None` keeps them.
    pub substituters: Option<Vec<String>>,
    pub disk: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Network {
    Dhcp,
    /// A static IPv4 setup.
    Static { addr: String, gateway: Option<String>, dns: Vec<String>, iface: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Root {
    /// A crypt(3) hash, or `*` (locked: no password login).
    pub password: String,
    pub authorized_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub name: String,
    pub full_name: String,
    /// A crypt(3) hash, or `*`.
    pub password: String,
    /// In wheel (su, doas) and allowed to `enewald switch`.
    pub admin: bool,
    pub authorized_keys: Vec<String>,
}

/// The module a template offers: `modules/<name>.lua` whose first line is
/// `-- installer: <title>`.
#[derive(Debug, Clone, PartialEq)]
pub struct Module {
    pub name: String,
    pub title: String,
}

const ANSWER_FIELDS: &[&str] =
    &["hostname", "network", "timezone", "keymap", "locale", "ntp", "root", "user", "modules", "substituters", "disk", "swap"];
const NETWORK_FIELDS: &[&str] = &["addr", "gateway", "dns", "iface"];
const ROOT_FIELDS: &[&str] = &["password", "password_hash", "locked", "authorized_keys"];
const USER_FIELDS: &[&str] = &["name", "full_name", "password", "password_hash", "admin", "authorized_keys"];

fn check_fields(o: &Map<String, Json>, allowed: &[&str], at: &str) -> Result<()> {
    for k in o.keys() {
        if !allowed.contains(&k.as_str()) {
            bail!("answers: unknown field {at}{k} (fields: {})", allowed.join(", "));
        }
    }
    Ok(())
}

fn string(o: &Map<String, Json>, k: &str, at: &str) -> Result<Option<String>> {
    match o.get(k) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("answers: {at}{k} must be a string"),
    }
}

fn strings(o: &Map<String, Json>, k: &str, at: &str) -> Result<Option<Vec<String>>> {
    match o.get(k) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Array(a)) => a
            .iter()
            .map(|v| v.as_str().map(str::to_string).with_context(|| format!("answers: {at}{k} must be a list of strings")))
            .collect::<Result<Vec<_>>>()
            .map(Some),
        Some(_) => bail!("answers: {at}{k} must be a list of strings"),
    }
}

/// A password given as `password` (plain text, hashed here) or
/// `password_hash` (crypt(3)); `None` if neither.
fn password(o: &Map<String, Json>, at: &str) -> Result<Option<String>> {
    match (string(o, "password", at)?, string(o, "password_hash", at)?) {
        (Some(_), Some(_)) => bail!("answers: {at}password and {at}password_hash: give one"),
        (Some(p), None) => {
            if p.is_empty() {
                bail!("answers: {at}password is empty");
            }
            Ok(Some(hash_password(&p)?))
        }
        (None, Some(h)) => {
            if !(h.starts_with('$') || h == "*") || h.contains([':', '\n']) {
                bail!("answers: {at}password_hash must be a crypt(3) hash (e.g. `openssl passwd -6`) or '*'");
            }
            Ok(Some(h))
        }
        (None, None) => Ok(None),
    }
}

pub fn valid_name(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && s.len() <= 32
}

pub fn valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

pub fn valid_cidr(a: &str) -> bool {
    a.split_once('/').is_some_and(|(ip, len)| ip.parse::<std::net::Ipv4Addr>().is_ok() && len.parse::<u8>().is_ok_and(|l| (1..=32).contains(&l)))
}

pub fn valid_ipv4(a: &str) -> bool {
    a.parse::<std::net::Ipv4Addr>().is_ok()
}

pub fn valid_iface(i: &str) -> bool {
    i.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && i.chars().all(|c| c.is_ascii_alphanumeric()) && i.len() <= 15
}

pub fn valid_timezone(t: &str) -> bool {
    !(t.is_empty() || t.starts_with('/') || t.ends_with('/') || t.contains("//"))
        && t.chars().all(|c| c.is_ascii_alphanumeric() || "_+-/".contains(c))
}

pub fn valid_keymap(k: &str) -> bool {
    !(k.is_empty() || k.starts_with('.')) && k.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// A locale name: ll_CC.charset (fi_FI.UTF-8).
pub fn valid_locale(l: &str) -> bool {
    let Some((lang, cs)) = l.split_once('.') else { return false };
    let Some((ll, cc)) = lang.split_once('_') else { return false };
    (2..=3).contains(&ll.len())
        && ll.chars().all(|c| c.is_ascii_alphabetic())
        && cc.len() == 2
        && cc.chars().all(|c| c.is_ascii_uppercase())
        && !cs.is_empty()
        && cs.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn valid_size(w: &str) -> bool {
    let (num, unit) = w.split_at(w.find(|c: char| !c.is_ascii_digit()).unwrap_or(w.len()));
    !(num.is_empty() || num.starts_with('0')) && matches!(unit, "" | "K" | "M" | "G" | "T")
}

pub fn valid_disk(d: &str) -> bool {
    !d.is_empty() && d.chars().all(|c| c.is_ascii_alphanumeric())
}

impl Answers {
    /// Parse and check an answers file (JSON). Plain-text passwords are
    /// hashed here; only hashes leave this function.
    pub fn from_json(j: &Json) -> Result<Answers> {
        let o = j.as_object().context("answers: expected a JSON object")?;
        check_fields(o, ANSWER_FIELDS, "")?;
        let hostname = string(o, "hostname", "")?.unwrap_or_else(|| "enewald".into());
        if !valid_hostname(&hostname) {
            bail!("answers: hostname '{hostname}' is not a valid host name (letters, digits, '-', dot-separated)");
        }
        let network = match o.get("network") {
            None | Some(Json::Null) => Network::Dhcp,
            Some(Json::String(n)) if n == "dhcp" => Network::Dhcp,
            Some(Json::Object(n)) => {
                check_fields(n, NETWORK_FIELDS, "network.")?;
                let addr = string(n, "addr", "network.")?.context("answers: network.addr is required (192.168.1.10/24)")?;
                if !valid_cidr(&addr) {
                    bail!("answers: network.addr '{addr}' must be an IPv4 address with a prefix length (192.168.1.10/24)");
                }
                let gateway = string(n, "gateway", "network.")?;
                let dns = strings(n, "dns", "network.")?.unwrap_or_default();
                for a in gateway.iter().chain(&dns) {
                    if !valid_ipv4(a) {
                        bail!("answers: network: '{a}' is not an IPv4 address");
                    }
                }
                let iface = string(n, "iface", "network.")?;
                if let Some(i) = &iface
                    && !valid_iface(i)
                {
                    bail!("answers: network.iface '{i}' is not an interface name (vtnet0, em0)");
                }
                Network::Static { addr, gateway, dns, iface }
            }
            Some(n) => bail!("answers: network must be \"dhcp\" or a static setup {{ addr, gateway, dns, iface }}, not {n}"),
        };
        let timezone = string(o, "timezone", "")?;
        if let Some(t) = &timezone
            && !valid_timezone(t)
        {
            bail!("answers: timezone '{t}' is not a time zone name (Europe/Helsinki, UTC)");
        }
        let keymap = string(o, "keymap", "")?;
        if let Some(k) = &keymap
            && !valid_keymap(k)
        {
            bail!("answers: keymap '{k}' is not a keymap name (fi, us.dvorak)");
        }
        let locale = string(o, "locale", "")?;
        if let Some(l) = &locale
            && !valid_locale(l)
        {
            bail!("answers: locale '{l}' is not a locale name (fi_FI.UTF-8, en_US.UTF-8)");
        }
        let ntp = match o.get("ntp") {
            None | Some(Json::Null) => true,
            Some(Json::Bool(b)) => *b,
            Some(x) => bail!("answers: ntp must be true or false, not {x}"),
        };
        let swap = string(o, "swap", "")?;
        if let Some(w) = &swap
            && !valid_size(w)
        {
            bail!("answers: swap '{w}' must be a size like 4G (K, M, G or T)");
        }
        let user = match o.get("user") {
            None | Some(Json::Null) => None,
            Some(Json::Object(u)) => {
                check_fields(u, USER_FIELDS, "user.")?;
                let name = string(u, "name", "user.")?.context("answers: user.name is required")?;
                if !valid_name(&name) || name == "root" {
                    bail!("answers: user.name '{name}' is not a valid login (lowercase letters, digits, '_', '-'; not root)");
                }
                let admin = match u.get("admin") {
                    None => true,
                    Some(Json::Bool(b)) => *b,
                    Some(_) => bail!("answers: user.admin must be true or false"),
                };
                Some(User {
                    full_name: string(u, "full_name", "user.")?.unwrap_or_default(),
                    password: password(u, "user.")?.with_context(|| format!("answers: user {name} needs a password or password_hash"))?,
                    admin,
                    authorized_keys: strings(u, "authorized_keys", "user.")?.unwrap_or_default(),
                    name,
                })
            }
            Some(_) => bail!("answers: user must be an object"),
        };
        let root = match o.get("root") {
            None | Some(Json::Null) => Map::new(),
            Some(Json::Object(r)) => r.clone(),
            Some(_) => bail!("answers: root must be an object"),
        };
        check_fields(&root, ROOT_FIELDS, "root.")?;
        let locked = match root.get("locked") {
            None => None,
            Some(Json::Bool(b)) => Some(*b),
            Some(_) => bail!("answers: root.locked must be true or false"),
        };
        let root_password = match (password(&root, "root.")?, locked) {
            (Some(_), Some(true)) => bail!("answers: root.locked with a root password: give one"),
            (Some(p), _) => p,
            (None, Some(true)) => "*".into(),
            // No password asked for: locked, as Ubuntu does, when there is
            // an admin to use doas. Never an empty password (FreeBSD lets
            // root in without one).
            (None, _) if user.as_ref().is_some_and(|u| u.admin) => "*".into(),
            (None, _) => bail!("answers: root needs a password (root.password), or make the user an admin and leave root locked"),
        };
        let root = Root { password: root_password, authorized_keys: strings(&root, "authorized_keys", "root.")?.unwrap_or_default() };
        if root.password == "*" && root.authorized_keys.is_empty() && !user.as_ref().is_some_and(|u| u.admin && u.password != "*") {
            bail!("answers: nobody could become root: root is locked and there is no admin user with a password (or root ssh keys)");
        }
        let modules = strings(o, "modules", "")?.unwrap_or_default();
        let substituters = strings(o, "substituters", "")?;
        let disk = string(o, "disk", "")?;
        if let Some(d) = &disk
            && !valid_disk(d)
        {
            bail!("answers: disk '{d}' is not a disk name (vtbd0, nda0, ada0, da0, ...)");
        }
        Ok(Answers { hostname, network, timezone, keymap, locale, ntp, swap, root, user, modules, substituters, disk })
    }
}

/// The modules a template offers, by name.
pub fn template_modules(template: &Path) -> Result<Vec<Module>> {
    let dir = template.join("modules");
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else { return Ok(out) };
    for e in rd {
        let p = e?.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".lua")) else { continue };
        let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        if let Some(title) = text.lines().next().and_then(|l| l.strip_prefix("-- installer:")) {
            out.push(Module { name: name.to_string(), title: title.trim().to_string() });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// A Lua string literal.
fn lua_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 || c == '\x7f' => o.push_str(&format!("\\{:03}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// A table key: bare if it's a Lua name, else `["..."]`.
fn lua_key(k: &str) -> String {
    const KEYWORDS: &[&str] = &[
        "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if", "in", "local", "nil", "not", "or",
        "repeat", "return", "then", "true", "until", "while",
    ];
    let name = k.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !KEYWORDS.contains(&k);
    if name { k.to_string() } else { format!("[{}]", lua_str(k)) }
}

fn lua_list(items: &[String]) -> String {
    if items.is_empty() {
        return "{}".into();
    }
    format!("{{ {} }}", items.iter().map(|s| lua_str(s)).collect::<Vec<_>>().join(", "))
}

/// The config.lua the answers make.
pub fn config_lua(a: &Answers, modules: &[Module]) -> Result<String> {
    for m in &a.modules {
        if !modules.iter().any(|x| &x.name == m) {
            let offered: Vec<&str> = modules.iter().map(|x| x.name.as_str()).collect();
            bail!("answers: no module '{m}' in the template (it offers: {})", if offered.is_empty() { "none".into() } else { offered.join(", ") });
        }
    }
    let mut imports = vec!["base".to_string()];
    imports.extend(a.modules.iter().map(|m| format!("modules/{m}")));
    let mut s = String::new();
    s.push_str("-- This machine's config, written by `enewald install` from the installer's\n");
    s.push_str("-- answers. Edit it, then run `enewald switch` (as root) to apply.\n");
    s.push_str("return std.system {\n");
    s.push_str(&format!("  imports = {},\n", lua_list(&imports)));
    s.push_str("  image = {\n");
    s.push_str(&format!("    hostname = {},\n", lua_str(&a.hostname)));
    match &a.network {
        Network::Dhcp => s.push_str("    network = \"dhcp\",\n"),
        Network::Static { addr, gateway, dns, iface } => {
            s.push_str(&format!("    network = {{ addr = {}", lua_str(addr)));
            if let Some(g) = gateway {
                s.push_str(&format!(", gateway = {}", lua_str(g)));
            }
            if !dns.is_empty() {
                s.push_str(&format!(", dns = {}", lua_list(dns)));
            }
            if let Some(i) = iface {
                s.push_str(&format!(", iface = {}", lua_str(i)));
            }
            s.push_str(" },\n");
        }
    }
    if let Some(t) = &a.timezone {
        s.push_str(&format!("    timezone = {},\n", lua_str(t)));
    }
    if let Some(k) = &a.keymap {
        s.push_str(&format!("    keymap = {},\n", lua_str(k)));
    }
    if let Some(l) = &a.locale {
        s.push_str(&format!("    locale = {},\n", lua_str(l)));
    }
    if a.ntp {
        s.push_str("    ntp = true, -- openntpd, from pool.ntp.org\n");
    }
    if a.root.password == "*" {
        s.push_str("    -- locked: no password login for root");
        s.push_str(if a.user.as_ref().is_some_and(|u| u.admin) { " (the admin user has doas)\n" } else { "\n" });
    }
    s.push_str(&format!("    root_password = {},\n", lua_str(&a.root.password)));
    if !a.root.authorized_keys.is_empty() {
        s.push_str(&format!("    authorized_keys = {},\n", lua_list(&a.root.authorized_keys)));
    }
    if let Some(u) = &a.user {
        s.push_str("    users = {\n");
        s.push_str(&format!("      {} = {{\n", lua_key(&u.name)));
        s.push_str("        uid = 1000,\n");
        if !u.full_name.is_empty() {
            s.push_str(&format!("        description = {},\n", lua_str(&u.full_name)));
        }
        if u.admin {
            s.push_str("        groups = { \"wheel\", \"operator\" },\n");
        }
        s.push_str(&format!("        password = {},\n", lua_str(&u.password)));
        if !u.authorized_keys.is_empty() {
            s.push_str(&format!("        authorized_keys = {},\n", lua_list(&u.authorized_keys)));
        }
        s.push_str("      },\n    },\n");
        if u.admin {
            s.push_str("    -- may `enewald switch` this machine (doas, no password)\n");
            s.push_str(&format!("    switch_users = {},\n", lua_list(std::slice::from_ref(&u.name))));
        }
    }
    if let Some(subs) = &a.substituters {
        s.push_str(&format!("    substituters = std.mkForce({}),\n", lua_list(subs)));
    }
    s.push_str("  },\n}\n");
    Ok(s)
}

/// The template's files: tracked ones if it's in a git tree (as
/// `std.source` sees it), else all but `.git`.
fn template_files(template: &Path) -> Result<Vec<PathBuf>> {
    let out = std::process::Command::new("git").arg("-C").arg(template).args(["ls-files", "-z", "--", "."]).output();
    if let Ok(o) = out
        && o.status.success()
        && !o.stdout.is_empty()
    {
        return Ok(o.stdout.split(|b| *b == 0).filter(|f| !f.is_empty()).map(|f| PathBuf::from(String::from_utf8_lossy(f).into_owned())).collect());
    }
    let mut files = Vec::new();
    fn walk(base: &Path, rel: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
        for e in std::fs::read_dir(base.join(rel))? {
            let e = e?;
            let name = e.file_name();
            if name == ".git" {
                continue;
            }
            let r = rel.join(&name);
            if e.file_type()?.is_dir() {
                walk(base, &r, files)?;
            } else {
                files.push(r);
            }
        }
        Ok(())
    }
    walk(template, Path::new(""), &mut files)?;
    files.sort();
    Ok(files)
}

fn git(dir: &Path, args: &[&str]) -> Result<()> {
    let st = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "init.defaultBranch=main"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdout(std::process::Stdio::null())
        .status()
        .context("running git")?;
    if !st.success() {
        bail!("git {} in {} failed", args.join(" "), dir.display());
    }
    Ok(())
}

/// Write the config the answers make into `out` (created; must be empty):
/// the template's files, its `enewald.lock` (or the one above it), and the
/// generated `config.lua`, staged in a git tree so `std.source` sees them.
pub fn write_config(a: &Answers, template: &Path, out: &Path) -> Result<()> {
    if !template.join("base.lua").exists() {
        bail!("{}: not an installer template (no base.lua)", template.display());
    }
    let lua = config_lua(a, &template_modules(template)?)?;
    if out.exists() && std::fs::read_dir(out)?.next().is_some() {
        bail!("{}: exists and is not empty", out.display());
    }
    std::fs::create_dir_all(out)?;
    for f in template_files(template)? {
        let (src, dst) = (template.join(&f), out.join(&f));
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::copy(&src, &dst).with_context(|| format!("copying {}", src.display()))?;
    }
    if !out.join(crate::lock::FILE).exists() {
        let lock = crate::lock::find(template).with_context(|| format!("no {} in or above {}", crate::lock::FILE, template.display()))?;
        std::fs::copy(&lock, out.join(crate::lock::FILE))?;
    }
    std::fs::write(out.join("config.lua"), lua)?;
    git(out, &["init", "-q"])?;
    git(out, &["add", "-A"])?;
    Ok(())
}

/// Write the config the answers make into `out` and evaluate it: the whole
/// config is checked before any disk is touched. Returns the image spec.
pub fn prepare(a: &Answers, template: &Path, out: &Path) -> Result<Json> {
    write_config(a, template, out)?;
    let recipes = crate::lock::find(out)
        .and_then(|f| crate::lock::Lock::read(&f).ok().and_then(|l| l.recipes.map(|pin| crate::lua::RecipeCollection::Locked { pin, lock_file: f })));
    let args = crate::lua::EvalArgs { recipes, ..Default::default() };
    let ev = crate::lua::evaluate_with(crate::lua::Source::Dir(out.to_path_buf()), "config", crate::lua::Limits::default(), &args)
        .with_context(|| format!("the config written from the answers ({}) does not evaluate", out.join("config.lua").display()))?;
    Ok(ev.spec["image"].clone())
}

/// Where to fetch ssh keys from, if `s` names a source rather than a key:
/// `gh:<user>` (GitHub's published keys) or an http(s) URL.
pub fn key_source(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(u) = s.strip_prefix("gh:") {
        let ok = !u.is_empty() && u.len() <= 39 && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        return ok.then(|| format!("https://github.com/{u}.keys"));
    }
    ((s.starts_with("https://") || s.starts_with("http://")) && !s.contains(char::is_whitespace)).then(|| s.to_string())
}

/// The ssh public keys in a keys file (one per line, as GitHub serves
/// them, or an authorized_keys file without options).
pub fn parse_keys(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter(|l| crate::install_prompt::ssh_key(l).is_ok())
        .map(str::to_string)
        .collect()
}

fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(8)))
        .http_status_as_error(false)
        .user_agent("enewald-install")
        .build()
        .into()
}

/// Fetch the keys a source (see [`key_source`]) publishes.
pub fn fetch_keys(src: &str) -> std::result::Result<Vec<String>, String> {
    let url = key_source(src).ok_or_else(|| format!("{src}: not gh:<user> or an http(s) URL"))?;
    let mut resp = http().get(&url).call().map_err(|e| format!("{url}: {e}"))?;
    match resp.status().as_u16() {
        200 => {}
        404 => return Err(format!("{url}: not found")),
        s => return Err(format!("{url}: HTTP {s}")),
    }
    let body = resp.body_mut().read_to_string().map_err(|e| format!("{url}: {e}"))?;
    let keys = parse_keys(&body);
    if keys.is_empty() {
        return Err(format!("{url}: no ssh keys there"));
    }
    Ok(keys)
}

/// The binary caches the installed system will use: the answers', else
/// the config's (image.substituters).
pub fn cache_urls(a: &Answers, image: &Json) -> Vec<String> {
    match &a.substituters {
        Some(s) => s.clone(),
        None => image["substituters"].as_array().into_iter().flatten().filter_map(|u| u.as_str().map(str::to_string)).collect(),
    }
}

/// Can each cache be reached (its nix-cache-info)? Installing substitutes
/// what the installer's store lacks, so an unreachable cache is worth
/// knowing about before the disk is erased.
pub fn check_caches(urls: &[String]) -> Vec<(String, std::result::Result<(), String>)> {
    let agent = http();
    let check = |u: &str| -> std::result::Result<(), String> {
        if let Some(d) = u.strip_prefix("file://") {
            let d = d.split('?').next().unwrap_or(d);
            return if Path::new(d).join("nix-cache-info").is_file() { Ok(()) } else { Err("no nix-cache-info there".into()) };
        }
        let url = format!("{}/nix-cache-info", u.trim_end_matches('/'));
        match agent.get(&url).call() {
            Ok(r) if r.status().as_u16() == 200 => Ok(()),
            Ok(r) => Err(format!("HTTP {}", r.status().as_u16())),
            Err(e) => Err(e.to_string()),
        }
    };
    std::thread::scope(|s| {
        let hs: Vec<_> = urls.iter().map(|u| s.spawn(move || (u.clone(), check(u)))).collect();
        hs.into_iter().map(|h| h.join().expect("check")).collect()
    })
}

/// What installing the config takes, beyond the live system's store (which
/// enewald-install copies first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub download_paths: usize,
    pub download_bytes: u64,
    pub builds: usize,
    /// Why it can't be installed from here (builds this machine can't do).
    pub refusal: Option<String>,
}

impl Plan {
    pub fn describe(&self) -> String {
        if self.refusal.is_some() {
            return format!("CAN'T: {} build{} this machine can't do (publish the system from a builder first)",
                self.builds, if self.builds == 1 { "" } else { "s" });
        }
        let dl = if self.download_paths == 0 {
            "downloads nothing".to_string()
        } else {
            format!("downloads {} ({} store paths)", human_bytes(self.download_bytes), self.download_paths)
        };
        let b = match self.builds {
            0 => "builds nothing".to_string(),
            1 => "builds 1 derivation (this can take long)".to_string(),
            n => format!("builds {n} derivations (this can take long)"),
        };
        format!("{dl}, {b}")
    }
}

pub fn human_bytes(b: u64) -> String {
    match b {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{} MB", b >> 20),
        b if b >= 1 << 10 => format!("{} kB", b >> 10),
        b => format!("{b} bytes"),
    }
}

/// Can the plan be worked out here? On a live enewaldOS: a native store at
/// `/` with records (`/nix/var/enewald/db`), and enewald's own path.
pub fn can_plan() -> bool {
    std::env::var_os("ENEWALD_STORE_ROOT").is_none()
        && Path::new("/nix/var/enewald/db").is_dir()
        && crate::native::selected().is_some_and(|s| s.root == Path::new("/"))
}

/// Work out the plan for the config in `dir`: a dry run of its system
/// against the live store. The live store may be read-only (the ISO's),
/// and evaluating writes .drv files, so the dry run uses a scratch store
/// under `scratch` that borrows every live path (a link to it, and its
/// record): what is valid there is what is valid here.
pub fn plan(dir: &Path, scratch: &Path) -> Result<Plan> {
    plan_with(dir, scratch, |_| {})
}

/// [`plan`], telling `spawned` the dry run's pid (to stop it early).
pub fn plan_with(dir: &Path, scratch: &Path, spawned: impl FnOnce(u32)) -> Result<Plan> {
    let _ = std::fs::remove_dir_all(scratch);
    let (st, db) = (scratch.join("nix/store"), scratch.join("nix/var/enewald/db"));
    std::fs::create_dir_all(&st)?;
    std::fs::create_dir_all(&db)?;
    for e in std::fs::read_dir("/nix/store")? {
        let e = e?;
        std::os::unix::fs::symlink(e.path(), st.join(e.file_name()))?;
    }
    for e in std::fs::read_dir("/nix/var/enewald/db")? {
        let e = e?;
        std::os::unix::fs::symlink(e.path(), db.join(e.file_name()))?;
    }
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["build", "--dry-run", "--system-only", "--json"])
        .arg(dir.join("config.lua"))
        .env("ENEWALD_STORE_ROOT", scratch)
        .env_remove("ENEWALD_PROGRESS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // its own group: stopping it stops the evaluator under it too
        .process_group(0)
        .spawn()
        .context("running enewald build --dry-run")?;
    spawned(child.id());
    let out = child.wait_with_output();
    let _ = std::fs::remove_dir_all(scratch);
    let out = out?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect();
        bail!("working out what the install needs failed:\n{}", tail.join("\n"));
    }
    let j: Json = serde_json::from_slice(&out.stdout).context("enewald build --dry-run --json: not JSON")?;
    let p = &j["plan"];
    Ok(Plan {
        download_paths: p["download"]["paths"].as_u64().unwrap_or(0) as usize,
        download_bytes: p["download"]["bytes"].as_u64().unwrap_or(0),
        builds: p["builds"].as_u64().unwrap_or(0) as usize,
        refusal: p["refusal"].as_str().map(str::to_string),
    })
}

/// `enewald-install [-y] [--progress] [--swap SIZE] <disk> <dir>` for the
/// answers. (Options go before the disk: whatever follows the config is
/// passed on to enewald switch.)
pub fn install_command(a: &Answers, disk: &str, dir: &Path, yes: bool, progress: bool) -> std::process::Command {
    let mut c = std::process::Command::new("enewald-install");
    if yes {
        c.arg("-y");
    }
    if progress {
        c.arg("--progress");
    }
    if let Some(w) = &a.swap {
        c.args(["--swap", w]);
    }
    c.arg(disk).arg(dir);
    c
}

/// SHA-512 crypt (`$6$`, Drepper's spec), the format FreeBSD's crypt(3)
/// and the image's enewald-crypt use. `rounds` None: 5000, not written.
pub fn sha512_crypt(key: &[u8], salt: &str, rounds: Option<u32>) -> String {
    let salt = &salt.as_bytes()[..salt.len().min(16)];
    let r = rounds.map_or(5000, |r| r.clamp(1000, 999_999_999));
    let b = Sha512::new().chain_update(key).chain_update(salt).chain_update(key).finalize();
    let mut ctx = Sha512::new().chain_update(key).chain_update(salt);
    let mut n = key.len();
    while n > 64 {
        ctx.update(b);
        n -= 64;
    }
    ctx.update(&b[..n]);
    let mut n = key.len();
    while n > 0 {
        if n & 1 == 1 {
            ctx.update(b);
        } else {
            ctx.update(key);
        }
        n >>= 1;
    }
    let a = ctx.finalize();
    let mut dp = Sha512::new();
    for _ in 0..key.len() {
        dp.update(key);
    }
    let dp = dp.finalize();
    let p: Vec<u8> = dp.iter().cycle().take(key.len()).copied().collect();
    let mut ds = Sha512::new();
    for _ in 0..16 + a[0] as usize {
        ds.update(salt);
    }
    let ds = ds.finalize();
    let s: Vec<u8> = ds.iter().cycle().take(salt.len()).copied().collect();
    let mut c = a;
    for i in 0..r {
        let mut h = Sha512::new();
        if i & 1 == 1 { h.update(&p) } else { h.update(c) }
        if i % 3 != 0 {
            h.update(&s);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i & 1 == 1 { h.update(c) } else { h.update(&p) }
        c = h.finalize();
    }
    const B64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::from("$6$");
    if rounds.is_some() {
        out.push_str(&format!("rounds={r}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    let mut enc = |b2: u8, b1: u8, b0: u8, n: usize| {
        let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
        for _ in 0..n {
            out.push(B64[(w & 0x3f) as usize] as char);
            w >>= 6;
        }
    };
    let mut i = 0usize;
    let (mut j, mut k) = (21usize, 42usize);
    for _ in 0..21 {
        enc(c[i], c[j], c[k], 4);
        (i, j, k) = (j + 1, k + 1, i + 1);
    }
    enc(0, 0, c[63], 2);
    out
}

/// A crypt(3) hash of a password, with a fresh 16-character salt.
pub fn hash_password(p: &str) -> Result<String> {
    const SALT: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut raw = [0u8; 16];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut raw).context("reading /dev/urandom")?;
    let salt: String = raw.iter().map(|b| SALT[(b % 64) as usize] as char).collect();
    Ok(sha512_crypt(p.as_bytes(), &salt, None))
}

/// A summary of the answers for people.
pub fn summary(a: &Answers) -> BTreeMap<&'static str, String> {
    let mut m = BTreeMap::new();
    m.insert("hostname", a.hostname.clone());
    m.insert(
        "network",
        match &a.network {
            Network::Dhcp => "dhcp".into(),
            Network::Static { addr, gateway, .. } => format!("{addr}{}", gateway.as_ref().map(|g| format!(" via {g}")).unwrap_or_default()),
        },
    );
    m.insert("timezone", a.timezone.clone().unwrap_or_else(|| "UTC".into()));
    if let Some(k) = &a.keymap {
        m.insert("keymap", k.clone());
    }
    m.insert("locale", a.locale.clone().unwrap_or_else(|| "C".into()));
    m.insert("ntp", if a.ntp { "on" } else { "off" }.into());
    m.insert("swap", a.swap.clone().unwrap_or_else(|| "none".into()));
    m.insert("root", if a.root.password == "*" { "locked".into() } else { "password set".into() });
    m.insert(
        "user",
        a.user.as_ref().map_or("none".into(), |u| format!("{}{}", u.name, if u.admin { " (admin)" } else { "" })),
    );
    m.insert("modules", if a.modules.is_empty() { "none".into() } else { a.modules.join(", ") });
    m.insert("disk", a.disk.clone().unwrap_or_else(|| "(not chosen)".into()));
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn locale_ntp_and_key_sources() {
        for (l, ok) in [("fi_FI.UTF-8", true), ("ast_ES.UTF-8", true), ("fi_FI", false), ("fi_fi.UTF-8", false), ("fi_FI.UTF 8", false)] {
            assert_eq!(valid_locale(l), ok, "{l}");
        }
        let a = Answers::from_json(&json!({ "root": { "password": "pw" }, "locale": "fi_FI.UTF-8", "ntp": false })).unwrap();
        assert_eq!((a.locale.as_deref(), a.ntp), (Some("fi_FI.UTF-8"), false));
        let lua = config_lua(&a, &[]).unwrap();
        assert!(lua.contains("locale = \"fi_FI.UTF-8\"") && !lua.contains("ntp"), "{lua}");
        let a = Answers::from_json(&json!({ "root": { "password": "pw" } })).unwrap();
        assert!(a.ntp && config_lua(&a, &[]).unwrap().contains("ntp = true"), "NTP is on by default");
        assert!(Answers::from_json(&json!({ "root": { "password": "pw" }, "ntp": "yes" })).unwrap_err().to_string().contains("ntp must be"));
        assert!(Answers::from_json(&json!({ "root": { "password": "pw" }, "locale": "C" })).unwrap_err().to_string().contains("not a locale"));
        assert_eq!(key_source("gh:eino-k").as_deref(), Some("https://github.com/eino-k.keys"));
        assert_eq!(key_source("https://example.org/k").as_deref(), Some("https://example.org/k"));
        assert_eq!(key_source("gh:a/b"), None);
        assert_eq!(key_source("ssh-ed25519 AAAA x"), None);
        assert_eq!(parse_keys("ssh-ed25519 AAAA a\n\n# c\nnot a key\necdsa-sha2-nistp256 BBBB\n"), vec!["ssh-ed25519 AAAA a", "ecdsa-sha2-nistp256 BBBB"]);
    }

    #[test]
    fn caches_are_checked() {
        let dir = std::env::temp_dir().join(format!("enewald-cache-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("nix-cache-info"), "StoreDir: /nix/store\n").unwrap();
        // a port nothing listens on
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let urls = vec![format!("file://{}?compression=zstd", dir.display()), "file:///nonexistent".into(), format!("http://127.0.0.1:{port}")];
        let r = check_caches(&urls);
        assert!(r[0].1.is_ok() && r[1].1.is_err() && r[2].1.is_err(), "{r:?}");
        std::fs::remove_dir_all(dir).unwrap();
        let a = Answers::from_json(&json!({ "root": { "password": "pw" } })).unwrap();
        assert_eq!(cache_urls(&a, &json!({ "substituters": ["http://10.0.2.2:31180"] })), vec!["http://10.0.2.2:31180"]);
    }

    #[test]
    fn sha512_crypt_matches_the_spec() {
        // Test vectors from Drepper's "Unix crypt using SHA-256 and SHA-512".
        assert_eq!(
            sha512_crypt(b"Hello world!", "saltstring", None),
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        assert_eq!(
            sha512_crypt(b"Hello world!", "saltstringsaltstring", Some(10000)),
            "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."
        );
        // the demo user's hash in machines/enewaldos (`openssl passwd -6 -salt enewaldos enewald`)
        assert_eq!(
            sha512_crypt(b"enewald", "enewaldos", None),
            "$6$enewaldos$MQ5Xh4BiNVpzo1MESgRNKFXean79FbPSs73ffIPTq8wgHv5hWipAgKv4mupXkxaY0w9ra3yq3SbkXcizCOIoC/"
        );
        let h = hash_password("secret").unwrap();
        assert!(h.starts_with("$6$") && h.len() == 3 + 16 + 1 + 86, "{h}");
    }

    #[test]
    fn lua_strings_escape() {
        assert_eq!(lua_str("a\"b\\c\nd\x01"), "\"a\\\"b\\\\c\\nd\\001\"");
        assert_eq!(lua_key("eino"), "eino");
        assert_eq!(lua_key("web-admin"), "[\"web-admin\"]");
        assert_eq!(lua_key("end"), "[\"end\"]");
    }

    #[test]
    fn answers_are_checked() {
        let ok = json!({ "user": { "name": "eino", "password_hash": "$6$x$y" } });
        let a = Answers::from_json(&ok).unwrap();
        assert_eq!(a.root.password, "*", "root is locked when an admin exists");
        assert_eq!(a.hostname, "enewald");
        for (bad, msg) in [
            (json!({ "hostnme": "x" }), "unknown field hostnme"),
            (json!({ "hostname": "a_b" }), "not a valid host name"),
            (json!({}), "root needs a password"),
            (json!({ "user": { "name": "Eino", "password": "x" } }), "not a valid login"),
            (json!({ "user": { "name": "eino" } }), "needs a password"),
            (json!({ "root": { "password": "x", "password_hash": "$6$a$b" } }), "give one"),
            (json!({ "root": { "password_hash": "plain" } }), "crypt(3) hash"),
            (json!({ "root": { "locked": true }, "user": { "name": "eino", "password": "x", "admin": false } }), "nobody could become root"),
            (json!({ "network": "static" }), "must be \"dhcp\" or a static setup"),
            (json!({ "network": { "addr": "10.0.0.5" } }), "prefix length"),
            (json!({ "network": { "addr": "10.0.0.5/24", "gateway": "10.0.0" } }), "not an IPv4 address"),
            (json!({ "network": { "addr": "10.0.0.5/24", "mask": "x" } }), "unknown field network.mask"),
            (json!({ "timezone": "../etc/passwd" }), "not a time zone name"),
            (json!({ "keymap": "fi kbd" }), "not a keymap name"),
            (json!({ "swap": "4X" }), "size like 4G"),
            (json!({ "swap": "0G" }), "size like 4G"),
            (json!({ "root": { "password": "x" }, "disk": "/dev/vtbd0" }), "not a disk name"),
        ] {
            let e = Answers::from_json(&bad).unwrap_err().to_string();
            assert!(e.contains(msg), "{bad}: {e}");
        }
        let a = Answers::from_json(&json!({ "root": { "password": "pw" } })).unwrap();
        assert!(a.root.password.starts_with("$6$"), "plain passwords are hashed");
    }

    #[test]
    fn unknown_modules_are_refused() {
        let a = Answers::from_json(&json!({ "root": { "locked": true, "authorized_keys": ["k"] }, "modules": ["nope"] })).unwrap();
        let mods = [Module { name: "web".into(), title: "Web".into() }];
        let e = config_lua(&a, &mods).unwrap_err().to_string();
        assert!(e.contains("no module 'nope'") && e.contains("web"), "{e}");
    }

    /// Every kind of answer gives a config that evaluates against the
    /// enewaldOS template, with the answers where they belong.
    #[test]
    fn generated_configs_evaluate() {
        let template = Path::new(env!("CARGO_MANIFEST_DIR")).join("machines/enewaldos");
        let mods = template_modules(&template).unwrap();
        assert!(mods.iter().any(|m| m.name == "web"), "{mods:?}");
        let cases = [
            json!({ "hostname": "box", "user": { "name": "eino", "full_name": "Eino \"E\" K", "password_hash": "$6$s$h",
                    "authorized_keys": ["ssh-ed25519 AAA u@h"] }, "modules": ["web"] }),
            json!({ "root": { "password_hash": "$6$r$h", "authorized_keys": ["ssh-ed25519 BBB r@h"] },
                    "network": { "addr": "10.0.2.15/24", "gateway": "10.0.2.2", "dns": ["10.0.2.3"] },
                    "timezone": "Europe/Helsinki", "keymap": "fi", "swap": "2G" }),
            json!({ "root": { "password": "pw" }, "user": { "name": "web-guest", "password": "pw", "admin": false },
                    "substituters": ["https://cache.example"] }),
        ];
        for (i, c) in cases.iter().enumerate() {
            let a = Answers::from_json(c).unwrap();
            let dir = std::env::temp_dir().join(format!("enewald-install-test-{}-{i}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let img = prepare(&a, &template, &dir)
                .unwrap_or_else(|e| panic!("case {i}: {e:#}\n{}", std::fs::read_to_string(dir.join("config.lua")).unwrap()));
            assert!(dir.join("base.lua").exists() && dir.join(crate::lock::FILE).exists());
            assert_eq!(img["hostname"], json!(a.hostname), "case {i}");
            assert_eq!(img["root_password"], json!(a.root.password), "case {i}");
            assert_eq!(img["type"], json!("disk"));
            let web = img["services"].get("lighttpd").is_some();
            assert_eq!(web, a.modules.contains(&"web".to_string()), "case {i}");
            if let Some(u) = &a.user {
                assert_eq!(img["users"][&u.name]["password"], json!(u.password), "case {i}");
                let su = if img["switch_users"].is_null() { json!([]) } else { img["switch_users"].clone() };
                assert_eq!(su, if u.admin { json!([u.name]) } else { json!([]) }, "case {i}");
            }
            match &a.network {
                Network::Dhcp => assert_eq!(img["network"], json!("dhcp"), "case {i}"),
                Network::Static { addr, .. } => assert_eq!(img["network"]["addr"], json!(addr), "case {i}"),
            }
            assert_eq!(img["timezone"], a.timezone.as_ref().map_or(Json::Null, |t| json!(t)), "case {i}");
            assert_eq!(img["keymap"], a.keymap.as_ref().map_or(Json::Null, |t| json!(t)), "case {i}");
            match &a.substituters {
                Some(s) => assert_eq!(img["substituters"], json!(s)),
                None => assert_eq!(img["substituters"], json!(["http://10.0.2.2:31180"])),
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}
