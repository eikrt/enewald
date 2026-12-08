//! `enewald install` without `--answers`: the installer's questions, one line
//! at a time (installer-tui.md, step 3). Works on any terminal, a serial
//! console included, and on scripted input (the tests). What it collects is
//! an answers object, checked by [`Answers::from_json`] like an answers file.

use crate::install::{self, Answers, Module};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value as Json, json};
use std::io::{BufRead, Write};
use std::path::PathBuf;

/// A disk the installer may use.
#[derive(Debug, Clone, PartialEq)]
pub struct Disk {
    pub name: String,
    pub bytes: u64,
    pub descr: String,
}

/// What the installer knows about the machine it runs on.
#[derive(Debug, Clone, Default)]
pub struct Machine {
    pub disks: Vec<Disk>,
    pub ifaces: Vec<String>,
    pub ram: u64,
    /// A zoneinfo directory, to check time zone names against.
    pub zoneinfo: Option<PathBuf>,
    /// vt(4)'s keymaps (`<name>.kbd`), to check keymap names against.
    pub keymaps: Option<PathBuf>,
    /// The locales (`<name>/` directories), to check locale names against.
    pub locales: Option<PathBuf>,
    /// Fetches ssh keys from `gh:<user>` or a URL (tests fake it);
    /// default: [`install::fetch_keys`].
    pub fetch_keys: Option<fn(&str) -> Result<Vec<String>, String>>,
}

impl Machine {
    pub fn fetch_keys(&self, src: &str) -> Result<Vec<String>, String> {
        self.fetch_keys.unwrap_or(install::fetch_keys)(src)
    }
}

/// Locale names (`<dir>/<name>/`), the UTF-8 ones, sorted.
pub fn locales(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()?.file_name().to_str().map(str::to_string)).collect())
        .unwrap_or_default();
    v.retain(|l| l.ends_with(".UTF-8") && install::valid_locale(l));
    v.sort();
    v
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(cmd).args(args).stderr(std::process::Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Look at the machine (FreeBSD): disks but the boot medium, network
/// interfaces, memory, and the zone and keymap data the installer carries.
pub fn probe() -> Machine {
    let mut m = Machine::default();
    // the boot medium: the provider under the ISO's label (cd0, or vtbd1p...)
    let medium: Vec<String> = run("glabel", &["status", "-s"])
        .unwrap_or_default()
        .lines()
        .filter(|l| l.trim_start().starts_with("iso9660/"))
        .filter_map(|l| l.split_whitespace().nth(2).map(str::to_string))
        .collect();
    for name in run("sysctl", &["-n", "kern.disks"]).unwrap_or_default().split_whitespace() {
        if name.starts_with("cd") || medium.iter().any(|p| on_disk(p, name)) {
            continue;
        }
        let info = run("geom", &["disk", "list", name]).unwrap_or_default();
        let field = |k: &str| info.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().to_string()));
        let bytes = field("Mediasize:").and_then(|v| v.split_whitespace().next().and_then(|n| n.parse().ok())).unwrap_or(0);
        if bytes == 0 {
            continue;
        }
        m.disks.push(Disk { name: name.to_string(), bytes, descr: field("descr:").unwrap_or_default() });
    }
    m.disks.sort_by(|a, b| a.name.cmp(&b.name));
    m.ifaces = run("ifconfig", &["-l"])
        .unwrap_or_default()
        .split_whitespace()
        .filter(|i| !["lo", "bridge", "epair", "ej", "pflog", "pfsync", "enc"].iter().any(|p| i.starts_with(p)))
        .map(str::to_string)
        .collect();
    m.ram = run("sysctl", &["-n", "hw.physmem"]).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    m.zoneinfo = ["/usr/share/zoneinfo"].iter().map(PathBuf::from).find(|p| p.join("UTC").exists());
    m.keymaps = ["/usr/share/vt/keymaps"].iter().map(PathBuf::from).find(|p| p.is_dir());
    m.locales = ["/usr/share/locale"].iter().map(PathBuf::from).find(|p| p.join("en_US.UTF-8").is_dir());
    m
}

/// Time zone names (zone.tab's, and UTC), sorted.
pub fn zones(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_to_string(dir.join("zone.tab"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split('\t').nth(2).map(str::to_string))
        .collect();
    v.push("UTC".into());
    v.sort();
    v.dedup();
    v
}

/// vt keymaps: (name, description), from INDEX.keymaps' English entries,
/// else the .kbd files.
pub fn keymaps(dir: &std::path::Path) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = std::fs::read_to_string(dir.join("INDEX.keymaps"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.splitn(3, ':');
            let (file, langs, descr) = (f.next()?, f.next()?, f.next()?);
            let name = file.strip_suffix(".kbd")?;
            langs.split(',').any(|x| x == "en").then(|| (name.to_string(), descr.to_string()))
        })
        .collect();
    if v.is_empty()
        && let Ok(rd) = std::fs::read_dir(dir)
    {
        v = rd
            .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".kbd").map(|n| (n.to_string(), String::new())))
            .collect();
    }
    v.sort();
    v.dedup_by(|a, b| a.0 == b.0);
    v
}

/// Is GEOM provider `p` the disk `disk` or one of its partitions (vtbd1,
/// vtbd1p2, ada0s1a)?
fn on_disk(p: &str, disk: &str) -> bool {
    p == disk || p.strip_prefix(disk).is_some_and(|r| r.starts_with('p') || r.starts_with('s'))
}

/// Bytes as people read them (16G, 512M).
pub fn human(bytes: u64) -> String {
    let units = [("T", 1u64 << 40), ("G", 1 << 30), ("M", 1 << 20), ("K", 1 << 10)];
    for (u, n) in units {
        if bytes >= n {
            let v = bytes as f64 / n as f64;
            return if v >= 10.0 || v.fract() < 0.05 { format!("{:.0}{u}", v) } else { format!("{v:.1}{u}") };
        }
    }
    format!("{bytes}")
}

/// Questions on a terminal (or any reader and writer).
pub struct Prompter<R, W> {
    input: R,
    out: W,
    /// Turn echo off for passwords (stdin is a terminal).
    pub tty: bool,
}

impl<R: BufRead, W: Write> Prompter<R, W> {
    pub fn new(input: R, out: W, tty: bool) -> Self {
        Prompter { input, out, tty }
    }

    fn say(&mut self, s: &str) -> Result<()> {
        writeln!(self.out, "{s}")?;
        Ok(())
    }

    fn line(&mut self) -> Result<String> {
        let mut l = String::new();
        if self.input.read_line(&mut l)? == 0 {
            bail!("the input ended before the questions did");
        }
        Ok(l.trim_end_matches(['\n', '\r']).trim().to_string())
    }

    /// `q [default]: `; an empty line takes the default.
    pub fn ask(&mut self, q: &str, default: Option<&str>) -> Result<String> {
        match default {
            Some(d) if !d.is_empty() => write!(self.out, "{q} [{d}]: ")?,
            _ => write!(self.out, "{q}: ")?,
        }
        self.out.flush()?;
        let a = self.line()?;
        Ok(if a.is_empty() { default.unwrap_or("").to_string() } else { a })
    }

    /// Ask until `check` accepts the answer (it returns why not).
    pub fn ask_until(&mut self, q: &str, default: Option<&str>, check: impl Fn(&str) -> Result<(), String>) -> Result<String> {
        loop {
            let a = self.ask(q, default)?;
            match check(&a) {
                Ok(()) => return Ok(a),
                Err(why) => self.say(&format!("  {why}"))?,
            }
        }
    }

    pub fn yes_no(&mut self, q: &str, default: bool) -> Result<bool> {
        loop {
            match self.ask(&format!("{q} [{}]", if default { "Y/n" } else { "y/N" }), None)?.to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => self.say("  y or n")?,
            }
        }
    }

    /// A line read with echo off (when on a terminal).
    fn secret(&mut self, q: &str) -> Result<String> {
        write!(self.out, "{q}: ")?;
        self.out.flush()?;
        let _echo = self.tty.then(EchoOff::new).flatten();
        let r = self.line();
        drop(_echo);
        if self.tty {
            writeln!(self.out)?;
        }
        r
    }

    /// A new password, typed twice; empty means none.
    pub fn new_password(&mut self, q: &str) -> Result<String> {
        loop {
            let a = self.secret(q)?;
            if a.is_empty() {
                return Ok(a);
            }
            let b = self.secret("  Again")?;
            if a == b {
                return Ok(a);
            }
            self.say("  The passwords differ; again.")?;
        }
    }

    /// Lines until an empty one.
    /// SSH keys, one per line until an empty one; a line `gh:<user>` or an
    /// http(s) URL fetches the keys published there.
    fn keys_until_empty(&mut self, m: &Machine) -> Result<Vec<String>> {
        let mut v = Vec::new();
        loop {
            write!(self.out, "  > ")?;
            self.out.flush()?;
            let l = self.line()?;
            if l.is_empty() {
                return Ok(v);
            }
            if install::key_source(&l).is_some() {
                match m.fetch_keys(&l) {
                    Ok(keys) => {
                        self.say(&format!("  {} key{} from {l}", keys.len(), if keys.len() == 1 { "" } else { "s" }))?;
                        v.extend(keys);
                    }
                    Err(why) => self.say(&format!("  {why}"))?,
                }
                continue;
            }
            match ssh_key(&l) {
                Ok(()) => v.push(l),
                Err(why) => self.say(&format!("  {why}; or gh:<user>, or a URL to fetch keys from"))?,
            }
        }
    }
}

/// Terminal echo off while it lives (FreeBSD/Linux/macOS termios).
struct EchoOff(libc::termios);

impl EchoOff {
    fn new() -> Option<EchoOff> {
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return None;
            }
            let saved = t;
            t.c_lflag &= !libc::ECHO;
            (libc::tcsetattr(0, libc::TCSANOW, &t) == 0).then_some(EchoOff(saved))
        }
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0) };
    }
}

pub fn ssh_key(k: &str) -> Result<(), String> {
    let mut f = k.split_whitespace();
    match (f.next(), f.next()) {
        (Some(t), Some(_)) if t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-") => Ok(()),
        _ => Err("not an ssh public key (ssh-ed25519 AAAA... comment)".into()),
    }
}

/// The installer's questions, in the order Linux installers ask them.
/// Returns the answers as an answers object (see [`Answers::from_json`]).
pub fn ask<R: BufRead, W: Write>(p: &mut Prompter<R, W>, m: &Machine, modules: &[Module]) -> Result<Json> {
    let mut a = Map::new();
    p.say("enewaldOS installer. An empty line takes the [default].\n")?;

    // --- host name and network
    let host = p.ask_until("Host name", Some("enewald"), |h| {
        install::valid_hostname(h).then_some(()).ok_or("letters, digits and '-', dot-separated (box, box.example.org)".into())
    })?;
    a.insert("hostname".into(), json!(host));
    if !m.ifaces.is_empty() {
        p.say(&format!("Network interfaces: {}", m.ifaces.join(" ")))?;
    }
    let net = p.ask_until("Network: dhcp or static", Some("dhcp"), |n| {
        matches!(n, "dhcp" | "static").then_some(()).ok_or("dhcp or static".into())
    })?;
    if net == "static" {
        let mut n = Map::new();
        let addr = p.ask_until("  Address with prefix length (192.168.1.10/24)", None, |x| {
            install::valid_cidr(x).then_some(()).ok_or("an IPv4 address and prefix length, like 192.168.1.10/24".into())
        })?;
        n.insert("addr".into(), json!(addr));
        let gw = p.ask_until("  Gateway (empty: none)", None, |x| {
            (x.is_empty() || install::valid_ipv4(x)).then_some(()).ok_or("an IPv4 address".into())
        })?;
        if !gw.is_empty() {
            n.insert("gateway".into(), json!(gw));
        }
        let dns = p.ask_until("  DNS servers, space-separated (empty: none)", None, |x| {
            x.split_whitespace().all(install::valid_ipv4).then_some(()).ok_or("IPv4 addresses".into())
        })?;
        let dns: Vec<&str> = dns.split_whitespace().collect();
        if !dns.is_empty() {
            n.insert("dns".into(), json!(dns));
        }
        let iface = p.ask_until("  Interface (empty: the first one)", None, |x| {
            (x.is_empty() || install::valid_iface(x)).then_some(()).ok_or("an interface name (vtnet0, em0)".into())
        })?;
        if !iface.is_empty() {
            n.insert("iface".into(), json!(iface));
        }
        a.insert("network".into(), Json::Object(n));
    } else {
        a.insert("network".into(), json!("dhcp"));
    }

    // --- locale-ish: time zone, keymap
    let zones = m.zoneinfo.clone();
    let tz = p.ask_until("Time zone (Europe/Helsinki, America/New_York, ...)", Some("UTC"), |t| {
        if !install::valid_timezone(t) {
            return Err("a time zone name like Europe/Helsinki".into());
        }
        match &zones {
            Some(z) if !z.join(t).is_file() => Err(format!("no time zone {t} (see {})", z.display())),
            _ => Ok(()),
        }
    })?;
    if tz != "UTC" {
        a.insert("timezone".into(), json!(tz));
    }
    let maps = m.keymaps.clone();
    let km = p.ask_until("Keymap for the screen console (fi, de, us.dvorak; empty: US)", None, |k| {
        if k.is_empty() {
            return Ok(());
        }
        if !install::valid_keymap(k) {
            return Err("a keymap name like fi or us.dvorak".into());
        }
        match &maps {
            Some(d) if !d.join(format!("{k}.kbd")).is_file() => Err(format!("no keymap {k} (see {})", d.display())),
            _ => Ok(()),
        }
    })?;
    if !km.is_empty() {
        a.insert("keymap".into(), json!(km));
    }
    let locs = m.locales.clone();
    let lc = p.ask_until("Locale (fi_FI.UTF-8, en_US.UTF-8; empty: C)", None, |l| {
        if l.is_empty() {
            return Ok(());
        }
        if !install::valid_locale(l) {
            return Err("a locale like fi_FI.UTF-8".into());
        }
        match &locs {
            Some(d) if !d.join(l).is_dir() => Err(format!("no locale {l} (see {})", d.display())),
            _ => Ok(()),
        }
    })?;
    if !lc.is_empty() {
        a.insert("locale".into(), json!(lc));
    }
    if !p.yes_no("Keep the clock in time with NTP (pool.ntp.org)?", true)? {
        a.insert("ntp".into(), json!(false));
    }

    // --- disk
    if m.disks.is_empty() {
        p.say("No disks found (other than the installer's).")?;
    } else {
        p.say("Disks:")?;
        for d in &m.disks {
            p.say(&format!("  {:<8} {:>6}  {}", d.name, human(d.bytes), d.descr))?;
        }
    }
    let only = (m.disks.len() == 1).then(|| m.disks[0].name.clone());
    let names: Vec<String> = m.disks.iter().map(|d| d.name.clone()).collect();
    let disk = p.ask_until("Install onto disk (ERASED)", only.as_deref(), |d| {
        if !install::valid_disk(d) {
            Err("a disk name from the list".into())
        } else if !names.is_empty() && !names.iter().any(|n| n == d) {
            Err(format!("not one of: {}", names.join(" ")))
        } else {
            Ok(())
        }
    })?;
    a.insert("disk".into(), json!(disk));
    let gib = (m.ram >> 30).clamp(1, 8);
    let swap = p.ask_until("Swap size (none for no swap)", Some(&format!("{gib}G")), |w| {
        (w == "none" || install::valid_size(w)).then_some(()).ok_or("a size like 4G, or none".into())
    })?;
    if swap != "none" {
        a.insert("swap".into(), json!(swap));
    }

    // --- accounts: root, then a user. Nobody must be locked out.
    loop {
        let root_pw = p.new_password("Root password (empty: no password login for root)")?;
        let mut user = None;
        let full = p.ask("Full name of a user to create (empty: no user)", None)?;
        if !full.is_empty() {
            let suggested: String = full.split_whitespace().next().unwrap_or("").to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let suggested = install::valid_name(&suggested).then_some(suggested);
            let login = p.ask_until("  Login name", suggested.as_deref(), |n| {
                (install::valid_name(n) && n != "root").then_some(()).ok_or("lowercase letters, digits, '_' and '-'; not root".into())
            })?;
            let pw = p.new_password(&format!("  Password for {login} (empty: ssh keys only)"))?;
            let admin = if root_pw.is_empty() {
                p.say(&format!("  {login} administers the machine (wheel, doas): root has no password."))?;
                true
            } else {
                p.yes_no(&format!("  May {login} administer the machine (wheel, doas)?"), true)?
            };
            p.say(&format!("  SSH public keys for {login}, one per line (or gh:<user>, or a URL); an empty line ends them:"))?;
            let keys = p.keys_until_empty(m)?;
            let for_root = !keys.is_empty() && p.yes_no("  Allow these keys for root too?", false)?;
            user = Some((login, full, pw, admin, keys, for_root));
        }
        let mut root_keys: Vec<String> = Vec::new();
        if user.is_none() {
            p.say("SSH public keys for root, one per line (or gh:<user>, or a URL); an empty line ends them:")?;
            root_keys = p.keys_until_empty(m)?;
        } else if let Some((_, _, _, _, keys, true)) = &user {
            root_keys = keys.clone();
        }
        let mut root = Map::new();
        if root_pw.is_empty() {
            root.insert("locked".into(), json!(true));
        } else {
            root.insert("password".into(), json!(root_pw));
        }
        if !root_keys.is_empty() {
            root.insert("authorized_keys".into(), json!(root_keys));
        }
        let mut cand = a.clone();
        cand.insert("root".into(), Json::Object(root));
        if let Some((login, full, pw, admin, keys, _)) = user {
            let mut u = Map::new();
            u.insert("name".into(), json!(login));
            u.insert("full_name".into(), json!(full));
            if pw.is_empty() {
                u.insert("password_hash".into(), json!("*"));
            } else {
                u.insert("password".into(), json!(pw));
            }
            u.insert("admin".into(), json!(admin));
            if !keys.is_empty() {
                u.insert("authorized_keys".into(), json!(keys));
            }
            cand.insert("user".into(), Json::Object(u));
        }
        // the same check as an answers file (nobody could become root, ...)
        match Answers::from_json(&Json::Object(cand.clone())) {
            Ok(checked) => {
                // keep the hashes, not the passwords
                a = answers_json(&checked).as_object().cloned().unwrap_or_default();
                break;
            }
            Err(e) => p.say(&format!("{}; the accounts again.", e.to_string().trim_start_matches("answers: ")))?,
        }
    }

    // --- software and caches
    if !modules.is_empty() {
        p.say("Software:")?;
        let mut chosen = Vec::new();
        for m in modules {
            if p.yes_no(&format!("  {}?", m.title), false)? {
                chosen.push(m.name.clone());
            }
        }
        a.insert("modules".into(), json!(chosen));
    }
    let subs = p.ask_until("Binary caches, space-separated URLs (empty: the template's)", None, |s| {
        s.split_whitespace()
            .all(|u| (u.starts_with("http://") || u.starts_with("https://") || u.starts_with("file:///")) && u.len() > 8)
            .then_some(())
            .ok_or("http(s):// or file:/// URLs".into())
    })?;
    let subs: Vec<&str> = subs.split_whitespace().collect();
    if !subs.is_empty() {
        a.insert("substituters".into(), json!(subs));
    }
    Ok(Json::Object(a))
}

/// Answers as an answers file (passwords as their hashes).
pub fn answers_json(a: &Answers) -> Json {
    let mut o = Map::new();
    o.insert("hostname".into(), json!(a.hostname));
    o.insert(
        "network".into(),
        match &a.network {
            install::Network::Dhcp => json!("dhcp"),
            install::Network::Static { addr, gateway, dns, iface } => {
                let mut n = Map::new();
                n.insert("addr".into(), json!(addr));
                if let Some(g) = gateway {
                    n.insert("gateway".into(), json!(g));
                }
                if !dns.is_empty() {
                    n.insert("dns".into(), json!(dns));
                }
                if let Some(i) = iface {
                    n.insert("iface".into(), json!(i));
                }
                Json::Object(n)
            }
        },
    );
    for (k, v) in [("timezone", &a.timezone), ("keymap", &a.keymap), ("locale", &a.locale), ("swap", &a.swap), ("disk", &a.disk)] {
        if let Some(v) = v {
            o.insert(k.into(), json!(v));
        }
    }
    if !a.ntp {
        o.insert("ntp".into(), json!(false));
    }
    let mut r = Map::new();
    if a.root.password == "*" {
        r.insert("locked".into(), json!(true));
    } else {
        r.insert("password_hash".into(), json!(a.root.password));
    }
    if !a.root.authorized_keys.is_empty() {
        r.insert("authorized_keys".into(), json!(a.root.authorized_keys));
    }
    o.insert("root".into(), Json::Object(r));
    if let Some(u) = &a.user {
        o.insert(
            "user".into(),
            json!({ "name": u.name, "full_name": u.full_name, "password_hash": u.password, "admin": u.admin, "authorized_keys": u.authorized_keys }),
        );
    }
    o.insert("modules".into(), json!(a.modules));
    if let Some(s) = &a.substituters {
        o.insert("substituters".into(), json!(s));
    }
    Json::Object(o)
}

/// The last question: erase the disk? The disk's name must be typed.
pub fn confirm<R: BufRead, W: Write>(p: &mut Prompter<R, W>, disk: &str) -> Result<bool> {
    let a = p.ask(&format!("Type {disk} to erase it and install, or anything else to stop"), None)?;
    Ok(a == disk)
}

/// Stdin is a terminal?
pub fn stdin_tty() -> bool {
    unsafe { libc::isatty(0) == 1 }
}

/// Where `enewald install` keeps the answers it was given, for --save.
pub fn save(path: &std::path::Path, a: &Answers) -> Result<()> {
    std::fs::write(path, serde_json::to_string_pretty(&answers_json(a))? + "\n").with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> Machine {
        Machine {
            disks: vec![Disk { name: "vtbd0".into(), bytes: 16 << 30, descr: "VirtIO Block Device".into() }],
            ifaces: vec!["vtnet0".into()],
            ram: 8 << 30,
            fetch_keys: Some(fake_fetch),
            ..Default::default()
        }
    }

    fn fake_fetch(src: &str) -> Result<Vec<String>, String> {
        match src {
            "gh:eino" => Ok(vec!["ssh-ed25519 GH1 a".into(), "ssh-ed25519 GH2 b".into()]),
            _ => Err(format!("{src}: not found")),
        }
    }

    fn mods() -> Vec<Module> {
        vec![Module { name: "web".into(), title: "Web server".into() }]
    }

    fn script(lines: &[&str]) -> (Json, String) {
        let input = lines.join("\n") + "\n";
        let mut out = Vec::new();
        let j = ask(&mut Prompter::new(input.as_bytes(), &mut out, false), &machine(), &mods()).unwrap();
        (j, String::from_utf8(out).unwrap())
    }

    #[test]
    fn defaults_and_a_user() {
        let (j, out) = script(&[
            "",            // host name: enewald
            "",            // dhcp
            "",            // UTC
            "",            // no keymap
            "",            // locale: C
            "",            // NTP: yes
            "",            // vtbd0 (the only disk)
            "",            // swap 8G
            "",            // root: no password
            "Eino Korte",  // a user
            "",            // login: eino
            "pw", "pw",    // password, again
            "ssh-ed25519 AAAA e@h", "", // keys
            "y",           // for root too
            "y",           // web
            "",            // caches: the template's
        ]);
        assert!(out.contains("vtbd0       16G  VirtIO Block Device"), "{out}");
        assert!(out.contains("eino administers the machine"), "{out}");
        let a = Answers::from_json(&j).unwrap();
        assert_eq!(a.hostname, "enewald");
        assert_eq!(a.disk.as_deref(), Some("vtbd0"));
        assert_eq!(a.swap.as_deref(), Some("8G"));
        assert_eq!(a.root.password, "*");
        assert_eq!(a.root.authorized_keys, vec!["ssh-ed25519 AAAA e@h"]);
        let u = a.user.unwrap();
        assert_eq!((u.name.as_str(), u.full_name.as_str(), u.admin), ("eino", "Eino Korte", true));
        assert!(u.password.starts_with("$6$"), "hashed: {}", u.password);
        assert_eq!(a.modules, vec!["web"]);
        assert!(a.timezone.is_none() && a.keymap.is_none() && a.substituters.is_none());
        assert!(a.locale.is_none() && a.ntp);
        assert!(!j.to_string().contains("\"pw\""), "no plain passwords in the answers");
    }

    #[test]
    fn static_network_and_wrong_answers_are_asked_again() {
        let (j, out) = script(&[
            "bad_name", "box",                  // host name, again
            "stat", "static",                   // network, again
            "10.0.2.15", "10.0.2.15/24",        // address, again
            "10.0.2.2", "10.0.2.3 1.1.1.1", "", // gateway, dns, iface
            "Europe/Helsinki", "fi",
            "fi_FI", "fi_FI.UTF-8", "n",        // locale, again; no NTP
            "sda", "vtbd0",                     // not a disk, again
            "1G",
            "rootpw", "other", "rootpw", "rootpw", // the passwords differ, again
            "",                                 // no user
            "not a key", "gh:nobody", "gh:eino", "ssh-ed25519 BBBB r@h", "", // root keys: fetched too
            "n",                                // no web
            "https://cache.example",
        ]);
        for msg in ["letters, digits", "dhcp or static", "prefix length", "a locale like", "not one of: vtbd0", "passwords differ",
                    "not an ssh public key", "gh:nobody: not found", "2 keys from gh:eino"] {
            assert!(out.contains(msg), "{msg}: {out}");
        }
        let a = Answers::from_json(&j).unwrap();
        assert_eq!(a.hostname, "box");
        assert_eq!(
            a.network,
            install::Network::Static { addr: "10.0.2.15/24".into(), gateway: Some("10.0.2.2".into()), dns: vec!["10.0.2.3".into(), "1.1.1.1".into()], iface: None }
        );
        assert_eq!((a.timezone.as_deref(), a.keymap.as_deref(), a.swap.as_deref()), (Some("Europe/Helsinki"), Some("fi"), Some("1G")));
        assert_eq!((a.locale.as_deref(), a.ntp), (Some("fi_FI.UTF-8"), false));
        assert_eq!(a.root.authorized_keys, vec!["ssh-ed25519 GH1 a", "ssh-ed25519 GH2 b", "ssh-ed25519 BBBB r@h"]);
        assert!(a.root.password.starts_with("$6$"));
        assert!(a.user.is_none());
        assert_eq!(a.modules, Vec::<String>::new());
        assert_eq!(a.substituters, Some(vec!["https://cache.example".to_string()]));
        // the answers object round-trips: from_json(answers_json(a)) == a
        assert_eq!(Answers::from_json(&answers_json(&a)).unwrap(), a);
    }

    #[test]
    fn nobody_locked_out() {
        // root without a password, no user, no keys: asked again
        let (j, out) = script(&["", "", "", "", "", "", "", "none", "", "", "", "pw", "pw", "", "", "", ""]);
        assert!(out.contains("nobody could become root") || out.contains("root needs a password"), "{out}");
        let a = Answers::from_json(&j).unwrap();
        assert!(a.root.password.starts_with("$6$") && a.swap.is_none());
    }

    #[test]
    fn zones_and_keymaps_are_checked_when_the_data_is_there() {
        let dir = std::env::temp_dir().join(format!("enewald-prompt-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("zoneinfo/Europe")).unwrap();
        std::fs::write(dir.join("zoneinfo/Europe/Helsinki"), "").unwrap();
        std::fs::create_dir_all(dir.join("keymaps")).unwrap();
        std::fs::write(dir.join("keymaps/fi.kbd"), "").unwrap();
        let mut m = machine();
        m.zoneinfo = Some(dir.join("zoneinfo"));
        m.keymaps = Some(dir.join("keymaps"));
        std::fs::create_dir_all(dir.join("locale/fi_FI.UTF-8")).unwrap();
        m.locales = Some(dir.join("locale"));
        let lines = ["", "", "Europe/Helsinky", "Europe/Helsinki", "fr", "fi", "fi_SE.UTF-8", "fi_FI.UTF-8", "", "", "", "pw", "pw", "", "", ""];
        let input = lines.join("\n") + "\n";
        let mut out = Vec::new();
        let j = ask(&mut Prompter::new(input.as_bytes(), &mut out, false), &m, &[]).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("no time zone Europe/Helsinky") && out.contains("no keymap fr") && out.contains("no locale fi_SE.UTF-8"), "{out}");
        assert_eq!(locales(&dir.join("locale")), vec!["fi_FI.UTF-8"]);
        assert_eq!(j["timezone"], json!("Europe/Helsinki"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn input_ending_early_is_an_error() {
        let mut out = Vec::new();
        let e = ask(&mut Prompter::new("box\n".as_bytes(), &mut out, false), &machine(), &mods()).unwrap_err();
        assert!(e.to_string().contains("input ended"), "{e}");
    }

    #[test]
    fn boot_medium_partitions() {
        assert!(on_disk("vtbd1", "vtbd1") && on_disk("vtbd1p2", "vtbd1") && on_disk("ada0s1a", "ada0"));
        assert!(!on_disk("vtbd10", "vtbd1") && !on_disk("vtbd0", "vtbd1"));
    }

    #[test]
    fn sizes_read_well() {
        assert_eq!(human(16 << 30), "16G");
        assert_eq!(human(1536 << 20), "1.5G");
        assert_eq!(human(512 << 20), "512M");
    }
}

