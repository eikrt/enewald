//! `enewald install` on a terminal: the installer's questions as a
//! full-screen TUI (installer-tui.md, steps 4-5). Same questions, checks
//! and answers as the line-by-line front end (`install_prompt`); it also
//! shows the generated config and what installing it downloads and builds
//! before asking to erase the disk, then the install's progress (from
//! `enewald-install --progress`'s `@@` lines), and on failure offers a
//! retry.
//!
//! Keys: type to edit; Tab/Shift-Tab (or Down/Up outside lists) move
//! between fields; Up/Down pick in lists, Left/Right switch choices, Space
//! toggles; Enter goes to the next field, and from the last one to the next
//! page; Esc goes back a page; Ctrl-C quits. That is also all a script
//! needs to drive it over a serial console.

use crate::install::{self, Answers, Module};
use crate::install_prompt::{self as ip, Machine};
use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Gauge, Paragraph, Wrap};
use serde_json::{Map, Value as Json, json};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

/// What the TUI asks of the outside world (the tests fake it).
pub trait Installer {
    /// Write and check the config the answers make: its directory and
    /// config.lua.
    fn prepare(&mut self, a: &Answers) -> Result<Ready>;
    /// Start checking that the binary caches answer.
    fn check_caches(&mut self, urls: Vec<String>) -> mpsc::Receiver<Vec<(String, std::result::Result<(), String>)>>;
    /// Start working out what installing the config in `dir` downloads and
    /// builds; None if that can't be known here.
    fn plan(&mut self, dir: &Path) -> Option<mpsc::Receiver<Result<install::Plan, String>>>;
    /// Start installing: the output, line by line, then whether it worked.
    fn start(&mut self, a: &Answers, dir: &Path) -> Result<mpsc::Receiver<Msg>>;
}

enum PlanState {
    Unknown,
    Working(mpsc::Receiver<Result<install::Plan, String>>),
    Known(install::Plan),
    Failed(String),
}

/// What the `@@` lines said so far.
#[derive(Default)]
struct Progress {
    step: Option<(u32, u32, String)>,
    paths: usize,
    bytes: u64,
    builds: usize,
    paths_done: usize,
    bytes_done: u64,
    builds_done: usize,
    building: Vec<String>,
}

impl Progress {
    /// Take one `@@ <event> ...` line (without the `@@ `).
    fn take(&mut self, ev: &str) {
        let mut w = ev.split(' ');
        match w.next() {
            Some("step") => {
                if let Some((n, m)) = w.next().and_then(|x| x.split_once('/')) {
                    let rest: Vec<&str> = w.collect();
                    self.step = Some((n.parse().unwrap_or(0), m.parse().unwrap_or(0), rest.join(" ")));
                }
            }
            Some("plan") => {
                let n: Vec<u64> = w.filter_map(|x| x.parse().ok()).collect();
                if let [p, b, d] = n[..] {
                    (self.paths, self.bytes, self.builds) = (p as usize, b, d as usize);
                }
            }
            Some("fetched") => {
                self.bytes_done += w.next().and_then(|x| x.parse().ok()).unwrap_or(0);
                self.paths_done += 1;
            }
            Some("build") => self.building.extend(w.next().map(drv_name)),
            Some("built") => {
                if let Some(n) = w.next().map(drv_name) {
                    self.building.retain(|x| *x != n);
                }
                self.builds_done += 1;
            }
            _ => {}
        }
    }
}

/// `/nix/store/<hash>-<name>.drv` -> `<name>`
fn drv_name(p: &str) -> String {
    let b = p.rsplit('/').next().unwrap_or(p);
    let b = b.strip_suffix(".drv").unwrap_or(b);
    b.split_once('-').map(|x| x.1).unwrap_or(b).to_string()
}

/// A config written and checked: its directory, its config.lua, and the
/// binary caches the installed system will use.
pub struct Ready {
    pub dir: PathBuf,
    pub config: String,
    pub caches: Vec<String>,
}

pub enum Msg {
    Line(String),
    Done(bool),
}

/// How the TUI ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Stopped before installing.
    Quit,
    /// Installed (or failed); back to the shell.
    Shell,
    Reboot,
    Poweroff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Id {
    Host,
    Net,
    Addr,
    Gw,
    Dns,
    Iface,
    Tz,
    Keymap,
    Locale,
    Ntp,
    Disk,
    Swap,
    RootPw,
    RootPw2,
    Full,
    Login,
    UserPw,
    UserPw2,
    Admin,
    Keys,
    KeysRoot,
    RootKeys,
    Module(usize),
    Caches,
    Confirm,
}

enum Kind {
    Text { secret: bool },
    /// One of these (value, label), Left/Right or Up/Down.
    Choice(Vec<(String, String)>),
    /// Typed text that filters a list (value, label); Up/Down pick.
    Pick(Vec<(String, String)>),
    Toggle,
    /// SSH keys: Enter adds the typed one; Enter on an empty line moves on.
    Keys,
}

struct Field {
    id: Id,
    label: String,
    kind: Kind,
    text: String,
    sel: usize,
    on: bool,
    keys: Vec<String>,
}

impl Field {
    fn new(id: Id, label: &str, kind: Kind) -> Field {
        Field { id, label: label.into(), kind, text: String::new(), sel: 0, on: false, keys: Vec::new() }
    }
    fn text(mut self, t: &str) -> Field {
        self.text = t.into();
        self
    }
    fn on(mut self, on: bool) -> Field {
        self.on = on;
        self
    }
    /// A Pick's options that match the typed text.
    fn matches(&self) -> Vec<&(String, String)> {
        let Kind::Pick(opts) = &self.kind else { return Vec::new() };
        let t = self.text.to_lowercase();
        opts.iter().filter(|(v, l)| v.to_lowercase().contains(&t) || l.to_lowercase().contains(&t)).collect()
    }
    fn choice(&self) -> &str {
        match &self.kind {
            Kind::Choice(o) => o.get(self.sel).map(|x| x.0.as_str()).unwrap_or(""),
            _ => &self.text,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Page {
    Welcome,
    Network,
    Locale,
    Disk,
    Accounts,
    Software,
    Summary,
    Progress,
    Done,
}

const PAGES: [Page; 6] = [Page::Network, Page::Locale, Page::Disk, Page::Accounts, Page::Software, Page::Summary];

impl Page {
    fn title(self) -> &'static str {
        match self {
            Page::Welcome => "Welcome",
            Page::Network => "Host and network",
            Page::Locale => "Time zone and keyboard",
            Page::Disk => "Disk",
            Page::Accounts => "Accounts",
            Page::Software => "Software",
            Page::Summary => "Summary",
            Page::Progress => "Installing",
            Page::Done => "Done",
        }
    }
    fn next(self) -> Page {
        match self {
            Page::Welcome => Page::Network,
            Page::Network => Page::Locale,
            Page::Locale => Page::Disk,
            Page::Disk => Page::Accounts,
            Page::Accounts => Page::Software,
            Page::Software => Page::Summary,
            p => p,
        }
    }
    fn prev(self) -> Page {
        match self {
            Page::Network => Page::Welcome,
            Page::Locale => Page::Network,
            Page::Disk => Page::Locale,
            Page::Accounts => Page::Disk,
            Page::Software => Page::Accounts,
            Page::Summary => Page::Software,
            p => p,
        }
    }
}

struct Prepared {
    answers: Answers,
    dir: PathBuf,
    config: String,
    /// each cache and whether it answers (None: still checking)
    caches: Vec<(String, Option<std::result::Result<(), String>>)>,
    caches_rx: Option<mpsc::Receiver<Vec<(String, std::result::Result<(), String>)>>>,
}

pub struct App {
    page: Page,
    focus: usize,
    fields: Vec<Field>,
    status: Option<String>,
    prepared: Option<Prepared>,
    scroll: u16,
    log: Vec<String>,
    rx: Option<mpsc::Receiver<Msg>>,
    outcome: Option<bool>,
    pub exit: Option<Exit>,
    disks: usize,
    plan: PlanState,
    progress: Progress,
    machine: Machine,
}

const KEEP_LOG: usize = 400;

impl App {
    pub fn new(m: &Machine, modules: &[Module]) -> App {
        let zones = m.zoneinfo.as_ref().map(|d| ip::zones(d)).unwrap_or_default();
        let maps = m.keymaps.as_ref().map(|d| ip::keymaps(d)).unwrap_or_default();
        let locs = m.locales.as_ref().map(|d| ip::locales(d)).unwrap_or_default();
        let disk = if m.disks.is_empty() {
            Field::new(Id::Disk, "Install onto disk", Kind::Text { secret: false })
        } else {
            Field::new(
                Id::Disk,
                "Install onto disk",
                Kind::Choice(m.disks.iter().map(|d| (d.name.clone(), format!("{}  {}  {}", d.name, ip::human(d.bytes), d.descr))).collect()),
            )
        };
        let gib = (m.ram >> 30).clamp(1, 8);
        let mut fields = vec![
            Field::new(Id::Host, "Host name", Kind::Text { secret: false }).text("enewald"),
            Field::new(Id::Net, "Network", Kind::Choice(vec![("dhcp".into(), "DHCP".into()), ("static".into(), "static IPv4".into())])),
            Field::new(Id::Addr, "  Address/prefix", Kind::Text { secret: false }),
            Field::new(Id::Gw, "  Gateway", Kind::Text { secret: false }),
            Field::new(Id::Dns, "  DNS servers", Kind::Text { secret: false }),
            Field::new(Id::Iface, "  Interface", Kind::Text { secret: false }).text(m.ifaces.first().map(String::as_str).unwrap_or("")),
            Field::new(Id::Tz, "Time zone", if zones.is_empty() { Kind::Text { secret: false } } else { Kind::Pick(zones.into_iter().map(|z| (z.clone(), z)).collect()) })
                .text("UTC"),
            Field::new(Id::Keymap, "Keymap (screen)", if maps.is_empty() { Kind::Text { secret: false } } else { Kind::Pick(maps) }),
            Field::new(Id::Locale, "Locale", if locs.is_empty() { Kind::Text { secret: false } } else { Kind::Pick(locs.into_iter().map(|l| (l.clone(), l)).collect()) }),
            Field::new(Id::Ntp, "Clock from NTP", Kind::Toggle).on(true),
            disk,
            Field::new(Id::Swap, "Swap size", Kind::Text { secret: false }).text(&format!("{gib}G")),
            Field::new(Id::RootPw, "Root password", Kind::Text { secret: true }),
            Field::new(Id::RootPw2, "  again", Kind::Text { secret: true }),
            Field::new(Id::Full, "User's full name", Kind::Text { secret: false }),
            Field::new(Id::Login, "  Login name", Kind::Text { secret: false }),
            Field::new(Id::UserPw, "  Password", Kind::Text { secret: true }),
            Field::new(Id::UserPw2, "  again", Kind::Text { secret: true }),
            Field::new(Id::Admin, "  Administrator", Kind::Toggle).on(true),
            Field::new(Id::Keys, "  SSH keys", Kind::Keys),
            Field::new(Id::KeysRoot, "  Also for root", Kind::Toggle),
            Field::new(Id::RootKeys, "Root's SSH keys", Kind::Keys),
        ];
        for (i, md) in modules.iter().enumerate() {
            let mut f = Field::new(Id::Module(i), &md.title, Kind::Toggle);
            f.text = md.name.clone();
            fields.push(f);
        }
        fields.push(Field::new(Id::Caches, "Binary caches", Kind::Text { secret: false }));
        fields.push(Field::new(Id::Confirm, "Type the disk's name to erase it and install", Kind::Text { secret: false }));
        App { page: Page::Welcome, focus: 0, fields, status: None, prepared: None, scroll: 0, log: Vec::new(), rx: None, outcome: None, exit: None, disks: m.disks.len(),
              plan: PlanState::Unknown, progress: Progress::default(), machine: m.clone() }
    }

    fn f(&self, id: Id) -> &Field {
        self.fields.iter().find(|f| f.id == id).expect("field")
    }
    fn fm(&mut self, id: Id) -> &mut Field {
        self.fields.iter_mut().find(|f| f.id == id).expect("field")
    }
    fn val(&self, id: Id) -> String {
        self.f(id).choice().to_string()
    }

    /// The fields the page shows now (some depend on others).
    fn visible(&self) -> Vec<Id> {
        let mut v = Vec::new();
        match self.page {
            Page::Network => {
                v.extend([Id::Host, Id::Net]);
                if self.val(Id::Net) == "static" {
                    v.extend([Id::Addr, Id::Gw, Id::Dns, Id::Iface]);
                }
            }
            Page::Locale => v.extend([Id::Tz, Id::Keymap, Id::Locale, Id::Ntp]),
            Page::Disk => v.extend([Id::Disk, Id::Swap]),
            Page::Accounts => {
                v.push(Id::RootPw);
                if !self.f(Id::RootPw).text.is_empty() {
                    v.push(Id::RootPw2);
                }
                v.push(Id::Full);
                if self.f(Id::Full).text.is_empty() {
                    v.push(Id::RootKeys);
                } else {
                    v.extend([Id::Login, Id::UserPw]);
                    if !self.f(Id::UserPw).text.is_empty() {
                        v.push(Id::UserPw2);
                    }
                    v.extend([Id::Admin, Id::Keys]);
                    if !self.f(Id::Keys).keys.is_empty() {
                        v.push(Id::KeysRoot);
                    }
                }
            }
            Page::Software => {
                v.extend(self.fields.iter().filter_map(|f| matches!(f.id, Id::Module(_)).then_some(f.id)));
                v.push(Id::Caches);
            }
            Page::Summary => v.push(Id::Confirm),
            _ => {}
        }
        v
    }

    fn focused(&self) -> Option<Id> {
        self.visible().get(self.focus).copied()
    }

    fn go(&mut self, p: Page) {
        self.page = p;
        self.focus = 0;
        self.scroll = 0;
    }

    /// Check one page's answers; Err names the field to fix.
    fn check_page(&self) -> std::result::Result<(), (Id, String)> {
        let err = |id, s: &str| Err((id, s.to_string()));
        match self.page {
            Page::Network => {
                if !install::valid_hostname(&self.val(Id::Host)) {
                    return err(Id::Host, "a host name: letters, digits and '-', dot-separated");
                }
                if self.val(Id::Net) == "static" {
                    if !install::valid_cidr(&self.val(Id::Addr)) {
                        return err(Id::Addr, "an IPv4 address and prefix length, like 192.168.1.10/24");
                    }
                    let gw = self.val(Id::Gw);
                    if !gw.is_empty() && !install::valid_ipv4(&gw) {
                        return err(Id::Gw, "the gateway: an IPv4 address, or empty");
                    }
                    if !self.val(Id::Dns).split_whitespace().all(install::valid_ipv4) {
                        return err(Id::Dns, "DNS servers: IPv4 addresses, space-separated");
                    }
                    let i = self.val(Id::Iface);
                    if !i.is_empty() && !install::valid_iface(&i) {
                        return err(Id::Iface, "an interface name (vtnet0, em0), or empty for the first");
                    }
                }
            }
            Page::Locale => {
                let tz = self.val(Id::Tz);
                let ok = match &self.f(Id::Tz).kind {
                    Kind::Pick(o) => o.iter().any(|x| x.0 == tz),
                    _ => install::valid_timezone(&tz),
                };
                if !ok {
                    return err(Id::Tz, "pick a time zone from the list (type to filter)");
                }
                let km = self.val(Id::Keymap);
                let ok = km.is_empty()
                    || match &self.f(Id::Keymap).kind {
                        Kind::Pick(o) => o.iter().any(|x| x.0 == km),
                        _ => install::valid_keymap(&km),
                    };
                if !ok {
                    return err(Id::Keymap, "pick a keymap from the list, or leave it empty (US)");
                }
                let lc = self.val(Id::Locale);
                let ok = lc.is_empty()
                    || match &self.f(Id::Locale).kind {
                        Kind::Pick(o) => o.iter().any(|x| x.0 == lc),
                        _ => install::valid_locale(&lc),
                    };
                if !ok {
                    return err(Id::Locale, "pick a locale from the list (fi_FI.UTF-8), or leave it empty (C)");
                }
            }
            Page::Disk => {
                if !install::valid_disk(&self.val(Id::Disk)) {
                    return err(Id::Disk, "the disk to install onto (vtbd0, nda0, ada0, da0)");
                }
                let w = self.val(Id::Swap);
                if !(w == "none" || install::valid_size(&w)) {
                    return err(Id::Swap, "a size like 4G, or none");
                }
            }
            Page::Accounts => {
                if self.val(Id::RootPw) != self.val(Id::RootPw2) && !self.val(Id::RootPw).is_empty() {
                    return err(Id::RootPw2, "the root passwords differ");
                }
                if !self.val(Id::Full).is_empty() {
                    let l = self.val(Id::Login);
                    if !install::valid_name(&l) || l == "root" {
                        return err(Id::Login, "a login: lowercase letters, digits, '_' and '-'; not root");
                    }
                    if self.val(Id::UserPw) != self.val(Id::UserPw2) && !self.val(Id::UserPw).is_empty() {
                        return err(Id::UserPw2, "the passwords differ");
                    }
                }
                // the same check as an answers file: somebody can become root
                if let Err(e) = Answers::from_json(&self.answers_json()) {
                    return Err((Id::RootPw, e.to_string().trim_start_matches("answers: ").to_string()));
                }
            }
            Page::Software => {
                let ok = self.val(Id::Caches).split_whitespace().all(|u| {
                    (u.starts_with("http://") || u.starts_with("https://") || u.starts_with("file:///")) && u.len() > 8
                });
                if !ok {
                    return err(Id::Caches, "binary caches: http(s):// or file:/// URLs, or empty for the template's");
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The answers, as an answers object (plain passwords; from_json
    /// hashes them).
    fn answers_json(&self) -> Json {
        let mut a = Map::new();
        a.insert("hostname".into(), json!(self.val(Id::Host)));
        if self.val(Id::Net) == "static" {
            let mut n = Map::new();
            n.insert("addr".into(), json!(self.val(Id::Addr)));
            for (k, id) in [("gateway", Id::Gw), ("iface", Id::Iface)] {
                if !self.val(id).is_empty() {
                    n.insert(k.into(), json!(self.val(id)));
                }
            }
            let dns: Vec<String> = self.val(Id::Dns).split_whitespace().map(str::to_string).collect();
            if !dns.is_empty() {
                n.insert("dns".into(), json!(dns));
            }
            a.insert("network".into(), Json::Object(n));
        } else {
            a.insert("network".into(), json!("dhcp"));
        }
        if self.val(Id::Tz) != "UTC" {
            a.insert("timezone".into(), json!(self.val(Id::Tz)));
        }
        if !self.val(Id::Keymap).is_empty() {
            a.insert("keymap".into(), json!(self.val(Id::Keymap)));
        }
        if !self.val(Id::Locale).is_empty() {
            a.insert("locale".into(), json!(self.val(Id::Locale)));
        }
        a.insert("ntp".into(), json!(self.f(Id::Ntp).on));
        a.insert("disk".into(), json!(self.val(Id::Disk)));
        if self.val(Id::Swap) != "none" {
            a.insert("swap".into(), json!(self.val(Id::Swap)));
        }
        let mut root = Map::new();
        if self.val(Id::RootPw).is_empty() {
            root.insert("locked".into(), json!(true));
        } else {
            root.insert("password".into(), json!(self.val(Id::RootPw)));
        }
        let user = !self.val(Id::Full).is_empty();
        let root_keys = if user {
            if self.f(Id::KeysRoot).on { self.f(Id::Keys).keys.clone() } else { Vec::new() }
        } else {
            self.f(Id::RootKeys).keys.clone()
        };
        if !root_keys.is_empty() {
            root.insert("authorized_keys".into(), json!(root_keys));
        }
        a.insert("root".into(), Json::Object(root));
        if user {
            let mut u = Map::new();
            u.insert("name".into(), json!(self.val(Id::Login)));
            u.insert("full_name".into(), json!(self.val(Id::Full)));
            if self.val(Id::UserPw).is_empty() {
                u.insert("password_hash".into(), json!("*"));
            } else {
                u.insert("password".into(), json!(self.val(Id::UserPw)));
            }
            // admin is forced when root is locked
            u.insert("admin".into(), json!(self.f(Id::Admin).on || self.val(Id::RootPw).is_empty()));
            if !self.f(Id::Keys).keys.is_empty() {
                u.insert("authorized_keys".into(), json!(self.f(Id::Keys).keys));
            }
            a.insert("user".into(), Json::Object(u));
        }
        let mods: Vec<String> = self.fields.iter().filter(|f| matches!(f.id, Id::Module(_)) && f.on).map(|f| f.text.clone()).collect();
        a.insert("modules".into(), json!(mods));
        let subs: Vec<String> = self.val(Id::Caches).split_whitespace().map(str::to_string).collect();
        if !subs.is_empty() {
            a.insert("substituters".into(), json!(subs));
        }
        Json::Object(a)
    }

    /// Leaving a field: a Pick takes its highlighted match; an empty login
    /// is suggested from the full name.
    fn leave_field(&mut self) {
        let Some(id) = self.focused() else { return };
        let f = self.fm(id);
        if let Kind::Pick(_) = f.kind {
            let exact = f.matches().iter().any(|(v, _)| v == &f.text);
            let picked = f.matches().get(f.sel).map(|(v, _)| v.clone());
            if !exact && !f.text.is_empty()
                && let Some(v) = picked
            {
                f.text = v;
            }
            f.sel = 0;
        }
        if id == Id::Full && self.f(Id::Login).text.is_empty() {
            let s: String = self.val(Id::Full).split_whitespace().next().unwrap_or("").to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            if install::valid_name(&s) {
                self.fm(Id::Login).text = s;
            }
        }
    }

    fn next_page(&mut self, inst: &mut dyn Installer) {
        if let Err((id, why)) = self.check_page() {
            self.status = Some(why);
            if let Some(i) = self.visible().iter().position(|x| *x == id) {
                self.focus = i;
            }
            return;
        }
        self.status = None;
        let next = self.page.next();
        if next == Page::Summary {
            let a = match Answers::from_json(&self.answers_json()) {
                Ok(a) => a,
                Err(e) => {
                    self.status = Some(e.to_string());
                    return;
                }
            };
            match inst.prepare(&a) {
                Ok(r) => {
                    self.plan = inst.plan(&r.dir).map(PlanState::Working).unwrap_or(PlanState::Unknown);
                    let caches_rx = (!r.caches.is_empty()).then(|| inst.check_caches(r.caches.clone()));
                    let caches = r.caches.into_iter().map(|u| (u, None)).collect();
                    self.prepared = Some(Prepared { answers: a, dir: r.dir, config: r.config, caches, caches_rx });
                }
                Err(e) => {
                    self.status = Some(format!("{e:#}"));
                    return;
                }
            }
        }
        self.go(next);
    }

    fn start(&mut self, inst: &mut dyn Installer) {
        let Some(p) = &self.prepared else { return };
        match inst.start(&p.answers, &p.dir) {
            Ok(rx) => {
                self.rx = Some(rx);
                self.status = None;
                self.log.clear();
                self.progress = Progress::default();
                self.outcome = None;
                self.go(Page::Progress);
            }
            Err(e) => self.status = Some(format!("{e:#}")),
        }
    }

    /// Take the install's output so far; true when there was any.
    pub fn tick(&mut self) -> bool {
        let mut changed = false;
        if let Some(p) = &mut self.prepared
            && let Some(rx) = &p.caches_rx
            && let Ok(res) = rx.try_recv()
        {
            p.caches = res.into_iter().map(|(u, r)| (u, Some(r))).collect();
            p.caches_rx = None;
            changed = true;
        }
        if let PlanState::Working(rx) = &self.plan {
            match rx.try_recv() {
                Ok(Ok(p)) => self.plan = PlanState::Known(p),
                Ok(Err(e)) => self.plan = PlanState::Failed(e),
                Err(mpsc::TryRecvError::Disconnected) => self.plan = PlanState::Failed("stopped".into()),
                Err(mpsc::TryRecvError::Empty) => {}
            }
            changed = !matches!(self.plan, PlanState::Working(_));
        }
        let Some(rx) = &self.rx else { return changed };
        let mut got = false;
        let mut done = None;
        while let Ok(m) = rx.try_recv() {
            got = true;
            match m {
                Msg::Line(l) => match l.strip_prefix("@@ ") {
                    Some(ev) => self.progress.take(ev),
                    None => self.log.push(l),
                },
                Msg::Done(ok) => done = Some(ok),
            }
        }
        if self.log.len() > KEEP_LOG {
            self.log.drain(..self.log.len() - KEEP_LOG);
        }
        if let Some(ok) = done {
            self.outcome = Some(ok);
            self.rx = None;
            self.go(Page::Done);
            return true;
        }
        changed || got
    }

    pub fn handle(&mut self, k: KeyEvent, inst: &mut dyn Installer) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(k.code, KeyCode::Char('c')) && self.page != Page::Progress {
            self.exit = Some(if self.page == Page::Done { Exit::Shell } else { Exit::Quit });
            return;
        }
        match self.page {
            Page::Welcome => {
                if k.code == KeyCode::Enter {
                    self.go(Page::Network);
                }
                return;
            }
            Page::Progress => return,
            Page::Done if self.outcome == Some(true) => {
                match k.code {
                    KeyCode::Char('r') => self.exit = Some(Exit::Reboot),
                    KeyCode::Char('p') => self.exit = Some(Exit::Poweroff),
                    KeyCode::Char('q') | KeyCode::Enter => self.exit = Some(Exit::Shell),
                    _ => {}
                }
                return;
            }
            // Failed: the disk isn't bootable until the last step, so
            // installing again (as is, or with other answers) is safe.
            Page::Done => {
                match k.code {
                    KeyCode::Char('r') => self.start(inst),
                    KeyCode::Char('b') => {
                        self.outcome = None;
                        self.fm(Id::Confirm).text.clear();
                        self.go(Page::Network);
                    }
                    KeyCode::Char('s') | KeyCode::Char('q') => self.exit = Some(Exit::Shell),
                    KeyCode::Char('p') => self.exit = Some(Exit::Poweroff),
                    _ => {}
                }
                return;
            }
            _ => {}
        }
        let vis = self.visible();
        let Some(&id) = vis.get(self.focus.min(vis.len().saturating_sub(1))) else { return };
        self.focus = self.focus.min(vis.len().saturating_sub(1));
        let is_list = matches!(self.f(id).kind, Kind::Choice(_) | Kind::Pick(_));
        match k.code {
            KeyCode::Esc => {
                self.status = None;
                let p = self.page.prev();
                self.go(p);
            }
            KeyCode::Tab => {
                self.leave_field();
                self.focus = (self.focus + 1).min(self.visible().len().saturating_sub(1));
            }
            KeyCode::BackTab => {
                self.leave_field();
                self.focus = self.focus.saturating_sub(1);
            }
            KeyCode::Down if !is_list => {
                self.leave_field();
                self.focus = (self.focus + 1).min(self.visible().len().saturating_sub(1));
            }
            KeyCode::Up if !is_list => {
                self.leave_field();
                self.focus = self.focus.saturating_sub(1);
            }
            KeyCode::PageDown if self.page == Page::Summary => self.scroll = self.scroll.saturating_add(10),
            KeyCode::PageUp if self.page == Page::Summary => self.scroll = self.scroll.saturating_sub(10),
            KeyCode::Down | KeyCode::Right if is_list => {
                let f = self.fm(id);
                let n = match &f.kind {
                    Kind::Choice(o) => o.len(),
                    _ => f.matches().len(),
                };
                if n > 0 {
                    f.sel = (f.sel + 1) % n;
                }
            }
            KeyCode::Up | KeyCode::Left if is_list => {
                let f = self.fm(id);
                let n = match &f.kind {
                    Kind::Choice(o) => o.len(),
                    _ => f.matches().len(),
                };
                if n > 0 {
                    f.sel = (f.sel + n - 1) % n;
                }
            }
            KeyCode::Enter => {
                if self.page == Page::Summary {
                    let disk = self.prepared.as_ref().and_then(|p| p.answers.disk.clone()).unwrap_or_default();
                    if let PlanState::Known(pl) = &self.plan
                        && let Some(r) = &pl.refusal
                    {
                        self.status = Some(r.clone());
                        return;
                    }
                    if self.val(Id::Confirm) == disk {
                        self.start(inst);
                    } else {
                        self.status = Some(format!("type {disk} to erase it and install, or Esc to go back"));
                    }
                    return;
                }
                if matches!(self.f(id).kind, Kind::Keys) && !self.f(id).text.is_empty() {
                    let t = self.f(id).text.trim().to_string();
                    if install::key_source(&t).is_some() {
                        match self.machine.fetch_keys(&t) {
                            Ok(keys) => {
                                self.status = Some(format!("{} key{} from {t}", keys.len(), if keys.len() == 1 { "" } else { "s" }));
                                let f = self.fm(id);
                                f.keys.extend(keys);
                                f.text.clear();
                            }
                            Err(why) => self.status = Some(why),
                        }
                        return;
                    }
                    match ip::ssh_key(&t) {
                        Ok(()) => {
                            let f = self.fm(id);
                            f.keys.push(t);
                            f.text.clear();
                            self.status = None;
                        }
                        Err(why) => self.status = Some(why),
                    }
                    return;
                }
                self.leave_field();
                if self.focus + 1 >= self.visible().len() {
                    self.next_page(inst);
                } else {
                    self.focus += 1;
                }
            }
            KeyCode::Backspace => {
                let f = self.fm(id);
                if f.text.pop().is_none() && matches!(f.kind, Kind::Keys) {
                    f.keys.pop();
                }
                f.sel = 0;
            }
            KeyCode::Char('u') if ctrl => {
                let f = self.fm(id);
                f.text.clear();
                f.sel = 0;
            }
            KeyCode::Char(' ') if matches!(self.f(id).kind, Kind::Toggle) => {
                let f = self.fm(id);
                f.on = !f.on;
            }
            KeyCode::Char(c) if !ctrl => {
                let f = self.fm(id);
                if matches!(f.kind, Kind::Text { .. } | Kind::Pick(_) | Kind::Keys) {
                    f.text.push(c);
                    f.sel = 0;
                }
            }
            _ => {}
        }
    }

    pub fn draw(&self, fr: &mut Frame) {
        let area = fr.area();
        let [top, body, bottom] = Layout::vertical([Constraint::Length(1), Constraint::Min(3), Constraint::Length(2)]).areas(area);
        let step = PAGES.iter().position(|p| *p == self.page).map(|i| format!(" ({}/{})", i + 1, PAGES.len())).unwrap_or_default();
        fr.render_widget(
            Paragraph::new(format!(" enewaldOS installer: {}{step}", self.page.title())).style(Style::new().add_modifier(Modifier::REVERSED)),
            top,
        );
        match self.page {
            Page::Welcome => self.draw_welcome(fr, body),
            Page::Summary => self.draw_summary(fr, body),
            Page::Progress | Page::Done => self.draw_progress(fr, body),
            _ => self.draw_fields(fr, body),
        }
        let help = match self.page {
            Page::Welcome => "Enter: start   Ctrl-C: quit",
            Page::Summary => "PgUp/PgDn: scroll the config   Enter: install   Esc: back   Ctrl-C: quit",
            Page::Progress => "Installing; the log is in /tmp/enewald-install.log",
            Page::Done if self.outcome == Some(true) => "r: reboot   p: power off   q: shell",
            Page::Done => "r: retry   b: back to the answers   s: shell   p: power off",
            _ => "Enter: next   Tab/Shift-Tab: fields   Up/Down: lists   Space: toggle   Esc: back   Ctrl-C: quit",
        };
        let mut lines = vec![];
        lines.push(match &self.status {
            Some(s) => Line::from(Span::styled(format!(" {s}"), Style::new().fg(Color::Red).add_modifier(Modifier::BOLD))),
            None => Line::from(""),
        });
        lines.push(Line::from(Span::styled(format!(" {help}"), Style::new().add_modifier(Modifier::DIM))));
        fr.render_widget(Paragraph::new(lines), bottom);
    }

    fn draw_welcome(&self, fr: &mut Frame, area: Rect) {
        let text = vec![
            Line::from(""),
            Line::from(" This installs enewaldOS: FreeBSD, OpenRC and enewald, configured by a"),
            Line::from(" Lua config that this installer writes from your answers."),
            Line::from(""),
            Line::from(" It asks for the host and network, time zone and keyboard, the disk, the"),
            Line::from(" accounts and the software; then it shows the config and asks before it"),
            Line::from(" erases the disk. Nothing is written until then."),
            Line::from(""),
            Line::from(" Afterwards the config is in /etc/enewald/config: edit it and run"),
            Line::from(" `enewald switch` to change the installed system."),
            Line::from(""),
            Line::from(format!(" Disks found: {}", self.disks)),
        ];
        fr.render_widget(Paragraph::new(text).block(Block::bordered()), area);
    }

    fn draw_fields(&self, fr: &mut Frame, area: Rect) {
        let mut lines: Vec<Line> = Vec::new();
        let focus = self.focused();
        let root_locked = self.val(Id::RootPw).is_empty();
        for id in self.visible() {
            let f = self.f(id);
            let here = focus == Some(id);
            let hl = if here { Style::new().add_modifier(Modifier::REVERSED) } else { Style::new().add_modifier(Modifier::UNDERLINED) };
            let label = Span::raw(format!(" {:<22} ", f.label));
            let value = match &f.kind {
                Kind::Text { secret } => {
                    let shown = if *secret { "*".repeat(f.text.chars().count()) } else { f.text.clone() };
                    let hint = match id {
                        Id::RootPw if f.text.is_empty() => "  (empty: root is locked; the user gets doas)",
                        Id::UserPw if f.text.is_empty() => "  (empty: ssh keys only)",
                        Id::Dns if f.text.is_empty() => "  (space-separated)",
                        Id::Iface => "  (empty: the first one)",
                        Id::Full if f.text.is_empty() => "  (empty: no user)",
                        Id::Swap => "  (none: no swap)",
                        Id::Caches if f.text.is_empty() => "  (empty: the template's)",
                        _ => "",
                    };
                    vec![Span::styled(format!("{shown} "), hl), Span::styled(hint, Style::new().add_modifier(Modifier::DIM))]
                }
                Kind::Choice(o) => {
                    let l = o.get(f.sel).map(|x| x.1.as_str()).unwrap_or("");
                    vec![Span::styled(format!("< {l} >"), hl)]
                }
                Kind::Pick(_) => {
                    let hint = if id == Id::Keymap && f.text.is_empty() { "  (empty: US)" } else { "" };
                    vec![Span::styled(format!("{} ", f.text), hl), Span::styled(hint, Style::new().add_modifier(Modifier::DIM))]
                }
                Kind::Toggle => {
                    let forced = id == Id::Admin && root_locked;
                    let on = f.on || forced;
                    let mut v = vec![Span::styled(format!("[{}]", if on { "x" } else { " " }), hl)];
                    if forced {
                        v.push(Span::styled("  (root is locked)", Style::new().add_modifier(Modifier::DIM)));
                    }
                    v
                }
                Kind::Keys => vec![Span::styled(
                    format!("{} key{} ", f.keys.len(), if f.keys.len() == 1 { "" } else { "s" }),
                    Style::new().add_modifier(Modifier::DIM),
                )],
            };
            let mut spans = vec![label];
            spans.extend(value);
            lines.push(Line::from(spans));
            if let Kind::Keys = f.kind {
                for k in &f.keys {
                    let short: String = k.chars().take(56).collect();
                    lines.push(Line::from(format!("   {:<22}   {short}", "")));
                }
                if here {
                    let tail: String = f.text.chars().rev().take(50).collect::<Vec<_>>().into_iter().rev().collect();
                    lines.push(Line::from(vec![Span::raw(format!("   {:<22} > ", "")), Span::styled(format!("{tail} "), hl)]));
                    lines.push(Line::from(Span::styled(
                        format!("   {:<22}   (a key, gh:<user> or a URL; Enter adds; empty Enter: done)", ""),
                        Style::new().add_modifier(Modifier::DIM),
                    )));
                }
            }
            if here && let Kind::Pick(_) = f.kind {
                let m = f.matches();
                let start = f.sel.saturating_sub(3);
                for (i, (v, l)) in m.iter().enumerate().skip(start).take(7) {
                    let st = if i == f.sel { Style::new().add_modifier(Modifier::REVERSED) } else { Style::new() };
                    let shown = if v == l || l.is_empty() { v.clone() } else { format!("{v}  {l}") };
                    lines.push(Line::from(vec![Span::raw(format!("   {:<22} ", "")), Span::styled(shown, st)]));
                }
                if m.is_empty() {
                    lines.push(Line::from(format!("   {:<22} (nothing matches)", "")));
                }
            }
        }
        fr.render_widget(Paragraph::new(lines).block(Block::bordered()), area);
    }

    fn draw_summary(&self, fr: &mut Frame, area: Rect) {
        let Some(p) = &self.prepared else { return };
        let sum = install::summary(&p.answers);
        let rows = sum.len().div_ceil(2) as u16 + 1 + p.caches.len() as u16;
        let [s, c, k] = Layout::vertical([Constraint::Length(rows + 2), Constraint::Min(3), Constraint::Length(3)]).areas(area);
        let items: Vec<(&&str, &String)> = sum.iter().collect();
        let mut lines = Vec::new();
        for pair in items.chunks(2) {
            let cell = |x: Option<&(&&str, &String)>| x.map(|(k, v)| format!(" {:<9} {:<27}", k, v)).unwrap_or_default();
            lines.push(Line::from(format!("{}{}", cell(pair.first()), cell(pair.get(1)))));
        }
        for (u, r) in &p.caches {
            let (text, st) = match r {
                None => ("checking...".to_string(), Style::new().add_modifier(Modifier::DIM)),
                Some(Ok(())) => ("answers".to_string(), Style::new().fg(Color::Green)),
                Some(Err(e)) => (format!("UNREACHABLE: {e}"), Style::new().fg(Color::Red)),
            };
            lines.push(Line::from(vec![Span::raw(format!(" cache     {u}  ")), Span::styled(text, st)]));
        }
        lines.push(match &self.plan {
            PlanState::Unknown => Line::from(""),
            PlanState::Working(_) => Line::from(Span::styled(
                " install   working out what it downloads and builds...",
                Style::new().add_modifier(Modifier::DIM),
            )),
            PlanState::Known(pl) => {
                let st = if pl.refusal.is_some() {
                    Style::new().fg(Color::Red)
                } else if pl.builds > 0 {
                    Style::new().fg(Color::Yellow)
                } else {
                    Style::new()
                };
                Line::from(vec![Span::raw(" install   "), Span::styled(pl.describe(), st)])
            }
            PlanState::Failed(e) => Line::from(Span::styled(
                format!(" install   unknown: {}", e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim()),
                Style::new().fg(Color::Red),
            )),
        });
        fr.render_widget(Paragraph::new(lines).block(Block::bordered().title(" Answers ")), s);
        fr.render_widget(
            Paragraph::new(p.config.as_str())
                .scroll((self.scroll, 0))
                .wrap(Wrap { trim: false })
                .block(Block::bordered().title(format!(" {} ", p.dir.join("config.lua").display()))),
            c,
        );
        let disk = p.answers.disk.clone().unwrap_or_default();
        let f = self.f(Id::Confirm);
        fr.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw(format!(" Type {disk} to ERASE it and install: ")),
                Span::styled(format!("{} ", f.text), Style::new().add_modifier(Modifier::REVERSED)),
            ]))
            .block(Block::bordered()),
            k,
        );
    }

    fn draw_progress(&self, fr: &mut Frame, area: Rect) {
        let pr = &self.progress;
        let [st_area, dl, bl, area] =
            Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Length(1), Constraint::Min(3)]).areas(area);
        let step = match &pr.step {
            Some((n, m, what)) => format!(" Step {n}/{m}: {what}"),
            None => format!(" {}", self.log.iter().rev().find(|l| l.starts_with("enewald-install:")).cloned().unwrap_or_default()),
        };
        fr.render_widget(Paragraph::new(step).style(Style::new().add_modifier(Modifier::BOLD)), st_area);
        let ratio = |a: f64, b: f64| if b > 0.0 { (a / b).clamp(0.0, 1.0) } else { 1.0 };
        if pr.paths > 0 {
            fr.render_widget(
                Gauge::default().ratio(ratio(pr.bytes_done as f64, pr.bytes as f64)).label(format!(
                    "downloaded {} of {} ({}/{} paths)",
                    install::human_bytes(pr.bytes_done.min(pr.bytes)),
                    install::human_bytes(pr.bytes),
                    pr.paths_done,
                    pr.paths
                )),
                dl,
            );
        }
        if pr.builds > 0 {
            let now = pr.building.first().map(|b| format!(": {b}")).unwrap_or_default();
            fr.render_widget(
                Gauge::default()
                    .ratio(ratio(pr.builds_done as f64, pr.builds as f64))
                    .label(format!("built {} of {}{now}", pr.builds_done, pr.builds)),
                bl,
            );
        }
        let h = area.height.saturating_sub(2) as usize;
        let title = match self.outcome {
            None => " Output ".to_string(),
            Some(true) => " Installed. Remove the installer medium, then reboot. ".to_string(),
            Some(false) => " The install failed: the log is in /tmp/enewald-install.log ".to_string(),
        };
        let lines: Vec<Line> = self.log.iter().skip(self.log.len().saturating_sub(h)).map(|l| Line::from(l.as_str())).collect();
        let st = match self.outcome {
            Some(false) => Style::new().fg(Color::Red),
            Some(true) => Style::new().fg(Color::Green),
            None => Style::new(),
        };
        fr.render_widget(Paragraph::new(lines).block(Block::bordered().title(Span::styled(title, st))), area);
    }
}

/// The real installer: writes the config under `out` and runs
/// enewald-install, its output into the TUI and /tmp/enewald-install.log.
pub struct Real {
    template: PathBuf,
    out: PathBuf,
    save: Option<PathBuf>,
    plans: u32,
    /// The plan's `enewald build --dry-run`, while it runs.
    plan_pid: std::sync::Arc<std::sync::Mutex<Option<u32>>>,
}

impl Installer for Real {
    fn prepare(&mut self, a: &Answers) -> Result<Ready> {
        // answers may change after going back: a fresh directory each time
        if self.out.exists() {
            std::fs::remove_dir_all(&self.out)?;
        }
        let image = install::prepare(a, &self.template, &self.out)?;
        if let Some(f) = &self.save {
            ip::save(f, a)?;
        }
        Ok(Ready {
            dir: self.out.clone(),
            config: std::fs::read_to_string(self.out.join("config.lua"))?,
            caches: install::cache_urls(a, &image),
        })
    }

    fn check_caches(&mut self, urls: Vec<String>) -> mpsc::Receiver<Vec<(String, std::result::Result<(), String>)>> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(install::check_caches(&urls));
        });
        rx
    }

    fn start(&mut self, a: &Answers, dir: &Path) -> Result<mpsc::Receiver<Msg>> {
        use std::io::{BufRead, BufReader, Write};
        use std::process::Stdio;
        // installing evaluates too: no plan beside it
        self.stop_plan();
        let disk = a.disk.clone().unwrap_or_default();
        let mut child = install::install_command(a, &disk, dir, true, true).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null()).spawn()?;
        let (tx, rx) = mpsc::channel();
        let log = std::sync::Arc::new(std::sync::Mutex::new(std::fs::File::create("/tmp/enewald-install.log")?));
        let mut readers = Vec::new();
        for r in [Box::new(child.stdout.take().expect("stdout")) as Box<dyn std::io::Read + Send>, Box::new(child.stderr.take().expect("stderr"))] {
            let (tx, log) = (tx.clone(), log.clone());
            readers.push(std::thread::spawn(move || {
                for l in BufReader::new(r).split(b'\n').map_while(|l| l.ok()) {
                    let l = String::from_utf8_lossy(&l);
                    // progress lines redraw themselves with \r: keep the last
                    let l = l.rsplit('\r').find(|s| !s.is_empty()).unwrap_or("").to_string();
                    let _ = writeln!(log.lock().expect("log"), "{l}");
                    let _ = tx.send(Msg::Line(l));
                }
            }));
        }
        std::thread::spawn(move || {
            for r in readers {
                let _ = r.join();
            }
            let ok = child.wait().map(|s| s.success()).unwrap_or(false);
            let _ = tx.send(Msg::Done(ok));
        });
        Ok(rx)
    }

    fn plan(&mut self, dir: &Path) -> Option<mpsc::Receiver<Result<install::Plan, String>>> {
        if !install::can_plan() {
            return None;
        }
        // one at a time: each evaluates nixpkgs (GBs of memory)
        self.stop_plan();
        self.plans += 1;
        let scratch = std::env::temp_dir().join(format!("enewald-plan-{}-{}", std::process::id(), self.plans));
        let (tx, rx) = mpsc::channel();
        let (dir, pid) = (dir.to_path_buf(), self.plan_pid.clone());
        std::thread::spawn(move || {
            let r = install::plan_with(&dir, &scratch, |id| *pid.lock().expect("pid") = Some(id)).map_err(|e| format!("{e:#}"));
            *pid.lock().expect("pid") = None;
            let _ = tx.send(r);
        });
        Some(rx)
    }
}

impl Real {
    pub fn new(template: PathBuf, out: PathBuf, save: Option<PathBuf>) -> Real {
        Real { template, out, save, plans: 0, plan_pid: Default::default() }
    }

    /// Stop a plan still being worked out.
    fn stop_plan(&self) {
        if let Some(pid) = *self.plan_pid.lock().expect("pid") {
            // the dry run leads its own process group (the evaluator too)
            unsafe { libc::kill(-(pid as i32), libc::SIGTERM) };
        }
    }
}

/// Restores the terminal however the TUI ends.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        use ratatui::crossterm::{cursor, execute, terminal};
        let _ = terminal::disable_raw_mode();
        let _ = execute!(std::io::stdout(), terminal::LeaveAlternateScreen, cursor::Show);
    }
}

/// Run the TUI on this terminal. A serial console often reports no size:
/// then COLUMNS/LINES, else 80x24.
/// Returns how it ended and whether an install ran and worked.
pub fn run(m: &Machine, modules: &[Module], inst: &mut dyn Installer) -> Result<(Exit, Option<bool>)> {
    use ratatui::backend::CrosstermBackend;
    use ratatui::crossterm::{cursor, event, execute, terminal};
    use ratatui::{Terminal, TerminalOptions, Viewport};
    let size = terminal::size().ok().filter(|(w, h)| *w >= 40 && *h >= 12);
    terminal::enable_raw_mode()?;
    let _restore = Restore;
    execute!(std::io::stdout(), terminal::EnterAlternateScreen, cursor::Hide, terminal::Clear(terminal::ClearType::All))?;
    let backend = CrosstermBackend::new(std::io::stdout());
    let mut term = match size {
        Some(_) => Terminal::new(backend)?,
        None => {
            let env = |k: &str, d: u16| std::env::var(k).ok().and_then(|v| v.parse().ok()).filter(|n: &u16| *n >= 12).unwrap_or(d);
            Terminal::with_options(backend, TerminalOptions { viewport: Viewport::Fixed(Rect::new(0, 0, env("COLUMNS", 80), env("LINES", 24))) })?
        }
    };
    let mut app = App::new(m, modules);
    // Draw only when something changed: on a serial console every frame
    // costs bytes, even an unchanged one.
    let mut dirty = true;
    // For tests: each frame as text, to a file (a serial console only shows
    // the cells that changed).
    let snap = std::env::var_os("ENEWALD_TUI_SCREEN").map(PathBuf::from);
    loop {
        dirty |= app.tick();
        if dirty {
            let f = term.draw(|f| app.draw(f))?;
            if let Some(p) = &snap {
                let b = f.buffer;
                let mut s = String::new();
                for y in 0..b.area.height {
                    for x in 0..b.area.width {
                        s.push_str(b[(x, y)].symbol());
                    }
                    s.push('\n');
                }
                let tmp = p.with_extension("new");
                if std::fs::write(&tmp, s).is_ok() {
                    let _ = std::fs::rename(&tmp, p);
                }
            }
            dirty = false;
        }
        if let Some(e) = app.exit {
            return Ok((e, app.outcome));
        }
        if event::poll(std::time::Duration::from_millis(150))? {
            match event::read()? {
                event::Event::Key(k) if k.kind == event::KeyEventKind::Press => {
                    app.handle(k, inst);
                    dirty = true;
                }
                event::Event::Resize(..) => {
                    term.autoresize()?;
                    dirty = true;
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install_prompt::Disk;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[derive(Default)]
    struct Fake {
        prepared: Option<Answers>,
        started: bool,
        /// installs that fail before one works
        failures: u32,
        runs: u32,
        /// the plan says it can't be installed from here
        refuse: bool,
    }

    impl Installer for Fake {
        fn prepare(&mut self, a: &Answers) -> Result<Ready> {
            self.prepared = Some(a.clone());
            Ok(Ready {
                dir: PathBuf::from("/tmp/x"),
                config: install::config_lua(a, &[Module { name: "web".into(), title: "Web".into() }])?,
                caches: vec!["http://10.0.2.2:31180".into(), "http://down.example".into()],
            })
        }
        fn check_caches(&mut self, urls: Vec<String>) -> mpsc::Receiver<Vec<(String, std::result::Result<(), String>)>> {
            let (tx, rx) = mpsc::channel();
            let r = urls.into_iter().map(|u| { let ok = if u.contains("down") { Err("connection refused".into()) } else { Ok(()) }; (u, ok) }).collect();
            tx.send(r).unwrap();
            rx
        }
        fn plan(&mut self, _: &Path) -> Option<mpsc::Receiver<Result<install::Plan, String>>> {
            let (tx, rx) = mpsc::channel();
            let refusal = self.refuse.then(|| "1 derivation must be built, and this machine can't build".to_string());
            tx.send(Ok(install::Plan { download_paths: 85, download_bytes: 412 << 20, builds: refusal.is_some() as usize, refusal })).unwrap();
            Some(rx)
        }
        fn start(&mut self, _: &Answers, _: &Path) -> Result<mpsc::Receiver<Msg>> {
            self.started = true;
            self.runs += 1;
            let (tx, rx) = mpsc::channel();
            for l in [
                "@@ step 1/5 partitioning /dev/vtbd0",
                "enewald-install: partitioning /dev/vtbd0",
                "@@ step 3/5 building config.lua from /tmp/x",
                "@@ plan 2 3145728 1",
                "@@ fetched 1048576 /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-zlib-1.3",
                "@@ build /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-enewaldOS-system-aarch64.drv",
            ] {
                tx.send(Msg::Line(l.into()))?;
            }
            if self.runs <= self.failures {
                tx.send(Msg::Line("error: fetching ...: connection refused".into()))?;
                tx.send(Msg::Done(false))?;
            } else {
                tx.send(Msg::Line("enewald-install: done.".into()))?;
                tx.send(Msg::Done(true))?;
            }
            Ok(rx)
        }
    }

    fn machine(zones: Option<PathBuf>) -> Machine {
        Machine {
            disks: vec![Disk { name: "vtbd0".into(), bytes: 16 << 30, descr: "VirtIO Block Device".into() }],
            ifaces: vec!["vtnet0".into()],
            ram: 4 << 30,
            zoneinfo: zones,
            fetch_keys: Some(|src: &str| if src == "gh:eino" { Ok(vec!["ssh-ed25519 GH1 a".into()]) } else { Err(format!("{src}: not found")) }),
            ..Default::default()
        }
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    /// Type a string the way a terminal sends it: \r Enter, \t Tab, \x1b Esc.
    fn typed(app: &mut App, inst: &mut Fake, s: &str) {
        for c in s.chars() {
            let k = match c {
                '\r' => key(KeyCode::Enter),
                '\t' => key(KeyCode::Tab),
                '\x1b' => key(KeyCode::Esc),
                '\x02' => key(KeyCode::Right), // in these tests: next choice
                c => key(KeyCode::Char(c)),
            };
            app.handle(k, inst);
        }
    }

    fn screen(app: &App) -> String {
        let mut t = Terminal::new(TestBackend::new(80, 24)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let b = t.backend().buffer();
        let mut s = String::new();
        for y in 0..b.area.height {
            for x in 0..b.area.width {
                s.push_str(b[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    }

    fn mods() -> Vec<Module> {
        vec![Module { name: "web".into(), title: "Web server".into() }]
    }

    #[test]
    fn a_whole_install() {
        let dir = std::env::temp_dir().join(format!("enewald-tui-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("Europe")).unwrap();
        std::fs::write(dir.join("zone.tab"), "FI\t+6010+02458\tEurope/Helsinki\nSE\t+5920+01803\tEurope/Stockholm\n").unwrap();
        let mut app = App::new(&machine(Some(dir.clone())), &mods());
        let mut inst = Fake::default();
        assert!(screen(&app).contains("This installs enewaldOS"));
        typed(&mut app, &mut inst, "\r");
        // host: clear the default, type box; network: static
        app.handle(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL), &mut inst);
        typed(&mut app, &mut inst, "box\r\x02\r10.0.2.15/24\r10.0.2.2\r10.0.2.3\r\r");
        assert_eq!(app.page, Page::Locale, "{:?} {}", app.status, screen(&app));
        // time zone: filter by "hels" and take the match; no keymap
        app.handle(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL), &mut inst);
        typed(&mut app, &mut inst, "hels");
        assert!(screen(&app).contains("Europe/Helsinki"), "{}", screen(&app));
        // no keymap; a locale; NTP stays on
        typed(&mut app, &mut inst, "\r\rfi_FI\r\r");
        assert!(app.status.as_deref().unwrap_or("").contains("pick a locale"), "{:?}", app.status);
        assert_eq!(app.focused(), Some(Id::Locale));
        typed(&mut app, &mut inst, ".UTF-8\r\r");
        assert_eq!(app.page, Page::Disk, "{:?}", app.status);
        assert!(screen(&app).contains("< vtbd0  16G  VirtIO Block Device >"), "{}", screen(&app));
        assert!(screen(&app).contains("4G"), "swap defaults to the RAM");
        typed(&mut app, &mut inst, "\r\r");
        assert_eq!(app.page, Page::Accounts);
        // root locked; a user with a key, also for root
        typed(&mut app, &mut inst, "\rEino Tester\r");
        assert_eq!(app.val(Id::Login), "eino", "suggested from the full name");
        assert!(screen(&app).contains("(root is locked)"));
        typed(&mut app, &mut inst, "\r\r\rnot a key\r");
        assert!(app.status.as_deref().unwrap_or("").contains("not an ssh public key"));
        app.handle(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL), &mut inst);
        typed(&mut app, &mut inst, "ssh-ed25519 AAAA e@h\rgh:nobody\r");
        assert!(app.status.as_deref().unwrap_or("").contains("gh:nobody: not found"), "{:?}", app.status);
        app.handle(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL), &mut inst);
        typed(&mut app, &mut inst, "gh:eino\r");
        assert!(app.status.as_deref().unwrap_or("").contains("1 key from gh:eino"), "{:?}", app.status);
        typed(&mut app, &mut inst, "\r \r");
        assert_eq!(app.page, Page::Software, "{:?} {}", app.status, screen(&app));
        typed(&mut app, &mut inst, " \r\r");
        assert_eq!(app.page, Page::Summary, "{:?}", app.status);
        assert!(screen(&app).contains("working out what it downloads"), "{}", screen(&app));
        app.tick();
        let s = screen(&app);
        assert!(s.contains("imports = { \"base\", \"modules/web\" }") && s.contains("Type vtbd0 to ERASE it"), "{s}");
        assert!(s.contains("downloads 412 MB (85 store paths), builds nothing"), "{s}");
        assert!(s.contains("http://10.0.2.2:31180  answers") && s.contains("http://down.example  UNREACHABLE: connection refused"), "{s}");
        let a = inst.prepared.clone().unwrap();
        assert_eq!(a.hostname, "box");
        assert_eq!(a.timezone.as_deref(), Some("Europe/Helsinki"));
        assert_eq!(a.swap.as_deref(), Some("4G"));
        assert_eq!(a.root.password, "*");
        assert_eq!(a.root.authorized_keys, vec!["ssh-ed25519 AAAA e@h", "ssh-ed25519 GH1 a"]);
        assert_eq!((a.locale.as_deref(), a.ntp), (Some("fi_FI.UTF-8"), true));
        let u = a.user.clone().unwrap();
        assert_eq!((u.name.as_str(), u.password.as_str(), u.admin), ("eino", "*", true));
        assert_eq!(a.modules, vec!["web"]);
        // a wrong confirmation installs nothing; the disk's name does
        typed(&mut app, &mut inst, "yes\r");
        assert!(!inst.started && app.status.as_deref().unwrap_or("").contains("type vtbd0"));
        app.handle(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL), &mut inst);
        typed(&mut app, &mut inst, "vtbd0\r");
        assert!(inst.started);
        app.tick();
        assert_eq!(app.page, Page::Done);
        assert!(screen(&app).contains("Installed. Remove the installer medium"));
        typed(&mut app, &mut inst, "r");
        assert_eq!(app.exit, Some(Exit::Reboot));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pages_are_checked_before_moving_on() {
        let mut app = App::new(&machine(None), &mods());
        let mut inst = Fake::default();
        typed(&mut app, &mut inst, "\r");
        app.handle(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL), &mut inst);
        typed(&mut app, &mut inst, "bad_host\r\r");
        assert_eq!(app.page, Page::Network);
        assert!(app.status.as_deref().unwrap_or("").contains("host name"));
        assert_eq!(app.focused(), Some(Id::Host), "focus goes to the field to fix");
        // accounts: root locked and no user, no keys: nobody could become root
        app.handle(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL), &mut inst);
        typed(&mut app, &mut inst, "box\r\r\r\r\r\r\r\r");
        assert_eq!(app.page, Page::Accounts, "{:?}", app.status);
        typed(&mut app, &mut inst, "\r\r\r");
        assert_eq!(app.page, Page::Accounts);
        assert!(app.status.as_deref().unwrap_or("").contains("root"), "{:?}", app.status);
        // root passwords that differ
        typed(&mut app, &mut inst, "pw\rpx\r\r\r");
        assert!(app.status.as_deref().unwrap_or("").contains("differ"), "{:?}", app.status);
        // Esc goes back a page, keeping the answers
        typed(&mut app, &mut inst, "\x1b");
        assert_eq!(app.page, Page::Disk);
        assert_eq!(app.val(Id::Host), "box");
        // Ctrl-C quits before installing
        app.handle(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL), &mut inst);
        assert_eq!(app.exit, Some(Exit::Quit));
        assert!(!inst.started);
    }

    #[test]
    fn it_fits_a_serial_console() {
        // every page draws in 80x24 without panicking
        let mut app = App::new(&machine(None), &mods());
        let mut inst = Fake::default();
        for _ in 0..8 {
            let _ = screen(&app);
            typed(&mut app, &mut inst, "\r");
        }
        let _ = screen(&app);
    }

    #[test]
    fn progress_and_a_retry() {
        let mut app = App::new(&machine(None), &mods());
        let mut inst = Fake { failures: 1, ..Default::default() };
        // straight to the summary (answers as in a_whole_install, shorter)
        typed(&mut app, &mut inst, "\r\r\r\r\r\r\r\r\r\rEino\r\r\r\r");
        typed(&mut app, &mut inst, "ssh-ed25519 AAAA e@h\r\r \r\r\r");
        assert_eq!(app.page, Page::Summary, "{:?} {}", app.status, screen(&app));
        typed(&mut app, &mut inst, "vtbd0\r");
        assert_eq!(app.page, Page::Progress);
        // the @@ lines drive the step and gauges, the rest is the log
        let mut app2 = App::new(&machine(None), &mods());
        for l in ["step 3/5 building config.lua", "plan 2 3145728 1", "fetched 1048576 /nix/store/a-zlib", "build /nix/store/b-enewaldOS-system-aarch64.drv"] {
            app2.progress.take(l);
        }
        app2.page = Page::Progress;
        let s = screen(&app2);
        assert!(s.contains("Step 3/5: building config.lua"), "{s}");
        assert!(s.contains("downloaded 1 MB of 3 MB (1/2 paths)"), "{s}");
        assert!(s.contains("built 0 of 1: enewaldOS-system-aarch64"), "{s}");
        // the first install fails: retry is offered, and works
        app.tick();
        assert_eq!((app.page, app.outcome), (Page::Done, Some(false)));
        let s = screen(&app);
        assert!(s.contains("The install failed") && s.contains("r: retry") && s.contains("connection refused"), "{s}");
        assert!(!s.contains("@@"), "progress lines stay out of the log: {s}");
        typed(&mut app, &mut inst, "r");
        assert_eq!(app.page, Page::Progress);
        app.tick();
        assert_eq!((app.page, app.outcome, inst.runs), (Page::Done, Some(true), 2));
        assert!(screen(&app).contains("r: reboot"));
        assert!(!screen(&app).contains("connection refused"), "a retry starts a fresh log");
    }

    #[test]
    fn a_plan_that_cant_be_done_here_installs_nothing() {
        let mut app = App::new(&machine(None), &mods());
        let mut inst = Fake { refuse: true, ..Default::default() };
        typed(&mut app, &mut inst, "\r\r\r\r\r\r\r\r\r\rEino\r\r\r\r");
        typed(&mut app, &mut inst, "ssh-ed25519 AAAA e@h\r\r \r\r\r");
        assert_eq!(app.page, Page::Summary, "{:?}", app.status);
        app.tick();
        assert!(screen(&app).contains("CAN'T: 1 build this machine can't do"), "{}", screen(&app));
        typed(&mut app, &mut inst, "vtbd0\r");
        assert!(!inst.started, "nothing starts");
        assert!(app.status.as_deref().unwrap_or("").contains("this machine can't build"), "{:?}", app.status);
    }

    #[test]
    fn a_failure_can_go_back_to_the_answers() {
        let mut app = App::new(&machine(None), &mods());
        let mut inst = Fake { failures: 9, ..Default::default() };
        typed(&mut app, &mut inst, "\r\r\r\r\r\r\r\r\r\rEino\r\r\r\r");
        typed(&mut app, &mut inst, "ssh-ed25519 AAAA e@h\r\r \r\r\rvtbd0\r");
        app.tick();
        assert_eq!(app.outcome, Some(false));
        typed(&mut app, &mut inst, "b");
        assert_eq!(app.page, Page::Network);
        assert_eq!(app.val(Id::Full), "Eino", "the answers stay");
        assert_eq!(app.val(Id::Confirm), "", "the disk must be confirmed again");
    }
}
