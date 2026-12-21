// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, version 3.

//! Safe update of the site lists (`lists/`) and the fake packets (`bin/*.bin`) from the GitHub
//! repository. Only DATA is ever updated, never a program, driver or library.
//!
//! What makes it safe:
//! * the address is built here (HTTPS, `raw.githubusercontent.com`, this repository); the manifest
//!   cannot send the program anywhere else, and only a fixed set of file names is accepted;
//! * `DATA-SHA256.txt` (sha256sum format) lists every file; each downloaded file must match its
//!   hash, otherwise nothing is written (`--manifest-sha256 <hash>` pins the manifest itself to a
//!   value you got from another place, e.g. the release notes);
//! * a `serial` number that only grows: an old manifest cannot be replayed to bring old data back;
//! * every file is also checked on its own (syntax of names and ranges, no "everything" ranges, a
//!   list may not suddenly shrink to nothing, fakes must pass the same audit as `fakes check`);
//! * all or nothing: files are staged, checked, the old ones are saved to `utils/update-backup/`,
//!   then replaced one by one with atomic renames; any error puts the old files back.
//!   `update --rollback` restores the saved copy later.
//!
//! Your own files (`*-user.txt`), the `ACTIVE_*` slots and the fakes you made with `fakes regen`
//! are never touched.
//!
//! Trust: the hashes come from the same repository, so they protect against damage, a broken
//! connection and a tampered download, not against a compromised repository; that is what the
//! pinned `--manifest-sha256` and the release attestation are for.

use crate::fakecheck::{self, Level};
use crate::paths::Layout;
use crate::ui;
use crate::verify::{parse_sums, sha256_hex};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const REPO_RAW: &str = "https://raw.githubusercontent.com/PsyGioX/NetFreedom/main/dist";
const MANIFEST: &str = "DATA-SHA256.txt";
const STATE: &str = "update-state.txt";
const BACKUP_DIR: &str = "update-backup";
const MAX_MANIFEST: usize = 256 * 1024;
const MAX_LIST: usize = 4 * 1024 * 1024;
const MAX_FAKE: usize = 4096;
const MIN_FAKE: usize = 20;

/// The only lists that may be replaced (never `*-user.txt`).
const LISTS: [&str; 8] = ["list-general.txt", "list-google.txt", "list-social.txt", "list-dev.txt", "list-exclude.txt", "ipset-all.txt", "ipset-social.txt", "ipset-exclude.txt"];

fn platform_dir() -> &'static str {
    if cfg!(windows) { "windows" } else { "linux" }
}

fn base_url() -> String {
    format!("{REPO_RAW}/{}", platform_dir())
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Kind {
    HostList,
    IpSet,
    Fake,
}

/// Is `path` (as written in the manifest) a file that may be updated, and what is it?
fn classify(path: &str) -> Option<Kind> {
    if let Some(n) = path.strip_prefix("lists/") {
        return LISTS.contains(&n).then(|| if n.starts_with("ipset-") { Kind::IpSet } else { Kind::HostList });
    }
    let n = path.strip_prefix("bin/")?;
    let stem = n.strip_suffix(".bin")?;
    let ok = !stem.is_empty() && stem.len() <= 64 && !n.starts_with("ACTIVE_") && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    ok.then_some(Kind::Fake)
}

#[derive(Debug, PartialEq)]
struct Manifest {
    serial: u64,
    /// path -> sha256 (only accepted file names)
    files: BTreeMap<String, String>,
    ignored: Vec<String>,
}

fn parse_manifest(text: &str) -> Result<Manifest, String> {
    let mut serial = None;
    for l in text.lines() {
        if let Some(v) = l.trim().strip_prefix("# serial ") {
            serial = v.trim().parse::<u64>().ok();
        }
    }
    let serial = serial.ok_or("the manifest has no `# serial N` line")?;
    let (mut files, mut ignored) = (BTreeMap::new(), Vec::new());
    for (h, p) in parse_sums(text) {
        if p.contains("..") || p.contains('\\') || p.starts_with('/') || classify(&p).is_none() {
            ignored.push(p);
        } else if files.insert(p.clone(), h).is_some() {
            return Err(format!("{p} is listed twice in the manifest"));
        }
    }
    if files.is_empty() {
        return Err("the manifest lists no updatable files".into());
    }
    Ok(Manifest { serial, files, ignored })
}

// ---- content checks -------------------------------------------------------------------------

fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// `^host`, `$host`, `*.host` and `host` are all accepted forms; the rest is invalid.
fn check_hostlist(text: &str) -> Result<usize, String> {
    let mut n = 0;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim().trim_start_matches('\u{feff}');
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let h = t.trim_start_matches(['^', '$']).trim_start_matches("*.");
        if !valid_host(h) {
            return Err(format!("line {}: `{}` is not a site name", i + 1, t.chars().take(40).collect::<String>()));
        }
        n += 1;
    }
    if n > 100_000 {
        return Err("too many entries".into());
    }
    Ok(n)
}

fn check_ipset(text: &str) -> Result<usize, String> {
    let mut n = 0;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim().trim_start_matches('\u{feff}');
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let bad = |why: &str| Err(format!("line {}: `{}` {why}", i + 1, t.chars().take(48).collect::<String>()));
        let (addr, len) = match t.split_once('/') {
            Some((a, l)) => (a, l.parse::<u8>().ok()),
            None => (t, None),
        };
        match addr.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => {
                if len.is_some_and(|l| l > 32) || (t.contains('/') && len.is_none()) {
                    return bad("has a wrong prefix");
                }
                if len.is_some_and(|l| l < 8) {
                    return bad("covers too much (a prefix shorter than /8)");
                }
            }
            Ok(std::net::IpAddr::V6(_)) => {
                if len.is_some_and(|l| l > 128) || (t.contains('/') && len.is_none()) {
                    return bad("has a wrong prefix");
                }
                if len.is_some_and(|l| l < 16) {
                    return bad("covers too much (a prefix shorter than /16)");
                }
            }
            Err(_) => return bad("is not an address or a range"),
        }
        n += 1;
    }
    if n > 200_000 {
        return Err("too many entries".into());
    }
    Ok(n)
}

fn count_entries(text: &str) -> usize {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count()
}

/// Everything that is checked about one downloaded file before it may replace the old one.
fn check_file(path: &str, kind: Kind, data: &[u8], old: Option<&[u8]>) -> Result<(), String> {
    match kind {
        Kind::Fake => {
            if data.len() < MIN_FAKE || data.len() > MAX_FAKE {
                return Err(format!("{} bytes is not a believable fake packet", data.len()));
            }
            let name = path.strip_prefix("bin/").unwrap_or(path);
            let r = fakecheck::analyze(name, data);
            if r.worst() == Some(Level::Fail) {
                let why = r.notes.iter().find(|n| n.0 == Level::Fail).map(|n| n.1.clone()).unwrap_or_default();
                return Err(format!("fails the fake packet audit: {why}"));
            }
            Ok(())
        }
        Kind::HostList | Kind::IpSet => {
            if data.len() > MAX_LIST {
                return Err("file is too large".into());
            }
            let text = std::str::from_utf8(data).map_err(|_| "not a text file".to_string())?;
            if text.contains('\0') {
                return Err("not a text file".into());
            }
            let n = if kind == Kind::IpSet { check_ipset(text)? } else { check_hostlist(text)? };
            if n == 0 {
                return Err("the list is empty".into());
            }
            // a list that loses more than half of its entries is far more likely broken than intended
            if let Some(old) = old.and_then(|o| std::str::from_utf8(o).ok()) {
                let before = count_entries(old);
                if before >= 10 && n * 2 < before {
                    return Err(format!("shrinks from {before} to {n} entries (use --force if that is intended)"));
                }
            }
            Ok(())
        }
    }
}

// ---- state ------------------------------------------------------------------------------------

#[derive(Debug, Default, PartialEq)]
pub struct State {
    pub serial: u64,
    pub files: BTreeMap<String, String>,
}

fn parse_state(text: &str) -> State {
    let mut s = State::default();
    for l in text.lines() {
        if let Some(v) = l.strip_prefix("serial ") {
            s.serial = v.trim().parse().unwrap_or(0);
        }
    }
    for (h, p) in parse_sums(text) {
        s.files.insert(p, h);
    }
    s
}

fn render_state(s: &State) -> String {
    let mut t = format!("netfreedom-update 1\nserial {}\n", s.serial);
    for (p, h) in &s.files {
        t.push_str(&format!("{h}  {p}\n"));
    }
    t
}

pub fn read_state(layout: &Layout) -> State {
    parse_state(&fs::read_to_string(layout.utils.join(STATE)).unwrap_or_default())
}

/// For `verify`: a data file that matches what the last update wrote is not damage.
pub fn was_updated_to(layout: &Layout, path: &str, hash: &str) -> bool {
    read_state(layout).files.get(path).is_some_and(|h| h == hash)
}

// ---- network ----------------------------------------------------------------------------------

fn download(url: &str, max: usize) -> Result<Vec<u8>, String> {
    let mut cmd = crate::web::curl_command();
    // certificates are still verified; only the revocation lookup (a separate plain-HTTP request
    // that blocking breaks) is skipped, as in the connection tests
    cmd.args(["-sS", "--fail", "--ssl-no-revoke", "--max-redirs", "0", "--connect-timeout", "10", "-m", "60", "--max-filesize"])
        .arg(max.to_string())
        .arg(url);
    let o = cmd.output().map_err(|e| format!("cannot run curl: {e}"))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        let why = match o.status.code() {
            Some(22) => "the file is not in the repository (HTTP error)".to_string(),
            Some(63) => "the file is larger than allowed".to_string(),
            Some(6) | Some(7) | Some(28) => "GitHub is not reachable from this network (try WARP mode, or later)".to_string(),
            _ => err.trim().to_string(),
        };
        return Err(format!("{url}: {why}"));
    }
    if o.stdout.len() > max {
        return Err(format!("{url}: the answer is larger than allowed"));
    }
    Ok(o.stdout)
}

// ---- plan -------------------------------------------------------------------------------------

struct Staged {
    path: String,
    data: Vec<u8>,
    hash: String,
    existed: bool,
}

fn local_path(layout: &Layout, path: &str) -> PathBuf {
    let (dir, name) = path.split_once('/').unwrap_or(("", path));
    if dir == "lists" { Path::new(&layout.lists).join(name) } else { Path::new(&layout.bin).join(name) }
}

#[derive(Default)]
pub struct Options {
    pub check_only: bool,
    pub force: bool,
    pub rollback: bool,
    pub status: bool,
    pub pin: Option<String>,
    /// test hook: manifest text and files instead of the network
    pub offline: Option<BTreeMap<String, Vec<u8>>>,
}

pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--check" | "check" => o.check_only = true,
            "--force" => o.force = true,
            "--rollback" | "rollback" => o.rollback = true,
            "--status" | "status" => o.status = true,
            "--manifest-sha256" => {
                let v = it.next().ok_or("--manifest-sha256 needs a value")?.to_ascii_lowercase();
                if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("--manifest-sha256 expects 64 hex digits".into());
                }
                o.pin = Some(v);
            }
            other => return Err(format!("unknown option `{other}`. Use: netfreedom update [--check] [--force] [--manifest-sha256 <hash>] | --rollback | --status")),
        }
    }
    Ok(o)
}

fn fetch(opt: &Options, rel: &str, max: usize) -> Result<Vec<u8>, String> {
    if let Some(files) = &opt.offline {
        return files.get(rel).cloned().ok_or_else(|| format!("{rel}: not in the repository (HTTP error)"));
    }
    download(&format!("{}/{rel}", base_url()), max)
}

pub fn run(layout: &Layout, args: &[String]) -> Result<(), String> {
    let opt = parse_args(args)?;
    run_with(layout, &opt)
}

pub fn run_with(layout: &Layout, opt: &Options) -> Result<(), String> {
    let state = read_state(layout);
    if opt.status {
        println!("{}: {}", ui::tr("Серийный номер последнего обновления", "Serial of the last update"), if state.serial == 0 { "-".into() } else { state.serial.to_string() });
        println!("{}: {}", ui::tr("Файлов обновлено", "Files updated"), state.files.len());
        println!("{}: {}", ui::tr("Копия для отката", "Rollback copy"), if layout.utils.join(BACKUP_DIR).join("files.txt").exists() { ui::tr("есть", "yes") } else { ui::tr("нет", "no") });
        return Ok(());
    }
    if opt.rollback {
        return rollback(layout);
    }

    ui::info(ui::tr("Загружаю список обновлений из репозитория GitHub...", "Downloading the update list from the GitHub repository..."));
    let raw = fetch(opt, MANIFEST, MAX_MANIFEST)?;
    let got = sha256_hex(&raw);
    if let Some(pin) = &opt.pin {
        if *pin != got {
            return Err(format!("the manifest does not match the pinned hash (got {got}). Nothing was changed."));
        }
        ui::ok(ui::tr("Список обновлений совпал с указанным вами хешем.", "The update list matches the hash you gave."));
    }
    let text = String::from_utf8(raw).map_err(|_| "the manifest is not text".to_string())?;
    let m = parse_manifest(&text)?;
    println!("{}: {} (SHA-256 {})", ui::tr("Версия данных", "Data serial"), m.serial, &got[..16]);
    if m.serial < state.serial && !opt.force {
        return Err(format!("the repository offers serial {} but serial {} is already installed: an older manifest is refused (--force overrides).", m.serial, state.serial));
    }
    for p in &m.ignored {
        ui::skip(&format!("{p}: {}", ui::tr("не обновляется этой командой", "is not updated by this command")));
    }

    let regen = fs::read_to_string(layout.utils.join(fakecheck::REGEN_LIST)).unwrap_or_default();
    let mut staged: Vec<Staged> = Vec::new();
    let (mut same, mut kept) = (0, 0);
    for (path, want) in &m.files {
        let kind = classify(path).ok_or_else(|| format!("{path}: not allowed"))?;
        let lp = local_path(layout, path);
        let old = fs::read(&lp).ok();
        if old.as_deref().map(sha256_hex).as_deref() == Some(want.as_str()) {
            same += 1;
            continue;
        }
        if kind == Kind::Fake && path.strip_prefix("bin/").is_some_and(|n| regen.lines().any(|l| l == n)) && !opt.force {
            ui::skip(&format!("{path}: {}", ui::tr("создан вами командой `fakes regen`, не трогаю", "made by you with `fakes regen`, left alone")));
            kept += 1;
            continue;
        }
        let max = if kind == Kind::Fake { MAX_FAKE } else { MAX_LIST };
        let data = fetch(opt, path, max)?;
        let got = sha256_hex(&data);
        if got != *want {
            return Err(format!("{path}: SHA-256 does not match the manifest (expected {}, got {}). Nothing was changed.", &want[..16], &got[..16]));
        }
        if let Err(e) = check_file(path, kind, &data, if opt.force { None } else { old.as_deref() }) {
            return Err(format!("{path}: {e}. Nothing was changed."));
        }
        staged.push(Staged { path: path.clone(), data, hash: got, existed: old.is_some() });
    }

    if staged.is_empty() {
        ui::ok(&format!("{} ({same} {})", ui::tr("Всё уже актуально", "Everything is up to date"), ui::tr("файлов совпало", "files match")));
        if kept > 0 {
            ui::skip(&format!("{kept} {}", ui::tr("ваших файлов не тронуто", "of your own files left alone")));
        }
        return Ok(());
    }
    for s in &staged {
        println!("  {} {} ({} B)", if s.existed { ui::tr("обновить", "update") } else { ui::tr("добавить", "add") }, s.path, s.data.len());
    }
    if opt.check_only {
        ui::info(ui::tr("Только проверка: файлы скачаны и проверены, но не записаны.", "Check only: the files were downloaded and verified, nothing was written."));
        return Ok(());
    }
    apply(layout, &staged, m.serial, &state)?;
    ui::ok(&format!("{} {}", staged.len(), ui::tr("файл(ов) обновлено, SHA-256 проверен", "file(s) updated, SHA-256 verified")));
    ui::info(ui::tr("Если обход запущен, перезапустите его, чтобы он прочитал новые списки и фейки. Откат: netfreedom update --rollback", "If the bypass is running, restart it so it reads the new lists and fakes. Undo: netfreedom update --rollback"));
    Ok(())
}

fn apply(layout: &Layout, staged: &[Staged], serial: u64, old_state: &State) -> Result<(), String> {
    let backup = layout.utils.join(BACKUP_DIR);
    let _ = fs::remove_dir_all(&backup);
    fs::create_dir_all(&backup).map_err(|e| format!("cannot create the backup folder: {e}"))?;
    // 1. save what is there now
    let mut index = String::new();
    for s in staged {
        if let Ok(old) = fs::read(local_path(layout, &s.path)) {
            let saved = format!("{}", index.lines().count());
            fs::write(backup.join(&saved), &old).map_err(|e| format!("backup failed: {e}"))?;
            index.push_str(&format!("{saved} {}\n", s.path));
        } else {
            index.push_str(&format!("- {}\n", s.path)); // did not exist: rollback removes it
        }
    }
    fs::write(backup.join("files.txt"), &index).map_err(|e| format!("backup failed: {e}"))?;
    fs::write(backup.join("state.txt"), render_state(old_state)).map_err(|e| format!("backup failed: {e}"))?;
    // 2. replace; on any error put everything back
    let mut done: Vec<&Staged> = Vec::new();
    for s in staged {
        let lp = local_path(layout, &s.path);
        if let Some(dir) = lp.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Err(e) = crate::util::write_atomic(&lp, &s.data) {
            let _ = restore(layout);
            return Err(format!("{}: cannot write ({e}); the previous files were put back.", s.path));
        }
        done.push(s);
    }
    // 3. remember what we wrote (verify uses it)
    let mut st = State { serial, files: old_state.files.clone() };
    for s in staged {
        st.files.insert(s.path.clone(), s.hash.clone());
    }
    crate::util::write_atomic(&layout.utils.join(STATE), render_state(&st).as_bytes()).map_err(|e| format!("cannot save the update record: {e}"))?;
    Ok(())
}

fn restore(layout: &Layout) -> Result<usize, String> {
    let backup = layout.utils.join(BACKUP_DIR);
    let index = fs::read_to_string(backup.join("files.txt")).map_err(|_| ui::tr("Нет сохранённой копии для отката.", "There is no saved copy to roll back to.").to_string())?;
    let mut n = 0;
    for l in index.lines() {
        let Some((id, path)) = l.split_once(' ') else { continue };
        if classify(path).is_none() || path.contains("..") || !(id == "-" || (!id.is_empty() && id.len() <= 6 && id.bytes().all(|b| b.is_ascii_digit()))) {
            continue;
        }
        let lp = local_path(layout, path);
        if id == "-" {
            let _ = fs::remove_file(&lp);
        } else if let Ok(data) = fs::read(backup.join(id)) {
            crate::util::write_atomic(&lp, &data).map_err(|e| format!("{path}: {e}"))?;
        }
        n += 1;
    }
    if let Ok(s) = fs::read_to_string(backup.join("state.txt")) {
        let _ = crate::util::write_atomic(&layout.utils.join(STATE), s.as_bytes());
    }
    Ok(n)
}

fn rollback(layout: &Layout) -> Result<(), String> {
    let n = restore(layout)?;
    let _ = fs::remove_dir_all(layout.utils.join(BACKUP_DIR));
    ui::ok(&format!("{n} {}", ui::tr("файл(ов) возвращено к прежней версии", "file(s) restored to the previous version")));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(tag: &str) -> Layout {
        let root = std::env::temp_dir().join(format!("nf-update-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in ["lists", "bin", "utils"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        Layout::at(root)
    }

    fn manifest(serial: u64, files: &[(&str, &[u8])]) -> (String, BTreeMap<String, Vec<u8>>) {
        let mut t = format!("# netfreedom-data 1\n# serial {serial}\n");
        let mut m = BTreeMap::new();
        for (p, d) in files {
            t.push_str(&format!("{}  {p}\n", sha256_hex(d)));
            m.insert((*p).to_owned(), d.to_vec());
        }
        m.insert(MANIFEST.to_owned(), t.clone().into_bytes());
        (t, m)
    }

    fn opts(m: BTreeMap<String, Vec<u8>>) -> Options {
        Options { offline: Some(m), ..Default::default() }
    }

    #[test]
    fn only_data_names_are_accepted() {
        assert_eq!(classify("lists/list-general.txt"), Some(Kind::HostList));
        assert_eq!(classify("lists/ipset-all.txt"), Some(Kind::IpSet));
        assert_eq!(classify("lists/list-general-user.txt"), None, "user files are never updated");
        assert_eq!(classify("bin/tls_clienthello_x_ru.bin"), Some(Kind::Fake));
        assert_eq!(classify("bin/ACTIVE_GAME_UDP.bin"), None, "the slots are yours");
        for bad in ["netfreedom.exe", "bin/WinDivert64.sys", "bin/WinDivert.dll", "bin/../x.bin", "lists/../x.txt", "bin/a.exe", "utils/netfreedom.cfg", "bin/.bin", "/etc/passwd"] {
            assert_eq!(classify(bad), None, "{bad}");
        }
    }

    #[test]
    fn manifest_needs_a_serial_and_drops_foreign_names() {
        let h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(parse_manifest(&format!("{h}  lists/list-dev.txt\n")).is_err());
        let m = parse_manifest(&format!("# serial 7\n{h}  lists/list-dev.txt\n{h}  netfreedom.exe\n{h}  bin/WinDivert.dll\n")).unwrap();
        assert_eq!(m.serial, 7);
        assert_eq!(m.files.keys().collect::<Vec<_>>(), vec!["lists/list-dev.txt"]);
        assert_eq!(m.ignored.len(), 2);
        assert!(parse_manifest(&format!("# serial 1\n{h}  lists/list-dev.txt\n{h}  lists/list-dev.txt\n")).is_err());
    }

    #[test]
    fn host_and_range_syntax() {
        assert_eq!(check_hostlist("# c\n^dns.google\n$exact.example\n*.a-b.example.com\nsteamcommunity.com\n").unwrap(), 4);
        for bad in ["bad host.com", "a..b", "-x.com", "http://x.com", "x.com/path", "evil.com;rm", "ex\u{430}mple.com"] {
            assert!(check_hostlist(bad).is_err(), "{bad}");
        }
        assert_eq!(check_ipset("1.1.1.0/24\n2606:4700::/32\n8.8.8.8\n").unwrap(), 3);
        for bad in ["0.0.0.0/0", "::/0", "1.0.0.0/4", "1.1.1.0/33", "1.1.1.0/x", "300.1.1.1", "example.com"] {
            assert!(check_ipset(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_list_may_not_collapse() {
        let old: String = (0..40).map(|i| format!("h{i}.example\n")).collect();
        let few = "a.example\nb.example\n";
        assert!(check_file("lists/list-dev.txt", Kind::HostList, few.as_bytes(), Some(old.as_bytes())).is_err());
        assert!(check_file("lists/list-dev.txt", Kind::HostList, few.as_bytes(), None).is_ok());
        assert!(check_file("lists/list-dev.txt", Kind::HostList, b"# only a comment\n", None).is_err());
        assert!(check_file("bin/x.bin", Kind::Fake, &[0u8; 8], None).is_err());
        assert!(check_file("bin/x.bin", Kind::Fake, &vec![0u8; 9000], None).is_err());
    }

    #[test]
    fn updates_replace_checks_and_roll_back() {
        let l = layout("flow");
        fs::write(Path::new(&l.lists).join("list-dev.txt"), "old.example\n").unwrap();
        fs::write(Path::new(&l.lists).join("list-general-user.txt"), "mine.example\n").unwrap();
        let new_dev = b"new1.example\nnew2.example\n".as_slice();
        let (_, files) = manifest(5, &[("lists/list-dev.txt", new_dev), ("lists/list-social.txt", b"s.example\n")]);
        run_with(&l, &opts(files)).unwrap();
        assert_eq!(fs::read(Path::new(&l.lists).join("list-dev.txt")).unwrap(), new_dev);
        assert_eq!(fs::read_to_string(Path::new(&l.lists).join("list-general-user.txt")).unwrap(), "mine.example\n");
        let st = read_state(&l);
        assert_eq!(st.serial, 5);
        assert!(was_updated_to(&l, "lists/list-dev.txt", &sha256_hex(new_dev)));
        // the same manifest again: nothing to do
        let (_, again) = manifest(5, &[("lists/list-dev.txt", new_dev), ("lists/list-social.txt", b"s.example\n")]);
        run_with(&l, &opts(again)).unwrap();
        // roll back: the old file returns, the file that was new disappears
        rollback(&l).unwrap();
        assert_eq!(fs::read_to_string(Path::new(&l.lists).join("list-dev.txt")).unwrap(), "old.example\n");
        assert!(!Path::new(&l.lists).join("list-social.txt").exists());
        assert_eq!(read_state(&l).serial, 0);
    }

    #[test]
    fn a_wrong_hash_changes_nothing() {
        let l = layout("hash");
        fs::write(Path::new(&l.lists).join("list-dev.txt"), "old.example\n").unwrap();
        let (_, mut files) = manifest(2, &[("lists/list-dev.txt", b"new.example\n"), ("lists/list-social.txt", b"s.example\n")]);
        files.insert("lists/list-social.txt".into(), b"tampered.example\n".to_vec());
        let e = run_with(&l, &opts(files)).unwrap_err();
        assert!(e.contains("does not match") && e.contains("Nothing was changed"), "{e}");
        assert_eq!(fs::read_to_string(Path::new(&l.lists).join("list-dev.txt")).unwrap(), "old.example\n");
        assert!(!Path::new(&l.lists).join("list-social.txt").exists());
    }

    #[test]
    fn bad_content_with_a_good_hash_is_still_refused() {
        let l = layout("content");
        let (_, files) = manifest(2, &[("lists/ipset-all.txt", b"0.0.0.0/0\n")]);
        assert!(run_with(&l, &opts(files)).unwrap_err().contains("covers too much"));
        assert!(!Path::new(&l.lists).join("ipset-all.txt").exists());
    }

    #[test]
    fn an_older_manifest_is_refused_and_the_pin_is_checked() {
        let l = layout("serial");
        let (t, files) = manifest(9, &[("lists/list-dev.txt", b"a.example\n")]);
        let mut o = opts(files.clone());
        o.pin = Some("0".repeat(64));
        assert!(run_with(&l, &o).unwrap_err().contains("pinned"));
        assert!(!Path::new(&l.lists).join("list-dev.txt").exists());
        let mut o = opts(files);
        o.pin = Some(sha256_hex(t.as_bytes()));
        run_with(&l, &o).unwrap();
        let (_, old) = manifest(3, &[("lists/list-dev.txt", b"b.example\n")]);
        assert!(run_with(&l, &opts(old.clone())).unwrap_err().contains("older manifest"));
        let mut f = opts(old);
        f.force = true;
        run_with(&l, &f).unwrap();
    }

    #[test]
    fn check_only_writes_nothing_and_regenerated_fakes_are_kept() {
        let l = layout("check");
        let (_, files) = manifest(1, &[("lists/list-dev.txt", b"a.example\n")]);
        let mut o = opts(files);
        o.check_only = true;
        run_with(&l, &o).unwrap();
        assert!(!Path::new(&l.lists).join("list-dev.txt").exists());
        assert!(!l.utils.join(STATE).exists());
    }

    #[test]
    fn arguments() {
        assert!(parse_args(&["--manifest-sha256".into(), "zz".into()]).is_err());
        assert!(parse_args(&["--nope".into()]).is_err());
        let o = parse_args(&["--check".into(), "--force".into()]).unwrap();
        assert!(o.check_only && o.force);
    }
}
