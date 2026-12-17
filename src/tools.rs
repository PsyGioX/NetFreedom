// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only
//
// This program is free software: you can redistribute it and/or modify it under
// the terms of the GNU General Public License as published by the Free Software
// Foundation, version 3 of the License.
//
// This program is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with
// this program. If not, see <https://www.gnu.org/licenses/>.

//! Small everyday tools of the Tools menu: your own site lists, DNS cache, hosts file check,
//! "where does my traffic go", service availability, a ready report for an issue, reset of the
//! settings. Everything is local; nothing is sent anywhere. The pure parts are unit-tested.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::config::Config;
use crate::paths::Layout;
use crate::ui;

fn run_ok(prog: &str, args: &[&str]) -> bool {
    let mut c = Command::new(crate::util::system_tool(prog));
    c.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c.status().is_ok_and(|s| s.success())
}

// ------------------------------------------------------------------------------- DNS cache

/// Clears the system's DNS cache: needed after a DNS change or when a site that was blocked a
/// minute ago still "does not exist" on this machine.
pub fn flush_dns() -> Result<(), String> {
    #[cfg(windows)]
    let done = run_ok("ipconfig", &["/flushdns"]);
    #[cfg(unix)]
    let done = run_ok("resolvectl", &["flush-caches"]) || run_ok("systemd-resolve", &["--flush-caches"]) || run_ok("nscd", &["-i", "hosts"]);
    if done {
        ui::ok(ui::tr("Кэш DNS очищен.", "The DNS cache is cleared."));
        Ok(())
    } else if cfg!(unix) {
        Err(ui::tr(
            "кэш DNS не найден (нет systemd-resolved и nscd): очищать нечего или DNS кэширует другая программа",
            "no DNS cache found (neither systemd-resolved nor nscd): there is nothing to clear, or another program caches DNS",
        )
        .into())
    } else {
        Err(ui::tr("не удалось очистить кэш DNS (нужны права администратора)", "could not clear the DNS cache (administrator rights are needed)").into())
    }
}

// ------------------------------------------------------------------------------ hosts file

/// Sites whose names this program manages: a hosts entry for one of them overrides DNS and
/// quietly defeats the bypass (typical leftovers of "unblock" guides).
const MANAGED: [&str; 16] = [
    "discord.com", "discord.gg", "discordapp.com", "discord.media", "youtube.com", "googlevideo.com", "ytimg.com", "cloudflare.com", "cloudflareclient.com", "telegram.org", "t.me", "instagram.com", "whatsapp.com", "x.com", "twitter.com", "wikipedia.org",
];

/// The lines of a hosts file that are not comments and not the standard `localhost` entries.
pub fn custom_hosts_entries(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| {
            let names: Vec<&str> = l.split('#').next().unwrap_or("").split_whitespace().skip(1).collect();
            // the stock lines only name localhost / the host itself
            !names.iter().all(|n| matches!(n.to_ascii_lowercase().as_str(), "localhost" | "ip6-localhost" | "ip6-loopback" | "broadcasthost" | "localhost.localdomain" | "ip6-allnodes" | "ip6-allrouters"))
        })
        .map(str::to_owned)
        .collect()
}

/// Does this hosts line pin a name that NetFreedom works with?
pub fn pins_managed_site(line: &str) -> bool {
    line.split('#').next().unwrap_or("").split_whitespace().skip(1).any(|n| {
        let n = n.to_ascii_lowercase();
        MANAGED.iter().any(|m| n == *m || n.ends_with(&format!(".{m}")))
    })
}

pub fn hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())).join("System32\\drivers\\etc\\hosts")
    }
    #[cfg(unix)]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Shows the custom hosts entries. NetFreedom never edits the file; entries pasted from "unblock"
/// guides are a common reason why a site stays closed even with the bypass on.
pub fn hosts_check() -> Result<(), String> {
    let path = hosts_path();
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let custom = custom_hosts_entries(&text);
    if custom.is_empty() {
        ui::ok(ui::tr("В hosts нет посторонних записей.", "The hosts file has no custom entries."));
    } else {
        let pinned = custom.iter().filter(|l| pins_managed_site(l)).count();
        println!("{} {}", custom.len(), ui::tr("посторонних записей в hosts:", "custom entries in the hosts file:"));
        for l in custom.iter().take(25) {
            let mark = if pins_managed_site(l) { ui::paint(ui::YELLOW, "!") } else { " ".to_owned() };
            println!("  {mark} {l}");
        }
        if custom.len() > 25 {
            println!("    ... {} {}", custom.len() - 25, ui::tr("ещё", "more"));
        }
        if pinned > 0 {
            ui::warn(ui::tr(
                "Строки с «!» закрепляют адрес сайта, с которым работает NetFreedom: DNS и обход их обойдут. Если сайт не открывается, удалите такие строки.",
                "Lines marked ! pin the address of a site that NetFreedom works with: DNS and the bypass go around them. If the site does not open, remove those lines.",
            ));
        }
    }
    println!("{}: {}  ({})", ui::tr("Файл", "File"), path.display(), ui::tr("NetFreedom его не меняет", "NetFreedom never edits it"));
    Ok(())
}

// ----------------------------------------------------------------- where does traffic go

/// `netfreedom trace`: Cloudflare's own answer to "who are you and how did you reach me".
pub fn trace_now() -> Result<(), String> {
    println!("{}", ui::tr("Спрашиваю у Cloudflare, откуда виден ваш трафик…", "Asking Cloudflare where your traffic comes from..."));
    let t = ui::spin_task(ui::tr("Проверяю", "Checking"), || crate::health::fetch_trace(8))?;
    let way = match t.warp {
        crate::health::WarpFlag::On | crate::health::WarpFlag::Plus => ui::tr("через туннель WARP", "through the WARP tunnel"),
        crate::health::WarpFlag::Off => ui::tr("напрямую, без WARP", "directly, without WARP"),
        crate::health::WarpFlag::Unknown => ui::tr("не определено", "unknown"),
    };
    ui::ok(&format!("{}: {way}", ui::tr("Маршрут", "Route")));
    println!("  {}: {}", ui::tr("Дата-центр", "Data centre"), t.colo);
    println!("  {}: {}", ui::tr("Страна выхода", "Exit country"), t.loc);
    println!("  {}: {}", ui::tr("Внешний IP", "Public IP"), t.ip);
    Ok(())
}

/// `netfreedom services`: what opens right now, from this machine.
pub fn services_now() -> Result<(), String> {
    if !crate::web::curl_available() {
        return Err(ui::tr("не найден curl: он нужен для проверки (в Windows 10/11 он входит в систему)", "curl was not found: the check needs it (it ships with Windows 10/11)").into());
    }
    println!("{}", ui::tr("Проверяю доступность сервисов (до 30 с)…", "Checking the services (up to 30 s)..."));
    let r = ui::spin_task(ui::tr("Проверяю", "Checking"), || crate::web::probe(Duration::from_secs(8)));
    crate::run::print_web(&r);
    Ok(())
}

// --------------------------------------------------------------------------- your own lists

const GENERAL: &str = "list-general-user.txt";
const EXCLUDE: &str = "list-exclude-user.txt";
/// The files must never be empty; this entry matches nothing real.
const PLACEHOLDER: &str = "domain.example.abc";

/// The host a list line stands for (`$exact.example`, `*.example` and case are normalised);
/// None for comments and blank lines.
fn line_key(line: &str) -> Option<String> {
    let t = line.trim().trim_start_matches('\u{feff}');
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    Some(t.trim_start_matches('$').trim_start_matches("*.").to_ascii_lowercase())
}

/// Text of the list with `host` added; None when it is there already. The placeholder goes away.
pub fn add_entry(text: &str, host: &str) -> Option<String> {
    if text.lines().any(|l| line_key(l).as_deref() == Some(host)) {
        return None;
    }
    let mut out: String = text.lines().filter(|l| line_key(l).as_deref() != Some(PLACEHOLDER)).map(|l| format!("{l}\n")).collect();
    out.push_str(host);
    out.push('\n');
    Some(out)
}

/// Text of the list without `host`; None when it was not there. A list that would end up empty
/// gets the placeholder back.
pub fn remove_entry(text: &str, host: &str) -> Option<String> {
    if !text.lines().any(|l| line_key(l).as_deref() == Some(host)) {
        return None;
    }
    let mut out: String = text.lines().filter(|l| line_key(l).as_deref() != Some(host)).map(|l| format!("{l}\n")).collect();
    if !out.lines().any(|l| line_key(l).is_some()) {
        out.push_str(PLACEHOLDER);
        out.push('\n');
    }
    Some(out)
}

/// The real entries of a list (without comments and the placeholder).
pub fn entries(text: &str) -> Vec<String> {
    text.lines().filter_map(line_key).filter(|k| k != PLACEHOLDER).collect()
}

fn list_path(l: &Layout, name: &str) -> PathBuf {
    PathBuf::from(&l.lists).join(name)
}

fn change_list(l: &Layout, file: &str, hosts: &[String], add: bool) -> Result<bool, String> {
    let path = list_path(l, file);
    let mut text = fs::read_to_string(&path).unwrap_or_default();
    let mut changed = false;
    for h in hosts {
        let entry = crate::sni::list_entry(h).to_owned();
        let next = if add { add_entry(&text, &entry) } else { remove_entry(&text, &entry) };
        match next {
            Some(t) => {
                text = t;
                changed = true;
                ui::ok(&format!("{entry}: {}", if add { ui::tr("добавлен", "added") } else { ui::tr("убран", "removed") }));
            }
            None => ui::skip(&format!("{entry}: {}", if add { ui::tr("уже в списке", "already in the list") } else { ui::tr("в списке нет", "not in the list") })),
        }
    }
    if changed {
        crate::util::write_atomic(&path, text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(changed)
}

/// `netfreedom lists [show | add <site>... | exclude <site>... | remove <site>...]`
pub fn lists(layout: &Layout, args: &[String]) -> Result<(), String> {
    layout.ensure_user_lists().map_err(|e| format!("cannot prepare lists: {e}"))?;
    let sub = args.first().map(String::as_str).unwrap_or("show");
    let hosts = || -> Result<Vec<String>, String> {
        let h: Vec<String> = args.iter().skip(1).filter_map(|a| crate::sni::normalize_host(a).or_else(|| { ui::warn(&format!("{}: {a}", ui::tr("не имя сайта", "not a site name"))); None })).collect();
        if h.is_empty() { Err(ui::tr("укажите сайт: netfreedom lists add example.com", "give a site: netfreedom lists add example.com").into()) } else { Ok(h) }
    };
    let changed = match sub {
        "show" | "list" => {
            for (file, title) in [(GENERAL, ui::tr("Мои сайты (обход применяется)", "My sites (the bypass is applied)")), (EXCLUDE, ui::tr("Исключения (обход не применяется)", "Exceptions (the bypass is NOT applied)"))] {
                let e = entries(&fs::read_to_string(list_path(layout, file)).unwrap_or_default());
                println!("{title}: {}", if e.is_empty() { ui::tr("пусто", "empty").to_owned() } else { e.len().to_string() });
                for h in e.iter().take(40) {
                    println!("  {h}");
                }
            }
            let built_in = ["list-general.txt", "list-social.txt", "list-dev.txt", "list-google.txt"]
                .iter()
                .map(|f| entries(&fs::read_to_string(list_path(layout, f)).unwrap_or_default()).len())
                .sum::<usize>();
            println!("{}: {built_in}", ui::tr("Встроенные списки (общий, соцсети, разработка, Google), записей", "Built-in lists (general, social, dev, Google), entries"));
            false
        }
        "add" => change_list(layout, GENERAL, &hosts()?, true)?,
        "exclude" => change_list(layout, EXCLUDE, &hosts()?, true)?,
        "remove" | "rm" => {
            let h = hosts()?;
            let a = change_list(layout, GENERAL, &h, false)?;
            let b = change_list(layout, EXCLUDE, &h, false)?;
            a || b
        }
        _ => return Err("use: netfreedom lists [show | add <site>... | exclude <site>... | remove <site>...]".into()),
    };
    if changed {
        ui::say(&format!("  {}", ui::tr("Списки читаются при запуске: перезапустите обход, чтобы изменения заработали.", "The lists are read at start: restart the bypass for the change to apply.")));
    }
    Ok(())
}

// --------------------------------------------------------------------------- settings reset

/// Forgets the remembered strategy, ports, game server, DNS and burst choices. The language stays.
pub fn reset_settings(layout: &Layout) -> Result<(), String> {
    let old = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    println!("{}", ui::tr(
        "Будут забыты: стратегии, режим перехвата, порты, IP игрового сервера, выбор DNS и нагрузка. Язык и списки сайтов останутся.",
        "This forgets: the strategies, capture mode, ports, game server IP, DNS choice and burst. The language and your site lists stay.",
    ));
    if !ui::yes_no(ui::tr("Сбросить настройки?", "Reset the settings?")) {
        println!("{}", ui::tr("Ничего не изменено.", "Nothing was changed."));
        return Ok(());
    }
    let fresh = Config { lang: old.lang, ..Config::default() };
    fresh.save(&layout.cfg).map_err(|e| format!("cannot write {}: {e}", layout.cfg.display()))?;
    ui::ok(ui::tr("Настройки сброшены. Автозапуск и DNS, которые действуют сейчас, остаются до остановки: netfreedom stop.", "Settings reset. An autostart entry and a DNS that is applied now stay until `netfreedom stop`."));
    Ok(())
}

// ------------------------------------------------------------------------------------ report

fn replace_ci(s: &str, needle: &str, with: &str) -> String {
    if needle.len() < 3 {
        return s.to_owned();
    }
    let (ls, ln) = (s.to_ascii_lowercase(), needle.to_ascii_lowercase());
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(p) = ls[i..].find(&ln) {
        out.push_str(&s[i..i + p]);
        out.push_str(with);
        i += p + needle.len();
    }
    out.push_str(&s[i..]);
    out
}

const KNOWN_IPS: [&str; 9] = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "0.0.0.0", "127.0.0.1", "255.255.255.255"];

/// Replaces every IPv4 address (except well-known public resolvers and loopback) with `<ip>`.
pub fn redact_ipv4(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                i += 1;
            }
            // a full stop after the number ends a sentence, it is not part of the address
            while i > start && b[i - 1] == b'.' {
                i -= 1;
            }
            let run = &s[start..i];
            let parts: Vec<&str> = run.split('.').collect();
            let is_ip = parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok());
            if is_ip && !KNOWN_IPS.contains(&run) {
                out.push_str("<ip>");
            } else {
                out.push_str(run);
            }
        } else {
            // copy one whole character (the text may hold Cyrillic)
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Strips what the issue forms warn about: the user name and profile path, other addresses.
pub fn redact(text: &str, private: &[String]) -> String {
    let mut t = text.to_owned();
    for p in private {
        t = replace_ci(&t, p, "<user>");
    }
    redact_ipv4(&t)
}

fn private_strings() -> Vec<String> {
    let mut v: Vec<String> = ["USERPROFILE", "HOME", "USERNAME", "USER", "SUDO_USER", "LOGNAME", "COMPUTERNAME", "HOSTNAME"].iter().filter_map(|k| std::env::var(k).ok()).filter(|s| s.len() >= 3).collect();
    v.sort_by_key(|s| std::cmp::Reverse(s.len())); // the long path before the name inside it
    v.dedup();
    v
}

fn yes_no_text(b: bool) -> &'static str {
    if b { ui::tr("да", "yes") } else { ui::tr("нет", "no") }
}

#[cfg_attr(unix, allow(dead_code))]
fn exists(root: &Path, rel: &str) -> bool {
    root.join(rel).exists()
}

/// Everything a bug report needs, in plain text, without personal data.
pub fn report_text(layout: &Layout) -> String {
    use std::fmt::Write as _;
    let cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    let mut r = String::new();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let _ = writeln!(r, "NetFreedom report");
    let _ = writeln!(r, "=================");
    let _ = writeln!(r, "Created:     {}", crate::util::fmt_utc(now));
    let _ = writeln!(r, "Version:     {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(r, "System:      {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    let _ = writeln!(r, "Elevated:    {}", crate::sys::is_elevated());
    let _ = writeln!(r, "Folder:      {}", layout.root.display());
    #[cfg(windows)]
    let _ = writeln!(r, "Driver:      WinDivert.dll {} / WinDivert64.sys {}", exists(&layout.root, "bin\\WinDivert.dll"), exists(&layout.root, "bin\\WinDivert64.sys"));
    #[cfg(unix)]
    let _ = writeln!(r, "Engine:      built-in (NFQUEUE), external nfqws fallback: {}", layout.nfqws_exe().is_some());
    let _ = writeln!(r, "Engine runs: {}", crate::backend::engine_running());
    match crate::warp::Warp::locate() {
        Some(w) => {
            let _ = writeln!(r, "WARP:        installed, connected {}, registered {}", w.is_connected(), w.is_registered());
        }
        None => {
            let _ = writeln!(r, "WARP:        not installed");
        }
    }
    let a = crate::maint::autostart_info();
    if a.installed {
        let _ = writeln!(r, "Autostart:   on, {}, strategy {}, delay {}", if a.bypass { "bypass" } else { "WARP" }, a.strategy.as_deref().unwrap_or("last used"), a.delay.map_or_else(|| "none".to_owned(), |d| format!("{d} s")));
    } else {
        let _ = writeln!(r, "Autostart:   off");
    }
    let _ = writeln!(r, "\nSettings (netfreedom.cfg):");
    let _ = writeln!(
        r,
        "  profile={} bypass={} mode={} cap={} tcp={} udp={}\n  target={} lang={} dns={} dns_strict={} dns_plain={} burst={}",
        cfg.profile, cfg.bypass, cfg.mode, cfg.cap, cfg.tcp, cfg.udp, if cfg.target.is_empty() { "(not set)" } else { "(set)" }, cfg.lang, cfg.dns, cfg.dns_strict, cfg.dns_plain, cfg.burst
    );
    let _ = writeln!(r, "\nLists:");
    for f in [GENERAL, EXCLUDE, "list-general.txt", "list-social.txt", "list-dev.txt", "list-google.txt"] {
        let n = entries(&fs::read_to_string(list_path(layout, f)).unwrap_or_default()).len();
        let _ = writeln!(r, "  {f}: {n} entries");
    }
    let _ = writeln!(r, "\nStrategies available: {}", crate::profiles::all().len());
    let _ = writeln!(r, "\nCrash log (last lines):");
    let log = fs::read_to_string(layout.utils.join("crash.log")).unwrap_or_default();
    let tail: Vec<&str> = log.lines().rev().take(30).collect();
    if tail.is_empty() {
        let _ = writeln!(r, "  (none)");
    }
    for l in tail.iter().rev() {
        let _ = writeln!(r, "  {l}");
    }
    let _ = writeln!(r, "\nAlso attach the output of: netfreedom doctor");
    redact(&r, &private_strings())
}

/// `netfreedom report`: writes `utils/netfreedom-report.txt` for a GitHub issue.
pub fn report(layout: &Layout) -> Result<(), String> {
    let text = report_text(layout);
    fs::create_dir_all(&layout.utils).map_err(|e| format!("cannot create {}: {e}", layout.utils.display()))?;
    let path = layout.utils.join("netfreedom-report.txt");
    crate::util::write_atomic(&path, text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    ui::ok(&format!("{}: {}", ui::tr("Отчёт сохранён", "Report saved"), path.display()));
    println!("{}", ui::tr(
        "В нём нет внешнего IP, имени пользователя и адреса вашего игрового сервера. Прочитайте файл перед отправкой: issue публичный. Приложите и вывод `netfreedom doctor`.",
        "It holds no public IP, user name or game-server address. Read the file before you send it: the issue is public. Attach the output of `netfreedom doctor` too.",
    ));
    let _ = yes_no_text(true); // keeps the helper used on every platform
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_entries_skip_the_stock_lines() {
        let text = "# comment\n127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n\n127.0.1.1 mybox\n0.0.0.0 ads.example # x\n1.2.3.4 discord.com\n";
        let c = custom_hosts_entries(text);
        // `127.0.1.1 mybox` names only the machine itself but is a custom name: it stays visible
        assert_eq!(c, ["127.0.1.1 mybox", "0.0.0.0 ads.example # x", "1.2.3.4 discord.com"]);
        assert!(custom_hosts_entries("127.0.0.1 localhost\r\n::1 localhost\r\n").is_empty());
    }

    #[test]
    fn hosts_lines_that_pin_managed_sites_are_flagged() {
        assert!(pins_managed_site("1.2.3.4 discord.com"));
        assert!(pins_managed_site("1.2.3.4 gateway.discord.com"));
        assert!(pins_managed_site("1.2.3.4 www.YouTube.com # old guide"));
        assert!(!pins_managed_site("1.2.3.4 notdiscord.com"), "a longer name is another site");
        assert!(!pins_managed_site("0.0.0.0 ads.example"));
        assert!(!pins_managed_site("1.2.3.4 # discord.com is only in the comment"));
    }

    #[test]
    fn list_entries_are_added_once_and_the_placeholder_goes() {
        let start = "# Never leave this file empty\ndomain.example.abc\n";
        let a = add_entry(start, "example.org").unwrap();
        assert_eq!(a, "# Never leave this file empty\nexample.org\n");
        assert!(add_entry(&a, "example.org").is_none(), "second add changes nothing");
        assert!(add_entry("$example.org\n", "example.org").is_none(), "an exact entry counts");
        assert!(add_entry("*.Example.org\n", "example.org").is_none());
        // a file without a final newline
        assert_eq!(add_entry("a.example", "b.example").unwrap(), "a.example\nb.example\n");
        assert_eq!(add_entry("", "b.example").unwrap(), "b.example\n");
    }

    #[test]
    fn a_list_never_ends_up_empty() {
        let a = add_entry("domain.example.abc\n", "example.org").unwrap();
        assert_eq!(remove_entry(&a, "example.org").unwrap(), "domain.example.abc\n");
        assert!(remove_entry(&a, "other.example").is_none());
        assert_eq!(remove_entry("a.example\nb.example\n", "a.example").unwrap(), "b.example\n");
        assert_eq!(entries("# c\ndomain.example.abc\n$X.example\n*.y.example\n"), ["x.example", "y.example"]);
    }

    #[test]
    fn reports_hide_addresses_and_user_names() {
        assert_eq!(redact_ipv4("server 203.0.113.7 via 1.1.1.1 and 10.0.0.1."), "server <ip> via 1.1.1.1 and <ip>.");
        assert_eq!(redact_ipv4("version 4.8.0, build 10.0.19045.1234, 999.1.1.1"), "version 4.8.0, build 10.0.19045.1234, 999.1.1.1");
        assert_eq!(redact_ipv4("Привет 8.8.4.4 и 5.6.7.8"), "Привет 8.8.4.4 и <ip>");
        let private = vec!["C:\\Users\\Sergei".to_owned(), "Sergei".to_owned()];
        assert_eq!(redact("Folder: c:\\users\\sergei\\Downloads\\nf, user SERGEI", &private), "Folder: <user>\\Downloads\\nf, user <user>");
        // short strings are never treated as a name (they would eat ordinary words)
        assert_eq!(replace_ci("a bad day", "a", "<user>"), "a bad day");
    }

    #[test]
    fn the_report_of_an_empty_folder_is_complete_and_clean() {
        let root = std::env::temp_dir().join(format!("nf-report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("utils")).unwrap();
        let l = Layout::at(root.clone());
        let c = Config { target: "203.0.113.50".into(), ..Config::default() };
        c.save(&l.cfg).unwrap();
        fs::write(l.utils.join("crash.log"), "panic at 198.51.100.9\n").unwrap();
        let t = report_text(&l);
        assert!(t.contains("NetFreedom report") && t.contains("Version:") && t.contains("netfreedom doctor"));
        assert!(t.contains("target=(set)"), "the game server is not printed");
        assert!(!t.contains("203.0.113.50") && !t.contains("198.51.100.9"));
        assert!(t.contains("panic at <ip>"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn user_lists_can_be_managed_through_the_command() {
        let root = std::env::temp_dir().join(format!("nf-lists-cmd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let l = Layout::at(root.clone());
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        lists(&l, &s(&["add", "https://www.Example.org/page", "second.example"])).unwrap();
        let g = fs::read_to_string(root.join("lists").join(GENERAL)).unwrap();
        assert!(g.contains("example.org\n") && g.contains("second.example\n") && !g.contains("www."), "{g}");
        assert!(!g.contains(PLACEHOLDER));
        lists(&l, &s(&["exclude", "bank.example"])).unwrap();
        assert!(fs::read_to_string(root.join("lists").join(EXCLUDE)).unwrap().contains("bank.example"));
        lists(&l, &s(&["remove", "example.org", "bank.example"])).unwrap();
        assert!(!fs::read_to_string(root.join("lists").join(GENERAL)).unwrap().contains("example.org"));
        assert!(fs::read_to_string(root.join("lists").join(EXCLUDE)).unwrap().contains(PLACEHOLDER), "an emptied list gets its placeholder back");
        assert!(lists(&l, &s(&["add"])).is_err(), "no site given");
        assert!(lists(&l, &s(&["add", "not a site"])).is_err());
        assert!(lists(&l, &s(&["bogus"])).is_err());
        lists(&l, &s(&["show"])).unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
