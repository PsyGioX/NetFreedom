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

use std::io::{self, Write};

use nf::config::Config;
use nf::dns;
use nf::crash;
use nf::dash;
use nf::health;
use nf::maint;
use nf::netdiag;
use nf::paths::Layout;
use nf::probe;
use nf::profiles;
use nf::run::{self, StartArgs};
use nf::session;
use nf::sys;
use nf::tune::{self, TuneArgs};
use nf::ui;
use nf::uninstall;

const HELP: &str = "\
NetFreedom - an open, local, reversible way to reach the open Internet
Full access through Cloudflare WARP (any site, Telegram, Instagram, WhatsApp, games), or direct bypass of blocks (YouTube, Discord, Cloudflare sites).
Windows: built-in engine + WinDivert driver.  Linux: built-in engine (NFQUEUE) + nftables.

USAGE
  netfreedom                          interactive menu
  netfreedom start [options]          WARP: the engine protects the WARP handshake, WARP carries all the traffic
  netfreedom start --bypass [options] no WARP: unblock sites, YouTube and Discord directly
  netfreedom auto [--bypass|--warp]   asks (or takes) the connection type, finds a strategy quickly, starts it
  netfreedom country [code|list]      choose the country whose censorship auto mode is tuned for
  netfreedom tune [--bypass]          measure EVERY strategy on your connection and pick the best
  netfreedom stop                     emergency stop (WARP and the packet engine)
  netfreedom check [host] [count]     ping / jitter / packet loss (default 1.1.1.1, 50 probes)
      --load                          also test latency UNDER LOAD (bufferbloat): the line is saturated for ~30 s
  netfreedom sni <site>... [--fix]    is the site restricted by SNI? --fix finds a bypass WITHOUT WARP (--all: try every strategy)
  netfreedom list                     list strategies
  netfreedom doctor [--net [host]]    diagnose the system (drivers, services, lists, conflicts);
                                      --net adds Wi-Fi/cable, background traffic and latency under load
  netfreedom dns [status|list|bench|set|restore]  encrypted DNS: Cloudflare, Google or Quad9 (DoH on Windows 11, DoT on Linux)
  netfreedom ipset [none|any|loaded]  switch the address filter (no argument: show it)
  netfreedom fakes [list|set ..|check|regen]  show / change / audit / rebuild the fake packets
  netfreedom update [--check]         safe update of the lists and fakes from GitHub (SHA-256 checked, with rollback)
      --rollback | --status | --force | --manifest-sha256 <hash>
  netfreedom discord-clean            clear the Discord cache (fixes stuck voice / updates)
  netfreedom autostart <on|off|status|run>  run at logon (Windows task) / boot (systemd);
                                      on [--bypass] [--strategy <n>] [--delay <s>] (default delay 15 s), run = start it now
  netfreedom lists [show|add|exclude|remove <site>...]  your own site lists: bypass applied / NOT applied
  netfreedom flushdns                 clear the system DNS cache
  netfreedom hosts                    custom hosts-file entries (a common reason why a site stays closed)
  netfreedom trace                    where your traffic exits: WARP or direct, data centre, country
  netfreedom services                 does YouTube, Discord, Cloudflare ... open right now
  netfreedom report                   write utils/netfreedom-report.txt for an issue (no IP, no user name)
  netfreedom reset-settings           forget the remembered strategies, ports, DNS and game server
  netfreedom install-warp             how to install Cloudflare WARP on this system
  netfreedom verify                   check the package against SHA256SUMS.txt, show this program's SHA-256
  netfreedom about                    the philosophy of the project
  netfreedom uninstall                full cleanup

START OPTIONS
  -s, --strategy <name>  e.g. warp, balanced, split   (default: last used / recommended)
  -m, --mode <1|2|3>     bypass strategies: 1 low latency / game traffic off, 2 all ports, 3 custom ports
      --tcp <ports>      custom TCP ports (mode 3), e.g. 3074,27000-27100
      --udp <ports>      custom UDP ports (mode 3)
      --bypass           no WARP
      --dns <name>       encrypted DNS for this session: cloudflare, google, quad9, auto (fastest) or off; remembered
      --headless         no prompts, run until stopped (used by autostart)
      --delay <s>        with --headless: wait this many seconds first (0-600); it also waits for the network
      --no-probe         skip the quick check after start
  -v, --verbose          print the engine command line

TUNE OPTIONS
      --bypass           judge by real downloads (Cloudflare file, Discord, YouTube) instead of tunnel latency
      --quick            WARP goal: WARP strategies only; bypass goal: the 10 most likely strategies (about a third of the time)
      --full             also test the heavy compatibility capture of every bypass strategy
      --only \"a;b\"       only strategies whose name contains one of these words
      --target <host>    what to measure through the tunnel (default 1.1.1.1; a game server IP is best)
      --count <5-200>    probes per scenario (default 15)       --timeout <3-120>  connect timeout, s (default 12)
      --top <1-10>       how many leaders get a longer confirmation run (default 3; --no-confirm skips it)
      --plain-score      rank by median latency only (default ranking punishes jitter and spikes, as games feel them)
      --no-baseline      skip the no-bypass test       --no-save   do not remember the winner
      --no-direct        WARP goal: skip the final comparison with the direct path (it needs a real --target)
";

const ABOUT: &str = "\
NetFreedom - philosophy

  1. Access is not a privilege. The tool exists so that an ordinary person can reach the open
     Internet and play with friends without becoming a network engineer.
  2. Local and transparent. Everything runs on your machine. No server of ours, no account, no
     telemetry, no hidden updates. The only network traffic is what you asked for.
  3. Reversible. Every start can be undone: closing the window, Ctrl+C, a crash or `stop` all
     return the system to how it was (WARP disconnected, driver and firewall rules removed).
  4. Measure, do not guess. What works depends on the provider and changes with time, so the tool
     tests strategies on YOUR connection and shows the numbers, including its own failures.
  5. Games first. Least overhead wins: only the packets that must be touched are touched, only
     the first ones of a flow, and real game data is never rewritten.
  6. Small and honest. One executable, strategies as plain data, no promises it cannot keep:
     if nothing works on your connection it says so instead of pretending.
";

fn main() {
    // before anything can load a library by name
    #[cfg(windows)]
    sys::restrict_dll_search();
    sys::console_init();
    let log = Layout::discover().map(|l| l.utils.join("crash.log")).unwrap_or_else(|_| std::env::temp_dir().join("netfreedom-crash.log"));
    crash::install(log.clone());
    let saved = Layout::discover().map(|l| Config::load_with_legacy(&l.cfg, &l.cfg_legacy)).unwrap_or_default();
    ui::init_lang(&saved.lang);
    nf::capture::set_full_fakes(saved.burst == "full");
    ui::init_color();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, pause) = match crash::guard(|| dispatch(&args)) {
        Ok(r) => r,
        Err(msg) if msg.contains("failed printing to std") => (0, false), // closed pipe (`| head`)
        Err(msg) => {
            // a panic must never just close the window: undo what is running, say what happened
            let _ = crash::guard(session::cleanup);
            ui::error(&format!("Internal error: {}", msg.lines().next().unwrap_or("unknown")));
            ui::say(&format!("Details were saved to {}. Everything that was running has been stopped.", log.display()));
            (101, true)
        }
    };
    // a scheduled task has a console of its own: waiting for Enter there would hang it for ever
    // and the task scheduler would never see the failure (and never retry)
    let headless = args.iter().any(|a| a == "--headless");
    if !headless && (pause || code != 0) {
        ui::pause_if_own_console();
    }
    sys::console_restore();
    std::process::exit(code);
}

fn needs_admin_msg() -> &'static str {
    if cfg!(windows) {
        "Administrator rights are required (WinDivert driver, services)."
    } else {
        "Root rights are required (nftables, NFQUEUE). Run with sudo."
    }
}

/// Returns (exit code, keep the window open when it is our own console).
fn dispatch(args: &[String]) -> (i32, bool) {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest = args.get(1..).unwrap_or(&[]);
    match cmd {
        "-h" | "--help" | "help" => {
            let _ = io::stdout().write_all(HELP.as_bytes());
            (0, false)
        }
        "-V" | "--version" => {
            println!("netfreedom {}", env!("CARGO_PKG_VERSION"));
            (0, false)
        }
        "verify" => {
            let r = match Layout::discover() {
                Ok(l) => nf::verify::run(&l),
                Err(e) => Err(format!("cannot locate the program folder: {e}")),
            };
            finish(r, true)
        }
        "about" => {
            let _ = io::stdout().write_all(ABOUT.as_bytes());
            (0, true)
        }
        "list" => {
            let mut out = io::stdout().lock();
            let bin = Layout::discover().map(|l| l.bin).unwrap_or_default();
            for p in profiles::all() {
                let kind = if p.is_dedicated_lean() { "warp  " } else { "bypass" };
                let b = nf::latency::of_profile(p, &bin).worst();
                if writeln!(out, "{kind} {:<16} {:>7}  {}", p.name, nf::latency::fmt_bytes(b, false), p.desc).is_err() {
                    break; // closed pipe (e.g. `| head`): stop quietly instead of panicking
                }
            }
            (0, false)
        }
        "check" => {
            check(rest);
            (0, true)
        }
        "sni" => sni_cmd(args, rest),
        "hosts" => finish(nf::tools::hosts_check(), true),
        "trace" => finish(nf::tools::trace_now(), true),
        "services" => finish(nf::tools::services_now(), true),
        "install-warp" => {
            install_warp();
            (0, true)
        }
        "dns" => {
            // only `restore` changes system settings and needs administrator rights
            if rest.first().map(String::as_str) == Some("restore") && !sys::is_elevated() {
                if sys::relaunch_elevated(args) {
                    return (0, false);
                }
                ui::error(needs_admin_msg());
                return (1, true);
            }
            match Layout::discover() {
                Ok(l) => finish(dns::command(&l, rest), true),
                Err(e) => {
                    ui::error(&format!("cannot locate the program folder: {e}"));
                    (1, true)
                }
            }
        }
        "start" | "stop" | "auto" | "country" | "tune" | "uninstall" | "doctor" | "ipset" | "lists" | "update" | "fakes" | "discord-clean" | "autostart" | "flushdns" | "report" | "reset-settings" | "" => {
            if !sys::is_elevated() {
                if sys::relaunch_elevated(args) {
                    return (0, false);
                }
                ui::error(needs_admin_msg());
                return (1, true);
            }
            let layout = match Layout::discover() {
                Ok(l) => l,
                Err(e) => {
                    ui::error(&format!("cannot locate the program folder: {e}"));
                    return (1, true);
                }
            };
            // One handler for the whole run, installed before any thread exists: Ctrl+C, closing the
            // window, logoff and shutdown all undo what the session did (it only acts while armed).
            sys::install_cleanup_handler(session::cleanup);
            if matches!(cmd, "start" | "" | "tune" | "auto") {
                dns::recover_stale(&layout); // a crashed run may have left its DNS behind
            }
            match cmd {
                "start" => start(&layout, rest),
                "auto" => {
                    sys::set_title("NetFreedom: auto");
                    let r = nf::auto::Kind::parse(rest).and_then(|k| nf::auto::run(&layout, k));
                    if r.is_err() || !session::is_active() {
                        return finish(r, true);
                    }
                    menu(&layout)
                }
                "country" => finish(country_cmd(&layout, rest), false),
                "tune" => tune_cmd(&layout, rest),
                "stop" => {
                    run::stop();
                    (0, true)
                }
                "uninstall" => finish(uninstall::run(&layout), true),
                "doctor" => {
                    let r = maint::doctor(&layout);
                    if rest.iter().any(|a| a == "--net") {
                        // the host to ping under load: an argument, else the saved game server, else 1.1.1.1
                        let host = rest.iter().find(|a| !a.starts_with("--")).cloned().unwrap_or_else(|| {
                            let t = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy).target;
                            if t.is_empty() { "1.1.1.1".to_owned() } else { t }
                        });
                        netdiag::run_report(&host);
                    }
                    finish(r, true)
                }
                "ipset" => finish(maint::ipset(&layout, rest.first().map(String::as_str)), true),
                "fakes" => finish(maint::fakes(&layout, rest), true),
                "discord-clean" => finish(maint::discord_clean(), true),
                "autostart" => finish(maint::autostart(rest), true),
                "lists" => finish(nf::tools::lists(&layout, rest), true),
                "update" => finish(nf::update::run(&layout, rest), true),
                "flushdns" => finish(nf::tools::flush_dns(), true),
                "report" => finish(nf::tools::report(&layout), true),
                "reset-settings" => finish(nf::tools::reset_settings(&layout), true),
                _ => menu(&layout),
            }
        }
        other => {
            ui::error(&format!("unknown command: {other}\n"));
            let _ = io::stdout().write_all(HELP.as_bytes());
            (2, true)
        }
    }
}

/// `netfreedom sni <site>... [--fix] [--all]`: detection needs no rights; `--fix` starts the packet engine.
fn sni_cmd(args: &[String], rest: &[String]) -> (i32, bool) {
    let (code, pause, _) = sni_core(args, rest);
    (code, pause)
}

/// Same, and also returns the strategy that `--fix` found (the menu offers to start it).
fn sni_core(args: &[String], rest: &[String]) -> (i32, bool, Option<String>) {
    let fix = rest.iter().any(|a| a == "--fix");
    let all = rest.iter().any(|a| a == "--all");
    if let Some(bad) = rest.iter().find(|a| a.starts_with("--") && !matches!(a.as_str(), "--fix" | "--all")) {
        ui::error(&format!("unknown option: {bad}"));
        return (2, true, None);
    }
    let hosts: Vec<String> = rest.iter().filter(|a| !a.starts_with("--")).filter_map(|a| nf::sni::normalize_host(a).or_else(|| { ui::warn(&format!("not a site name: {a}")); None })).collect();
    if hosts.is_empty() {
        ui::error(ui::tr("Укажите сайт: netfreedom sni example.com [--fix]", "Give a site: netfreedom sni example.com [--fix]"));
        return (2, true, None);
    }
    if fix && !sys::is_elevated() {
        if sys::relaunch_elevated(args) {
            return (0, false, None);
        }
        ui::error(needs_admin_msg());
        return (1, true, None);
    }
    let layout = if fix { Layout::discover().ok() } else { None };
    if fix {
        sys::install_cleanup_handler(session::cleanup);
    }
    let mut code = 0;
    let mut found = None;
    for h in hosts.iter().take(10) {
        println!("{} {h}...", ui::tr("Проверяю", "Checking"));
        let r = nf::sni::detect(h, std::time::Duration::from_secs(4));
        nf::sni::print(&r);
        if !fix || !r.verdict.fixable() {
            continue;
        }
        let Some(l) = &layout else { continue };
        match nf::sni::fix(l, &r, all) {
            Ok(name) => {
                ui::ok(&format!("{}: {name}", ui::tr("Подходит стратегия", "Working strategy")));
                println!("{}", ui::tr("Запуск без WARP:", "Start without WARP:"));
                println!("  netfreedom start --bypass --strategy {name}");
                found = Some(name);
            }
            Err(e) => {
                ui::error(&e);
                code = 1;
            }
        }
    }
    (code, true, found)
}

fn finish(r: Result<(), String>, pause: bool) -> (i32, bool) {
    match r {
        Ok(()) => (0, pause),
        Err(e) => {
            ui::error(&e);
            (1, true)
        }
    }
}

/// `netfreedom start ...`: starts the session, then hands over to the main menu (which shows the
/// live status and stops everything). `--headless` keeps the old behaviour: run until stopped.
fn start(layout: &Layout, rest: &[String]) -> (i32, bool) {
    match StartArgs::parse(rest) {
        Ok(a) => {
            let headless = a.headless;
            sys::set_title(if a.bypass { "NetFreedom: bypass" } else { "NetFreedom: WARP" });
            let r = run::start(layout, a);
            if headless || r.is_err() || !session::is_active() {
                return finish(r, false);
            }
            menu(layout)
        }
        Err(e) => {
            ui::error(&e);
            (2, true)
        }
    }
}

fn tune_cmd(layout: &Layout, rest: &[String]) -> (i32, bool) {
    sys::set_title("NetFreedom: provider tuning");
    match TuneArgs::parse(rest) {
        Ok(a) => finish(tune::run(layout, a), true),
        Err(e) => {
            ui::error(&e);
            (2, true)
        }
    }
}

fn check(rest: &[String]) {
    sys::set_title("Ping and packet loss check");
    // `--load` adds the latency-under-load (bufferbloat) test after the usual report
    let load = rest.iter().any(|a| a == "--load");
    let rest: Vec<String> = rest.iter().filter(|a| *a != "--load").cloned().collect();
    let (target, count) = match rest.first() {
        Some(t) => (t.clone(), rest.get(1).and_then(|c| c.parse().ok()).unwrap_or(50)),
        None => {
            println!("{}", ui::tr("Измеряет задержку, джиттер и потери до любого узла.", "Measures latency, jitter and packet loss to any host."));
            println!("{}", ui::tr("Запускайте при включённом WARP, чтобы измерить путь через туннель.", "Run it while WARP is connected to measure the path through the tunnel."));
            println!("{}\n", ui::tr("Совет: для осмысленного результата укажите IP вашего игрового сервера.", "Tip: use the IP of your game server for the most meaningful result."));
            let default = Config::load_with_legacy(&Layout::discover().map(|l| l.cfg).unwrap_or_default(), std::path::Path::new("")).target;
            let default = if default.is_empty() { "1.1.1.1".to_owned() } else { default };
            let t = ui::ask(ui::tr("IP или имя узла", "Target IP or host"), &default);
            let c = ui::ask(ui::tr("Число проб", "Number of probes"), "50").parse().unwrap_or(50);
            (t, c)
        }
    };
    // Is WARP up right now? Then the tunnel must be PROVEN (trace), not assumed.
    let expect_tunnel = nf::warp::Warp::locate().is_some_and(|w| w.is_connected());
    println!("{}", ui::tr("Измеряю…", "Measuring..."));
    health::print_report(&health::full_check(&target, count.clamp(8, 1000), expect_tunnel));
    if load {
        println!("{}", ui::tr("\nДальше канал нагружается около 30 секунд: не играйте и не качайте в это время.", "\nNext the line is loaded for about 30 seconds: do not play or download meanwhile."));
        match netdiag::run_load_test(&target, &netdiag::LoadUrls::cloudflare(), std::time::Duration::from_secs(8)) {
            Ok(r) => netdiag::print_load_report(&r),
            Err(e) => ui::warn(&e),
        }
    }
}

#[cfg(windows)]
fn install_warp() {
    const WARP_DOWNLOAD: &str = "https://downloads.cloudflareclient.com/v1/download/windows/ga";
    println!("This is the ONLY step of the project that needs the Internet:");
    println!("downloading the official Cloudflare WARP installer.\n");
    println!("After installation:");
    println!("  1. Select Private browsing.");
    println!("  2. Accept the terms.");
    println!("  3. Do not connect WARP yet.");
    println!("  4. Run `netfreedom start` as administrator.\n");
    if !sys::open_url(WARP_DOWNLOAD) {
        println!("Could not open the browser. Download manually:\n{WARP_DOWNLOAD}");
    }
}

#[cfg(unix)]
fn install_warp() {
    println!("{}", uninstall::install_instructions(uninstall::family()));
}

fn pause_back() {
    print!("\n{}", ui::tr("Нажмите Enter, чтобы вернуться в главное меню…", "Press Enter to return to the main menu..."));
    ui::read_line();
}

fn save_cfg(layout: &Layout, f: impl FnOnce(&mut Config)) {
    let mut c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    f(&mut c);
    let _ = c.save(&layout.cfg);
}

fn current_target(layout: &Layout) -> String {
    let c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    if c.target.is_empty() { "1.1.1.1".to_owned() } else { c.target }
}

/// Starts a session from the menu; shows the outcome and waits so that it can be read.
fn start_from_menu(layout: &Layout, args: &[&str]) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match StartArgs::parse(&args) {
        Ok(a) => {
            sys::set_title(if a.bypass { "NetFreedom: bypass" } else { "NetFreedom: WARP" });
            if let Err(e) = run::start(layout, a) {
                ui::error(&e);
            }
        }
        Err(e) => ui::error(&e),
    }
    pause_back();
}

fn quality_now() {
    let Some(a) = session::active() else { return };
    println!("{}", ui::tr("Измеряю (обычно 10–15 с, максимум около 30 с)…", "Measuring (usually 10-15 s, at most about 30 s)..."));
    match a.mode {
        session::Mode::Warp => {
            let target = a.target.clone();
            health::print_report(&ui::spin_task(ui::tr("Измеряю", "Measuring"), move || health::full_check(&target, 25, true)));
        }
        session::Mode::Bypass => {
            let t0 = std::time::Instant::now();
            let r = nf::web::probe(std::time::Duration::from_secs(8));
            run::print_web(&r);
            println!("{} {:.0} {}", ui::tr("Заняло", "Took"), t0.elapsed().as_secs_f64(), ui::tr("с", "s"));
        }
    }
}

fn set_game_server(layout: &Layout) {
    println!("{}", ui::tr("IP (или имя) игрового сервера: по нему считаются задержка, джиттер и потери при проверке по запросу.", "IP (or name) of your game server: the on-demand check measures latency, jitter and loss to it."));
    println!("{}", ui::tr("Узнать его можно в консоли игры, в Resource Monitor → Network → TCP/UDP-соединения игры.", "Find it in the game console or in Resource Monitor -> Network."));
    let t = ui::ask(ui::tr("Сервер", "Server"), &current_target(layout));
    if probe::resolve_v4(&t).is_none() {
        ui::error(&format!("{} \"{t}\"", ui::tr("не удалось получить IPv4-адрес для", "cannot resolve an IPv4 address for")));
        return;
    }
    save_cfg(layout, |c| c.target = t.clone());
    session::set_target(&t);
    ui::ok(&format!("{}: {t}", ui::tr("Сервер сохранён", "Server saved")));
}

fn menu_item(key: &str, text: &str, hint: &str) {
    // 2 spaces + key cap (3) + space = 6 columns in front of the text; the hint goes in what is left
    let room = ui::PANEL_W.saturating_sub(6 + ui::visible_len(text) + 2);
    let hint = if hint.is_empty() || room < 6 { String::new() } else { format!("  {}", ui::paint(ui::DIM, &ui::clip(hint, room))) };
    ui::say(&format!("  {} {text}{hint}", ui::badge(key)));
}

/// `лёгкая` / `full`: what is sent in front of a new game flow (see `capture::set_full_fakes`).
fn burst_hint(layout: &Layout) -> String {
    let c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    if c.burst == "full" { ui::tr("полная: 1250 Б × 6", "full: 1250 B × 6").to_owned() } else { ui::tr("экономная: 100 Б × 2", "lean: 100 B × 2").to_owned() }
}

fn menu(layout: &Layout) -> (i32, bool) {
    sys::set_title("NetFreedom");
    ui::fit_window(ui::MENU_ROWS, ui::MENU_COLS);
    loop {
        let active = session::is_active();
        ui::clear();
        dash::print();
        println!();
        ui::say(&ui::section(ui::tr("РЕЖИМЫ", "MODES"), ui::PANEL_W));
        if active {
            menu_item("1", ui::tr("Остановить всё", "Stop everything"), ui::tr("отключить WARP и движок", "disconnect WARP and the engine"));
            menu_item("3", ui::tr("Проверить качество сейчас", "Check quality now"), ui::tr("сначала проверяет туннель", "proves the tunnel first"));
        } else {
            menu_item("A", ui::tr("Авто: само выберет и подключит", "Auto: picks and connects by itself"), ui::tr("тип подключения и стратегия", "connection type and strategy"));
            menu_item("1", ui::tr("Полный доступ через WARP", "Full access via WARP"), ui::tr("Telegram, Instagram, WhatsApp, игры", "Telegram, Instagram, WhatsApp, games"));
            // one dim line that says what the mode is for: a tunnel opens what is closed by IP address too
            ui::say(&format!("      {}", ui::paint(ui::DIM, ui::tr("туннель Cloudflare открывает и то, что закрыто по IP-адресу", "a Cloudflare tunnel also opens what is blocked by IP address"))));
            menu_item("2", ui::tr("Разблокировка сайтов, YouTube, Discord", "Unblock sites, YouTube, Discord"), ui::tr("без WARP", "no WARP"));
            menu_item("3", ui::tr("Подобрать лучшую стратегию (tune)", "Find the best strategy (tune)"), ui::tr("замер на вашем соединении", "measured on your link"));
        }
        ui::say(&ui::section(ui::tr("ПРОВЕРКА", "CHECKS"), ui::PANEL_W));
        menu_item("4", ui::tr("Пинг, джиттер и потери", "Ping, jitter and packet loss"), &current_target(layout));
        menu_item("N", ui::tr("Проверить сайт на блокировку по SNI", "Check a site for SNI blocking"), ui::tr("и найти обход", "and find a bypass"));
        menu_item("6", ui::tr("Диагностика (doctor)", "Diagnostics (doctor)"), "");
        ui::say(&ui::section(ui::tr("НАСТРОЙКИ", "SETTINGS"), ui::PANEL_W));
        menu_item("5", ui::tr("IP игрового сервера", "Game server IP"), &current_target(layout));
        menu_item("C", ui::tr("Страна (цензура)", "Country (censorship)"), &country_hint(layout));
        menu_item("D", ui::tr("DNS (шифрованный)", "DNS (encrypted)"), &dns_hint(layout));
        menu_item("B", ui::tr("Нагрузка на соединение", "Uplink burst"), &burst_hint(layout));
        menu_item("7", ui::tr("Инструменты: свои сайты, DNS, автозапуск, отчёт", "Tools: my sites, DNS, autostart, report"), "");
        ui::say(&ui::section(ui::tr("ПОМОЩЬ", "HELP"), ui::PANEL_W));
        menu_item("8", ui::tr("Как установить Cloudflare WARP", "How to install Cloudflare WARP"), "");
        menu_item("9", ui::tr("О проекте", "About"), "");
        menu_item("L", "Язык / Language", if ui::is_ru() { "RU → EN" } else { "EN → RU" });
        menu_item("S", ui::tr("Аварийная остановка", "Emergency stop"), ui::tr("если что-то осталось после сбоя", "if something is left after a crash"));
        if !active {
            menu_item("U", ui::tr("Полное удаление", "Full uninstall"), "");
        }
        menu_item("0", ui::tr("Выход", "Exit"), if active { ui::tr("остановит всё", "stops everything") } else { "" });
        println!();
        let keys = if active { "13456789NCDBSL0" } else { "A123456789NCDBSLU0" };
        match (ui::choice(ui::tr("Выбор: ", "Select: "), keys), active) {
            ('1', true) => {
                run::stop_session();
                pause_back();
            }
            ('3', true) => {
                quality_now();
                pause_back();
            }
            ('A', false) => {
                sys::set_title("NetFreedom: auto");
                if let Err(e) = nf::auto::run(layout, None) {
                    ui::error(&e);
                }
                pause_back();
            }
            ('1', false) => start_from_menu(layout, &[]),
            ('2', false) => start_from_menu(layout, &["--bypass"]),
            ('3', false) => {
                let bypass = ui::choice(ui::tr("Подбор для [W] полного доступа через WARP или [B] обхода без WARP? ", "Tune for [W] full access via WARP or [B]ypass without WARP? "), "WB") == 'B';
                let a: Vec<String> = if bypass { vec!["--bypass".to_string()] } else { Vec::new() };
                let _ = tune_cmd(layout, &a);
                sys::set_title("NetFreedom");
                pause_back();
            }
            ('N', _) => {
                let site = ui::ask(ui::tr("Сайт (например example.com)", "Site (for example example.com)"), "");
                if !site.is_empty() {
                    let fix = !active && ui::yes_no(ui::tr("Если ограничен по SNI, подобрать обход без WARP?", "If it is SNI-restricted, find a bypass without WARP?"));
                    let mut a = vec![site];
                    if fix {
                        a.push("--fix".into());
                    }
                    let (_, _, found) = sni_core(&a, &a);
                    if let Some(name) = found {
                        if ui::yes_no(ui::tr("Запустить обход сейчас (без WARP)?", "Start the bypass now (no WARP)?")) {
                            start_from_menu(layout, &["--bypass", "--strategy", &name, "--mode", "1"]);
                            continue;
                        }
                    }
                }
                pause_back();
            }
            ('4', _) => {
                check(&[]);
                pause_back();
            }
            ('5', _) => {
                set_game_server(layout);
                pause_back();
            }
            ('6', _) => {
                let _ = maint::doctor(layout);
                pause_back();
            }
            ('7', _) => tools_menu(layout),
            ('8', _) => {
                install_warp();
                pause_back();
            }
            ('9', _) => {
                let _ = io::stdout().write_all(ABOUT.as_bytes());
                pause_back();
            }
            ('D', _) => {
                dns_menu(layout);
                pause_back();
            }
            ('S', _) => {
                run::stop();
                pause_back();
            }
            ('B', _) => {
                let full = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy).burst == "full";
                let next_full = !full;
                save_cfg(layout, |c| c.burst = if next_full { "full".into() } else { String::new() });
                nf::capture::set_full_fakes(next_full);
                ui::say(&format!("\n  {}", ui::tr(
                    if next_full { "Нагрузка: ПОЛНАЯ. Новые игровые потоки получают 6 фейков по 1250 Б (≈7,5 КБ). Нужно, если игра не заходит с экономной." } else { "Нагрузка: ЭКОНОМНАЯ. Новые игровые потоки получают 2 фейка по 100 Б (0,2 КБ): меньше всплеск на канале, меньше джиттер." },
                    if next_full { "Burst: FULL. A new game flow gets 6 fakes of 1250 B (about 7.5 KB). Use it if a game does not connect with the lean one." } else { "Burst: LEAN. A new game flow gets 2 fakes of 100 B (0.2 KB): a smaller spike on the line, less jitter." },
                )));
                if active {
                    ui::say(&format!("  {}", ui::tr("Действует с ближайшего запуска.", "Takes effect at the next start.")));
                }
                pause_back();
            }
            ('C', _) => {
                country_menu(layout);
            }
            ('L', _) => {
                ui::set_ru(!ui::is_ru());
                let code = if ui::is_ru() { "ru" } else { "en" };
                save_cfg(layout, |c| c.lang = code.to_owned());
            }
            ('U', false) => {
                if let Err(e) = uninstall::run(layout) {
                    ui::error(&e);
                }
                pause_back();
            }
            _ => {
                if active {
                    // closed stdin counts as "yes": never loop forever on a dead console
                    print!("{} [Y/N]: ", ui::tr("Остановить всё и выйти?", "Stop everything and exit?"));
                    let yes = ui::read_line_opt().map_or(true, |a| a.chars().next().is_some_and(|c| matches!(ui::fold_key(c).to_ascii_uppercase(), 'Y')));
                    if !yes {
                        continue;
                    }
                    run::stop_session();
                }
                return (0, false);
            }
        }
    }
}

fn country_hint(layout: &Layout) -> String {
    let c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    nf::country::current(&c.country).name().to_owned()
}

/// Menu item C: pick the country the strategy search is tuned for.
fn country_menu(layout: &Layout) {
    let cur = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    let now = nf::country::current(&cur.country);
    ui::clear();
    ui::say(&ui::section(ui::tr("СТРАНА", "COUNTRY"), ui::PANEL_W));
    for (i, k) in nf::country::COUNTRIES.iter().enumerate() {
        menu_item(&(i + 1).to_string(), k.name(), if k.code == now.code { ui::tr("выбрано", "selected") } else { "" });
    }
    menu_item("0", ui::tr("Назад", "Back"), "");
    println!();
    let keys = &"123456789"[..nf::country::COUNTRIES.len()];
    let pick = ui::choice(ui::tr("Выбор: ", "Select: "), &format!("{keys}0"));
    let Some(idx) = pick.to_digit(10).filter(|d| *d >= 1).map(|d| d as usize - 1).filter(|i| *i < nf::country::COUNTRIES.len()) else { return };
    apply_country(layout, &nf::country::COUNTRIES[idx]);
    pause_back();
}

/// Saves the country, tells what is known about it and offers encrypted DNS where DNS is tampered with.
fn apply_country(layout: &Layout, k: &nf::country::Country) {
    save_cfg(layout, |c| c.country = k.code.to_owned());
    ui::ok(&format!("{}: {}", ui::tr("Страна", "Country"), k.name()));
    ui::say(&format!("  {}", k.note()));
    ui::say(&format!("  {}", ui::tr("Дальше `Авто` (пункт A) и `tune` пробуют стратегии в порядке для этой страны. Это порядок проб, а не обещание результата.", "`Auto` (item A) and `tune` now try strategies in this country's order. That is a trial order, not a promise.")));
    let cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    if k.dns_tampered && cfg.dns.is_empty() && ui::yes_no(ui::tr("Включить шифрованный DNS (самый быстрый)? Он вступит в силу при следующем запуске.", "Turn on encrypted DNS (fastest)? It takes effect at the next start.")) {
        save_cfg(layout, |c| c.dns = "auto".to_owned());
    }
}

fn country_cmd(layout: &Layout, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("show") => {
            let c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
            let k = nf::country::current(&c.country);
            println!("{}: {} ({})\n  {}", ui::tr("Страна", "Country"), k.name(), k.code, k.note());
            Ok(())
        }
        Some("list") => {
            for k in nf::country::COUNTRIES {
                println!("  {:<6} {}", k.code, k.name());
            }
            Ok(())
        }
        Some(code) => {
            let k = nf::country::find(code).ok_or_else(|| format!("unknown country \"{code}\": see `netfreedom country list`"))?;
            apply_country(layout, k);
            Ok(())
        }
    }
}

fn dns_hint(layout: &Layout) -> String {
    let c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    let mut s = dns::Choice::parse(&c.dns).unwrap_or(dns::Choice::Off).title();
    if dns::is_applied() {
        s.push_str(ui::tr(" · применён", " · applied"));
    }
    s
}

/// Pick the DNS provider; applied right away when a session is running, otherwise at the next start.
fn dns_menu(layout: &Layout) {
    let cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    println!("\n  {}: {}\n", ui::tr("Сейчас", "Now"), dns_hint(layout));
    for (i, p) in dns::PROVIDERS.iter().enumerate() {
        println!("  {}. {}  ({})", i + 1, p.title, p.v4[0]);
    }
    let n = dns::PROVIDERS.len();
    println!("  {}. {}", n + 1, ui::tr("Авто: самый быстрый на вашем соединении", "Auto: the fastest on your connection"));
    println!("  {}. {}", n + 2, ui::tr("Не менять DNS системы", "Leave the system's DNS alone"));
    println!("  {}. {}", n + 3, ui::tr("Замерить провайдеров", "Measure the providers"));
    println!("  {}. {}: {}", n + 4, ui::tr("Строгий режим (без обычного DNS при сбое)", "Strict mode (no plain-DNS fallback)"), if cfg.dns_strict { "ON" } else { "off" });
    println!("  0. {}\n", ui::tr("Назад", "Back"));
    let keys: String = (1..=n + 4).map(|i| char::from_digit(i as u32, 10).unwrap_or('0')).chain(std::iter::once('0')).collect();
    let k = ui::choice(ui::tr("Выбор: ", "Select: "), &keys);
    let idx = k.to_digit(10).map_or(0, |d| d as usize);
    let pick = match idx {
        i if (1..=n).contains(&i) => dns::Choice::Fixed(&dns::PROVIDERS[i - 1]),
        i if i == n + 1 => dns::Choice::Auto,
        i if i == n + 2 => dns::Choice::Off,
        i if i == n + 3 => {
            println!("{}", ui::tr("Измеряю реальный DoH-обмен (около 8 с)…", "Measuring a real DoH exchange (about 8 s)..."));
            dns::print_bench(&dns::bench(10));
            return;
        }
        i if i == n + 4 => {
            save_cfg(layout, |c| c.dns_strict = !cfg.dns_strict);
            ui::ok(ui::tr("Режим изменён; применится при следующем запуске или смене провайдера.", "Mode changed; it applies at the next start or provider change."));
            return;
        }
        _ => return,
    };
    save_cfg(layout, |c| c.dns = pick.key().to_owned());
    ui::ok(&format!("DNS: {}", pick.title()));
    if !session::is_active() {
        println!("{}", ui::tr("Применится при следующем запуске.", "It will be applied at the next start."));
        return;
    }
    let cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    let (choice, strict, plain) = dns::saved(&cfg);
    let result = match (choice, dns::is_applied()) {
        (dns::Choice::Off, true) => dns::restore(layout).map(|_| None),
        (dns::Choice::Off, false) => Ok(None),
        (dns::Choice::Fixed(p), true) => dns::switch(p).map(Some),
        (c, true) => match c {
            dns::Choice::Auto => dns::best(&dns::bench(6)).ok_or_else(|| "no provider is reachable".to_owned()).and_then(|p| dns::switch(p).map(Some)),
            _ => Ok(None),
        },
        (c, false) => dns::apply(layout, c, strict, plain).map(Some),
    };
    match result {
        Ok(Some(a)) => dns::print_applied(&a),
        Ok(None) => ui::ok(ui::tr("DNS системы возвращён как был.", "The system's DNS is back as it was.")),
        Err(e) => ui::warn(&format!("DNS: {e}")),
    }
}

fn pause_tools() {
    print!("\n{}", ui::tr("Нажмите Enter, чтобы вернуться к инструментам…", "Press Enter to return to the tools..."));
    ui::read_line();
}

/// `[A]dd` / `[E]xclude` / `[R]emove` a site of your own list (the command is `netfreedom lists`).
fn lists_menu(layout: &Layout) -> Result<(), String> {
    nf::tools::lists(layout, &[])?;
    let sub = match ui::choice(ui::tr("\n[A] добавить сайт в обход, [E] добавить в исключения, [R] убрать, [B] назад: ", "\n[A] add a site to the bypass, [E] add to exceptions, [R] remove, [B] back: "), "AERB") {
        'A' => "add",
        'E' => "exclude",
        'R' => "remove",
        _ => return Ok(()),
    };
    let sites = ui::ask(ui::tr("Сайт или несколько через пробел (например example.com)", "Site, or several separated by spaces (for example example.com)"), "");
    if sites.trim().is_empty() {
        return Ok(());
    }
    let mut a = vec![sub.to_owned()];
    a.extend(sites.split_whitespace().map(str::to_owned));
    nf::tools::lists(layout, &a)
}

/// Guided autostart: mode, strategy, delay; the same thing as `netfreedom autostart on ...`.
fn autostart_menu(layout: &Layout) -> Result<(), String> {
    maint::print_autostart_status();
    match ui::choice(ui::tr("\n[E] включить / изменить, [D] выключить, [R] запустить сейчас, [B] назад: ", "\n[E] enable / change, [D] disable, [R] start it now, [B] back: "), "EDRB") {
        'D' => maint::autostart(&["off".to_string()]),
        'R' => maint::autostart(&["run".to_string()]),
        'E' => {
            let bypass = ui::choice(ui::tr("Режим: [W] полный доступ через WARP или [B] обход без WARP? ", "Mode: [W] full access via WARP or [B]ypass without WARP? "), "WB") == 'B';
            let mut a = vec!["on".to_string()];
            if bypass {
                a.push("--bypass".into());
            }
            let cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
            let last = if bypass { cfg.bypass } else { cfg.profile };
            let last = if last.is_empty() { if bypass { profiles::DEFAULT_BYPASS } else { profiles::DEFAULT_PROFILE }.to_owned() } else { last };
            loop {
                let prompt = format!("{} {last}, {}", ui::tr("Стратегия (Enter = последняя использованная:", "Strategy (Enter = the last one used:"), ui::tr("? = список)", "? = list)"));
                let name = ui::ask(&prompt, "");
                if name.trim() == "?" {
                    for p in profiles::all().iter().filter(|p| !bypass || p.is_bypass()) {
                        println!("  {:<18} {}", p.name, ui::clip(p.desc, 52));
                    }
                    continue;
                }
                if !name.trim().is_empty() {
                    match profiles::find(&name) {
                        Some(p) if !bypass || p.is_bypass() => {
                            a.push("--strategy".into());
                            a.push(p.name.to_owned());
                        }
                        Some(_) => {
                            ui::error(ui::tr("эта стратегия защищает только рукопожатие WARP; для обхода без WARP выберите другую (? = список)", "this strategy only protects the WARP handshake; pick another one for a bypass without WARP (? = list)"));
                            continue;
                        }
                        None => {
                            ui::error(ui::tr("такой стратегии нет (? = список)", "no such strategy (? = list)"));
                            continue;
                        }
                    }
                }
                break;
            }
            let d = ui::ask(ui::tr("Задержка после входа в систему, секунд (0-600)", "Delay after logon, seconds (0-600)"), &maint::DEFAULT_AUTOSTART_DELAY.to_string());
            a.push("--delay".into());
            a.push(d.trim().to_owned());
            maint::autostart(&a)?;
            if cfg!(windows) && ui::yes_no(ui::tr("Запустить сейчас, не дожидаясь следующего входа?", "Start it now, without waiting for the next logon?")) {
                maint::autostart(&["run".to_string()])?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn update_menu(layout: &Layout) -> Result<(), String> {
    println!("{}", ui::tr("1 = проверить и обновить, 2 = только проверить, 3 = откатить последнее обновление, Enter = назад", "1 = check and update, 2 = check only, 3 = undo the last update, Enter = back"));
    match ui::ask(ui::tr("Выбор", "Select"), "").trim() {
        "1" => nf::update::run(layout, &[]),
        "2" => nf::update::run(layout, &["--check".to_string()]),
        "3" => nf::update::run(layout, &["--rollback".to_string()]),
        _ => Ok(()),
    }
}

fn tools_menu(layout: &Layout) {
    loop {
        ui::clear();
        ui::say(&ui::section(ui::tr("СПИСКИ И ФИЛЬТРЫ", "LISTS AND FILTERS"), ui::PANEL_W));
        menu_item("1", ui::tr("Мои сайты и исключения", "My sites and exceptions"), ui::tr("добавить, убрать, показать", "add, remove, show"));
        menu_item("2", ui::tr("Фильтр адресов (ipset)", "Address filter (ipset)"), ui::tr("показать / изменить", "show / change"));
        menu_item("3", ui::tr("Фейк-пакеты", "Fake packets"), ui::tr("показать", "show"));
        ui::say(&ui::section(ui::tr("СЕТЬ", "NETWORK"), ui::PANEL_W));
        menu_item("4", ui::tr("Очистить кэш DNS", "Clear the DNS cache"), ui::tr("если сайт «не найден» после смены DNS", "when a site is \"not found\" after a DNS change"));
        menu_item("5", ui::tr("Что открывается прямо сейчас", "What opens right now"), "YouTube, Discord, Cloudflare...");
        menu_item("6", ui::tr("Куда выходит трафик", "Where the traffic exits"), ui::tr("WARP или напрямую, страна", "WARP or direct, country"));
        menu_item("7", ui::tr("Проверить файл hosts", "Check the hosts file"), ui::tr("посторонние записи", "custom entries"));
        ui::say(&ui::section(ui::tr("ПРОГРАММА", "PROGRAM"), ui::PANEL_W));
        menu_item("8", ui::tr("Автозапуск", "Autostart"), ui::tr("режим, стратегия, задержка", "mode, strategy, delay"));
        menu_item("9", ui::tr("Очистить кэш Discord", "Clear the Discord cache"), ui::tr("если застрял голос или обновление", "stuck voice or update"));
        menu_item("U", ui::tr("Обновить списки и фейки", "Update lists and fakes"), ui::tr("с GitHub, проверка SHA-256, откат", "from GitHub, SHA-256 checked, rollback"));
        menu_item("R", ui::tr("Отчёт для issue", "Report for an issue"), ui::tr("файл без IP и имени пользователя", "a file without IP and user name"));
        menu_item("X", ui::tr("Сбросить настройки", "Reset the settings"), ui::tr("стратегии, порты, DNS, сервер", "strategies, ports, DNS, server"));
        menu_item("0", ui::tr("Назад", "Back"), "");
        println!();
        let r = match ui::choice(ui::tr("Выбор: ", "Select: "), "123456789URX0") {
            '1' => lists_menu(layout),
            '2' => {
                let _ = maint::ipset(layout, None);
                let a = ui::ask(ui::tr("Сменить на none / any / loaded (Enter = оставить)", "Change to none / any / loaded (Enter = keep)"), "");
                if a.is_empty() { Ok(()) } else { maint::ipset(layout, Some(&a)) }
            }
            '3' => maint::fakes(layout, &[]),
            '4' => nf::tools::flush_dns(),
            '5' => nf::tools::services_now(),
            '6' => nf::tools::trace_now(),
            '7' => nf::tools::hosts_check(),
            '8' => autostart_menu(layout),
            '9' => maint::discord_clean(),
            'U' => update_menu(layout),
            'R' => nf::tools::report(layout),
            'X' => nf::tools::reset_settings(layout),
            _ => return,
        };
        if let Err(e) = r {
            ui::error(&e);
        }
        pause_tools();
    }
}
