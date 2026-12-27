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

//! The `start` and `stop` flows. Two modes share one engine:
//!
//!   * games through WARP (default): the packet engine protects the WARP handshake, WARP carries
//!     the traffic;
//!   * bypass (`--bypass`): no WARP at all, the strategy itself unblocks sites, YouTube, Discord.

use std::time::{Duration, Instant};

use crate::backend::{self, Outcome};
use crate::capture::{self, expand, GameFilter, Vars};
use crate::config::Config;
use crate::health;
use crate::session::{self, Active, Mode};
use crate::ui::tr;
use crate::paths::Layout;
use crate::profiles::{self, Profile, DEFAULT_BYPASS, DEFAULT_PROFILE, WFRAW};
use crate::sys;
use crate::ui;
use crate::warp::Warp;
use crate::web;

#[derive(Default)]
pub struct StartArgs {
    pub profile: Option<String>,
    pub mode: Option<u8>,
    pub tcp: Option<String>,
    pub udp: Option<String>,
    pub no_probe: bool,
    pub verbose: bool,
    /// No WARP: the strategy unblocks sites directly.
    pub bypass: bool,
    /// No prompts: run until stopped (autostart, services).
    pub headless: bool,
    /// Encrypted DNS for this session (`cloudflare` / `google` / `quad9` / `auto` / `off`); remembered.
    pub dns: Option<String>,
    /// `lean` / `full`: fakes in front of a new game flow (see `capture::set_full_fakes`); remembered.
    pub burst: Option<String>,
    /// Headless only (autostart): seconds to wait before starting, so that the system, the network
    /// and the WARP service have finished booting. 0-600.
    pub delay: Option<u32>,
}

impl StartArgs {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut a = Self::default();
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
            match arg.as_str() {
                "--profile" | "--strategy" | "-p" | "-s" => a.profile = Some(value("--strategy")?),
                "--mode" | "-m" => {
                    let m: u8 = value("--mode")?.parse().map_err(|_| "--mode must be 1, 2 or 3")?;
                    if !(1..=3).contains(&m) {
                        return Err("--mode must be 1, 2 or 3".into());
                    }
                    a.mode = Some(m);
                }
                "--tcp" => a.tcp = Some(value("--tcp")?),
                "--udp" => a.udp = Some(value("--udp")?),
                // accepted so that old shortcuts keep working; the engine always runs in-process
                "--native" => {}
                "--no-probe" => a.no_probe = true,
                "--bypass" => a.bypass = true,
                "--headless" => a.headless = true,
                "--dns" => {
                    let v = value("--dns")?;
                    crate::dns::Choice::parse(&v)?;
                    a.dns = Some(v);
                }
                "--burst" => {
                    let v = value("--burst")?.to_ascii_lowercase();
                    if v != "lean" && v != "full" {
                        return Err("--burst must be lean or full".into());
                    }
                    a.burst = Some(v);
                }
                "--delay" => {
                    let d: u32 = value("--delay")?.parse().map_err(|_| "--delay must be a number of seconds (0-600)")?;
                    if d > MAX_DELAY_SECS {
                        return Err("--delay must be a number of seconds (0-600)".into());
                    }
                    a.delay = Some(d);
                }
                "--verbose" | "-v" => a.verbose = true,
                // 2.x switches: the choice is now implied by the strategy itself
                "--lean" | "--classic" => {}
                other => return Err(format!("unknown option: {other}")),
            }
        }
        Ok(a)
    }
}

#[derive(Clone)]
pub struct Plan {
    pub profile: &'static Profile,
    pub lean: bool,
    pub gf: GameFilter,
    /// Capture mode answer (1-3), used to decide whether compatibility was already tried.
    pub mode: u8,
}

fn layout_bin() -> String {
    crate::paths::Layout::discover().map(|l| l.bin).unwrap_or_default()
}

fn choose_profile(cfg: &Config, arg: &Option<String>, bypass: bool, headless: bool) -> Result<&'static Profile, String> {
    if let Some(name) = arg {
        let p = profiles::find(name).ok_or_else(|| format!("unknown strategy \"{name}\" (see `netfreedom list`)"))?;
        if bypass && !p.is_bypass() {
            return Err(format!("\"{}\" only protects the WARP handshake; for bypass without WARP use one of: {}", p.name, bypass_names()));
        }
        return Ok(p);
    }
    let remembered = if bypass { &cfg.bypass } else { &cfg.profile };
    let default_name = if bypass { DEFAULT_BYPASS } else { DEFAULT_PROFILE };
    let last = profiles::find(remembered).filter(|p| !bypass || p.is_bypass()).or_else(|| profiles::find(default_name));
    if headless {
        return last.ok_or_else(|| "no strategy to run".to_string());
    }
    println!();
    println!("{}", if bypass { "Select a bypass strategy (no WARP):" } else { "Select a strategy (WARP strategies = least overhead, recommended):" });
    let shown: Vec<&'static Profile> = profiles::all().iter().filter(|p| !bypass || p.is_bypass()).collect();
    let last_idx = last.and_then(|l| shown.iter().position(|p| std::ptr::eq(l, *p))).map(|i| i + 1);
    pick_from_list(&shown, last_idx, &layout_bin())
}

/// Does the strategy match a filter typed by the person (name or description, any case)?
fn matches_filter(p: &Profile, f: &str) -> bool {
    let f = f.to_lowercase();
    p.name.to_lowercase().contains(&f) || p.desc.to_lowercase().contains(&f)
}

/// Strategy picker that fits the window. There are ~60 strategies; printed in one go they scroll
/// off the screen (and the Windows console scrolls back badly), so the list is shown a page at a
/// time, sized to the window height. Numbers are the same on every page and under any filter.
///   <number> pick | Enter = last used | N / P next / previous page | text = filter | / = reset
fn pick_from_list(shown: &[&'static Profile], last_idx: Option<usize>, bin: &str) -> Result<&'static Profile, String> {
    let mut filter = String::new();
    let mut page = 0usize;
    loop {
        let view: Vec<usize> = (0..shown.len()).filter(|&i| filter.is_empty() || matches_filter(shown[i], &filter)).collect();
        // rows kept for the header, the footer and the prompt
        let per = ui::term_rows().saturating_sub(8).clamp(5, 60);
        let pages = view.len().div_ceil(per).max(1);
        page = page.min(pages - 1);
        println!("{}", ui::paint(ui::DIM, "  *  #  strategy         burst"));
        for &i in view.iter().skip(page * per).take(per) {
            let p = shown[i];
            let is_last = last_idx == Some(i + 1);
            let b = crate::latency::of_profile(p, bin);
            let mark = if is_last { ui::paint(ui::GREEN, "*") } else { " ".to_owned() };
            println!(" {mark} {:>2}. {:<16} {} {:>7}  {}", i + 1, p.name, ui::load_bar(b.worst()), crate::latency::fmt_bytes(b.worst(), false), ui::clip(p.desc, 30));
        }
        if view.is_empty() {
            println!("  {}", tr("Ничего не найдено. / - сбросить фильтр.", "Nothing matches. / resets the filter."));
        }
        let filt = if filter.is_empty() { String::new() } else { format!("  [{}: {filter}]", tr("фильтр", "filter")) };
        println!("{}", ui::paint(ui::DIM, &format!(
            "  {} {}/{} ({}){filt}",
            tr("Страница", "Page"), page + 1, pages, view.len()
        )));
        println!("{}", ui::paint(ui::DIM, tr(
            "  номер = выбрать, N/P = страница, текст = поиск, / = все, * = прошлый",
            "  number = pick, N/P = page, text = filter, / = all, * = last used",
        )));
        let def = last_idx.map(|i| i.to_string()).unwrap_or_default();
        if def.is_empty() {
            print!("{}: ", tr("Номер", "Enter number"));
        } else {
            print!("{} [Enter = {def}]: ", tr("Номер", "Enter number"));
        }
        let Some(answer) = ui::read_line_opt() else {
            return Err("input closed".to_string());
        };
        let answer = if answer.is_empty() { def } else { answer };
        if answer.is_empty() {
            continue;
        }
        if let Ok(n) = answer.parse::<usize>() {
            return shown.get(n.wrapping_sub(1)).copied().ok_or_else(|| "Invalid number.".to_string());
        }
        let mut chars = answer.chars();
        let single = match (chars.next(), chars.next()) {
            (Some(c), None) => Some(ui::fold_key(c).to_ascii_lowercase()),
            _ => None,
        };
        match single {
            Some('n') | Some('>') => page = (page + 1).min(pages - 1),
            Some('p') | Some('<') => page = page.saturating_sub(1),
            Some('/') => {
                filter.clear();
                page = 0;
            }
            _ => {
                filter = answer;
                page = 0;
            }
        }
    }
}

fn bypass_names() -> String {
    profiles::all().iter().filter(|p| p.is_bypass()).map(|p| p.name).collect::<Vec<_>>().join(", ")
}

fn read_ports(prompt: &str, default: &str) -> Result<String, String> {
    let v = ui::ask(prompt, default);
    if v.is_empty() {
        return Ok(v);
    }
    capture::normalize_ports(&v).ok_or_else(|| "Invalid port list: use digits, commas and dashes, 1-65535.".to_string())
}

fn select(cfg: &mut Config, a: &StartArgs) -> Result<Plan, String> {
    let profile = choose_profile(cfg, &a.profile, a.bypass, a.headless)?;
    if a.bypass {
        cfg.bypass = profile.name.to_owned();
    } else {
        cfg.profile = profile.name.to_owned();
    }

    if profile.is_dedicated_lean() {
        println!("\n{}: only the QUIC handshake packets to Cloudflare are diverted, capture mode is not used.", profile.name);
        return Ok(Plan { profile, lean: true, gf: GameFilter::low_latency(), mode: cfg.mode });
    }

    // port-based capture: which extra (game) ports go through the engine
    let mode = match a.mode {
        Some(m) => m,
        None if a.headless => cfg.mode,
        None if a.bypass => {
            println!("\n{}", tr("Игровой трафик через движок:", "Game traffic through the engine:"));
            println!("{}", tr("  1. Выкл          - только сайты, YouTube и Discord (рекомендуется)", "  1. Off           - sites, YouTube and Discord only (recommended)"));
            println!("{}", tr("  2. Все порты     - 1024-65535 TCP+UDP (тяжелее; для заблокированных игр)", "  2. All ports     - 1024-65535 TCP+UDP (heavier; for games that are blocked themselves)"));
            println!("{}", tr("  3. Свои порты", "  3. Custom ports"));
            ui::ask(tr("Режим", "Mode"), "1").parse().ok().filter(|m| (1..=3).contains(m)).unwrap_or(1)
        }
        None => {
            println!("\n{}", tr("Режим перехвата (какие порты видит движок):", "Select capture mode (which ports the packet engine intercepts):"));
            println!("{}", tr("  1. Малая задержка   - только порты туннеля WARP (рекомендуется, минимум нагрузки)", "  1. Low latency   - only WARP tunnel ports (recommended, least overhead)"));
            println!("{}", tr("  2. Совместимость    - все порты 1024-65535 TCP+UDP (тяжелее, если режим 1 не работает)", "  2. Compatibility - all ports 1024-65535 TCP+UDP (heavier, use if mode 1 fails)"));
            println!("{}\n", tr("  3. Свои порты", "  3. Custom ports"));
            ui::ask(tr("Режим", "Mode"), &cfg.mode.to_string()).parse().ok().filter(|m| (1..=3).contains(m)).unwrap_or(1)
        }
    };
    cfg.mode = mode;
    let gf = match mode {
        2 => GameFilter::compatibility(),
        3 => {
            println!("\nEnter ports or ranges separated by commas, for example: 3074,27000-27100");
            println!("Leave a field empty to skip that protocol.");
            let udp = match &a.udp {
                Some(v) => capture::normalize_ports(v).ok_or("Invalid --udp port list")?,
                None if a.headless => cfg.udp.clone(),
                None => read_ports("UDP ports", &cfg.udp)?,
            };
            let tcp = match &a.tcp {
                Some(v) => capture::normalize_ports(v).ok_or("Invalid --tcp port list")?,
                None if a.headless => cfg.tcp.clone(),
                None => read_ports("TCP ports", &cfg.tcp)?,
            };
            cfg.udp = udp.clone();
            cfg.tcp = tcp.clone();
            GameFilter::custom(&tcp, &udp)
        }
        _ if a.bypass => GameFilter::disabled(),
        _ => GameFilter::low_latency(),
    };
    Ok(Plan { profile, lean: false, gf, mode })
}

/// Starts the packet engine for `plan`. `quiet` suppresses progress lines (used by `tune`).
pub fn launch(layout: &Layout, plan: &Plan, a: &StartArgs, quiet: bool) -> Result<(), String> {
    let tpl = if plan.lean { plan.profile.lean } else { plan.profile.classic }
        .ok_or_else(|| format!("strategy \"{}\" has no such variant", plan.profile.name))?;
    let (tcp, udp) = plan.gf.effective();
    let args = expand(tpl, &Vars { bin: &layout.bin, lists: &layout.lists, wfraw: WFRAW, gf_tcp: tcp, gf_udp: udp });

    if !quiet {
        println!();
        if plan.lean {
            println!("Starting \"{}\": WARP handshake only (QUIC to Cloudflare)", plan.profile.name);
        } else {
            println!("Starting \"{}\": capture mode {} (extra TCP {tcp} / UDP {udp})", plan.profile.name, plan.gf.mode.as_str());
        }
    }
    if !plan.lean {
        backend::prepare_classic();
    }
    if a.verbose && !quiet {
        println!("engine arguments: {}", args.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(" "));
    }

    backend::start(layout, &args)?;
    if !quiet {
        println!("The packet engine is running.");
    }
    Ok(())
}

/// Daemon check + first-run registration, with the engine already up.
///
/// The WARP-only strategies ("lean": warp-lowburst, warp-esports, ...) divert just the QUIC/UDP
/// handshake. Registering a new WARP identity is plain HTTPS over TCP to api.cloudflareclient.com,
/// which those strategies do not touch, so on a filtered network it fails with "Failed to
/// communicate with the WARP API". In that case the engine is restarted once with the default
/// bypass strategy (TCP + QUIC), the identity is registered, and the lean strategy is started
/// again. Registration is stored by the daemon, so this only happens on the first run.
pub fn prepare_warp(layout: &Layout, plan: &Plan, a: &StartArgs, warp: &Warp) -> Result<Option<String>, String> {
    match warp.prepare() {
        Err(e) if plan.lean && !e.contains("warp-svc") && !warp.is_registered() => {
            println!(
                "\n{}",
                tr(
                    "Регистрация WARP не прошла: стратегия охватывает только QUIC, а регистрация идёт по HTTPS (TCP). Повторяю с обходом TCP…",
                    "WARP registration failed: this strategy only covers QUIC, but registration uses HTTPS (TCP). Retrying with the TCP bypass..."
                )
            );
            backend::stop_all();
            let mut reg = plan.clone();
            reg.profile = profiles::find(DEFAULT_BYPASS).expect("default bypass strategy exists");
            reg.lean = false;
            reg.gf = GameFilter::compatibility();
            let mut result = launch(layout, &reg, a, true).and_then(|_| warp.prepare());
            if result.is_err() {
                // one more attempt after the engine settles
                std::thread::sleep(Duration::from_secs(2));
                result = warp.prepare();
            }
            backend::stop_all();
            launch(layout, plan, a, true)?;
            result.map_err(|e| {
                format!(
                    "{e}\n{}",
                    tr(
                        "Подсказка: зарегистрируйтесь вручную при включённом обходе (`netfreedom start --bypass`, затем `warp-cli registration new`) и запустите игровой режим снова; либо проверьте дату/время и DNS.",
                        "Hint: register manually while the bypass runs (`netfreedom start --bypass`, then `warp-cli registration new`) and start the game mode again; also check the system date/time and DNS."
                    )
                )
            })
        }
        other => other,
    }
}

/// Disconnect WARP and stop the engine. Idempotent, silent on success.
pub fn cleanup_all() {
    if let Some(w) = Warp::locate() {
        w.disconnect();
        w.close_app();
    }
    backend::native_stop();
    backend::stop_all();
    session::set_warp_owned(false);
    crate::dns::cleanup();
}

/// Cleanup for bypass mode: WARP is not touched (the user may be using it for something else).
pub fn cleanup_engine_only() {
    backend::native_stop();
    backend::stop_all();
    crate::dns::cleanup();
}

fn cleanup_verbose(had_warp: bool) {
    sys::arm_cleanup(false);
    println!();
    if let Some(s) = backend::native_stop() {
        println!("Native engine: {} packets seen, {} desynchronised, {} fake packets sent, {} passed.", s.packets, s.desynced, s.fakes_sent, s.passed);
    }
    if had_warp {
        if let Some(w) = Warp::locate() {
            println!("{}", tr("Отключаю Cloudflare WARP…", "Disconnecting Cloudflare WARP..."));
            w.disconnect();
        }
    }
    println!("{}", tr("Останавливаю пакетный движок…", "Stopping the packet engine..."));
    backend::stop_all();
    if had_warp {
        if let Some(w) = Warp::locate() {
            w.close_app();
            let left = w.leftovers();
            if !left.is_empty() {
                ui::warn(&format!("{} {}", tr("Остались фоновые процессы WARP:", "WARP background processes are still running:"), left.join(", ")));
            }
        }
    }
    session::set_warp_owned(false);
    if crate::dns::is_applied() {
        println!("{}", tr("Возвращаю DNS…", "Restoring DNS..."));
        crate::dns::cleanup();
    }
    ui::ok(tr("Всё остановлено.", "Everything has been stopped."));
}

/// Stops the running session (watchdog, engine, WARP). Used by the menu and by headless mode.
pub fn stop_session() {
    let a = session::end();
    let had_warp = a.as_ref().is_some_and(|a| a.mode == Mode::Warp) || session::warp_owned();
    cleanup_verbose(had_warp);
}

/// Connects WARP and waits for `Connected`. Returns (connected, seconds, last status text).
pub fn connect_warp(warp: &Warp, timeout: Duration) -> (bool, f32, String) {
    let t0 = Instant::now();
    session::set_warp_owned(true);
    crate::dns::settle();
    warp.connect();
    let (ok, status) = warp.wait_connected(timeout);
    (ok, t0.elapsed().as_secs_f32(), status)
}

/// Headless (autostart, service): nobody to ask, run until the process is told to stop.
fn hold_headless() {
    sys::set_graceful(true);
    while !sys::interrupted() {
        std::thread::sleep(Duration::from_millis(500));
    }
}

pub fn print_web(results: &[web::WebResult]) {
    for r in results {
        if r.ok {
            ui::ok(&r.line());
        } else {
            ui::warn(&r.line());
        }
    }
}

fn already_running() -> String {
    tr(
        "Пакетный движок уже запущен.\nОстановите его из главного меню (пункт «Остановить») или командой `netfreedom stop`.",
        "The packet engine is already running.\nStop it from the main menu or with `netfreedom stop`.",
    )
    .to_owned()
}

/// The address whose latency is watched: the player's own game server if they set one.
pub fn watch_target(cfg: &Config) -> String {
    if cfg.target.trim().is_empty() { "1.1.1.1".to_owned() } else { cfg.target.trim().to_owned() }
}

/// Applies the remembered (or `--dns`) encrypted-DNS choice. Called AFTER the engine is running, so
/// that the DoH / DoT endpoints are reachable even where they are filtered. A failure never stops
/// the session: DNS is an improvement, not a precondition.
fn apply_dns(layout: &Layout, cfg: &Config, mode: Mode) {
    let (choice, strict, plain) = crate::dns::saved(cfg);
    if choice == crate::dns::Choice::Off {
        return;
    }
    println!("{}", tr("Настраиваю DNS…", "Setting up DNS..."));
    match crate::dns::apply(layout, choice, strict, plain) {
        Ok(a) => {
            crate::dns::print_applied(&a);
            if mode == Mode::Warp {
                println!("{}", tr("  В туннеле WARP имена разрешает сам WARP; этот DNS работает вне туннеля и до подключения.", "  Inside the WARP tunnel WARP resolves names itself; this DNS covers what is outside it and the time before it connects."));
            }
        }
        Err(e) => ui::warn(&format!("DNS: {e}")),
    }
}

/// Remembers `--dns` and `--burst` in the settings (and applies `--burst` at once).
fn remember_dns(cfg: &mut Config, a: &StartArgs) {
    if let Some(b) = &a.burst {
        cfg.burst = if b == "full" { "full".into() } else { String::new() };
        crate::capture::set_full_fakes(b == "full");
    }
    if let Some(v) = &a.dns {
        if let Ok(c) = crate::dns::Choice::parse(v) {
            cfg.dns = c.key().to_owned();
        }
    }
}

/// Longest `--delay` that is accepted.
pub const MAX_DELAY_SECS: u32 = 600;
/// How long a headless start waits for the network before it tries anyway.
const NET_WAIT_SECS: u64 = 120;

/// Does this connect error mean "there is no network (yet)", as opposed to "the network is there,
/// this one address is filtered"? A refused or reset connection and a timeout both prove a route.
pub fn means_no_network(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    matches!(e.kind(), K::NetworkUnreachable | K::HostUnreachable | K::NetworkDown | K::AddrNotAvailable)
}

/// One round: is there a route to the Internet? Three well-known resolvers, so that one filtered
/// address does not look like "no network".
fn network_up_once() -> bool {
    use std::net::{SocketAddr, TcpStream};
    let addrs: [SocketAddr; 3] = [([1, 1, 1, 1], 443).into(), ([8, 8, 8, 8], 443).into(), ([9, 9, 9, 9], 443).into()];
    addrs.iter().any(|a| match TcpStream::connect_timeout(a, Duration::from_millis(1500)) {
        Ok(_) => true,
        Err(e) => !means_no_network(&e),
    })
}

/// Sleeps for `d`, waking up early when the process is asked to stop.
fn sleep_interruptible(d: Duration) {
    let t0 = Instant::now();
    while t0.elapsed() < d && !sys::interrupted() {
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Headless start (autostart, service): the delay first, then wait for the network. A logon task
/// that fires before Wi-Fi is up must not fail and leave the person without a bypass.
/// Returns false when a stop was requested meanwhile.
fn headless_prelude(delay: u32) -> bool {
    sys::set_graceful(true);
    if delay > 0 {
        println!("{} {delay} {}", tr("Автозапуск: жду", "Autostart: waiting"), tr("с перед стартом…", "s before starting..."));
        sleep_interruptible(Duration::from_secs(u64::from(delay)));
    }
    let t0 = Instant::now();
    let mut told = false;
    while !sys::interrupted() && t0.elapsed() < Duration::from_secs(NET_WAIT_SECS) {
        if network_up_once() {
            if told {
                println!("{} {:.0} {}", tr("Сеть появилась через", "The network is up after"), t0.elapsed().as_secs_f32(), tr("с.", "s."));
            }
            return true;
        }
        if !told {
            println!("{}", tr("Жду сеть…", "Waiting for the network..."));
            told = true;
        }
        sleep_interruptible(Duration::from_secs(2));
    }
    !sys::interrupted()
}

/// Starts the session and returns (the menu takes over). Headless: runs until stopped.
pub fn start(layout: &Layout, a: StartArgs) -> Result<(), String> {
    if a.headless && !headless_prelude(a.delay.unwrap_or(0)) {
        return Ok(()); // told to stop while waiting: nothing was started, nothing to undo
    }
    if a.headless {
        sys::set_graceful(false); // while the session starts, a stop request must clean up as usual
    }
    crate::dns::remember(layout);
    if a.bypass {
        return start_bypass(layout, a);
    }
    let warp = Warp::locate().ok_or("Cloudflare WARP is not installed. Run `netfreedom install-warp` first (or use `netfreedom start --bypass` to unblock sites without WARP).")?;
    if backend::engine_running() || session::is_active() {
        return Err(already_running());
    }
    backend::check_engine(layout)?;
    layout.ensure_user_lists().map_err(|e| format!("cannot prepare lists: {e}"))?;

    let mut cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    let mut plan = select(&mut cfg, &a)?;
    remember_dns(&mut cfg, &a);
    let _ = cfg.save(&layout.cfg);
    let target = watch_target(&cfg);

    let mut compat_tried = !plan.lean && plan.mode == 2;

    let connected = loop {
        launch(layout, &plan, &a, false)?;
        sys::arm_cleanup(true);

        // Daemon check and (first run) registration talk to Cloudflare, so they come AFTER the
        // engine: with the WARP endpoints filtered, registering without it fails.
        match prepare_warp(layout, &plan, &a, &warp) {
            Ok(Some(note)) => println!("{note}"),
            Ok(None) => {}
            Err(e) => {
                cleanup_verbose(true);
                return Err(e);
            }
        }

        println!("{}", tr("Выбираю протокол туннеля MASQUE…", "Selecting the MASQUE tunnel protocol..."));
        let (_, out) = warp.set_masque();
        if !out.is_empty() {
            println!("{out}");
        }
        crate::dns::settle();
        warp.launch_app();
        println!("{}", tr("Подключаю Cloudflare WARP…", "Connecting Cloudflare WARP..."));
        session::set_warp_owned(true);
        let (_, out) = warp.connect();
        if !out.is_empty() {
            println!("{out}");
        }

        let t0 = Instant::now();
        let wait = Duration::from_secs(30);
        let up = ui::wait_spin(tr("Жду туннель", "Waiting for the tunnel"), wait, || warp.is_connected().then_some(()));
        if up.is_some() {
            ui::ok(&format!("{} {:.1} {}", tr("WARP подключён за", "WARP connected in"), t0.elapsed().as_secs_f32(), tr("с", "s")));
            break true;
        }
        let reason = crate::warp::status_reason(&warp.status_text());

        println!("\n{} {reason}", tr("WARP не сообщил о подключении.", "WARP did not report Connected."));
        if a.headless {
            // nobody to ask: keep what is running, the watchdog keeps trying to reconnect
            break false;
        }
        if !compat_tried {
            println!("{}", tr("Режим совместимости перехватывает все порты и может помочь в строгих сетях.", "Compatibility mode captures all ports and may help on strict networks."));
            match ui::choice(tr("[R] повторить в режиме совместимости, [C] продолжить, [Q] остановить всё: ", "[R] retry in Compatibility mode, [C] continue anyway, [Q] stop everything: "), "RCQ") {
                'Q' => {
                    cleanup_verbose(true);
                    return Ok(());
                }
                'C' => break false,
                _ => {
                    compat_tried = true;
                    if plan.profile.is_dedicated_lean() {
                        plan.profile = profiles::find(DEFAULT_BYPASS).expect("default bypass strategy exists");
                    }
                    plan.lean = false;
                    plan.gf = GameFilter::compatibility();
                    warp.disconnect();
                    backend::stop_all();
                }
            }
        } else if ui::choice(tr("[C] продолжить, [Q] остановить всё: ", "[C] continue anyway, [Q] stop everything: "), "CQ") == 'Q' {
            cleanup_verbose(true);
            return Ok(());
        } else {
            break false;
        }
    };

    if connected {
        verify_and_report(&warp, &target, &a);
    }
    apply_dns(layout, &cfg, Mode::Warp);

    session::begin(Active { mode: Mode::Warp, plan, layout: layout.clone(), started: Instant::now(), target });
    sys::arm_cleanup(true);

    if a.headless {
        hold_headless();
        stop_session();
        return Ok(());
    }
    println!("\n{}", tr("Готово. Запускайте игру или лаунчер (Steam, Epic, Battle.net, EA, Ubisoft, Riot…).", "Ready. Start your game or launcher (Steam, Epic, Battle.net, EA, Ubisoft, Riot, ...)."));
    println!("{}", tr("Это окно можно свернуть. Остановить всё: пункт «Остановить» в меню или просто закрыть окно.", "You can minimise this window. Stop everything from the menu or simply close the window."));
    Ok(())
}

/// The post-connection test. First PROVE that the traffic goes through the tunnel, then measure.
fn verify_and_report(warp: &Warp, target: &str, a: &StartArgs) {
    println!("\n{}", tr("Проверяю, что трафик действительно идёт через туннель…", "Checking that traffic really goes through the tunnel..."));
    let mut ready = health::wait_tunnel_on(warp, Duration::from_secs(20));
    if let Err(e) = &ready {
        ui::warn(&format!("{e}"));
        println!("{}", tr("Переподключаю WARP один раз…", "Reconnecting WARP once..."));
        warp.disconnect();
        warp.wait_disconnected(Duration::from_secs(6));
        warp.connect();
        ready = health::wait_tunnel_on(warp, Duration::from_secs(25));
    }
    match &ready {
        Ok(t) => ui::ok(&format!("warp={} · {} {} · IP {}", if t.warp == health::WarpFlag::Plus { "plus" } else { "on" }, tr("дата-центр", "data centre"), t.colo, t.ip)),
        Err(e) => {
            ui::warn(&format!("{}: {e}", tr("Туннель НЕ подтверждён", "Tunnel NOT verified")));
            println!("{}", tr("Результаты ниже могут описывать обычное соединение, а не WARP.", "The numbers below may describe your normal connection, not WARP."));
        }
    }
    if a.no_probe || a.headless {
        return;
    }
    println!("\n{}", tr("Тест качества (≈10 с)…", "Quality test (~10 s)..."));
    // the measuring is silent for 10-30 s: show that it lives, with the seconds it has taken
    let t = target.to_owned();
    health::print_report(&ui::spin_task(tr("Тест качества", "Quality test"), move || health::full_check(&t, 25, true)));
    if target == "1.1.1.1" {
        println!("{}", tr("Это задержка до Cloudflare, а не до игрового сервера. Укажите IP сервера в меню (пункт «IP игрового сервера»).", "This is latency to Cloudflare, not to your game server. Set the server IP in the menu."));
    }
}

/// Bypass without WARP: engine only.
fn start_bypass(layout: &Layout, a: StartArgs) -> Result<(), String> {
    if backend::engine_running() || session::is_active() {
        return Err(already_running());
    }
    backend::check_engine(layout)?;
    layout.ensure_user_lists().map_err(|e| format!("cannot prepare lists: {e}"))?;

    let mut cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    let plan = select(&mut cfg, &a)?;
    remember_dns(&mut cfg, &a);
    let _ = cfg.save(&layout.cfg);
    let target = watch_target(&cfg);

    launch(layout, &plan, &a, false)?;
    sys::arm_cleanup(true);
    apply_dns(layout, &cfg, Mode::Bypass);

    if !a.no_probe && !a.headless {
        if web::curl_available() {
            println!("\n{}", tr("Проверяю, что работает (файл на Cloudflare, Discord, YouTube, соцсети)…", "Checking that it works (a Cloudflare-hosted file, Discord, YouTube, social networks)..."));
            let first = web::probe(Duration::from_secs(12));
            print_web(&first);
            let shallow: Vec<&str> = first.iter().filter(|r| r.shallow()).map(|r| r.name.as_str()).collect();
            if !shallow.is_empty() {
                println!(
                    "{} {}",
                    tr("OK* = соединение установилось, но передача данных не проверена (видео, голос Discord, QUIC):", "OK* = the connection opened but real data transfer was not verified (video, Discord voice, QUIC):"),
                    shallow.join(", ")
                );
            }
            if first.iter().any(|r| !r.ok) {
                println!("\n{}", tr("Что-то всё ещё заблокировано. `netfreedom tune --bypass` проверит все стратегии на вашем соединении и выберет лучшую.", "Something is still blocked. `netfreedom tune --bypass` tries every strategy on your connection and picks the best."));
            }
        } else {
            ui::warn("curl was not found, so the result was not checked.");
        }
    }
    session::begin(Active { mode: Mode::Bypass, plan, layout: layout.clone(), started: Instant::now(), target });
    if a.headless {
        hold_headless();
        stop_session();
        return Ok(());
    }
    println!("\n{}", tr("Обход активен. Окно можно свернуть; остановить — пункт «Остановить» в меню или закрыть окно.", "The bypass is active. Minimise this window; stop it from the menu or by closing the window."));
    Ok(())
}

/// `netfreedom stop` - emergency stop: puts back what a session (or a crashed one) changed.
pub fn stop() {
    session::end();
    session::set_warp_owned(false);
    match Warp::locate() {
        Some(w) => {
            let (ok, out) = w.disconnect();
            if ok {
                ui::ok(tr("Cloudflare WARP отключён", "Cloudflare WARP disconnected"));
            } else if !out.is_empty() {
                ui::warn(&out);
            }
            w.close_app();
            let left = w.leftovers();
            if left.is_empty() {
                ui::ok(tr("Фоновые процессы WARP (warp-svc и др.) остановлены", "WARP background processes (warp-svc and others) stopped"));
            } else {
                ui::warn(&format!("{} {}", tr("Остались фоновые процессы WARP:", "WARP background processes are still running:"), left.join(", ")));
            }
        }
        None => ui::skip(tr("Cloudflare WARP не установлен", "Cloudflare WARP is not installed")),
    }
    for (name, r) in backend::stop_all() {
        match r {
            Outcome::Done => ui::ok(&format!("{name}: {}", tr("остановлен / удалён", "stopped / removed"))),
            Outcome::Absent => ui::skip(&format!("{name}: {}", tr("нечего останавливать", "nothing to stop"))),
            Outcome::Failed(e) => ui::warn(&format!("{name}: {e}")),
        }
    }
    if let Ok(l) = Layout::discover() {
        match crate::dns::restore(&l) {
            Ok(true) => ui::ok(tr("DNS системы возвращён как был", "The system's DNS is back as it was")),
            Ok(false) => {}
            Err(e) => ui::warn(&format!("DNS: {e}")),
        }
    }
    println!("{}", tr("Готово: WARP отключён, пакетный движок остановлен.", "Done: WARP disconnected, the packet engine stopped."));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn start_arguments() {
        let a = StartArgs::parse(&s(&["--bypass", "-s", "split", "--headless", "--mode", "2"])).unwrap();
        assert!(a.bypass && a.headless);
        assert_eq!((a.profile.as_deref(), a.mode), (Some("split"), Some(2)));
        // 2.x switches are accepted and ignored
        assert!(StartArgs::parse(&s(&["--lean", "--classic", "-p", "warp"])).is_ok());
        assert!(StartArgs::parse(&s(&["--mode", "9"])).is_err());
        assert!(StartArgs::parse(&s(&["--bogus"])).is_err());
    }

    #[test]
    fn delay_argument_is_validated() {
        assert_eq!(StartArgs::parse(&s(&["--headless", "--delay", "30"])).unwrap().delay, Some(30));
        assert_eq!(StartArgs::parse(&s(&["--delay", "0"])).unwrap().delay, Some(0));
        assert!(StartArgs::parse(&s(&["--delay", "601"])).is_err());
        assert!(StartArgs::parse(&s(&["--delay", "-5"])).is_err());
        assert!(StartArgs::parse(&s(&["--delay", "soon"])).is_err());
        assert!(StartArgs::parse(&s(&["--delay"])).is_err());
    }

    #[test]
    fn only_a_missing_route_means_no_network() {
        use std::io::{Error, ErrorKind as K};
        assert!(means_no_network(&Error::from(K::NetworkUnreachable)));
        assert!(means_no_network(&Error::from(K::HostUnreachable)));
        // refused, reset or timed out: a route exists, the address is just filtered or closed
        for k in [K::ConnectionRefused, K::ConnectionReset, K::TimedOut] {
            assert!(!means_no_network(&Error::from(k)), "{k:?}");
        }
    }

    #[test]
    fn bypass_refuses_warp_only_strategies() {
        let cfg = Config::default();
        let e = choose_profile(&cfg, &Some("warp".into()), true, false).err().unwrap();
        assert!(e.contains("only protects the WARP handshake"), "{e}");
        assert_eq!(choose_profile(&cfg, &Some("split".into()), true, false).unwrap().name, "split");
        assert_eq!(choose_profile(&cfg, &Some("general (ALT5)".into()), false, false).unwrap().name, "seqfake", "old names keep working");
    }
}
