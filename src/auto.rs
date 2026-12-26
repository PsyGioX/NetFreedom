//! Auto mode (`netfreedom auto`, menu item A): picks the kind of connection and a strategy by itself.
//!
//! 1. Nothing is started yet: the sites are tried directly. If they all open, nothing is needed.
//! 2. Otherwise a SHORT list of strategies is tried, the one that worked last time first, then the
//!    ones that are most often the answer (`tune::QUICK_BYPASS`), at most `MAX_TRIES`. The search
//!    stops at the first strategy that opens everything a strategy can open.
//! 3. A working strategy is started (bypass without WARP) and remembered for the next time.
//!    When no strategy helps, or some sites are blocked by IP address (a strategy cannot change
//!    that), WARP is used when it is installed.
//!
//! What is judged: real downloads from a handful of sites (`web::TARGETS`). Game traffic (UDP) is
//! not measured here; for that use `tune`.

use std::time::Duration;

use crate::backend;
use crate::config::Config;
use crate::paths::Layout;
use crate::profiles;
use crate::run::{self, StartArgs};
use crate::session;
use crate::sys;
use crate::tune::{self, Scenario, TuneArgs};
use crate::ui;
use crate::warp::Warp;
use crate::web::{self, WebResult};

/// Strategies tried at most (the saved one included).
pub const MAX_TRIES: usize = 6;
/// Seconds one site may take while a strategy is judged (the sites are requested at once).
const PROBE_SECS: u64 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Everything opens as it is.
    Direct,
    /// Start this strategy without WARP.
    Bypass(String),
    /// Use WARP.
    Warp,
    /// Nothing helps and WARP is not installed.
    Stuck,
}

/// The strategies to try, in order: the saved one, the country's own first choices, then the usual
/// winners; known names only, no duplicates, at most `max` (see `country::bypass_order`).
pub fn candidates(saved: &str, max: usize) -> Vec<&'static str> {
    crate::country::bypass_order(crate::country::find(crate::country::DEFAULT).expect("default country"), saved, max)
}

fn candidates_for(cfg: &Config, max: usize) -> Vec<&'static str> {
    crate::country::bypass_order(crate::country::current(&cfg.country), &cfg.bypass, max)
}

fn opened(r: &[WebResult]) -> usize {
    r.iter().filter(|w| w.ok).count()
}

/// Sites that did not open directly and did not open under any measured strategy either, and whose
/// failure happened before any TLS (the address does not answer): an IP block or poisoned DNS.
pub fn ip_blocked(base: &[WebResult], tried: &[Vec<WebResult>]) -> Vec<String> {
    base.iter()
        .enumerate()
        .filter(|(i, b)| web::connect_blocked(b) && !tried.is_empty() && tried.iter().all(|t| t.get(*i).is_some_and(web::connect_blocked)))
        .map(|(_, b)| b.name.clone())
        .collect()
}

/// Pure choice of the connection type from what was measured.
/// `best` is the best strategy (name and its results), `tried` all measured results.
pub fn decide(base: &[WebResult], best: Option<(&str, &[WebResult])>, tried: &[Vec<WebResult>], warp_installed: bool) -> Decision {
    let base_ok = opened(base);
    if base_ok == base.len() {
        return Decision::Direct;
    }
    let Some((name, res)) = best.filter(|(_, r)| opened(r) > base_ok) else {
        return if warp_installed { Decision::Warp } else { Decision::Stuck };
    };
    // a strategy cannot open what is blocked by address: a tunnel can
    let left_blocked = res.iter().zip(base).any(|(r, b)| !r.ok && !b.ok && web::connect_blocked(r));
    if left_blocked && warp_installed && !ip_blocked(base, tried).is_empty() {
        return Decision::Warp;
    }
    Decision::Bypass(name.to_owned())
}

fn probe_args() -> TuneArgs {
    TuneArgs { bypass: true, timeout_s: PROBE_SECS, ..Default::default() }
}

/// What the user wants the connection to be; auto only finds the best strategy for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bypass,
    Warp,
}

impl Kind {
    /// `--bypass` / `--warp` from the command line.
    pub fn parse(args: &[String]) -> Result<Option<Kind>, String> {
        let mut k = None;
        for a in args {
            let n = match a.as_str() {
                "--bypass" => Kind::Bypass,
                "--warp" => Kind::Warp,
                other => return Err(format!("unknown option: {other}")),
            };
            if k.is_some_and(|o| o != n) {
                return Err("--bypass and --warp exclude each other".into());
            }
            k = Some(n);
        }
        Ok(k)
    }

    pub fn ask() -> Kind {
        ui::say(&format!("  [B] {}", ui::tr("обход БЕЗ WARP: сайты, YouTube, Discord", "bypass WITHOUT WARP: sites, YouTube, Discord")));
        ui::say(&format!("  [W] {}", ui::tr("через WARP: Telegram, Instagram, WhatsApp, игры", "via WARP: Telegram, Instagram, WhatsApp, games")));
        if ui::choice(ui::tr("Авто: [B] без WARP или [W] с WARP? ", "Auto: [B] without WARP or [W] with WARP? "), "BW") == 'W' { Kind::Warp } else { Kind::Bypass }
    }
}

/// Strategies tried to get WARP connected (the saved one first), at most this many before plain WARP.
const WARP_TRIES: usize = 4;
const WARP_CONNECT_SECS: u64 = 12;

/// Names of the strategies worth trying with WARP: the saved one, then the usual order of `tune`.
pub fn warp_candidates(saved: &str, max: usize) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    if let Some(p) = profiles::find(saved).filter(|p| !p.is_bypass()) {
        v.push(p.name);
    }
    for sc in tune::scenarios(&TuneArgs::default()) {
        if let Some(p) = sc.profile {
            if !p.is_bypass() && !v.contains(&p.name) {
                v.push(p.name);
            }
        }
    }
    v.truncate(max);
    v
}

pub fn run(layout: &Layout, kind: Option<Kind>) -> Result<(), String> {
    let kind = kind.unwrap_or_else(Kind::ask);
    match kind {
        Kind::Bypass => bypass_flow(layout),
        Kind::Warp => warp_flow(layout),
    }
}

/// WARP: the first strategy under which WARP connects and the traffic really goes through the
/// tunnel wins (where the provider cuts the handshake, plain WARP never connects). Plain WARP is
/// the last attempt. Then the session is started with that strategy and it is remembered.
fn warp_flow(layout: &Layout) -> Result<(), String> {
    let warp = Warp::locate().ok_or("Cloudflare WARP is not installed. Install it (menu item 8) and run auto again.")?;
    if backend::engine_running() || session::is_active() {
        return Err("Something is already running: stop it first (`netfreedom stop`).".into());
    }
    backend::check_engine(layout)?;
    layout.ensure_user_lists().map_err(|e| format!("cannot prepare lists: {e}"))?;
    let cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
    ui::say(ui::tr("Авто (WARP): ищу стратегию, при которой WARP подключается…", "Auto (WARP): looking for a strategy under which WARP connects..."));

    sys::arm_cleanup(true);
    sys::set_graceful(true);
    let _ = warp.set_masque();
    let mut winner: Option<Option<&'static str>> = None; // Some(None) = plain WARP
    let mut prepared = false;
    let mut last = String::new();
    let cands: Vec<Option<&'static str>> = warp_candidates(&cfg.profile, WARP_TRIES).into_iter().map(Some).chain(std::iter::once(None)).collect();
    for cand in cands {
        if sys::interrupted() {
            break;
        }
        tune::teardown(Some(&warp));
        match cand {
            Some(name) => {
                let Some(p) = profiles::find(name) else { continue };
                let sc = Scenario { label: name.into(), profile: Some(p), mode: 1, penalty: 0.0, bypass_goal: false };
                let Some(plan) = sc.plan() else { continue };
                if let Err(e) = run::launch(layout, &plan, &StartArgs::default(), true) {
                    ui::say(&format!("  {:<18} {}", name, e.lines().next().unwrap_or("engine failed")));
                    continue;
                }
            }
            None => ui::say(&format!("  {}", ui::tr("без обхода (последняя попытка)", "plain WARP (last attempt)"))),
        }
        if !prepared {
            match warp.prepare() {
                Ok(note) => {
                    prepared = true;
                    if let Some(n) = note {
                        ui::say(&n);
                    }
                }
                Err(e) => {
                    last = e;
                    continue;
                }
            }
        }
        let (ok, secs, st) = run::connect_warp(&warp, Duration::from_secs(WARP_CONNECT_SECS));
        last = st;
        let through = ok && crate::health::wait_tunnel_on(&warp, Duration::from_secs(8)).is_ok();
        ui::say(&format!("  {:<18} {}", cand.unwrap_or("plain WARP"), if through { format!("{} {:.1} s", ui::tr("подключено за", "connected in"), secs) } else { ui::tr("не подключилось", "did not connect").to_owned() }));
        if through {
            winner = Some(cand);
            break;
        }
    }
    tune::teardown(Some(&warp));
    sys::arm_cleanup(false);
    sys::set_graceful(false);
    run::cleanup_all();
    let Some(w) = winner else {
        return Err(format!("WARP does not connect under any strategy ({}). Check the WARP installation (menu item 8) and the internet connection.", last.lines().next().unwrap_or("no status").trim()));
    };
    let args = match w {
        Some(name) => {
            ui::ok(&format!("{} {}", ui::tr("Выбран режим с WARP, стратегия:", "Chosen: WARP, strategy:"), name));
            let mut c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
            c.profile = name.to_owned();
            c.mode = 1;
            let _ = c.save(&layout.cfg);
            StartArgs { profile: Some(name.to_owned()), mode: Some(1), ..Default::default() }
        }
        None => {
            ui::ok(ui::tr("Выбран режим с WARP без обхода: сеть не режет рукопожатие.", "Chosen: WARP without a bypass: the network does not cut the handshake."));
            StartArgs::default()
        }
    };
    run::start(layout, args)
}

fn bypass_flow(layout: &Layout) -> Result<(), String> {
    if !web::curl_available() {
        return Err("curl was not found: auto mode downloads real files with it (it ships with Windows 10+ and Linux).".into());
    }
    if backend::engine_running() || session::is_active() {
        return Err("Something is already running: stop it first (`netfreedom stop`).".into());
    }
    backend::check_engine(layout)?;
    layout.ensure_user_lists().map_err(|e| format!("cannot prepare lists: {e}"))?;
    let warp = Warp::locate();
    let cfg = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);

    {
        let k = crate::country::current(&cfg.country);
        ui::say(&format!("{}: {} ({})", ui::tr("Страна", "Country"), k.name(), ui::tr("меняется пунктом C меню", "change it with menu item C")));
    }
    ui::say(&ui::tr("Авто: проверяю сайты без обхода…", "Auto: checking the sites without any bypass...").to_owned());
    let base = web::probe(Duration::from_secs(PROBE_SECS));
    let base_ok = opened(&base);
    ui::say(&format!("  {} {}/{}", ui::tr("открывается напрямую:", "open directly:"), base_ok, base.len()));
    if base_ok == base.len() {
        ui::ok(ui::tr("Всё открывается и так. Обход не нужен.", "Everything opens as it is. No bypass needed."));
        return Ok(());
    }

    sys::arm_cleanup(true);
    sys::set_graceful(true);
    let args = probe_args();
    let list = candidates_for(&cfg, MAX_TRIES);
    let mut tried: Vec<Vec<WebResult>> = Vec::new();
    let mut best: Option<(&'static str, Vec<WebResult>)> = None;
    for name in list {
        if sys::interrupted() {
            break;
        }
        let Some(p) = profiles::find(name) else { continue };
        let sc = Scenario { label: name.into(), profile: Some(p), mode: 1, penalty: 0.0, bypass_goal: true };
        let r = tune::evaluate_safe(layout, None, &sc, &args, 0);
        let n = opened(&r.web);
        ui::say(&format!("  {:<14} {}/{}", name, n, r.web.len()));
        if r.web.is_empty() {
            continue; // the engine did not start or died: no result to learn from
        }
        let better = best.as_ref().map_or(true, |(_, b)| n > opened(b));
        tried.push(r.web.clone());
        if better {
            best = Some((name, r.web));
        }
        // stop at the first strategy that opens everything a strategy can open
        if let Some((_, b)) = &best {
            let blocked = ip_blocked(&base, &tried);
            let all_fixable_open = b.iter().zip(&base).all(|(r, bs)| r.ok || (blocked.contains(&bs.name)));
            if all_fixable_open && opened(b) > base_ok {
                break;
            }
        }
    }
    sys::arm_cleanup(false);
    sys::set_graceful(false);
    run::cleanup_engine_only();

    let decision = decide(&base, best.as_ref().map(|(n, r)| (*n, r.as_slice())), &tried, warp.is_some());
    match decision {
        Decision::Direct => Ok(()),
        Decision::Bypass(name) => {
            ui::ok(&format!("{} {}", ui::tr("Выбран обход без WARP, стратегия:", "Chosen: bypass without WARP, strategy:"), name));
            let blocked = ip_blocked(&base, &tried);
            if !blocked.is_empty() {
                ui::warn(&format!("{} {}", ui::tr("Закрыто по IP-адресу, стратегия не поможет (нужен WARP):", "Blocked by IP address, a strategy cannot help (needs WARP):"), blocked.join(", ")));
            }
            let mut c = Config::load_with_legacy(&layout.cfg, &layout.cfg_legacy);
            c.bypass = name.clone();
            let _ = c.save(&layout.cfg);
            run::start(layout, StartArgs { bypass: true, profile: Some(name), mode: Some(1), ..Default::default() })
        }
        Decision::Warp => {
            ui::warn(ui::tr("Обход без WARP не открыл всё нужное (часть закрыта по IP-адресу или стратегии не помогли).", "A bypass without WARP did not open everything (some is blocked by IP address, or no strategy helped)."));
            if ui::yes_no(ui::tr("Подобрать режим с WARP?", "Look for a WARP setup instead?")) {
                warp_flow(layout)
            } else {
                Ok(())
            }
        }
        Decision::Stuck => Err("No strategy opened more than no bypass at all, and Cloudflare WARP is not installed. Install it (menu item 8) and run auto again.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(name: &str, ok: bool, note: &str) -> WebResult {
        WebResult { name: name.into(), ok, code: 0, bytes: 0, secs: 0.0, note: note.into() }
    }
    fn set(v: &[(&str, bool, &str)]) -> Vec<WebResult> {
        v.iter().map(|(n, o, note)| w(n, *o, note)).collect()
    }

    #[test]
    fn candidates_start_with_the_saved_one_and_are_unique() {
        let c = candidates("alt13", MAX_TRIES);
        assert_eq!(c[0], "alt13");
        assert_eq!(c.len(), MAX_TRIES);
        let mut s = c.clone();
        s.sort();
        s.dedup();
        assert_eq!(s.len(), c.len());
        assert!(candidates("", 3).len() == 3);
        assert_eq!(candidates("no-such-strategy", 2).len(), 2, "an unknown saved name is ignored");
    }

    #[test]
    fn kind_is_read_from_the_command_line() {
        let a = |v: &[&str]| Kind::parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]).unwrap(), None);
        assert_eq!(a(&["--bypass"]).unwrap(), Some(Kind::Bypass));
        assert_eq!(a(&["--warp"]).unwrap(), Some(Kind::Warp));
        assert!(a(&["--warp", "--bypass"]).is_err());
        assert!(a(&["--x"]).is_err());
    }

    #[test]
    fn warp_candidates_are_warp_strategies_only() {
        let c = warp_candidates("", WARP_TRIES);
        assert!(!c.is_empty() && c.len() <= WARP_TRIES);
        assert!(c.iter().all(|n| !profiles::find(n).unwrap().is_bypass()));
        let s = warp_candidates(c[c.len() - 1], WARP_TRIES);
        assert_eq!(s[0], c[c.len() - 1], "the saved one goes first");
        assert!(warp_candidates("hostfake", 2).iter().all(|n| *n != "hostfake"), "a bypass strategy is not a WARP one");
    }

    #[test]
    fn everything_open_needs_nothing() {
        let base = set(&[("a", true, ""), ("b", true, "")]);
        assert_eq!(decide(&base, None, &[], true), Decision::Direct);
    }

    #[test]
    fn a_strategy_that_opens_more_wins() {
        let base = set(&[("a", true, ""), ("b", false, "reset")]);
        let r = set(&[("a", true, ""), ("b", true, "")]);
        assert_eq!(decide(&base, Some(("hostfake", &r)), &[r.clone()], true), Decision::Bypass("hostfake".into()));
    }

    #[test]
    fn no_help_means_warp_or_stuck() {
        let base = set(&[("a", true, ""), ("b", false, "reset")]);
        let same = base.clone();
        assert_eq!(decide(&base, Some(("x", &same)), &[same.clone()], true), Decision::Warp);
        assert_eq!(decide(&base, None, &[], true), Decision::Warp);
        assert_eq!(decide(&base, None, &[], false), Decision::Stuck);
    }

    #[test]
    fn an_ip_block_that_remains_sends_the_user_to_warp() {
        let dead = "connect timed out";
        let base = set(&[("a", false, "reset"), ("b", false, dead)]);
        let r = set(&[("a", true, ""), ("b", false, dead)]);
        let r2 = set(&[("a", false, "reset"), ("b", false, dead)]);
        let tried = vec![r.clone(), r2];
        assert_eq!(ip_blocked(&base, &tried), vec!["b".to_string()]);
        assert_eq!(decide(&base, Some(("x", &r)), &tried, true), Decision::Warp);
        assert_eq!(decide(&base, Some(("x", &r)), &tried, false), Decision::Bypass("x".into()), "without WARP the strategy is still the best there is");
    }

    #[test]
    fn one_unlucky_timeout_is_not_an_ip_block() {
        let base = set(&[("a", false, "connect timed out")]);
        let r = set(&[("a", true, "")]);
        assert!(ip_blocked(&base, &[r]).is_empty());
        assert!(ip_blocked(&base, &[]).is_empty(), "nothing tried yet: nothing is known");
    }
}
