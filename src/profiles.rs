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

//! Static strategy table. The data is produced by `tools/gen_strategies.py` from a handful of
//! small blocks and lives in read-only memory: nothing is parsed or allocated at start-up.

pub use crate::profiles_data::{PROFILES, WFRAW};

/// One selectable strategy.
#[derive(Clone, Copy)]
pub struct Profile {
    pub name: &'static str,
    /// One line for `netfreedom list` and the menus.
    pub desc: &'static str,
    /// Port-based capture arguments (bypass strategies). `None` for the WARP-only strategies.
    pub classic: Option<&'static [&'static str]>,
    /// WARP strategies: only the QUIC/UDP handshake to Cloudflare is diverted.
    pub lean: Option<&'static [&'static str]>,
}

impl Profile {
    /// WARP-only strategy: no port capture variant exists.
    pub fn is_dedicated_lean(&self) -> bool {
        self.classic.is_none()
    }

    /// Strategy that works without WARP (web, YouTube, Discord, games).
    pub fn is_bypass(&self) -> bool {
        self.classic.is_some()
    }
}

/// Name of the recommended default strategy for the WARP mode (games and all sites).
pub const DEFAULT_PROFILE: &str = "warp";
/// Name of the recommended first try for bypassing blocks without WARP.
pub const DEFAULT_BYPASS: &str = "hostfake";

/// Old names (from the BAT/Rust 2.x launchers and their config files) -> current strategies.
/// "general (ALT2)" is now simply `alt2`; the few that were merged map to their equivalent.
fn legacy(name: &str) -> Option<&'static str> {
    let l = name.to_ascii_lowercase();
    let inner = l.strip_prefix("general (").and_then(|r| r.strip_suffix(')')).map(|r| r.replace(' ', "-"));
    Some(match inner.as_deref() {
        None if l == "general" => "general",
        Some("warp-lean") => "warp",
        Some("alt6") => "split",
        Some("alt7") => "sni-split",
        Some("alt5") | Some("fake-tls-auto-alt2") => "seqfake",
        Some("fake-tls-auto-alt3") | Some("fake-tls-auto-alt3-") => "balanced",
        Some("fake-tls-auto") => "disorder",
        Some("simple-fake") => "simple-fake",
        Some("fake-tls-auto-alt") => "fta-alt",
        Some(r) => return PROFILES.iter().find(|p| p.name == r).map(|p| p.name),
        None => return None,
    })
}

/// Case-insensitive lookup; a trailing `.bat` and the old 2.x names are understood.
pub fn find(name: &str) -> Option<&'static Profile> {
    let n = name.trim();
    let n = if n.len() >= 4 && n.is_char_boundary(n.len() - 4) && n[n.len() - 4..].eq_ignore_ascii_case(".bat") {
        &n[..n.len() - 4]
    } else {
        n
    };
    all().iter()
        .find(|p| p.name.eq_ignore_ascii_case(n))
        .or_else(|| legacy(n).and_then(|l| PROFILES.iter().find(|p| p.name == l)))
}

// ------------------------------------------------------------------------ user strategies

/// File with the user's own bypass strategies, in `utils/` next to the settings.
pub const USER_FILE: &str = "strategies-user.txt";
const USER_MAX: usize = 64;

/// Every strategy: the built-in table, then the ones from `utils/strategies-user.txt`.
///
/// Operators change their filters every few weeks, and a working recipe usually appears in a forum
/// post long before a release does. The file lets anyone try it at once, without a rebuild:
///
/// ```text
/// # name | description | nfqws arguments (the same ones the built-in table uses)
/// my-hf | hostfake with ok.ru | --nf-capture-tcp=443 --nf-filter-tcp=443 --nf-hostlist={LISTS}list-general.txt --nf-desync=hostfakesplit --nf-desync-hostfakesplit-mod=host=ok.ru --nf-desync-fooling=ts
/// ```
///
/// A user strategy is a bypass strategy (no WARP). Its name must be new. A bad line is skipped and
/// reported on stderr once; the file is read once per run. The built-in engine still refuses what
/// it cannot do (with the reason), `nfqws` on Linux judges the arguments itself.
pub fn all() -> &'static [Profile] {
    use std::sync::OnceLock;
    static ALL: OnceLock<Vec<Profile>> = OnceLock::new();
    ALL.get_or_init(|| {
        // only the non-test build adds the user's strategies, so `cargo fix` must not drop the `mut`
        #[cfg_attr(test, allow(unused_mut))]
        let mut v: Vec<Profile> = PROFILES.to_vec();
        #[cfg(not(test))]
        if let Ok(l) = crate::paths::Layout::discover() {
            if let Ok(text) = std::fs::read_to_string(l.utils.join(USER_FILE)) {
                let (rows, errors) = parse_user(&text, &|n| v.iter().any(|p| p.name.eq_ignore_ascii_case(n)));
                for e in errors {
                    eprintln!("{USER_FILE}: {e}");
                }
                for (name, desc, args) in rows {
                    // a few strings that live until the process ends: the table is `'static`
                    let name: &'static str = Box::leak(name.into_boxed_str());
                    let desc: &'static str = Box::leak(desc.into_boxed_str());
                    let args: Vec<&'static str> = args.into_iter().map(|a| &*Box::leak(a.into_boxed_str())).collect();
                    v.push(Profile { name, desc, classic: Some(Box::leak(args.into_boxed_slice())), lean: None });
                }
            }
        }
        v
    })
}

/// Parses the user file: `(rows, errors)`. `taken(name)` says whether a name is already in use.
pub fn parse_user(text: &str, taken: &dyn Fn(&str) -> bool) -> (Vec<(String, String, Vec<String>)>, Vec<String>) {
    let (mut rows, mut errors): (Vec<(String, String, Vec<String>)>, Vec<String>) = (Vec::new(), Vec::new());
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |m: &str| format!("line {}: {m}", i + 1);
        if rows.len() >= USER_MAX {
            errors.push(at(&format!("more than {USER_MAX} strategies, the rest is ignored")));
            break;
        }
        let parts: Vec<&str> = line.splitn(3, '|').map(str::trim).collect();
        let [name, desc, args] = parts[..] else {
            errors.push(at("expected `name | description | arguments`"));
            continue;
        };
        let name_ok = !name.is_empty() && name.len() <= 32 && name.starts_with(|c: char| c.is_ascii_alphanumeric()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !name_ok {
            errors.push(at("the name is 1-32 letters, digits, `-` or `_`"));
            continue;
        }
        if taken(name) || rows.iter().any(|(n, _, _): &(String, String, Vec<String>)| n.eq_ignore_ascii_case(name)) {
            errors.push(at(&format!("the name `{name}` is already taken")));
            continue;
        }
        let args: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
        let shape_ok = !args.is_empty()
            && args.len() <= 200
            && args.iter().all(|a| a.starts_with("--") && a.len() <= 300 && a.chars().all(|c| c.is_ascii_graphic()));
        if !shape_ok {
            errors.push(at("arguments must be `--option` or `--option=value`, ASCII, without spaces inside a value"));
            continue;
        }
        // anything else would go verbatim to nfqws, which runs as root and has options that write
        // files (--pidfile, --debug=@file, --hostlist-auto)
        if let Some(bad) = args.iter().find(|a| !a.starts_with("--nf-") || a.starts_with("--nf-hostlist-auto")) {
            errors.push(at(&format!("`{bad}` is not allowed: only --nf-... options that do not write files")));
            continue;
        }
        if !args.iter().any(|a| a.starts_with("--nf-filter-tcp=") || a.starts_with("--nf-filter-udp=")) {
            errors.push(at("no --nf-filter-tcp / --nf-filter-udp: the strategy would select nothing"));
            continue;
        }
        let desc = if desc.is_empty() { "user strategy".to_owned() } else { desc.chars().take(120).collect() };
        rows.push((name.to_owned(), format!("{desc} (yours)"), args));
    }
    (rows, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn table_is_complete() {
        assert_eq!(PROFILES.len(), 9 + 60);
        assert!(find(DEFAULT_PROFILE).unwrap().is_dedicated_lean());
        assert!(find(DEFAULT_BYPASS).unwrap().is_bypass());
        assert!(find("BALANCED").is_some());
        assert!(find("nope").is_none());
    }

    /// The game scenarios exist to shrink the burst sent while a connection is set up; the byte
    /// counts live in `latency.rs` (computed from the arguments); here only the shape is pinned.
    #[test]
    fn game_scenarios_fake_the_first_packet_only() {
        for n in ["warp", "warp-esports", "warp-esports-ttl", "warp-lowburst", "warp-min"] {
            let p = find(n).unwrap();
            assert!(p.is_dedicated_lean(), "{n} is a WARP strategy");
            assert!(p.lean.unwrap().contains(&"--nf-desync-cutoff=n2"), "{n}: fakes on the first packet only");
        }
        assert!(find("warp-esports-ttl").unwrap().lean.unwrap().contains(&"--nf-desync-ttl=5"));
        assert!(find("warp-lowburst").unwrap().lean.unwrap().contains(&"--nf-desync-fake-unknown-udp={BIN}stun.bin"));
    }

    #[test]
    fn the_user_file_is_parsed_strictly() {
        let taken = |n: &str| PROFILES.iter().any(|p| p.name == n);
        let text = "# comment\n\nmy-hf | hostfake ok.ru | --nf-capture-tcp=443 --nf-filter-tcp=443 --nf-desync=hostfakesplit --nf-desync-hostfakesplit-mod=host=ok.ru\n\
                    hostfake | taken | --nf-filter-tcp=443 --nf-desync=fake\n\
                    bad name | x | --nf-filter-tcp=443\n\
                    no-args | x |\n\
                    no-filter | x | --nf-desync=fake\n\
                    shell | x | --nf-filter-tcp=443 ; rm -rf /\n\
                    two-fields | only\n\
                    my-hf | again | --nf-filter-tcp=443\n";
        let (rows, errors) = parse_user(text, &taken);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "my-hf");
        assert!(rows[0].1.ends_with("(yours)"));
        assert_eq!(rows[0].2.len(), 4);
        assert_eq!(errors.len(), 7, "{errors:?}");
        assert!(errors[0].starts_with("line 4"), "{errors:?}");
    }

    #[test]
    fn old_names_still_resolve() {
        assert_eq!(find("general (WARP LEAN)").unwrap().name, "warp");
        assert_eq!(find("general (ALT5).bat").unwrap().name, "seqfake");
        assert!(find("general (ALT13)").is_some());
    }

    #[test]
    fn every_strategy_is_unique_and_described() {
        let mut seen = HashSet::new();
        for p in PROFILES {
            assert!(seen.insert(p.name), "duplicate name {}", p.name);
            assert!(!p.desc.is_empty());
            assert!(p.lean.is_some() ^ p.classic.is_some(), "{}: exactly one variant expected", p.name);
        }
        // no two strategies may expand to the same arguments: that was the old table's main waste
        let mut args = HashSet::new();
        for p in PROFILES {
            let a = p.lean.or(p.classic).unwrap();
            assert!(args.insert(a.to_vec()), "{} duplicates another strategy", p.name);
        }
    }

    fn segments<'a>(a: &'a [&'static str]) -> Vec<&'a [&'static str]> {
        let mut segs = Vec::new();
        let mut start = 0;
        for (i, x) in a.iter().enumerate() {
            if *x == "--nf-new" {
                segs.push(&a[start..i]);
                start = i + 1;
            }
        }
        segs.push(&a[start..]);
        segs
    }

    #[test]
    fn no_past_sequence_fooling() {
        // youtubeUnblock#356: TSPU drops connections that carry fakes with a sequence in the past,
        // and `badseq` WITHOUT an explicit increment means exactly that (default -10000)
        for p in PROFILES {
            let a: Vec<&str> = p.lean.into_iter().chain(p.classic).flatten().copied().collect();
            let badseq = a.iter().any(|x| x.starts_with("--nf-desync-fooling=") && x.contains("badseq"));
            if badseq {
                let inc = a.iter().find_map(|x| x.strip_prefix("--nf-desync-badseq-increment=")).unwrap_or_else(|| panic!("{}: badseq without an increment", p.name));
                assert!(inc.parse::<i64>().unwrap() > 0, "{}: badseq must point to the future", p.name);
            }
        }
    }

    #[test]
    fn tls_tricks_never_touch_port_80() {
        // plain HTTP to CDN ranges carries the OCSP/CRL revocation checks; splitting them with a
        // TLS-shaped trick made "working" HTTPS fail in a real tune report
        for p in PROFILES.iter().filter(|p| p.is_bypass()) {
            for s in segments(p.classic.unwrap()) {
                let desync = s.iter().find(|x| x.starts_with("--nf-desync=")).copied().unwrap_or("");
                let tls_trick = ["multisplit", "multidisorder", "fakedsplit", "fakeddisorder", "hostfakesplit", "syndata"].iter().any(|m| desync.contains(m));
                let tcp = s.iter().find_map(|x| x.strip_prefix("--nf-filter-tcp="));
                if let (true, Some(ports)) = (tls_trick, tcp) {
                    if s.contains(&"--nf-filter-l7=http") {
                        continue; // the dedicated HTTP rule
                    }
                    assert!(!ports.split(',').any(|p| p == "80"), "{}: {desync} on port 80", p.name);
                }
            }
        }
    }

    #[test]
    fn instagram_and_x_are_covered_by_every_bypass_strategy() {
        for p in PROFILES.iter().filter(|p| p.is_bypass()) {
            let a = p.classic.unwrap();
            let with_social = segments(a).iter().filter(|s| s.contains(&"--nf-hostlist={LISTS}list-social.txt")).count();
            assert!(with_social >= 3, "{}: list-social.txt must be in the QUIC, TLS and HTTP list segments, found {with_social}", p.name);
        }
    }

    #[test]
    fn developer_hosting_is_covered_by_every_bypass_strategy() {
        for p in PROFILES.iter().filter(|p| p.is_bypass()) {
            let n = segments(p.classic.unwrap()).iter().filter(|s| s.contains(&"--nf-hostlist={LISTS}list-dev.txt")).count();
            assert!(n >= 3, "{}: list-dev.txt must be in the QUIC, TLS and HTTP list segments, found {n}", p.name);
        }
    }

    #[test]
    fn youtube_quic_and_googlevideo_are_covered() {
        for p in PROFILES.iter().filter(|p| p.is_bypass()) {
            let segs = segments(p.classic.unwrap());
            assert!(
                segs.iter().any(|s| s.contains(&"--nf-filter-udp=443") && s.contains(&"--nf-hostlist={LISTS}list-google.txt")),
                "{}: no QUIC rule for YouTube",
                p.name
            );
            // the first matching rule wins, so the specific googlevideo rule must precede the generic Google one
            let generic = segs.iter().position(|s| s.contains(&"--nf-filter-tcp=443") && s.contains(&"--nf-hostlist={LISTS}list-google.txt")).unwrap();
            if let Some(gv) = segs.iter().position(|s| s.contains(&"--nf-hostlist-domains=googlevideo.com")) {
                assert!(gv < generic, "{}: the googlevideo rule must come before the generic Google rule", p.name);
            }
        }
        // the proven originals stay verbatim and the fake-free techniques stay free of fakes
        for name in ["general", "alt2", "alt11", "alt13", "split", "sni-split", "hostfake-g"] {
            let segs = segments(find(name).unwrap().classic.unwrap());
            assert!(!segs.iter().any(|s| s.contains(&"--nf-hostlist-domains=googlevideo.com")), "{name}");
        }
        let balanced = segments(find("balanced").unwrap().classic.unwrap());
        assert!(balanced.iter().any(|s| s.contains(&"--nf-hostlist-domains=googlevideo.com")));
    }

    #[test]
    fn youtube_video_variants_cut_the_hello_without_fakes() {
        // December 2026 field reports ("YouTube WS" profiles): the googlevideo rule is a choice, and the two
        // variants differ only in the cut points; neither sends a fake packet for googlevideo
        let cuts = |name: &str| -> String {
            let segs = segments(find(name).unwrap().classic.unwrap());
            let gv = segs.iter().find(|s| s.contains(&"--nf-hostlist-domains=googlevideo.com")).expect(name);
            assert!(gv.contains(&"--nf-desync=multidisorder"), "{name}: out-of-order pieces only");
            gv.iter().find(|x| x.starts_with("--nf-desync-split-pos=")).unwrap().to_string()
        };
        assert_eq!(cuts("yt-disorder"), "--nf-desync-split-pos=1,midsld-1");
        assert_eq!(cuts("yt-disorder2"), "--nf-desync-split-pos=2,sniext+1,midsld");
        // the rest of the strategy is the measured winner, so only YouTube video differs
        let a: Vec<_> = segments(find("hostfake").unwrap().classic.unwrap()).into_iter().filter(|s| !s.contains(&"--nf-hostlist-domains=googlevideo.com")).collect();
        let b: Vec<_> = segments(find("yt-disorder").unwrap().classic.unwrap()).into_iter().filter(|s| !s.contains(&"--nf-hostlist-domains=googlevideo.com")).collect();
        assert_eq!(a, b);
    }

    #[test]
    fn game_segments_never_rewrite_real_data() {
        for p in PROFILES.iter().filter(|p| p.is_bypass()) {
            for s in segments(p.classic.unwrap()).iter().filter(|s| s.iter().any(|x| x.contains("{GF_") && !x.starts_with("--nf-capture-"))) {
                let desync = s.iter().find(|x| x.starts_with("--nf-desync=")).unwrap();
                assert_eq!(*desync, "--nf-desync=fake", "{}: game segment must only add fakes", p.name);
                assert!(s.iter().any(|x| x.starts_with("--nf-desync-cutoff=n")), "{}: game segment needs a cutoff", p.name);
            }
        }
    }

    #[test]
    fn telegram_ranges_are_covered_on_the_tls_port_only() {
        for p in PROFILES.iter().filter(|p| p.is_bypass()) {
            let segs = segments(p.classic.unwrap());
            let seg = segs.iter().find(|s| s.contains(&"--nf-ipset={LISTS}ipset-social.txt")).unwrap_or_else(|| panic!("{}: no Telegram segment", p.name));
            assert!(seg.contains(&"--nf-filter-tcp=443"), "{}: Telegram segment must be TLS port only", p.name);
        }
    }

    #[test]
    fn warp_strategies_do_not_depend_on_list_files() {
        for p in PROFILES.iter().filter(|p| p.is_dedicated_lean()) {
            for a in p.lean.unwrap() {
                assert!(!a.contains("{LISTS}"), "{}: {a}", p.name);
            }
            assert!(p.lean.unwrap().contains(&"--nf-capture-raw={WFRAW}"));
        }
    }
}
