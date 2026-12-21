// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only

//! `netfreedom fakes check` and `netfreedom fakes regen`.
//!
//! A fake that every user of a release has byte for byte is a signature: once a filter learns the
//! file, it knows all of them. `regen` builds new fakes on this computer from the Chrome 158 model
//! of [`crate::mask`] (checked against a live Chromium by `tools/verify_fakes.py`), with fresh random
//! bytes. `check` audits the `.bin` files in the bin folder: structure, size, JA4 and the things
//! that make a fake recognisable.

use crate::paths::Layout;
use crate::mask::{self, Mask};
use crate::quic_sni::{decrypt_initial, Crypto};
use crate::verify::sha256_hex;
use std::path::Path;

/// The fakes of this release, byte for byte, as every user has them.
static SHIPPED: &[(&str, &[u8])] = &[
    ("tls_clienthello_www_google_com.bin", include_bytes!("../dist/windows/bin/tls_clienthello_www_google_com.bin")),
    ("tls_clienthello_www_sferum_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_www_sferum_ru.bin")),
    ("tls_clienthello_ya_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_ya_ru.bin")),
    ("tls_clienthello_vk_com.bin", include_bytes!("../dist/windows/bin/tls_clienthello_vk_com.bin")),
    ("tls_clienthello_gosuslugi_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_gosuslugi_ru.bin")),
    ("quic_initial_www_google_com.bin", include_bytes!("../dist/windows/bin/quic_initial_www_google_com.bin")),
    ("quic_initial_rutube_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_rutube_ru.bin")),
    ("quic_initial_ya_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_ya_ru.bin")),
    ("quic_initial_vk_com.bin", include_bytes!("../dist/windows/bin/quic_initial_vk_com.bin")),
    ("quic_initial_gosuslugi_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_gosuslugi_ru.bin")),
    ("tls_clienthello_dzen_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_dzen_ru.bin")),
    ("tls_clienthello_ok_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_ok_ru.bin")),
    ("tls_clienthello_max_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_max_ru.bin")),
    ("tls_clienthello_rutube_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_rutube_ru.bin")),
    ("tls_clienthello_mail_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_mail_ru.bin")),
    ("quic_initial_dzen_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_dzen_ru.bin")),
    ("quic_initial_ok_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_ok_ru.bin")),
    ("quic_initial_max_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_max_ru.bin")),
    ("quic_initial_www_youtube_com.bin", include_bytes!("../dist/windows/bin/quic_initial_www_youtube_com.bin")),
    ("tls_clienthello_ozon_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_ozon_ru.bin")),
    ("tls_clienthello_wildberries_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_wildberries_ru.bin")),
    ("tls_clienthello_avito_ru.bin", include_bytes!("../dist/windows/bin/tls_clienthello_avito_ru.bin")),
    ("quic_initial_ozon_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_ozon_ru.bin")),
    ("quic_initial_avito_ru.bin", include_bytes!("../dist/windows/bin/quic_initial_avito_ru.bin")),
    ("ACTIVE_DISCORD_UDP.bin", include_bytes!("../dist/windows/bin/ACTIVE_DISCORD_UDP.bin")),
    ("ACTIVE_GAME_UDP.bin", include_bytes!("../dist/windows/bin/ACTIVE_GAME_UDP.bin")),
    ("stun.bin", include_bytes!("../dist/windows/bin/stun.bin")),
    ("stun2.bin", include_bytes!("../dist/windows/bin/stun2.bin")),
];

/// What `regen` rebuilds: file name, kind, name in the hello. The two compact OpenSSL hellos stay:
/// `seqovl` patterns have to keep their size.
const TLS: &[(&str, &str)] = &[
    ("tls_clienthello_www_google_com.bin", "www.google.com"),
    ("tls_clienthello_www_sferum_ru.bin", "www.sferum.ru"),
    ("tls_clienthello_ya_ru.bin", "ya.ru"),
    ("tls_clienthello_vk_com.bin", "vk.com"),
    ("tls_clienthello_gosuslugi_ru.bin", "www.gosuslugi.ru"),
    ("tls_clienthello_dzen_ru.bin", "dzen.ru"),
    ("tls_clienthello_ok_ru.bin", "ok.ru"),
    ("tls_clienthello_max_ru.bin", "max.ru"),
    ("tls_clienthello_rutube_ru.bin", "rutube.ru"),
    ("tls_clienthello_mail_ru.bin", "mail.ru"),
    ("tls_clienthello_ozon_ru.bin", "ozon.ru"),
    ("tls_clienthello_wildberries_ru.bin", "wildberries.ru"),
    ("tls_clienthello_avito_ru.bin", "avito.ru"),
];
const QUIC: &[(&str, &str)] = &[
    ("quic_initial_www_google_com.bin", "www.google.com"),
    ("quic_initial_rutube_ru.bin", "rutube.ru"),
    ("quic_initial_ya_ru.bin", "ya.ru"),
    ("quic_initial_vk_com.bin", "vk.com"),
    ("quic_initial_gosuslugi_ru.bin", "www.gosuslugi.ru"),
    ("quic_initial_dzen_ru.bin", "dzen.ru"),
    ("quic_initial_ok_ru.bin", "ok.ru"),
    ("quic_initial_max_ru.bin", "max.ru"),
    ("quic_initial_www_youtube_com.bin", "www.youtube.com"),
    ("quic_initial_ozon_ru.bin", "ozon.ru"),
    ("quic_initial_avito_ru.bin", "avito.ru"),
];
const SLOTS: &[(&str, &str)] = &[("ACTIVE_DISCORD_UDP.bin", "vk.com"), ("ACTIVE_GAME_UDP.bin", "ya.ru")];
const STUN: &[(&str, usize)] = &[("stun.bin", 100), ("stun2.bin", 120)];

/// Names `regen` wrote; `verify` does not call them tampering.
pub const REGEN_LIST: &str = "fakes-regenerated.txt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Default)]
pub struct Report {
    pub kind: &'static str,
    pub ja4: Option<String>,
    pub sni: Option<String>,
    pub notes: Vec<(Level, String)>,
}

impl Report {
    pub fn worst(&self) -> Option<Level> {
        self.notes.iter().map(|n| n.0).max()
    }
    fn note(&mut self, l: Level, s: impl Into<String>) {
        self.notes.push((l, s.into()));
    }
}

struct Hs {
    sid: Vec<u8>,
    ciphers: Vec<u16>,
    exts: Vec<(u16, Vec<u8>)>,
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// A ClientHello handshake message (type, 3-byte length, body); `None` if it is not consistent.
fn parse_hs(h: &[u8]) -> Option<Hs> {
    let u16_at = |o: usize| Some(u16::from_be_bytes([*h.get(o)?, *h.get(o + 1)?]) as usize);
    if *h.first()? != 1 || 4 + (((h[1] as usize) << 16) | ((h[2] as usize) << 8) | h[3] as usize) != h.len() {
        return None;
    }
    let mut o = 4 + 2 + 32;
    let sl = *h.get(o)? as usize;
    let sid = h.get(o + 1..o + 1 + sl)?.to_vec();
    o += 1 + sl;
    let cl = u16_at(o)?;
    let ciphers = h.get(o + 2..o + 2 + cl)?.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    o += 2 + cl;
    o += 1 + *h.get(o)? as usize;
    let el = u16_at(o)?;
    o += 2;
    let end = o + el;
    if end != h.len() {
        return None;
    }
    let mut exts = Vec::new();
    while o < end {
        let (t, n) = (u16_at(o)? as u16, u16_at(o + 2)?);
        exts.push((t, h.get(o + 4..o + 4 + n)?.to_vec()));
        o += 4 + n;
    }
    (o == end).then_some(Hs { sid, ciphers, exts })
}

fn ext<'a>(h: &'a Hs, t: u16) -> Option<&'a [u8]> {
    h.exts.iter().find(|e| e.0 == t).map(|e| e.1.as_slice())
}

/// JA4 (FoxIO): ignores GREASE and the order of extensions, so a shuffling mask can be compared with a browser.
fn ja4(h: &Hs, quic: bool) -> Option<String> {
    let ciphers: Vec<u16> = h.ciphers.iter().copied().filter(|c| !is_grease(*c)).collect();
    let types: Vec<u16> = h.exts.iter().map(|e| e.0).filter(|t| !is_grease(*t)).collect();
    let sv = ext(h, 0x2b)?;
    let ver = sv.get(1..)?.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).filter(|v| !is_grease(*v)).max()?;
    let ver = match ver {
        0x0304 => "13",
        0x0303 => "12",
        _ => "00",
    };
    let alpn = match ext(h, 0x10) {
        Some(a) if a.len() >= 4 && a.len() >= 3 + a[2] as usize => format!("{}{}", a[3] as char, a[2 + a[2] as usize] as char),
        _ => "00".into(),
    };
    let first = format!("{}{ver}{}{:02}{:02}{alpn}", if quic { 'q' } else { 't' }, if ext(h, 0).is_some() { 'd' } else { 'i' }, ciphers.len().min(99), types.len().min(99));
    let mut sorted = ciphers.clone();
    sorted.sort_unstable();
    let b = sha256_hex(sorted.iter().map(|c| format!("{c:04x}")).collect::<Vec<_>>().join(",").as_bytes());
    let mut ts: Vec<u16> = types.into_iter().filter(|t| *t != 0 && *t != 0x10).collect();
    ts.sort_unstable();
    let mut c = ts.iter().map(|t| format!("{t:04x}")).collect::<Vec<_>>().join(",");
    if let Some(sa) = ext(h, 0x0d) {
        let algs: Vec<String> = sa.get(2..)?.chunks(2).filter(|x| x.len() == 2).map(|x| u16::from_be_bytes([x[0], x[1]])).filter(|a| !is_grease(*a)).map(|a| format!("{a:04x}")).collect();
        if !algs.is_empty() {
            c.push('_');
            c.push_str(&algs.join(","));
        }
    }
    Some(format!("{first}_{}_{}", &b[..12], &sha256_hex(c.as_bytes())[..12]))
}

fn sni_of(h: &Hs) -> Option<String> {
    let s = ext(h, 0)?;
    let n = u16::from_be_bytes([*s.get(3)?, *s.get(4)?]) as usize;
    String::from_utf8(s.get(5..5 + n)?.to_vec()).ok()
}

fn crc32(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for b in d {
        c ^= *b as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (!(c & 1)).wrapping_add(1));
        }
    }
    !c
}

fn looks_like_stun(d: &[u8]) -> bool {
    d.len() >= 20 && d[0] & 0xc0 == 0 && d[4..8] == [0x21, 0x12, 0xa4, 0x42]
}

/// Audits one file. `name` decides what is expected of it.
pub fn analyze(name: &str, d: &[u8]) -> Report {
    let mut r = Report::default();
    if looks_like_stun(d) {
        r.kind = "STUN";
        let body = u16::from_be_bytes([d[2], d[3]]) as usize;
        if body + 20 != d.len() {
            r.note(Level::Fail, format!("length field says {} bytes, the file has {}", body + 20, d.len()));
        } else if d.len() < 28 || d[d.len() - 8..d.len() - 4] != [0x80, 0x28, 0, 4] {
            r.note(Level::Warn, "no FINGERPRINT attribute (browsers' WebRTC always adds it)");
        } else {
            let want = crc32(&d[..d.len() - 8]) ^ 0x5354_554e;
            if d[d.len() - 4..] != want.to_be_bytes() {
                r.note(Level::Fail, "FINGERPRINT is wrong: any STUN parser drops it");
            }
        }
    } else if crate::tls::is_client_hello(d) {
        r.kind = "TLS";
        let rec_len = u16::from_be_bytes([d[3], d[4]]) as usize;
        match (rec_len + 5 == d.len()).then(|| parse_hs(&d[5..])).flatten() {
            None => r.note(Level::Fail, "the record or the ClientHello inside is inconsistent: a filter treats it as garbage"),
            Some(h) => {
                r.ja4 = ja4(&h, false);
                r.sni = sni_of(&h);
                if d.len() > 1460 {
                    r.note(Level::Fail, "longer than one TCP segment (1460 bytes)");
                }
                if r.sni.is_none() {
                    r.note(Level::Warn, "no server name: the fake would not name anything");
                }
                if ext(&h, 0xfe0d).is_some() {
                    r.note(Level::Warn, "ECH together with a server name: TSPU drops such hellos on Cloudflare ranges (FBK, 2026), the fake could taint the flow");
                }
                if !h.exts.iter().any(|e| is_grease(e.0)) {
                    r.note(Level::Info, "no GREASE: looks like a tool (OpenSSL style), not a browser; fine for a compact `seqovl` pattern");
                } else if ext(&h, 0xca34).is_none() {
                    r.note(Level::Warn, "Chrome-style hello without trust_anchors (0xCA34): older than Chrome 158");
                }
                if h.sid.len() != 32 {
                    r.note(Level::Warn, "session id is not 32 bytes: browsers send 32 in TLS 1.3 over TCP");
                }
            }
        }
    } else if let Some(frames) = decrypt_initial(d) {
        r.kind = "QUIC";
        if d.len() < 1200 {
            r.note(Level::Fail, "an Initial under 1200 bytes: servers drop it (RFC 9000), real clients never send it");
        }
        if d.len() > 1500 {
            r.note(Level::Fail, "longer than a datagram can be");
        }
        let mut c = Crypto::default();
        let ok = c.feed(&frames);
        if !ok || !c.complete() {
            r.note(Level::Fail, "the CRYPTO frames do not hold a whole ClientHello");
        } else {
            let hs = c.prefix();
            let n = 4 + (((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize);
            match parse_hs(&hs[..n.min(hs.len())]) {
                None => r.note(Level::Fail, "the ClientHello inside the Initial is inconsistent"),
                Some(h) => {
                    r.ja4 = ja4(&h, true);
                    r.sni = sni_of(&h);
                    if ext(&h, 0xfe0d).is_some() {
                        r.note(Level::Warn, "ECH together with a server name (see above)");
                    }
                    if h.exts.iter().any(|e| is_grease(e.0)) || h.ciphers.iter().any(|c| is_grease(*c)) {
                        r.note(Level::Warn, "GREASE in an HTTP/3 hello: Chrome's QUIC stack sends none");
                    }
                    if ext(&h, 0xca34).is_none() && ext(&h, 0xfe0d).is_none() && h.ciphers.len() == 3 && h.exts.len() == 10 {
                        r.note(Level::Info, "Firefox-style hello");
                    }
                }
            }
        }
        // one CRYPTO frame from offset 0, then nothing but padding: the layout of every classic tool
        if frames.first() == Some(&0x06) && frames.get(1) == Some(&0) && frames.iter().filter(|b| **b == 0x06).count() == 1 && !frames.contains(&0x01) {
            let n = crate::quic::varint(&frames, 2).map_or(0, |(l, k)| 2 + k + l as usize);
            if frames.get(n..).is_some_and(|t| t.iter().all(|b| *b == 0)) {
                r.note(Level::Warn, "one CRYPTO frame in order, then only padding: Chrome 158 cuts the hello into pieces, mixes them with PING and PADDING");
            }
        }
    } else {
        r.kind = "other";
        r.note(Level::Info, "not TLS, QUIC or STUN: nothing to check");
    }
    if let Some((n, _)) = SHIPPED.iter().find(|(n, s)| *s == d && (TLS.iter().chain(QUIC).chain(SLOTS).any(|x| x.0 == *n) || STUN.iter().any(|x| x.0 == *n))) {
        r.note(Level::Warn, format!("byte for byte the file every user of this release has ({n}): once a filter learns it, it knows them all. `netfreedom fakes regen` makes your own"));
    }
    let _ = name;
    r
}

fn files(bin: &Path) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = std::fs::read_dir(bin).map_err(|e| format!("{}: {e}", bin.display()))?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".bin")).collect();
    v.sort();
    Ok(v)
}

/// `fakes check`: prints one block per file; an error only for a file that is broken.
pub fn check(layout: &Layout) -> Result<(), String> {
    let bin = Path::new(&layout.bin);
    let (mut fails, mut warns, mut seen) = (0, 0, std::collections::HashMap::<String, String>::new());
    let regen = std::fs::read_to_string(layout.utils.join(REGEN_LIST)).unwrap_or_default();
    for name in files(bin)? {
        let d = std::fs::read(bin.join(&name)).map_err(|e| format!("{name}: {e}"))?;
        let mut r = analyze(&name, &d);
        if let Some(prev) = seen.insert(sha256_hex(&d), name.clone()) {
            if !(name.starts_with("ACTIVE_") || prev.starts_with("ACTIVE_")) {
                r.notes.push((Level::Warn, format!("same bytes as {prev}")));
            }
        }
        if let Ok(age) = std::fs::metadata(bin.join(&name)).and_then(|m| m.modified()).map(|t| t.elapsed().unwrap_or_default().as_secs() / 86400) {
            if age > 120 && regen.lines().any(|l| l == name) {
                r.notes.push((Level::Info, format!("made {age} days ago: browsers change, `fakes regen` again after an update")));
            }
        }
        let mark = match r.worst() {
            Some(Level::Fail) => "FAIL",
            Some(Level::Warn) => "warn",
            _ => "ok  ",
        };
        println!("{mark} {name:<40} {:>5} B  {:<5} {} {}", d.len(), r.kind, r.ja4.as_deref().unwrap_or("-"), r.sni.as_deref().unwrap_or(""));
        for (l, n) in &r.notes {
            println!("       {} {n}", match l {
                Level::Fail => "!!",
                Level::Warn => "! ",
                Level::Info => "i ",
            });
        }
        match r.worst() {
            Some(Level::Fail) => fails += 1,
            Some(Level::Warn) => warns += 1,
            _ => {}
        }
    }
    println!();
    if fails > 0 {
        Err(format!("{fails} fake(s) are broken; `netfreedom fakes regen` rebuilds them"))
    } else {
        println!("{warns} file(s) with remarks, none broken. JA4 is the same for every Chrome 158 over the same protocol (check it against a live Chromium with tools/verify_fakes.py).");
        Ok(())
    }
}

fn entropy() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    let v = std::collections::hash_map::RandomState::new().build_hasher().finish();
    ((v >> 32) as u32 ^ v as u32) | 1
}

fn stun(size: usize, r: &mut u32) -> Vec<u8> {
    let body = size - 20;
    let fill = body - 12;
    let mut m = vec![0, 1];
    m.extend_from_slice(&(body as u16).to_be_bytes());
    m.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    for _ in 0..12 {
        m.push(mask::below(r, 256) as u8);
    }
    m.extend_from_slice(&[0x80, 0x22]);
    m.extend_from_slice(&(fill as u16).to_be_bytes());
    let mut sw = b"webrtc".to_vec();
    sw.resize(fill, b' ');
    m.extend(sw);
    let crc = crc32(&m) ^ 0x5354_554e;
    m.extend_from_slice(&[0x80, 0x28, 0, 4]);
    m.extend_from_slice(&crc.to_be_bytes());
    m
}

/// Builds the new content of every file `regen` owns.
pub fn generate(seed: u32) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let mut r = seed | 1;
    let mut out = Vec::new();
    for (n, h) in TLS {
        out.push((*n, mask::tls_fake(&Mask::parse(&format!("chrome,{h}"))?, &[], &mut r)));
    }
    for (n, h) in QUIC.iter().chain(SLOTS) {
        let mut v = mask::quic_fakes(&Mask::parse(&format!("chrome,{h}"))?, &mut r);
        out.push((*n, v.swap_remove(0)));
    }
    for (n, s) in STUN {
        out.push((*n, stun(*s, &mut r)));
    }
    for (n, d) in &out {
        if let Some(Level::Fail) = analyze(n, d).worst() {
            return Err(format!("internal error: the new {n} does not pass the check"));
        }
    }
    Ok(out)
}

/// `fakes regen [--dry-run]`: replaces the shipped fakes with fresh ones, keeps `fakes set` choices.
pub fn regen(layout: &Layout, args: &[String]) -> Result<(), String> {
    let dry = args.iter().any(|a| a == "--dry-run");
    let bin = Path::new(&layout.bin);
    let fresh = generate(entropy())?;
    let old = |n: &str| std::fs::read(bin.join(n)).ok();
    // a slot that holds a copy of a regenerated file follows it; one that holds a shipped default gets a new one
    let slots: Vec<(&str, Vec<u8>)> = SLOTS.iter().filter_map(|(s, _)| old(s).map(|d| (*s, d))).collect();
    let mut written = Vec::new();
    for (n, d) in &fresh {
        if SLOTS.iter().any(|s| s.0 == *n) {
            continue;
        }
        let Some(was) = old(n) else { continue }; // a user who deleted a file does not get it back
        if !dry {
            crate::util::write_atomic(&bin.join(n), d).map_err(|e| format!("{n}: {e}"))?;
        }
        for (s, sd) in &slots {
            if was == *sd && !written.iter().any(|w: &String| w == s) && !dry {
                crate::util::write_atomic(&bin.join(s), d).map_err(|e| format!("{s}: {e}"))?;
                written.push((*s).to_owned());
            }
        }
        written.push((*n).to_owned());
    }
    for (s, sd) in &slots {
        let shipped = SHIPPED.iter().any(|x| x.0 == *s && x.1 == sd.as_slice());
        if shipped && !written.iter().any(|w| w == s) {
            let d = &fresh.iter().find(|f| f.0 == *s).ok_or("no new slot content")?.1;
            if !dry {
                crate::util::write_atomic(&bin.join(s), d).map_err(|e| format!("{s}: {e}"))?;
            }
            written.push((*s).to_owned());
        }
    }
    written.sort();
    written.dedup();
    if dry {
        println!("would rebuild {} file(s): {}", written.len(), written.join(", "));
        return Ok(());
    }
    let _ = std::fs::create_dir_all(&layout.utils);
    let list = layout.utils.join(REGEN_LIST);
    let mut all: Vec<String> = std::fs::read_to_string(&list).unwrap_or_default().lines().map(str::to_owned).collect();
    all.extend(written.iter().cloned());
    all.sort();
    all.dedup();
    crate::util::write_atomic(&list, (all.join("\n") + "\n").as_bytes()).map_err(|e| e.to_string())?;
    crate::ui::ok(&format!("{} fake(s) rebuilt for this computer: {}", written.len(), written.join(", ")));
    println!("Restart the bypass to use them (`netfreedom stop`, then `start`). Run `netfreedom tune` again if the connection got worse.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> Layout {
        let root = std::env::temp_dir().join(format!("nf-fakecheck-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let l = Layout::at(root);
        std::fs::create_dir_all(&l.bin).unwrap();
        for (n, d) in SHIPPED {
            std::fs::write(Path::new(&l.bin).join(n), d).unwrap();
        }
        l
    }

    #[test]
    fn the_shipped_fakes_are_sound_and_say_that_they_are_shared() {
        for (n, d) in SHIPPED {
            let r = analyze(n, d);
            assert!(r.worst() < Some(Level::Fail), "{n}: {:?}", r.notes);
            assert!(r.notes.iter().any(|x| x.1.contains("every user of this release")), "{n}");
            assert!(r.kind != "other", "{n}");
        }
    }

    #[test]
    fn a_tampered_fake_fails() {
        let mut d = SHIPPED[2].1.to_vec();
        d[3] ^= 1; // record length
        assert_eq!(analyze("x", &d).worst(), Some(Level::Fail));
        let mut s = SHIPPED.iter().find(|x| x.0 == "stun.bin").unwrap().1.to_vec();
        s[30] ^= 1;
        assert_eq!(analyze("x", &s).worst(), Some(Level::Fail), "bad STUN fingerprint");
        let q = &SHIPPED.iter().find(|x| x.0 == "quic_initial_ya_ru.bin").unwrap().1[..1100];
        assert_eq!(analyze("x", q).kind, "other", "a truncated datagram does not decrypt");
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn regen_makes_new_valid_fakes_and_keeps_the_slots_in_step() {
        let l = tmp("regen");
        let bin = Path::new(&l.bin);
        let before: Vec<_> = SHIPPED.iter().map(|(n, _)| std::fs::read(bin.join(n)).unwrap()).collect();
        regen(&l, &[]).unwrap();
        for ((n, _), b) in SHIPPED.iter().zip(&before) {
            let d = std::fs::read(bin.join(n)).unwrap();
            assert_ne!(&d, b, "{n} is new");
            let r = analyze(n, &d);
            assert!(r.worst().is_none_or(|w| w < Level::Warn) || r.notes.iter().all(|x| !x.1.contains("every user")), "{n}: {:?}", r.notes);
            assert_eq!(d.len(), b.len(), "{n}: size kept (burst numbers stay true)");
        }
        // the slots hold fresh content of the right kind
        assert_eq!(analyze("", &std::fs::read(bin.join("ACTIVE_DISCORD_UDP.bin")).unwrap()).sni.as_deref(), Some("vk.com"));
        assert_eq!(analyze("", &std::fs::read(bin.join("ACTIVE_GAME_UDP.bin")).unwrap()).sni.as_deref(), Some("ya.ru"));
        assert!(std::fs::read_to_string(l.utils.join(REGEN_LIST)).unwrap().contains("tls_clienthello_ya_ru.bin"));
        // a second run gives yet other bytes
        let first = std::fs::read(bin.join("tls_clienthello_ya_ru.bin")).unwrap();
        regen(&l, &[]).unwrap();
        assert_ne!(first, std::fs::read(bin.join("tls_clienthello_ya_ru.bin")).unwrap());
        check(&l).unwrap();
        let _ = std::fs::remove_dir_all(&l.root);
    }

    #[test]
    fn regen_leaves_a_chosen_slot_and_deleted_files_alone() {
        let l = tmp("slot");
        let bin = Path::new(&l.bin);
        std::fs::copy(bin.join("quic_initial_rutube_ru.bin"), bin.join("ACTIVE_DISCORD_UDP.bin")).unwrap(); // `fakes set discord`
        std::fs::remove_file(bin.join("tls_clienthello_vk_com.bin")).unwrap();
        regen(&l, &[]).unwrap();
        assert!(!bin.join("tls_clienthello_vk_com.bin").exists());
        assert_eq!(std::fs::read(bin.join("ACTIVE_DISCORD_UDP.bin")).unwrap(), std::fs::read(bin.join("quic_initial_rutube_ru.bin")).unwrap());
        let _ = std::fs::remove_dir_all(&l.root);
    }

    #[test]
    fn a_dry_run_changes_nothing() {
        let l = tmp("dry");
        regen(&l, &["--dry-run".into()]).unwrap();
        for (n, d) in SHIPPED {
            assert_eq!(&std::fs::read(Path::new(&l.bin).join(n)).unwrap(), d);
        }
        let _ = std::fs::remove_dir_all(&l.root);
    }
}
