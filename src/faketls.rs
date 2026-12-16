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

//! `--nf-desync-fake-tls-mod` for the native engine, following the reference implementation (`nfq/nfqws.c`
//! `onetime_tls_mod_blob`, `nfq/desync.c` `runtime_tls_mod`).
//!
//! Two stages, like in the reference engine:
//!   * once, when the plan is built ([`prepare`]): `sni=<host>` and `rndsni` rewrite the blob and
//!     fix every length field (record, handshake, extensions, server_name extension, list, name);
//!   * per packet ([`apply`]): `rnd` randomises the Random and the session id (same length),
//!     `dupsid` copies the real session id, but only when both have the same length.
//!
//! `padencap` is not implemented; the plan parser refuses it and the launcher reports the reason.

use crate::tls;

/// Default fake ClientHello (SNI www.microsoft.com, 680 bytes): captured from a local Chromium by
/// `tools/capture_fakes.py`.
pub const DEFAULT_FAKE_TLS: &[u8] = include_bytes!("data/fake_tls_default.bin");

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsMod {
    pub rnd: bool,
    pub dupsid: bool,
    pub rndsni: bool,
    pub sni: Option<String>,
}

impl TlsMod {
    pub fn parse(s: &str) -> Result<TlsMod, String> {
        let mut m = TlsMod::default();
        for item in s.split(',') {
            match item {
                "none" | "" => {}
                "rnd" => m.rnd = true,
                "dupsid" => m.dupsid = true,
                "rndsni" => m.rndsni = true,
                _ => match item.strip_prefix("sni=") {
                    Some(h) if !h.is_empty() && h.len() < 200 && h.is_ascii() => m.sni = Some(h.to_owned()),
                    _ => return Err(format!("unsupported --nf-desync-fake-tls-mod item \"{item}\"")),
                },
            }
        }
        Ok(m)
    }

    /// What the reference engine applies to its built-in blob when the rule says nothing: `rnd,rndsni,dupsid`.
    pub fn builtin_default() -> TlsMod {
        TlsMod { rnd: true, dupsid: true, rndsni: true, sni: None }
    }

    /// The part that has to run for every packet.
    pub fn runtime(&self) -> TlsMod {
        TlsMod { rnd: self.rnd, dupsid: self.dupsid, rndsni: false, sni: None }
    }
}

fn adj(f: &mut [u8], off: usize, len: usize, delta: i64) {
    let mut v: i64 = 0;
    for b in &f[off..off + len] {
        v = (v << 8) | *b as i64;
    }
    v += delta;
    for i in 0..len {
        f[off + i] = (v >> (8 * (len - 1 - i))) as u8;
    }
}

pub fn next(rng: &mut u32) -> u8 {
    (crate::mask::next32(rng) >> 11) as u8
}

/// One-time edits: `sni=` then `rndsni`. Fails when the blob is not a ClientHello with an SNI.
pub fn prepare(blob: &[u8], m: &TlsMod, rng: &mut u32) -> Result<Vec<u8>, String> {
    let mut f = blob.to_vec();
    if m.sni.is_none() && !m.rndsni {
        return Ok(f);
    }
    if f.len() < 44 || f.len() < 44 + f[43] as usize {
        return Err("fake TLS blob is not a ClientHello".into());
    }
    let h = tls::parse(&f).ok_or("fake TLS blob is not a ClientHello")?;
    let (Some((o, n)), Some(_)) = (h.host, h.sni_ext) else {
        return Err("fake TLS blob has no SNI to modify".into());
    };
    let mut n = n;
    if let Some(name) = &m.sni {
        let delta = name.len() as i64 - n as i64;
        f.splice(o..o + n, name.bytes());
        adj(&mut f, 3, 2, delta);
        adj(&mut f, 6, 3, delta);
        adj(&mut f, h.ext_len_off, 2, delta); // all extensions
        adj(&mut f, o - 7, 2, delta); // server_name extension
        adj(&mut f, o - 5, 2, delta); // server_name list
        adj(&mut f, o - 2, 2, delta); // host name
        n = name.len();
    }
    if m.rndsni {
        if n == 0 {
            return Err("rndsni on an empty SNI".into());
        }
        let az = |r: &mut u32| b'a' + next(r) % 26;
        let az09 = |r: &mut u32| {
            let k = next(r) % 36;
            if k < 26 { b'a' + k } else { b'0' + k - 26 }
        };
        f[o] = az(rng);
        if n >= 7 {
            for i in 1..n - 4 {
                f[o + i] = az09(rng);
            }
            f[o + n - 4] = b'.';
            let tld = [b"com", b"org", b"net", b"edu", b"gov", b"biz"][next(rng) as usize % 6];
            f[o + n - 3..o + n].copy_from_slice(tld);
        } else {
            for i in 1..n {
                f[o + i] = az09(rng);
            }
        }
    }
    Ok(f)
}

/// Per-packet part. `fake` is the prepared blob, `real` the ClientHello being replaced. A blob
/// that is not a ClientHello is returned unchanged (some profiles send junk as the "fake TLS").
pub fn apply(fake: &[u8], m: &TlsMod, real: &[u8], rng: &mut u32) -> Vec<u8> {
    let mut f = fake.to_vec();
    if (!m.rnd && !m.dupsid) || f.len() < 44 || f[0] != 0x16 || f.len() < 44 + f[43] as usize {
        return f;
    }
    let sl = f[43] as usize;
    if m.rnd {
        for b in &mut f[11..43] {
            *b = next(rng);
        }
        for b in &mut f[44..44 + sl] {
            *b = next(rng);
        }
        refresh(&mut f, rng);
    }
    if m.dupsid && real.len() >= 44 && real[43] as usize == sl && real.len() >= 44 + sl {
        f[44..44 + sl].copy_from_slice(&real[44..44 + sl]);
    }
    f
}

/// RFC 8701 GREASE value?
fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn rd16(f: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*f.get(o)?, *f.get(o + 1)?]) as usize)
}

fn wr16(f: &mut [u8], o: usize, v: u16) {
    f[o..o + 2].copy_from_slice(&v.to_be_bytes());
}

fn rnd_fill(f: &mut [u8], rng: &mut u32) {
    for b in f {
        *b = next(rng);
    }
}

/// One extension of a hello: (type, offset of its 4-byte header, data length).
fn extensions(f: &[u8]) -> Option<(usize, Vec<(u16, usize, usize)>)> {
    if f.len() < 48 || f[0] != 0x16 || f[5] != 1 {
        return None;
    }
    let mut o = 43;
    o += 1 + *f.get(o)? as usize;
    o += 2 + rd16(f, o)?;
    o += 1 + *f.get(o)? as usize;
    let total = rd16(f, o)?;
    let start = o + 2;
    if start + total != f.len() {
        return None; // a truncated or padded blob: leave it alone
    }
    let (mut p, mut out) = (start, Vec::new());
    while p + 4 <= f.len() {
        let (t, l) = (rd16(f, p)?, rd16(f, p + 2)?);
        if p + 4 + l > f.len() {
            return None;
        }
        out.push((t as u16, p, l));
        p += 4 + l;
    }
    (p == f.len()).then_some((start, out))
}

/// Everything in a captured ClientHello that a real browser draws anew for every connection is drawn
/// anew here, keeping every length (so no length field has to move) and the structure the capture came
/// from. Without this the `.bin` fakes (and the built-in one) differ from a real hello in one thing a
/// filter can learn once and match forever: the same GREASE values, the same x25519 key share, the same
/// ECH blob and, since Chrome 110 shuffles its extensions, the same extension order, in every fake from
/// every user.
///
///   * GREASE: one value per role (cipher, group, signature algorithm, version, two extension types), drawn
///     independently, the key share reusing the group value and the second extension type differing from the
///     first, as BoringSSL does (checked against `src/data/chromium_tls_hello.bin`);
///   * key shares: x25519 and secp256r1 keys (and the ML-KEM-768 part of a hybrid share) are replaced by
///     fresh random ones of the same size;
///   * ECH: configuration id, `enc` and payload of an outer ECH extension;
///   * extension order: shuffled between the first GREASE extension and the last GREASE one, which stay
///     where Chrome puts them (anything after the last one, such as padding, stays last), only when the
///     blob has that Chrome layout. A Firefox-shaped blob keeps its fixed order.
///
/// A blob that is not a well-formed ClientHello comes back unchanged.
pub fn refresh(f: &mut [u8], rng: &mut u32) {
    let Some((ext_start, exts)) = extensions(f) else { return };
    let cs_off = 44 + f[43] as usize;
    let chrome_like = rd16(f, cs_off + 2).is_some_and(|c| is_grease(c as u16)) && exts.first().is_some_and(|e| is_grease(e.0));

    // ---- GREASE roles
    if chrome_like {
        let draw = |r: &mut u32| crate::mask::grease(r);
        let (g_cs, g_grp, g_sig, g_ver) = (draw(rng), draw(rng), draw(rng), draw(rng));
        let g1 = draw(rng);
        let mut g2 = draw(rng);
        if g2 == g1 {
            g2 ^= 0x1010;
        }
        wr16(f, cs_off + 2, g_cs);
        let greases: Vec<usize> = exts.iter().enumerate().filter(|(_, e)| is_grease(e.0)).map(|(i, _)| i).collect();
        if let (Some(&first), Some(&last)) = (greases.first(), greases.last()) {
            wr16(f, exts[first].1, g1);
            if last != first {
                wr16(f, exts[last].1, g2);
            }
        }
        for &(t, p, l) in &exts {
            let d = p + 4;
            match t {
                // supported_groups: list length, then groups; the first one is GREASE
                0x000a if l >= 4 && rd16(f, d + 2).is_some_and(|v| is_grease(v as u16)) => wr16(f, d + 2, g_grp),
                // signature_algorithms
                0x000d if l >= 4 && rd16(f, d + 2).is_some_and(|v| is_grease(v as u16)) => wr16(f, d + 2, g_sig),
                // supported_versions: one-byte length, then versions
                0x002b if l >= 3 => {
                    let mut q = d + 1;
                    while q + 2 <= d + l {
                        if rd16(f, q).is_some_and(|v| is_grease(v as u16)) {
                            wr16(f, q, g_ver);
                        }
                        q += 2;
                    }
                }
                // key_share: the GREASE entry carries the GROUP value
                0x0033 if l >= 2 => {
                    let mut q = d + 2;
                    while q + 4 <= d + l {
                        let (g, kl) = (rd16(f, q).unwrap_or(0), rd16(f, q + 2).unwrap_or(0));
                        if is_grease(g as u16) {
                            wr16(f, q, g_grp);
                        }
                        q += 4 + kl;
                    }
                }
                _ => {}
            }
        }
    }

    // ---- key shares and ECH
    for &(t, p, l) in &exts {
        let d = p + 4;
        match t {
            0x0033 if l >= 2 => {
                let mut q = d + 2;
                while q + 4 <= d + l {
                    let (g, kl) = (rd16(f, q).unwrap_or(0), rd16(f, q + 2).unwrap_or(0));
                    let key = q + 4;
                    if key + kl > d + l {
                        break;
                    }
                    match (g, kl) {
                        (0x001d, 32) => rnd_fill(&mut f[key..key + 32], rng),
                        (0x0017, 65) => {
                            f[key] = 4;
                            rnd_fill(&mut f[key + 1..key + 65], rng);
                        }
                        // X25519MLKEM768 (and the earlier Kyber draft code point): 1184-byte encapsulation key, then x25519
                        (0x11ec | 0x6399, 1216) => {
                            let k = crate::mask::mlkem768_key(rng);
                            f[key..key + 1184].copy_from_slice(&k);
                            rnd_fill(&mut f[key + 1184..key + 1216], rng);
                        }
                        _ => {}
                    }
                    q += 4 + kl;
                }
            }
            // outer ECH: type(1) kdf(2) aead(2) config id(1) enc length(2) enc payload length(2) payload
            0xfe0d if l >= 10 && f[d] == 0 => {
                let (enc_len, ok) = match rd16(f, d + 6) {
                    Some(n) if d + 8 + n + 2 <= d + l => (n, true),
                    _ => (0, false),
                };
                if ok {
                    let pl = rd16(f, d + 8 + enc_len).unwrap_or(0);
                    if d + 10 + enc_len + pl == d + l {
                        f[d + 5] = next(rng);
                        rnd_fill(&mut f[d + 8..d + 8 + enc_len], rng);
                        rnd_fill(&mut f[d + 10 + enc_len..d + l], rng);
                    }
                }
            }
            _ => {}
        }
    }

    // ---- extension order (Chrome 110+)
    if chrome_like {
        let greases: Vec<usize> = exts.iter().enumerate().filter(|(_, e)| is_grease(e.0)).map(|(i, _)| i).collect();
        if let (Some(&first), Some(&last)) = (greases.first(), greases.last()) {
            if first == 0 && last > first + 2 {
                let chunks: Vec<Vec<u8>> = exts.iter().map(|&(_, p, l)| f[p..p + 4 + l].to_vec()).collect();
                let mut middle: Vec<&Vec<u8>> = chunks[first + 1..last].iter().collect();
                crate::mask::shuffle(&mut middle, rng);
                let mut o = ext_start;
                let mut put = |c: &[u8], f: &mut [u8]| {
                    f[o..o + c.len()].copy_from_slice(c);
                    o += c.len();
                };
                put(&chunks[first], f);
                for c in middle {
                    put(c, f);
                }
                for c in &chunks[last..] {
                    put(c, f);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::tests::{hello, hello_sid};
    use crate::tls::{parse, sni};

    fn consistent(f: &[u8]) {
        assert_eq!(u16::from_be_bytes([f[3], f[4]]) as usize, f.len() - 5, "record length");
        assert_eq!(((f[6] as usize) << 16) | ((f[7] as usize) << 8) | f[8] as usize, f.len() - 9, "handshake length");
        let h = parse(f).expect("still a ClientHello");
        let ext_total = u16::from_be_bytes([f[h.ext_len_off], f[h.ext_len_off + 1]]) as usize;
        assert_eq!(h.ext_len_off + 2 + ext_total, f.len(), "extensions length");
    }

    #[test]
    fn parses_the_profile_spellings() {
        let m = TlsMod::parse("rnd,dupsid,sni=www.google.com").unwrap();
        assert!(m.rnd && m.dupsid && !m.rndsni && m.sni.as_deref() == Some("www.google.com"));
        assert!(TlsMod::parse("rndsni").unwrap().rndsni);
        assert_eq!(TlsMod::parse("none").unwrap(), TlsMod::default());
        assert!(TlsMod::parse("padencap").is_err());
    }

    #[test]
    fn the_builtin_blob_is_reference_and_valid() {
        assert_eq!(DEFAULT_FAKE_TLS.len(), 680);
        consistent(DEFAULT_FAKE_TLS);
        let h = parse(DEFAULT_FAKE_TLS).unwrap();
        assert_eq!(sni(DEFAULT_FAKE_TLS, &h), Some("www.microsoft.com"));
        assert_eq!(DEFAULT_FAKE_TLS[43], 32);
    }

    #[test]
    fn sni_replacement_keeps_every_length_consistent() {
        let fake = hello(Some("www.example.com"));
        for name in ["ya.ru", "www.google.com", "a.very.long.host.name.example.org"] {
            let m = TlsMod { sni: Some(name.into()), ..Default::default() };
            let out = prepare(&fake, &m, &mut 7).unwrap();
            consistent(&out);
            assert_eq!(sni(&out, &parse(&out).unwrap()), Some(name));
        }
        assert!(prepare(&hello(None), &TlsMod::parse("rndsni").unwrap(), &mut 1).is_err());
    }

    #[test]
    fn rndsni_keeps_the_length_and_looks_like_a_domain() {
        let m = TlsMod::parse("rndsni").unwrap();
        let out = prepare(DEFAULT_FAKE_TLS, &m, &mut 4242).unwrap();
        assert_eq!(out.len(), 680);
        consistent(&out);
        let s = sni(&out, &parse(&out).unwrap()).unwrap().to_owned();
        assert_eq!(s.len(), 17);
        assert!(s[..13].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) && s[..1].chars().all(|c| c.is_ascii_lowercase()));
        assert!(["com", "org", "net", "edu", "gov", "biz"].contains(&&s[14..]) && &s[13..14] == ".");
        assert_ne!(s, "www.microsoft.com");
    }

    #[test]
    fn dupsid_only_copies_a_session_id_of_the_same_length() {
        let m = TlsMod::parse("rnd,dupsid").unwrap();
        let fake = hello_sid(Some("www.example.com"), &[1u8; 32]);
        let real = hello_sid(Some("blocked.test"), &[9u8; 32]);
        let out = apply(&fake, &m, &real, &mut 12345);
        consistent(&out);
        assert_eq!(&out[44..76], &[9u8; 32]);
        assert_ne!(&out[11..43], &fake[11..43]);
        assert_eq!(out.len(), fake.len());
        // different length: the reference engine keeps the (random) session id of the fake
        let short = hello_sid(Some("a.example.com"), &[3u8; 8]);
        let out = apply(&short, &m, &real, &mut 99);
        assert_eq!(out[43], 8);
        assert_ne!(&out[44..52], &[9u8; 8]);
        assert_ne!(&out[44..52], &[3u8; 8]);
    }

    #[test]
    fn non_hello_blob_and_noop_pass_through() {
        assert_eq!(apply(&[0, 1, 2, 3], &TlsMod::parse("rnd").unwrap(), &[], &mut 1), vec![0, 1, 2, 3]);
        let f = hello(Some("a.b"));
        assert_eq!(apply(&f, &TlsMod::default(), &f, &mut 1), f);
    }

    #[test]
    fn the_shipped_google_blob_survives_the_profile_mod() {
        let blob = include_bytes!("../dist/windows/bin/tls_clienthello_www_google_com.bin");
        let m = TlsMod::parse("rnd,dupsid,sni=ya.ru").unwrap();
        let prepared = prepare(blob, &m, &mut 99).unwrap();
        let real = hello_sid(Some("blocked.test"), &[5u8; 32]);
        let out = apply(&prepared, &m.runtime(), &real, &mut 99);
        consistent(&out);
        assert_eq!(sni(&out, &parse(&out).unwrap()), Some("ya.ru"));
        assert_eq!(out[43], 32);
        assert_eq!(&out[44..76], &[5u8; 32], "the Google blob has a 32-byte session id like Chrome's");
    }

    fn key_share(f: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let (_, exts) = extensions(f).unwrap();
        let &(_, p, l) = exts.iter().find(|e| e.0 == 0x0033).expect("key_share");
        let (mut q, d, mut out) = (p + 6, p + 4, Vec::new());
        while q + 4 <= d + l {
            let (g, kl) = (rd16(f, q).unwrap(), rd16(f, q + 2).unwrap());
            out.push((g as u16, f[q + 4..q + 4 + kl].to_vec()));
            q += 4 + kl;
        }
        out
    }

    fn first_u16(f: &[u8], ext: u16, skip: usize) -> u16 {
        let (_, exts) = extensions(f).unwrap();
        let &(_, p, _) = exts.iter().find(|e| e.0 == ext).unwrap();
        rd16(f, p + 4 + skip).unwrap() as u16
    }

    #[test]
    fn refresh_keeps_the_structure_and_redraws_what_a_browser_draws_afresh() {
        use std::collections::HashSet;
        let m = TlsMod::parse("rnd").unwrap();
        let real = hello(Some("blocked.test"));
        let (_, orig_exts) = extensions(DEFAULT_FAKE_TLS).unwrap();
        let mut want: Vec<u16> = orig_exts.iter().map(|e| e.0).filter(|t| !is_grease(*t)).collect();
        want.sort_unstable();
        let (mut orders, mut keys, mut grease_sig_eq_cipher) = (HashSet::new(), HashSet::new(), 0);
        for seed in 1..300u32 {
            let out = apply(DEFAULT_FAKE_TLS, &m, &real, &mut seed.wrapping_mul(7919));
            consistent(&out);
            assert_eq!(out.len(), DEFAULT_FAKE_TLS.len());
            assert_eq!(sni(&out, &parse(&out).unwrap()), Some("www.microsoft.com"));
            let (_, exts) = extensions(&out).unwrap();
            let types: Vec<u16> = exts.iter().map(|e| e.0).collect();
            let mut plain: Vec<u16> = types.iter().copied().filter(|t| !is_grease(*t)).collect();
            plain.sort_unstable();
            assert_eq!(plain, want, "no extension lost or added");
            assert!(is_grease(types[0]) && *types.last().unwrap() == 0x0015, "GREASE first, padding last");
            let greases: Vec<u16> = types.iter().copied().filter(|t| is_grease(*t)).collect();
            assert_eq!(greases.len(), 2);
            assert_ne!(greases[0], greases[1], "BoringSSL never repeats the extension GREASE");
            // the key share reuses the GROUP value; the signature-algorithm value is its own draw
            let ks = key_share(&out);
            assert!(is_grease(ks[0].0));
            assert_eq!(ks[0].0, first_u16(&out, 0x000a, 2), "group list and key share agree");
            assert_eq!(ks[1].0, 0x001d);
            let cipher = rd16(&out, 44 + out[43] as usize + 2).unwrap() as u16;
            grease_sig_eq_cipher += usize::from(first_u16(&out, 0x000d, 2) == cipher);
            keys.insert(ks[1].1.clone());
            orders.insert(types);
        }
        assert!(orders.len() > 250, "{} extension orders in 299 hellos", orders.len());
        assert_eq!(keys.len(), 299, "a new x25519 key every time");
        assert!(grease_sig_eq_cipher < 50, "independent draws agree 1 time in 16, not always ({grease_sig_eq_cipher})");
    }

    #[test]
    fn refresh_leaves_a_firefox_shaped_or_broken_blob_alone_apart_from_keys() {
        let m = TlsMod::parse("rnd").unwrap();
        // no GREASE first: nothing is reordered or re-rolled
        let f = hello_sid(Some("www.example.com"), &[1u8; 32]);
        let out = apply(&f, &m, &f, &mut 5);
        consistent(&out);
        let (a, b) = (extensions(&f).unwrap().1, extensions(&out).unwrap().1);
        assert_eq!(a.iter().map(|e| e.0).collect::<Vec<_>>(), b.iter().map(|e| e.0).collect::<Vec<_>>());
        // garbage and truncated blobs pass through unchanged
        for bad in [vec![0x16, 3, 1, 0, 3, 1, 0, 0], DEFAULT_FAKE_TLS[..300].to_vec()] {
            let mut x = bad.clone();
            refresh(&mut x, &mut 1);
            assert_eq!(x, bad);
        }
    }

    #[test]
    fn every_shipped_blob_survives_a_refresh_with_its_lengths_and_name_intact() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/dist/windows/bin");
        let m = TlsMod::parse("rnd,dupsid").unwrap();
        let real = hello_sid(Some("blocked.test"), &[5u8; 32]);
        let mut n = 0;
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with("tls_clienthello_") {
                continue;
            }
            let blob = std::fs::read(e.path()).unwrap();
            let h = parse(&blob).unwrap_or_else(|| panic!("{name} is a hello"));
            let before = sni(&blob, &h).map(str::to_owned);
            let out = apply(&blob, &m, &real, &mut 31337);
            assert_eq!(out.len(), blob.len(), "{name}");
            consistent(&out);
            assert_eq!(sni(&out, &parse(&out).unwrap()).map(str::to_owned), before, "{name}");
            assert_ne!(out, blob, "{name} is drawn anew");
            n += 1;
        }
        assert!(n >= 5, "only {n} blobs found");
    }
}
