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

//! Traffic masking: decoy packets that look like a real browser's, not like a tool's.
//!
//! A desync strategy sends fake packets in front of (or between) the real ones. A fake that is
//! the same byte string for every connection is a signature in its own right: one fixed
//! ClientHello with one fixed key share, one fixed ECH blob, one SNI, repeated thousands of times
//! from one address, is exactly what a filter that has seen the tool can learn to recognise
//! (the project is open, so the filter can read it too). With `--nf-mask=<hosts>` the engine
//! builds every fake from scratch instead:
//!
//!   * TLS: a ClientHello shaped like Chrome's (GREASE values, extensions in a fresh random order,
//!     as Chrome has done since version 110) or like Firefox's (fixed order, its own cipher and
//!     group lists), with a new Random, session id, key shares and ECH GREASE blob each time and
//!     the server name taken at random from the host list;
//!   * QUIC: a real, correctly encrypted Initial packet (new connection id, new keys, header
//!     protection applied) whose CRYPTO frame carries such a hello, padded to the size the browser
//!     pads to, so a filter that decrypts Initials reads an ordinary HTTP/3 handshake;
//!   * HTTP: a browser-like GET with a Host from the list and a current-looking User-Agent.
//!
//! What this is not: the real traffic is not touched or tunnelled by it. The real handshake is
//! the browser's own and already looks like web traffic; masking only makes the *decoys* sent
//! around it indistinguishable from other people's. It is a statistical mask, not a proof against
//! a filter that compares the decoy with the connection that follows it.
//!
//! Only the built-in (Windows) engine builds masked fakes. On Linux the `--nf-*` arguments are
//! stripped before nfqws starts (`nftrules::split_args`), and nfqws sends the strategy's static
//! fakes: the strategy still works, it is just not masked.

use crate::crypto::{Aes128, aes128_gcm_encrypt};
use crate::quic_sni::initial_keys;

/// The engine's per-packet generator: xorshift32 for cheap, cache-friendly state that the unit tests
/// can seed, whitened in production with the operating-system-seeded ChaCha20 of [`crate::rng`].
/// A bare xorshift32 behind a clock seed is a fingerprint (see the notes in `rng.rs`): the XOR with an
/// independent secret stream makes every output uniform and unpredictable, whatever the seed was.
pub fn next32(r: &mut u32) -> u32 {
    let mut x = *r | 1;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *r = x;
    whiten(x)
}

#[cfg(not(test))]
#[inline]
fn whiten(x: u32) -> u32 {
    x ^ crate::rng::next_u32()
}

/// Unit tests need reproducible fakes; the secure path is tested in `rng.rs` and by `whitening_*` below.
#[cfg(test)]
#[inline]
fn whiten(x: u32) -> u32 {
    x
}

pub fn below(r: &mut u32, n: usize) -> usize {
    (next32(r) >> 8) as usize % n.max(1)
}

fn fill(r: &mut u32, out: &mut [u8]) {
    for b in out {
        *b = (next32(r) >> 11) as u8;
    }
}

pub(crate) fn random_bytes(r: &mut u32, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    fill(r, &mut v);
    v
}

/// Which browser a fake imitates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    Firefox,
}

/// The masking settings of one rule: the host names fakes may carry and, optionally, a browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mask {
    pub hosts: Vec<String>,
    /// `None`: a browser is chosen at random for every fake (a mixed population, like real life).
    pub browser: Option<Browser>,
    /// `ech` in the list: add an ECH GREASE extension. Off by default: TSPU has dropped every ClientHello that
    /// carries both an ECH extension and an SNI on Cloudflare ranges since November 2024 (FBK report, 2026), and
    /// the Chromium 158 capture in `tools/verify_fakes.py` sends none either.
    pub ech: bool,
    /// `pq` in the list: a Chrome QUIC fake carries the X25519MLKEM768 key share like real Chrome 158 and so
    /// travels in two datagrams. Off by default (one datagram, a smaller burst). TLS fakes never carry it:
    /// a 1.7 KB hello does not fit into one TCP segment.
    pub pq: bool,
}

pub const MAX_HOSTS: usize = 64;

fn valid_host(h: &str) -> bool {
    h.len() >= 4
        && h.len() <= 100
        && h.contains('.')
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

impl Mask {
    /// `a.example,b.example` plus optionally `chrome`, `firefox` or `mixed`, `ech`, `pq` anywhere in the list.
    pub fn parse(s: &str) -> Result<Mask, String> {
        let mut hosts = Vec::new();
        let mut browser = None;
        let (mut ech, mut pq) = (false, false);
        for item in s.split(',').map(|i| i.trim().to_ascii_lowercase()).filter(|i| !i.is_empty()) {
            match item.as_str() {
                "chrome" => browser = Some(Browser::Chrome),
                "firefox" => browser = Some(Browser::Firefox),
                "mixed" => browser = None,
                "ech" => ech = true,
                "pq" => pq = true,
                _ if valid_host(&item) => hosts.push(item),
                _ => return Err(format!("bad host name \"{item}\" in --nf-mask")),
            }
        }
        if hosts.is_empty() || hosts.len() > MAX_HOSTS {
            return Err(format!("--nf-mask needs 1..{MAX_HOSTS} host names"));
        }
        Ok(Mask { hosts, browser, ech, pq })
    }

    pub fn host(&self, r: &mut u32) -> &str {
        &self.hosts[below(r, self.hosts.len())]
    }

    fn browser(&self, r: &mut u32) -> Browser {
        self.browser.unwrap_or(if below(r, 100) < 65 { Browser::Chrome } else { Browser::Firefox })
    }
}

// ----------------------------------------------------------------------------- ClientHello

fn put16(v: &mut Vec<u8>, x: usize) {
    v.extend_from_slice(&(x as u16).to_be_bytes());
}

fn ext(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + body.len());
    v.extend_from_slice(&ty.to_be_bytes());
    put16(&mut v, body.len());
    v.extend_from_slice(body);
    v
}

/// A 2-byte length followed by the 16-bit items.
fn list16(items: &[u16]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + items.len() * 2);
    put16(&mut v, items.len() * 2);
    for i in items {
        v.extend_from_slice(&i.to_be_bytes());
    }
    v
}

/// RFC 8701 GREASE value: 0x0A0A, 0x1A1A, ... 0xFAFA.
pub(crate) fn grease(r: &mut u32) -> u16 {
    below(r, 16) as u16 * 0x1010 + 0x0A0A
}

fn server_name(host: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(5 + host.len());
    put16(&mut b, 3 + host.len());
    b.push(0);
    put16(&mut b, host.len());
    b.extend_from_slice(host.as_bytes());
    ext(0, &b)
}

/// An outer ECH extension with random contents: what browsers send when they have no ECH
/// configuration for the server ("GREASE ECH").
fn ech_grease(r: &mut u32, payload_len: usize) -> Vec<u8> {
    let mut b = vec![0, 0, 1, 0, 1, next32(r) as u8];
    put16(&mut b, 32);
    b.extend(random_bytes(r, 32));
    put16(&mut b, payload_len);
    b.extend(random_bytes(r, payload_len));
    ext(0xfe0d, &b)
}

pub(crate) fn x25519_share(r: &mut u32) -> Vec<u8> {
    let mut v = vec![0x00, 0x1d, 0x00, 0x20];
    v.extend(random_bytes(r, 32));
    v
}

fn alpn(protos: &[&str]) -> Vec<u8> {
    let mut b = Vec::new();
    put16(&mut b, protos.iter().map(|p| 1 + p.len()).sum());
    for p in protos {
        b.push(p.len() as u8);
        b.extend_from_slice(p.as_bytes());
    }
    ext(0x0010, &b)
}

fn varint(v: &mut Vec<u8>, x: u64) {
    match x {
        0..=0x3f => v.push(x as u8),
        0x40..=0x3fff => v.extend_from_slice(&(0x4000 | x as u16).to_be_bytes()),
        0x4000..=0x3fff_ffff => v.extend_from_slice(&(0x8000_0000 | x as u32).to_be_bytes()),
        _ => v.extend_from_slice(&(0xC000_0000_0000_0000 | x).to_be_bytes()),
    }
}

fn tparam(out: &mut Vec<u8>, id: u64, val: &[u8]) {
    varint(out, id);
    varint(out, val.len() as u64);
    out.extend_from_slice(val);
}

fn tparam_int(out: &mut Vec<u8>, id: u64, val: u64) {
    let mut v = Vec::new();
    varint(&mut v, val);
    tparam(out, id, &v);
}

/// A GREASE QUIC version (RFC 9000 section 15): every byte has the form 0x?a.
fn grease_version(r: &mut u32) -> u32 {
    (next32(r) & 0xf0f0_f0f0) | 0x0a0a_0a0a
}

/// `quic_transport_parameters`. Chrome 158 (quiche), as captured from a real Chromium by
/// `tools/verify_fakes.py`: the usual limits, `max_datagram_frame_size`, Google's `0x3128` ("ORIG"),
/// `version_information` with a GREASE version in a random place, one GREASE parameter whose id is a
/// large 62-bit number, and, new since 2025, ALL of them in a fresh random order for every connection.
/// Firefox (neqo) keeps its fixed order.
fn quic_params(b: Browser, scid: &[u8], r: &mut u32) -> Vec<u8> {
    let mut p = Vec::new();
    match b {
        Browser::Chrome => {
            let mut items: Vec<Vec<u8>> = Vec::new();
            let mut one = |id: u64, val: &[u8]| {
                let mut v = Vec::new();
                tparam(&mut v, id, val);
                items.push(v);
            };
            let int = |x: u64| {
                let mut v = Vec::new();
                varint(&mut v, x);
                v
            };
            one(0x01, &int(30_000));
            one(0x03, &int(1472));
            one(0x04, &int(15_728_640));
            one(0x05, &int(6_291_456));
            one(0x06, &int(6_291_456));
            one(0x07, &int(6_291_456));
            one(0x08, &int(100));
            one(0x09, &int(103));
            one(0x0f, scid);
            one(0x20, &int(65_536));
            one(0x3128, b"ORIG");
            let (g, v1) = (grease_version(r), 1u32);
            let (first, second) = if next32(r) & 0x100 == 0 { (g, v1) } else { (v1, g) };
            let mut vi = v1.to_be_bytes().to_vec();
            vi.extend_from_slice(&first.to_be_bytes());
            vi.extend_from_slice(&second.to_be_bytes());
            one(0x11, &vi);
            // 27 + 31 * N, N up to (2^62 - 28) / 31: an 8-byte varint like the ones Chrome sends
            let n = (((next32(r) as u64) << 32) | next32(r) as u64) % (((1u64 << 62) - 28) / 31);
            let len = 4 + below(r, 9);
            let junk = random_bytes(r, len);
            one(27 + 31 * n, &junk);
            shuffle(&mut items, r);
            for i in items {
                p.extend(i);
            }
        }
        Browser::Firefox => {
            tparam_int(&mut p, 0x01, 30_000);
            tparam_int(&mut p, 0x04, 25_165_824);
            tparam_int(&mut p, 0x05, 12_582_912);
            tparam_int(&mut p, 0x06, 1_048_576);
            tparam_int(&mut p, 0x07, 1_048_576);
            tparam_int(&mut p, 0x08, 16);
            tparam_int(&mut p, 0x09, 16);
            tparam_int(&mut p, 0x0e, 8);
            tparam(&mut p, 0x0f, scid);
            let n = below(r, 4) + 1;
            tparam(&mut p, 27 + 31 * (1 + below(r, 400) as u64), &random_bytes(r, n));
        }
    }
    ext(0x0039, &p)
}

/// Fisher-Yates.
pub(crate) fn shuffle<T>(v: &mut [T], r: &mut u32) {
    for i in (1..v.len()).rev() {
        v.swap(i, below(r, i + 1));
    }
}

/// X25519MLKEM768 (TLS group 0x11EC, the default hybrid of Chrome since 131 and Firefox since 132).
pub const X25519_MLKEM768: u16 = 0x11ec;

/// An ML-KEM-768 encapsulation key look-alike: 3 x 256 coefficients below q = 3329, packed 12 bits
/// each (1152 bytes), then a 32-byte seed. A receiver that runs the FIPS 203 modulus check on it
/// (a filter could) finds every coefficient in range, like in a real key.
pub(crate) fn mlkem768_key(r: &mut u32) -> Vec<u8> {
    let mut k = Vec::with_capacity(1184);
    for _ in 0..384 {
        let a = (next32(r) >> 8) % 3329;
        let b = (next32(r) >> 8) % 3329;
        k.push(a as u8);
        k.push(((a >> 8) | ((b & 0xf) << 4)) as u8);
        k.push((b >> 4) as u8);
    }
    k.extend(random_bytes(r, 32));
    k
}

/// The `trust_anchors` extension (TLS Trust Anchor Identifiers, draft-ietf-tls-trust-anchor-ids,
/// experimental code point 0xCA34) exactly as Chromium 158 sends it: a fixed list of trust anchor ids
/// of its root store. Real Chrome of this version sends these 186 bytes in every ClientHello, TCP and QUIC.
const TAI_EXT: u16 = 0xca34;
static CHROME_TAI: &[u8] = &[
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79,
    0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09,
    0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

/// The handshake message (type 1 and its 3-byte length, no record header) of a ClientHello for
/// `host`. `quic_scid` is `Some` for the hello inside a QUIC Initial: TLS 1.3 only, ALPN h3, no
/// session id, transport parameters, as the browsers' HTTP/3 stacks send it. `ech`: add ECH GREASE;
/// `pq`: add the X25519MLKEM768 share (QUIC only, see [`Mask::pq`]).
pub fn client_hello(b: Browser, host: &str, quic_scid: Option<&[u8]>, ech: bool, pq: bool, r: &mut u32) -> Vec<u8> {
    let quic = quic_scid.is_some();
    let pq = pq && quic;
    let mut random = [0u8; 32];
    fill(r, &mut random);

    let (ciphers, exts): (Vec<u16>, Vec<u8>) = match b {
        Browser::Chrome if quic => {
            // Chrome's HTTP/3 stack sends no GREASE at all (captured from Chromium 158)
            let groups: &[u16] = if pq { &[X25519_MLKEM768, 0x001d, 0x0017, 0x0018] } else { &[0x001d, 0x0017, 0x0018] };
            let mut shares = Vec::new();
            if pq {
                shares.extend_from_slice(&X25519_MLKEM768.to_be_bytes());
                put16(&mut shares, 1216);
                shares.extend(mlkem768_key(r));
                shares.extend(random_bytes(r, 32));
            }
            shares.extend(x25519_share(r));
            let mut keyshare = vec![];
            put16(&mut keyshare, shares.len());
            keyshare.extend(shares);
            let mut mid: Vec<Vec<u8>> = vec![
                server_name(host),
                ext(0x000a, &list16(groups)),
                ext(0x000d, &list16(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201])),
                ext(0x0033, &keyshare),
                ext(0x002d, &[1, 1]),
                ext(0x001b, &[2, 0, 2]),
                ext(0x002b, &[2, 3, 4]),
                alpn(&["h3"]),
                ext(0x44cd, &[0, 3, 2, b'h', b'3']),
                ext(TAI_EXT, CHROME_TAI),
                quic_params(b, quic_scid.unwrap_or(&[]), r),
            ];
            if ech {
                let ech_len = [144, 176, 208, 240][below(r, 4)];
                mid.push(ech_grease(r, ech_len));
            }
            shuffle(&mut mid, r);
            (vec![0x1301, 0x1302, 0x1303], mid.concat())
        }
        Browser::Chrome => {
            // BoringSSL draws one GREASE value per role, independently (checked against the real
            // Chromium capture in `src/data/chromium_tls_hello.bin`): cipher, group, signature
            // algorithm, version, two extensions. The key share reuses the GROUP value, so the group
            // list and the key share must agree, while the signature algorithm one must not copy the
            // cipher one. (This builder used to get both of those wrong: 15 hellos in 16 differed from
            // Chrome in a way a two-line filter could test.)
            let (g_cs, g_grp, g_sig, g_ver) = (grease(r), grease(r), grease(r), grease(r));
            let g_ks = g_grp;
            let g1 = grease(r);
            let mut g2 = grease(r);
            if g2 == g1 {
                g2 ^= 0x1010; // Chrome never sends the same GREASE extension type twice
            }
            let mut ciphers = vec![g_cs, 0x1301, 0x1302, 0x1303];
            let mut keyshare = vec![];
            put16(&mut keyshare, 5 + 36);
            keyshare.extend_from_slice(&g_ks.to_be_bytes());
            keyshare.extend_from_slice(&[0, 1, 0]);
            keyshare.extend(x25519_share(r));
            let sigalgs = list16(&[g_sig, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]);
            let mut mid: Vec<Vec<u8>> = vec![
                server_name(host),
                ext(0x000a, &list16(&[g_grp, 0x001d, 0x0017, 0x0018])),
                ext(0x000d, &sigalgs),
                ext(0x0033, &keyshare),
                ext(0x002d, &[1, 1]),
                ext(0x001b, &[2, 0, 2]),
                ext(TAI_EXT, CHROME_TAI),
            ];
            if ech {
                let ech_len = [144, 176, 208, 240][below(r, 4)];
                mid.push(ech_grease(r, ech_len));
            }
            ciphers.extend_from_slice(&[0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035]);
            mid.push(ext(0x0017, &[]));
            mid.push(ext(0xff01, &[0]));
            mid.push(ext(0x000b, &[1, 0]));
            mid.push(ext(0x0023, &[]));
            mid.push(alpn(&["h2", "http/1.1"]));
            mid.push(ext(0x0005, &[1, 0, 0, 0, 0]));
            mid.push(ext(0x0012, &[]));
            mid.push(ext(0x002b, &[6, (g_ver >> 8) as u8, g_ver as u8, 3, 4, 3, 3]));
            mid.push(ext(0x44cd, &[0, 3, 2, b'h', b'2']));
            shuffle(&mut mid, r);
            let mut all = ext(g1, &[]);
            for e in mid {
                all.extend(e);
            }
            all.extend(ext(g2, &[0]));
            (ciphers, all)
        }
        Browser::Firefox => {
            let mut keyshare = vec![];
            let mut p256 = vec![0x00, 0x17, 0x00, 0x41, 0x04];
            p256.extend(random_bytes(r, 64));
            let x = x25519_share(r);
            put16(&mut keyshare, x.len() + p256.len());
            keyshare.extend(x);
            keyshare.extend(p256);
            let mut e: Vec<Vec<u8>> = vec![server_name(host)];
            let ciphers;
            if quic {
                ciphers = vec![0x1301, 0x1303, 0x1302];
                e.push(ext(0x000a, &list16(&[0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101])));
                e.push(ext(0x0033, &keyshare));
                e.push(ext(0x002b, &[4, 3, 4, 3, 3]));
                e.push(ext(0x000d, &list16(&[0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201])));
                e.push(alpn(&["h3"]));
                e.push(ext(0x002d, &[1, 1]));
                e.push(ext(0x001c, &[0x40, 0x01]));
                e.push(quic_params(b, quic_scid.unwrap_or(&[]), r));
            } else {
                ciphers = vec![0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
                e.push(ext(0x0017, &[]));
                e.push(ext(0xff01, &[0]));
                e.push(ext(0x000a, &list16(&[0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101])));
                e.push(ext(0x000b, &[1, 0]));
                e.push(ext(0x0023, &[]));
                e.push(alpn(&["h2", "http/1.1"]));
                e.push(ext(0x0005, &[1, 0, 0, 0, 0]));
                e.push(ext(0x0022, &list16(&[0x0403, 0x0503, 0x0603, 0x0203])));
                e.push(ext(0x0012, &[]));
                e.push(ext(0x0033, &keyshare));
                e.push(ext(0x002b, &[4, 3, 4, 3, 3]));
                e.push(ext(0x000d, &list16(&[0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201])));
                e.push(ext(0x002d, &[1, 1]));
                e.push(ext(0x001c, &[0x40, 0x01]));
                e.push(ext(0x001b, &[6, 0, 1, 0, 2, 0, 3]));
            }
            if ech {
                e.push(ech_grease(r, 239));
            }
            (ciphers, e.concat())
        }
    };

    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    if quic {
        body.push(0);
    } else {
        body.push(32);
        body.extend(random_bytes(r, 32));
    }
    put16(&mut body, ciphers.len() * 2);
    for c in &ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);
    put16(&mut body, exts.len());
    body.extend(exts);

    let mut hs = vec![1, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend(body);
    hs
}

// ------------------------------------------------------------------------------- the fakes

/// A masked fake ClientHello (a whole TLS record) for the connection whose real hello is `real`.
/// Like the reference engine's `dupsid` it reuses the real session id when both have the same length, so the
/// fake and the real hello of one connection agree on it.
pub fn tls_fake(m: &Mask, real: &[u8], r: &mut u32) -> Vec<u8> {
    let b = m.browser(r);
    let host = m.host(r).to_owned();
    let hs = client_hello(b, &host, None, m.ech, false, r);
    let mut rec = vec![0x16, 0x03, 0x01];
    put16(&mut rec, hs.len());
    rec.extend(hs);
    if real.len() >= 76 && real[43] == 32 && rec[43] == 32 {
        rec[44..76].copy_from_slice(&real[44..76]);
    }
    rec
}

/// Header, protected payload and header protection of one client Initial (RFC 9001): `payload` is
/// the plaintext frames, `pn` the packet number written with `pn_len` bytes. The keys come from `dcid`.
fn initial_datagram(dcid: &[u8], scid: &[u8], pn: u32, pn_len: usize, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0xC0 | (pn_len as u8 - 1), 0, 0, 0, 1, dcid.len() as u8];
    h.extend_from_slice(dcid);
    h.push(scid.len() as u8);
    h.extend_from_slice(scid);
    h.push(0); // token length
    h.extend_from_slice(&(0x4000 | (pn_len + payload.len() + 16) as u16).to_be_bytes());
    let pn_off = h.len();
    h.extend_from_slice(&pn.to_be_bytes()[4 - pn_len..]);
    let (key, mut iv, hp) = initial_keys(1, dcid);
    for k in 0..4 {
        iv[11 - k] ^= (pn >> (8 * k)) as u8;
    }
    let ct = aes128_gcm_encrypt(&key, &iv, &h, payload);
    let mut d = h;
    d.extend(ct);
    let sample: [u8; 16] = d[pn_off + 4..pn_off + 20].try_into().expect("16 bytes");
    let mask = Aes128::new(&hp).encrypt_block(&sample);
    d[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        d[pn_off + i] ^= mask[1 + i];
    }
    d
}

fn vlen(x: usize) -> usize {
    match x {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        _ => 4,
    }
}

/// Chrome 158 does not send its ClientHello as one CRYPTO frame. It cuts it into pieces of very
/// different sizes (a few bytes to several hundred), spreads them over the datagrams in a random
/// order, and fills what is left of each 1250-byte datagram with a random mix of PING and PADDING
/// frames; packet numbers are 1 or 2 bytes long. (Captured from Chromium 158 by `tools/verify_fakes.py`;
/// it is an anti-censorship measure of Chrome itself, so a filter that reads Initials has to cope with it.)
fn chrome_initials(dcid: &[u8], hs: &[u8], r: &mut u32) -> Vec<Vec<u8>> {
    const TARGET: usize = 1250;
    let overhead = |pn_len: usize| 1 + 4 + 1 + dcid.len() + 1 + 1 + 2 + pn_len + 16;
    // pieces: (offset, length), sizes skewed to small
    let mut pieces = Vec::new();
    let mut off = 0;
    while off < hs.len() {
        let cap = 1 + below(r, 300);
        let n = (1 + below(r, cap)).min(hs.len() - off);
        pieces.push((off, n));
        off += n;
    }
    let frame_len = |(o, n): (usize, usize)| 1 + vlen(o) + vlen(n) + n;
    let total: usize = pieces.iter().map(|p| frame_len(*p)).sum();
    let mut n_dg = 1;
    while total + 40 * n_dg > n_dg * (TARGET - overhead(2)) {
        n_dg += 1;
    }
    let pn_lens: Vec<usize> = (0..n_dg).map(|_| 1 + below(r, 2)).collect();
    let caps: Vec<usize> = pn_lens.iter().map(|l| TARGET - overhead(*l)).collect();
    let mut load = vec![0usize; n_dg];
    let mut assigned: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n_dg];
    shuffle(&mut pieces, r);
    for (i, p) in pieces.into_iter().enumerate() {
        let want = if i < n_dg { i } else { below(r, n_dg) };
        let at = (0..n_dg).map(|k| (want + k) % n_dg).find(|d| load[*d] + frame_len(p) + 24 <= caps[*d]).unwrap_or(want);
        load[at] += frame_len(p);
        assigned[at].push(p);
    }
    let mut out = Vec::new();
    for (i, mine) in assigned.into_iter().enumerate() {
        let mut items: Vec<Vec<u8>> = Vec::new();
        for (o, n) in mine {
            let mut f = vec![0x06];
            varint(&mut f, o as u64);
            varint(&mut f, n as u64);
            f.extend_from_slice(&hs[o..o + n]);
            items.push(f);
        }
        for _ in 0..below(r, 6) {
            items.push(vec![0x01]);
        }
        let used: usize = items.iter().map(Vec::len).sum();
        let mut left = caps[i].saturating_sub(used);
        let runs = (1 + below(r, 5)).min(left);
        for k in 0..runs {
            let n = if k + 1 == runs { left } else { 1 + below(r, left - (runs - k - 1)) };
            items.push(vec![0; n]);
            left -= n;
        }
        shuffle(&mut items, r);
        out.push(initial_datagram(dcid, &[], i as u32, pn_lens[i], &items.concat()));
    }
    out
}

/// The masked fake QUIC Initial(s) for one fake: valid, encrypted with the keys derived from their
/// own random connection id. Firefox: one datagram, one CRYPTO frame, padded to 1357 bytes. Chrome:
/// the layout of Chrome 158 (see [`chrome_initials`]), one datagram of 1250 bytes, or two with `pq`.
pub fn quic_fakes(m: &Mask, r: &mut u32) -> Vec<Vec<u8>> {
    let b = m.browser(r);
    let host = m.host(r).to_owned();
    let mut dcid = [0u8; 8];
    fill(r, &mut dcid);
    match b {
        Browser::Chrome => {
            let hs = client_hello(b, &host, Some(&[]), m.ech, m.pq, r);
            chrome_initials(&dcid, &hs, r)
        }
        Browser::Firefox => {
            let scid = random_bytes(r, 8);
            let hs = client_hello(b, &host, Some(&scid), m.ech, false, r);
            let mut frames = vec![0x06, 0x00];
            varint(&mut frames, hs.len() as u64);
            frames.extend(hs);
            const PN_LEN: usize = 4;
            let fixed = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2 + PN_LEN + 16;
            frames.resize(1357usize.saturating_sub(fixed).max(frames.len()), 0);
            vec![initial_datagram(&dcid, &scid, 0, PN_LEN, &frames)]
        }
    }
}

/// The first datagram of [`quic_fakes`].
pub fn quic_fake(m: &Mask, r: &mut u32) -> Vec<u8> {
    quic_fakes(m, r).swap_remove(0)
}

/// Names that decoys built by the adaptive layer (a rule without `--nf-mask`) may carry: large,
/// unblocked sites that say nothing about the user or the site really being opened. Wide on purpose:
/// a pool of five names repeated thousands of times is a pattern of its own.
const DECOY_POOL: &str = "ya.ru,yandex.ru,vk.com,ok.ru,mail.ru,dzen.ru,rutube.ru,gosuslugi.ru,ozon.ru,wildberries.ru,avito.ru,sberbank.ru,2gis.ru,kinopoisk.ru,hh.ru,mos.ru,www.google.com,www.microsoft.com,www.apple.com,www.bing.com,www.wikipedia.org,www.amazon.com,www.youtube.com,www.linkedin.com";

/// The built-in decoy mask (mixed browsers, [`DECOY_POOL`]).
pub fn decoy_pool() -> &'static Mask {
    static M: std::sync::OnceLock<Mask> = std::sync::OnceLock::new();
    M.get_or_init(|| Mask::parse(DECOY_POOL).expect("the built-in pool is valid"))
}

/// Names the default HTTP fake (a rule without `--nf-mask`) draws from: large public sites, so that
/// the decoy says nothing about the user or about the site really being opened.
const DEFAULT_HTTP_HOSTS: &str = "ya.ru,vk.com,mail.ru,www.google.com,www.microsoft.com";

/// The default fake HTTP request, built anew for every connection.
pub fn default_http_fake(r: &mut u32) -> Vec<u8> {
    static MASK: std::sync::OnceLock<Mask> = std::sync::OnceLock::new();
    http_fake(MASK.get_or_init(|| Mask::parse(DEFAULT_HTTP_HOSTS).expect("the built-in pool is valid")), r)
}

/// A fake HTTP request in the shape of a current browser's first visit: its header order, no cookies,
/// no referrer, nothing copied from the real request, and small enough for one segment.
pub fn http_fake(m: &Mask, r: &mut u32) -> Vec<u8> {
    let b = m.browser(r);
    let host = m.host(r).to_owned();
    match b {
        Browser::Chrome => {
            let v = 155 + below(r, 4);
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\nAccept-Encoding: gzip, deflate\r\nAccept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7\r\n\r\n")
        }
        Browser::Firefox => {
            let v = 152 + below(r, 4);
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{v}.0) Gecko/20100101 Firefox/{v}.0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\nPriority: u=0, i\r\n\r\n")
        }
    }
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls;
    use std::collections::HashSet;

    struct Parsed {
        sid: Vec<u8>,
        ciphers: Vec<u16>,
        exts: Vec<(u16, Vec<u8>)>,
    }

    /// Walks a handshake message and fails on any length that does not add up.
    fn parse_hs(hs: &[u8]) -> Parsed {
        assert_eq!(hs[0], 1, "ClientHello");
        assert_eq!(((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize, hs.len() - 4, "handshake length");
        assert_eq!(&hs[4..6], &[3, 3]);
        let sl = hs[38] as usize;
        let sid = hs[39..39 + sl].to_vec();
        let mut o = 39 + sl;
        let cl = u16::from_be_bytes([hs[o], hs[o + 1]]) as usize;
        let ciphers = (0..cl / 2).map(|i| u16::from_be_bytes([hs[o + 2 + 2 * i], hs[o + 3 + 2 * i]])).collect();
        o += 2 + cl;
        assert_eq!(&hs[o..o + 2], &[1, 0], "null compression only");
        o += 2;
        let el = u16::from_be_bytes([hs[o], hs[o + 1]]) as usize;
        o += 2;
        assert_eq!(o + el, hs.len(), "extensions run to the end");
        let mut exts = Vec::new();
        while o < hs.len() {
            let t = u16::from_be_bytes([hs[o], hs[o + 1]]);
            let l = u16::from_be_bytes([hs[o + 2], hs[o + 3]]) as usize;
            exts.push((t, hs[o + 4..o + 4 + l].to_vec()));
            o += 4 + l;
        }
        assert_eq!(o, hs.len());
        Parsed { sid, ciphers, exts }
    }

    fn is_grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
    }

    fn mask(spec: &str) -> Mask {
        Mask::parse(spec).unwrap()
    }

    #[test]
    fn the_mask_argument_is_parsed_and_validated() {
        let m = Mask::parse("Chrome, ya.ru,vk.com").unwrap();
        assert_eq!(m.browser, Some(Browser::Chrome));
        assert_eq!(m.hosts, ["ya.ru", "vk.com"]);
        assert_eq!(Mask::parse("firefox,mail.ru,mixed").unwrap().browser, None);
        for bad in ["", "chrome", "nodot", "a..ru", "-a.ru", "a-.ru", "a b.ru", "ya.ru/x", "ya.ru:443", "é.ru"] {
            assert!(Mask::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Mask::parse(&(0..65).map(|i| format!("h{i}.ru")).collect::<Vec<_>>().join(",")).is_err());
    }

    #[test]
    fn grease_values_are_valid() {
        let mut r = 1;
        for _ in 0..500 {
            assert!(is_grease(grease(&mut r)));
        }
    }

    /// The extension set of the first TCP ClientHello of Chromium 158.0.8127 (captured on 2026-12-10 by
    /// `tools/verify_fakes.py`), GREASE left out.
    const CHROMIUM_158_TCP_EXTS: [u16; 16] = [0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0012, 0x000d, 0x0033, 0x002d, 0x002b, 0x001b, 0x44cd, 0xca34];

    #[test]
    fn a_chrome_hello_is_well_formed_and_shaped_like_chromes() {
        let m = mask("chrome,ya.ru,vk.com,mail.ru");
        let mut r = 7;
        for _ in 0..200 {
            let rec = tls_fake(&m, &[], &mut r);
            assert_eq!(&rec[..3], &[0x16, 3, 1]);
            assert_eq!(u16::from_be_bytes([rec[3], rec[4]]) as usize, rec.len() - 5, "record length");
            assert!(rec.len() < 1400, "fits one segment");
            let p = parse_hs(&rec[5..]);
            assert_eq!(p.sid.len(), 32);
            assert!(is_grease(p.ciphers[0]) && p.ciphers[1..4] == [0x1301, 0x1302, 0x1303] && p.ciphers.len() == 16);
            let types: Vec<u16> = p.exts.iter().map(|e| e.0).collect();
            assert_eq!(types.iter().collect::<HashSet<_>>().len(), types.len(), "no extension twice");
            assert!(is_grease(types[0]) && is_grease(*types.last().unwrap()) && types[0] != *types.last().unwrap(), "GREASE first and last");
            // exactly the extensions Chromium 158 sends: nothing missing, nothing extra (no ECH by default)
            let mut plain: Vec<u16> = types.iter().copied().filter(|t| !is_grease(*t)).collect();
            plain.sort_unstable();
            let mut want = CHROMIUM_158_TCP_EXTS.to_vec();
            want.sort_unstable();
            assert_eq!(plain, want, "extension set of Chromium 158");
            // the engine's own parser finds the name, and it is one of ours
            let h = tls::parse(&rec).expect("parsed by the engine");
            assert!(m.hosts.iter().any(|x| Some(x.as_str()) == tls::sni(&rec, &h)));
            // GREASE in groups / versions / key share is the same kind of value
            let get = |t: u16| &p.exts.iter().find(|e| e.0 == t).unwrap().1;
            assert!(is_grease(u16::from_be_bytes([get(0x000a)[2], get(0x000a)[3]])));
            assert!(is_grease(u16::from_be_bytes([get(0x002b)[1], get(0x002b)[2]])));
            assert_eq!(get(0xca34), CHROME_TAI, "trust_anchors as in Chromium 158");
        }
    }

    #[test]
    fn ech_grease_is_only_added_when_asked_for() {
        for (spec, browser_ech_len) in [("chrome,ya.ru,ech", None), ("firefox,ya.ru,ech", Some(42 + 239))] {
            let m = mask(spec);
            let mut r = 17;
            for _ in 0..60 {
                let p = parse_hs(&tls_fake(&m, &[], &mut r)[5..]);
                let ech = &p.exts.iter().find(|e| e.0 == 0xfe0d).expect("ECH GREASE on request").1;
                match browser_ech_len {
                    Some(n) => assert_eq!(ech.len(), n),
                    None => assert!([42 + 144, 42 + 176, 42 + 208, 42 + 240].contains(&ech.len()), "ECH GREASE length {}", ech.len()),
                }
            }
        }
        for spec in ["chrome,ya.ru", "firefox,ya.ru", "ya.ru"] {
            let m = mask(spec);
            let mut r = 18;
            for _ in 0..60 {
                assert!(!parse_hs(&tls_fake(&m, &[], &mut r)[5..]).exts.iter().any(|e| e.0 == 0xfe0d), "{spec}");
                for d in quic_fakes(&m, &mut r) {
                    let mut c = crate::quic_sni::Crypto::default();
                    assert!(c.feed(&crate::quic_sni::decrypt_initial(&d).unwrap()));
                    let _ = c; // the QUIC side is checked in the Initial tests below
                }
            }
        }
    }

    #[test]
    fn chrome_orders_its_extensions_differently_every_time_but_never_the_ends() {
        let m = mask("chrome,ya.ru");
        let mut orders = HashSet::new();
        let mut r = 99;
        for _ in 0..60 {
            let rec = tls_fake(&m, &[], &mut r);
            let p = parse_hs(&rec[5..]);
            orders.insert(p.exts.iter().map(|e| if is_grease(e.0) { 0 } else { e.0 }).collect::<Vec<_>>());
        }
        assert!(orders.len() > 50, "only {} distinct orders in 60 hellos", orders.len());
    }

    #[test]
    fn nothing_that_should_be_random_repeats() {
        let m = mask("chrome,ya.ru");
        let mut r = 5;
        let a = parse_hs(&tls_fake(&m, &[], &mut r)[5..]);
        let b = parse_hs(&tls_fake(&m, &[], &mut r)[5..]);
        assert_ne!(a.sid, b.sid);
        let ks = |p: &Parsed| p.exts.iter().find(|e| e.0 == 0x0033).unwrap().1.clone();
        assert_ne!(ks(&a), ks(&b), "key share");
        let m = mask("chrome,ya.ru,ech");
        let ech = |p: &Parsed| p.exts.iter().find(|e| e.0 == 0xfe0d).unwrap().1.clone();
        let (a, b) = (parse_hs(&tls_fake(&m, &[], &mut r)[5..]), parse_hs(&tls_fake(&m, &[], &mut r)[5..]));
        assert_ne!(ech(&a)[6..38], ech(&b)[6..38], "ECH enc");
    }

    #[test]
    fn a_firefox_hello_keeps_firefoxs_fixed_order_and_lists() {
        let m = mask("firefox,ya.ru,vk.com");
        let mut r = 3;
        let mut order = None;
        for _ in 0..50 {
            let rec = tls_fake(&m, &[], &mut r);
            let p = parse_hs(&rec[5..]);
            assert_eq!(p.ciphers.len(), 17);
            assert!(!p.ciphers.iter().any(|c| is_grease(*c)) && !p.exts.iter().any(|e| is_grease(e.0)), "Firefox sends no GREASE");
            let types: Vec<u16> = p.exts.iter().map(|e| e.0).collect();
            assert_eq!(types[0], 0);
            assert_eq!(*order.get_or_insert(types.clone()), types, "fixed order");
            assert_eq!(p.exts.iter().find(|e| e.0 == 0x0033).unwrap().1.len(), 2 + 36 + 69, "x25519 + secp256r1 shares");
            assert!(!p.exts.iter().any(|e| e.0 == 0xfe0d), "no ECH unless asked for");
        }
    }

    #[test]
    fn grease_roles_are_drawn_like_boringssl_does_it() {
        let m = mask("chrome,ya.ru");
        let mut r = 1;
        let (mut sig_is_cipher, mut ext_same) = (0, 0);
        for _ in 0..400 {
            let rec = tls_fake(&m, &[], &mut r);
            let p = parse_hs(&rec[5..]);
            let get = |t: u16| &p.exts.iter().find(|e| e.0 == t).unwrap().1;
            let u = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
            assert_eq!(u(&get(0x000a)[2..]), u(&get(0x0033)[2..]), "the key share carries the group list's GREASE value");
            sig_is_cipher += usize::from(u(&get(0x000d)[2..]) == p.ciphers[0]);
            let t: Vec<u16> = p.exts.iter().map(|e| e.0).collect();
            ext_same += usize::from(t[0] == *t.last().unwrap());
        }
        assert!(sig_is_cipher < 60, "{sig_is_cipher} of 400: independent draws agree about 1 time in 16");
        assert_eq!(ext_same, 0);
    }

    #[test]
    fn the_builtin_decoy_pool_is_wide_and_valid() {
        let p = decoy_pool();
        assert!(p.hosts.len() >= 20 && p.browser.is_none() && !p.ech);
    }

    #[test]
    fn the_server_name_is_drawn_from_the_whole_pool() {
        let m = mask("ya.ru,vk.com,mail.ru,ozon.ru");
        let mut r = 11;
        let mut seen = HashSet::new();
        for _ in 0..80 {
            let rec = tls_fake(&m, &[], &mut r);
            let h = tls::parse(&rec).unwrap();
            seen.insert(tls::sni(&rec, &h).unwrap().to_owned());
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    #[test]
    fn the_session_id_follows_the_real_hello_when_it_has_the_same_length() {
        let m = mask("chrome,ya.ru");
        let real = tls::tests::hello_sid(Some("blocked.test"), &[0x77; 32]);
        let rec = tls_fake(&m, &real, &mut 1);
        assert_eq!(&rec[44..76], &[0x77; 32]);
        let short = tls::tests::hello_sid(Some("blocked.test"), &[0x77; 8]);
        let rec = tls_fake(&m, &short, &mut 1);
        assert_ne!(&rec[44..76], &[0x77; 32][..]);
    }

    /// Extension types of the first QUIC ClientHello of Chromium 158.0.8127 (captured 2026-12-10): no GREASE, no ECH.
    const CHROMIUM_158_QUIC_EXTS: [u16; 11] = [0x0000, 0x000a, 0x000d, 0x0033, 0x002d, 0x001b, 0x002b, 0x0010, 0x44cd, 0xca34, 0x0039];

    /// What a filter that reads Initials gets out of one fake: the ClientHello reassembled over all
    /// the datagrams, the frame types met, and whether CRYPTO pieces arrived out of order.
    struct Flow {
        hello: Vec<u8>,
        pings: usize,
        out_of_order: bool,
        host: String,
    }

    fn read_flow(ds: &[Vec<u8>]) -> Flow {
        use crate::quic_sni::{Crypto, decrypt_initial};
        let mut c = Crypto::default();
        let (mut pings, mut out_of_order) = (0, false);
        let dcid = ds[0][6..14].to_vec();
        let mut last_off = 0u64;
        for d in ds {
            assert!(crate::quic::is_quic_initial(d), "recognised as a QUIC Initial");
            assert_eq!(&d[6..14], &dcid[..], "one connection id per flow");
            let frames = decrypt_initial(d).expect("decrypts");
            assert!(c.feed(&frames), "the engine's reader accepts the frames");
            let mut o = 0;
            while o < frames.len() {
                match frames[o] {
                    0 => o += 1,
                    1 => {
                        pings += 1;
                        o += 1;
                    }
                    6 => {
                        let (off, n1) = crate::quic::varint(&frames, o + 1).unwrap();
                        let (len, n2) = crate::quic::varint(&frames, o + 1 + n1).unwrap();
                        out_of_order |= off < last_off;
                        last_off = off;
                        o += 1 + n1 + n2 + len as usize;
                    }
                    t => panic!("frame type {t:#x}"),
                }
            }
        }
        assert!(c.complete(), "the whole hello is there");
        let hello = c.prefix();
        let n = 4 + (((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize);
        Flow { hello: hello[..n].to_vec(), pings, out_of_order, host: c.host().expect("a name") }
    }

    #[test]
    fn a_masked_quic_initial_decrypts_with_the_engines_own_reader_and_names_a_pool_host() {
        let m = mask("ya.ru,vk.com,gosuslugi.ru");
        let mut r = 21;
        let mut sizes = HashSet::new();
        let mut dcids = HashSet::new();
        for _ in 0..120 {
            let ds = quic_fakes(&m, &mut r);
            for d in &ds {
                sizes.insert(d.len());
            }
            let f = read_flow(&ds);
            assert!(m.hosts.contains(&f.host), "{}", f.host);
            // the CRYPTO payload is a well-formed ClientHello for QUIC: no session id, h3, parameters
            let p = parse_hs(&f.hello);
            assert!(p.sid.is_empty());
            assert!(p.exts.iter().any(|e| e.0 == 0x0039) && p.exts.iter().any(|e| e.0 == 0x0010 && e.1 == [0, 3, 2, b'h', b'3']));
            dcids.insert(ds[0][6..14].to_vec());
        }
        assert!(sizes.iter().all(|s| *s == 1250 || *s == 1357), "{sizes:?}");
        assert!(dcids.len() > 100, "a new connection id every time");
    }

    #[test]
    fn a_chrome_quic_fake_is_laid_out_like_chromium_158s_initials() {
        let m = mask("chrome,ya.ru,vk.com,gosuslugi.ru");
        let mut r = 33;
        let (mut shuffled, mut with_ping, mut layouts) = (0, 0, HashSet::new());
        for _ in 0..200 {
            let ds = quic_fakes(&m, &mut r);
            assert_eq!(ds.len(), 1, "one datagram without `pq`");
            assert_eq!(ds[0].len(), 1250);
            assert_eq!(ds[0][5], 8, "8-byte destination connection id");
            assert_eq!(ds[0][14], 0, "empty source connection id");
            let f = read_flow(&ds);
            shuffled += f.out_of_order as usize;
            with_ping += (f.pings > 0) as usize;
            let p = parse_hs(&f.hello);
            assert!(p.sid.is_empty());
            assert_eq!(p.ciphers, [0x1301, 0x1302, 0x1303], "no GREASE in Chrome's HTTP/3 hello");
            let mut types: Vec<u16> = p.exts.iter().map(|e| e.0).collect();
            assert!(!types.iter().any(|t| is_grease(*t)));
            layouts.insert(types.clone());
            types.sort_unstable();
            let mut want = CHROMIUM_158_QUIC_EXTS.to_vec();
            want.sort_unstable();
            assert_eq!(types, want, "extension set of Chromium 158 over QUIC");
            let get = |t: u16| &p.exts.iter().find(|e| e.0 == t).unwrap().1;
            assert_eq!(get(0x000a), &[0, 6, 0, 0x1d, 0, 0x17, 0, 0x18], "groups without the hybrid");
            assert_eq!(get(0x002b), &[2, 3, 4]);
            assert_eq!(get(0xca34), CHROME_TAI);
            // transport parameters: the ids Chromium 158 sends, one 62-bit GREASE id, no active_connection_id_limit
            let tp = get(0x0039);
            let (mut o, mut ids) = (0, Vec::new());
            while o < tp.len() {
                let (id, n) = crate::quic::varint(tp, o).unwrap();
                let (len, n2) = crate::quic::varint(tp, o + n).unwrap();
                ids.push(id);
                o += n + n2 + len as usize;
            }
            assert_eq!(o, tp.len());
            let grease: Vec<u64> = ids.iter().copied().filter(|i| i % 31 == 27 && *i > 1 << 40).collect();
            assert_eq!(grease.len(), 1, "{ids:x?}");
            ids.retain(|i| *i < 1 << 40);
            ids.sort_unstable();
            assert_eq!(ids, [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0f, 0x11, 0x20, 0x3128]);
        }
        assert!(shuffled > 100, "CRYPTO pieces out of order in only {shuffled} of 200 flows");
        assert!(with_ping > 100, "PING frames in only {with_ping} of 200 flows");
        assert!(layouts.len() > 150, "extension order repeats: {} layouts in 200", layouts.len());
    }

    #[test]
    fn a_chrome_pq_quic_fake_is_two_datagrams_with_a_valid_looking_mlkem_key() {
        let m = mask("chrome,ya.ru,vk.com,pq");
        let mut r = 44;
        for _ in 0..150 {
            let ds = quic_fakes(&m, &mut r);
            assert_eq!(ds.len(), 2, "like Chromium 158: the hello does not fit one datagram");
            assert!(ds.iter().all(|d| d.len() == 1250));
            let f = read_flow(&ds);
            assert!((1600..1800).contains(&f.hello.len()), "hello of {} bytes (Chromium 158: 1692 and 1698)", f.hello.len());
            let p = parse_hs(&f.hello);
            let get = |t: u16| &p.exts.iter().find(|e| e.0 == t).unwrap().1;
            assert_eq!(get(0x000a), &[0, 8, 0x11, 0xec, 0, 0x1d, 0, 0x17, 0, 0x18]);
            let ks = get(0x0033);
            assert_eq!(ks.len(), 1258, "as in Chromium 158");
            assert_eq!(&ks[..6], &[0x04, 0xe8, 0x11, 0xec, 0x04, 0xc0]);
            let key = &ks[6..6 + 1184];
            for t in key[..1152].chunks(3) {
                let (a, b) = (t[0] as u32 | ((t[1] as u32 & 0xf) << 8), (t[1] as u32 >> 4) | ((t[2] as u32) << 4));
                assert!(a < 3329 && b < 3329, "coefficient out of range");
            }
        }
    }

    #[test]
    fn two_quic_fakes_never_share_bytes_that_a_filter_could_key_on() {
        let m = mask("chrome,ya.ru");
        let mut r = 4;
        let (a, b) = (quic_fake(&m, &mut r), quic_fake(&m, &mut r));
        assert_eq!(a.len(), b.len());
        let same = a.iter().zip(&b).filter(|(x, y)| x == y).count();
        // header bytes (version, lengths) agree; the encrypted body must not
        assert!(same < 40, "{same} identical bytes out of {}", a.len());
    }

    #[test]
    fn the_http_fake_is_a_plausible_request_for_a_pool_host() {
        let m = mask("ya.ru,vk.com");
        let mut r = 8;
        let mut agents = HashSet::new();
        for _ in 0..60 {
            let s = String::from_utf8(http_fake(&m, &mut r)).unwrap();
            assert!(s.starts_with("GET / HTTP/1.1\r\nHost: ") && s.ends_with("\r\n\r\n") && s.len() < 600);
            let host = s.lines().nth(1).unwrap().strip_prefix("Host: ").unwrap();
            assert!(m.hosts.iter().any(|h| h == host));
            agents.insert(s.lines().find(|l| l.starts_with("User-Agent:")).unwrap().to_owned());
        }
        assert!(agents.len() > 5);
        assert!(crate::http::is_request(&http_fake(&m, &mut 1)));
    }

    #[test]
    fn generators_never_panic_and_stay_within_a_packet() {
        let m = mask("a.bc,ya.ru,a-very-long-host-name-for-the-test.example.org");
        for seed in 1..3000u32 {
            let mut r = seed.wrapping_mul(2_654_435_761);
            assert!(tls_fake(&m, &[], &mut r).len() < 1400);
            let q = quic_fake(&m, &mut r);
            assert!(q.len() >= 1200 && q.len() <= 1400);
            assert!(http_fake(&m, &mut r).len() < 700);
        }
    }

    #[test]
    fn building_a_quic_fake_is_cheap() {
        let m = mask("ya.ru,vk.com");
        let t = std::time::Instant::now();
        let mut r = 2;
        for _ in 0..200 {
            std::hint::black_box(quic_fake(&m, &mut r));
        }
        // the engine builds a few per new QUIC flow; even a debug build must stay far from a visible delay
        assert!(t.elapsed().as_millis() < 4000, "{:?} for 200", t.elapsed());
    }

    #[test]
    fn the_default_http_fake_varies_fits_a_segment_and_carries_nothing_personal() {
        let mut r = 1u32;
        let mut seen = HashSet::new();
        for _ in 0..200 {
            let f = default_http_fake(&mut r);
            assert!(crate::http::is_request(&f) && f.len() < 700, "{}", f.len());
            let s = String::from_utf8(f).unwrap();
            assert!(s.ends_with("\r\n\r\n") && s.matches("\r\n\r\n").count() == 1);
            for private in ["Cookie:", "Referer:", "Authorization:", "iana.org"] {
                assert!(!s.contains(private), "{private}");
            }
            seen.insert(s);
        }
        assert!(seen.len() > 20, "{} different requests", seen.len());
    }
}

/// What a real Chromium 158.0.8127.107 sent, saved by `tools/verify_fakes.py --save-fixtures`
/// (to a listener on 127.0.0.1, for `https://www.example-test.org/`). The engine has to read the
/// browsers it protects, not only the fakes it makes.
#[cfg(test)]
mod chromium_fixtures {
    use crate::quic_sni::{Crypto, decrypt_initial, host};
    use crate::tls;

    const HELLO: &[u8] = include_bytes!("data/chromium_tls_hello.bin");
    const FLOW: &[u8] = include_bytes!("data/chromium_quic_flow.bin");

    fn datagrams() -> Vec<Vec<u8>> {
        let (mut v, mut o) = (Vec::new(), 0);
        while o < FLOW.len() {
            let n = u16::from_be_bytes([FLOW[o], FLOW[o + 1]]) as usize;
            v.push(FLOW[o + 2..o + 2 + n].to_vec());
            o += 2 + n;
        }
        v
    }

    #[test]
    fn the_engine_reads_the_name_out_of_a_real_chromium_hello_with_the_post_quantum_share() {
        assert_eq!(HELLO.len(), 1738, "record of a Chromium 158 hello with X25519MLKEM768");
        assert!(tls::is_client_hello(HELLO));
        let h = tls::parse(HELLO).expect("parsed");
        assert_eq!(tls::sni(HELLO, &h), Some("www.example-test.org"));
    }

    #[test]
    fn the_real_chromium_hello_draws_its_grease_the_way_the_generators_assume() {
        let p = &HELLO[5..];
        let sl = p[38] as usize;
        let mut o = 39 + sl;
        let cl = u16::from_be_bytes([p[o], p[o + 1]]) as usize;
        let cipher = u16::from_be_bytes([p[o + 2], p[o + 3]]);
        o += 2 + cl + 2;
        let el = u16::from_be_bytes([p[o], p[o + 1]]) as usize;
        o += 2;
        let (mut group, mut ks, mut sig, mut exts) = (0, 0, 0, Vec::new());
        let end = o + el;
        while o < end {
            let (t, l) = (u16::from_be_bytes([p[o], p[o + 1]]), u16::from_be_bytes([p[o + 2], p[o + 3]]) as usize);
            let d = &p[o + 4..o + 4 + l];
            match t {
                0x000a => group = u16::from_be_bytes([d[2], d[3]]),
                0x0033 => ks = u16::from_be_bytes([d[2], d[3]]),
                0x000d => sig = u16::from_be_bytes([d[2], d[3]]),
                _ => {}
            }
            exts.push(t);
            o += 4 + l;
        }
        let g = |v: u16| v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff;
        assert!(g(cipher) && g(group) && g(sig) && g(exts[0]) && g(*exts.last().unwrap()));
        assert_eq!(group, ks, "BoringSSL: one GREASE value for the group list and the key share");
        assert_ne!(sig, cipher, "...and a separate draw for the signature algorithms");
        assert_ne!(exts[0], *exts.last().unwrap());
    }

    #[test]
    fn the_engine_reassembles_a_real_chromium_quic_hello_cut_into_random_pieces() {
        let ds = datagrams();
        assert_eq!(ds.len(), 2, "Chromium 158 sends the hello in two Initials");
        let mut c = Crypto::default();
        for (i, d) in ds.iter().enumerate() {
            assert_eq!(d.len(), 1250);
            assert!(crate::quic::is_quic_initial(d));
            assert!(c.feed(&decrypt_initial(d).expect("decrypts")), "datagram {i}: PING and PADDING frames and out-of-order CRYPTO pieces are accepted");
        }
        assert!(c.complete());
        assert_eq!(c.host().as_deref(), Some("www.example-test.org"));
        // either datagram alone is only part of the hello: the engine must wait for the second
        assert!(ds.iter().all(|d| host(d).is_none() || host(d).as_deref() == Some("www.example-test.org")));
    }
}
