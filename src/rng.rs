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

//! Unpredictable bytes for decoys.
//!
//! The project is open source, so a filter can read the generator that fills a fake ClientHello's
//! Random, key share, session id, ECH blob or an MD5-option digest. With the old 32-bit xorshift
//! seeded from the clock that is a real weakness twice over: the whole stream has only about 2^30
//! starting points, and consecutive outputs of xorshift are linearly related, so a filter that sees
//! the 32 bytes of one Random can compute every byte that follows (the key share right after it) and
//! check that they really are the continuation. A decoy that passes that test is a decoy by
//! construction.
//!
//! This module is a ChaCha20 (RFC 8439) generator with fast key erasure: every 64-byte block yields
//! the next key (32 bytes) and 32 bytes of output, so a leaked state never reveals earlier output.
//! It is seeded from the operating system and reseeded from it every [`RESEED_BYTES`] of output.
//! No dependencies: `/dev/urandom` on Unix, `SystemFunction036` (the function behind `RtlGenRandom`,
//! in `advapi32`, which the standard library already links) on Windows. If the system refuses (it
//! never does in practice) the seed falls back to clock, pid, thread and address entropy hashed
//! through ChaCha: weaker, never absent, never a panic on the packet path.

use std::sync::Mutex;

/// Output between two reseeds from the operating system.
const RESEED_BYTES: u64 = 1 << 20;

fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The ChaCha20 block function (RFC 8439 section 2.3): 64 bytes as sixteen little-endian words.
pub fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u32; 16] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    init[4..12].copy_from_slice(key);
    init[12] = counter;
    init[13..].copy_from_slice(nonce);
    let mut s = init;
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }
    for (o, i) in s.iter_mut().zip(init) {
        *o = o.wrapping_add(i);
    }
    s
}

#[cfg(unix)]
fn os_fill(buf: &mut [u8]) -> bool {
    use std::io::Read;
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(buf)).is_ok()
}

#[cfg(windows)]
fn os_fill(buf: &mut [u8]) -> bool {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn SystemFunction036(buffer: *mut u8, length: u32) -> u8;
    }
    // SAFETY: `buf` is a valid writable region of exactly `buf.len()` bytes.
    unsafe { SystemFunction036(buf.as_mut_ptr(), buf.len() as u32) != 0 }
}

#[cfg(not(any(unix, windows)))]
fn os_fill(_buf: &mut [u8]) -> bool {
    false
}

/// Last-resort seed: whatever the process can observe about itself, mixed by ChaCha.
fn weak_seed() -> [u8; 32] {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0x9E37_79B9_7F4A_7C15);
    let local = 0u8;
    let addr = &local as *const u8 as usize as u128;
    let mix = t ^ (addr << 64) ^ u128::from(std::process::id()) ^ (std::time::Instant::now().elapsed().as_nanos() << 32);
    let mut key = [0u32; 8];
    for (i, k) in key.iter_mut().enumerate() {
        *k = ((mix >> ((i % 4) * 32)) as u32).rotate_left(i as u32 * 3) ^ 0xA5A5_5A5A_u32.wrapping_mul(i as u32 + 1);
    }
    // the nonce comes from the same observations as the key; only used when the OS has no randomness
    let nonce = [(mix >> 96) as u32 ^ 0x6e66_6e66, (mix >> 64) as u32, mix as u32];
    let b = chacha20_block(&key, 1, &nonce);
    let mut out = [0u8; 32];
    for (i, w) in b[..8].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn fresh_key() -> [u32; 8] {
    let mut k = [0u8; 32];
    if !os_fill(&mut k) {
        k = weak_seed();
    }
    let mut w = [0u32; 8];
    for (i, c) in k.chunks_exact(4).enumerate() {
        w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    w
}

/// ChaCha20 with fast key erasure.
pub struct Csprng {
    key: [u32; 8],
    out: [u32; 8],
    left: usize,
    produced: u64,
    /// Number of blocks made so far; it is the block nonce. The key is replaced after every block
    /// (fast key erasure), so no (key, nonce) pair repeats either way; a counter makes that visible.
    blocks: u64,
}

impl Csprng {
    pub fn from_key(key: [u32; 8]) -> Self {
        Self { key, out: [0; 8], left: 0, produced: 0, blocks: 0 }
    }

    pub fn from_os() -> Self {
        Self::from_key(fresh_key())
    }

    fn refill(&mut self) {
        if self.produced >= RESEED_BYTES {
            // fold fresh system entropy into the running key instead of replacing it: a failing
            // system source then never makes the generator worse than it was
            let f = fresh_key();
            for (k, x) in self.key.iter_mut().zip(f) {
                *k ^= x;
            }
            self.produced = 0;
        }
        self.blocks = self.blocks.wrapping_add(1);
        let nonce = [0, self.blocks as u32, (self.blocks >> 32) as u32];
        let b = chacha20_block(&self.key, 0, &nonce);
        self.key.copy_from_slice(&b[..8]);
        self.out.copy_from_slice(&b[8..]);
        self.left = 8;
        self.produced += 32;
    }

    pub fn next_u32(&mut self) -> u32 {
        if self.left == 0 {
            self.refill();
        }
        self.left -= 1;
        self.out[self.left]
    }

    pub fn fill(&mut self, buf: &mut [u8]) {
        for c in buf.chunks_mut(4) {
            let w = self.next_u32().to_le_bytes();
            c.copy_from_slice(&w[..c.len()]);
        }
    }
}

static GLOBAL: Mutex<Option<Csprng>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut Csprng) -> R) -> R {
    let mut g = GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Csprng::from_os))
}

/// 32 unpredictable bits from the process-wide generator.
pub fn next_u32() -> u32 {
    with(Csprng::next_u32)
}

pub fn fill(buf: &mut [u8]) {
    with(|g| g.fill(buf));
}

/// `0..n` without a visible bias for the sizes used here.
pub fn below(n: usize) -> usize {
    (u64::from(next_u32()) * n.max(1) as u64 >> 32) as usize
}

/// Odd, non-zero seed for the engine's cheap per-packet state (`rng: u32`).
pub fn seed32() -> u32 {
    next_u32() | 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_block_function_matches_rfc_8439() {
        // RFC 8439 section 2.3.2
        let key: Vec<u32> = (0..8).map(|i| u32::from_le_bytes([4 * i, 4 * i + 1, 4 * i + 2, 4 * i + 3])).collect();
        let key: [u32; 8] = key.try_into().unwrap();
        let nonce = [0x0900_0000, 0x4a00_0000, 0x0000_0000];
        let b = chacha20_block(&key, 1, &nonce);
        assert_eq!(
            b,
            [
                0xe4e7_f110, 0x1559_3bd1, 0x1fdd_0f50, 0xc471_20a3, 0xc7f4_d1c7, 0x0368_c033, 0x9aaa_2204, 0x4e6c_d4c3, 0x4664_82d2, 0x09aa_9f07, 0x05d7_c214,
                0xa202_8bd9, 0xd19c_12b5, 0xb94e_16de, 0xe883_d0cb, 0x4e3c_50a2
            ]
        );
    }

    #[test]
    fn the_stream_is_not_repeating_and_not_biased() {
        let mut g = Csprng::from_key([7; 8]);
        let mut seen = std::collections::HashSet::new();
        let mut ones = 0u64;
        for _ in 0..20_000 {
            let x = g.next_u32();
            seen.insert(x);
            ones += u64::from(x.count_ones());
        }
        assert!(seen.len() > 19_990, "{} distinct of 20000", seen.len());
        let mean = ones as f64 / 20_000.0;
        assert!((15.8..16.2).contains(&mean), "mean bits set {mean}");
    }

    #[test]
    fn fast_key_erasure_changes_the_key_every_block() {
        let mut g = Csprng::from_key([1; 8]);
        let k0 = g.key;
        let _ = g.next_u32();
        assert_ne!(g.key, k0);
        let k1 = g.key;
        for _ in 0..8 {
            let _ = g.next_u32();
        }
        assert_ne!(g.key, k1);
    }

    #[test]
    fn two_generators_from_the_system_differ_and_the_global_one_works() {
        let (mut a, mut b) = (Csprng::from_os(), Csprng::from_os());
        assert_ne!((a.next_u32(), a.next_u32(), a.next_u32()), (b.next_u32(), b.next_u32(), b.next_u32()));
        let mut x = [0u8; 37];
        fill(&mut x);
        assert!(x.iter().any(|v| *v != 0));
        assert!(seed32() & 1 == 1);
        for _ in 0..1000 {
            assert!(below(7) < 7);
        }
        assert_eq!(below(0), 0);
    }

    #[test]
    fn the_fallback_seed_is_usable() {
        assert_ne!(weak_seed(), [0u8; 32]);
    }
}
