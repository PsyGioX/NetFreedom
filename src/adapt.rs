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

//! Decoys that react to what happens to them.
//!
//! The engine only ever sees its own outbound packets, but that is enough to notice a destination
//! that keeps failing: when a ClientHello gets no answer the operating system sends the very same
//! segment again (same connection, same sequence number) after a retransmission timeout. Two such
//! retransmissions towards one network mean that whatever the rule did to the first attempts did not
//! work there, so the next attempts are made harder to classify and harder to block, one step at a
//! time ([`Tune`]). When connections to that network stop being retransmitted the steps are taken back
//! one by one, slowly: extra decoys are extra traffic, and a pattern that appears only where it is
//! needed is also a smaller pattern.
//!
//! What is deliberately not done: nothing here looks at the content of a connection, nothing is kept
//! for longer than ten minutes, nothing leaves the process, and nothing is written to disk. The state
//! is per destination NETWORK (IPv4 /24, IPv6 /48), not per address, so a CDN's many addresses share
//! what was learned about one of them.
//!
//! What this cannot know: whether the retransmission was caused by the filter or by a lossy link. The
//! steps are therefore chosen to be harmless when they were not needed (a differently shaped decoy,
//! one more of them, a different way to make it die on the way), never to change the real stream.

use std::collections::HashMap;

/// The highest step.
pub const MAX_LEVEL: u8 = 3;
/// Retransmissions (of any connection to one network) that raise the level by one.
const FAILS_PER_LEVEL: u8 = 2;
/// A second copy of a hello sooner than this is fragmentation or a duplicate, not a timeout.
const RTX_MIN_MS: u64 = 120;
/// A copy later than this belongs to a connection that has long been given up on.
const RTX_MAX_MS: u64 = 12_000;
/// A connection that was not retransmitted for this long counts as having worked.
const OK_AFTER_MS: u64 = 1_500;
/// Connections that worked, in a row, before the level comes down by one.
const OKS_PER_STEP_DOWN: u8 = 6;
/// The level never comes down sooner than this after it last changed.
const HOLD_MS: u64 = 90_000;
/// A destination that has not been seen for this long is forgotten.
const FORGET_MS: u64 = 600_000;
const MAX_DESTS: usize = 2048;
const PURGE_EVERY_MS: u64 = 30_000;

/// What the current level asks of one desynchronisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Tune {
    pub level: u8,
    /// This hello is the operating system's retransmission of one that was already treated.
    pub retransmit: bool,
}

impl Tune {
    /// Build every decoy from scratch (see `mask`) even when the rule carries fixed blobs.
    pub fn force_mask(&self) -> bool {
        self.level >= 1
    }

    /// Additional decoys of a different browser draw in front of the real one.
    pub fn extra_fakes(&self) -> usize {
        usize::from(self.level >= 2)
    }

    /// Make the decoys die on the way in a second, independent way (a TCP MD5 option on top of what
    /// the rule already does).
    pub fn md5sig(&self) -> bool {
        self.level >= 2
    }

    /// Lower the decoys' TTL by up to this many hops, drawn per packet (never raise it: a decoy that
    /// outlives its path reaches the server).
    pub fn ttl_jitter(&self) -> u8 {
        if self.level >= 1 { 1 + u8::from(self.level >= 3) } else { 0 }
    }

    /// Copies of every decoy to add to what the rule says.
    pub fn extra_repeats(&self) -> u32 {
        u32::from(self.level >= 3)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Net([u8; 7]);

impl Net {
    fn of(dst: &[u8; 16], v6: bool) -> Net {
        let mut k = [0u8; 7];
        if v6 {
            k[0] = 6;
            k[1..7].copy_from_slice(&dst[..6]);
        } else {
            k[0] = 4;
            k[1..4].copy_from_slice(&dst[..3]);
        }
        Net(k)
    }
}

#[derive(Clone, Copy)]
struct Pending {
    dst: [u8; 16],
    sport: u16,
    seq: u32,
    first_ms: u64,
    retransmitted: bool,
}

struct Dest {
    level: u8,
    fails: u8,
    oks: u8,
    last_change: u64,
    last_seen: u64,
    pending: Option<Pending>,
}

#[derive(Default)]
pub struct Adapt {
    dests: HashMap<Net, Dest>,
    next_purge: u64,
    /// How many times a level went up (for the statistics panel).
    pub escalations: u64,
}

impl Adapt {
    pub fn new() -> Self {
        Self::default()
    }

    /// The level that is in force for the network of `dst`, without recording anything.
    pub fn level_of(&self, dst: &[u8; 16], v6: bool) -> u8 {
        self.dests.get(&Net::of(dst, v6)).map_or(0, |d| d.level)
    }

    /// The highest level in force anywhere right now.
    pub fn max_level(&self) -> u8 {
        self.dests.values().map(|d| d.level).max().unwrap_or(0)
    }

    fn purge(&mut self, now: u64) {
        if now < self.next_purge && self.dests.len() < MAX_DESTS {
            return;
        }
        self.next_purge = now.saturating_add(PURGE_EVERY_MS);
        self.dests.retain(|_, d| now.saturating_sub(d.last_seen) < FORGET_MS);
        if self.dests.len() >= MAX_DESTS {
            self.dests.clear(); // learned levels are cheap to learn again
        }
    }

    /// A ClientHello (or HTTP request) towards `dst` is about to be treated: records it and says what
    /// the treatment should look like.
    pub fn on_hello(&mut self, dst: &[u8; 16], v6: bool, sport: u16, seq: u32, now: u64) -> Tune {
        self.purge(now);
        let d = self.dests.entry(Net::of(dst, v6)).or_insert(Dest { level: 0, fails: 0, oks: 0, last_change: now, last_seen: now, pending: None });
        d.last_seen = now;
        let mut retransmit = false;
        match d.pending {
            Some(mut p) if p.dst == *dst && p.sport == sport && p.seq == seq => {
                retransmit = true;
                let age = now.saturating_sub(p.first_ms);
                if (RTX_MIN_MS..=RTX_MAX_MS).contains(&age) {
                    p.retransmitted = true;
                    d.pending = Some(p);
                    d.oks = 0;
                    d.fails += 1;
                    if d.fails >= FAILS_PER_LEVEL {
                        d.fails = 0;
                        if d.level < MAX_LEVEL {
                            d.level += 1;
                            d.last_change = now;
                            self.escalations += 1;
                        }
                    }
                }
            }
            prev => {
                if let Some(p) = prev {
                    // a different connection to the same network: how did the previous one end?
                    if !p.retransmitted && now.saturating_sub(p.first_ms) >= OK_AFTER_MS {
                        d.fails = 0;
                        d.oks = d.oks.saturating_add(1);
                        if d.oks >= OKS_PER_STEP_DOWN && d.level > 0 && now.saturating_sub(d.last_change) >= HOLD_MS {
                            d.level -= 1;
                            d.oks = 0;
                            d.last_change = now;
                        }
                    }
                }
                d.pending = Some(Pending { dst: *dst, sport, seq, first_ms: now, retransmitted: false });
            }
        }
        Tune { level: d.level, retransmit }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
        let mut x = [0u8; 16];
        x[..4].copy_from_slice(&[a, b, c, d]);
        x
    }

    /// One connection that is retransmitted `times` times (1 s, 3 s, 7 s after the first copy).
    fn failing(a: &mut Adapt, dst: [u8; 16], sport: u16, t0: u64, times: usize) -> Tune {
        let mut t = a.on_hello(&dst, false, sport, 1000, t0);
        for (i, at) in [1000u64, 3000, 7000].iter().take(times).enumerate() {
            t = a.on_hello(&dst, false, sport, 1000, t0 + at);
            assert!(t.retransmit, "copy {i} is recognised as a retransmission");
        }
        t
    }

    #[test]
    fn a_quiet_network_stays_at_level_zero() {
        let mut a = Adapt::new();
        let d = ip(104, 16, 1, 1);
        for i in 0..40u64 {
            let t = a.on_hello(&d, false, 40_000 + i as u16, 77, i * 5_000);
            assert_eq!(t, Tune { level: 0, retransmit: false });
        }
        assert_eq!(a.escalations, 0);
    }

    #[test]
    fn two_retransmissions_raise_the_level_for_the_whole_network_and_only_up_to_the_maximum() {
        let mut a = Adapt::new();
        assert_eq!(failing(&mut a, ip(104, 16, 1, 1), 50_000, 0, 2).level, 1);
        // another address of the same /24 shares it, another network does not
        assert_eq!(a.level_of(&ip(104, 16, 1, 200), false), 1);
        assert_eq!(a.level_of(&ip(104, 16, 2, 1), false), 0);
        assert_eq!(failing(&mut a, ip(104, 16, 1, 9), 50_001, 20_000, 3).level, 2);
        for k in 0..6 {
            failing(&mut a, ip(104, 16, 1, 5), 50_010 + k, 40_000 + u64::from(k) * 20_000, 3);
        }
        assert_eq!(a.level_of(&ip(104, 16, 1, 1), false), MAX_LEVEL);
        assert!(a.escalations >= 3);
    }

    #[test]
    fn a_duplicate_within_a_few_milliseconds_is_not_a_failure() {
        let mut a = Adapt::new();
        let d = ip(1, 2, 3, 4);
        a.on_hello(&d, false, 1, 5, 0);
        for k in 1..10 {
            let t = a.on_hello(&d, false, 1, 5, k * 10);
            assert!(t.retransmit && t.level == 0);
        }
    }

    #[test]
    fn a_copy_of_a_long_dead_connection_is_not_a_failure_either() {
        let mut a = Adapt::new();
        let d = ip(1, 2, 3, 4);
        a.on_hello(&d, false, 1, 5, 0);
        for k in 0..6 {
            a.on_hello(&d, false, 1, 5, 20_000 + k * 1000);
        }
        assert_eq!(a.level_of(&d, false), 0);
    }

    #[test]
    fn the_level_comes_down_slowly_after_connections_start_to_work() {
        let mut a = Adapt::new();
        let d = ip(172, 67, 1, 1);
        failing(&mut a, d, 1, 0, 2);
        assert_eq!(a.level_of(&d, false), 1);
        // six good connections soon afterwards: still held (the hold time has not passed)
        for i in 0..8u64 {
            a.on_hello(&d, false, 100 + i as u16, 9, 10_000 + i * 5_000);
        }
        assert_eq!(a.level_of(&d, false), 1, "held for {HOLD_MS} ms after the last change");
        // later, the same stream of good connections takes it back
        for i in 0..8u64 {
            a.on_hello(&d, false, 200 + i as u16, 9, 100_000 + i * 5_000);
        }
        assert_eq!(a.level_of(&d, false), 0);
    }

    #[test]
    fn a_retransmission_resets_the_streak_of_good_connections() {
        let mut a = Adapt::new();
        let d = ip(172, 67, 1, 1);
        failing(&mut a, d, 1, 0, 2);
        for i in 0..5u64 {
            a.on_hello(&d, false, 100 + i as u16, 9, 100_000 + i * 5_000);
        }
        failing(&mut a, d, 300, 130_000, 1);
        for i in 0..5u64 {
            a.on_hello(&d, false, 400 + i as u16, 9, 150_000 + i * 5_000);
        }
        assert!(a.level_of(&d, false) >= 1, "5 + 5 good connections with a failure between them are not 6 in a row");
    }

    #[test]
    fn a_destination_is_forgotten_after_ten_minutes_and_the_table_is_bounded() {
        let mut a = Adapt::new();
        let d = ip(9, 9, 9, 9);
        failing(&mut a, d, 1, 0, 2);
        assert_eq!(a.level_of(&d, false), 1);
        a.on_hello(&ip(8, 8, 8, 8), false, 1, 1, FORGET_MS + 60_000);
        assert_eq!(a.level_of(&d, false), 0);
        for i in 0..5_000u32 {
            a.on_hello(&ip((i >> 16) as u8, (i >> 8) as u8, i as u8, 1), false, 1, 1, 2_000_000 + u64::from(i));
        }
        assert!(a.dests.len() <= MAX_DESTS);
    }

    #[test]
    fn what_each_level_asks_for_never_touches_the_real_stream_and_grows_gradually() {
        let t = |level| Tune { level, retransmit: false };
        assert!(!t(0).force_mask() && t(0).extra_fakes() == 0 && !t(0).md5sig() && t(0).ttl_jitter() == 0 && t(0).extra_repeats() == 0);
        assert!(t(1).force_mask() && t(1).extra_fakes() == 0 && !t(1).md5sig() && t(1).ttl_jitter() == 1);
        assert!(t(2).extra_fakes() == 1 && t(2).md5sig() && t(2).extra_repeats() == 0);
        assert!(t(3).extra_repeats() == 1 && t(3).ttl_jitter() == 2);
    }

    #[test]
    fn v6_is_keyed_by_its_48_bit_prefix() {
        let mut a = Adapt::new();
        let mut d = [0u8; 16];
        d[..6].copy_from_slice(&[0x26, 0x06, 0x47, 0x00, 0x10, 0x01]);
        let mut e = d;
        e[15] = 7;
        e[8] = 0x55; // same /48, different interface id
        a.on_hello(&d, true, 1, 1, 0);
        a.on_hello(&d, true, 1, 1, 1_000);
        a.on_hello(&d, true, 1, 1, 3_000);
        assert_eq!(a.level_of(&e, true), 1);
        assert_eq!(a.level_of(&e, false), 0, "an IPv4 network with the same leading bytes is another network");
    }
}
