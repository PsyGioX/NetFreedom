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

//! netfreedom: full access through Cloudflare WARP (games, Telegram, Instagram, WhatsApp, any site) with a DPI-evasion engine handling the handshake.
//!
//! Windows: the built-in engine (`engine`, `native`) on the WinDivert driver. Linux: nfqws + nftables (NFQUEUE). The platform-independent logic
//! (profiles, capture settings, config, statistics, the native engine model, nft rule generation)
//! is unit-tested on any OS; everything that touches the OS sits behind `cfg`.

pub mod adapt;
pub mod auto;
pub mod country;
pub mod backend;
pub mod capture;
pub mod config;
pub mod crypto;
pub mod dash;
pub mod dns;
pub mod engine;
pub mod fakecheck;
pub mod faketls;
pub mod health;
pub mod hostlist;
pub mod http;
pub mod ipset;
pub mod latency;
pub mod mask;
pub mod netdiag;
pub mod session;
pub mod sni;
pub mod nftrules;
pub mod optnames;
pub mod paths;
pub mod probe;
pub mod profiles;
mod profiles_data;
pub mod rng;
pub mod quic;
pub mod quic_sni;
pub mod run;
pub mod safety;
pub mod stats;
pub mod supervisor;
pub mod tcp;
pub mod tls;
pub mod tools;
pub mod tune;
pub mod ui;
pub mod util;
pub mod warp;

#[cfg(windows)]
pub mod native;
#[cfg(windows)]
pub mod sys;
#[cfg(windows)]
pub mod uninstall;
#[cfg(windows)]
pub mod windivert;

#[cfg(unix)]
pub mod nfnative;
#[cfg(unix)]
pub mod nfqws;
#[cfg(unix)]
#[path = "sys_unix.rs"]
pub mod sys;
#[cfg(unix)]
#[path = "uninstall_unix.rs"]
pub mod uninstall;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub mod crash;
pub mod maint;
pub mod web;
pub mod update;
pub mod verify;

#[cfg(test)]
mod fuzz_engine;
