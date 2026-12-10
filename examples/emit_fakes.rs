// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only

//! Developer helper for `tools/verify_fakes.py`: prints masked fakes as hex, one fake per line.
//!
//! `cargo run --example emit_fakes -- tls  "chrome,ya.ru" 50 [seed]`   one TLS record per line
//! `cargo run --example emit_fakes -- quic "chrome,ya.ru,pq" 50 [seed]` the datagrams of one fake, comma-separated
//! `cargo run --example emit_fakes -- http "chrome,ya.ru" 50 [seed]`   one HTTP request per line
use nf::mask::{self, Mask};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (kind, spec) = (a.get(1).expect("tls|quic"), a.get(2).expect("mask spec"));
    let n: usize = a.get(3).and_then(|x| x.parse().ok()).unwrap_or(20);
    let mut r: u32 = a.get(4).and_then(|x| x.parse().ok()).unwrap_or(0x9e37_79b9);
    let m = Mask::parse(spec).expect("valid mask");
    for _ in 0..n {
        match kind.as_str() {
            "tls" => println!("{}", hex(&mask::tls_fake(&m, &[], &mut r))),
            "quic" => println!("{}", mask::quic_fakes(&m, &mut r).iter().map(|d| hex(d)).collect::<Vec<_>>().join(",")),
            "http" => println!("{}", hex(&mask::http_fake(&m, &mut r))),
            _ => panic!("tls, quic or http"),
        }
    }
}
