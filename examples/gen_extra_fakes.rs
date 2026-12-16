// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only

//! Maintainer helper: adds new Chrome-shaped fakes (TLS and QUIC) for more hosts to the given bin directories.
//!
//! `cargo run --example gen_extra_fakes -- dist/windows/bin dist/linux/bin`
use nf::mask::{self, Mask};
use std::path::Path;

const TLS: &[(&str, &str)] = &[
    ("dzen_ru", "dzen.ru"),
    ("ok_ru", "ok.ru"),
    ("max_ru", "max.ru"),
    ("rutube_ru", "rutube.ru"),
    ("mail_ru", "mail.ru"),
];
const QUIC: &[(&str, &str)] = &[
    ("dzen_ru", "dzen.ru"),
    ("ok_ru", "ok.ru"),
    ("max_ru", "max.ru"),
    ("www_youtube_com", "www.youtube.com"),
];

fn main() {
    let dirs: Vec<String> = std::env::args().skip(1).collect();
    if dirs.is_empty() {
        eprintln!("usage: gen_extra_fakes <bin dir>...");
        std::process::exit(2);
    }
    let mut r = nf::rng::seed32() | 1;
    let mut set: Vec<(String, Vec<u8>)> = Vec::new();
    for (n, h) in TLS {
        set.push((format!("tls_clienthello_{n}.bin"), mask::tls_fake(&Mask::parse(&format!("chrome,{h}")).unwrap(), &[], &mut r)));
    }
    for (n, h) in QUIC {
        let mut v = mask::quic_fakes(&Mask::parse(&format!("chrome,{h}")).unwrap(), &mut r);
        set.push((format!("quic_initial_{n}.bin"), v.swap_remove(0)));
    }
    for d in &dirs {
        for (name, data) in &set {
            std::fs::write(Path::new(d).join(name), data).expect("write");
            println!("{d}/{name}  {} bytes", data.len());
        }
    }
}
