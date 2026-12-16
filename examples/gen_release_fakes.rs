// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only

//! Maintainer helper: writes a fresh set of shipped fakes (what `fakes regen` builds) into the given directories.
//!
//! `cargo run --example gen_release_fakes -- dist/windows/bin dist/linux/bin`
//!
//! Every file is overwritten only if it already exists there, so the compact OpenSSL hellos and the
//! driver files stay as they are.
use std::path::Path;

fn main() {
    let dirs: Vec<String> = std::env::args().skip(1).collect();
    if dirs.is_empty() {
        eprintln!("usage: gen_release_fakes <bin dir>...");
        std::process::exit(2);
    }
    let seed = nf::rng::seed32();
    let set = nf::fakecheck::generate(seed).expect("generate");
    for d in &dirs {
        for (name, data) in &set {
            let p = Path::new(d).join(name);
            if p.exists() {
                std::fs::write(&p, data).expect("write");
                println!("{}  {} bytes", p.display(), data.len());
            }
        }
    }
}
