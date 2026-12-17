// NetFreedom - open, local, reversible access to the open Internet.
// Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
// Project home: https://github.com/PsyGioX/NetFreedom
//
// SPDX-License-Identifier: GPL-3.0-only

//! Maintainer test hook for the Linux built-in engine: starts it with the given options (also on
//! loopback), runs for N seconds and prints the counters.
//!
//! `unshare -n` + `ZW_NFT_INCLUDE_LO=1 cargo run --example linux_native_probe -- 8 <options>`
#[cfg(unix)]
fn main() {
    let mut a = std::env::args().skip(1);
    let secs: u64 = a.next().and_then(|s| s.parse().ok()).unwrap_or(5);
    let args: Vec<String> = a.collect();
    let layout = nf::paths::Layout::at(std::env::current_dir().expect("cwd"));
    if let Err(e) = nf::nfnative::start(&layout, &args, false) {
        eprintln!("start failed: {e}");
        std::process::exit(1);
    }
    println!("engine up");
    std::thread::sleep(std::time::Duration::from_secs(secs));
    let s = nf::nfnative::stop();
    println!("stopped: {s:?}");
}

#[cfg(not(unix))]
fn main() {}
