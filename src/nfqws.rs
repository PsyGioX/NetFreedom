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

//! Linux engine: nfqws fed by an nftables NFQUEUE ruleset.

use std::fs::{self, File};
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::backend::Outcome;
use crate::nftrules::{self, FWMARK, QNUM, TABLE};
use crate::paths::Layout;
use crate::sys;

static CHILD: Mutex<Option<Child>> = Mutex::new(None);
const ACCT: &str = "/proc/sys/net/netfilter/nf_conntrack_acct";
const STATE: &str = "/run/netfreedom.state";
const LOG_DIR: &str = "/run/netfreedom";

/// Nice value of the engine: the same idea as `HIGH_PRIORITY_CLASS` for the packet engine on Windows. The
/// engine sits on the packet path of the game, so it must not queue behind a compile or a download.
pub const ENGINE_NICE: i32 = -10;

/// Starts the child with a raised priority. Done between fork and exec (not with `setpriority` on
/// the pid afterwards) so that every thread of the engine inherits it: on Linux the nice value is
/// per thread. Needs root, which `start` has anyway; where it fails the engine still runs, just
/// with the normal priority.
pub fn raise_priority(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs in the forked child before exec and only makes one
    // async-signal-safe syscall; its result is deliberately ignored.
    unsafe {
        cmd.pre_exec(|| {
            libc::setpriority(libc::PRIO_PROCESS, 0, ENGINE_NICE);
            Ok(())
        });
    }
}

/// Engine output. It lives in a root-owned 0700 directory under /run: the former
/// `/tmp/netfreedom-nfqws.log` could be pre-created by any local user as a symlink, and the
/// root-run `File::create` would then overwrite whatever file it pointed to.
pub fn log_path() -> std::path::PathBuf {
    std::path::Path::new(LOG_DIR).join("nfqws.log")
}

fn open_log() -> Result<File, String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let dir = std::path::Path::new(LOG_DIR);
    let _ = fs::DirBuilder::new().mode(0o700).create(dir);
    let md = fs::symlink_metadata(dir).map_err(|e| format!("cannot use {LOG_DIR}: {e}"))?;
    if !md.is_dir() || md.uid() != 0 || md.mode() & 0o022 != 0 {
        return Err(format!("{LOG_DIR} is not a private directory owned by root: refusing to write there"));
    }
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(log_path())
        .map_err(|e| format!("cannot create {}: {e}", log_path().display()))
}

pub(crate) fn nft_bin() -> Result<std::path::PathBuf, String> {
    crate::util::find_in(&crate::util::SYSTEM_DIRS, "nft")
        .ok_or_else(|| "nft not found: install the nftables package".to_string())
}

pub(crate) fn run_nft(script: &str) -> Result<(), String> {
    let mut c = Command::new(nft_bin()?)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run nft: {e}"))?;
    c.stdin.take().expect("piped").write_all(script.as_bytes()).map_err(|e| e.to_string())?;
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("nft rejected the ruleset: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Enables conntrack byte/packet accounting (needed by `ct original packets`). Remembers the old
/// value in /run so that `stop` can restore it. Returns whether the limit can be used.
pub(crate) fn enable_ct_accounting() -> bool {
    match fs::read_to_string(ACCT) {
        Ok(v) if v.trim() == "1" => true,
        Ok(v) => {
            if fs::write(ACCT, "1").is_ok() {
                let _ = fs::write(STATE, format!("acct_prev={}\n", v.trim()));
                true
            } else {
                false
            }
        }
        Err(_) => false,
    }
}

pub(crate) fn restore_ct_accounting() -> bool {
    let Ok(s) = fs::read_to_string(STATE) else { return false };
    let prev = s.lines().find_map(|l| l.strip_prefix("acct_prev=")).unwrap_or("0").to_owned();
    let _ = fs::write(ACCT, prev);
    let _ = fs::remove_file(STATE);
    true
}

pub(crate) fn queue_is_bound() -> bool {
    fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")
        .is_ok_and(|t| t.lines().any(|l| l.split_whitespace().next() == Some(&QNUM.to_string())))
}

fn log_tail() -> String {
    let t = fs::read_to_string(log_path()).unwrap_or_default();
    let lines: Vec<&str> = t.lines().collect();
    lines[lines.len().saturating_sub(6)..].join("\n")
}

/// nfqws drops root and, by default, becomes the unprivileged uid 0x7FFFFFFF. It opens the lists
/// once as root and then checks them again as that uid, so if they sit in a place that uid cannot
/// reach, it stops with "file open test: Permission denied". That is exactly what a folder unpacked
/// into a Debian home directory (mode 0700) does. Returns the uid:gid to hand to `--uid=` in that
/// case, or None when nfqws's own default works (or the caller has already chosen one).
///
/// * the lists are reachable by everybody -> None (keep the safest default, an unprivileged uid);
/// * otherwise the owner of the lists folder (the person who unpacked it, who can read it by
///   definition) is used, which is still not root;
/// * a root-owned folder nobody else can enter (for example inside /root) has no unprivileged
///   owner to fall back to, so root is kept (0:0, no drop) rather than failing to start.
fn drop_target(layout: &Layout, nf_args: &[String]) -> Option<(u32, u32)> {
    if nf_args.iter().any(|a| a.starts_with("--uid") || a.starts_with("--user")) {
        return None;
    }
    let lists = std::path::PathBuf::from(&layout.lists);
    if lists_reachable_by_everyone(&lists) {
        return None;
    }
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(&lists).ok()?;
    Some((md.uid(), md.gid()))
}

/// Every folder on the way to `lists` can be entered by "others", `lists` can be listed, and every
/// file in it can be read.
fn lists_reachable_by_everyone(lists: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let others = |p: &std::path::Path, bit: u32| std::fs::metadata(p).is_ok_and(|m| m.mode() & bit != 0);
    let chain_ok = lists.ancestors().filter(|p| !p.as_os_str().is_empty()).all(|p| others(p, 0o001));
    if !chain_ok || !others(lists, 0o004) {
        return false;
    }
    std::fs::read_dir(lists).is_ok_and(|rd| rd.flatten().all(|e| e.path().is_dir() || others(&e.path(), 0o004)))
}

/// An archive that went through Windows (or a zip tool that does not store modes) unpacks the
/// bundled `nfqws` without the execute bit, and spawning it then fails with "Permission denied".
/// We run as root here, so give the file back the bit instead of sending the user to `chmod`.
pub(crate) fn ensure_executable(exe: &std::path::Path) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // through a descriptor opened with O_NOFOLLOW: root must not chmod whatever a link points to
    let Ok(f) = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(exe) else { return };
    if let Ok(md) = f.metadata() {
        let mode = md.permissions().mode();
        if md.is_file() && mode & 0o111 == 0 {
            let _ = f.set_permissions(fs::Permissions::from_mode(mode | 0o755));
        }
    }
}

/// Starts nfqws, waits until it has bound the queue, then installs the nft rules.
pub fn start(layout: &Layout, args: &[String], include_lo: bool) -> Result<(), String> {
    // ZW_NFT_INCLUDE_LO=1 is a test hook: lets a network namespace without real NICs exercise the rules.
    let include_lo = include_lo || std::env::var_os("ZW_NFT_INCLUDE_LO").is_some();
    let exe = layout.nfqws_exe().ok_or("nfqws not found: put it into bin/ (or bin/linux-<arch>/) or install it into PATH")?;
    ensure_executable(&exe);
    let (cap, nf_args) = nftrules::split_args(args)?;
    nft_bin()?;
    stop_all(); // never stack on top of a previous run

    let log = open_log()?;
    let log2 = log.try_clone().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(&exe);
    cmd.arg(format!("--qnum={QNUM}")).arg(crate::optnames::to_nfqws(&format!("--nf-desync-fwmark={FWMARK}")).unwrap_or_default());
    if let Some((uid, gid)) = drop_target(layout, &nf_args) {
        cmd.arg(format!("--uid={uid}:{gid}"));
    }
    cmd.args(&nf_args)
        .current_dir(&layout.bin)
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(log2);
    raise_priority(&mut cmd);
    let child = cmd.spawn().map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
    *CHILD.lock().map_err(|_| "poisoned lock")? = Some(child);

    let t0 = Instant::now();
    loop {
        {
            let mut g = CHILD.lock().map_err(|_| "poisoned lock")?;
            if let Some(c) = g.as_mut() {
                if let Ok(Some(st)) = c.try_wait() {
                    g.take();
                    return Err(format!("nfqws exited ({st}). {}", log_tail()));
                }
            }
        }
        if queue_is_bound() {
            break;
        }
        if t0.elapsed() > Duration::from_secs(3) {
            // some kernels do not expose the proc file: trust a process that stays alive
            std::thread::sleep(Duration::from_millis(200));
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    let ct = (cap.tcp.is_some() || cap.udp.is_some()) && enable_ct_accounting();
    if let Err(e) = run_nft(&nftrules::ruleset(&cap, QNUM, ct, !include_lo)) {
        stop_all();
        return Err(e);
    }
    Ok(())
}

/// Removes the nft table, stops nfqws and restores the conntrack setting.
pub fn stop_all() -> Vec<(String, Outcome)> {
    let mut out = Vec::new();
    // 1. rules first, so traffic flows normally while the daemon goes away
    let had_table = nft_bin()
        .map(|nft| Command::new(nft).args(["delete", "table", "inet", TABLE]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()))
        .unwrap_or(false);
    out.push((format!("nft table {TABLE}"), if had_table { Outcome::Done } else { Outcome::Absent }));
    // 2. our own child (reaps it), then any stray nfqws
    let mut stopped = false;
    if let Some(mut c) = CHILD.lock().ok().and_then(|mut g| g.take()) {
        let _ = c.kill();
        let _ = c.wait();
        stopped = true;
    }
    stopped |= sys::kill_by_name("nfqws") > 0;
    out.push(("nfqws".into(), if stopped { Outcome::Done } else { Outcome::Absent }));
    if restore_ct_accounting() {
        out.push(("conntrack accounting".into(), Outcome::Done));
    }
    out
}

pub fn dump_log() -> String {
    log_tail()
}

#[cfg(test)]
mod log_tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn lists_in_a_private_home_get_their_owner_as_the_nfqws_uid() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!("nf-uid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let lists = root.join("lists");
        std::fs::create_dir_all(&lists).unwrap();
        std::fs::write(lists.join("list-general.txt"), "example.com\n").unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&lists, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(lists.join("list-general.txt"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let layout = Layout::at(root.clone());
        assert_eq!(drop_target(&layout, &[]), None, "world-readable lists keep nfqws's unprivileged default");

        // a private parent (Debian's 0700 home) hides the lists from the default uid
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let md = std::fs::metadata(&lists).unwrap();
        assert_eq!(drop_target(&layout, &[]), Some((md.uid(), md.gid())));
        // an explicit choice by the caller is never overridden
        assert_eq!(drop_target(&layout, &["--uid=1000:1000".to_string()]), None);
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bundled_engine_without_the_execute_bit_gets_it_back() {
        use std::os::unix::fs::PermissionsExt;
        let f = std::env::temp_dir().join(format!("nf-exec-{}", std::process::id()));
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        ensure_executable(&f);
        assert_ne!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o111, 0);
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn log_is_private_and_never_follows_a_symlink() {
        if unsafe { libc::geteuid() } != 0 {
            return; // the log directory lives in /run and belongs to root
        }
        let f = open_log().expect("opens in a private root-owned directory");
        drop(f);
        assert_eq!(fs::metadata(log_path()).unwrap().mode() & 0o777, 0o600);
        // a planted symlink must be refused, not followed
        let victim = std::env::temp_dir().join(format!("nf-victim-{}", std::process::id()));
        fs::write(&victim, "precious").unwrap();
        let _ = fs::remove_file(log_path());
        symlink(&victim, log_path()).unwrap();
        assert!(open_log().is_err(), "O_NOFOLLOW must refuse the symlink");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
        let _ = fs::remove_file(log_path());
        let _ = fs::remove_file(&victim);
    }
    #[test]
    fn engine_child_starts_with_a_raised_priority_when_allowed() {
        // field 19 of /proc/self/stat is the nice value of the process that reads it
        let run = |raise: bool| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "cut -d' ' -f19 /proc/self/stat"]).stdin(Stdio::null());
            if raise {
                raise_priority(&mut cmd);
            }
            String::from_utf8_lossy(&cmd.output().expect("spawn").stdout).trim().to_owned()
        };
        let root = unsafe { libc::geteuid() } == 0;
        let plain = run(false);
        let raised = run(true);
        if root {
            assert_eq!(raised, ENGINE_NICE.to_string(), "plain run was {plain}");
        } else {
            // not root: the raise is refused and must not stop the child from running
            assert_eq!(raised, plain);
        }
    }
}
