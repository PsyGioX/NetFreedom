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

//! The built-in packet engine on Linux: the very same [`Engine`] that runs on Windows on top of
//! WinDivert, here on top of
//!
//! * **NFQUEUE**, spoken directly over a netlink socket (no `libnetfilter_queue`, no `nfqws`): an
//!   nftables rule hands the packets of interest to this process, which answers every one with a verdict;
//! * a **raw socket** with `IP_HDRINCL` for everything the engine builds (fakes, the pieces of a
//!   split ClientHello): marked with [`FWMARK`], which the nft rules let through untouched.
//!
//! The nft rules are the same ones the external `nfqws` used, so what is captured has not changed.
//! The original packet is answered `ACCEPT` when the engine lets it through unchanged (the kernel
//! carries on with it exactly as before) and `DROP` when the engine replaced or holds it; what the
//! engine then sends is injected through the raw socket.

use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::backend::Outcome;
use crate::engine::{csum_add, csum_fold, Addr, Engine, PacketIo, Plan, Stats};
use crate::nftrules::{self, QNUM, TABLE};
use crate::nfqws::{enable_ct_accounting, nft_bin, queue_is_bound, restore_ct_accounting, run_nft};
use crate::paths::Layout;

/// The mark that the nft rules skip: packets the engine injected must not be queued again.
const MARK: u32 = 0x4000_0000;

// netlink / nfnetlink_queue constants (linux/netfilter/nfnetlink_queue.h)
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_FLAGS: u16 = 5;
const NFQA_CFG_MASK: u16 = 4;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;
const NFQA_CFG_F_FAIL_OPEN: u32 = 1;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
/// Packets waiting in the kernel for this process. A connection start is a burst.
const QUEUE_MAXLEN: u32 = 16_384;
const RCVBUF: libc::c_int = 8 * 1024 * 1024;
/// How long a blocked `recv` waits before it looks at the stop flag.
const RECV_TIMEOUT_MS: i64 = 100;
const FLUSH_TICK_MS: u64 = 4;
/// `Addr` words used by this backend (the engine treats `Addr` as opaque and copies it).
const ADDR_ID: usize = 0;
const ADDR_HAS_ID: usize = 1;
const ADDR_BUILT: usize = 9;

// ---------------------------------------------------------------------------------- messages

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One netlink message: header, `nfgenmsg` (family 0, version 0, `res_id` = the queue number) and attributes.
fn message(msg: u16, flags: u16, seq: u32, queue: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (ty, data) in attrs {
        body.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        body.extend_from_slice(&ty.to_ne_bytes());
        body.extend_from_slice(data);
        body.resize(align4(body.len()), 0);
    }
    let total = 16 + 4 + body.len();
    let mut m = Vec::with_capacity(total);
    m.extend_from_slice(&(total as u32).to_ne_bytes());
    m.extend_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | msg).to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // port id: the kernel knows the sender
    m.extend_from_slice(&[0, 0]); // family, version
    m.extend_from_slice(&queue.to_be_bytes());
    m.extend_from_slice(&body);
    m
}

fn verdict_message(queue: u16, id: u32, verdict: u32) -> Vec<u8> {
    let mut v = [0u8; 8];
    v[..4].copy_from_slice(&verdict.to_be_bytes());
    v[4..].copy_from_slice(&id.to_be_bytes());
    message(NFQNL_MSG_VERDICT, NLM_F_REQUEST, 0, queue, &[(NFQA_VERDICT_HDR, &v)])
}

/// What one datagram from the kernel held: packets to handle and error codes (0 = an ACK).
#[derive(Debug, Default, PartialEq, Eq)]
struct Parsed {
    packets: Vec<(u32, Vec<u8>)>,
    errors: Vec<i32>,
}

fn parse(buf: &[u8]) -> Parsed {
    let mut out = Parsed::default();
    let mut off = 0;
    while off + 20 <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().expect("4 bytes")) as usize;
        let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < 16 || off + len > buf.len() {
            break;
        }
        let msg = &buf[off..off + len];
        if ty == NLMSG_ERROR {
            if let Some(e) = msg.get(16..20) {
                out.errors.push(i32::from_ne_bytes(e.try_into().expect("4 bytes")));
            }
        } else if ty == (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET && len >= 20 {
            let (mut id, mut payload) = (None, None);
            let mut a = 20;
            while a + 4 <= msg.len() {
                let alen = u16::from_ne_bytes([msg[a], msg[a + 1]]) as usize;
                let aty = u16::from_ne_bytes([msg[a + 2], msg[a + 3]]) & 0x7fff;
                if alen < 4 || a + alen > msg.len() {
                    break;
                }
                let data = &msg[a + 4..a + alen];
                match aty {
                    NFQA_PACKET_HDR if data.len() >= 4 => id = Some(u32::from_be_bytes(data[..4].try_into().expect("4 bytes"))),
                    NFQA_PAYLOAD => payload = Some(data.to_vec()),
                    _ => {}
                }
                a += align4(alen);
            }
            if let (Some(id), Some(p)) = (id, payload) {
                out.packets.push((id, p));
            }
        }
        off += align4(len);
    }
    out
}

// ---------------------------------------------------------------------------------- checksums

/// Recomputes the IPv4 header and TCP/UDP checksums of `pkt` (a packet that came from the kernel may
/// carry a half-done checksum that the NIC would have finished; a raw packet gets no such help).
/// Packets with IPv6 extension headers are left as they are.
fn fix_checksums(pkt: &mut [u8]) {
    if pkt.is_empty() {
        return;
    }
    let (ip_len, proto, pseudo_src_dst, total) = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 15) as usize) * 4;
            let total = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
            if ihl < 20 || total < ihl {
                return;
            }
            pkt[10] = 0;
            pkt[11] = 0;
            let c = csum_fold(csum_add(0, &pkt[..ihl]));
            pkt[10..12].copy_from_slice(&c.to_be_bytes());
            if pkt[6] & 0x1f != 0 || pkt[7] != 0 {
                return; // a fragment: no transport header to fix
            }
            (ihl, pkt[9], (12usize, 16usize, 20usize), total)
        }
        6 if pkt.len() >= 40 => {
            let total = (40 + u16::from_be_bytes([pkt[4], pkt[5]]) as usize).min(pkt.len());
            (40, pkt[6], (8, 24, 40), total)
        }
        _ => return,
    };
    let (src, dst, _) = pseudo_src_dst;
    let l4 = &pkt[ip_len..total];
    let (csum_at, min) = match proto {
        6 => (16, 20),
        17 => (6, 8),
        _ => return,
    };
    if l4.len() < min {
        return;
    }
    let v6 = pkt[0] >> 4 == 6;
    let alen = if v6 { 16 } else { 4 };
    let mut sum = csum_add(0, &pkt[src..src + alen]);
    sum = csum_add(sum, &pkt[dst..dst + alen]);
    sum += proto as u32 + l4.len() as u32;
    let at = ip_len + csum_at;
    pkt[at] = 0;
    pkt[at + 1] = 0;
    let mut c = csum_fold(csum_add(sum, &pkt[ip_len..total]));
    if c == 0 && proto == 17 {
        c = 0xffff;
    }
    pkt[at..at + 2].copy_from_slice(&c.to_be_bytes());
}

// ---------------------------------------------------------------------------------- sockets

fn set_opt<T>(fd: libc::c_int, level: libc::c_int, name: libc::c_int, v: &T) -> bool {
    // SAFETY: `v` is a live value of the size passed with it.
    unsafe { libc::setsockopt(fd, level, name, v as *const T as *const libc::c_void, std::mem::size_of::<T>() as libc::socklen_t) == 0 }
}

struct Fd(libc::c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is ours and closed once.
        unsafe { libc::close(self.0) };
    }
}

/// The raw sockets that carry what the engine builds.
struct RawOut {
    v4: Option<Fd>,
    v6: Option<Fd>,
}

impl RawOut {
    fn open() -> Result<RawOut, String> {
        let mk = |domain: libc::c_int| -> Option<Fd> {
            // SAFETY: plain socket creation.
            let fd = unsafe { libc::socket(domain, libc::SOCK_RAW, libc::IPPROTO_RAW) };
            if fd < 0 {
                return None;
            }
            let f = Fd(fd);
            if !set_opt(fd, libc::SOL_SOCKET, libc::SO_MARK, &(MARK as libc::c_int)) {
                return None; // an unmarked packet would be queued again: never send like that
            }
            if domain == libc::AF_INET {
                set_opt(fd, libc::IPPROTO_IP, libc::IP_HDRINCL, &1i32);
            }
            set_opt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, &(4 * 1024 * 1024i32));
            Some(f)
        };
        let (v4, v6) = (mk(libc::AF_INET), mk(libc::AF_INET6));
        if v4.is_none() && v6.is_none() {
            return Err(format!("cannot open a raw socket ({}): root rights (CAP_NET_RAW, CAP_NET_ADMIN) are needed", std::io::Error::last_os_error()));
        }
        Ok(RawOut { v4, v6 })
    }

    fn send(&self, pkt: &[u8]) {
        if pkt.is_empty() {
            return;
        }
        match pkt[0] >> 4 {
            4 if pkt.len() >= 20 => {
                let Some(fd) = &self.v4 else { return };
                // SAFETY: zeroed sockaddr_in is a valid value; the address is filled below.
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
                // SAFETY: buffer and address are valid for the lengths given.
                unsafe { libc::sendto(fd.0, pkt.as_ptr() as *const libc::c_void, pkt.len(), 0, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t) };
            }
            6 if pkt.len() >= 40 => {
                let Some(fd) = &self.v6 else { return };
                // SAFETY: as above.
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr.copy_from_slice(&pkt[24..40]);
                // SAFETY: as above.
                unsafe { libc::sendto(fd.0, pkt.as_ptr() as *const libc::c_void, pkt.len(), 0, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t) };
            }
            _ => {}
        }
    }
}

/// The netlink socket bound to the queue.
struct Queue {
    fd: Fd,
    num: u16,
}

impl Queue {
    fn open(num: u16) -> Result<Queue, String> {
        // SAFETY: plain socket creation.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(format!("cannot open a netlink socket: {} (root rights are needed)", std::io::Error::last_os_error()));
        }
        let q = Queue { fd: Fd(fd), num };
        // SAFETY: zeroed sockaddr_nl is valid; pid 0 lets the kernel pick the port id.
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: the address is valid for its length.
        if unsafe { libc::bind(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) } != 0 {
            return Err(format!("cannot bind the netlink socket: {}", std::io::Error::last_os_error()));
        }
        // a packet the kernel cannot hand over is not an error that should stop the engine
        set_opt(fd, libc::SOL_NETLINK, libc::NETLINK_NO_ENOBUFS, &1i32);
        if !set_opt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &RCVBUF) {
            set_opt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &RCVBUF);
        }
        let tv = libc::timeval { tv_sec: 0, tv_usec: (RECV_TIMEOUT_MS * 1000) as libc::suseconds_t };
        set_opt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv);

        // bind the queue, then set the copy mode, the length and fail-open
        let cmd = [NFQNL_CFG_CMD_BIND, 0, 0, 0];
        q.request(&message(NFQNL_MSG_CONFIG, NLM_F_REQUEST | NLM_F_ACK, 1, num, &[(NFQA_CFG_CMD, &cmd)]))
            .map_err(|e| if e == libc::EBUSY { format!("queue {num} is already used by another program (is another NetFreedom or nfqws running? `netfreedom stop`)") } else { format!("cannot bind queue {num}: {}", std::io::Error::from_raw_os_error(e)) })?;
        let mut params = [0u8; 5];
        params[..4].copy_from_slice(&0xffffu32.to_be_bytes());
        params[4] = NFQNL_COPY_PACKET;
        q.request(&message(NFQNL_MSG_CONFIG, NLM_F_REQUEST | NLM_F_ACK, 2, num, &[(NFQA_CFG_PARAMS, &params)]))
            .map_err(|e| format!("cannot set the copy mode of queue {num}: {}", std::io::Error::from_raw_os_error(e)))?;
        // best effort from here on (older kernels lack some of these)
        let _ = q.request(&message(NFQNL_MSG_CONFIG, NLM_F_REQUEST | NLM_F_ACK, 3, num, &[(NFQA_CFG_QUEUE_MAXLEN, &QUEUE_MAXLEN.to_be_bytes())]));
        let _ = q.request(&message(
            NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            4,
            num,
            &[(NFQA_CFG_FLAGS, &NFQA_CFG_F_FAIL_OPEN.to_be_bytes()), (NFQA_CFG_MASK, &NFQA_CFG_F_FAIL_OPEN.to_be_bytes())],
        ));
        Ok(q)
    }

    /// Sends a request that asks for an ACK and waits for it. `Err(errno)` when the kernel refuses.
    fn request(&self, m: &[u8]) -> Result<(), i32> {
        // SAFETY: the buffer is valid for its length.
        if unsafe { libc::send(self.fd.0, m.as_ptr() as *const libc::c_void, m.len(), 0) } < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        let mut buf = [0u8; 512];
        for _ in 0..30 {
            // SAFETY: the buffer is valid for its length.
            let n = unsafe { libc::recv(self.fd.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                continue; // a timeout: the ACK has not come yet
            }
            if let Some(&code) = parse(&buf[..n as usize]).errors.first() {
                return if code == 0 { Ok(()) } else { Err(-code) };
            }
        }
        Err(libc::ETIMEDOUT)
    }

    fn verdict(&self, id: u32, v: u32) {
        let m = verdict_message(self.num, id, v);
        // SAFETY: the buffer is valid for its length.
        unsafe { libc::send(self.fd.0, m.as_ptr() as *const libc::c_void, m.len(), 0) };
    }
}

// ---------------------------------------------------------------------------------- packet io

/// What the engine reads from and writes to. One per thread that talks to the engine: the main
/// loop owns the queue, the timer thread only injects.
struct NfIo {
    queue: Option<Arc<Queue>>,
    raw: Arc<RawOut>,
    stop: Arc<AtomicBool>,
    ready: VecDeque<(u32, Vec<u8>)>,
    /// The packet the engine is working on and its bytes, until it gets its verdict.
    pending: Option<u32>,
    original: Vec<u8>,
    rbuf: Vec<u8>,
    scratch: Vec<u8>,
}

impl NfIo {
    fn new(queue: Option<Arc<Queue>>, raw: Arc<RawOut>, stop: Arc<AtomicBool>) -> NfIo {
        let rbuf = if queue.is_some() { vec![0u8; 70_000] } else { Vec::new() };
        NfIo { queue, raw, stop, ready: VecDeque::new(), pending: None, original: Vec::new(), rbuf, scratch: Vec::new() }
    }

    /// A packet nobody let through is dropped: the engine replaced it or holds it for later.
    fn settle(&mut self) {
        if let (Some(id), Some(q)) = (self.pending.take(), &self.queue) {
            q.verdict(id, NF_DROP);
        }
    }
}

impl PacketIo for NfIo {
    fn recv(&mut self, buf: &mut [u8]) -> Option<(usize, Addr)> {
        self.settle();
        let q = self.queue.clone()?;
        loop {
            while let Some((id, data)) = self.ready.pop_front() {
                if data.len() > buf.len() {
                    q.verdict(id, NF_ACCEPT); // cannot be handled: let it go on its way
                    continue;
                }
                buf[..data.len()].copy_from_slice(&data);
                self.original = data;
                self.pending = Some(id);
                let mut a = Addr::default();
                a.0[ADDR_ID] = id as u64;
                a.0[ADDR_HAS_ID] = 1;
                return Some((self.original.len(), a));
            }
            if self.stop.load(Ordering::Relaxed) {
                return None;
            }
            // SAFETY: the buffer is valid for its length.
            let n = unsafe { libc::recv(q.fd.0, self.rbuf.as_mut_ptr() as *mut libc::c_void, self.rbuf.len(), 0) };
            if n < 0 {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(libc::EAGAIN | libc::EINTR | libc::ENOBUFS | libc::ENOMEM) => continue,
                    _ => return None,
                }
            }
            self.ready.extend(parse(&self.rbuf[..n as usize]).packets);
        }
    }

    fn send(&mut self, pkt: &[u8], addr: &Addr) {
        // the packet that came in, going out unchanged: the kernel continues with its own copy
        if addr.0[ADDR_HAS_ID] == 1 && self.pending == Some(addr.0[ADDR_ID] as u32) && pkt == self.original.as_slice() {
            if let (Some(id), Some(q)) = (self.pending.take(), &self.queue) {
                q.verdict(id, NF_ACCEPT);
            }
            return;
        }
        if addr.0[ADDR_BUILT] == 1 {
            self.raw.send(pkt); // built by the engine: its checksums are exactly what it meant them to be
        } else {
            // an original that was held and is let go now (or sent twice): finish what the NIC would have
            self.scratch.clear();
            self.scratch.extend_from_slice(pkt);
            fix_checksums(&mut self.scratch);
            self.raw.send(&self.scratch);
        }
    }

    fn finalize(&mut self, _pkt: &mut [u8], addr: &mut Addr) {
        addr.0[ADDR_BUILT] = 1;
    }
}

// ---------------------------------------------------------------------------------- lifecycle

struct Active {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    flusher: Option<JoinHandle<()>>,
    engine: Arc<Mutex<Engine>>,
    raw: Arc<RawOut>,
}

static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

pub fn is_active() -> bool {
    ACTIVE.lock().map(|s| s.is_some()).unwrap_or(false)
}

/// Is the queue held by someone else (another NetFreedom, or nfqws)?
pub fn other_instance_running() -> bool {
    !is_active() && queue_is_bound()
}

fn raise_thread_priority() {
    // SAFETY: gettid has no arguments; setpriority with a thread id changes that thread only (Linux).
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, crate::nfqws::ENGINE_NICE);
    }
}

fn delete_table() -> bool {
    nft_bin()
        .map(|nft| {
            std::process::Command::new(nft)
                .args(["delete", "table", "inet", TABLE])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
        .unwrap_or(false)
}

/// Starts the engine for an expanded profile command line. An error says why the strategy cannot run
/// on the built-in engine, or what the system refused.
pub fn start(layout: &Layout, args: &[String], include_lo: bool) -> Result<(), String> {
    let _ = layout;
    let include_lo = include_lo || std::env::var_os("ZW_NFT_INCLUDE_LO").is_some();
    let plan = Plan::from_args(args, &|p| fs::read(p)).map_err(|e| format!("this strategy cannot run on the built-in engine: {e}"))?;
    let (cap, _) = nftrules::split_args(args)?;
    nft_bin()?;
    if is_active() {
        return Err("the built-in engine is already running".into());
    }
    stop_all(); // never stack on top of a previous run (a crashed one leaves its table behind)
    let mut slot = ACTIVE.lock().map_err(|_| "poisoned lock")?;

    let raw = Arc::new(RawOut::open()?);
    let queue = Arc::new(Queue::open(QNUM)?);
    let stop = Arc::new(AtomicBool::new(false));
    // not the clock: its few bits were the whole secret behind every decoy's "random" bytes
    let seed = crate::rng::seed32();
    let synack = plan.synack_ports.clone();
    let engine = Arc::new(Mutex::new(Engine::new(plan.rules, seed).with_tcp(plan.tcp)));
    let t0 = Instant::now();

    let (eng, st, q, r) = (engine.clone(), stop.clone(), queue.clone(), raw.clone());
    let thread = std::thread::Builder::new()
        .name("native-engine".into())
        .spawn(move || {
            raise_thread_priority();
            let mut io = NfIo::new(Some(q), r, st.clone());
            crate::engine::run_shared(&eng, &mut io, &|| t0.elapsed().as_millis() as u64);
            io.settle();
            st.store(true, Ordering::Relaxed);
        })
        .map_err(|e| format!("cannot start the engine thread: {e}"))?;
    // a ClientHello / QUIC Initial that is being collected must not wait for the next packet when its rest never comes
    let (eng, st, r) = (engine.clone(), stop.clone(), raw.clone());
    let flusher = std::thread::Builder::new()
        .name("native-engine-timer".into())
        .spawn(move || {
            let mut io = NfIo::new(None, r, st.clone());
            while !st.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(FLUSH_TICK_MS));
                let now = t0.elapsed().as_millis() as u64;
                eng.lock().unwrap_or_else(|p| p.into_inner()).flush_expired(now, &mut io);
            }
        })
        .ok();
    *slot = Some(Active { stop, thread: Some(thread), flusher, engine, raw });
    drop(slot);

    // the queue is bound and answered: only now may traffic be sent into it
    let ct = (cap.tcp.is_some() || cap.udp.is_some()) && enable_ct_accounting();
    // test hook: a kernel without the nft queue expression (sandboxes); the caller installs the rule itself
    let mut installed = if std::env::var_os("ZW_NFT_SKIP").is_some() { Ok(()) } else { run_nft(&nftrules::ruleset_with(&cap, QNUM, ct, !include_lo, &synack)) };
    if installed.is_err() && ct {
        // a kernel without conntrack accounting for this namespace: queue every packet of the ports instead
        installed = run_nft(&nftrules::ruleset_with(&cap, QNUM, false, !include_lo, &synack));
    }
    if let Err(e) = installed {
        stop_all();
        return Err(e);
    }
    Ok(())
}

/// Stops the engine (if it runs) and returns its counters. The nft table goes first, so that the
/// traffic flows normally while the engine winds down.
pub fn stop() -> Option<Stats> {
    let mut a = ACTIVE.lock().ok()?.take()?;
    delete_table();
    // let go of whatever is being collected while sending still works
    a.engine.lock().unwrap_or_else(|p| p.into_inner()).flush_all(&mut NfIo::new(None, a.raw.clone(), a.stop.clone()));
    a.stop.store(true, Ordering::Relaxed);
    if let Some(t) = a.thread.take() {
        let _ = t.join();
    }
    if let Some(f) = a.flusher.take() {
        let _ = f.join();
    }
    let stats = a.engine.lock().unwrap_or_else(|p| p.into_inner()).stats;
    restore_ct_accounting();
    Some(stats)
}

/// The process that holds the queue: the netlink port id of a socket is the process id when it is the
/// process's first netlink socket of that kind, which is how both this engine and nfqws open theirs.
fn queue_owner() -> Option<u32> {
    let t = fs::read_to_string("/proc/net/netfilter/nfnetlink_queue").ok()?;
    t.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        (f.next()?.parse::<u16>().ok()? == QNUM).then(|| f.next()?.parse().ok()).flatten()
    })
}

/// Ends the NetFreedom process of another terminal or service that runs the engine. Returns whether one was ended.
fn stop_other_instance() -> bool {
    if is_active() {
        return false;
    }
    let Some(pid) = queue_owner().filter(|p| *p != std::process::id()) else { return false };
    // only a process of ours: whatever else holds the queue is not ours to end
    if !crate::sys::pids_by_name("netfreedom").contains(&pid) {
        return false;
    }
    // SAFETY: plain signals to a process id.
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(4) && std::path::Path::new(&format!("/proc/{pid}")).exists() {
        std::thread::sleep(Duration::from_millis(50));
    }
    if std::path::Path::new(&format!("/proc/{pid}")).exists() {
        // SAFETY: as above.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }
    true
}

/// Removes what a run (also a crashed one) left: the table and the conntrack setting.
pub fn stop_all() -> Vec<(String, Outcome)> {
    let mut out = Vec::new();
    if stop_other_instance() {
        out.push(("NetFreedom engine of another process".into(), Outcome::Done));
    }
    let had = delete_table();
    out.push((format!("nft table {TABLE}"), if had { Outcome::Done } else { Outcome::Absent }));
    if restore_ct_accounting() {
        out.push(("conntrack accounting".into(), Outcome::Done));
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn random_bytes_never_break_the_parser_or_the_checksum_fixer() {
        let mut r = crate::rng::Csprng::from_key([3; 8]);
        for round in 0..4000 {
            let n = (r.next_u32() % 300) as usize;
            let mut buf: Vec<u8> = (0..n).map(|_| r.next_u32() as u8).collect();
            if round % 2 == 0 && buf.len() >= 20 {
                // a plausible header so the deeper branches run too
                buf[0] = if round % 4 == 0 { 0x45 } else { 0x60 };
                buf[9] = if round % 8 < 4 { 6 } else { 17 };
                buf[6] = if round % 16 < 8 { 6 } else { 0 };
            }
            let _ = parse(&buf);
            fix_checksums(&mut buf);
        }
    }

    use super::*;

    fn tcp4(payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34];
        p.extend_from_slice(&[0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn valid(p: &[u8]) -> bool {
        let ihl = ((p[0] & 15) as usize) * 4;
        let mut s = csum_add(0, &p[12..20]);
        s += 6 + (p.len() - ihl) as u32;
        csum_fold(csum_add(s, &p[ihl..])) == 0 && csum_fold(csum_add(0, &p[..ihl])) == 0
    }

    #[test]
    fn checksums_are_finished_for_a_packet_that_the_nic_would_have_finished() {
        let mut p = tcp4(b"hello world");
        assert!(!valid(&p));
        fix_checksums(&mut p);
        assert!(valid(&p));
        // UDP over IPv6
        let payload = b"abc";
        let mut u = vec![0x60, 0, 0, 0, 0, (8 + payload.len()) as u8, 17, 64];
        u.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        u.extend_from_slice(&[0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        u.extend_from_slice(&[0x13, 0x88, 0x01, 0xbb, 0, (8 + payload.len()) as u8, 0, 0]);
        u.extend_from_slice(payload);
        fix_checksums(&mut u);
        let mut s = csum_add(0, &u[8..40]);
        s += 17 + 11;
        assert_eq!(csum_fold(csum_add(s, &u[40..])), 0);
    }

    #[test]
    fn a_packet_message_is_read_back_with_its_id_and_payload() {
        let payload = tcp4(b"x");
        let hdr = [0, 0, 0x12, 0x34, 8, 0, 1, 0, 0, 0];
        let mut hdr6 = [0u8; 7];
        hdr6[..4].copy_from_slice(&0x1234u32.to_be_bytes());
        hdr6[4..6].copy_from_slice(&0x0800u16.to_be_bytes());
        hdr6[6] = 4;
        let _ = hdr;
        let m = message(NFQNL_MSG_PACKET, 0, 0, 200, &[(NFQA_PACKET_HDR, &hdr6), (NFQA_PAYLOAD, &payload)]);
        let p = parse(&m);
        assert_eq!(p.packets, vec![(0x1234, payload)]);
        // two messages in one datagram
        let mut two = m.clone();
        two.extend_from_slice(&m);
        assert_eq!(parse(&two).packets.len(), 2);
        // damaged input is ignored, not a panic
        assert!(parse(&m[..30]).packets.is_empty());
    }

    #[test]
    fn verdict_and_config_messages_have_the_layout_the_kernel_expects() {
        let v = verdict_message(200, 0xAABBCCDD, NF_ACCEPT);
        assert_eq!(v.len(), 16 + 4 + 4 + 8);
        assert_eq!(u16::from_ne_bytes([v[4], v[5]]), (3 << 8) | 1);
        assert_eq!(&v[18..20], &200u16.to_be_bytes());
        assert_eq!(&v[24..28], &1u32.to_be_bytes());
        assert_eq!(&v[28..32], &0xAABBCCDDu32.to_be_bytes());
        let c = message(NFQNL_MSG_CONFIG, NLM_F_REQUEST | NLM_F_ACK, 1, 7, &[(NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND, 0, 0, 0])]);
        assert_eq!(u32::from_ne_bytes(c[..4].try_into().unwrap()) as usize, c.len());
        assert_eq!(c.len() % 4, 0);
    }

    #[test]
    fn the_original_goes_back_with_a_verdict_and_anything_else_goes_out_raw() {
        let raw = Arc::new(RawOut { v4: None, v6: None });
        let mut io = NfIo::new(None, raw, Arc::new(AtomicBool::new(false)));
        // finalize marks what the engine built
        let mut a = Addr::default();
        let mut pkt = tcp4(b"data");
        io.finalize(&mut pkt, &mut a);
        assert_eq!(a.0[ADDR_BUILT], 1);
        // without a queue nothing is pending: send() must not panic and must not need a socket
        io.send(&pkt, &a);
        io.send(&pkt, &Addr::default());
    }
}
