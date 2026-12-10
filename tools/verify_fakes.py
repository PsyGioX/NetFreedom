#!/usr/bin/env python3
# NetFreedom - open, local, reversible access to the open Internet.
# Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
# SPDX-License-Identifier: GPL-3.0-only
"""Compares the masked fakes of `mask.rs` with what the Chromium installed on THIS machine really sends.

For TLS and QUIC it captures the first ClientHello / Initial packets of a real Chromium on 127.0.0.1
(nothing leaves the machine), then checks that every masked Chrome fake has
  * the same JA4 as the real hello (JA4 ignores GREASE and the order of extensions, so it is the right
    yardstick for a mask that shuffles them the way Chrome does),
  * the same cipher suites, extension set and signature algorithms,
  * for QUIC: the same transport parameter ids, datagram size, connection id lengths, and (with `pq`) the same
    number of datagrams and the same key share length.
It also prints the header order of a real Chromium HTTP request next to the fake's. Exit code 1 on a mismatch.

Needs: pip install playwright cryptography; playwright install chromium; cargo.
Usage: python3 tools/verify_fakes.py [--runs 40]
"""
import argparse, hashlib, importlib.util, struct, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("capture_fakes", ROOT / "tools" / "capture_fakes.py")
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)

GREASE = lambda v: v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF
HOST = "www.example-test.org"


def parse(hs):
    """ClientHello handshake message -> dict."""
    sl = hs[38]
    o = 39 + sl
    cl = int.from_bytes(hs[o:o + 2], "big")
    ciphers = [int.from_bytes(hs[o + 2 + i:o + 4 + i], "big") for i in range(0, cl, 2)]
    o += 2 + cl
    o += 1 + hs[o]
    end = o + 2 + int.from_bytes(hs[o:o + 2], "big")
    o += 2
    exts = []
    while o < end:
        t, n = struct.unpack_from(">HH", hs, o)
        exts.append((t, hs[o + 4:o + 4 + n]))
        o += 4 + n
    assert o == end, "extensions run to the end"
    return {"sid": sl, "ciphers": ciphers, "exts": exts, "len": len(hs)}


def ext(h, t):
    for k, v in h["exts"]:
        if k == t:
            return v
    return None


def u16s(b):
    return [int.from_bytes(b[i:i + 2], "big") for i in range(2, 2 + int.from_bytes(b[:2], "big"), 2)]


def ja4(h, quic):
    """JA4 (FoxIO): protocol, version, SNI, counts, ALPN, hash of sorted ciphers, hash of sorted extensions + sigalgs."""
    ciphers = [c for c in h["ciphers"] if not GREASE(c)]
    types = [t for t, _ in h["exts"] if not GREASE(t)]
    vers = [v for v in (int.from_bytes(ext(h, 0x2b)[1 + i:3 + i], "big") for i in range(0, ext(h, 0x2b)[0], 2)) if not GREASE(v)]
    ver = {0x0304: "13", 0x0303: "12"}[max(vers)]
    alpn = ext(h, 0x10)
    a = (chr(alpn[3]) + chr(alpn[3 + alpn[2] - 1])) if alpn else "00"
    first = f"{'q' if quic else 't'}{ver}{'d' if ext(h, 0) is not None else 'i'}{len(ciphers):02d}{len(types):02d}{a}"
    b = hashlib.sha256(",".join(f"{c:04x}" for c in sorted(ciphers)).encode()).hexdigest()[:12]
    sig = [s for s in u16s(ext(h, 0x0d)) if not GREASE(s)] if ext(h, 0x0d) else []
    c = ",".join(f"{t:04x}" for t in sorted(t for t in types if t not in (0, 0x10)))
    if sig:
        c += "_" + ",".join(f"{s:04x}" for s in sig)
    return f"{first}_{b}_{hashlib.sha256(c.encode()).hexdigest()[:12]}"


def tp_ids(tp):
    ids, o = [], 0
    while o < len(tp):
        i, o = cf.varint(tp, o)
        n, o = cf.varint(tp, o)
        ids.append(i)
        o += n
    return ids


def emit(kind, spec, n):
    out = subprocess.run(["cargo", "run", "--locked", "-q", "--example", "emit_fakes", "--", kind, spec, str(n)], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.split()
    return [bytes.fromhex(x) if "," not in x else [bytes.fromhex(y) for y in x.split(",")] for x in out]


def quic_hello(datagrams):
    parts = {}
    for d in datagrams:
        parts.update(cf.crypto_frames(d))
    got = b""
    while len(got) in parts:
        got += parts[len(got)]
    return got


def real_quic():
    """Every Initial datagram of the first QUIC flow of Chromium (several if the hello is large)."""
    import socket, time
    from playwright.sync_api import sync_playwright
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(8)
    port = s.getsockname()[1]
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chromium", args=["--no-proxy-server", f"--host-resolver-rules=MAP {HOST} 127.0.0.1",
                                                        "--enable-quic", f"--origin-to-force-quic-on={HOST}:{port}"])
        b.new_page().evaluate("u => { fetch(u, {mode:'no-cors'}).catch(()=>{}) }", f"https://{HOST}:{port}/")
        dgs, dcid, t = [], None, time.time()
        while time.time() - t < 6:
            try:
                d = s.recv(4096)
            except socket.timeout:
                break
            if d[0] & 0xF0 != 0xC0:
                continue
            dcid = dcid or d[6:6 + d[5]]
            if d[6:6 + d[5]] == dcid:
                dgs.append(d)
                hello = quic_hello(dgs)
                if len(hello) >= 4 and len(hello) >= 4 + int.from_bytes(hello[1:4], "big"):
                    break
        b.version_str = b.version
        ver = b.version
        b.close()
    s.close()
    return ver, dgs


def real_http():
    import socket
    from playwright.sync_api import sync_playwright
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(4)
    s.settimeout(15)
    port = s.getsockname()[1]
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chromium", args=["--no-proxy-server", f"--host-resolver-rules=MAP {HOST} 127.0.0.1"])
        pg = b.new_page()
        try:
            pg.goto(f"http://{HOST}:{port}/", timeout=3000, wait_until="commit")
        except Exception:
            pass
        c, _ = s.accept()
        c.settimeout(3)
        data = c.recv(4096)
        c.close()
        b.close()
    s.close()
    return data.decode("latin1")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=40)
    ap.add_argument("--save-fixtures", action="store_true", help="write what this Chromium sent into src/data/chromium_*.bin (tests read them)")
    args = ap.parse_args()
    n = args.runs
    bad = []

    def check(ok, what):
        print(("  ok   " if ok else "  FAIL ") + what)
        if not ok:
            bad.append(what)

    # ---------------------------------------------------------------- TLS over TCP
    rec = cf.chromium(HOST, False)  # PQ stripped by capture_fakes: used for the bins only
    # a full, unmodified hello for the comparison
    import socket
    from playwright.sync_api import sync_playwright
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(4); s.settimeout(15)
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chromium", args=["--no-proxy-server", f"--host-resolver-rules=MAP {HOST} 127.0.0.1"])
        ver = b.version
        b.new_page().evaluate("u => { fetch(u, {mode:'no-cors'}).catch(()=>{}) }", f"https://{HOST}:{s.getsockname()[1]}/")
        c, _ = s.accept(); c.settimeout(5)
        data = c.recv(5)
        while len(data) < 5 + int.from_bytes(data[3:5], "big"):
            data += c.recv(4096)
        c.close(); b.close()
    s.close()
    print(f"Chromium {ver}")
    if args.save_fixtures:
        (ROOT / "src/data/chromium_tls_hello.bin").write_bytes(data)
    real = parse(data[5:])
    real_ja4 = ja4(real, False)
    print(f"TLS over TCP: real JA4 {real_ja4}, {real['len']} bytes, {len(real['exts'])} extensions")
    want_exts = sorted(t for t, _ in real["exts"] if not GREASE(t))
    for spec in ("chrome,ya.ru,vk.com,gosuslugi.ru", "chrome,www.google.com"):
        fakes = emit("tls", spec, n)
        got = [parse(f[5:]) for f in fakes]
        check(all(ja4(g, False) == real_ja4 for g in got), f"[{spec}] JA4 of {n} fakes equals the real one")
        check(all(sorted(t for t, _ in g["exts"] if not GREASE(t)) == want_exts for g in got), "extension set equals the real one")
        check(all([c for c in g["ciphers"] if not GREASE(c)] == [c for c in real["ciphers"] if not GREASE(c)] for g in got), "cipher suites equal the real ones")
        check(all([x for x in u16s(ext(g, 0x0d)) if not GREASE(x)] == [x for x in u16s(ext(real, 0x0d)) if not GREASE(x)] for g in got), "signature algorithms equal the real ones")
        check(all(ext(g, 0xca34) == ext(real, 0xca34) for g in got), "trust_anchors (0xCA34) equals the real one")
        check(all(ext(g, 0x44cd) == ext(real, 0x44cd) and ext(g, 0x10) == ext(real, 0x10) and ext(g, 0x2d) == ext(real, 0x2d) for g in got), "ALPS, ALPN and psk_key_exchange_modes equal")
        check(all(g["sid"] == real["sid"] for g in got), "session id length equals the real one")
        check(len({tuple(t for t, _ in g["exts"]) for g in got}) > n * 0.8, "extension order differs from fake to fake")
        # what Chrome does not do over TCP/TLS: ECH unless asked
        check(all(ext(g, 0xfe0d) is None for g in got) == (ext(real, 0xfe0d) is None), "ECH extension present exactly when the real hello has it (default mask: never)")

    # ---------------------------------------------------------------------- QUIC
    ver, dgs = real_quic()
    if args.save_fixtures:
        (ROOT / "src/data/chromium_quic_flow.bin").write_bytes(b"".join(len(d).to_bytes(2, "big") + d for d in dgs))
    rh = parse(quic_hello(dgs))
    real_q = ja4(rh, True)
    print(f"QUIC: real JA4 {real_q}, {len(dgs)} datagram(s) of {sorted({len(d) for d in dgs})}, hello {rh['len']} bytes")
    for spec, pq in (("chrome,ya.ru,vk.com", False), ("chrome,ya.ru,vk.com,pq", True)):
        flows = emit("quic", spec, n)
        flows = [f if isinstance(f, list) else [f] for f in flows]
        hellos = [parse(quic_hello(f)) for f in flows]
        check(all(ja4(h, True) == real_q for h in hellos), f"[{spec}] JA4-Q of {n} fakes equals the real one")
        check(all(sorted(t for t, _ in h["exts"]) == sorted(t for t, _ in rh["exts"]) for h in hellos), "extension set equals the real one (no GREASE, no ECH)")
        check(all(h["ciphers"] == rh["ciphers"] for h in hellos), "cipher suites equal the real ones")
        real_ids = sorted(i for i in tp_ids(ext(rh, 0x39)) if i < 1 << 40)
        check(all(sorted(i for i in tp_ids(ext(h, 0x39)) if i < 1 << 40) == real_ids for h in hellos), f"transport parameter ids equal the real ones {[hex(i) for i in real_ids]}")
        check(all(len(d) == 1250 for f in flows for d in f), "every datagram is 1250 bytes like Chrome's")
        if pq:
            check(all(len(f) == len(dgs) for f in flows), f"{len(dgs)} datagrams per flow like the real one")
            check(all(len(ext(h, 0x33)) == len(ext(rh, 0x33)) for h in hellos), "key share extension length equals the real one")
            bare = lambda h: h["len"] - (len(ext(h, 0)) - 5)       # without the length of the server name
            check(all(abs(bare(h) - bare(rh)) <= 16 for h in hellos), "hello size (minus the server name) is within the real one's variation")
        else:
            check(all(len(f) == 1 for f in flows), "one datagram per flow (smaller burst, no PQ share)")

    # ------------------------------------------------------------------ HTTP
    req = real_http()
    names = lambda r: [l.split(":")[0] for l in r.split("\r\n")[1:] if ":" in l]
    fake = bytes.fromhex(emit("http", "chrome,ya.ru", 1)[0].hex()).decode()
    print("HTTP header order, real Chromium:", names(req))
    print("HTTP header order, fake         :", names(fake))
    real_set, fake_set = {n.lower() for n in names(req)}, {n.lower() for n in names(fake)}
    check(fake_set <= real_set | {"upgrade-insecure-requests"} and not (real_set - fake_set - {"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}), "fake HTTP request has the header set of Chromium's plain-HTTP navigation")

    print("\nALL MATCH" if not bad else f"\n{len(bad)} MISMATCH(ES)")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
