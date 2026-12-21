#!/usr/bin/env python3
# NetFreedom - open, local, reversible access to the open Internet.
# Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
# SPDX-License-Identifier: GPL-3.0-only
"""Builds every fake payload in dist/*/bin from scratch. Nothing is downloaded or copied.

TLS and QUIC: first packets of a real local Chromium (or OpenSSL for the two compact ones), captured
on 127.0.0.1, so nothing is sent to the named sites. STUN: built here (RFC 5389).
QUIC fakes are laid out like the Initials of Chromium 158: the hello is cut into pieces of random size, the
pieces go in random order, between them PING and PADDING frames fill the 1250-byte datagram (`chrome_initial`).
`tools/verify_fakes.py` checks the result against the Chromium installed here.
The X25519MLKEM768 key share is cut out of Chromium's hello: with it a hello is ~1.7 KB and needs
two packets, and a fake should be one packet.

Needs: pip install playwright cryptography; playwright install chromium; openssl.
Usage: python3 tools/capture_fakes.py      (every run gives new random keys and ids)
"""
import os, random, socket, struct, subprocess, time, zlib
from pathlib import Path
from playwright.sync_api import sync_playwright
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent.parent
PQ = 0x11EC                                          # X25519MLKEM768


def chromium(host, quic):
    """The first TCP ClientHello or the first QUIC datagram Chromium sends for https://host/."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if quic else socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(15)
    if not quic:
        s.listen(8)
    port = s.getsockname()[1]
    args = ["--no-proxy-server", f"--host-resolver-rules=MAP {host} 127.0.0.1"]
    if quic:
        args += ["--enable-quic", f"--origin-to-force-quic-on={host}:{port}"]
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chromium", args=args)
        page = b.new_page()
        page.evaluate("u => { fetch(u, {mode:'no-cors'}).catch(()=>{}) }", f"https://{host}:{port}/")
        if quic:
            data, parts, dcid = b"", {}, None
            while not data:
                d = s.recv(4096)
                if d[0] & 0xF0 != 0xC0 or (dcid and d[6:6 + d[5]] != dcid):
                    continue
                dcid = d[6:6 + d[5]]
                parts.update(crypto_frames(d))
                got = b""
                while len(got) in parts:
                    got += parts[len(got)]
                if len(got) >= 4 and len(got) >= 4 + int.from_bytes(got[1:4], "big"):
                    data = got
        else:
            c, _ = s.accept()
            c.settimeout(5)
            data = c.recv(5)
            while len(data) < 5 + int.from_bytes(data[3:5], "big"):
                data += c.recv(4096)
            c.close()
        b.close()
    s.close()
    assert host.encode() in data
    if quic:
        return dcid, strip_pq(data)
    hello = strip_pq(data[5:])
    return data[:3] + len(hello).to_bytes(2, "big") + hello


def strip_pq(h):
    """ClientHello handshake message without the post-quantum group and key share."""
    o = 38
    o += 1 + h[o]
    o += 2 + int.from_bytes(h[o:o + 2], "big")
    o += 1 + h[o]
    head, ext, o, out = h[4:o], h[o + 2:], 0, b""
    while o < len(ext):
        t, n = struct.unpack_from(">HH", ext, o)
        v = ext[o + 4:o + 4 + n]
        o += 4 + n
        if t == 10:      # supported_groups
            g = b"".join(v[i:i + 2] for i in range(2, len(v), 2) if int.from_bytes(v[i:i + 2], "big") != PQ)
            v = len(g).to_bytes(2, "big") + g
        elif t == 51:    # key_share
            i, g = 2, b""
            while i < len(v):
                group, ln = struct.unpack_from(">HH", v, i)
                if group != PQ:
                    g += v[i:i + 4 + ln]
                i += 4 + ln
            v = len(g).to_bytes(2, "big") + g
        out += struct.pack(">HH", t, len(v)) + v
    body = head + len(out).to_bytes(2, "big") + out
    return b"\x01" + len(body).to_bytes(3, "big") + body


def openssl(host):
    """A compact TLS 1.3 hello (one key share): the smallest burst that is still a real client's."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    s.settimeout(10)
    p = subprocess.Popen(["openssl", "s_client", "-connect", f"127.0.0.1:{s.getsockname()[1]}", "-servername", host,
                          "-tls1_3", "-groups", "X25519"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    c, _ = s.accept()
    data = c.recv(4096)
    p.kill()
    c.close()
    s.close()
    return data


def pad_hello(rec, size):
    """Grows a ClientHello record to exactly `size` bytes with the padding extension (RFC 7685)."""
    add = size - len(rec) - 4
    assert add >= 0, f"hello of {len(rec)} bytes does not fit into {size}"
    r = bytearray(rec)
    o = 44 + r[43]                                   # cipher suites
    o += 2 + int.from_bytes(r[o:o + 2], "big")
    o += 1 + r[o]                                    # compression
    for at, n, grow in ((o, 2, add + 4), (3, 2, add + 4), (6, 3, add + 4)):
        r[at:at + n] = (int.from_bytes(r[at:at + n], "big") + grow).to_bytes(n, "big")
    return bytes(r) + struct.pack(">HH", 0x15, add) + bytes(add)


def hkdf(secret, label, n):
    full = b"tls13 " + label
    h = hmac.HMAC(secret, hashes.SHA256())
    h.update(struct.pack(">H", n) + bytes([len(full)]) + full + b"\0\x01")
    return h.finalize()[:n]


def varint(d, o):
    n = 1 << (d[o] >> 6)
    return int.from_bytes(d[o:o + n], "big") & ((1 << (8 * n - 2)) - 1), o + n


def initial_keys(dcid):
    h = hmac.HMAC(bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), hashes.SHA256())
    h.update(dcid)
    client = hkdf(h.finalize(), b"client in", 32)
    return hkdf(client, b"quic key", 16), hkdf(client, b"quic iv", 12), hkdf(client, b"quic hp", 16)


def hp_mask(hp, sample):
    # RFC 9001 5.4.3 asks for the raw AES block function on one 16-byte sample. CBC with a zero IV
    # over exactly one block is that function (and avoids the ECB mode, which has no other use here).
    assert len(sample) == 16
    return Cipher(algorithms.AES(hp), modes.CBC(bytes(16))).encryptor().update(sample)


def crypto_frames(d):
    """{offset: bytes} of the CRYPTO frames in a captured v1 client Initial."""
    key, iv, hp = initial_keys(d[6:6 + d[5]])
    o = 6 + d[5]
    o += 1 + d[o]
    tl, o = varint(d, o)
    length, pn_at = varint(d, o + tl)
    mask = hp_mask(hp, d[pn_at + 4:pn_at + 20])
    first = d[0] ^ (mask[0] & 0x0F)
    pl = (first & 3) + 1
    pn = bytes(a ^ b for a, b in zip(d[pn_at:pn_at + pl], mask[1:]))
    nonce = bytes(a ^ b for a, b in zip(iv, int.from_bytes(pn, "big").to_bytes(12, "big")))
    f = AESGCM(key).decrypt(nonce, d[pn_at + pl:pn_at + length], bytes([first]) + d[1:pn_at] + pn)
    o, out = 0, {}
    while o < len(f):
        t = f[o]
        o += 1
        if t in (0, 1):
            continue
        assert t == 6, f"unexpected frame {t:#x}"
        off, o = varint(f, o)
        ln, o = varint(f, o)
        out[off] = f[o:o + ln]
        o += ln
    return out


def venc(x):
    """QUIC variable-length integer."""
    return bytes([x]) if x < 0x40 else (0x4000 | x).to_bytes(2, "big") if x < 0x4000 else (0x80000000 | x).to_bytes(4, "big")


def chrome_initial(dcid, hello, size=1250, rng=random.SystemRandom()):
    """One v1 client Initial of exactly `size` bytes carrying the whole hello in Chrome 158's layout."""
    pn_len = rng.choice((1, 2))
    header = bytes([0xC0 | (pn_len - 1)]) + struct.pack(">I", 1) + bytes([len(dcid)]) + dcid + b"\0\0"
    cap = size - len(header) - 2 - pn_len - 16                      # room for frames
    pieces, off = [], 0
    while off < len(hello):
        n = min(1 + rng.randrange(1 + rng.randrange(300)), len(hello) - off)
        pieces.append((off, n))
        off += n
    items = [b"\x06" + venc(o) + venc(n) + hello[o:o + n] for o, n in pieces]
    items += [b"\x01"] * rng.randrange(6)
    left = cap - sum(map(len, items))
    assert left >= 0, f"hello of {len(hello)} bytes does not fit into {size}"
    runs = min(1 + rng.randrange(5), left)
    for k in range(runs):
        n = left if k == runs - 1 else 1 + rng.randrange(left - (runs - k - 1))
        items.append(bytes(n))
        left -= n
    rng.shuffle(items)
    frames = b"".join(items)
    length = pn_len + len(frames) + 16
    header += (0x4000 | length).to_bytes(2, "big")
    pn_at = len(header)
    pn = 0
    header += pn.to_bytes(pn_len, "big")
    key, iv, hp = initial_keys(dcid)
    out = bytearray(header + AESGCM(key).encrypt(iv, frames, header))   # packet number 0: nonce = iv
    mask = hp_mask(hp, bytes(out[pn_at + 4:pn_at + 20]))
    out[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        out[pn_at + i] ^= mask[1 + i]
    return bytes(out)


def stun(size):
    """A STUN Binding Request of exactly `size` bytes: SOFTWARE padding + a correct FINGERPRINT."""
    body = size - 20
    fill = body - 8 - 4
    attrs = struct.pack(">HH", 0x8022, fill) + b"webrtc".ljust(fill, b" ")
    msg = struct.pack(">HHI", 1, body, 0x2112A442) + os.urandom(12) + attrs
    return msg + struct.pack(">HHI", 0x8028, 4, zlib.crc32(msg) ^ 0x5354554E)


def main():
    def q(host, size):
        dcid, hello = chromium(host, True)
        return chrome_initial(dcid, hello, size)

    files = {
        "tls_clienthello_www_google_com.bin": chromium("www.google.com", False),
        "tls_clienthello_www_sferum_ru.bin": chromium("www.sferum.ru", False),
        "tls_clienthello_ya_ru.bin": chromium("ya.ru", False),
        "tls_clienthello_4pda_to.bin": openssl("4pda.to"),
        "tls_clienthello_sochi_park.bin": openssl("sochipark.ru"),
        "tls_clienthello_vk_com.bin": chromium("vk.com", False),
        "tls_clienthello_gosuslugi_ru.bin": chromium("www.gosuslugi.ru", False),
        "quic_initial_www_google_com.bin": q("www.google.com", 1250),
        "quic_initial_rutube_ru.bin": q("rutube.ru", 1250),
        "quic_initial_ya_ru.bin": q("ya.ru", 1250),
        "quic_initial_vk_com.bin": q("vk.com", 1250),
        "quic_initial_gosuslugi_ru.bin": q("www.gosuslugi.ru", 1250),
        "ACTIVE_DISCORD_UDP.bin": q("vk.com", 1250),
        "ACTIVE_GAME_UDP.bin": q("ya.ru", 1250),
        "stun.bin": stun(100),
        "stun2.bin": stun(120),
    }
    for plat in ("windows", "linux"):
        out = ROOT / "dist" / plat / "bin"
        for old in out.glob("*.bin"):
            old.unlink()
        for name, data in files.items():
            (out / name).write_bytes(data)
    (ROOT / "src/data/fake_tls_default.bin").write_bytes(pad_hello(chromium("www.microsoft.com", False), 680))
    for name, data in files.items():
        print(f"{len(data):5}  {name}")


if __name__ == "__main__":
    main()
