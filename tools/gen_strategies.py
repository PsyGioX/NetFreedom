#!/usr/bin/env python3
# NetFreedom - open, local, reversible access to the open Internet.
# Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
# Project home: https://github.com/PsyGioX/NetFreedom
#
# SPDX-License-Identifier: GPL-3.0-only
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation, version 3 of the License.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with
# this program. If not, see <https://www.gnu.org/licenses/>.

"""Generate src/profiles_data.rs: the NetFreedom strategy table.

The 23 BAT profiles of the original set were 12 distinct UDP rule sets and ~20 near-duplicate
TCP rule sets (ALT2/6/7/8/9/10 were byte-for-byte the same LEAN profile, for example). Here the
strategies are written once, as a few small blocks, and composed:

  * WARP strategies   - "lean": only the QUIC/UDP handshake towards Cloudflare is diverted
                        (selected by an IP-range raw filter, so they never depend on list files).
  * bypass strategies - "classic": port based capture for TLS / HTTP / QUIC / Discord voice /
                        game traffic, each built from one TLS technique + shared blocks.

Design rules (they are the reason the output differs from the old tables):
  1. A strategy changes ONE thing, the TLS technique; everything else is shared and tested once.
  2. Game segments never rewrite real game data: they only add fake packets, only to the first
     packets of a flow (`cutoff`). Splitting or overlapping unknown payloads can break logins.
  3. WARP strategies do not read ipset/hostlist files at all: with `ipset-all.txt` switched to
     "none" the old LEAN variants silently stopped protecting the handshake.
  4. TLS tricks are applied to TLS ports only, never to port 80: plain HTTP to CDN ranges carries the
     certificate revocation checks (OCSP/CRL) that Windows and curl make, and splitting those broke
     "working" connections. Port 80 gets its own small HTTP rule for listed hosts only.
  5. No `badseq` with a past sequence number (TSPU started to cut connections that carry it, see
     youtubeUnblock#356); sequence tricks use a future number, timestamps (`ts`) or a low TTL.

Usage: python3 tools/gen_strategies.py > src/profiles_data.rs
"""
import sys

GOOGLE_TLS = "{BIN}tls_clienthello_www_google_com.bin"
GOOGLE_QUIC = "{BIN}quic_initial_www_google_com.bin"
ACTIVE_UDP = "{BIN}ACTIVE_GAME_UDP.bin"
ACTIVE_DISCORD = "{BIN}ACTIVE_DISCORD_UDP.bin"
STUN = "{BIN}stun.bin"

# Cloudflare WARP (MASQUE) endpoint ranges + UDP ports, selected by WinDivert itself.
WFRAW = (
    "not impostor and not loopback and outbound and udp and udp.PayloadLength>=1 and "
    "udp.Payload[0]>=0xC0 and ((ip.DstAddr>=162.159.0.0 and ip.DstAddr<=162.159.255.255) or "
    "(ip.DstAddr>=188.114.96.0 and ip.DstAddr<=188.114.99.255) or "
    "(ipv6.DstAddr>=2606:4700:: and ipv6.DstAddr<=2606:4700:ffff:ffff:ffff:ffff:ffff:ffff)) and "
    "(udp.DstPort==443 or udp.DstPort==500 or udp.DstPort==1701 or udp.DstPort==4443 or "
    "udp.DstPort==4500 or udp.DstPort==8095 or udp.DstPort==8443)"
)

# list-social.txt (Instagram/Meta, X/Twitter, Telegram, WhatsApp) and list-dev.txt (Vercel, Netlify:
# blocked by Roskomnadzor in 2026) are ours: they ship with the package
HOSTS_GENERAL = [
    "--nf-hostlist={LISTS}list-general.txt", "--nf-hostlist={LISTS}list-general-user.txt",
    "--nf-hostlist={LISTS}list-social.txt", "--nf-hostlist={LISTS}list-dev.txt",
]
EXCLUDES = [
    "--nf-hostlist-exclude={LISTS}list-exclude.txt",
    "--nf-hostlist-exclude={LISTS}list-exclude-user.txt",
    "--nf-ipset-exclude={LISTS}ipset-exclude.txt",
    "--nf-ipset-exclude={LISTS}ipset-exclude-user.txt",
]
IPSET_ALL = ["--nf-ipset={LISTS}ipset-all.txt"]
# Telegram data-centre ranges (the desktop/mobile clients connect to IPs, there is no host name to match)
IPSET_SOCIAL = ["--nf-ipset={LISTS}ipset-social.txt"]

# ------------------------------------------------------------------------ TLS techniques
# Every technique is a list of nfqws arguments applied to a TLS-bearing TCP flow.
MOD = lambda sni: f"--nf-desync-fake-tls-mod=rnd,dupsid,sni={sni}"
TECH = {
    # fake + overlapping split: the fake ClientHello carries a harmless SNI, the real one is
    # split at byte 1 with 681 bytes of overlap (the size of the Google ClientHello pattern).
    "fakesplit": [
        "--nf-desync=fake,multisplit", "--nf-desync-split-seqovl=681", "--nf-desync-split-pos=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=8",
        f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}", MOD("www.google.com"),
    ],
    # no fake packets at all: nothing for a "fake ban" to react to
    "split": [
        "--nf-desync=multisplit", "--nf-desync-split-seqovl=681", "--nf-desync-split-pos=1",
        f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}",
    ],
    "sni-split": [
        "--nf-desync=multisplit", "--nf-desync-split-pos=2,sniext+1",
        "--nf-desync-split-seqovl=679", f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}",
    ],
    # a Russian host name in the fake: TSPU does not throttle what it believes is domestic traffic
    "hostfake": [
        "--nf-desync=fake,hostfakesplit", "--nf-desync-hostfakesplit-mod=host=ya.ru,altorder=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=5", MOD("ya.ru"),
    ],
    "disorder": [
        "--nf-desync=fake,multidisorder", "--nf-desync-split-pos=1,midsld",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=6", MOD("www.google.com"),
    ],
    "syndata": ["--nf-desync=syndata,multidisorder"],
    # fakes that expire before the server: the target never sees the junk
    "ttl": [
        "--nf-desync=fake,fakedsplit", "--nf-desync-autottl=2", "--nf-desync-repeats=6",
        "--nf-desync-fakedsplit-pattern=0x00", MOD("www.google.com"),
    ],
    # sequence number in the FUTURE (never in the past, see rule 4)
    "seqfake": [
        "--nf-desync=fake,multisplit", "--nf-desync-split-seqovl=681", "--nf-desync-split-pos=1",
        "--nf-desync-fooling=badseq", "--nf-desync-badseq-increment=10000000",
        "--nf-desync-repeats=8", f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}", MOD("www.google.com"),
    ],
    # the YouTube rule of 2026: no fake ClientHello, only a fake host name sent
    # in front of the real one (ts fooling), the host is a google.com name
    "hostfake-g": [
        "--nf-desync=hostfakesplit", "--nf-desync-fooling=ts",
        "--nf-desync-hostfakesplit-mod=host=www.google.com",
    ],
    "max": [
        "--nf-desync=fake,fakedsplit", "--nf-desync-fakedsplit-pattern=0x00",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=11", f"--nf-desync-fake-tls={GOOGLE_TLS}",
        MOD("www.google.com"),
    ],
}


# Proven techniques of the original 23-profile set, kept verbatim (names follow the original ALT
# numbering). Their quirks are deliberate: Russian-domain ClientHellos and a STUN payload as the
# first fake are what made them work on many providers.
LEGACY = {
    "general": [
        "--nf-desync=multisplit",
        "--nf-desync-split-seqovl=568",
        "--nf-desync-split-pos=1",
        "--nf-desync-split-seqovl-pattern={BIN}tls_clienthello_4pda_to.bin"
    ],
    "alt": [
        "--nf-desync=fake,fakedsplit",
        "--nf-desync-repeats=6",
        "--nf-desync-fooling=ts",
        "--nf-desync-fakedsplit-pattern=0x00",
        "--nf-desync-fake-tls={BIN}stun.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_google_com.bin"
    ],
    "alt10": [
        "--nf-desync=fake",
        "--nf-desync-repeats=6",
        "--nf-desync-fooling=ts",
        "--nf-desync-fake-tls={BIN}stun.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_4pda_to.bin"
    ],
    "alt11": [
        "--nf-desync=fake,multisplit",
        "--nf-desync-split-seqovl=664",
        "--nf-desync-split-pos=1",
        "--nf-desync-fooling=ts",
        "--nf-desync-repeats=8",
        "--nf-desync-split-seqovl-pattern={BIN}tls_clienthello_www_sferum_ru.bin",
        "--nf-desync-fake-tls={BIN}stun2.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_sferum_ru.bin"
    ],
    "alt12": [
        "--nf-desync=fake,multisplit",
        "--nf-desync-split-seqovl=664",
        "--nf-desync-split-pos=1",
        "--nf-desync-fooling=ts",
        "--nf-desync-repeats=8",
        "--nf-desync-split-seqovl-pattern={BIN}tls_clienthello_www_sferum_ru.bin",
        "--nf-desync-fake-tls={BIN}stun.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_sferum_ru.bin"
    ],
    "alt13": [
        "--nf-desync=fake,hostfakesplit",
        "--nf-desync-fooling=ts",
        "--nf-desync-hostfakesplit-mod=host=mail.ru,altorder=1",
        "--nf-desync-repeats=5",
        "--nf-desync-fake-tls={BIN}tls_clienthello_sochi_park.bin",
        "--nf-desync-fake-tls={BIN}stun2.bin"
    ],
    "alt2": [
        "--nf-desync=multisplit",
        "--nf-desync-split-seqovl=652",
        "--nf-desync-split-pos=2",
        "--nf-desync-split-seqovl-pattern={BIN}tls_clienthello_www_google_com.bin"
    ],
    "alt3": [
        "--nf-desync=fake,hostfakesplit",
        "--nf-desync-fake-tls-mod=rnd,dupsid,sni=ya.ru",
        "--nf-desync-hostfakesplit-mod=host=ya.ru,altorder=1",
        "--nf-desync-fooling=ts"
    ],
    "alt4": [
        "--nf-desync=fake,multisplit",
        "--nf-desync-repeats=6",
        "--nf-desync-fooling=badseq",
        "--nf-desync-badseq-increment=1000",
        "--nf-desync-fake-tls={BIN}stun.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_google_com.bin"
    ],
    "alt8": [
        "--nf-desync=fake",
        "--nf-desync-fake-tls-mod=none",
        "--nf-desync-repeats=6",
        "--nf-desync-fooling=badseq",
        "--nf-desync-badseq-increment=2"
    ],
    "alt9": [
        "--nf-desync=hostfakesplit",
        "--nf-desync-repeats=4",
        "--nf-desync-fooling=ts,md5sig",
        "--nf-desync-hostfakesplit-mod=host=ozon.ru"
    ],
    "exp": [
        "--nf-desync=fake,multisplit",
        "--nf-desync-split-seqovl=480",
        "--nf-desync-split-pos=1",
        "--nf-desync-fooling=ts",
        "--nf-desync-repeats=4",
        "--nf-desync-split-seqovl-pattern={BIN}stun2.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_sferum_ru.bin"
    ],
    "fta-alt": [
        "--nf-desync=fake,fakedsplit",
        "--nf-desync-split-pos=1",
        "--nf-desync-fooling=badseq",
        "--nf-desync-badseq-increment=2",
        "--nf-desync-repeats=8",
        "--nf-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com"
    ],
    "simple-fake-alt": [
        "--nf-desync=fake",
        "--nf-desync-repeats=6",
        "--nf-desync-fooling=badseq",
        "--nf-desync-badseq-increment=2",
        "--nf-desync-fake-tls={BIN}stun2.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_google_com.bin"
    ],
    "simple-fake-alt2": [
        "--nf-desync=fake",
        "--nf-desync-repeats=6",
        "--nf-desync-fooling=ts",
        "--nf-desync-fake-tls={BIN}stun2.bin",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_sferum_ru.bin"
    ],
    "simple-fake": [
        "--nf-desync=fake",
        "--nf-desync-repeats=6",
        "--nf-desync-fooling=ts",
        "--nf-desync-fake-tls={BIN}tls_clienthello_www_google_com.bin"
    ]
}
TECH.update(LEGACY)
TECH.update({
    # Lighter than `fakesplit`: 3 fake ClientHellos instead of 8. Every new TLS connection pays for
    # its fakes on the uplink, and a page opens dozens of them; if this one works on a provider it
    # is the one that opens pages quicker.
    "fakesplit-lite": [
        "--nf-desync=fake,multisplit", "--nf-desync-split-seqovl=681", "--nf-desync-split-pos=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=3",
        f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}", MOD("www.google.com"),
    ],
    # 16 KB freeze on Cloudflare/Hetzner/OVH/...: TSPU lets a connection through only if it reads a
    # whitelisted host name in it (2026). A fake host name from the domestic whitelist is
    # put in front of the real one; `ts,md5sig` make the server ignore it. Different names, because
    # which ones a given operator's whitelist accepts differs.
    "hostfake-vk": [
        "--nf-desync=hostfakesplit", "--nf-desync-fooling=ts,md5sig",
        "--nf-desync-hostfakesplit-mod=host=vk.com", "--nf-desync-repeats=4",
    ],
    "hostfake-gu": [
        "--nf-desync=hostfakesplit", "--nf-desync-fooling=ts,md5sig",
        "--nf-desync-hostfakesplit-mod=host=gosuslugi.ru", "--nf-desync-repeats=4",
    ],
    # variations around the family that worked in a real tune report (fake + disorder/dsplit + ts)
    "disorder-sni": [
        "--nf-desync=fake,multidisorder", "--nf-desync-split-pos=1,sniext+1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=6", MOD("www.google.com"),
    ],
    "disorder-ya": [
        "--nf-desync=fake,multidisorder", "--nf-desync-split-pos=1,midsld",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=6", MOD("ya.ru"),
    ],
    "fdisorder": [
        "--nf-desync=fake,fakeddisorder", "--nf-desync-split-pos=1,midsld",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=6", MOD("www.google.com"),
    ],
})


# ------------------------------------------------------------------------------ masked fakes
# `--nf-mask=<hosts>` is NetFreedom's own option (see src/mask.rs). The built-in engine then builds
# every fake itself, shaped like a real browser's (Chrome / Firefox) and with a server name drawn
# from the list, instead of sending the same static blob each time; it also replaces the overlap
# pattern of a multisplit and the fake host of hostfakesplit. On Linux nfqws never sees the option
# (nftrules::split_args strips it) and sends the static fakes that stay in the strategy as they are.
MASK_RU = ("ya.ru,yandex.ru,dzen.ru,vk.com,mail.ru,ok.ru,gosuslugi.ru,sberbank.ru,ozon.ru,"
           "wildberries.ru,avito.ru,rutube.ru,2gis.ru,kinopoisk.ru")
MASK_WORLD = "www.google.com,www.microsoft.com,www.apple.com,www.cloudflare.com,www.amazon.com,www.bing.com"
MASK_MIX = MASK_RU + "," + MASK_WORLD
MASK = lambda pool: f"--nf-mask={pool}"

# technique -> host pool of its mask
MASKED = {"mask": MASK_MIX, "mask-lite": MASK_MIX, "mask-disorder": MASK_MIX, "mask-split": MASK_MIX, "mask-hostfake": MASK_RU}

TECH.update({
    # the geometry of `fakesplit` (the one that works on most providers), but nothing is a constant:
    # fake hello, overlap and QUIC fakes are different for every connection
    "mask": [
        "--nf-desync=fake,multisplit", "--nf-desync-split-seqovl=681", "--nf-desync-split-pos=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=4",
        f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}", MOD("www.google.com"), MASK(MASK_MIX),
    ],
    "mask-lite": [
        "--nf-desync=fake,multisplit", "--nf-desync-split-seqovl=681", "--nf-desync-split-pos=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=2",
        f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}", MOD("www.google.com"), MASK(MASK_MIX),
    ],
    "mask-disorder": [
        "--nf-desync=fake,multidisorder", "--nf-desync-split-pos=1,midsld",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=4", MOD("www.google.com"), MASK(MASK_MIX),
    ],
    # no fake packets, only the overlap in front of the split differs every time
    "mask-split": [
        "--nf-desync=multisplit", "--nf-desync-split-seqovl=681", "--nf-desync-split-pos=1",
        f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}", MASK(MASK_MIX),
    ],
    # a different domestic name in front of the real one for every connection (16 KB freeze)
    "mask-hostfake": [
        "--nf-desync=hostfakesplit", "--nf-desync-fooling=ts,md5sig",
        "--nf-desync-hostfakesplit-mod=host=ya.ru", "--nf-desync-repeats=4", MASK(MASK_RU),
    ],
})


# ----------------------------------------------------------------- evidence-driven family (4.6)
# Two real `tune --bypass` reports on one provider (Nov 2026) split the strategies cleanly:
#   * all three 8/10 winners (hostfake, alt13, disorder-ya) = `fake` + a split that reorders or
#     fronts the hello (hostfakesplit / multidisorder) + `ts` fooling + a DOMESTIC name (ya.ru,
#     mail.ru) both in the fake ClientHello and in the fake host;
#   * the losers fail on Cloudflare and X with SYN time-outs, and they are exactly the ones with
#     a google.com decoy (disorder, fdisorder, max, balanced, hostfake-g) or with md5sig added
#     (alt9, hostfake-vk, hostfake-gu, mask-hostfake). Both factors are confounded in that data,
#     so each strategy below changes ONE thing against the winner `hostfake`, and `tune` can
#     separate the factors on the user's own provider.
HF = lambda host, repeats=5, order="altorder=1", extra=(): [
    "--nf-desync=fake,hostfakesplit", f"--nf-desync-hostfakesplit-mod=host={host}" + (f",{order}" if order else ""),
    "--nf-desync-fooling=ts", f"--nf-desync-repeats={repeats}", MOD(host), *extra,
]
DIS = lambda sni, repeats=6: [
    "--nf-desync=fake,multidisorder", "--nf-desync-split-pos=1,midsld",
    "--nf-desync-fooling=ts", f"--nf-desync-repeats={repeats}", MOD(sni),
]
TECH.update({
    "hf-mail": HF("mail.ru"),                   # other domestic name (alt13 uses a fake file instead)
    "hf-vk": HF("vk.com"),                      # hostfake-vk WITHOUT md5sig: tests the md5sig factor
    "hf-gosuslugi": HF("gosuslugi.ru"),         # hostfake-gu WITHOUT md5sig
    "hf-ozon": HF("ozon.ru"),                   # alt9 WITHOUT md5sig
    "hf-rzd": HF("rzd.ru"),                     # name used for Discord in field reports
    "hf-dzen": HF("dzen.ru"),
    "hf-r3": HF("ya.ru", repeats=3),            # same as hostfake, a smaller burst
    "hf-r8": HF("ya.ru", repeats=8),            # same as hostfake, a bigger one
    "hf-plain-order": HF("ya.ru", order=None),  # hostfake without altorder=1
    "disorder-mail": DIS("mail.ru"),            # disorder-ya with the other domestic name
    "disorder-r3": DIS("ya.ru", repeats=3),
    # the winner, built anew for every connection from a pool of domestic names (Windows engine;
    # nfqws on Linux ignores --nf-mask and sends the static hostfake)
    "mask-hf": [*HF("ya.ru", repeats=4), MASK(MASK_RU)],
    # mask-hostfake without md5sig
    "mask-hostfake-ts": ["--nf-desync=hostfakesplit", "--nf-desync-fooling=ts",
                         "--nf-desync-hostfakesplit-mod=host=ya.ru", "--nf-desync-repeats=4", MASK(MASK_RU)],
})
MASKED.update({"mask-hf": MASK_RU, "mask-hostfake-ts": MASK_RU})

# ------------------------------------------------------------------ the December 2026 wave (4.9)
# What operators changed in autumn 2026 (admin chronicles, Forbes on the 2.27 bn
# RUB machine-learning filter), and what each new strategy answers:
#   * names that pass the white list include ok.ru (measured: the same IP, SNI ok.ru, passes at
#     once while another name stops after 16 KB), sberbank.ru and wildberries.ru are on every
#     operator list: one more fake host each, the single factor of `hf-*`;
#   * since 26.10 some operators cut a TLS ClientHello towards foreign addresses on 443. A filter
#     that matches the record header or the SNI in ONE segment loses it when the hello is cut in
#     many small pieces (the first piece is one byte, SNI cut in the middle): `hello-cut-*`;
#   * UDP is cut first (QUIC silent since 05.10, UDP and TCP together since 10.11). A browser that
#     waits for a QUIC handshake that never ends opens every page late: the `*-tcp` strategies do
#     not forward QUIC to listed hosts at all, so the browser uses TCP at once (built-in engine;
#     nfqws keeps sending fakes);
#   * a machine-learning filter learns constant patterns: the masked strategies already make every
#     fake different, and the cut positions of `hello-cut-b` are different from the usual `1,midsld`.
TECH.update({
    "yt-disorder": TECH["hostfake"],
    "yt-disorder2": TECH["hostfake"],
    "hf-ok": HF("ok.ru"),
    "hf-sber": HF("sberbank.ru"),
    "hf-wb": HF("wildberries.ru"),
    # December 2026: the hostfake family with a fake ClientHello FILE of that site (Chrome 158 shape,
    # new random keys and GREASE for every connection through `rnd`) instead of a built-in one
    "hf-dzen-bin": [
        "--nf-desync=fake,hostfakesplit", "--nf-desync-hostfakesplit-mod=host=dzen.ru,altorder=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=5",
        "--nf-desync-fake-tls={BIN}tls_clienthello_dzen_ru.bin", "--nf-desync-fake-tls-mod=rnd,dupsid",
    ],
    "hf-ok-bin": [
        "--nf-desync=fake,hostfakesplit", "--nf-desync-hostfakesplit-mod=host=ok.ru,altorder=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=5",
        "--nf-desync-fake-tls={BIN}tls_clienthello_ok_ru.bin", "--nf-desync-fake-tls-mod=rnd,dupsid",
    ],
    "hf-max-bin": [
        "--nf-desync=fake,hostfakesplit", "--nf-desync-hostfakesplit-mod=host=max.ru,altorder=1",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=5",
        "--nf-desync-fake-tls={BIN}tls_clienthello_max_ru.bin", "--nf-desync-fake-tls-mod=rnd,dupsid",
    ],
    # the hello in five pieces and no fake packet at all: nothing for a fake ban to react to
    "hello-cut-a": [
        "--nf-desync=multisplit", "--nf-desync-split-pos=1,3,sniext+1,midsld",
        "--nf-desync-split-seqovl=2", f"--nf-desync-split-seqovl-pattern={GOOGLE_TLS}",
    ],
    # the same cuts, but out of order and with a domestic fake in front (the family that won in tune)
    "hello-cut-b": [
        "--nf-desync=fake,multidisorder", "--nf-desync-split-pos=1,3,sniext+1,midsld",
        "--nf-desync-fooling=ts", "--nf-desync-repeats=4", MOD("ya.ru"),
    ],
})
# strategies that do not forward QUIC to listed hosts (technique -> same name without the suffix)
QUIC_OFF = {"hostfake-tcp", "mask-tcp", "hello-cut-tcp"}


def quic(repeats, mask=None):
    return ["--nf-desync=fake", f"--nf-desync-repeats={repeats}", f"--nf-desync-fake-quic={GOOGLE_QUIC}",
            *([MASK(mask)] if mask else [])]


HTTP_RULE = ["--nf-desync=fake,multisplit", "--nf-desync-split-pos=method+2", "--nf-desync-fooling=ts", "--nf-desync-repeats=4"]


# Our own techniques that send fake packets. Only these get the extra googlevideo rule below: the
# proven original strategies are kept verbatim, and the split-only ones must stay free of fakes.
GV_TECHS = {"fakesplit", "fakesplit-lite", "disorder", "max", "disorder-sni", "disorder-ya", "fdisorder", "ttl", "seqfake",
            "mask", "mask-lite", "mask-disorder", "disorder-mail", "disorder-r3"}

# YouTube video comes from googlevideo.com. On some providers (MGTS, Rostelecom in autumn 2026) the
# page opens while TLS to googlevideo.com never completes with ANY of the general techniques; a
# separate rule with hostfakesplit (a google.com host in front of the real one) fixes exactly that.
GOOGLEVIDEO_RULE = [
    "--nf-filter-tcp=443", "--nf-hostlist-domains=googlevideo.com", "--nf-ip-id=zero",
    "--nf-desync=hostfakesplit", "--nf-desync-fooling=ts",
    "--nf-desync-hostfakesplit-mod=host=www.google.com",
]

# December 2026: other bypass tools added a separate googlevideo profile (a small TCP window plus a
# cut of the hello, in three variants). Field reports: no single variant works everywhere - for some
# people only one of them plays video, for others the default breaks YouTube and switching it off works.
# So we offer the googlevideo rule as a choice the tuner can measure. These two are OUR equivalents
# of the cut (the built-in engine has no wssize yet): out-of-order pieces without any fake packet.
GOOGLEVIDEO_VARIANTS = {
    # cut after the first byte and one byte before the middle of the second-level domain
    "yt-disorder": [
        "--nf-filter-tcp=443", "--nf-hostlist-domains=googlevideo.com", "--nf-ip-id=zero",
        "--nf-desync=multidisorder", "--nf-desync-split-pos=1,midsld-1",
    ],
    # another set of cuts: the hello in four pieces, one of them at the end of the SNI extension
    "yt-disorder2": [
        "--nf-filter-tcp=443", "--nf-hostlist-domains=googlevideo.com", "--nf-ip-id=zero",
        "--nf-desync=multidisorder", "--nf-desync-split-pos=2,sniext+1,midsld",
    ],
}


def classic(tech, r_quic, quic_drop=False):
    """Port based capture: the strategy for sites, Discord, YouTube, Instagram, X and games."""
    t = TECH[tech]
    m = MASKED.get(tech)
    http = HTTP_RULE + ([MASK(m)] if m else [])
    quic_ = lambda r: quic(r, m) + (["--nf-quic=drop"] if quic_drop else [])
    segs = [
        # QUIC (HTTP/3) to listed hosts
        ["--nf-filter-udp=443", *HOSTS_GENERAL, *EXCLUDES, *quic_(r_quic)],
        # QUIC to YouTube: Chrome prefers it, and it was in no rule (list-google.txt is TCP only)
        ["--nf-filter-udp=443", "--nf-hostlist={LISTS}list-google.txt", *quic_(r_quic)],
        # Discord voice + STUN
        ["--nf-filter-udp=19294-19344,50000-50100", "--nf-filter-l7=discord,stun", "--nf-desync=fake",
         "--nf-desync-repeats=6", f"--nf-desync-fake-discord={ACTIVE_DISCORD}",
         f"--nf-desync-fake-stun={ACTIVE_DISCORD}"],
        # Discord media over TCP
        ["--nf-filter-tcp=2053,2083,2087,2096,8443", "--nf-hostlist-domains=discord.media", *t],
        # YouTube video (googlevideo.com), see GOOGLEVIDEO_RULE
        *([GOOGLEVIDEO_VARIANTS.get(tech, GOOGLEVIDEO_RULE)] if tech in GV_TECHS or tech in GOOGLEVIDEO_VARIANTS else []),
        # YouTube / Google
        ["--nf-filter-tcp=443", "--nf-hostlist={LISTS}list-google.txt", "--nf-ip-id=zero", *t],
        # everything else on the lists (sites, Instagram, X, ...)
        ["--nf-filter-tcp=443", *HOSTS_GENERAL, *EXCLUDES, *t],
        # plain HTTP: listed hosts only, with an HTTP-shaped rule (rule 4)
        ["--nf-filter-tcp=80", "--nf-filter-l7=http", *HOSTS_GENERAL, *EXCLUDES, *http],
        # QUIC to blocked ranges
        ["--nf-filter-udp=443", *IPSET_ALL, *EXCLUDES, *quic_(r_quic)],
        # TLS to blocked ranges (Cloudflare, Hetzner, OVH, ... the 16 KB cut-off targets)
        ["--nf-filter-tcp=443,8443", *IPSET_ALL, *EXCLUDES, *t],
        # Telegram clients: by address, TLS port only (rule 4)
        ["--nf-filter-tcp=443", *IPSET_SOCIAL, *t],
        # game TCP: fakes only, first packets only, real data untouched (rule 2)
        ["--nf-filter-tcp={GF_TCP}", *IPSET_ALL, "--nf-desync=fake", "--nf-desync-fooling=ts",
         "--nf-desync-repeats={GAME_TCP_REPEATS}", "--nf-desync-any-protocol=1", "--nf-desync-cutoff=n2",
         "--nf-desync-fake-unknown=" + "{BIN}stun.bin"],
        # game UDP: a few fakes in front of the first packet of a flow (cutoff=n2), nothing more.
        # Lean by default: 2 x 100 bytes (0.2 KB per flow) instead of 6 x 1250 bytes (7.5 KB);
        # `burst=full` in the settings brings the old payload back (see capture::set_full_fakes)
        ["--nf-filter-udp={GF_UDP}", *IPSET_ALL, "--nf-desync=fake", "--nf-desync-repeats={GAME_REPEATS}",
         "--nf-desync-any-protocol=1", "--nf-desync-cutoff=n2",
         "--nf-desync-fake-unknown-udp={GAME_FAKE}"],
    ]
    head = ["--nf-capture-tcp=80,443,2053,2083,2087,2096,8443,{GF_TCP}", "--nf-capture-udp=443,19294-19344,50000-50100,{GF_UDP}"]
    return flatten(segs, head)


def lean(quic_args, port_repeats, port_cutoff, extra=(), port_fake=ACTIVE_UDP):
    """WARP handshake only: IP-range raw filter, no list files, nothing else is touched."""
    segs = [
        ["--nf-filter-udp=443", *quic_args, *extra],
        ["--nf-filter-udp=500,1701,4443,4500,8095,8443", "--nf-desync=fake", f"--nf-desync-repeats={port_repeats}",
         "--nf-desync-any-protocol=1", f"--nf-desync-cutoff=n{port_cutoff}",
         f"--nf-desync-fake-unknown-udp={port_fake}", *extra],
    ]
    return flatten(segs, ["--nf-capture-raw={WFRAW}"])


def flatten(segs, head):
    out = list(head)
    for i, s in enumerate(segs):
        if i:
            out.append("--nf-new")
        out.extend(s)
    return out


# ------------------------------------------------------------------------------ the table
# (name, description, classic args or None, lean args or None)
STRATEGIES = [
    # The fallback ports (500, 1701, 4443, ...) are rarely used by WARP, and a 1250-byte fake there
    # cost 12 x 1250 = 15 KB of uplink per attempt. A 100-byte STUN-shaped fake does the same job
    # on those ports (warp-lowburst has used it since 4.5) at 0.6 KB. Several fake files multiply:
    # the engine sends every file `repeats` times (warp-mix: 2 files). `warp-heavy` keeps the old
    # 1250-byte payload for providers that need it.
    ("warp", "WARP handshake only, 6 fake QUIC Initials, 100-byte fakes on the fallback ports (default)",
     None, lean(quic(6), 6, 2, port_fake=STUN)),
    ("warp-mask", "WARP handshake only, 4 fake Initials, each different and valid, browser-like (built-in engine)",
     None, lean(quic(4, MASK_MIX), 4, 2, port_fake=STUN)),
    ("warp-heavy", "WARP handshake only, 11 fake Initials and 1250-byte port fakes: for providers that need more noise",
     None, lean(quic(11), 10, 4)),
    ("warp-ttl", "WARP handshake only, fakes expire before Cloudflare (TTL 6)",
     None, lean(quic(6), 4, 2, extra=["--nf-desync-ttl=6"], port_fake=STUN)),
    ("warp-mix", "WARP handshake only, two different fake Initials, 3 copies of each",
     None, lean(["--nf-desync=fake", "--nf-desync-repeats=3", f"--nf-desync-fake-quic={GOOGLE_QUIC}",
                 "--nf-desync-fake-quic={BIN}quic_initial_rutube_ru.bin"], 6, 2, port_fake=STUN)),
    # Competitive games. The strategy only runs while a connection is being set up (and when WARP
    # re-handshakes), never on game packets, so what it can change is the size of the burst that
    # leaves your uplink at that moment: a burst of N x 1.2 KB fakes occupies a slow uplink for
    # N x 2 ms (at 5 Mbit/s) and shows up as a jitter spike. These three trade fakes for burst.
    ("warp-esports", "WARP handshake only, 3 fake Initials: half the burst of the default",
     None, lean(quic(3), 4, 2, port_fake=STUN)),
    ("warp-esports-ttl", "WARP handshake only, 3 fakes that expire after 5 hops (TTL 5)",
     None, lean(quic(3), 4, 2, extra=["--nf-desync-ttl=5"], port_fake=STUN)),
    ("warp-min", "WARP handshake only, 2 fake Initials and 100-byte port fakes: the smallest burst",
     None, lean(quic(2), 3, 2, port_fake=STUN)),
    ("warp-lowburst", "WARP handshake only, 4 fake Initials; port rules use a 100-byte fake",
     None, lean(quic(4), 6, 2, port_fake=STUN)),
]
BYPASS = [
    # evidence order (see "evidence-driven family"): the three measured winners, then the
    # one-factor variants around them, then everything else in its previous order
    ("hostfake", "fake ClientHello + hostfakesplit with a domestic name (ya.ru), ts: 8/10 in field reports", "hostfake", 6),
    ("alt13", "original ALT13: hostfakesplit mail.ru (8/10 in field reports)", "alt13", 6),
    ("disorder-ya", "fake + out-of-order with a domestic SNI (ya.ru) (8/10 in field reports)", "disorder-ya", 6),
    ("hf-mail", "like hostfake with the name mail.ru", "hf-mail", 6),
    ("hf-vk", "like hostfake with the name vk.com (ts only, no md5sig)", "hf-vk", 6),
    ("hf-gosuslugi", "like hostfake with the name gosuslugi.ru (ts only, no md5sig)", "hf-gosuslugi", 6),
    ("hf-ozon", "like hostfake with the name ozon.ru (ts only, no md5sig)", "hf-ozon", 6),
    ("hf-rzd", "like hostfake with the name rzd.ru", "hf-rzd", 6),
    ("hf-dzen", "like hostfake with the name dzen.ru", "hf-dzen", 6),
    ("hf-ok", "like hostfake with the name ok.ru (a name the white list lets through, 2026)", "hf-ok", 6),
    ("hf-sber", "like hostfake with the name sberbank.ru", "hf-sber", 6),
    ("hf-wb", "like hostfake with the name wildberries.ru", "hf-wb", 6),
    ("hf-dzen-bin", "hostfake with dzen.ru and a Chrome 158 fake file of that site, fresh keys every time", "hf-dzen-bin", 6),
    ("hf-ok-bin", "hostfake with ok.ru and a Chrome 158 fake file of that site, fresh keys every time", "hf-ok-bin", 6),
    ("hf-max-bin", "hostfake with max.ru and a Chrome 158 fake file of that site, fresh keys every time", "hf-max-bin", 6),
    ("hf-r3", "like hostfake with 3 repeats: a smaller burst per connection", "hf-r3", 3),
    ("hf-r8", "like hostfake with 8 repeats: for providers that need more noise", "hf-r8", 6),
    ("hf-plain-order", "like hostfake without altorder=1", "hf-plain-order", 6),
    ("disorder-mail", "like disorder-ya with the name mail.ru", "disorder-mail", 6),
    ("disorder-r3", "like disorder-ya with 3 repeats: a smaller burst", "disorder-r3", 3),
    ("mask-hf", "hostfake built anew for every connection from domestic names (Windows engine)", "mask-hf", 4),
    ("mask-hostfake-ts", "mask-hostfake without md5sig (ts only)", "mask-hostfake-ts", 4),
    ("balanced", "fake + overlapping split with a harmless SNI (good first try)", "fakesplit", 6),
    ("mask", "balanced geometry, but every fake is built anew like a browser's ClientHello (Windows engine)", "mask", 4),
    ("mask-lite", "mask with 2 fakes and 2 QUIC fakes: the smallest burst per connection", "mask-lite", 2),
    ("mask-disorder", "mask with out-of-order segments", "mask-disorder", 4),
    ("mask-split", "overlapping split with a fresh fake overlap every time, no fake packets", "mask-split", 4),
    ("mask-hostfake", "16 KB freeze: a different domestic fake host for every connection (ts+md5sig)", "mask-hostfake", 4),
    ("balanced-lite", "like balanced with 3 fakes and 3 QUIC fakes: less uplink burst per connection", "fakesplit-lite", 3),
    ("hostfake-vk", "16 KB freeze: fake host vk.com in front of the real one (ts+md5sig)", "hostfake-vk", 6),
    ("hostfake-gu", "16 KB freeze: fake host gosuslugi.ru in front of the real one (ts+md5sig)", "hostfake-gu", 6),
    ("disorder", "fake + out-of-order segments (worked in field tests)", "disorder", 11),
    ("max", "fake + fakedsplit, 11 repeats (worked in field tests)", "max", 11),
    ("disorder-sni", "fake + out-of-order, split at the SNI extension", "disorder-sni", 6),
    ("fdisorder", "fake + fake-disorder split (ts)", "fdisorder", 6),
    ("split", "overlapping split only, no fake packets (light, immune to fake bans)", "split", 6),
    ("sni-split", "split at the SNI extension", "sni-split", 6),
    ("hostfake-g", "hostfakesplit with a google.com host, ts (aimed at YouTube video, 2026)", "hostfake-g", 6),
    ("syndata", "payload inside SYN + out-of-order segments (IPv4)", "syndata", 6),
    ("ttl", "fakes that expire before the server (auto TTL)", "ttl", 6),
    ("seqfake", "fake with a future sequence number", "seqfake", 11),
    # December 2026: ClientHello cut towards foreign addresses, UDP/QUIC cut, learning filter
    ("hello-cut-a", "ClientHello cut into five pieces, no fake packets (answer to the ClientHello cut on 443)", "hello-cut-a", 6),
    ("hello-cut-b", "five out-of-order pieces + a domestic fake (ya.ru), ts", "hello-cut-b", 6),
    ("hostfake-tcp", "hostfake, and QUIC to listed hosts is not forwarded: the browser uses TCP at once (UDP is cut)", "hostfake", 6),
    # YouTube video that does not play although the page opens (December 2026 field reports)
    ("yt-disorder", "hostfake for sites; YouTube video (googlevideo.com) in out-of-order pieces, no fakes", "yt-disorder", 6),
    ("yt-disorder2", "like yt-disorder with another set of cuts (SNI extension end): the one that helped in field reports", "yt-disorder2", 6),
    ("mask-tcp", "mask, and QUIC to listed hosts is not forwarded (built-in engine drops it, nfqws fakes it)", "mask", 4),
    ("hello-cut-tcp", "hello-cut-a, and QUIC to listed hosts is not forwarded", "hello-cut-a", 6),
    # the proven strategies of the original set, kept verbatim (the ALT numbering)
    ("general", "original: overlapping split, 4pda pattern", "general", 6),
    ("alt", "original ALT: fake + fakedsplit, STUN + Google fakes", "alt", 6),
    ("alt2", "original ALT2: overlapping split at position 2", "alt2", 6),
    ("alt3", "original ALT3: hostfakesplit ya.ru", "alt3", 6),
    ("alt4", "original ALT4: fake + multisplit, future seq 1000", "alt4", 6),
    ("alt8", "original ALT8: plain fake, future seq 2", "alt8", 6),
    ("alt9", "original ALT9: hostfakesplit ozon.ru, ts+md5sig", "alt9", 6),
    ("alt10", "original ALT10: fake with STUN + 4pda ClientHello", "alt10", 6),
    ("alt11", "original ALT11: fake + multisplit 664, sferum.ru", "alt11", 6),
    ("alt12", "original ALT12: like ALT11 with a different STUN fake", "alt12", 6),
    ("exp", "original EXP: fake + multisplit 480", "exp", 6),
    ("simple-fake", "original SIMPLE FAKE: plain fake, ts", "simple-fake", 6),
    ("simple-fake-alt", "original SIMPLE FAKE ALT: plain fake, future seq 2", "simple-fake-alt", 6),
    ("simple-fake-alt2", "original SIMPLE FAKE ALT2: STUN + sferum.ru fakes", "simple-fake-alt2", 6),
    ("fta-alt", "original FAKE TLS AUTO ALT: fakedsplit, future seq 2", "fta-alt", 6),
]
for name, desc, tech, r in BYPASS:
    STRATEGIES.append((name, desc, classic(tech, r, quic_drop=name in QUIC_OFF), None))

# ------------------------------------------------------------------------------- emission


RUST_HEADER = "\n".join(("// " + l).rstrip() for l in """NetFreedom - open, local, reversible access to the open Internet.
Copyright (C) 2026 Sergey (PsyGioX) <https://github.com/PsyGioX>
Project home: https://github.com/PsyGioX/NetFreedom

SPDX-License-Identifier: GPL-3.0-only

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, version 3 of the License.

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program. If not, see <https://www.gnu.org/licenses/>.""".splitlines()) + "\n\n"


def rust_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    pool, idx = [], {}

    def intern(args):
        if args is None:
            return None
        key = tuple(args)
        if key not in idx:
            idx[key] = len(pool)
            pool.append(args)
        return idx[key]

    rows = [(n, d, intern(c), intern(l)) for n, d, c, l in STRATEGIES]
    out = [RUST_HEADER + "// @generated by tools/gen_strategies.py - do not edit by hand.\n"]
    out.append(f"pub const WFRAW: &str = {rust_str(WFRAW)};\n")
    for i, args in enumerate(pool):
        out.append(f"static S{i}: &[&str] = &[")
        out.extend(f"    {rust_str(a)}," for a in args)
        out.append("];\n")
    out.append("pub static PROFILES: &[crate::profiles::Profile] = &[")
    for n, d, c, l in rows:
        cs = f"Some(S{c})" if c is not None else "None"
        ls = f"Some(S{l})" if l is not None else "None"
        out.append(f"    crate::profiles::Profile {{ name: {rust_str(n)}, desc: {rust_str(d)}, classic: {cs}, lean: {ls} }},")
    out.append("];")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
