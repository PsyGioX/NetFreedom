#!/usr/bin/env python3
"""Writes dist/<windows|linux>/DATA-SHA256.txt: the manifest `netfreedom update` downloads.

Run it after you change a list or a fake in dist/, then commit the result:
    python3 tools/make-data-manifest.py            # serial = previous + 1 (only if something changed)
    python3 tools/make-data-manifest.py --serial 12

Only data goes in: the site lists (never *-user.txt) and bin/*.bin (never ACTIVE_*).
"""
import hashlib, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LISTS = ["list-general.txt", "list-google.txt", "list-social.txt", "list-dev.txt",
         "list-exclude.txt", "ipset-all.txt", "ipset-social.txt", "ipset-exclude.txt"]

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def body(d):
    rows = [f"{sha(d / 'lists' / n)}  lists/{n}" for n in LISTS if (d / 'lists' / n).is_file()]
    for p in sorted((d / 'bin').glob('*.bin')):
        if not p.name.startswith('ACTIVE_') and re.fullmatch(r'[A-Za-z0-9_-]{1,64}\.bin', p.name):
            rows.append(f"{sha(p)}  bin/{p.name}")
    return "\n".join(rows) + "\n"

def main():
    forced = int(sys.argv[sys.argv.index('--serial') + 1]) if '--serial' in sys.argv else None
    for plat in ("windows", "linux"):
        d = ROOT / "dist" / plat
        out = d / "DATA-SHA256.txt"
        rows = body(d)
        old_serial, old_rows = 0, ""
        if out.exists():
            t = out.read_text()
            m = re.search(r"^# serial (\d+)$", t, re.M)
            old_serial = int(m.group(1)) if m else 0
            old_rows = "\n".join(l for l in t.splitlines() if l and not l.startswith("#")) + "\n"
        if forced is None and rows == old_rows and out.exists():
            print(f"{plat}: unchanged, serial {old_serial}")
            continue
        serial = forced if forced is not None else old_serial + 1
        out.write_text(f"# netfreedom-data 1\n# serial {serial}\n" + rows)
        print(f"{plat}: serial {serial}, {rows.count(chr(10))} files")

main()
