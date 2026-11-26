#!/usr/bin/env python3
"""Genera src/formats_db.bin: id de traza -> cadena de formato.

Las cadenas salen de los `*_utmd.json` del BSP (campo `traceDefs[].format`)
y de los `_size` de los headers de pstrace_db. Se indexa por **id** (no por
nombre) para que el decodificador no tenga que resolver el nombre primero.

Formato (little endian):
    "FDB1" | u32 n | n * (u32 id, u32 fmt_off, u32 fmt_len,
                          u32 spec_off, u32 spec_len) | blob

Las entradas van ordenadas por id (búsqueda binaria) y el blob es UTF-8 sin
NUL, direccionado por off/len.

Uso: python3 scripts/gen_formats_db.py <dir_utmd_json> <dir_pstrace_db> src/formats_db.bin
"""
import glob
import json
import os
import re
import struct
import sys


def from_utmd(root):
    """id -> format, de los traceDefs de los JSON.

    Los JSON no traen el id: se cruzan por nombre con los headers.
    """
    names = {}
    for f in glob.glob(os.path.join(root, "**", "*_utmd.json"), recursive=True):
        try:
            d = json.load(open(f, encoding="utf-8"))
        except Exception:
            continue
        for item in d.get("traceDefs", []):
            for name, info in item.items():
                fmt = info.get("format")
                if fmt:
                    names[name] = fmt
    return names


def from_headers(root):
    """nombre -> id, y nombre -> _size (para los que no tienen JSON)."""
    ids, sizes = {}, {}
    for f in glob.glob(os.path.join(root, "*.h")):
        t = open(f, "rb").read()
        for m in re.finditer(rb'#define\s+(\w+)\s+(0x[0-9a-fA-F]{8})\s*,', t):
            v = int(m.group(2), 16)
            if v > 0x01000000 and m.group(1) not in ids:
                ids[m.group(1).decode()] = v
        for m in re.finditer(rb'#define\s+(\w+)_size\s+"([^"]*)"', t):
            sizes[m.group(1).decode()] = m.group(2).decode("latin1")
    return ids, sizes


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    utmd_dir, hdr_dir, out = sys.argv[1:4]

    fmts = from_utmd(utmd_dir)
    ids, sizes = from_headers(hdr_dir)

    # id -> (formato legible, lista de tipos del _size)
    table = {}
    for name, fmt in fmts.items():
        if name in ids:
            table[ids[name]] = (fmt, sizes.get(name, ""))
    for name, sz in sizes.items():
        if name in ids and ids[name] not in table:
            table[ids[name]] = ("", sz)

    items = sorted(table.items())
    blob = bytearray()
    entries = []
    for tid, (fmt, spec) in items:
        fb = fmt.encode("utf-8")
        sb = spec.encode("latin1")
        fmt_off = len(blob); blob += fb
        spec_off = len(blob); blob += sb
        entries.append((tid, fmt_off, len(fb), spec_off, len(sb)))

    with open(out, "wb") as f:
        f.write(b"FDB1")
        f.write(struct.pack("<I", len(entries)))
        for e in entries:
            f.write(struct.pack("<IIIII", *e))
        f.write(bytes(blob))
    print(f"{len(entries)} formatos -> {out} ({os.path.getsize(out)} B)")


if __name__ == "__main__":
    main()
