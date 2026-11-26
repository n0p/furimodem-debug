#!/usr/bin/env python3
"""Genera src/trace_db.bin a partir de los headers de ps_trace_db.

Formato (little endian):
    "TDB1" | u32 n_ids | n_ids * (u32 id, u32 name_off) | n_slots * ...
    ... | u32 n_slots | n_slots * (u16 slot, u8 family) | blob de nombres

- Los IDs salen de `#define NOMBRE 0xXXXXXXXX,NOMBRE_size`.
- La familia se deduce del prefijo del nombre / del fichero de origen.
- Los nombres van en un blob NUL-terminated, ordenados por id para búsqueda
  binaria en Rust.

Uso:  python3 scripts/gen_trace_db.py <dir_pstrace_db> src/trace_db.bin
"""

import re
import struct
import sys
import glob
import os

FAMILIES = [
    ("EMM", {"EMM"}),
    ("ESM", {"ESM"}),
    ("NAS", {"NAS", "NASMSG"}),
    ("RRC", {"ERRC", "LRRCE", "RRCE", "CSCE", "CSE"}),
    ("NRRC", {"NRRC"}),
    ("LPP", {"LPP", "LPP_EXT", "RRLP", "LCS", "LCSCE", "LBS"}),
    ("SIM", {"SIM", "USIM", "USIMSRV", "SIMMNGR", "L4BSIM", "CUIM", "UIM"}),
    ("IMS", {"IMS", "IMSM", "IMSSTACK", "IMC", "IMCB", "IMSUA", "IMSA", "IMCSMS", "IMSMS"}),
    ("CS", {"CC", "MM", "SMS", "SM", "SS", "GMM", "VGMM", "VGSM", "CSS", "CISS", "SMSAL", "GMSS", "CCISMCORE"}),
    ("DATA", {"DATA", "DPS", "PDN", "TCPIP", "TFTLIB", "SMU", "CSM", "SNDCP", "LLC", "D2", "IWLAN",
              "SBP", "SBPM", "L4BPDN", "BPDN", "PSILIB"}),
    ("L2", {"MAC", "RLC", "PDCP", "BMC", "UMAC", "URLC", "DRLC", "ENPDCP", "NPDCP", "UL2", "EL2PORTAL", "LURR", "URR"}),
    ("PHY", {"L1", "L1D", "EL1", "NL1", "UL1", "GP1", "GP2", "GP4", "MLL1", "L1SP", "L1AUDIO", "EVL1", "XL1", "MRS", "NL1", "RATDM"}),
    ("AT", {"AT", "ATCI", "ATP", "ATCI"}),
    ("STK", {"STK", "STKBRG", "STKDRV", "BIP", "CUIM"}),
    ("GNSS", {"GNSS", "UAGPS", "AGPS"}),
    ("SYS", {"CCCI", "IPC", "FS", "NVRAM", "MCF", "SYSTEM", "EVENT", "INIT", "DHL", "ICD", "SST", "EX",
             "DPC", "FLC", "RSRA", "DMF", "NAL", "WLC", "DRV", "CUSTOM", "CERT", "CRPTBRG", "XCAP", "SASE",
             "VDM", "GISE", "TMC", "MCIF", "IDC", "DPFM", "RSVAE", "NALDBG", "LIO", "FA", "WRPM",
             "OSTD", "TCM", "SLEEP", "LS", "EMI"}),
]
DEF_RE = re.compile(r"#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+0x([0-9A-Fa-f]{8})\s*,")


def module_of(fname: str) -> str:
    b = os.path.basename(fname)[:-2]  # sin .h
    m = re.search(r"_(?:trc|dhl_trace)_mod_([a-z0-9]+?)_utmd$", b)
    if m:
        return m.group(1).upper()
    return b.split("_")[0].upper()


def family_for(name: str, fname: str) -> int:
    mod = module_of(fname)
    for i, (fam, mods) in enumerate(FAMILIES):
        if mod in mods:
            return i
    # fallback por prefijo del nombre de la traza
    up = name.upper()
    for i, (fam, mods) in enumerate(FAMILIES):
        if any(up.startswith(m + "_") for m in mods):
            return i
    return len(FAMILIES)  # MISC


def main() -> int:
    src_dir, out_path = sys.argv[1], sys.argv[2]
    names: dict[int, str] = {}
    slots: dict[int, int] = {}

    for f in sorted(glob.glob(os.path.join(src_dir, "*.h"))):
        txt = open(f, errors="ignore").read()
        for name, hexid in DEF_RE.findall(txt):
            tid = int(hexid, 16)
            names.setdefault(tid, name)
            slot = tid >> 16
            fam = family_for(name, f)
            prev = slots.get(slot)
            # preferir familias "concretas" (no MISC) para el slot
            if prev is None or (prev == 10 and fam != 10):
                slots[slot] = fam

    ids = sorted(names)
    blob = bytearray()
    offs = []
    for tid in ids:
        offs.append((tid, len(blob)))
        blob += names[tid].encode("ascii", "replace") + b"\0"

    with open(out_path, "wb") as fh:
        fh.write(b"TDB1")
        fh.write(struct.pack("<I", len(ids)))
        for tid, off in offs:
            fh.write(struct.pack("<II", tid, off))
        fh.write(struct.pack("<I", len(slots)))
        for slot in sorted(slots):
            fh.write(struct.pack("<HB", slot, slots[slot]))
        fh.write(struct.pack("<I", len(blob)))
        fh.write(blob)

    print(f"{len(ids)} ids, {len(slots)} slots, {len(blob)} bytes de nombres, "
          f"{os.path.getsize(out_path)} bytes total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
