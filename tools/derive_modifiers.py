#!/usr/bin/env python3
"""Read the memory-instruction MODIFIER bits out of llvm-18, per subtarget.

tools/derive_memory_tables.py reads the opcode tables; the modifier spellings
(glc/slc/dlc versus CDNA-3's sc0/nt/sc1) were hard-coded next to the emitter
instead, which is how one shared GFX9 file came to spell gfx942's cache bits
the way Vega spells them.

Method: pick a base encoding that decodes cleanly, then flip one bit at a time
over the modifier window and diff the rendering against the base.  What the
extra token is, and which bit produces it, both fall out of the diff -- no
manual, no carry-across between generations.

Writes modifiers.json into $AMDMEM_TABLES.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from derive_memory_tables import (  # noqa: E402  -- must follow the sys.path.insert above
    OUT,
    decode_many,
)

ADDR, D0, VDST, SADDR, SRSRC, SOFF0 = 0x11, 0x22, 0x44, 0x33, 2, 128

CPUS = ["gfx803", "gfx900", "gfx90a", "gfx942", "gfx1030", "gfx1100"]

# Bits that change the operand list rather than adding a trailing suffix:
# setting them alongside the cache bits renames the instruction, so they
# take no part in the order probe.
NOT_A_MOD = ("lds", "idxen", "offen", "gds")


# encoding class -> (word0 base, word1 base, bit window)
def mubuf(mcpu, op):
    return (
        (0b111000 << 26) | (op << 18) | (1 << 12),
        (SOFF0 << 24) | (SRSRC << 16) | (D0 << 8) | ADDR,
    )


FLAT_LAY = {
    "gfx803": (14, 18),
    "gfx900": (14, 18),
    "gfx90a": (14, 18),
    "gfx942": (14, 18),
    "gfx1030": (14, 18),
    "gfx1100": (16, 18),
}
FLAT_NOSA = {
    "gfx803": 0x7F,
    "gfx900": 0x7F,
    "gfx90a": 0x7F,
    "gfx942": 0x7F,
    "gfx1030": 0x7D,
    "gfx1100": 0x7C,
}


def flat(mcpu, opseg):
    """GFX8 has no segment field: only the flat_* (segment 0) form exists
    there, and its SADDR must read zero rather than the "off" marker."""
    op, seg = opseg
    segsh, opsh = FLAT_LAY[mcpu]
    sa = 0 if seg == 0 else FLAT_NOSA[mcpu]
    return (
        (0b110111 << 26) | (op << opsh) | (seg << segsh),
        (VDST << 24) | (sa << 16) | (D0 << 8) | ADDR,
    )


def smem(mcpu, op):
    enc = 0b110000 if mcpu in ("gfx803", "gfx900", "gfx90a", "gfx942") else 0b111101
    return ((enc << 26) | (op << 18) | (1 << 17) | (0x08 << 6) | 0x02, 0x24)


def ds(mcpu, op):
    sh = 17 if mcpu in ("gfx803", "gfx900", "gfx90a", "gfx942") else 18
    return ((0b110110 << 26) | (op << sh), (VDST << 24) | (D0 << 8) | ADDR)


def tokens(txt):
    """Trailing space-separated modifier tokens of a rendering."""
    if not txt:
        return None
    body = txt.split(None, 1)
    if len(body) == 1:
        return []
    ops = body[1]
    # modifiers follow the last comma-separated operand, space separated
    last = ops.split(",")[-1].strip().split()
    return last[1:] if last else []


def sweep(mcpu, name, mk, ops, bits):
    """For each candidate opcode, diff bit-flip renderings against the base."""
    found, base0, wbase = {}, None, None
    for op in ops:
        w = mk(mcpu, op)
        base = decode_many(mcpu, {"b": w}, 8)["b"]
        if not base:
            continue
        bt = tokens(base)
        cands = {}
        for b in bits:
            cands[b] = (
                (w[0] ^ (1 << b), w[1]) if b < 32 else (w[0], w[1] ^ (1 << (b - 32)))
            )
        got = decode_many(mcpu, cands, 16)
        for b, txt in got.items():
            if not txt:
                continue
            if txt.split()[0] != base.split()[0]:
                continue  # flipped into a different opcode; not a modifier
            new = [t for t in tokens(txt) if t not in bt]
            if len(new) == 1:
                found.setdefault(b, set()).add(new[0])
        if base0 is None:
            base0, wbase = base.split()[0], w
    # llvm prints the modifiers in a fixed order that is NOT the bit order --
    # GFX11 FLAT prints "glc slc dlc" off bits 14, 15, 13 -- so setting them
    # all at once and reading the sequence back is the only way to get it.
    order = []
    mbits = [
        b
        for b, v in found.items()
        if len(v) == 1
        and not (set(v) & set(NOT_A_MOD))
        and not sorted(v)[0].startswith("offset:")
    ]
    if mbits:
        wall = (
            wbase[0] | sum(1 << b for b in mbits if b < 32),
            wbase[1] | sum(1 << (b - 32) for b in mbits if b >= 32),
        )
        allt = decode_many(mcpu, {"a": wall}, 4)["a"]
        if allt and allt.split()[0] == base0:
            names = {n for v in found.values() for n in v}
            order = [t for t in tokens(allt) if t in names]
    return ({str(b): sorted(v) for b, v in sorted(found.items())}, base0, order)


# Bit windows: everything in the word that is neither the encoding prefix nor
# the opcode/segment/offset fields, so a modifier cannot be missed by having
# guessed its position.  FLAT word0[25] is outside the 7-bit opcode field and
# carries SCC on CDNA 2 and SC1 on CDNA 3; the earlier hard-coded tables had no
# entry for it at all, so an encoding that set it decoded and printed nothing.
# The FLAT window has to skip that target's segment-select field, which is
# word0[15:14] up to GFX10 and word0[17:16] on GFX11: flipping a segment bit
# renames the instruction rather than adding a modifier.
FLAT_BITS = {m: [12, 13, 16, 17, 25] for m in CPUS}
FLAT_BITS["gfx1100"] = [12, 13, 14, 15, 25]

CLASSES = [
    ("mubuf", mubuf, [0x14, 0x1D, 0x0C, 0x1C], lambda m: list(range(12, 19))),
    (
        "flat",
        flat,
        [(0x14, 2), (0x11, 2), (0x50, 2), (0x1C, 2), (0x14, 0), (0x11, 0), (0x1C, 0)],
        lambda m: FLAT_BITS[m],
    ),
    ("smem", smem, [0x00, 0x02], lambda m: list(range(14, 18))),
    ("ds", ds, [0x36, 0x00], lambda m: [16, 17]),
]

if __name__ == "__main__":
    out = {}
    for mcpu in CPUS:
        out[mcpu] = {}
        for name, mk, ops, bits in CLASSES:
            f, base, order = sweep(mcpu, name, mk, ops, bits(mcpu))
            out[mcpu][name] = {"bits": f, "order": order}
            print(
                "%-8s %-6s %-24s %-56s %s" % (mcpu, name, base or "-", f, order),
                flush=True,
            )
    os.makedirs(OUT, exist_ok=True)
    json.dump(out, open(os.path.join(OUT, "modifiers.json"), "w"), indent=1)
