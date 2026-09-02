#!/usr/bin/env python3
"""Derive the vector-ALU opcode and operand tables from llvm-objdump.

Why this file exists
--------------------
The per-generation VOP grammars were originally produced by copying the GFX11
file and remapping opcode numbers by hand.  That is how 95 opcodes came to
name a different instruction than they encode, and how three quarters of the
VOPC family came to print the wrong destination register.  Every mnemonic,
every operand position and every operand width below is read off `llvm-objdump` 18 in the
pinned container, one encoding at a time (tools/probe_opcodes.py).

Method
------
For each hardware target in the corpus, and for each opcode of each vector
encoding class, a set of probe encodings is planted in a synthetic code object
whose ELF header -- and therefore the subtarget llvm-objdump selects -- is
copied from a real object for that target.  The probes differ from each other
in exactly one field, so the operand each field feeds can be read off the
difference rather than assumed:

  A  vdst=6  src0=v2 src1=v3 src2=v4     B  vdst=12 src0=v7 src1=v8 src2=v10
  C  vdst=6  src0=v2 src1=v3 src2=s2     D  vdst=12 src0=v7 src1=v8 src2=s16
  E  vdst=6  src0=v2 src1=v3 src2=0      F  vdst=12 src0=v7 src1=v8 src2=0
  G  vdst=6  src0=v2 src1=0  src2=0      H  vdst=12 src0=v7 src1=0  src2=0
  S,T  as A and E but word0[14:8]=8      -> VOP3B if the text changes

Every field holds a different value in each member of a pair, and the values
are pairwise distinct across fields, so an operand's source field follows from
which probe changed it and cannot be a coincidence.  On top of each of A, C, E
and G sits one probe per modifier field -- word1[31:29] (negate), word0[10:8]
(absolute value), word0[15] (clamp, or the CDNA accumulator select),
word1[28:27] (output modifier, or the packed high halves) and word0[14:11]
(op_sel) -- because an opcode that rejects a VGPR in src2 rejects it in the
modifier probe too, and a modifier read off a rejected probe would silently
read as 'not rendered'.

An opcode is recorded only when llvm-objdump decodes the probe **at the probe
address** and prints an instruction rather than `.long` or an "invalid
register" comment; anything else is left out rather than guessed at.

The derived tables are then replayed against every vector instruction in the
test corpus (tools/measure) and any template that does not reproduce
llvm-objdump's exact text is reported, so a mistake here shows up as a number
rather than as a plausible-looking table.
"""
from __future__ import annotations

import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from probe_opcodes import probe  # noqa: E402

OUT = os.path.join(HERE, "vop_tables.json")

# Which encoding-class layout each generation uses.  VOP1/VOP2/VOPC have been
# stable since GCN1; VOP3 moved prefix at GFX10 and VOP3P moved with it.
GEN_OF = {}
for _g, _ts in (
    ("gfx7", (700, 701, 702, 703, 704, 705)),
    ("gfx8", (801, 802, 803, 805, 810)),
    ("gfx9", (900, 902, 904, 906, 908, 909, "90a", "90c", 940, 941, 942)),
    ("gfx10", (1010, 1011, 1012, 1013, 1030, 1031, 1032, 1033, 1034, 1035, 1036)),
    ("gfx11", (1100, 1101, 1102, 1103)),
):
    for _t in _ts:
        GEN_OF["gfx" + str(_t)] = _g

V3PFX = {
    "gfx7": 0b110100,
    "gfx8": 0b110100,
    "gfx9": 0b110100,
    "gfx10": 0b110101,
    "gfx11": 0b110101,
}


def v3(gen, op, vdst=6, m=0, clamp=0, s0=0x102, s1=0x103, s2=0x104, omod=0, neg=0):
    return [
        (V3PFX[gen] << 26) | (op << 16) | (clamp << 15) | (m << 8) | vdst,
        s0 | (s1 << 9) | (s2 << 18) | (omod << 27) | (neg << 29),
    ]


def v3p(gen, op, **kw):
    if gen in ("gfx7", "gfx8", "gfx9"):
        base = (0b110100111 << 23) | (op << 16)
    else:
        base = (0b110011 << 26) | (op << 16)
    w = v3(gen, 0, **kw)
    return [base | (w[0] & 0xFFFF), w[1]]


# The probe variants.  Nine pure operand shapes, chosen so that every field
# holds a different value in each member of a pair and so that a field whose
# operand is a scalar, a vector or unused is covered by at least one shape;
# plus, on each of the four "first of a pair" shapes, one probe per modifier
# field.  The modifier probes have to exist per shape because an opcode that
# rejects a VGPR in src2 rejects it in the modifier probe too, and a modifier
# read off a rejected probe silently reads as "not rendered".
SHAPES = {
    "A": dict(vdst=6, m=0, s0=0x102, s1=0x103, s2=0x104),
    "B": dict(vdst=12, m=0, s0=0x107, s1=0x108, s2=0x10A),
    "C": dict(vdst=6, m=0, s0=0x102, s1=0x103, s2=2),
    "D": dict(vdst=12, m=0, s0=0x107, s1=0x108, s2=16),
    "E": dict(vdst=6, m=0, s0=0x102, s1=0x103, s2=0),
    "F": dict(vdst=12, m=0, s0=0x107, s1=0x108, s2=0),
    "G": dict(vdst=6, m=0, s0=0x102, s1=0, s2=0),
    "H": dict(vdst=12, m=0, s0=0x107, s1=0, s2=0),
    "S": dict(vdst=6, m=8, s0=0x102, s1=0x103, s2=0x104),
    "T": dict(vdst=6, m=8, s0=0x102, s1=0x103, s2=0),
    # src1 as a NON-ZERO scalar.  Without these two, the only probes that
    # decode for an opcode which rejects a VGPR in src1 are G and H, where
    # src1 reads 0 and so renders `s0` -- the same text the unused-modifier
    # field renders -- and the operand gets attributed to the wrong field.
    # That is how v_readlane_b32's lane select came to be read out of word0.
    "J": dict(vdst=6, m=0, s0=0x102, s1=3, s2=0),
    "K": dict(vdst=12, m=0, s0=0x107, s1=17, s2=0),
}
MODSHAPES = ("A", "C", "E", "G")
# One probe per modifier BIT, not per modifier field: setting all three negate
# bits at once is rejected by any opcode with fewer than three sources, and a
# rejected probe reads as 'this modifier is not rendered'.
MODBITS = {}
for _i in range(3):
    MODBITS[f"neg{_i}"] = dict(neg=1 << _i)
    MODBITS[f"abs{_i}"] = dict(m=1 << _i)
for _i in range(4):
    MODBITS[f"os{_i}"] = dict(m=8 << _i)
MODBITS["clamp"] = dict(clamp=1)
for _i in (1, 2, 3):
    MODBITS[f"om{_i}"] = dict(omod=_i)


def probe_set(gen, cls, op):
    P = {}
    if cls == "VOP1":
        P["A"] = [(0b0111111 << 25) | (6 << 17) | (op << 9) | 0x102]
        P["B"] = [(0b0111111 << 25) | (12 << 17) | (op << 9) | 0x107]
    elif cls == "VOP2":
        P["A"] = [(op << 25) | (6 << 17) | (3 << 9) | 0x102]
        P["B"] = [(op << 25) | (12 << 17) | (8 << 9) | 0x107]
    elif cls == "VOPC":
        P["A"] = [(0b0111110 << 25) | (op << 17) | (3 << 9) | 0x102]
        P["B"] = [(0b0111110 << 25) | (op << 17) | (8 << 9) | 0x107]
    else:
        mk = v3 if cls == "VOP3" else v3p
        for nm, sh in SHAPES.items():
            P[nm] = mk(
                gen,
                op,
                vdst=sh["vdst"],
                m=sh["m"],
                s0=sh["s0"],
                s1=sh["s1"],
                s2=sh["s2"],
            )
        for sh in MODSHAPES:
            b = SHAPES[sh]
            for mod, over in MODBITS.items():
                kw = dict(vdst=b["vdst"], m=b["m"], s0=b["s0"], s1=b["s1"], s2=b["s2"])
                kw.update(over)
                P[f"{mod}@{sh}"] = mk(gen, op, **kw)
    return P


CLASSES = (("VOP1", 256), ("VOP2", 62), ("VOPC", 256), ("VOP3", 1024), ("VOP3P", 128))


def sweep(target):
    gen = GEN_OF[target]
    ps = []
    for cls, n in CLASSES:
        for op in range(n):
            for k, ws in probe_set(gen, cls, op).items():
                ps.append((f"{cls}|{op}|{k}", ws))
    res, err = probe(target, ps)
    out = collections.defaultdict(dict)
    for tag, _ in ps:
        cls, op, k = tag.split("|")
        if not res[tag]:
            continue
        t, nw = res[tag]
        if not t.startswith(".long") and "/*" not in t:
            out[f"{cls}|{op}"][k] = [t, nw]
    return dict(out), err


if __name__ == "__main__":
    tsv = os.path.join(os.environ["AMDREV_WORK"], "work.tsv")
    targets = (
        sorted({ln.split("\t")[2] for ln in open(tsv)})
        if len(sys.argv) < 2
        else sys.argv[1:]
    )
    allsw = {}
    for t in targets:
        if GEN_OF[t] == "gfx7":
            continue  # LLVM has no pre-GCN3 disassembler
        allsw[t], _ = sweep(t)
        print(t, len(allsw[t]), flush=True)
    json.dump(allsw, open(os.path.join(HERE, "vop_sweep.json"), "w"))
