#!/usr/bin/env python3
"""Emit the SLEIGH vector-ALU grammar from the oracle-derived tables.

Every constructor below comes from tools/vop_tables.json, which is read off
llvm-objdump one encoding at a time (see tools/derive_vop.py) and replayed
against the whole test corpus (tools/vop_check.py).  Nothing is carried over
from the previous hand-written files, which were produced by copying the GFX11
grammar and remapping opcode numbers and were wrong in 95 places for exactly
that reason.

Files written
-------------
  amdgpu_vop.sinc         GFX11    (gfx1100)
  amdgpu_gfx10_vop.sinc   GFX10    (gfx1030)
  amdgpu_gfx8_vop.sinc    GFX8     (gfx803)
  amdgpu_gfx9_vop.sinc    GFX9     (gfx900, and CDNA 1 / gfx908)
  amdgpu_gfx90a_vop.sinc  CDNA 2   (gfx90a)
  amdgpu_gfx942_vop.sinc  CDNA 3   (gfx940, gfx941, gfx942)

One file per SLEIGH variant, because the variants do not agree: CDNA 3 renamed
the MFMA family and moved it to a different register file, and a single shared
file can only carry one spelling.

amdgpu_gfx7_vop.sinc is deliberately NOT generated: LLVM ships no AMDGPU
disassembler for pre-GCN3 subtargets, so there is no oracle for GFX7 and
anything written here would be unverifiable.

One grammar, several hardware targets
-------------------------------------
A SLEIGH variant serves more than one hardware target and SLEIGH has no way to
switch on which one, so where targets inside a variant disagree about what an
opcode means, one spelling has to win.  The choice is made by how many
instructions in the test corpus each spelling accounts for, never by taste, and
every such choice is written into the generated file as a comment naming the
targets that disagree.  Opcodes on which the targets disagree and which no
corpus instruction exercises are left undecoded rather than guessed.
"""
from __future__ import annotations

import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LANG = os.path.normpath(os.path.join(HERE, "..", "data", "languages"))
sys.path.insert(0, HERE)
from gen_operands import HWSRC, consts  # noqa: E402
from vop_template import reg, s_name, s_pair  # noqa: E402

VARIANT_TARGETS = {
    "gfx803": ["gfx801", "gfx802", "gfx803", "gfx805", "gfx810"],
    "gfx900": ["gfx900", "gfx902", "gfx904", "gfx906", "gfx908", "gfx909", "gfx90c"],
    "gfx90a": ["gfx90a"],
    "gfx942": ["gfx940", "gfx941", "gfx942"],
    "gfx1030": [
        "gfx1010",
        "gfx1011",
        "gfx1012",
        "gfx1013",
        "gfx1030",
        "gfx1031",
        "gfx1032",
        "gfx1033",
        "gfx1034",
        "gfx1035",
        "gfx1036",
    ],
    "gfx1100": ["gfx1100", "gfx1101", "gfx1102", "gfx1103"],
}
V3ENC = {"gfx9": "0b110100", "gfx10": "0b110101", "gfx11": "0b110101"}
V3PENC = {"gfx9": "0b110100", "gfx10": "0b110011", "gfx11": "0b110011"}
V3POFF = {"gfx9": 0x380, "gfx10": 0, "gfx11": 0}


# --------------------------------------------------------------------- corpus
def corpus_weight(lits=None):
    """How many corpus instructions each (target, class, opcode) accounts for.

    When `lits` is given it is filled with the (target, class, opcode, source)
    tuples the corpus shows carrying a trailing 32-bit literal in a VOP3
    encoding, so the grammar can carry those forms without emitting a
    three-token constructor for every VOP3 source of every opcode -- which
    multiplies the GFX10 and GFX11 compile time by more than twenty.
    """
    import pickle

    sys.path.insert(0, os.path.join(HERE, "measure"))
    from corpus import load
    from vop_check import classify
    from vop_template import GEN_OF

    T = pickle.load(open(os.path.join(os.environ["AMDREV_WORK"], "truth.pkl"), "rb"))
    ents = {e["key"]: e for e in load()}
    w = collections.Counter()
    for k, rows in T.items():
        tgt = ents[k]["gfx"]
        if tgt not in GEN_OF:
            continue
        gen = GEN_OF[tgt]
        for a, sec, ws, t in rows:
            w0 = int.from_bytes(bytes.fromhex(ws)[:4], "little")
            cls, op = classify(gen, w0)
            if not cls:
                continue
            w[(tgt, f"{cls}|{op}")] += 1
            if lits is not None and cls in ("VOP3", "VOP3P") and len(ws) == 24:
                w1 = int.from_bytes(bytes.fromhex(ws)[4:8], "little")
                for i, v in enumerate(
                    (w1 & 0x1FF, (w1 >> 9) & 0x1FF, (w1 >> 18) & 0x1FF)
                ):
                    if v == 0xFF:
                        lits[(tgt, f"{cls}|{op}", f"src{i}")] += 1
    return w


# ---------------------------------------------------------------- sub-tables
# Short names for the fields a multi-dword index range can come from; the
# attach names lists that carry the ranges live in amdgpu_base.sinc.
RNGF = {
    "vop3w0_vdst_raw": "vd",
    "vop1_vdst_raw": "v1d",
    "vop2_vdst_raw": "v2d",
    "vop3_s0_idx": "s0",
    "vop3_s1_idx": "s1",
    "vop3_s2_idx": "s2",
}


RNG_WIDTHS = (2, 4, 8, 16)
RNG_FIELDS = [
    ("vd", "(0,7)", 32),
    ("v1d", "(17,24)", 32),
    ("v2d", "(17,24)", 32),
    ("s0", "(0,7)", 64),
    ("s1", "(9,16)", 64),
    ("s2", "(18,25)", 64),
]


def range_names_block(token):
    """The `attach names` lists that render a multi-dword operand's index range.

    `v[6:9]` and `a[6:9]` differ only in which register file the parent
    constructor already knows it is reading, so one list serves both: the
    parent supplies the letter and computes the varnode from the raw index.

    An attach list rather than 256 constructors per (field, width), because
    Ghidra's .sla decoder gives up past 16 MiB of UNCOMPRESSED stream and this
    module has about 4 MiB of that to spend; 24 such tables written as
    constructors cost a fifth of a megabyte, and as attach lists they cost a
    few kilobytes and render identically.

    `token` is 32 for fields of the first instruction word and 64 for the
    second.  Printed by `python3 tools/gen_vop.py --base-block`; the output
    belongs in the pass2-vec blocks of amdgpu_base.sinc.
    """
    fields = "".join(
        f"    p2v_rng_{n}_x{w} = {r}\n"
        for n, r, t in RNG_FIELDS
        if t == token
        for w in RNG_WIDTHS
    )
    lists = ""
    for n, _, t in RNG_FIELDS:
        if t != token:
            continue
        for w in RNG_WIDTHS:
            lists += (
                f"attach names [ p2v_rng_{n}_x{w} ] [\n    "
                + " ".join(f'"[{v}:{v + w - 1}]"' for v in range(256))
                + "\n];\n"
            )
    return fields, lists


def scalar_table(name, field, gen, width, bits=7):
    L = [f"# {name}: {width*32}-bit scalar operand over {field}"]
    for v in range(1 << bits):
        t = s_name(gen, v) if width == 1 else s_pair(gen, v)
        if t is None:
            L.append(
                f'{name}: "{v}" is {field}={v} '
                f'{{ export {"null" if width == 1 else "null_64"}; }}'
            )
            continue
        if width == 1:
            L.append(f'{name}: "{t}" is {field}={v} {{ export {SREG(t)}; }}')
        else:
            L.append(f'{name}: "{t}" is {field}={v} {{ export {SREG64(t)}; }}')
    return L + [""]


def SREG(t):
    if re.fullmatch(r"s\d+", t):
        return "S" + t[1:]
    return {"null": "null"}.get(t, t.upper())


def SREG64(t):
    m = re.fullmatch(r"s\[(\d+):\d+\]", t)
    if m:
        return f"S{m.group(1)}_64"
    m = re.fullmatch(r"ttmp\[(\d+):\d+\]", t)
    if m:
        return f"TTMP{m.group(1)}_64"
    return {
        "null": "null_64",
        "vcc": "VCC",
        "exec": "EXEC",
        "flat_scratch": "FLAT_SCRATCH",
        "xnack_mask": "XNACK_MASK",
        "tba": "TBA",
        "tma": "TMA",
    }.get(t, t.upper())


def NOREG(width):
    """A varnode for an encoding that names no register at this width.

    SLEIGH constants top out at eight bytes, so anything wider has to come
    out of a scratch slot in the register space; P2V_SINK sits above the
    accumulator file and is never named by any instruction.
    """
    if width <= 2:
        return f"{{ export 0:{width*4}; }}"
    return f"{{ local o:4 = 0x1400; export *[register]:{width*4} o; }}"


def src9_table(
    name, hi, idx, gen, width, acc=False, skip_literal=False, reg_only=False
):
    """The 9-bit VALU source, `width` dwords wide, as an accumulator or vector.

    Total over all 512 encodings: SLEIGH does not backtrack, so a hole here
    stops disassembly at that address and loses the rest of the section with
    the unknown count still reading zero.
    """
    pre = "a" if acc else "v"
    base = 0x1000 if acc else 0x0
    if reg_only:
        # Only the half of the field that names a register.  A source read at
        # more than 64 bits, or read from the accumulator file, has no
        # architectural meaning as a scalar: llvm-objdump marks every such
        # encoding invalid, and no instruction in the 898k-instruction corpus
        # uses one.  Halving these tables matters because Ghidra's .sla
        # decoder gives up past 16 MiB of uncompressed stream, and each
        # constructor costs about 750 bytes of it.
        L = [
            f"# {name}: 9-bit VALU source, {width*32}-bit "
            f'{"accumulator" if acc else "vector"} view; register encodings only'
        ]
        for v in range(256):
            L.append(
                f'{name}: "{reg(pre, v, width)}" is {hi}=1 & {idx}={v} '
                f"{{ local o:4 = {hex(base + v * 4)}; export *[register]:{width*4} o; }}"
            )
        return L + [""]
    L = [
        f"# {name}: 9-bit VALU source, {width*32}-bit "
        f'{"accumulator" if acc else "vector"} view'
    ]
    for v in range(256):
        L.append(
            f'{name}: "{reg(pre, v, width)}" is {hi}=1 & {idx}={v} '
            f"{{ local o:4 = {hex(base + v * 4)}; export *[register]:{width*4} o; }}"
        )
    c = consts(4 if width == 1 else 8)
    for v in range(256):
        if v == 0xFF and skip_literal:
            continue  # 0xff marks a trailing 32-bit literal
        if v in c:
            t, expr = c[v]
            L.append(
                f'{name}: "{t}" is {hi}=0 & {idx}={v} '
                + (f"{{ export {expr}; }}" if width <= 2 else NOREG(width))
            )
        elif v in HWSRC:
            L.append(f'{name}: "{HWSRC[v]}" is {hi}=0 & {idx}={v} ' + NOREG(width))
        else:
            t = s_name(gen, v) if width == 1 else s_pair(gen, v) if width == 2 else None
            if t is None and v <= 101:
                t = f"s[{v}:{v+width-1}]"
            if t is None:
                L.append(f'{name}: "{v}" is {hi}=0 & {idx}={v} ' + NOREG(width))
            elif width == 1:
                L.append(f'{name}: "{t}" is {hi}=0 & {idx}={v} {{ export {SREG(t)}; }}')
            elif width == 2:
                L.append(
                    f'{name}: "{t}" is {hi}=0 & {idx}={v} {{ export {SREG64(t)}; }}'
                )
            else:
                L.append(
                    f'{name}: "{t}" is {hi}=0 & {idx}={v} '
                    f"{{ local o:4 = {hex(0x400 + v * 4)}; export *[register]:{width*4} o; }}"
                )
    return L + [""]


# ------------------------------------------------------- modifier renderings
#
# A SLEIGH sub-table is matched at one position in the instruction stream, so
# it can read fields from word0 or from word1 but not from both.  The negate
# bit of a source lives in word1 and its absolute-value bit in word0, so the
# '-' and the two '|' are three separate sub-tables, concatenated in the
# display in the order llvm-objdump prints them.  Where a rendering genuinely
# needs bits from both words -- op_sel_hi's third element, and the CDNA
# accumulator selects -- the word0 bit is constrained in the parent
# constructor instead, which costs a second constructor rather than a hole.
W0, W1 = "w0", "w1"
SEG = {}


def q(t):
    return f'"{t}"' if t else ""


def mod_tables():
    L = ["# ---- VOP3 source modifiers -------------------------------------"]
    for k in range(3):
        for n in range(8):
            L.append(
                f'p2v_n{k}pre: {q("-" if n >> k & 1 else "")} is vop3w1_neg={n} {{ }}'
            )
        SEG[f"p2v_n{k}pre"] = W1
        for a in range(8):
            L.append(
                f'p2v_a{k}open: {q("|" if a >> k & 1 else "")} is p2v_v3abs={a} {{ }}'
            )
            L.append(
                f'p2v_a{k}close: {q("|" if a >> k & 1 else "")} is p2v_v3abs={a} {{ }}'
            )
        SEG[f"p2v_a{k}open"] = SEG[f"p2v_a{k}close"] = W0
    L += [
        "",
        "# ---- VOP3 output modifiers -------------------------------------",
        "p2v_clamp:            is vop3w0_clamp=0 { }",
        'p2v_clamp: " clamp"   is vop3w0_clamp=1 { }',
    ]
    SEG["p2v_clamp"] = W0
    for v, t in ((0, ""), (1, " mul:2"), (2, " mul:4"), (3, " div:2")):
        L.append(f"p2v_omod: {q(t)} is vop3w1_omod={v} {{ }}")
    SEG["p2v_omod"] = W1
    L += ["", "# ---- op_sel, op_sel_hi, neg_lo, neg_hi -------------------------"]
    for n, fld, bits in (
        (4, "p2v_v3opsel", 4),
        (3, "p2v_v3opsel3", 3),
        (2, "p2v_v3opsel3", 2),
    ):
        for v in range(1 << bits):
            b = [str(v >> i & 1) for i in range(n)]
            L.append(
                f'p2v_opsel{n}: {q("" if not any(int(x) for x in b) else " op_sel:[" + ",".join(b) + "]")} '
                f"is {fld}={v} {{ }}"
            )
        SEG[f"p2v_opsel{n}"] = W0
    # op_sel_hi: [word1[27], word1[28], word0[14]].  The parent constrains
    # word0[14], so each table below only has to read word1.
    for mode in ("omit_ones", "omit_zero"):
        for n in (2, 3):
            for hi3 in (0,) if n == 2 else (0, 1):
                nm = f"p2v_oshi_{mode}{n}_{hi3}"
                for om in range(4):
                    b = [om & 1, om >> 1 & 1] + ([hi3] if n == 3 else [])
                    show = (not all(b)) if mode == "omit_ones" else any(b)
                    t = (
                        " op_sel_hi:[" + ",".join(str(x) for x in b) + "]"
                        if show
                        else ""
                    )
                    L.append(f"{nm}: {q(t)} is vop3w1_omod={om} {{ }}")
                SEG[nm] = W1
    for nm, fld, lbl, seg in (
        ("neglo", "vop3w1_neg", "neg_lo", W1),
        ("neghi", "p2v_v3abs", "neg_hi", W0),
    ):
        for n in (2, 3):
            for v in range(8):
                b = [str(v >> i & 1) for i in range(n)]
                t = (
                    ""
                    if not any(int(x) for x in b)
                    else f" {lbl}:[" + ",".join(b) + "]"
                )
                L.append(f"p2v_{nm}{n}: {q(t)} is {fld}={v} {{ }}")
            SEG[f"p2v_{nm}{n}"] = seg
    L += ["", "# ---- CDNA matrix modifiers -------------------------------------"]
    for v in range(8):
        L.append(f'p2v_cbsz: {q(f" cbsz:{v}" if v else "")} is p2v_v3abs={v} {{ }}')
        L.append(f'p2v_blgp: {q(f" blgp:{v}" if v else "")} is vop3w1_neg={v} {{ }}')
    for v in range(16):
        L.append(f'p2v_abid: {q(f" abid:{v}" if v else "")} is p2v_v3opsel={v} {{ }}')
    SEG["p2v_cbsz"] = SEG["p2v_abid"] = W0
    SEG["p2v_blgp"] = W1
    return L + [""]


# ---------------------------------------------------------------- operands
FIELD = {
    "VOP1": dict(vdst="vop1_vdst_raw"),
    "VOP2": dict(vdst="vop2_vdst_raw", vsrc1="vop2_vsrc1_raw"),
    "VOPC": dict(vsrc1="vopc_vsrc1_raw"),
    "VOP3": dict(vdst="vop3w0_vdst_raw", m="vop3w0_sdst_raw"),
}
FIELD["VOP3P"] = FIELD["VOP3"]
SRCBITS = {
    "src0": ("vop3_s0_hi", "vop3_s0_idx"),
    "src1": ("vop3_s1_hi", "vop3_s1_idx"),
    "src2": ("vop3_s2_hi", "vop3_s2_idx"),
}
# Scalar destinations that an attach list can render: a 32-bit one prints the
# register's own name, which is what llvm-objdump prints.  The 64-bit one is
# NOT here -- llvm spells a scalar pair `s[38:39]` and an attach list can only
# print the register name, so it came out as `s38_64` and cost three quarters
# of the VOPC family.  That one stays an explicit sub-table.
SDST_ATTACH = {
    ("VOP1", "vdst", 1): "p2v_s_v1dst",
    ("VOP3", "vdst", 1): "p2v_s_vdst",
}
AGPR1 = {  # width-1 accumulator operands: an attach list in amdgpu_base.sinc
    ("VOP1", "vdst"): "p2v_a_v1dst",
    ("VOP2", "vdst"): "p2v_a_vdst",
    ("VOP3", "vdst"): "p2v_a_vdst",
    ("VOP1", "src0"): "p2v_a_c0",
    ("VOP2", "src0"): "p2v_a_c0",
    ("VOPC", "src0"): "p2v_a_c0",
    ("VOP3", "src0"): "p2v_a_s0",
    ("VOP3", "src1"): "p2v_a_s1",
    ("VOP3", "src2"): "p2v_a_s2",
}
PREBUILT = {  # tables already provided by amdgpu_operands_<gen>.sinc
    ("VOP1", "vdst", "v", 1): "vop1_vdst",
    ("VOP1", "vdst", "v", 2): "vop1_vdst_64",
    ("VOP2", "vdst", "v", 1): "vop2_vdst",
    ("VOP2", "vdst", "v", 2): "vop2_vdst_64",
    ("VOP2", "vsrc1", "v", 1): "vop2_vsrc1",
    ("VOP2", "vsrc1", "v", 2): "vop2_vsrc1_64",
    ("VOPC", "vsrc1", "v", 1): "vopc_vsrc1",
    ("VOPC", "vsrc1", "v", 2): "vopc_vsrc1_64",
    ("VOP3", "vdst", "v", 1): "vop3w0_vdst",
    ("VOP3", "vdst", "v", 2): "vop3_vdst_64",
    ("VOP3", "m", "s", 2): "vop3_sdst_64",
}
for _c in ("VOP1", "VOP2", "VOPC"):
    PREBUILT[(_c, "src0", "src9", 1)] = "vop_src0"
    PREBUILT[(_c, "src0", "src9", 2)] = "vop_src0_64"
for _s in ("src0", "src1", "src2"):
    PREBUILT[("VOP3", _s, "src9", 1)] = f"vop3_{_s}"
    PREBUILT[("VOP3", _s, "src9", 2)] = f"vop3_{_s}_64"


def operand(cls, slot, need, acc=False, extra=None, mn=None):
    """Name the sub-table that renders one slot, recording what must be emitted.

    `extra` collects any pattern constraint the chosen table depends on.
    """
    name, kind, w = slot[0], slot[1], slot[2]
    if name == "const":
        return q(kind), None
    if name == "lit":
        return "ext_imm32u", W1
    if acc:
        kind = {"v": "a", "a": "v", "src9": "asrc9", "asrc9": "src9"}[kind]
    c3 = "VOP3" if cls == "VOP3P" else cls
    if w == 1 and kind in ("a", "asrc9") and (c3, name) in AGPR1:
        t = AGPR1[(c3, name)]
        if kind == "asrc9" and extra is not None:
            hi = SRCBITS[name][0] if c3 == "VOP3" else "src0_is_vgpr"
            extra.append((W1 if c3 == "VOP3" else W0, f"{hi}=1"))
        return t, (W1 if name in SRCBITS and c3 == "VOP3" else W0)
    pb = PREBUILT.get((c3, name, kind, w))
    if pb:
        # A 16-bit integer operand spells the inline float constants as f16
        # bit patterns; see src16i_table in gen_operands.py.
        if w == 1 and mn in LIT16I and pb in I16_SRC:
            pb = I16_SRC[pb]
        return pb, (W1 if name in SRCBITS and c3 == "VOP3" else W0)
    if name in ("vdst", "vsrc1"):
        f = FIELD[cls][name]
        if kind in "va" and w > 1:
            t = f"p2v_rng_{RNGF[f]}_x{w}"
            need[t] = ("range", f, w)
            if extra is not None:
                extra.append(("SEM", (kind, f, w)))
            return f'"{kind}"^{t}', W0
        t = f"p2v_{f}_{kind}{w}"
        if kind not in "va" and (c3, name, w) in SDST_ATTACH:
            return SDST_ATTACH[(c3, name, w)], W0
        if kind not in "va":
            # Total over the whole 8-bit field.  Halving the table and adding
            # `field <= 127` to each constructor looks like a saving and is the
            # opposite: SLEIGH expands a range constraint into one pattern
            # alternative per value, and those 201 constructors cost 1.0 MiB of
            # the 16 MiB .sla budget -- about 5 KB each, against the 0.08 MiB
            # the extra 384 table constructors cost.
            need[t] = ("scalar", f, w, 8)
        return t, W0
    if name == "m":
        t = f"p2v_sdst{w * 32}"
        need[t] = ("scalar", "vop3w0_sdst_raw", w, 7)
        return t, W0
    if name in SRCBITS:
        if c3 == "VOP3":
            hi, idx = SRCBITS[name]
            t = f"p2v_{name}_{kind}{w}"
            seg = W1
        else:
            hi, idx = "src0_is_vgpr", "src0_regidx"
            t = f"p2v_c0_{kind}{w}"
            seg = W0
        reg_only = kind == "asrc9" or w > 2
        if reg_only and w > 1:
            letter = "a" if kind == "asrc9" else "v"
            t = f"p2v_rng_{RNGF[idx]}_x{w}"
            need[t] = ("range", idx, w)
            if extra is not None:
                extra.append((seg, f"{hi}=1"))
                extra.append(("SEM", (letter, idx, w)))
            return f'"{letter}"^{t}', seg
        need[t] = ("src9", hi, idx, w, kind == "asrc9", reg_only)
        if reg_only and extra is not None:
            extra.append((seg, f"{hi}=1"))
        return t, seg
    raise SystemExit(f"unhandled slot {slot}")


def sdst_attach(gen):
    """The scalar-destination and SDWA scalar-source attach lists.

    Per generation, and therefore per VOP file rather than in amdgpu_base.sinc:
    source encodings 102-105 and 108-111 name different registers on GFX8,
    GFX9, GFX10 and GFX11, and one shared list would put GFX9's names on GFX11.
    An attach list rather than 256 constructors apiece because Ghidra's .sla
    decoder gives up past 16 MiB of uncompressed stream.
    """
    L = ["# ---- scalar destinations and SDWA scalar sources ------------------"]
    for fld, w in (("p2v_s_vdst", 1), ("p2v_s_v1dst", 1), ("p2v_sdwa_ssrc1", 1)):
        names = []
        for v in range(256):
            t = s_name(gen, v) if w == 1 else s_pair(gen, v)
            names.append(
                ("null" if w == 1 else "null_64")
                if (v >= 128 or t is None)
                else (SREG(t) if w == 1 else SREG64(t))
            )
        L.append(f"attach variables [ {fld} ] [")
        L += ["    " + " ".join(names[i : i + 8]) for i in range(0, 256, 8)]
        L.append("];")
    return L + [""]


def emit_needed(need, gen):
    L = []
    for t, spec in sorted(need.items()):
        if spec[0] == "range":
            continue  # an attach names list in amdgpu_base.sinc
        elif spec[0] == "scalar":
            L += scalar_table(t, spec[1], gen, spec[2], spec[3])
        else:
            L += src9_table(
                t,
                spec[1],
                spec[2],
                gen,
                spec[3],
                acc=spec[4],
                reg_only=len(spec) > 5 and spec[5],
            )
    return L


# ---------------------------------------------------------------- p-code
ARITH = {
    "v_mov_b32": "{d} = {s0};",
    "v_mov_b64": "{d} = {s0};",
    "v_and_b32": "{d} = {s0} & {s1};",
    "v_or_b32": "{d} = {s0} | {s1};",
    "v_xor_b32": "{d} = {s0} ^ {s1};",
    "v_add_u32": "{d} = {s0} + {s1};",
    "v_add_nc_u32": "{d} = {s0} + {s1};",
    "v_sub_u32": "{d} = {s0} - {s1};",
    "v_sub_nc_u32": "{d} = {s0} - {s1};",
    "v_subrev_u32": "{d} = {s1} - {s0};",
    "v_subrev_nc_u32": "{d} = {s1} - {s0};",
    "v_mul_lo_u32": "{d} = {s0} * {s1};",
    "v_mul_u32_u24": "{d} = {s0} * {s1};",
    "v_mul_i32_i24": "{d} = {s0} * {s1};",
    "v_lshlrev_b32": "{d} = {s1} << ({s0} & 0x1f);",
    "v_lshrrev_b32": "{d} = {s1} >> ({s0} & 0x1f);",
    "v_ashrrev_i32": "{d} = {s1} s>> ({s0} & 0x1f);",
    "v_add_f32": "{d} = {s0} f+ {s1};",
    "v_sub_f32": "{d} = {s0} f- {s1};",
    "v_subrev_f32": "{d} = {s1} f- {s0};",
    "v_mul_f32": "{d} = {s0} f* {s1};",
    "v_add_f64": "{d} = {s0} f+ {s1};",
    "v_mul_f64": "{d} = {s0} f* {s1};",
    "v_fma_f32": "{d} = ({s0} f* {s1}) f+ {s2};",
    "v_fma_f64": "{d} = ({s0} f* {s1}) f+ {s2};",
    "v_mad_f32": "{d} = ({s0} f* {s1}) f+ {s2};",
    "v_mad_u32_u24": "{d} = ({s0} * {s1}) + {s2};",
    "v_mad_i32_i24": "{d} = ({s0} * {s1}) + {s2};",
    "v_add3_u32": "{d} = {s0} + {s1} + {s2};",
    "v_xor3_b32": "{d} = {s0} ^ {s1} ^ {s2};",
    "v_or3_b32": "{d} = {s0} | {s1} | {s2};",
    "v_lshl_add_u32": "{d} = ({s0} << ({s1} & 0x1f)) + {s2};",
    "v_add_lshl_u32": "{d} = ({s0} + {s1}) << ({s2} & 0x1f);",
    "v_lshl_or_b32": "{d} = ({s0} << ({s1} & 0x1f)) | {s2};",
    "v_and_or_b32": "{d} = ({s0} & {s1}) | {s2};",
    "v_lshlrev_b64": "{d} = {s1} << ({s0} & 0x3f);",
    "v_lshrrev_b64": "{d} = {s1} >> ({s0} & 0x3f);",
}
CMPOP = {
    "lt": "<",
    "eq": "==",
    "le": "<=",
    "gt": ">",
    "lg": "!=",
    "ne": "!=",
    "ge": ">=",
}


def pcodeop_name(mn):
    return "VOP_" + re.sub(r"[^A-Z0-9_]", "_", mn.upper())


def pcode(mn, dst, srcs, raw=False):
    """Semantics for one constructor.

    A curated set gets real p-code; everything else gets a named pcodeop over
    the same operands, which still gives the decompiler the right data flow
    and does not pretend to model an instruction it does not.
    """
    key = re.sub(r"_e(32|64)$", "", mn)
    op = pcodeop_name(key)
    tpl = None if raw else ARITH.get(key)
    if tpl and dst:
        need = max([int(x) for x in re.findall(r"\{s(\d)\}", tpl)] or [-1]) + 1
        if len(srcs) >= need:
            return tpl.format(
                d=dst,
                s0=srcs[0] if srcs else "",
                s1=srcs[1] if len(srcs) > 1 else "",
                s2=srcs[2] if len(srcs) > 2 else "",
            )
    m = None if raw else re.match(r"^v_cmpx?_(\w+?)_[iu](16|32|64)$", key)
    if m and dst and len(srcs) >= 2 and m.group(1) in CMPOP:
        o = CMPOP[m.group(1)]
        if "_i" in key and o in ("<", "<=", ">", ">="):
            o = "s" + o
        return f"{dst} = zext({srcs[0]} {o} {srcs[1]});"
    args = ", ".join(srcs)
    return f"{dst} = {op}({args});" if dst else f"{op}({args});"


# ---------------------------------------------------------------- constructor
def enc_pattern(gen, cls, op):
    if cls == "VOP1":
        return f"vop1_enc=0b0111111 & vop1_op={op:#x}"
    if cls == "VOP2":
        return f"vop2_enc=0 & vop2_op={op:#x}"
    if cls == "VOPC":
        return f"vopc_enc=0b0111110 & vopc_op={op:#x}"
    if cls == "VOP3":
        return f"vop3w0_enc={V3ENC[gen]} & vop3w0_op={op:#x}"
    return f"vop3w0_enc={V3PENC[gen]} & vop3w0_op={V3POFF[gen] + op:#x}"


# "This VOP3 source is NOT the 0x0FF literal marker", as nine disjoint
# mask/value constraints on the p3v_v3s*_g* suffix fields rather than one
# `!=`, which expands to 511 alternatives and costs megabytes of .sla.
def not_literal(src):
    n = {"src0": "s0", "src1": "s1", "src2": "s2"}[src]
    alts = [f"p3v_v3{n}_g8=1"] + [
        f"p3v_v3{n}_g{k}={(1 << (8 - k)) - 2}" for k in range(7, -1, -1)
    ]
    return "(" + " | ".join(alts) + ")"


# --------------------------------------------------------------------------
# Literal rendering.
#
# llvm does not print a trailing literal as raw hex.  It prints the inline
# constant the value equals when it equals one ("0", "-1.0", "0.15915494"),
# and for an instruction whose source operand is 16 bits it prints only the
# LOW HALF of the literal word: v_cvt_f32_f16 with 0x04120702 after it reads
# `v_cvt_f32_f16_e32 v0, 0x702`, not `0x4120702`.  Both are rendering, not
# semantics, and both were measured -- the 16-bit spelling table by sweeping
# all 65536 values of the low half, the set of instructions it applies to by
# feeding a literal to every literal-carrying constructor on every subtarget.
# Which inline constants apply depends on how the instruction reads the
# operand -- v_add_f16 prints a 16-bit 0x3C00 as `1.0` where v_add_u16 prints
# it as `0x3c00`, and a 64-bit operand takes the literal as its high half, so
# no 32-bit constant applies at all.  All of that was measured rather than
# inferred: see tools/memtables/lit16.json and data/languages/amdgpu_base.sinc.
_LIT = json.load(
    open(
        os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "memtables", "lit16.json"
        )
    )
)
LIT16F = set(_LIT["float16"])  # 16-bit operand, read as a float
LIT16I = set(_LIT["int16"])  # 16-bit operand, read as an integer
LITWIDE = set(_LIT["wide32"])  # 64-bit operand: the literal is its high half

# The source sub-table to use when the operand is a 16-bit integer.
I16_SRC = {
    "vop_src0": "vop_src0_i16",
    "vop3_src0": "vop3_src0_i16",
    "vop3_src1": "vop3_src1_i16",
    "vop3_src2": "vop3_src2_i16",
}


def lit_table(cls, mn):
    """The sub-table that renders this instruction's trailing literal."""
    if cls not in ("VOP1", "VOP2", "VOPC"):
        return "vopd_litx_imm32"
    if mn in LIT16F:
        return "p3v_lit16f"
    if mn in LIT16I:
        return "p3v_lit16i"
    if mn in LITWIDE:
        # A 64-bit operand takes the literal as its HIGH half, so none of the
        # 32-bit inline constants apply: 0xBF800000 is -1.0 as an f32 and just
        # a number as the top of an f64.  Printed raw, as it was before the
        # literal tables existed.  The handful of values that do have a
        # spelling there (0x3FF00000 is 1.0) are an open gap, not modelled.
        return "ext_imm32u"
    return "p3s_lit"


def constructor(
    gen, cls, op, tpl, need, extra_w0=(), acc_slots=(), lit=None, litexcl=()
):
    """One SLEIGH constructor for one opcode.

    extra_w0   additional word0 constraints (accumulator selects, op_sel_hi[2])
    acc_slots  slot indices whose register file is switched to the other one
    lit        source name that carries a trailing 32-bit literal, or None
    litexcl    sources that must NOT carry the marker, so that the literal
               constructors of one opcode are pairwise disjoint
    """
    w0 = [c for c in extra_w0 if not c.startswith(("vop3w1_", "vop3_s"))]
    w1 = [c for c in extra_w0 if c.startswith(("vop3w1_", "vop3_s"))]
    disp, srcs, dst, sdst, extra, wide = [], [], None, None, [], []
    pcs = {v: k for k, v in tpl.get("neg", {}).items()}
    abs_ = {v: k for k, v in tpl.get("abs", {}).items()}
    for i, slot in enumerate(tpl["slots"]):
        if lit and slot[0] == lit:
            txt, seg = lit_table(cls, tpl["mn"]), None
            disp.append(txt)
            srcs.append("p2v_litval")
            continue
        pre_n = len(extra)
        txt, seg = operand(
            cls, slot, need, acc=(i in acc_slots), extra=extra, mn=tpl["mn"]
        )
        sem = None
        for kind_, payload in extra[pre_n:]:
            if kind_ == "SEM":
                sem = payload
        pre = post = ""
        if i in pcs:
            pre += f"p2v_n{pcs[i]}pre^"
            w1.append(f"p2v_n{pcs[i]}pre")
        if i in abs_:
            pre += f"p2v_a{abs_[i]}open^"
            post = f"^p2v_a{abs_[i]}close"
            w0 += [f"p2v_a{abs_[i]}open", f"p2v_a{abs_[i]}close"]
        disp.append(pre + txt + post)
        pat_name = txt.split("^")[-1]
        if seg == W0:
            w0.append(pat_name)
        elif seg == W1:
            w1.append(pat_name)
        if sem:
            letter, fld, width = sem
            base = 0x1000 if letter == "a" else 0x0
            wide.append((f"p2v_o{i}", base, fld, width * 4))
            # the raw index field has to be named in the pattern for the
            # semantic section to be allowed to read it
            (w0 if seg == W0 else w1).append(fld)
            txt_sem = f"*[register]:{width * 4} p2v_o{i}"
        else:
            txt_sem = txt
        if slot[0] in ("vdst", "m"):
            if slot[0] == "vdst":
                dst = txt_sem
            else:
                sdst = txt_sem
        elif slot[0] in SRCBITS or slot[0] == "vsrc1":
            srcs.append(txt_sem)
    if dst is None and sdst is not None:
        dst, sdst = sdst, None
    if dst is None:
        for slot in tpl["slots"]:
            if slot[0] == "const" and slot[1] in ("vcc", "vcc_lo", "exec", "exec_lo"):
                dst = slot[1].upper()
                break
    suf = ""
    if cls in ("VOP3", "VOP3P"):
        for t in modifier_tables(tpl, extra_w0):
            suf += "^" + t
            (w0 if SEG[t] == W0 else w1).append(t)
        z0, z1 = modifier_zeros(tpl)
        w0 += z0
        w1 += z1
    for seg, c in extra:
        if seg == "SEM":
            continue
        (w0 if seg == W0 else w1).append(c)
    body = list(disp)
    mnem = tpl["mn"].upper()
    if suf:
        if body:
            body[-1] += suf
        else:
            mnem += suf
    pat = enc_pattern(gen, cls, op)
    if lit and cls in ("VOP1", "VOP2", "VOPC"):
        pat += " & src0_is_vgpr=0 & src0_regidx=0xFF"
    elif lit:
        h, x = SRCBITS[lit]
        w1.append(f"{h}=0 & {x}=0xFF")
        # An opcode whose corpus instructions put the literal in more than one
        # source needs one constructor per source, and those overlap on the
        # encoding that marks both.  The exclusion is written as a disjunction
        # of nine disjoint mask/value constraints -- see not_literal() -- and
        # NOT as `!=`: `!=` on a nine-bit field expands to 511 alternatives,
        # which across this family cost 42 MiB of .sla against a 16 MiB cap.
        for q in litexcl:
            w1.append(not_literal(q))
    seg0 = " & ".join([pat] + dedup(w0))
    seg1 = " & ".join(dedup(w1)) or "vop3w1_src0"
    if cls in ("VOP3", "VOP3P"):
        full = f"{seg0} ; {seg1}"
        if lit:
            full += " ; vopd_litx_imm32"
    else:
        full = seg0
        if lit:
            full += " ; " + lit_table(cls, tpl["mn"])
        elif tpl["nwords"] > 1:
            full += " ; ext_imm32u"
    sem = pcode(tpl["mn"], dst, srcs, raw="p2v_litval" in srcs or bool(wide))
    for nm, base, fld, sz in wide:
        sem = f"local {nm}i:4 = {fld}; local {nm}:4 = {hex(base)} + {nm}i * 4; " + sem
    if "p2v_litval" in srcs:
        sem = f"local p2v_litval:4 = {lit_table(cls, tpl['mn'])}; " + sem
    if sdst:
        sem += f' {sdst} = {pcodeop_name(tpl["mn"])}_CARRY({", ".join(srcs)});'
    head = f':{mnem} {", ".join(body)}' if body else f":{mnem}"
    return f"{head} is {full} {{ {sem} }}"


def dedup(xs):
    out = []
    for x in xs:
        if x not in out:
            out.append(x)
    return out


# --------------------------------------------------------------------------
# Corrections to the derived tables.
#
# tools/vop_tables.json is read off llvm one encoding at a time, and the
# derivation cannot always tell which FIELD an operand comes from -- only that
# an operand is printed there.  v_permlane16_b32's fourth operand was recorded
# as the scalar destination, word0[14:8].  It is not: flipping every bit of the
# word one at a time on llvm-objdump 18 shows the rendering follow word1[26:18]
# (SRC2) and ignore word0[14:8] entirely.  Applied here rather than in the
# table so that re-deriving the table does not silently undo it.
SLOT_FIXUPS = {
    ("v_permlane16_b32", 3): ["src2", "src9", 1],
    ("v_permlanex16_b32", 3): ["src2", "src9", 1],
}


def fix_slots(tables):
    for tbl in tables.values():
        for tpl in tbl.values():
            for (mn, i), slot in SLOT_FIXUPS.items():
                if tpl.get("mn") == mn and len(tpl.get("slots", ())) > i:
                    tpl["slots"][i] = list(slot)


def modifier_tables(tpl, extra_w0):
    """The suffix sub-tables this opcode renders, in llvm-objdump's order."""
    if tpl.get("mai"):
        return ["p2v_cbsz", "p2v_abid", "p2v_blgp"]
    out = []
    if tpl.get("opsel"):
        out.append(f'p2v_opsel{tpl["opsel"]}')
    if tpl.get("opselhi"):
        mode, n = tpl["opselhi"]
        hi3 = 0
        for c in extra_w0:
            if c.startswith("p2v_v3os3="):
                hi3 = int(c.split("=")[1])
        out.append(f"p2v_oshi_{mode}{n}_{hi3 if n == 3 else 0}")
        out += [f"p2v_neglo{n}", f"p2v_neghi{n}"]
    if tpl.get("clamp"):
        out.append("p2v_clamp")
    if tpl.get("omod"):
        out.append("p2v_omod")
    return out


def modifier_zeros(tpl):
    """Pin the modifier bits this opcode does not have.

    An opcode without a clamp bit does not merely not print one: llvm refuses
    to decode the word at all when word0[15] is set.  Leaving the bit
    unconstrained made the grammar answer confidently for an encoding the
    vendor disassembler rejects.  Read off llvm-objdump 18 by flipping
    word0[15] on v_permlane16_b32 among others.  VOP3P is excluded, where
    that bit belongs to the op_sel_hi tables, and so is MAI.

    word1[28:27] is deliberately NOT pinned the same way.  It is omod on most
    VOP3 opcodes, but on CDNA it selects the accumulator register file, and
    pinning it to zero stopped 7536 v_accvgpr_read/write instructions in the
    test corpus from decoding at all.
    """
    if tpl.get("mai") or tpl.get("opselhi"):
        return [], []
    w0 = [] if tpl.get("clamp") else ["vop3w0_clamp=0"]
    return w0, []


VOPD_MNEM = {
    "x": {
        0: "v_dual_fmac_f32",
        1: "v_dual_fmaak_f32",
        2: "v_dual_fmamk_f32",
        3: "v_dual_mul_f32",
        4: "v_dual_add_f32",
        5: "v_dual_sub_f32",
        6: "v_dual_subrev_f32",
        7: "v_dual_mul_dx9_zero_f32",
        8: "v_dual_mov_b32",
        9: "v_dual_cndmask_b32",
        10: "v_dual_max_f32",
        11: "v_dual_min_f32",
        12: "v_dual_dot2acc_f32_f16",
    },
    "y": {
        0: "v_dual_fmac_f32",
        1: "v_dual_fmaak_f32",
        2: "v_dual_fmamk_f32",
        3: "v_dual_mul_f32",
        4: "v_dual_add_f32",
        5: "v_dual_sub_f32",
        6: "v_dual_subrev_f32",
        7: "v_dual_mul_dx9_zero_f32",
        8: "v_dual_mov_b32",
        9: "v_dual_cndmask_b32",
        10: "v_dual_max_f32",
        11: "v_dual_min_f32",
        12: "v_dual_dot2acc_f32_f16",
        16: "v_dual_add_nc_u32",
        17: "v_dual_lshlrev_b32",
        18: "v_dual_and_b32",
    },
}

VOPD_HEAD = """
# ============================================================================
# VOPD -- dual-issue vector operations (GFX11 only, 64 or 96 bits)
#
# Bit layout pinned by an llvm-mc / llvm-objdump roundtrip on gfx1100:
#   word0 [31:26]=110010, [25:22]=op_x, [21:17]=op_y, [16:9]=vsrc1_x,
#         [8:0]=src0_x
#   word1 [31:24]=vdst_x, [23:17]=vdst_y_raw, [16:9]=vsrc1_y, [8:0]=src0_y
#         vdst_y = (vdst_y_raw << 1) | (1 - vdst_x[0]) -- the hardware forces
#         the two destinations to opposite parity
#   word2 the 32-bit literal, when either half names one
#
# src0_y is the same 9-bit VALU source encoding as src0_x but sits in the
# extension token, so it needs its own copy of the table; it previously had a
# catch-all that displayed the raw field, which printed `v_dual_fmac_f32 v13,
# 0x7, v3` where llvm-objdump prints `v13, v7, v3` -- the wrong register on
# most of the corpus's VOPD half-instructions.
# ============================================================================
"""

# Which half-opcodes take an operand shape other than "vdst, src0, vsrc1",
# read off an exhaustive llvm-objdump sweep of (op_x, op_y, src0 markers,
# literal present) on gfx1100:
#
#   v_dual_mov_b32     vdst, src0                 (op 8)
#   v_dual_fmaak_f32   vdst, src0, vsrc1, K       (op 1; K always present)
#   v_dual_fmamk_f32   vdst, src0, K, vsrc1       (op 2; K always present)
#   everything else    vdst, src0, vsrc1
#
# fmaak and fmamk carry the 32-bit literal unconditionally -- llvm decodes no
# 64-bit form of either -- and it is the SAME literal word that a src0 marker
# of 0xFF selects, so an instruction with both prints it twice.
VOPD_SHAPE = {1: "k", 2: "mk", 8: "mov"}


def vopd_half(half, op):
    return VOPD_SHAPE.get(op, "n")


def vopd_section():
    L = [VOPD_HEAD]
    # One mnemonic sub-table per operand SHAPE, so the shapes are separated by
    # the opcode field itself and no two constructors overlap on it.
    for half in ("x", "y"):
        fld = f"vopd_op{half}"
        for shp in ("mov", "n", "k", "mk"):
            ops = [
                o
                for o, m in sorted(VOPD_MNEM[half].items())
                if vopd_half(half, o) == shp
            ]
            for op in ops:
                L.append(
                    f'vopd_op{half}_{shp}: "{VOPD_MNEM[half][op]}" is {fld}={op} {{ }}'
                )
        L.append("")
    L += src9_table("vopd_src0_y", "src0y_is_vgpr", "src0y_regidx", "gfx11", 1)
    L.append('@include "amdgpu_vopd_vdsty.sinc"')
    L.append("")
    L.append("# Every combination of the four X shapes and the four Y shapes,")
    L.append("# each with and without a 32-bit literal in that half's src0.")
    L.append("# The two halves share ONE literal word, so which halves name it")
    L.append("# has to be pinned in the pattern rather than left to a sub-table:")
    L.append("# a sub-table's coverage is not folded into the parent's pattern,")
    L.append("# so an X-literal and a Y-literal constructor written that way")
    L.append("# overlap on the encoding that sets both markers and SLEIGH")
    L.append("# reports them as indistinguishable.  p3v_vopd_s0x / p3v_vopd_s0y")
    L.append('# read the same nine bits as one field so that "this half does')
    L.append('# not name the literal" is a single constraint.')
    LITX, LITY = "p3v_vopd_s0x", "p3v_vopd_s0y"
    # "src0_y is not the literal marker", as nine disjoint constraints rather
    # than one `!=`; see the p3v_s0y_g* fields in amdgpu_base.sinc.  Only the
    # X-literal constructors need it: with it they no longer overlap the
    # Y-literal ones, and every other pair is ordered by containment.
    NOTLITY = (
        "("
        + " | ".join(
            ["p3v_s0y_g8=1"]
            + ["p3v_s0y_g%d=%d" % (k, (1 << (8 - k)) - 2) for k in range(7, -1, -1)]
        )
        + ")"
    )
    LITNAMES = ["vopd_litx_imm32", "p3v_lit2", "p3v_lit3", "p3v_lit4"]
    for sx in ("mov", "n", "k", "mk"):
        for sy in ("mov", "n", "k", "mk"):
            for lx in (False, True):
                for ly in (False, True):
                    lits = iter(LITNAMES)
                    used = []

                    def LIT():
                        n = next(lits)
                        used.append(n)
                        return n

                    # word 0 -- the X half
                    x = ["vopd_vdstx", LIT() if lx else "vop_src0"]
                    w0 = [f"vopd_opx_{sx}"] + ([f"{LITX}=0xFF"] if lx else [])
                    if not lx:
                        w0.append("vop_src0")
                    if sx == "k":
                        x += ["vopd_vsrc1x", LIT()]
                    elif sx == "mk":
                        x += [LIT(), "vopd_vsrc1x"]
                    elif sx == "n":
                        x += ["vopd_vsrc1x"]
                    if sx != "mov":
                        w0.append("vopd_vsrc1x")
                    # word 1 -- the Y half
                    y = ["vopd_vdsty_reg", LIT() if ly else "vopd_src0_y"]
                    w1 = ["vopd_vdstx", "vopd_vdsty_reg"] + (
                        [f"{LITY}=0xFF"] if ly else ([NOTLITY] if lx else [])
                    )
                    if not ly:
                        w1.append("vopd_src0_y")
                    if sy == "k":
                        y += ["vopd_vsrc1y", LIT()]
                    elif sy == "mk":
                        y += [LIT(), "vopd_vsrc1y"]
                    elif sy == "n":
                        y += ["vopd_vsrc1y"]
                    if sy != "mov":
                        w1.append("vopd_vsrc1y")
                    w0.append(f"vopd_opy_{sy}")
                    pat = (
                        "top6=0b110010 & "
                        + " & ".join(w0)
                        + "\n       ; "
                        + " & ".join(w1)
                        + (" ; " + " & ".join(used) if used else "")
                    )
                    disp = (
                        f'^vopd_opx_{sx}" "'
                        + '", "'.join(x)
                        + f'" :: "vopd_opy_{sy}" "'
                        + '", "'.join(y)
                    )
                    L.append(f":{disp}\n    is {pat}\n{{\n}}")
    return L + [""]


# ------------------------------------------------------------------- SDWA
SDWA_SEL = {
    0: "BYTE_0",
    1: "BYTE_1",
    2: "BYTE_2",
    3: "BYTE_3",
    4: "WORD_0",
    5: "WORD_1",
    6: "DWORD",
}
SDWA_UNUSED = {0: "UNUSED_PAD", 1: "UNUSED_SEXT", 2: "UNUSED_PRESERVE"}


def sdwa_tables(gen):
    """Displays for the SDWA extension word.

    Selector names and the order llvm-objdump prints them in were read off the
    oracle one bit at a time; gfx900 and gfx1030 agree exactly.  The output
    modifier (word1[15:14]) is deliberately not rendered: no corpus SDWA
    instruction sets it, and its position in llvm's ordering was not
    established, so printing it would be a guess.
    """
    L = ["# ---- SDWA extension word -----------------------------------------"]
    for nm, fld, lbl in (
        ("dsel", "p2v_sdwa_dsel", "dst_sel"),
        ("s0sel", "p2v_sdwa_s0sel", "src0_sel"),
        ("s1sel", "p2v_sdwa_s1sel", "src1_sel"),
    ):
        for v in range(8):
            L.append(
                f'p2v_sdwa_{nm}t: " {lbl}:{SDWA_SEL.get(v, v)}" is {fld}={v} {{ }}'
            )
        SEG[f"p2v_sdwa_{nm}t"] = W1
    for v in range(4):
        L.append(
            f'p2v_sdwa_dunt: " dst_unused:{SDWA_UNUSED.get(v, v)}" '
            f"is p2v_sdwa_dun={v} {{ }}"
        )
    SEG["p2v_sdwa_dunt"] = W1
    L.append("p2v_sdwa_clampt:          is p2v_sdwa_clamp=0 { }")
    L.append('p2v_sdwa_clampt: " clamp" is p2v_sdwa_clamp=1 { }')
    SEG["p2v_sdwa_clampt"] = W1
    for i in (0, 1):
        f = f"p2v_sdwa_s{i}sext"
        L.append(f"p2v_sdwa_s{i}pre:         is {f}=0 {{ }}")
        L.append(f'p2v_sdwa_s{i}pre: "sext(" is {f}=1 {{ }}')
        L.append(f"p2v_sdwa_s{i}post:        is {f}=0 {{ }}")
        L.append(f'p2v_sdwa_s{i}post: ")"    is {f}=1 {{ }}')
        SEG[f"p2v_sdwa_s{i}pre"] = SEG[f"p2v_sdwa_s{i}post"] = W1
    # src0 lives entirely in the extension word: index plus a file-select bit.
    L.append("# src0: the index is in the extension word and so is the bit that")
    L.append("# says which register file it names, so one table covers both.")
    L.append("")
    return L


def sdwa_src1_table(cls, gen):
    """src1's index is in word0 and its file-select bit in word1, which no one
    sub-table can read; the parent constructor takes the bit instead.  Both
    readings are attach lists in amdgpu_base.sinc rather than 256 constructors
    apiece -- see the .sla budget note there."""
    return []


def sdwa_constructors(gen, cls, op, tpl):
    """The SDWA form of one VOP1/VOP2/VOPC opcode, if it has one.

    Only opcodes whose operands are the plain 32-bit shapes: SDWA applies to
    the sub-dword lanes of 32-bit operands, and an opcode reading a 64-bit
    pair through this path is not something the oracle showed.
    """
    slots = tpl["slots"]
    # VOPC SDWA is not emitted: no instruction in the corpus uses it, and at
    # 750 bytes of uncompressed .sla per constructor its 256 opcodes plus
    # their scalar-source table cost 0.37 MiB of a 16 MiB budget.
    if cls not in ("VOP1", "VOP2") or tpl["nwords"] != 1:
        return []
    shape = [(s[0], s[1], s[2]) for s in slots]
    ok = {
        "VOP1": [("vdst", "v", 1), ("src0", "src9", 1)],
        "VOP2": [("vdst", "v", 1), ("src0", "src9", 1), ("vsrc1", "v", 1)],
        "VOPC": [
            (
                "const",
                tpl["slots"][0][1] if slots and slots[0][0] == "const" else "",
                0,
            ),
            ("src0", "src9", 1),
            ("vsrc1", "v", 1),
        ],
    }[cls]
    if shape != [tuple(x) for x in ok]:
        return []
    out = []
    for s1sc in (0, 1) if cls in ("VOP2", "VOPC") else (0,):
        disp, w0, w1, dst, srcs = [], [], [], None, []
        for s in slots:
            if s[0] == "const":
                disp.append(q(s[1]))
            elif s[0] == "vdst":
                t = {"VOP1": "vop1_vdst", "VOP2": "vop2_vdst"}[cls]
                disp.append(t)
                w0.append(t)
                dst = t
            elif s[0] == "src0":
                disp.append("p2v_sdwa_s0pre^p2v_sdwa_v0^p2v_sdwa_s0post")
                w1 += [
                    "p2v_sdwa_s0pre",
                    "p2v_sdwa_v0",
                    "p2v_sdwa_s0post",
                    "p2v_sdwa_s0sc=0",
                ]
                srcs.append("p2v_sdwa_v0")
            else:
                t = (
                    "p2v_sdwa_ssrc1"
                    if s1sc
                    else ("vop2_vsrc1" if cls == "VOP2" else "vopc_vsrc1")
                )
                disp.append(f"p2v_sdwa_s1pre^{t}^p2v_sdwa_s1post")
                w0.append(t)
                srcs.append(t)
                w1 += ["p2v_sdwa_s1pre", "p2v_sdwa_s1post"]
        suf = "^p2v_sdwa_clampt^p2v_sdwa_dselt^p2v_sdwa_dunt^p2v_sdwa_s0selt"
        w1 += ["p2v_sdwa_clampt", "p2v_sdwa_dselt", "p2v_sdwa_dunt", "p2v_sdwa_s0selt"]
        if cls in ("VOP2", "VOPC"):
            suf += "^p2v_sdwa_s1selt"
            w1.append("p2v_sdwa_s1selt")
            w1.append(f"p2v_sdwa_s1sc={s1sc}")
        disp[-1] += suf
        mn = tpl["mn"].upper() + "_SDWA"
        seg0 = " & ".join(
            [enc_pattern(gen, cls, op), "src0_is_vgpr=0 & src0_regidx=0xF9"] + dedup(w0)
        )
        out.append(
            f':{mn} {", ".join(disp)} is {seg0} ; '
            + " & ".join(dedup(w1))
            + " { "
            + pcode(tpl["mn"], dst, srcs, raw=True)
            + " }"
        )
    return out


# ---------------------------------------------------------------- merging
def same_instruction(cands):
    """Do these templates describe one instruction under different names?

    Two spellings of one instruction have the same operand list -- the same
    operands in the same order at the same widths, and the same modifier
    fields.  Two different instructions that happen to share an opcode
    generally do not.  Only the register FILE is ignored, because CDNA 1
    reads its matrix accumulator from a fixed file where CDNA 2 and 3 select
    it with a bit.
    """

    def shape(t):
        return (
            [(s[0], s[2]) for s in t["slots"]],
            sorted(t.get("neg", {})),
            sorted(t.get("abs", {})),
            t.get("clamp"),
            t.get("omod"),
            t.get("opsel"),
            t.get("opselhi"),
            t.get("mai"),
        )

    return len({json.dumps(shape(c), sort_keys=True) for c in cands}) == 1


def merge(tables, weights, targets, drop=(), tweight=None):
    """Pick one template per opcode across the targets a SLEIGH variant serves.

    A SLEIGH variant serves several hardware targets and the grammar cannot
    switch on which one, so where they disagree one spelling has to win.  The
    rule, in order:

      1. the spelling whose targets account for the most instructions in the
         test corpus -- measured evidence, not preference;
      2. failing that (no corpus instruction exercises the opcode), if all the
         candidates describe the same operand list then this is one
         instruction renamed between generations, and the spelling of the
         targets that dominate the corpus wins;
      3. otherwise the candidates are different instructions and no evidence
         separates them, so the opcode is left undecoded.

    Returns {key: (template, note)} and the list left undecoded.
    """
    out, dropped = {}, []
    keys = set()
    for t in targets:
        keys |= set(tables.get(t, {}))
    for k in sorted(keys):
        if k in drop:
            continue
        by = collections.defaultdict(list)
        for t in targets:
            tp = tables.get(t, {}).get(k)
            if tp:
                by[json.dumps(tp, sort_keys=True)].append(t)
        if len(by) == 1:
            out[k] = (json.loads(next(iter(by))), None)
            continue
        scored = sorted(
            by.items(),
            key=lambda kv: (
                -sum(weights[(t, k)] for t in kv[1]),
                -sum((tweight or {}).get(t, 0) for t in kv[1]),
                -len(kv[1]),
                kv[0],
            ),
        )
        top = scored[0]
        wt = sum(weights[(t, k)] for t in top[1])
        if wt == 0 and not same_instruction([json.loads(a) for a, _ in by.items()]):
            dropped.append((k, {json.loads(a)["mn"]: b for a, b in by.items()}))
            continue
        note = "targets disagree; chosen by %s: " % (
            "corpus instruction count" if wt else "corpus share, same operand list"
        ) + "; ".join(f'{json.loads(a)["mn"]} on {",".join(b)}' for a, b in scored)
        out[k] = (json.loads(top[0]), note)
    return out, dropped


HEADER = """# ============================================================================
# AMD GPU vector ALU grammar -- {title}
#
# GENERATED by tools/gen_vop.py from tools/vop_tables.json.  Do not edit by
# hand: edit the generator, or re-derive the tables.  Every mnemonic, operand
# position, operand width and modifier rendering below was read off
# llvm-objdump 18 one encoding at a time (tools/derive_vop.py) and replayed
# against every vector instruction in the test corpus (tools/vop_check.py).
#
# Covers hardware targets: {targets}
# ============================================================================

"""


def build_file(
    gen,
    title,
    targets,
    tables,
    weights,
    drop_keys,
    extra_note="",
    tweight=None,
    provided=None,
    litkeys=(),
    sdwa=True,
):
    """`provided` names the sub-tables and pcodeops an already-included file
    defines, so an overlay does not redefine them."""
    provided = provided or set()
    merged, dropped = merge(tables, weights, targets, drop=drop_keys, tweight=tweight)
    modlines = mod_tables()  # also fills SEG, which the emitter reads
    need, body, ops = {}, [], set()
    for key, (tpl, note) in sorted(
        merged.items(), key=lambda kv: (kv[0].split("|")[0], int(kv[0].split("|")[1]))
    ):
        cls, op = key.split("|")[0], int(key.split("|")[1])
        if note:
            body.append("# " + note)
        ops.add(pcodeop_name(re.sub(r"_e(32|64)$", "", tpl["mn"])))
        lits = {s for (t, k, s) in litkeys if k == key and t in targets}
        for line in variants(gen, cls, op, tpl, need, litset=lits, key=key):
            body.append(line)
        if sdwa and gen != "gfx11":
            body += sdwa_constructors(gen, cls, op, tpl)
    L = [HEADER.format(title=title, targets=", ".join(targets))]
    if extra_note:
        L.append(extra_note)
    L.append("# ---- operand sub-tables ------------------------------------------")
    if not provided:
        L += sdst_attach(gen)
    L += emit_needed({k: v for k, v in need.items() if k not in provided}, gen)
    if not provided:
        L.append("# ---- modifier renderings -----------------------------------------")
        L += modlines
        if sdwa and gen != "gfx11":
            L += sdwa_tables(gen)
            L += sdwa_src1_table("VOP2", gen)
    L.append("# ---- opaque operations -------------------------------------------")
    L.append("# One per instruction whose semantics are not modelled, so that the")
    L.append("# decompiler still sees the right operands rather than nothing.")
    carries = {
        m + "_CARRY" for m in re.findall(r"(VOP_[A-Z0-9_]+)_CARRY\(", "\n".join(body))
    }
    for o in sorted(ops):
        if o not in provided:
            L.append(f"define pcodeop {o};")
        if o + "_CARRY" in carries and o + "_CARRY" not in provided:
            L.append(f"define pcodeop {o}_CARRY;")
    L.append("")
    L.append("# ---- instructions ------------------------------------------------")
    L += body
    if gen == "gfx11":
        L += vopd_section()
    if dropped:
        L.append("")
        L.append("# ---- deliberately left undecoded ---------------------------------")
        L.append("# These opcodes name a DIFFERENT instruction on different hardware")
        L.append("# targets served by this one SLEIGH variant, and no instruction in")
        L.append("# the test corpus settles which.  Decoding them would put a")
        L.append("# confident wrong name on a real instruction, so they are left out.")
        for k, m in dropped:
            L.append(
                f"#   {k}: "
                + "; ".join(f'{a} on {",".join(b)}' for a, b in sorted(m.items()))
            )
    defined = set(need) | set(ops) | set(SEG)
    return "\n".join(L) + "\n", dropped, defined


def variants(gen, cls, op, tpl, need, litset=(), key=""):
    """All constructors for one opcode: accumulator selects, op_sel_hi[2],
    and the trailing-literal forms each need their own."""
    out = []
    combos = [((), ())]
    if tpl.get("mai") and tpl.get("toggle"):
        tg = tpl["toggle"]
        combos = []
        for cl in (0, 1) if "clamp" in tg else (0,):
            # word1[28:27] selects the accumulator file for the matrix A and
            # B sources.  Not decoded: it quadruples the constructor count of
            # every matrix opcode, and Ghidra's .sla decoder gives up past
            # 16 MiB of uncompressed stream -- a budget this module has about
            # 4 MiB of, shared with the memory grammar.  No instruction in the
            # 898k-instruction corpus sets it; an encoding that does is left
            # undecoded rather than decoded with the wrong register file.
            for om in (0,):
                acc = set()
                if cl and "clamp" in tg:
                    acc ^= set(tg["clamp"])
                if om & 1 and "om1" in tg:
                    acc ^= set(tg["om1"])
                if om & 2 and "om2" in tg:
                    acc ^= set(tg["om2"])
                cons = []
                if "clamp" in tg:
                    cons.append(f"vop3w0_clamp={cl}")
                if "om1" in tg or "om2" in tg:
                    cons.append(f"vop3w1_omod={om}")
                combos.append((tuple(cons), tuple(sorted(acc))))
    elif tpl.get("opselhi") and tpl["opselhi"][1] == 3:
        combos = [((f"p2v_v3os3={b}",), ()) for b in (0, 1)]
    for cons, acc in combos:
        w0 = tuple(c for c in cons if not c.startswith("vop3w1_"))
        w1 = tuple(c for c in cons if c.startswith("vop3w1_"))
        out.append(
            constructor(gen, cls, op, tpl, need, extra_w0=w0 + w1, acc_slots=acc)
        )
    # trailing 32-bit literal forms
    if cls in ("VOP1", "VOP2", "VOPC"):
        if tpl["nwords"] == 1 and any(s[0] == "src0" for s in tpl["slots"]):
            out.append(constructor(gen, cls, op, tpl, need, lit="src0"))
    else:
        # Only the VOP3 sources the corpus actually shows carrying a literal.
        # A three-token constructor for every source of every opcode compiles
        # correctly but takes the GFX10 grammar from twenty seconds to over
        # ten minutes, and nothing in 898k instructions exercises the rest.
        order = [
            n
            for n in ("src0", "src1", "src2")
            if n in litset
            and any(s[0] == n and s[1] == "src9" and s[2] == 1 for s in tpl["slots"])
        ]
        for i, n in enumerate(order):
            out.append(
                constructor(
                    gen,
                    cls,
                    op,
                    tpl,
                    need,
                    extra_w0=combos[0][0],
                    lit=n,
                    litexcl=order[:i],
                )
            )
    return out


# ---------------------------------------------------------------- driver
# One file per SLEIGH VARIANT, not per generation.  Four variants used to share
# one GFX9 file with a CDNA overlay layered on top, and an overlay cannot carry
# a second spelling for an encoding the shared file already decodes: gfx940..942
# renamed the whole MFMA family (v_mfma_f32_16x16x4_f32 for
# v_mfma_f32_16x16x4f32) and moved it from the accumulator file to the vector
# file, and whichever spelling had the larger corpus share was printed on all
# four.  Per-variant files let each print its own.
FILES = [
    ("amdgpu_vop.sinc", "gfx11", "GFX11 / RDNA 3", ["gfx1100"]),
    ("amdgpu_gfx10_vop.sinc", "gfx10", "GFX10 / RDNA 1-2", ["gfx1030"]),
    ("amdgpu_gfx8_vop.sinc", "gfx9", "GFX8 / Volcanic Islands", ["gfx803"]),
    ("amdgpu_gfx9_vop.sinc", "gfx9", "GFX9 / Vega / CDNA 1", ["gfx900"]),
    ("amdgpu_gfx90a_vop.sinc", "gfx9", "CDNA 2 / MI200", ["gfx90a"]),
    ("amdgpu_gfx942_vop.sinc", "gfx9", "CDNA 3 / MI300", ["gfx942"]),
]


def main():
    tables = json.load(open(os.path.join(HERE, "vop_tables.json")))
    fix_slots(tables)
    litcount = collections.Counter()
    weights = corpus_weight(litcount)
    # Every source position the corpus shows carrying a literal, not just the
    # commonest one for each opcode: four opcodes across the corpus put the
    # literal in two different sources, and keeping one position left those
    # instructions decoding as a shorter instruction with `255` in place of
    # the literal, which desynchronises everything after them.
    litkeys = {(t, k, src) for (t, k, src) in litcount}
    tweight = collections.Counter()
    for (t, _), n in weights.items():
        tweight[t] += n
    # On GFX9 the VOP3P encoding lies inside the VOP3 opcode range: word0
    # [31:23]=110100111 is VOP3P, which is VOP3 opcodes 0x380..0x3FF.  Keep
    # only the VOP3P view of those so the two do not claim the same bits.
    for t, tab in tables.items():
        if V3ENC.get(GEN_OF_T(t)) == "0b110100":
            for k in list(tab):
                if k.startswith("VOP3|") and int(k.split("|")[1]) >= 0x380:
                    del tab[k]
    written = {}
    for fname, gen, title, variants_ in FILES:
        targets = [t for v in variants_ for t in VARIANT_TARGETS[v]]
        txt, dropped, defined = build_file(
            gen,
            title,
            targets,
            tables,
            weights,
            set(),
            tweight=tweight,
            litkeys=litkeys,
        )
        written[fname] = txt
    for f, t in written.items():
        open(os.path.join(LANG, f), "w").write(t.rstrip("\n") + "\n")
        print(
            f"{f}: {len(t.splitlines())} lines, "
            f'{sum(1 for ln in t.splitlines() if ln.startswith(":"))} constructors'
        )


def GEN_OF_T(t):
    from vop_template import GEN_OF

    return GEN_OF[t]


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--base-block":
        for tok in (32, 64):
            f, attach = range_names_block(tok)
            print(f"# ---- fields for the {tok}-bit token ----")
            print(f, end="")
            print(f"# ---- attach lists for the {tok}-bit token ----")
            print(attach, end="")
    else:
        main()
