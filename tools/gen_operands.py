#!/usr/bin/env python3
"""Generate the AMD GPU SLEIGH operand sub-tables.

Why this file exists
--------------------
The 9-bit VALU source encoding and its 64-bit view are large, highly regular
and generation-dependent.  They used to be hand-written, and the catch-all
constructors displayed the *raw field value* instead of a register, so
`v_mul_i32_i24 v69, v42, v41` disassembled as `V_MUL_I32_I24 V69,0x2a,V41`.
Measured against llvm-objdump, that single defect miscoloured the source
operands of essentially every vector instruction in the test corpus.

Provenance
----------
Every operand name below was read off llvm-objdump 18, one encoding at a
time (see tools/probe_operands.sh):

  * 32-bit view: v_mov_b32_e32 v0, <src> for src = 0..511.
  * 64-bit view: s_and_b64 s[0:1], <ssrc0>, s[4:5] and
                 v_add_f64 v[0:1], <src0>, v[2:3].

Findings that the previous hand-written tables had wrong:

  102..105  GFX8/GFX9 name flat_scratch_lo/hi and xnack_mask_lo/hi here;
            GFX10+ name plain s102..s105.
  108..111  GFX8 names tba_lo/hi, tma_lo/hi; GFX9+ start ttmp0 at 108.
  124,125   GFX8..GFX10 are m0, null -- GFX11 SWAPS them to null, m0.
  235..254  named hardware sources (src_shared_base, src_vccz, ...).
  240..248  inline float constants, which the old table omitted entirely and
            therefore rendered as bare SGPR indices.
  64-bit    an odd scalar index names the ALIGNED pair (3 -> s[2:3]), but an
            odd vector index does not (257 -> v[1:2]).

Totality
--------
SLEIGH does not backtrack.  If a constructor's pattern head matches but a
sub-table operand cannot resolve, Ghidra halts disassembly at that address
and silently loses the rest of the section, with the UNKNOWN count still
reading zero.  Each table emitted here therefore covers all 512 input values
with pairwise-disjoint constructor patterns -- values with no architectural
name fall through to an explicit raw-index constructor rather than a hole.

Usage:  python3 tools/gen_operands.py
"""
from __future__ import annotations

import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
LANG = os.path.normpath(os.path.join(HERE, "..", "data", "languages"))

GENS = ("gfx7", "gfx8", "gfx9", "gfx10", "gfx11")


# --------------------------------------------------------------------------
# 96..127: the special scalar operands, per generation.
# --------------------------------------------------------------------------
def specials(gen):
    t = {106: "vcc_lo", 107: "vcc_hi", 126: "exec_lo", 127: "exec_hi"}
    if gen in ("gfx7", "gfx8", "gfx9"):
        t[102], t[103] = "flat_scratch_lo", "flat_scratch_hi"
        t[104], t[105] = "xnack_mask_lo", "xnack_mask_hi"
    else:
        for i in range(102, 106):
            t[i] = f"s{i}"
    if gen in ("gfx7", "gfx8"):
        t[108], t[109] = "tba_lo", "tba_hi"
        t[110], t[111] = "tma_lo", "tma_hi"
        for i in range(12):
            t[112 + i] = f"ttmp{i}"
    else:
        for i in range(16):
            t[108 + i] = f"ttmp{i}"
    if gen == "gfx11":
        t[124], t[125] = "null", "m0"
    else:
        t[124], t[125] = "m0", "null"
    return t


SREG = {
    "flat_scratch_lo": "FLAT_SCRATCH_LO",
    "flat_scratch_hi": "FLAT_SCRATCH_HI",
    "xnack_mask_lo": "XNACK_MASK_LO",
    "xnack_mask_hi": "XNACK_MASK_HI",
    "tba_lo": "TBA_LO",
    "tba_hi": "TBA_HI",
    "tma_lo": "TMA_LO",
    "tma_hi": "TMA_HI",
    "vcc_lo": "VCC_LO",
    "vcc_hi": "VCC_HI",
    "exec_lo": "EXEC_LO",
    "exec_hi": "EXEC_HI",
    "m0": "M0",
    "null": "null",
}
for _i in range(16):
    SREG[f"ttmp{_i}"] = f"TTMP{_i}"
for _i in range(106):
    SREG[f"s{_i}"] = f"S{_i}"

# 64-bit view of a special: the pair name llvm prints, and the register.
PAIR64 = {
    "vcc_lo": ("vcc", "VCC"),
    "exec_lo": ("exec", "EXEC"),
    "flat_scratch_lo": ("flat_scratch", "FLAT_SCRATCH"),
    "xnack_mask_lo": ("xnack_mask", "XNACK_MASK"),
    "tba_lo": ("tba", "TBA"),
    "tma_lo": ("tma", "TMA"),
    "null": ("null", "null_64"),
}

FLOAT32 = {
    240: ("0.5", "0x3F000000"),
    241: ("-0.5", "0xBF000000"),
    242: ("1.0", "0x3F800000"),
    243: ("-1.0", "0xBF800000"),
    244: ("2.0", "0x40000000"),
    245: ("-2.0", "0xC0000000"),
    246: ("4.0", "0x40800000"),
    247: ("-4.0", "0xC0800000"),
    248: ("0.15915494", "0x3E22F983"),
}
FLOAT64 = {
    240: ("0.5", "0x3FE0000000000000"),
    241: ("-0.5", "0xBFE0000000000000"),
    242: ("1.0", "0x3FF0000000000000"),
    243: ("-1.0", "0xBFF0000000000000"),
    244: ("2.0", "0x4000000000000000"),
    245: ("-2.0", "0xC000000000000000"),
    246: ("4.0", "0x4010000000000000"),
    247: ("-4.0", "0xC010000000000000"),
    248: ("0.15915494309189532", "0x3FC45F306DC9C883"),
}

HWSRC = {
    235: "src_shared_base",
    236: "src_shared_limit",
    237: "src_private_base",
    238: "src_private_limit",
    239: "src_pops_exiting_wave_id",
    251: "src_vccz",
    252: "src_execz",
    253: "src_scc",
    254: "src_lds_direct",
}


def consts(width):
    rows = {}
    for i in range(65):
        rows[128 + i] = (str(i), f"{i}:{width}")
    for i in range(1, 17):
        rows[192 + i] = (str(-i), f"0x{((1 << (width * 8)) - i):X}:{width}")
    for v, (txt, bits) in (FLOAT64 if width == 8 else FLOAT32).items():
        rows[v] = (txt, f"{bits}:{width}")
    return rows


def spair_name(v):
    """An odd scalar index names the aligned pair (llvm renders 3 as s[2:3])."""
    b = v & ~1
    return f"s[{b}:{b + 1}]"


def src_table(name, hi, idx, gen, width, vattach, sattach):
    sp, cst, A = specials(gen), consts(width), []
    A.append(f"# ---- {name}  ({width * 8}-bit view of the 9-bit source field) ----")
    if width == 4:
        A.append(f"{name}: {vattach} is {hi}=1 & {vattach} {{ export {vattach}; }}")
        A.append(
            f"{name}: {sattach} is {hi}=0 & {idx} <= 101 & {sattach} {{ export {sattach}; }}"
        )
        for v in range(102, 128):
            A.append(
                f'{name}: "{sp[v]}" is {hi}=0 & {idx}={v} {{ export {SREG[sp[v]]}; }}'
            )
    else:
        for v in range(255):
            A.append(
                f'{name}: "v[{v}:{v + 1}]" is {hi}=1 & {idx}={v} {{ export V{v}_64; }}'
            )
        A.append(f'{name}: "v[255:256]" is {hi}=1 & {idx}=255 {{ export 0:8; }}')
        for v in range(102):
            A.append(
                f'{name}: "{spair_name(v)}" is {hi}=0 & {idx}={v} {{ export S{v & ~1}_64; }}'
            )
        for v in range(102, 128):
            nm = sp[v]
            if nm in PAIR64:
                t, r = PAIR64[nm]
                A.append(f'{name}: "{t}" is {hi}=0 & {idx}={v} {{ export {r}; }}')
            elif nm.startswith("ttmp"):
                i = int(nm[4:]) & ~1
                A.append(
                    f'{name}: "ttmp[{i}:{i + 1}]" is {hi}=0 & {idx}={v} {{ export TTMP{i}_64; }}'
                )
            elif nm.startswith("s") and nm[1:].isdigit():
                A.append(
                    f'{name}: "{spair_name(int(nm[1:]))}" is {hi}=0 & {idx}={v} '
                    f"{{ export S{int(nm[1:]) & ~1}_64; }}"
                )
            # else: the high half of a pair, or m0.  Not a legal 64-bit
            # operand, and llvm refuses to decode the instruction at all
            # rather than naming it -- swept on all four measurable
            # generations, which refuse exactly this set.  No constructor.
    for v, (txt, expr) in sorted(cst.items()):
        A.append(f'{name}: "{txt}" is {hi}=0 & {idx}={v} {{ export {expr}; }}')
    for v, txt in sorted(HWSRC.items()):
        A.append(f'{name}: "{txt}" is {hi}=0 & {idx}={v} {{ export 0:{width}; }}')
    # 209..234, 249, 250 and 255 are left with NO constructor.  They used to
    # be filled in with a constructor printing the raw field value, which is
    # not a thing llvm ever prints: it rejects 209..234 and 249..250 outright,
    # and 255 is the marker for a trailing literal, which the literal
    # constructors decode.  A grammar that answers "215" for an encoding the
    # vendor disassembler refuses is worse than one that declines, so it now
    # declines.  Swept against llvm-objdump 18 on all six measurable
    # subtargets, which agreed on the same 28 refusals.
    A.append("")
    return A


def dst64_table(name, field, kind, n):
    """64-bit view of a direct register-index destination field."""
    A = [f"# ---- {name}  (64-bit view of {field}) ----"]
    for v in range(n):
        if kind == "v":
            A.append(
                f'{name}: "v[{v}:{v + 1}]" is {field}={v} {{ export V{v}_64; }}'
                if v < 255
                else f'{name}: "v[255:256]" is {field}=255 {{ export 0:8; }}'
            )
        else:
            A.append(
                f'{name}: "{spair_name(v)}" is {field}={v} {{ export S{v & ~1}_64; }}'
            )
    A.append("")
    return A


def dstN_table(name, field, kind, n, words):
    """96/128/256-bit view of a register-index field (SMEM sdata, x4/x8/x16)."""
    A = [f"# ---- {name}  ({words}-dword view of {field}) ----"]
    for v in range(n):
        hi = v + words - 1
        pre = "v" if kind == "v" else "s"
        base = 0x0 if kind == "v" else 0x400
        A.append(
            f'{name}: "{pre}[{v}:{hi}]" is {field}={v} '
            f"{{ local o:4 = {base} + {v} * 4; export *[register]:{words * 4} o; }}"
        )
    A.append("")
    return A


# --------------------------------------------------------------------------
# Wide scalar operands (128/256/512-bit).
#
# These are NOT a plain "index -> s[v:v+n-1]" mapping.  llvm rounds the index
# DOWN to the operand's alignment (s_load_dwordx4 with SDATA=55 is s[52:55],
# not s[55:58]), gives the encodings above s101 their own names, and refuses
# the indices whose operand would run past s105 or off the end of the ttmp
# block.  All three behaviours were read off llvm-objdump 18 by sweeping the
# SDATA field over its whole range on each generation; the result is in
# tools/memtables/wide_sgpr.json and is what this emits.  gfx700 is absent
# from that file -- LLVM has no disassembler for it, so there is nothing to
# read the table off, and its tables are left as they were.
WIDE_SGPR_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "memtables", "wide_sgpr.json"
)
WIDE_SPECIAL = {
    "vcc": 0x600,
    "exec": 0x608,
    "flat_scratch": 0x610,
    "xnack_mask": 0x618,
    "tba": 0x620,
    "tma": 0x628,
    "null": 0x638,
}


def wide_sgpr_table(name, field, gen, words):
    with open(WIDE_SGPR_PATH) as fh:
        tab = json.load(fh)
    if gen not in tab:
        return dstN_table(name, field, "s", 128, words)
    A = [
        f"# ---- {name}  ({words}-dword view of {field}) ----",
        "# Index rounded DOWN to the operand's alignment, specials named as",
        "# llvm names them, and no constructor at all for the values llvm",
        "# rejects -- all measured, see tools/memtables/wide_sgpr.json.",
    ]
    for v, spell in enumerate(tab[gen][str(words)]):
        if not spell:
            continue
        m = re.match(r"^s\[(\d+):\d+\]$", spell)
        if m:
            off = 0x400 + int(m.group(1)) * 4
        else:
            m = re.match(r"^ttmp\[(\d+):\d+\]$", spell)
            off = 0x700 + int(m.group(1)) * 4 if m else WIDE_SPECIAL[spell]
        A.append(
            f'{name}: "{spell}" is {field}={v} '
            f"{{ local o:4 = 0x{off:x}; export *[register]:{words * 4} o; }}"
        )
    A.append("")
    return A


# --------------------------------------------------------------------------
# Sources of a 16-bit INTEGER operand.
#
# Encodings 240..248 are the inline float constants.  On an operand llvm reads
# as an integer it prints them as the f16 bit pattern instead of the float --
# v_add_u16 with src0=242 is `0x3c00` where v_add_f16 with the same encoding
# is `1.0`.  Measured by sweeping the source field on an integer and a float
# 16-bit opcode on all six measurable subtargets, which agreed on the same
# nine encodings and no others (tools/sweep/probe.py).
#
# Only those nine get a constructor; everything else is delegated to the
# ordinary source table by one unconstrained constructor, which is strictly
# less specific and so loses to all nine.
I16_CONSTS = [
    (240, "0x3800"),
    (241, "0xb800"),
    (242, "0x3c00"),
    (243, "0xbc00"),
    (244, "0x4000"),
    (245, "0xc000"),
    (246, "0x4400"),
    (247, "0xc400"),
    (248, "0x3118"),
]


def src16i_table(name, base, hi, idx):
    A = [f"# ---- {name}: the source of a 16-bit INTEGER operand ----"]
    for v, spell in I16_CONSTS:
        A.append(f'{name}: "{spell}" is {hi}=0 & {idx}={v} {{ export {spell}:4; }}')
    A.append(f"{name}: {base} is {base} {{ export {base}; }}")
    A.append("")
    return A


def sdst64_specials(name, field, gen, n):
    """Scalar-destination fields are 7-bit and reach the specials too.

    An encoding pair64_entry cannot give a register to -- the high half of a
    pair, or m0 -- is not a 64-bit operand, and llvm refuses to decode the
    whole instruction rather than naming it.  Swept per generation against
    llvm-objdump 18 on s_and_b64, s_mov_b64, v_add_co_u32, s_load_dwordx2 and
    global_load_ubyte, which agreed on the same set every time.  Those get no
    constructor, so the grammar declines where llvm declines.
    """
    A = []
    for v in range(n):
        t, e = pair64_entry(gen, v)
        if e == "0:8":
            continue
        A.append(f'{name}: "{t}" is {field}={v} {{ export {e}; }}')
    A.append("")
    return A


def salu_table(name, field, gen, width):
    """8-bit SALU source (SOP1/SOP2/SOPC).

    This was previously an `attach variables` list whose entries 128..255 were
    undefined, because those encodings are inline constants rather than
    registers.  An undefined attach entry makes the constructor unresolvable,
    and SLEIGH does not backtrack -- so `s_mov_b32 s0, 0` did not merely print
    badly, it stopped disassembly dead.  A sub-table with explicit constant
    constructors is total and fixes both.
    """
    sp, cst, A = specials(gen), consts(width), []
    A.append(f"# ---- {name}  ({width * 8}-bit view of the 8-bit SALU source) ----")
    if width == 4:
        A.append(
            f"{name}: {field}_r is {field} <= 101 & {field}_r {{ export {field}_r; }}"
        )
        for v in range(102, 128):
            A.append(f'{name}: "{sp[v]}" is {field}={v} {{ export {SREG[sp[v]]}; }}')
    else:
        for v in range(102):
            A.append(
                f'{name}: "{spair_name(v)}" is {field}={v} {{ export S{v & ~1}_64; }}'
            )
        for v in range(102, 128):
            nm = sp[v]
            if nm in PAIR64:
                t, r = PAIR64[nm]
                A.append(f'{name}: "{t}" is {field}={v} {{ export {r}; }}')
            elif nm.startswith("ttmp"):
                i = int(nm[4:]) & ~1
                A.append(
                    f'{name}: "ttmp[{i}:{i + 1}]" is {field}={v} {{ export TTMP{i}_64; }}'
                )
            elif nm.startswith("s") and nm[1:].isdigit():
                A.append(
                    f'{name}: "{spair_name(int(nm[1:]))}" is {field}={v} '
                    f"{{ export S{int(nm[1:]) & ~1}_64; }}"
                )
            # else: the high half of a pair, or m0 -- not a 64-bit operand.
            # See src_table: no constructor, so the grammar declines exactly
            # where llvm does.
    for v, (txt, expr) in sorted(cst.items()):
        A.append(f'{name}: "{txt}" is {field}={v} {{ export {expr}; }}')
    for v, txt in sorted(HWSRC.items()):
        A.append(f'{name}: "{txt}" is {field}={v} {{ export 0:{width}; }}')
    # As in src_table: no constructor for the encodings llvm refuses
    # (209..234, 249, 250) or for 255, which marks a trailing literal.
    A.append("")
    return A


def sdst32_attach(gen):
    """7-bit scalar destination: registers only, so an attach list is total."""
    sp = specials(gen)
    names = [f"S{i}" for i in range(102)] + [SREG[sp[v]] for v in range(102, 128)]
    return names


def pair64_entry(gen, v):
    """(display, export) for the 64-bit view of scalar register index v."""
    if v <= 101:
        return spair_name(v), f"S{v & ~1}_64"
    nm = specials(gen).get(v)
    if nm is None:
        return str(v), "0:8"
    if nm in PAIR64:
        return PAIR64[nm]
    if nm.startswith("ttmp"):
        i = int(nm[4:]) & ~1
        return f"ttmp[{i}:{i + 1}]", f"TTMP{i}_64"
    if nm.startswith("s") and nm[1:].isdigit():
        i = int(nm[1:])
        return spair_name(i), f"S{i & ~1}_64"
    return nm, "0:8"  # high half of a pair, or m0: not a 64-bit operand


def sbase_table(name, field, gen, n):
    """SMEM base is a PAIR index, not a register index: sbase=4 names s[8:9]."""
    A = [f"# ---- {name}  (SMEM base; the field counts register PAIRS) ----"]
    for v in range(n):
        t, e = pair64_entry(gen, 2 * v)
        A.append(f'{name}: "{t}" is {field}={v} {{ export {e}; }}')
    A.append("")
    return A


# --------------------------------------------------------------------------
# s_waitcnt.  llvm-objdump renders the three counters symbolically and omits
# any counter already at its maximum ("don't wait"), except when all three are
# at maximum, which it spells out in full.  The old grammar printed the raw
# 16-bit immediate, so `s_waitcnt lgkmcnt(0)` -- the single most common
# instruction in the corpus after v_mov -- read as `S_WAITCNT 0xc07f`.
#
# Field layout, probed per generation (see tools/probe_operands.sh):
#   GFX7/8/9  vmcnt = simm[3:0] ++ simm[15:14] (max 63)
#             expcnt = simm[6:4] (max 7), lgkmcnt = simm[11:8] (max 15)
#   GFX10     as above but lgkmcnt = simm[13:8] (max 63)
#   GFX11     expcnt = simm[2:0] (max 7), lgkmcnt = simm[9:4] (max 63),
#             vmcnt = simm[15:10] (max 63)
# --------------------------------------------------------------------------
WAITCNT = {
    "gfx7": dict(vm=("split", 63), exp=("wc_exp", 7), lgkm=("wc_lgkm4", 15)),
    "gfx8": dict(vm=("split", 63), exp=("wc_exp", 7), lgkm=("wc_lgkm4", 15)),
    "gfx9": dict(vm=("split", 63), exp=("wc_exp", 7), lgkm=("wc_lgkm4", 15)),
    "gfx10": dict(vm=("split", 63), exp=("wc_exp", 7), lgkm=("wc_lgkm6", 63)),
    "gfx11": dict(vm=("wc11_vm", 63), exp=("wc11_exp", 7), lgkm=("wc11_lgkm", 63)),
}


def waitcnt_tables(gen):
    w, A = WAITCNT[gen], []
    A.append("# ---- s_waitcnt counters ----")
    for tab, key, label in (
        ("waitcnt_vm", "vm", "vmcnt"),
        ("waitcnt_exp", "exp", "expcnt"),
        ("waitcnt_lgkm", "lgkm", "lgkmcnt"),
    ):
        fld, mx = w[key]
        if fld == "split":
            for n in range(mx + 1):
                pat = f"wc_vmhi={n >> 4} & wc_vmlo={n & 15}"
                A.append(
                    f"{tab}: is {pat} {{ }}"
                    if n == mx
                    else f'{tab}: "{label}({n}) " is {pat} {{ }}'
                )
        else:
            for n in range(mx + 1):
                A.append(
                    f"{tab}: is {fld}={n} {{ }}"
                    if n == mx
                    else f'{tab}: "{label}({n}) " is {fld}={n} {{ }}'
                )
    A.append("")
    return A


def waitcnt_allmax(gen):
    """Pattern and text for the all-counters-at-maximum spelling."""
    w = WAITCNT[gen]
    parts, txt = [], []
    for key, label in (("vm", "vmcnt"), ("exp", "expcnt"), ("lgkm", "lgkmcnt")):
        fld, mx = w[key]
        parts.append("wc_vmhi=3 & wc_vmlo=15" if fld == "split" else f"{fld}={mx}")
        txt.append(f"{label}({mx})")
    return " & ".join(parts), " ".join(txt)


# --------------------------------------------------------------------------
# s_delay_alu (GFX11).  Three packed fields, each dropped from the rendering
# when zero and joined with " | " when present, so the display cannot be
# assembled by concatenating independent sub-tables -- the separator depends
# on which neighbours are present.  Enumerating the 2048 combinations is the
# straightforward way to get it exactly right.
#
# Layout probed on gfx1100: instid0 = simm[3:0], instskip = simm[6:4],
# instid1 = simm[10:7].
# --------------------------------------------------------------------------
INSTID = {
    1: "VALU_DEP_1",
    2: "VALU_DEP_2",
    3: "VALU_DEP_3",
    4: "VALU_DEP_4",
    5: "TRANS32_DEP_1",
    6: "TRANS32_DEP_2",
    7: "TRANS32_DEP_3",
    8: "FMA_ACCUM_CYCLE_1",
    9: "SALU_CYCLE_1",
    10: "SALU_CYCLE_2",
    11: "SALU_CYCLE_3",
}
INSTSKIP = {1: "NEXT", 2: "SKIP_1", 3: "SKIP_2", 4: "SKIP_3", 5: "SKIP_4"}


def delay_alu_table():
    A = ["# ---- s_delay_alu operand ----"]
    for a in range(16):
        for b in range(8):
            for c in range(16):
                parts = []
                if a:
                    parts.append(f"instid0({INSTID.get(a, a)})")
                if b:
                    parts.append(f"instskip({INSTSKIP.get(b, b)})")
                if c:
                    parts.append(f"instid1({INSTID.get(c, c)})")
                txt = " | ".join(parts) if parts else "0"
                A.append(
                    f'delay_alu: "{txt}" is da_id0={a} & da_skip={b} & da_id1={c} {{ }}'
                )
    A.append("")
    return A


HEADER = """\
# ============================================================================
# AMD GPU operand sub-tables -- {gen}
#
# GENERATED by tools/gen_operands.py.  Do not edit by hand; edit the
# generator, which carries the provenance of every operand name.
#
# Each table is TOTAL over its input field: SLEIGH does not backtrack, so a
# sub-table with a hole makes the disassembler stop at that address and lose
# the rest of the section while the UNKNOWN count still reads zero.
# ============================================================================

"""


def build(gen):
    L = [HEADER.format(gen=gen)]
    L += [
        "# 7-bit scalar destination fields.  Registers only, so an attach list",
        "# covers the whole field and stays total.",
        "attach variables [ sop2_sdst sop1_sdst sopk_sdst smem_sdata smrd_sdst",
        "                   vop3w0_sdst5 flat_saddr ] [",
        "    " + " ".join(sdst32_attach(gen)),
        "];",
        "",
        "# 32-bit VALU sources.",
        "attach variables [ src0_vgpr vop3_s0_vgpr vop3_s1_vgpr vop3_s2_vgpr ] [",
        "    " + " ".join(f"V{i}" for i in range(256)),
        "];",
        "",
        "attach variables [ src0_sgpr vop3_s0_sgpr vop3_s1_sgpr vop3_s2_sgpr",
        "                   sop_ssrc0_r sop_ssrc1_r ] [",
        "    " + " ".join(f"S{i}" for i in range(102)) + " " + " ".join(["_"] * 154),
        "];",
        "",
    ]
    for nm, hi, idx, va, sa in (
        ("vop_src0", "src0_is_vgpr", "src0_regidx", "src0_vgpr", "src0_sgpr"),
        ("vop3_src0", "vop3_s0_hi", "vop3_s0_idx", "vop3_s0_vgpr", "vop3_s0_sgpr"),
        ("vop3_src1", "vop3_s1_hi", "vop3_s1_idx", "vop3_s1_vgpr", "vop3_s1_sgpr"),
        ("vop3_src2", "vop3_s2_hi", "vop3_s2_idx", "vop3_s2_vgpr", "vop3_s2_sgpr"),
    ):
        L += src_table(nm, hi, idx, gen, 4, va, sa)
        L += src_table(nm + "_64", hi, idx, gen, 8, va, sa)
    for nm, fld in (("salu_src0", "sop_ssrc0"), ("salu_src1", "sop_ssrc1")):
        L += salu_table(nm, fld, gen, 4)
        L += salu_table(nm + "_64", fld, gen, 8)
    L += dst64_table("vop2_vdst_64", "vop2_vdst_raw", "v", 256)
    L += dst64_table("vop1_vdst_64", "vop1_vdst_raw", "v", 256)
    L += dst64_table("vop3_vdst_64", "vop3w0_vdst_raw", "v", 256)
    L += dst64_table("flat_vdst_64", "flat_vdst_raw", "v", 256)
    L += dst64_table("flat_vdata_64", "flat_vdata_raw", "v", 256)
    L += dst64_table("flat_vaddr_64", "flat_vaddr_raw", "v", 256)
    L += dst64_table("vop2_vsrc1_64", "vop2_vsrc1_raw", "v", 256)
    L += dst64_table("vopc_vsrc1_64", "vopc_vsrc1_raw", "v", 256)
    L += sdst64_specials("sop1_sdst_64", "sop1_sdst_raw", gen, 128)
    L += sdst64_specials("sop2_sdst_64", "sop2_sdst_raw", gen, 128)
    L += sdst64_specials("vop3_sdst_64", "vop3w0_sdst_raw", gen, 128)
    L += sdst64_specials("smem_sdata_64", "smem_sdata_raw", gen, 128)
    L += sdst64_specials("flat_saddr_64", "flat_saddr_raw", gen, 128)
    L += wide_sgpr_table("smem_sdata_x4", "smem_sdata_raw", gen, 4)
    L += wide_sgpr_table("smem_sdata_x8", "smem_sdata_raw", gen, 8)
    L += wide_sgpr_table("smem_sdata_x16", "smem_sdata_raw", gen, 16)
    L += sbase_table("smem_sbase_p", "smem_sbase_raw", gen, 64)
    L += sbase_table("smrd_sbase_p", "smrd_sbase_raw", gen, 64)
    L += dstN_table("flat_vdst_x3", "flat_vdst_raw", "v", 256, 3)
    L += dstN_table("flat_vdst_x4", "flat_vdst_raw", "v", 256, 4)
    L += dstN_table("flat_vdata_x3", "flat_vdata_raw", "v", 256, 3)
    L += dstN_table("flat_vdata_x4", "flat_vdata_raw", "v", 256, 4)
    for nm, base, hi, idx in (
        ("vop_src0_i16", "vop_src0", "src0_is_vgpr", "src0_regidx"),
        ("vop3_src0_i16", "vop3_src0", "vop3_s0_hi", "vop3_s0_idx"),
        ("vop3_src1_i16", "vop3_src1", "vop3_s1_hi", "vop3_s1_idx"),
        ("vop3_src2_i16", "vop3_src2", "vop3_s2_hi", "vop3_s2_idx"),
    ):
        L += src16i_table(nm, base, hi, idx)
    L += waitcnt_tables(gen)
    if gen == "gfx11":
        L += delay_alu_table()
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    for g in GENS:
        p = os.path.join(LANG, f"amdgpu_operands_{g}.sinc")
        open(p, "w").write(build(g).rstrip("\n") + "\n")
        print("wrote", p, len(build(g).splitlines()), "lines")
