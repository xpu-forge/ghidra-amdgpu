#!/usr/bin/env python3
"""Turn the llvm-objdump probe differentials into per-opcode operand templates.

Each template says, for one (target, encoding class, opcode):

  mn      the mnemonic, exactly as llvm-objdump spells it on that target
  slots   the operand list, each slot being either a constant string or
          (field, kind, width) -- which encoding field feeds it, whether it
          names a vector, accumulator or scalar register or a 9-bit VALU
          source, and how many dwords wide it is
  neg     which source slots render a '-' when their neg bit is set
  abs     which source slots render '| |' when their abs bit is set
  clamp   whether word0[15] renders ' clamp'  (on CDNA MAI it is the acc bit)
  omod    whether word1[28:27] renders ' mul:2' / ' mul:4' / ' div:2'
  opsel   how many op_sel elements are printed, and whether op_sel_hi is
          printed when zero (the mix forms) or when not all-ones (the packed
          forms) -- the two conventions differ and both are read off a probe
  mai     the CDNA matrix form: word0[15] and word1[28:27] select accumulator
          registers instead of vector ones, and cbsz/abid/blgp replace the
          modifier fields

Nothing is inferred from a name.  A field's role is established only when the
same (field, kind, width) hypothesis reproduces two probes that differ in that
field's value, which makes a coincidence impossible: the probe indices are
chosen pairwise distinct for exactly that reason.
"""
from __future__ import annotations

import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from derive_vop import GEN_OF  # noqa: E402
from gen_operands import HWSRC, PAIR64, consts, spair_name, specials  # noqa: E402

WIDTHS = (1, 2, 3, 4, 8, 16)
KIND_RANK = {"v": 0, "src9": 1, "s": 2, "a": 3, "asrc9": 4}


# ------------------------------------------------------------------ spelling
def s_name(gen, v):
    return f"s{v}" if v <= 101 else specials(gen).get(v)


def s_pair(gen, v):
    if v <= 101:
        return spair_name(v)
    nm = specials(gen).get(v)
    if nm is None:
        return None
    if nm in PAIR64:
        return PAIR64[nm][0]
    if nm.startswith("ttmp"):
        i = int(nm[4:]) & ~1
        return f"ttmp[{i}:{i+1}]"
    if nm.startswith("s") and nm[1:].isdigit():
        return spair_name(int(nm[1:]))
    return None


def reg(pre, i, w):
    return f"{pre}{i}" if w == 1 else f"{pre}[{i}:{i+w-1}]"


def src9(gen, v, w, acc=False):
    """The 9-bit VALU source operand as llvm-objdump spells it."""
    if v & 0x100:
        return reg("a" if acc else "v", v & 0xFF, w)
    if v <= 127:
        return s_name(gen, v) if w == 1 else s_pair(gen, v) if w == 2 else None
    c = consts(4 if w == 1 else 8)
    if v in c:
        return c[v][0]
    return HWSRC.get(v)


# ------------------------------------------------------------------ suffixes
SUF = re.compile(
    r"\s+(?:clamp|mul:[24]|div:2|op_sel(?:_hi)?:\[[^\]]*\]|neg_(?:lo|hi):\[[^\]]*\]"
    r"|blgp:\d+|cbsz:\d+|abid:\d+|high|bound_ctrl:\d+|row_mask:0x[0-9a-f]+"
    r"|bank_mask:0x[0-9a-f]+|dst_sel:\w+|dst_unused:\w+|src\d_sel:\w+"
    r"|quad_perm:\[[^\]]*\]|row_(?:shl|shr|ror|newbcast|share|xmask|bcast):\d+"
    r"|wave_(?:shl|rol|shr|ror):\d+|row_mirror|row_half_mirror|fi:\d+)$"
)


def split(text):
    sufs = []
    while True:
        m = SUF.search(text)
        if not m:
            break
        sufs.append(m.group(0).strip())
        text = text[: m.start()]
    p = text.split(" ", 1)
    mn = re.sub(r"_e(32|64)$", "", p[0])
    ops = p[1].split(", ") if len(p) > 1 else []
    return mn, ops, sufs[::-1]


def peel(tok):
    """Split a source operand's '-' and '| |' modifiers off its register name."""
    neg = tok.startswith("-") and not re.fullmatch(r"-\d+(\.\d+)?", tok)
    t = tok[1:] if neg else tok
    ab = len(t) > 1 and t[0] == "|" and t[-1] == "|"
    return neg, ab, (t[1:-1] if ab else t)


# ------------------------------------------------------------------ fields
from derive_vop import MODSHAPES, SHAPES  # noqa: E402


def probe_fields(cls, variant):
    """The field values a probe variant was built with, or None."""
    if "@" in variant:
        return None  # a modifier probe, not a shape
    if cls in ("VOP1", "VOP2", "VOPC"):
        B = dict(vdst=6, vsrc1=3, src0=0x102)
        S = dict(vdst=12, vsrc1=8, src0=0x107)
        keep = {
            "VOP1": ("vdst", "src0"),
            "VOP2": ("vdst", "vsrc1", "src0"),
            "VOPC": ("vsrc1", "src0"),
        }[cls]
        d = {"A": B, "B": S}.get(variant)
        return None if d is None else {k: d[k] for k in keep}
    sh = SHAPES.get(variant)
    if sh is None:
        return None
    return dict(vdst=sh["vdst"], m=sh["m"], src0=sh["s0"], src1=sh["s1"], src2=sh["s2"])


def candidates(gen, name, val):
    out = {}
    if name in ("vdst", "vsrc1"):
        for w in WIDTHS:
            out[(name, "v", w)] = reg("v", val, w)
            out[(name, "a", w)] = reg("a", val, w)
        out[(name, "s", 1)] = s_name(gen, val) if val < 128 else None
        out[(name, "s", 2)] = s_pair(gen, val) if val < 128 else None
    elif name in ("src0", "src1", "src2"):
        for w in WIDTHS:
            out[(name, "src9", w)] = src9(gen, val, w)
            out[(name, "asrc9", w)] = src9(gen, val, w, acc=True)
    elif name == "m":
        out[("m", "s", 1)] = s_name(gen, val)
        out[("m", "s", 2)] = s_pair(gen, val)
    return {k: v for k, v in out.items() if v}


# ------------------------------------------------------------------ template
def build(gen, cls, d):
    """d: {probe variant: [text, nwords]} -> operand template, or None.

    Every pure-operand probe that agrees on the mnemonic and the operand count
    contributes; a slot's (field, kind, width) has to reproduce all of them.
    """
    shapes = [(v, probe_fields(cls, v)) for v in d if probe_fields(cls, v)]
    if not shapes:
        return None
    seen = collections.Counter()
    for v, _ in shapes:
        mn, ops, _ = split(d[v][0])
        seen[(mn, len(ops))] += 1
    (mn, nops), _ = max(sorted(seen.items()), key=lambda kv: kv[1])
    use = [
        (v, f)
        for v, f in shapes
        if split(d[v][0])[0] == mn and len(split(d[v][0])[1]) == nops
    ]
    if len(use) < 2:
        return None
    order = ["vdst", "m", "src0", "src1", "src2", "vsrc1"]
    cands, fixed = [], []
    for i in range(nops):
        common, texts = None, set()
        for v, f in use:
            _, ops, _ = split(d[v][0])
            _, _, t = peel(ops[i])
            texts.add(t)
            ok = {k for n in f for k, s in candidates(gen, n, f[n]).items() if s == t}
            common = ok if common is None else (common & ok)
        if common:
            # Prefer the plain vector reading of a field over the accumulator
            # one.  Both spell a scalar or an inline constant the same way, so
            # both survive the probes for, say, v_cndmask_b32's wave-mask
            # source -- and picking the accumulator reading there would make
            # the constructor demand a register the instruction does not have.
            # The final `x` makes the ordering total: a set of tuples of
            # strings iterates in an order that varies between processes, and
            # a tie would make the generated grammar differ run to run.
            cands.append(
                sorted(
                    common,
                    key=lambda x: (order.index(x[0]), x[2], KIND_RANK.get(x[1], 9), x),
                )
            )
            fixed.append(None)
        elif len(texts) == 1:
            t = texts.pop()
            cands.append(None)
            fixed.append(
                ["lit", "imm", 1]
                if t == "0x0"
                and d[use[0][0]][1] > (2 if cls in ("VOP3", "VOP3P") else 1)
                else ["const", t, 0]
            )
        else:
            return None
    # No encoding field feeds two operands, so an assignment that used one
    # twice is a coincidence between two probe values, not a reading of the
    # instruction: choose an assignment whose fields are distinct.  Without
    # this, v_permlane16_b32's two scalar sources both resolved to the VOP3B
    # sdst field, because in the probes both happened to spell 's0'.
    slots = [None] * nops

    def place(i, used):
        while i < nops and cands[i] is None:
            slots[i] = fixed[i]
            i += 1
        if i == nops:
            return True
        for c in cands[i]:
            if c[0] in used:
                continue
            slots[i] = list(c)
            if place(i + 1, used | {c[0]}):
                return True
        return False

    if not place(0, set()):
        return None
    base = (
        next(v for v, _ in use if v in MODSHAPES)
        if any(v in MODSHAPES for v, _ in use)
        else use[0][0]
    )
    return dict(
        mn=mn, slots=slots, nwords=d[base][1], base=base, sufs=split(d[base][0])[2]
    )


def mods(gen, cls, tpl, d):
    """Which modifier bits this opcode renders, and how.

    Read only off probes built on the same operand shape the template came
    from, and one bit at a time: a probe whose src2 or third negate bit the
    opcode rejects decodes to nothing, and would otherwise read as 'this
    modifier is not rendered'.  Which operand a negate or absolute-value bit
    decorates is taken from which operand the probe changed, not assumed.
    """
    tpl.update(
        neg={},
        abs={},
        clamp=False,
        omod=False,
        mai=False,
        opsel=0,
        opselhi=None,
        cbsz=False,
    )
    if cls not in ("VOP3", "VOP3P"):
        return tpl
    sh = tpl["base"]
    _, bops, bsufs = split(d[sh][0])
    base_suf = {x.split(":")[0] for x in bsufs}

    def P(mod):
        v = f"{mod}@{sh}"
        if v not in d:
            return None
        mn, ops, sufs = split(d[v][0])
        return (mn, ops, sufs) if mn == tpl["mn"] and len(ops) == len(bops) else None

    def newsuf(p):
        return [x for x in p[2] if x.split(":")[0] not in base_suf] if p else []

    for i in range(3):
        for key in ("neg", "abs"):
            p = P(f"{key}{i}")
            if not p:
                continue
            for j in range(len(bops)):
                n0, a0, _ = peel(bops[j])
                n1, a1, _ = peel(p[1][j])
                if (n1 and not n0) if key == "neg" else (a1 and not a0):
                    tpl[key][str(i)] = j
            for x in newsuf(p):
                if x.startswith("blgp") or x.startswith("cbsz"):
                    tpl["mai"] = True

    for i in range(4):
        p = P(f"os{i}")
        for x in newsuf(p):
            if x.startswith("op_sel:"):
                tpl["opsel"] = max(tpl["opsel"], x.count(",") + 1)
            elif x.startswith("abid"):
                tpl["mai"] = True

    p = P("clamp")
    tpl["clamp"] = any(x == "clamp" for x in newsuf(p))
    tpl["omod"] = any(x.startswith("mul") for x in newsuf(P("om1")))

    # op_sel_hi: the packed forms print it unless it is all ones, the mix
    # forms print it only when it is not zero.  Both readings come from the
    # base probe (all bits zero) and the all-ones probe.
    hi_n = 0
    for mod in ("om1", "om2", "os3"):
        for x in newsuf(P(mod)):
            if x.startswith("op_sel_hi:"):
                hi_n = max(hi_n, x.count(",") + 1)
    hi0 = [x for x in bsufs if x.startswith("op_sel_hi:")]
    if hi0:
        tpl["opselhi"] = ["omit_ones", hi0[0].count(",") + 1]
    elif hi_n:
        tpl["opselhi"] = ["omit_zero", hi_n]
    if tpl["mai"]:
        # On the matrix forms those same bits are cbsz/abid/blgp, and word0[15]
        # plus word1[28:27] select accumulator registers instead of vector ones.
        # Which operands each bit switches is read off the probe rather than
        # assumed: gfx908 has no word0[15] select and its matrix destination is
        # always an accumulator, gfx90a and gfx942 have one and it is not.
        tpl["neg"], tpl["abs"], tpl["opsel"], tpl["opselhi"] = {}, {}, 0, None
        tpl["clamp"] = tpl["omod"] = False
        tpl["toggle"] = {}
        for mod in ("clamp", "om1", "om2"):
            p = P(mod)
            if not p:
                continue
            ch = [j for j in range(len(bops)) if peel(p[1][j])[2] != peel(bops[j])[2]]
            if ch:
                tpl["toggle"][mod] = ch
    return tpl


def derive(sweep):
    out = {}
    for tgt, tab in sweep.items():
        gen = GEN_OF[tgt]
        T = {}
        for key, d in tab.items():
            cls = key.split("|")[0]
            t = build(gen, cls, d)
            if t:
                T[key] = mods(gen, cls, t, d)
        out[tgt] = T
    return out


if __name__ == "__main__":
    sw = json.load(open(os.path.join(HERE, "vop_sweep.json")))
    tp = derive(sw)
    json.dump(tp, open(os.path.join(HERE, "vop_tables.json"), "w"), indent=0)
    for t in sorted(tp):
        print(t, len(tp[t]), "of", len(sw[t]))
