#!/usr/bin/env python3
"""Candidate-word generation for the grammar sweep.

Three ways of choosing a word, in increasing breadth:

  ctor     -- one word per DEFINED constructor, built by inverting that
              constructor's own pattern constraints.  This is what makes
              "every defined mnemonic was exercised" checkable rather than
              hopeful: the constructor says which bits reach it.
  opsweep  -- for every encoding class the grammar defines, the opcode field
              swept over its whole range with the operand fields held at a
              legal fill.  This reaches the opcodes the grammar does NOT
              define, which is where a confident decode of an invalid word
              shows up.
  rand     -- uniform random 64-bit words, and random operand fills over the
              constructor templates.

Layout: each candidate occupies a fixed 16-byte slot, laid out as
[word0, word1, s_nop, s_nop].  The longest AMDGPU instruction this grammar
defines is 12 bytes (8 + a 32-bit literal), so a decode starting at slot
offset 0 or 4 ends at or before 16, and one starting at 8 or 12 is an s_nop.
Both sides therefore resynchronise exactly at every slot boundary, and a
candidate the two sides give different lengths cannot shift its neighbours.
"""
import random

from grammar import parse_fields, roots

STRIDE = 16
NOP = 0xBF800000  # s_nop 0 -- 4 bytes on every variant, consumes no literal

FIELDS = parse_fields()

OP_FIELDS = {
    "sop1_op",
    "sop2_op",
    "sopc_op",
    "sopk_op",
    "sopp_op",
    "vop1_op",
    "vop2_op",
    "vopc_op",
    "vop3w0_op",
    "smem_op",
    "smrd_op",
    "flat_op",
    "ds_op9",
    "p2m_op7",
}

# A fill for the bits no constraint pins.  "canon" puts the VOP3 source fields
# on v2/v3/v4 and word0's 9-bit source on v0, which is legal everywhere; the
# all-zero fill names s0/v0 and clears every modifier.
CANON_W0 = 0x00000100
CANON_W1 = (0x102) | (0x103 << 9) | (0x104 << 18)
# Some instructions accept a VGPR in one source and only a scalar in another
# -- v_readlane_b32, v_permlane16_b32 -- and llvm refuses to decode them
# cleanly when a source is in the wrong register file.  Two more fixed fills
# cover those without having to know which instruction is which.
MIXED_W1 = {
    "vs": (0x102) | (0x03 << 9) | (0x04 << 18),
    "sv": (0x02) | (0x103 << 9) | (0x104 << 18),
    # src2 held at zero: a two-source instruction such as v_readlane_b32 is
    # not decoded by llvm at all when the third source field is set.
    "vs0": (0x102) | (0x03 << 9),
    "vv0": (0x102) | (0x103 << 9),
}


def setf(words, field, value):
    w, lo, hi = FIELDS[field]
    if w >= len(words):
        return
    mask = ((1 << (hi - lo + 1)) - 1) << lo
    words[w] = (words[w] & ~mask & 0xFFFFFFFF) | ((value << lo) & mask)


def getf(words, field):
    w, lo, hi = FIELDS[field]
    return (words[w] >> lo) & ((1 << (hi - lo + 1)) - 1)


def width(field):
    _, lo, hi = FIELDS[field]
    return hi - lo + 1


def build(ctor, fill, rng=None):
    """Word pair that satisfies one constructor's equality constraints."""
    if fill == "zero":
        words = [0, 0]
    elif fill == "canon":
        words = [CANON_W0, CANON_W1]
    elif fill in MIXED_W1:
        # word0 stays clear for the src2=0 fills: on a VOP3 opcode that names
        # a scalar destination, word0[14:8] IS that destination, and setting
        # bit 8 (which is the VGPR marker for VOP1/VOP2/VOPC) makes llvm
        # refuse the whole word on the two-source opcodes.
        words = [0 if fill.endswith("0") else CANON_W0, MIXED_W1[fill]]
    else:
        words = [rng.getrandbits(32), rng.getrandbits(32)]
    for f, v in ctor["eq"].items():
        if f in FIELDS:
            setf(words, f, v)
    for f, v in ctor["ne"]:
        if f in FIELDS and getf(words, f) == v:
            setf(words, f, (v + 1) & ((1 << width(f)) - 1))
    return words


def template(ctor):
    """The constructor's constraints with its opcode field removed."""
    op = [f for f in ctor["eq"] if f in OP_FIELDS]
    if len(op) != 1 or op[0] not in FIELDS:
        return None
    rest = {f: v for f, v in ctor["eq"].items() if f != op[0] and f in FIELDS}
    return (
        op[0],
        tuple(sorted(rest.items())),
        tuple(sorted((f, v) for f, v in ctor["ne"] if f in FIELDS)),
    )


def focus(variant, mnems, seed=99, fills=64):
    """Many randomised words per constructor for a named set of mnemonics.

    The first pass gives every constructor a handful of words.  That is enough
    to verify most of them, but not the ones whose other fields have to line up
    before the oracle will decode anything at all -- the SDWA forms above all,
    where a reserved select value makes the whole word invalid.  Rather than
    guess which fields those are, this simply throws a lot more words at the
    constructors that came back unverified.
    """
    rng = random.Random(seed)
    want = {m.lower() for m in mnems}
    for c in roots(variant):
        if c["mnemonic"] not in want:
            continue
        tag = "%s:%s" % (c["file"], c["mnemonic"])
        for i in range(fills):
            order = ("zero", "canon", "vs", "sv", "vs0", "vv0")
            w = build(c, order[i] if i < len(order) else "r", rng)
            yield ("focus", tag, w[0], w[1])


def generate(variant, seed=1, n_rand=200000, ctor_fills=4):
    """Yield (kind, tag, word0, word1)."""
    rng = random.Random(seed)
    rs = roots(variant)

    for c in rs:
        tag = "%s:%d" % (c["file"], c["line"])
        fills = ["zero", "canon", "vs", "sv", "vs0", "vv0"] + ["r"] * max(
            ctor_fills - 6, 0
        )
        for fill in fills[: max(ctor_fills, 6)]:
            w = build(c, fill, rng)
            yield ("ctor", tag, w[0], w[1])

    seen = set()
    for c in rs:
        t = template(c)
        if t is None or t in seen:
            continue
        seen.add(t)
        opf, rest, nes = t
        base = dict(rest)
        for opval in range(1 << width(opf)):
            for fill in ("canon", "r"):
                fake = dict(eq=dict(base), ne=list(nes))
                fake["eq"][opf] = opval
                w = build(fake, fill, rng)
                yield ("opsweep", "%s=%d" % (opf, opval), w[0], w[1])

    for _ in range(n_rand):
        yield ("rand", "", rng.getrandbits(32), rng.getrandbits(32))


def pack(words):
    import struct

    return struct.pack("<IIII", words[0], words[1], NOP, NOP)
