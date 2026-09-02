#!/usr/bin/env python3
"""Apply the scalar pass's additions to the four shared grammar files.

The shared files (amdgpu_base.sinc, amdgpu_operands_gfx*.sinc) are written by
more than one pass, so this pass only ever APPENDS, inside a block delimited by
`# --- pass3-scalar ---` / `# --- end pass3-scalar ---`, with every new name
prefixed `p3s_`.  Keeping the block in a script rather than editing the files
by hand means it can be re-applied to a pristine checkout, which is what the
before/after measurement needs while the other half of the module is being
rewritten in the same tree.

Idempotent: a file that already carries the block is left alone.

Usage:  python3 tools/p3s_shared_blocks.py [data/languages]
"""
from __future__ import annotations

import os
import re
import sys

BEGIN = "# --- pass3-scalar ---"
END = "# --- end pass3-scalar ---"

# ---------------------------------------------------------------- base tokens
TOKENS = (
    """
    """
    + BEGIN
    + """
    # Fields the scalar grammar needs that had no declaration.  Bit positions
    # read off llvm-objdump one value at a time; tools/gen_salu.py carries the
    # provenance.  Each range is declared once.
    #   hwreg(id, offset, size): the s_getreg_b32 / s_setreg_b32 simm16.
    p3s_hw_id     = (0,5)
    p3s_hw_off    = (6,10)
    p3s_hw_szm1   = (11,15)
    #   sendmsg(): llvm's spelling depends on the whole simm16 in a way that
    #   does not decompose, so the grammar enumerates a low sub-range and
    #   requires the rest to be zero.
    p3s_msg8      = (0,7)
    p3s_msg_hi8   = (8,15)
    p3s_msg10     = (0,9)
    p3s_msg_hi10  = (10,15)
    #   s_waitcnt_depctr simm16, in the order llvm prints the fields.
    p3s_dep_sasdst = (0,0)
    p3s_dep_vavcc  = (1,1)
    p3s_dep_vmvsrc = (2,4)
    p3s_dep_rsvd   = (5,6)
    p3s_dep_hold   = (7,7)
    p3s_dep_vassrc = (8,8)
    p3s_dep_vasdst = (9,11)
    p3s_dep_vavdst = (12,15)
    #   gpr_idx(): a four-bit mask, in simm16[3:0] for the SOPP form and in
    #   ssrc1[3:0] for the SOPC one, with a hex fallback above the mask.
    p3s_gpr_mask   = (0,3)
    p3s_gpr_hi     = (4,15)
    p3s_gprc_mask  = (8,11)
    p3s_gprc_hi    = (12,15)
    """
    + END
    + """
"""
)

# ------------------------------------------------------------- waitcnt tables
WC_HDR = (
    """
"""
    + BEGIN
    + """
# s_waitcnt display as ONE table, so the control file -- which is shared by
# five targets -- can carry one constructor while the counter widths stay
# per-generation.
#
# vmcnt is four bits before GFX9 and six from GFX9; lgkmcnt is four bits
# before GFX10 and six from GFX10.  A counter already at its maximum is
# omitted, except when all three are, which llvm spells out in full.  The
# widths were read off llvm-objdump for gfx803/gfx900/gfx1030/gfx1100 and, for
# gfx700, off the LLVM 18 assembler, which rejects `s_waitcnt vmcnt(63)` on
# that target with "too large value for vmcnt".
"""
)


def small(prefix):
    """GFX7/GFX8: vmcnt is wc_vmlo alone and bits 15:12 take no part."""
    out = []
    for v in range(16):
        out.append(
            f'{prefix}_vm: "vmcnt({v}) " is wc_vmlo={v} {{ }}'
            if v < 15
            else f"{prefix}_vm: is wc_vmlo=15 {{ }}"
        )
    for v in range(8):
        out.append(
            f'{prefix}_exp: "expcnt({v}) " is wc_exp={v} {{ }}'
            if v < 7
            else f"{prefix}_exp: is wc_exp=7 {{ }}"
        )
    for v in range(16):
        out.append(
            f'{prefix}_lgkm: "lgkmcnt({v}) " is wc_lgkm4={v} {{ }}'
            if v < 15
            else f"{prefix}_lgkm: is wc_lgkm4=15 {{ }}"
        )
    out.append(
        'p3s_waitcnt: "vmcnt(15) expcnt(7) lgkmcnt(15)"'
        " is wc_vmlo=15 & wc_exp=7 & wc_lgkm4=15 { }"
    )
    out.append(
        f"p3s_waitcnt: {prefix}_vm^{prefix}_exp^{prefix}_lgkm"
        f" is {prefix}_vm & {prefix}_exp & {prefix}_lgkm {{ }}"
    )
    return out


REUSE = [
    "p3s_waitcnt: waitcnt_vm^waitcnt_exp^waitcnt_lgkm"
    " is waitcnt_vm & waitcnt_exp & waitcnt_lgkm { }"
]

BLOCKS = {
    "amdgpu_operands_gfx7.sinc": small("p3s_wc"),
    "amdgpu_operands_gfx8.sinc": small("p3s_wc"),
    "amdgpu_operands_gfx9.sinc": [
        'p3s_waitcnt: "vmcnt(63) expcnt(7) lgkmcnt(15)"'
        " is wc_vmhi=3 & wc_vmlo=15 & wc_exp=7 & wc_lgkm4=15 { }"
    ]
    + REUSE,
    "amdgpu_operands_gfx10.sinc": [
        'p3s_waitcnt: "vmcnt(63) expcnt(7) lgkmcnt(63)"'
        " is wc_vmhi=3 & wc_vmlo=15 & wc_exp=7 & wc_lgkm6=63 { }"
    ]
    + REUSE,
    "amdgpu_operands_gfx11.sinc": [
        'p3s_waitcnt: "vmcnt(63) expcnt(7) lgkmcnt(63)"'
        " is wc11_vm=63 & wc11_exp=7 & wc11_lgkm=63 { }"
    ]
    + REUSE,
}


def apply_base(path):
    s = open(path).read()
    if BEGIN in s:
        return False
    m = re.search(r"define token instr32\(32\)(.*?)\n;", s, re.S)
    if not m:
        raise SystemExit(f"{path}: token instr32 not found")
    open(path, "w").write(s[: m.end(1)] + TOKENS + s[m.end(1) :])
    return True


def apply_operands(path, lines):
    s = open(path).read()
    if BEGIN in s:
        return False
    open(path, "w").write(
        s.rstrip("\n") + "\n" + WC_HDR + "\n".join(lines) + "\n" + END + "\n"
    )
    return True


if __name__ == "__main__":
    lang = (
        sys.argv[1]
        if len(sys.argv) > 1
        else os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "data", "languages"
        )
    )
    n = apply_base(os.path.join(lang, "amdgpu_base.sinc"))
    print(("applied" if n else "already present"), "amdgpu_base.sinc")
    for f, lines in BLOCKS.items():
        n = apply_operands(os.path.join(lang, f), lines)
        print(("applied" if n else "already present"), f, len(lines), "constructors")
