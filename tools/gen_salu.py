#!/usr/bin/env python3
"""Generate the scalar (SOP1/SOP2/SOPC/SOPK/SOPP) SLEIGH grammar.

Why this is generated
---------------------
The four per-generation scalar files were produced by copying the GFX11
grammar and remapping opcode numbers by hand.  That leaves two classes of
defect a hand edit does not reach systematically:

  * opcodes that exist in hardware but have no constructor.  SLEIGH does not
    backtrack: the address decodes as nothing and the linear sweep loses the
    instruction.  1207 instructions in the measurement corpus were lost this
    way (s_andn2_b64, s_cselect_b64, s_xor_b64, s_cmp_eq_u64, s_bitcmp0_b32,
    s_mul_hi_i32, s_waitcnt_depctr, s_inst_prefetch).
  * the 32-bit literal.  A SALU source field of 0xFF means "the operand is the
    next dword", which makes the instruction eight bytes.  Only seven SOP2
    opcodes had a literal form, so `s_mov_b32 s0, 0x7fffff` decoded as four
    bytes with the source rendered as register index 255 -- and everything
    after it was then decoded at the wrong offset.  1290 instructions
    disagreed on length for this reason.

Provenance
----------
`tools/salu_tables.json` holds, for every opcode of every scalar encoding
class, what llvm-objdump 18 calls that encoding and how it renders its
operands.  It comes from tools/probe_opcodes.py, which plants one probe word
per 32-byte slot in a synthetic code object carrying a real corpus object's
ELF header, and accepts an answer only when the disassembler reports a decode
AT the probe address whose first dword is the probe word.

gfx700 is the exception and is marked as such in the generated header: LLVM
ships no pre-GCN3 disassembler, so its opcode numbers were read off the LLVM 18
*assembler* (`llvm-mc -arch=amdgcn -mcpu=gfx700 -show-encoding`), one mnemonic
at a time, and a mnemonic the assembler rejects is treated as absent from the
target.  That is a derivation, not a measurement.

Operand renderings, each read off the oracle rather than assumed:

  * a 32-bit literal prints as the inline constant it equals when it equals
    one (decimal 0..64, -1..-16, the halves/units/twos/fours, and 1/(2*pi)),
    and as `0x...` otherwise.
  * SOPK's 16-bit immediate prints UNSIGNED (`s_mulk_i32 s0, 0xffa0`); the
    grammar printed the signed spelling `-0x60`.
  * the scalar destination prints `null` for the null register, whose index is
    125 on GFX9/GFX10 and 124 on GFX11 -- the two swapped.
  * s_waitcnt omits a counter already at its maximum, except when all three
    are, which it spells out in full.  vmcnt is four bits before GFX9 and six
    from GFX9; lgkmcnt is four bits before GFX10 and six from GFX10.
  * s_waitcnt_depctr prints seven fields in a fixed order under the same
    omit-at-maximum rule, and falls back to plain hex when either reserved bit
    (6 or 5) is set.
  * hwreg() collapses to `hwreg(id)` when the offset is 0 and the size is 32.
  * SOPP immediates are decimal for some opcodes and hex for others; the split
    is per opcode and is listed in SOPP_IMM below.

Run:  python3 tools/gen_salu.py
"""
from __future__ import annotations

import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
LANG = os.path.normpath(os.path.join(HERE, "..", "data", "languages"))
TABLES = json.load(open(os.path.join(HERE, "salu_tables.json")))
SENDMSG = json.load(open(os.path.join(HERE, "salu_sendmsg.json")))
HWIDS = json.load(open(os.path.join(HERE, "salu_hwreg.json")))

GENS = {
    "gfx700": dict(
        sop="amdgpu_gfx7_sop.sinc", control=None, label="gfx700 (GFX7 / Sea Islands)"
    ),
    "gfx900": dict(
        sop="amdgpu_gfx9_sop.sinc",
        control="amdgpu_gfx9_control.sinc",
        label="gfx900 (GFX9 / Vega, CDNA 1-3); shared with gfx803/gfx90a/gfx942",
    ),
    "gfx1030": dict(
        sop="amdgpu_gfx10_sop.sinc",
        control="amdgpu_gfx10_control.sinc",
        label="gfx1030 (GFX10 / RDNA 1-2)",
    ),
    "gfx1100": dict(
        sop="amdgpu_sop.sinc",
        control="amdgpu_control.sinc",
        label="gfx1100 (GFX11 / RDNA 3)",
    ),
}
PROV = {
    "gfx700": (
        "read off the LLVM 18 ASSEMBLER, one mnemonic at a time\n"
        "#   (llvm-mc -arch=amdgcn -mcpu=gfx700 -show-encoding).  LLVM ships no\n"
        "#   pre-GCN3 disassembler, so gfx700 is DERIVED, not measured: nothing\n"
        "#   below has been checked against an oracle decode."
    ),
}
PROV_DEFAULT = (
    "read off llvm-objdump 18, one encoding at a time\n"
    "#   (tools/probe_opcodes.py -> tools/salu_tables.json)."
)

NULL_IDX = {"gfx700": 125, "gfx900": 125, "gfx1030": 125, "gfx1100": 124}

# ---------------------------------------------------------------------------
# The values a 32-bit literal must hold for llvm to spell it as an inline
# constant instead of as hex.  Probed one value at a time with s_mov_b32.
INLINE = {}
for _i in range(0, 65):
    INLINE[_i] = str(_i)
for _i in range(1, 17):
    INLINE[(-_i) & 0xFFFFFFFF] = str(-_i)
INLINE.update(
    {
        0x3F000000: "0.5",
        0xBF000000: "-0.5",
        0x3F800000: "1.0",
        0xBF800000: "-1.0",
        0x40000000: "2.0",
        0xC0000000: "-2.0",
        0x40800000: "4.0",
        0xC0800000: "-4.0",
        0x3E22F983: "0.15915494",
    }
)

# ---------------------------------------------------------------------------
# Operand shapes, derived from the oracle's own rendering of each opcode with
# sdst=s2, ssrc0=s4, ssrc1=s6 (all even, so the 64-bit forms are legal).
RE_S = re.compile(r"^s(\d+)$")
RE_S64 = re.compile(r"^s\[(\d+):(\d+)\]$")
BRANCHY = re.compile(r"^s_(branch|cbranch_\w+|call_b64|subvector_loop_\w+)$")


def split_ops(text):
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def shape_of(mnem, ops):
    if not ops:
        return []
    if ops.startswith(("vmcnt(", "expcnt(", "lgkmcnt(")):
        return ["WAITCNT"]
    if ops.startswith("depctr_"):
        return ["DEPCTR"]
    if mnem == "s_delay_alu":
        # The probe planted simm16=0, which llvm renders as a bare `0`; the
        # symbolic form only appears for a non-zero field.  The rendering is
        # the existing delay_alu sub-table's, not an immediate.
        return ["DELAYALU"]
    if ops.startswith("instid0("):
        return ["DELAYALU"]
    out = []
    for p in split_ops(ops):
        m = RE_S.match(p)
        if m:
            out.append({2: "D32", 4: "A32", 6: "B32"}[int(m.group(1))])
            continue
        m = RE_S64.match(p)
        if m:
            out.append({2: "D64", 4: "A64", 6: "B64"}[int(m.group(1))])
            continue
        if p.startswith("hwreg("):
            out.append("HWREG")
            continue
        if p.startswith("sendmsg("):
            out.append("SENDMSG")
            continue
        if p.startswith("gpr_idx("):
            out.append("GPRIDX" if mnem == "s_set_gpr_idx_mode" else "GPRIDXC")
            continue
        if p == "0":
            if mnem == "s_setreg_imm32_b32":
                out.append("LIT32")
                continue
            out.append("BR" if BRANCHY.match(mnem) else "IMM16D")
            continue
        if p == "0x0":
            out.append("IMM16U")
            continue
        return None
    return out


# ---------------------------------------------------------------------------
# Semantics.  Real p-code where the operation is expressible in p-code; a named
# pcodeop otherwise.  A pcodeop still models the definition of the destination,
# which is what the decompiler needs; inventing a body for s_movrels would not.
PCODEOPS = [
    "p3s_bitrev",
    "p3s_ctz",
    "p3s_clz",
    "p3s_cls",
    "p3s_quadmask",
    "p3s_movrel",
    "p3s_bfm",
    "p3s_pack",
    "p3s_bitreplicate",
    "p3s_setvskip",
    "p3s_fork",
    "p3s_sendmsg_rtn",
    "p3s_scalar",
    "p3s_ctrl",
    "p3s_getreg",
    "p3s_setreg",
]

SEM = {
    "s_mov_b32": "$D = $A;",
    "s_mov_b64": "$D = $A;",
    "s_cmov_b32": "if (SCC == 0) goto inst_next; $D = $A;",
    "s_cmov_b64": "if (SCC == 0) goto inst_next; $D = $A;",
    "s_not_b32": "$D = ~$A; SCC = zext($D != 0);",
    "s_not_b64": "$D = ~$A; SCC = zext($D != 0);",
    "s_wqm_b32": "$D = $A; SCC = zext($D != 0);",
    "s_wqm_b64": "$D = $A; SCC = zext($D != 0);",
    "s_bcnt0_i32_b32": "$D = popcount(~$A); SCC = zext($D != 0);",
    "s_bcnt0_i32_b64": "$D = popcount(~$A); SCC = zext($D != 0);",
    "s_bcnt1_i32_b32": "$D = popcount($A); SCC = zext($D != 0);",
    "s_bcnt1_i32_b64": "$D = popcount($A); SCC = zext($D != 0);",
    "s_sext_i32_i8": "$D = sext($A:1);",
    "s_sext_i32_i16": "$D = sext($A:2);",
    "s_abs_i32": "local v:4 = $A; local r:4 = v; if (v s>= 0) goto <p>; r = -v; <p> $D = r; SCC = zext(r != 0);",
    "s_getpc_b64": "$D = inst_next;",
    "s_setpc_b64": "local t:8 = $A; goto [t];",
    "s_swappc_b64": "local t:8 = $A; $D = inst_next; call [t];",
    "s_rfe_b64": "Rfe($A);",
    "s_add_u32": "local a:4 = $A; local b:4 = $B; $D = a + b; SCC = zext(carry(a, b));",
    "s_sub_u32": "local a:4 = $A; local b:4 = $B; $D = a - b; SCC = zext(a < b);",
    "s_add_i32": "local a:4 = $A; local b:4 = $B; $D = a + b; SCC = zext(scarry(a, b));",
    "s_sub_i32": "local a:4 = $A; local b:4 = $B; $D = a - b; SCC = zext(sborrow(a, b));",
    "s_addc_u32": "local a:4 = $A; local b:4 = $B; local c:4 = zext(SCC); local t:4 = a + b + c;"
    " SCC = zext(carry(a, b) || carry(a + b, c)); $D = t;",
    "s_subb_u32": "local a:4 = $A; local b:4 = $B; local c:4 = zext(SCC); local t:4 = a - b - c;"
    " SCC = zext(a < b); $D = t;",
    "s_min_i32": "local a:4 = $A; local b:4 = $B; local c:1 = a s< b; local r:4 = b;"
    " if (!c) goto <d>; r = a; <d> $D = r; SCC = zext(c);",
    "s_min_u32": "local a:4 = $A; local b:4 = $B; local c:1 = a < b; local r:4 = b;"
    " if (!c) goto <d>; r = a; <d> $D = r; SCC = zext(c);",
    "s_max_i32": "local a:4 = $A; local b:4 = $B; local c:1 = a s> b; local r:4 = b;"
    " if (!c) goto <d>; r = a; <d> $D = r; SCC = zext(c);",
    "s_max_u32": "local a:4 = $A; local b:4 = $B; local c:1 = a > b; local r:4 = b;"
    " if (!c) goto <d>; r = a; <d> $D = r; SCC = zext(c);",
    "s_cselect_b32": "local r:4 = $B; if (SCC == 0) goto <d>; r = $A; <d> $D = r;",
    "s_cselect_b64": "local r:8 = $B; if (SCC == 0) goto <d>; r = $A; <d> $D = r;",
    "s_and_b32": "$D = $A & $B; SCC = zext($D != 0);",
    "s_and_b64": "$D = $A & $B; SCC = zext($D != 0);",
    "s_or_b32": "$D = $A | $B; SCC = zext($D != 0);",
    "s_or_b64": "$D = $A | $B; SCC = zext($D != 0);",
    "s_xor_b32": "$D = $A ^ $B; SCC = zext($D != 0);",
    "s_xor_b64": "$D = $A ^ $B; SCC = zext($D != 0);",
    "s_nand_b32": "$D = ~($A & $B); SCC = zext($D != 0);",
    "s_nand_b64": "$D = ~($A & $B); SCC = zext($D != 0);",
    "s_nor_b32": "$D = ~($A | $B); SCC = zext($D != 0);",
    "s_nor_b64": "$D = ~($A | $B); SCC = zext($D != 0);",
    "s_xnor_b32": "$D = ~($A ^ $B); SCC = zext($D != 0);",
    "s_xnor_b64": "$D = ~($A ^ $B); SCC = zext($D != 0);",
    "s_andn2_b32": "$D = $A & ~$B; SCC = zext($D != 0);",
    "s_andn2_b64": "$D = $A & ~$B; SCC = zext($D != 0);",
    "s_orn2_b32": "$D = $A | ~$B; SCC = zext($D != 0);",
    "s_orn2_b64": "$D = $A | ~$B; SCC = zext($D != 0);",
    "s_and_not1_b32": "$D = $A & ~$B; SCC = zext($D != 0);",
    "s_and_not1_b64": "$D = $A & ~$B; SCC = zext($D != 0);",
    "s_or_not1_b32": "$D = $A | ~$B; SCC = zext($D != 0);",
    "s_or_not1_b64": "$D = $A | ~$B; SCC = zext($D != 0);",
    "s_lshl_b32": "$D = $A << ($B & 0x1F); SCC = zext($D != 0);",
    "s_lshl_b64": "$D = $A << zext($B & 0x3F); SCC = zext($D != 0);",
    "s_lshr_b32": "$D = $A >> ($B & 0x1F); SCC = zext($D != 0);",
    "s_lshr_b64": "$D = $A >> zext($B & 0x3F); SCC = zext($D != 0);",
    "s_ashr_i32": "$D = $A s>> ($B & 0x1F); SCC = zext($D != 0);",
    "s_ashr_i64": "$D = $A s>> zext($B & 0x3F); SCC = zext($D != 0);",
    "s_lshl1_add_u32": "local a:4 = $A << 1; local b:4 = $B; $D = a + b; SCC = zext(carry(a, b));",
    "s_lshl2_add_u32": "local a:4 = $A << 2; local b:4 = $B; $D = a + b; SCC = zext(carry(a, b));",
    "s_lshl3_add_u32": "local a:4 = $A << 3; local b:4 = $B; $D = a + b; SCC = zext(carry(a, b));",
    "s_lshl4_add_u32": "local a:4 = $A << 4; local b:4 = $B; $D = a + b; SCC = zext(carry(a, b));",
    "s_mul_i32": "$D = $A * $B;",
    "s_mul_hi_u32": "local a:8 = zext($A); local b:8 = zext($B); local p:8 = a * b; $D = p(4);",
    "s_mul_hi_i32": "local a:8 = sext($A); local b:8 = sext($B); local p:8 = a * b; $D = p(4);",
    "s_absdiff_i32": "local a:4 = $A; local b:4 = $B; local r:4 = a - b;"
    " if (a s>= b) goto <d>; r = b - a; <d> $D = r; SCC = zext(r != 0);",
    "s_bfe_u32": "local o:4 = $B & 0x1F; local w:4 = ($B >> 16) & 0x7F;"
    " $D = ($A >> o) & ((1 << w) - 1); SCC = zext($D != 0);",
    "s_bfe_i32": "local o:4 = $B & 0x1F; local w:4 = ($B >> 16) & 0x7F;"
    " $D = ($A s>> o) & ((1 << w) - 1); SCC = zext($D != 0);",
    "s_bfe_u64": "local o:8 = zext($B & 0x3F); local w:8 = zext(($B >> 16) & 0x7F);"
    " $D = ($A >> o) & ((1 << w) - 1); SCC = zext($D != 0);",
    "s_bfe_i64": "local o:8 = zext($B & 0x3F); local w:8 = zext(($B >> 16) & 0x7F);"
    " $D = ($A s>> o) & ((1 << w) - 1); SCC = zext($D != 0);",
    "s_bitset0_b32": "$D = $D & ~(1 << ($A & 0x1F));",
    "s_bitset1_b32": "$D = $D | (1 << ($A & 0x1F));",
    "s_bitset0_b64": "$D = $D & ~(1 << zext($A & 0x3F));",
    "s_bitset1_b64": "$D = $D | (1 << zext($A & 0x3F));",
    "s_cmp_eq_i32": "SCC = zext($A == $B);",
    "s_cmp_lg_i32": "SCC = zext($A != $B);",
    "s_cmp_gt_i32": "SCC = zext($A s> $B);",
    "s_cmp_ge_i32": "SCC = zext($A s>= $B);",
    "s_cmp_lt_i32": "SCC = zext($A s< $B);",
    "s_cmp_le_i32": "SCC = zext($A s<= $B);",
    "s_cmp_eq_u32": "SCC = zext($A == $B);",
    "s_cmp_lg_u32": "SCC = zext($A != $B);",
    "s_cmp_gt_u32": "SCC = zext($A > $B);",
    "s_cmp_ge_u32": "SCC = zext($A >= $B);",
    "s_cmp_lt_u32": "SCC = zext($A < $B);",
    "s_cmp_le_u32": "SCC = zext($A <= $B);",
    "s_cmp_eq_u64": "SCC = zext($A == $B);",
    "s_cmp_lg_u64": "SCC = zext($A != $B);",
    "s_bitcmp0_b32": "SCC = zext((($A >> ($B & 0x1F)) & 1) == 0);",
    "s_bitcmp1_b32": "SCC = zext((($A >> ($B & 0x1F)) & 1) != 0);",
    "s_bitcmp0_b64": "SCC = zext((($A >> zext($B & 0x3F)) & 1) == 0);",
    "s_bitcmp1_b64": "SCC = zext((($A >> zext($B & 0x3F)) & 1) != 0);",
    "s_movk_i32": "$D = sext($K:2);",
    "s_cmovk_i32": "if (SCC == 0) goto inst_next; $D = sext($K:2);",
    "s_cmpk_eq_i32": "SCC = zext($D == sext($K:2));",
    "s_cmpk_lg_i32": "SCC = zext($D != sext($K:2));",
    "s_cmpk_gt_i32": "SCC = zext($D s> sext($K:2));",
    "s_cmpk_ge_i32": "SCC = zext($D s>= sext($K:2));",
    "s_cmpk_lt_i32": "SCC = zext($D s< sext($K:2));",
    "s_cmpk_le_i32": "SCC = zext($D s<= sext($K:2));",
    "s_cmpk_eq_u32": "SCC = zext($D == zext($K:2));",
    "s_cmpk_lg_u32": "SCC = zext($D != zext($K:2));",
    "s_cmpk_gt_u32": "SCC = zext($D > zext($K:2));",
    "s_cmpk_ge_u32": "SCC = zext($D >= zext($K:2));",
    "s_cmpk_lt_u32": "SCC = zext($D < zext($K:2));",
    "s_cmpk_le_u32": "SCC = zext($D <= zext($K:2));",
    "s_addk_i32": "local p:4 = $D; local i:4 = sext($K:2); $D = p + i; SCC = zext(carry(p, i));",
    "s_mulk_i32": "$D = $D * sext($K:2);",
    "s_version": "Nop();",
    "s_getreg_b32": "$D = p3s_getreg(0:4);",
    "s_setreg_b32": "p3s_setreg($D);",
    "s_call_b64": "$D = inst_next; call p3s_ktarget;",
    "s_subvector_loop_begin": "Nop();",
    "s_subvector_loop_end": "Nop();",
    "s_waitcnt_vscnt": "WaitCnt();",
    "s_waitcnt_vmcnt": "WaitCnt();",
    "s_waitcnt_expcnt": "WaitCnt();",
    "s_waitcnt_lgkmcnt": "WaitCnt();",
}
# The saveexec family: the destination takes the old EXEC, EXEC takes the
# combination of the old EXEC with the source.
SAVEEXEC = {
    "s_and_saveexec": "&",
    "s_or_saveexec": "|",
    "s_xor_saveexec": "^",
    "s_nand_saveexec": "nand",
    "s_nor_saveexec": "nor",
    "s_xnor_saveexec": "xnor",
    "s_andn2_saveexec": "&~",
    "s_orn2_saveexec": "|~",
    "s_andn1_saveexec": "~&",
    "s_orn1_saveexec": "~|",
    "s_and_not0_saveexec": "~&",
    "s_or_not0_saveexec": "~|",
    "s_and_not1_saveexec": "&~",
    "s_or_not1_saveexec": "|~",
}
WREXEC = ("s_andn1_wrexec", "s_andn2_wrexec", "s_and_not0_wrexec", "s_and_not1_wrexec")

CTRL = {
    "s_nop": "Nop();",
    "s_endpgm": "return [SP];",
    "s_endpgm_saved": "return [SP];",
    "s_endpgm_ordered_ps_done": "return [SP];",
    "s_barrier": "BarrierSync();",
    "s_waitcnt": "WaitCnt();",
    "s_wait_idle": "WaitCnt();",
    "s_waitcnt_depctr": "WaitCnt();",
    "s_icache_inv": "MemBar();",
    "s_sleep": "Sleep();",
    "s_setprio": "SetPrio();",
    "s_code_end": "return [SP];",
    "s_delay_alu": "DelayAlu();",
    "s_clause": "Clause();",
    "s_sendmsg": "SendMsg();",
    "s_sendmsghalt": "SendMsg();",
    "s_trap": "TrapHandler(0:2);",
}


def sem_for(mnem, shape):
    if mnem in SEM:
        return SEM[mnem]
    if mnem in CTRL:
        return CTRL[mnem]
    base = re.sub(r"_b(32|64)$", "", mnem)
    if base in SAVEEXEC:
        ex = "EXEC_LO" if mnem.endswith("_b32") else "EXEC"
        o = SAVEEXEC[base]
        rhs = {
            "&": f"{ex} & $A",
            "|": f"{ex} | $A",
            "^": f"{ex} ^ $A",
            "nand": f"~({ex} & $A)",
            "nor": f"~({ex} | $A)",
            "xnor": f"~({ex} ^ $A)",
            "&~": f"{ex} & ~$A",
            "|~": f"{ex} | ~$A",
            "~&": f"~{ex} & $A",
            "~|": f"~{ex} | $A",
        }[o]
        return f"$D = {ex}; {ex} = {rhs}; SCC = zext({ex} != 0);"
    if base in WREXEC:
        ex = "EXEC_LO" if mnem.endswith("_b32") else "EXEC"
        sz = "4" if mnem.endswith("_b32") else "8"
        return f"local t:{sz} = {ex} & ~$A; $D = t; {ex} = t; SCC = zext(t != 0);"
    pick = (
        "p3s_bitrev"
        if "brev" in mnem
        else (
            "p3s_ctz"
            if ("ctz" in mnem or "ff1" in mnem)
            else (
                "p3s_clz"
                if ("clz" in mnem or "ff0" in mnem or "flbit" in mnem)
                else (
                    "p3s_cls"
                    if "cls" in mnem
                    else (
                        "p3s_quadmask"
                        if "quadmask" in mnem
                        else (
                            "p3s_movrel"
                            if "movrel" in mnem
                            else (
                                "p3s_bfm"
                                if "bfm" in mnem
                                else (
                                    "p3s_pack"
                                    if "pack" in mnem
                                    else (
                                        "p3s_bitreplicate"
                                        if "bitreplicate" in mnem
                                        else (
                                            "p3s_setvskip"
                                            if "setvskip" in mnem
                                            else (
                                                "p3s_fork"
                                                if ("fork" in mnem or "join" in mnem)
                                                else (
                                                    "p3s_sendmsg_rtn"
                                                    if "sendmsg_rtn" in mnem
                                                    else (
                                                        "p3s_ctrl"
                                                        if mnem.startswith(
                                                            (
                                                                "s_ttrace",
                                                                "s_wakeup",
                                                                "s_sethalt",
                                                                "s_setkill",
                                                                "s_wait_event",
                                                                "s_round_mode",
                                                                "s_denorm_mode",
                                                                "s_inst_prefetch",
                                                                "s_set_inst_prefetch",
                                                                "s_incperflevel",
                                                                "s_decperflevel",
                                                                "s_rfe",
                                                            )
                                                        )
                                                        else "p3s_scalar"
                                                    )
                                                )
                                            )
                                        )
                                    )
                                )
                            )
                        )
                    )
                )
            )
        )
    )
    args = []
    if "A32" in shape or "A64" in shape:
        args.append("$A")
    if "B32" in shape or "B64" in shape:
        args.append("$B")
    call = f'{pick}({", ".join(args)})' if args else f"{pick}(0:4)"
    return f"$D = {call};" if ("D32" in shape or "D64" in shape) else f"{call};"


# ---------------------------------------------------------------------------
# SOPP immediates: which opcodes llvm prints in decimal and which in hex.
# Taken from the oracle's own rendering of each opcode ("0" vs "0x0").
SOPP_NO_PCODE = set()


def sub_lit():
    out = [
        "# ---- p3s_lit: the 32-bit literal a source field of 0xFF selects.",
        "#      llvm spells it as the inline constant it equals when it equals one,",
        "#      and as hex otherwise.  91 equalities plus one unconstrained",
        "#      fallback: a range constraint or an attach list over a 32-bit field",
        "#      is not affordable, and the fallback is strictly less specific than",
        "#      every other constructor, which is how SLEIGH picks between them.",
    ]
    for v, s in sorted(INLINE.items()):
        out.append(f'p3s_lit: "{s}" is ext_imm32u=0x{v:08x} {{ export 0x{v:08x}:4; }}')
    out.append("p3s_lit: ext_imm32u is ext_imm32u { export *[const]:4 ext_imm32u; }")
    out.append("p3s_lit64: p3s_lit is p3s_lit { export *[const]:8 p3s_lit; }")
    return out


def sub_src():
    return [
        "",
        "# ---- literal-aware SALU sources.  Carrying the literal in the operand",
        "#      sub-table rather than in a per-opcode constructor is what makes the",
        "#      LENGTH right for every opcode instead of the seven that happened to",
        "#      have had a literal form written out by hand.",
        "p3s_s0:    salu_src0    is sop_ssrc0!=0xFF & salu_src0    { export salu_src0; }",
        "p3s_s0:    p3s_lit      is sop_ssrc0=0xFF ; p3s_lit       { export p3s_lit; }",
        "p3s_s1:    salu_src1    is sop_ssrc1!=0xFF & salu_src1    { export salu_src1; }",
        "p3s_s1:    p3s_lit      is sop_ssrc1=0xFF ; p3s_lit       { export p3s_lit; }",
        "p3s_s0_64: salu_src0_64 is sop_ssrc0!=0xFF & salu_src0_64 { export salu_src0_64; }",
        "p3s_s0_64: p3s_lit64    is sop_ssrc0=0xFF ; p3s_lit64     { export p3s_lit64; }",
        "p3s_s1_64: salu_src1_64 is sop_ssrc1!=0xFF & salu_src1_64 { export salu_src1_64; }",
        "p3s_s1_64: p3s_lit64    is sop_ssrc1=0xFF ; p3s_lit64     { export p3s_lit64; }",
    ]


def sub_ksdst(gen):
    n = NULL_IDX[gen]
    return [
        "",
        "# ---- SOPK scalar destination.  The attach list behind sopk_sdst names the",
        f"#      null register SGPR_NULL; llvm calls it `null`, at index {n} here.",
        "#      The constraint is written against sop2_sdst_raw, which covers the",
        "#      same bits (16,22) and carries no attach list: a field that is both",
        "#      the display operand and the constrained one shadows itself.",
        f'p3s_ksdst: "null"    is sop2_sdst_raw={n} {{ export SGPR_NULL; }}',
        f"p3s_ksdst: sopk_sdst is sop2_sdst_raw!={n} & sopk_sdst {{ export sopk_sdst; }}",
    ]


def sub_hwreg(gen):
    ids = HWIDS[gen]
    return [
        "",
        "# ---- hwreg().  Three separate sub-tables, then concatenated: naming three",
        "#      attach lists in ONE constructor makes the compiler enumerate their",
        "#      cross product (64*32*32).",
        "attach names [ p3s_hw_id ] [ " + " ".join(f'"{n}"' for n in ids) + " ];",
        "attach names [ p3s_hw_off ] [ "
        + " ".join(f'"{i}"' for i in range(32))
        + " ];",
        "attach names [ p3s_hw_szm1 ] [ "
        + " ".join(f'"{i + 1}"' for i in range(32))
        + " ];",
        "p3s_hwid:  p3s_hw_id   is p3s_hw_id   { }",
        "p3s_hwoff: p3s_hw_off  is p3s_hw_off  { }",
        "p3s_hwsz:  p3s_hw_szm1 is p3s_hw_szm1 { }",
        'p3s_hwreg: "hwreg("^p3s_hwid^")" is p3s_hw_off=0 & p3s_hw_szm1=31 & p3s_hwid { }',
        'p3s_hwreg: "hwreg("^p3s_hwid^", "^p3s_hwoff^", "^p3s_hwsz^")"'
        " is p3s_hwid & p3s_hwoff & p3s_hwsz { }",
    ]


def sub_sendmsg(gen):
    """sendmsg(), enumerated over the sub-space the oracle was swept over.

    llvm's spelling is a function of the whole 16-bit field and is not a
    concatenation of independent pieces, so it is enumerated rather than
    decomposed.  The enumeration covers the low SENDMSG_BITS bits with the
    rest zero; an encoding outside that range is deliberately left undecoded
    rather than given a rendering that has not been checked.
    """
    tab = SENDMSG[gen]
    bits = tab["bits"]
    hi = f"p3s_msg_hi{bits}"
    return [
        "",
        f"# ---- sendmsg().  Enumerated from llvm-objdump over simm16[{bits - 1}:0] with",
        f'#      simm16[15:{bits}] = 0 ({len(tab["names"])} entries).  llvm\'s spelling depends on the',
        "#      whole 16-bit field in a way that does not decompose into independent",
        "#      pieces, so encodings outside the swept range are left undecoded",
        "#      rather than rendered from a rule that has not been checked.",
        f"attach names [ p3s_msg{bits} ] [ "
        + " ".join('"%s"' % n for n in tab["names"])
        + " ];",
        f"p3s_sendmsg: p3s_msg{bits} is {hi}=0 & p3s_msg{bits} {{ }}",
    ] + (
        [
            "# s_sendmsg_rtn_* carries the message in the 8-bit ssrc0 field instead,",
            "# so it takes the same table with no high-bit guard.  Verified against",
            "# llvm-objdump for all 256 values of ssrc0.",
            "p3s_sendmsg8: p3s_msg8 is p3s_msg8 { }",
        ]
        if bits == 8
        else []
    )


GPRIDX_NAMES = [
    "gpr_idx()",
    "gpr_idx(SRC0)",
    "gpr_idx(SRC1)",
    "gpr_idx(SRC0,SRC1)",
    "gpr_idx(SRC2)",
    "gpr_idx(SRC0,SRC2)",
    "gpr_idx(SRC1,SRC2)",
    "gpr_idx(SRC0,SRC1,SRC2)",
    "gpr_idx(DST)",
    "gpr_idx(SRC0,DST)",
    "gpr_idx(SRC1,DST)",
    "gpr_idx(SRC0,SRC1,DST)",
    "gpr_idx(SRC2,DST)",
    "gpr_idx(SRC0,SRC2,DST)",
    "gpr_idx(SRC1,SRC2,DST)",
    "gpr_idx(SRC0,SRC1,SRC2,DST)",
]


def sub_gpridx():
    """gpr_idx(): a four-bit mask, hex above it.  GFX9 only.

    The mask sits in simm16[3:0] for s_set_gpr_idx_mode and in ssrc1[3:0] for
    s_set_gpr_idx_on; above the mask llvm prints the raw field in hex.  All 16
    mask spellings and the fallback were read off the oracle.
    """
    names = " ".join(f'"{n}"' for n in GPRIDX_NAMES)
    return [
        "",
        "# ---- gpr_idx()",
        f"attach names [ p3s_gpr_mask ] [ {names} ];",
        f"attach names [ p3s_gprc_mask ] [ {names} ];",
        "p3s_gpridx:  p3s_gpr_mask  is p3s_gpr_hi=0 & p3s_gpr_mask { }",
        "p3s_gpridx:  sopp_simm16u  is p3s_gpr_hi!=0 & sopp_simm16u { }",
        "p3s_gpridxc: p3s_gprc_mask is p3s_gprc_hi=0 & p3s_gprc_mask { }",
        "p3s_gpridxc: raw_src1_8    is p3s_gprc_hi!=0 & raw_src1_8 { }",
    ]


def sub_depctr():
    F = [
        ("hold", "p3s_dep_hold", 1, "depctr_hold_cnt"),
        ("sasdst", "p3s_dep_sasdst", 1, "depctr_sa_sdst"),
        ("vavdst", "p3s_dep_vavdst", 15, "depctr_va_vdst"),
        ("vasdst", "p3s_dep_vasdst", 7, "depctr_va_sdst"),
        ("vassrc", "p3s_dep_vassrc", 1, "depctr_va_ssrc"),
        ("vavcc", "p3s_dep_vavcc", 1, "depctr_va_vcc"),
        ("vmvsrc", "p3s_dep_vmvsrc", 7, "depctr_vm_vsrc"),
    ]
    out = [
        "",
        "# ---- s_waitcnt_depctr.  Seven fields in this fixed order, each omitted when",
        "#      it is at its maximum, all seven spelled out when every one is, and",
        "#      plain hex when either reserved bit (6 or 5) is set.  Read off the",
        "#      oracle one value at a time.",
    ]
    for tab, fld, mx, name in F:
        for v in range(mx + 1):
            if v == mx:
                out.append(f"p3s_dc_{tab}: is {fld}={v} {{ }}")
            else:
                out.append(f'p3s_dc_{tab}: "{name}({v}) " is {fld}={v} {{ }}')
    allmax = " & ".join(f"{f}={m}" for _, f, m, _ in F)
    full = " ".join(f"{n}({m})" for _, _, m, n in F)
    disp = "^".join(f"p3s_dc_{t}" for t, _, _, _ in F)
    pat = " & ".join(f"p3s_dc_{t}" for t, _, _, _ in F)
    out.append(f'p3s_depctr: "{full}" is p3s_dep_rsvd=0 & {allmax} {{ }}')
    out.append(f"p3s_depctr: {disp} is p3s_dep_rsvd=0 & {pat} {{ }}")
    out.append("p3s_depctr: sopp_simm16u is p3s_dep_rsvd!=0 & sopp_simm16u { }")
    return out


# ---------------------------------------------------------------------------
ENC = {
    "SOP1": "sop1_enc=0b101111101",
    "SOP2": "sop2_enc=0b10",
    "SOPC": "sopc_enc=0b101111110",
    "SOPK": "sopk_enc=0b1011",
    "SOPP": "sopp_enc=0b101111111",
}
FLD = {
    "SOP1": "sop1_op",
    "SOP2": "sop2_op",
    "SOPC": "sopc_op",
    "SOPK": "sopk_op",
    "SOPP": "sopp_op",
}


def instr(cls, op, mnem, shape, gen):
    """One SOP1/SOP2/SOPC/SOPK constructor, or None to leave it undecoded."""
    dp = "sop1" if cls == "SOP1" else "sop2"
    fixed = [ENC[cls], f"{FLD[cls]}=0x{op:02x}"]
    var, disp, nm = [], [], {}
    tail = None
    for k in shape:
        if k == "D32":
            n = f"{dp}_sdst" if cls != "SOPK" else "p3s_ksdst"
            fixed.append(n)
            nm["$D"] = n
            disp.append(n)
        elif k == "D64":
            n = f"{dp}_sdst_64"
            fixed.append(n)
            nm["$D"] = n
            disp.append(n)
        elif k == "A32":
            var.append("p3s_s0")
            nm["$A"] = "p3s_s0"
            disp.append("p3s_s0")
        elif k == "A64":
            var.append("p3s_s0_64")
            nm["$A"] = "p3s_s0_64"
            disp.append("p3s_s0_64")
        elif k == "B32":
            var.append("p3s_s1")
            nm["$B"] = "p3s_s1"
            disp.append("p3s_s1")
        elif k == "B64":
            var.append("p3s_s1_64")
            nm["$B"] = "p3s_s1_64"
            disp.append("p3s_s1_64")
        elif k == "IMM16U":
            fixed.append("sopp_simm16u")
            nm["$K"] = "sopp_simm16u"
            disp.append("sopp_simm16u")
        elif k == "IMM16D":
            fixed.append("sopp_simm16d")
            nm["$K"] = "sopp_simm16d"
            disp.append("sopp_simm16d")
        elif k == "BR":
            fixed.append("p3s_ktarget")
            disp.append("p3s_ktarget")
        elif k == "HWREG":
            fixed.append("p3s_hwreg")
            disp.append("p3s_hwreg")
        elif k == "SENDMSG":
            # SOP1 puts the message in ssrc0[7:0]; SOPP puts it in simm16.
            if cls == "SOP1":
                if SENDMSG[gen]["bits"] != 8:
                    return None
                fixed.append("p3s_sendmsg8")
                disp.append("p3s_sendmsg8")
            else:
                fixed.append("p3s_sendmsg")
                disp.append("p3s_sendmsg")
        elif k == "GPRIDXC":
            fixed.append("p3s_gpridxc")
            disp.append("p3s_gpridxc")
        elif k == "LIT32":
            tail = "p3s_lit"
            disp.append("p3s_lit")
        else:
            return None
    if cls == "SOPK" and "D32" not in shape and "D64" not in shape:
        nm["$D"] = "sopk_sdst"
    body = sem_for(mnem, shape)
    for ph, real in nm.items():
        body = body.replace(ph, real)
    if re.search(r"\$[DABK]", body):
        return None
    pat = " & ".join(fixed)
    if var:
        pat = "(" + pat + ") ... & " + " & ".join(var)
    if tail:
        pat = pat + " ; " + tail
    d = ", ".join(disp)
    return f":{mnem.upper()}" + (f" {d}" if d else "") + f" is {pat} {{ {body} }}"


def sopp_instr(op, mnem, shape, gen):
    fixed = [ENC["SOPP"], f"sopp_op=0x{op:02x}"]
    disp = []
    for k in shape:
        if k == "IMM16D":
            fixed.append("sopp_simm16d")
            disp.append("sopp_simm16d")
        elif k == "IMM16U":
            fixed.append("sopp_simm16u")
            disp.append("sopp_simm16u")
        elif k == "BR":
            fixed.append("sopp_branch_target")
            disp.append("sopp_branch_target")
        elif k == "WAITCNT":
            fixed.append("p3s_waitcnt")
            disp.append("p3s_waitcnt")
        elif k == "DEPCTR":
            fixed.append("p3s_depctr")
            disp.append("p3s_depctr")
        elif k == "DELAYALU":
            fixed.append("delay_alu")
            disp.append("delay_alu")
        elif k == "SENDMSG":
            fixed.append("p3s_sendmsg")
            disp.append("p3s_sendmsg")
        elif k == "GPRIDX":
            fixed.append("p3s_gpridx")
            disp.append("p3s_gpridx")
        else:
            return None
    body = sem_for(mnem, shape)
    if re.search(r"\$[DABK]", body):
        return None
    if mnem == "s_branch":
        body = "goto sopp_branch_target;"
    elif mnem.startswith("s_cbranch_"):
        cond = {
            "scc0": "SCC == 0",
            "scc1": "SCC != 0",
            "vccz": "VCC_LO == 0",
            "vccnz": "VCC_LO != 0",
            "execz": "EXEC_LO == 0",
            "execnz": "EXEC_LO != 0",
        }.get(mnem[len("s_cbranch_") :])
        # The cdbg branches test debug status, which is not modelled; a
        # pcodeop condition says that rather than pretending it is SCC.
        body = (
            f"if ({cond}) goto sopp_branch_target;"
            if cond
            else "local c:1 = p3s_ctrl(0:4); if (c != 0) goto sopp_branch_target;"
        )
    if not disp and mnem not in CTRL and "return" not in body:
        pass
    d = ", ".join(disp)
    pat = " & ".join(fixed)
    if not disp:
        pat += " & sopp_simm16"
    return f":{mnem.upper()}" + (f" {d}" if d else "") + f" is {pat} {{ {body} }}"


HDR = """# ============================================================================
# AMD GPU scalar instructions -- {label}
#
# GENERATED by tools/gen_salu.py.  Do not edit by hand: edit the generator,
# which carries the provenance of every opcode number and every operand
# rendering below.
#
# Opcode numbers and operand renderings were {prov}
# ============================================================================
"""


def build_sop(gen):
    tab, out = TABLES[gen], []
    out.append(HDR.format(label=GENS[gen]["label"], prov=PROV.get(gen, PROV_DEFAULT)))
    out += [
        "# ---- pcodeops used where the operation is not expressible in p-code.",
        "#      A pcodeop still models the definition of the destination; a made-up",
        "#      body would not.",
    ]
    out += [f"define pcodeop {p};" for p in PCODEOPS]
    out.append("")
    out += sub_lit()
    out += sub_src()
    out += sub_ksdst(gen)
    out += sub_hwreg(gen)
    out += sub_sendmsg(gen)
    if gen in ("gfx700", "gfx900"):
        out += sub_gpridx()
    out += [
        "",
        "# ---- SOPK branch/call target.  llvm prints the raw signed word count;",
        "#      Ghidra resolves it, which the measurement harness treats as the same",
        "#      operand.",
        "p3s_ktarget: reloc is sopk_simm16 [ reloc = inst_start + 4 + sopk_simm16 * 4; ]"
        " { export *:4 reloc; }",
    ]
    for cls in ("SOP2", "SOP1", "SOPC", "SOPK"):
        out += ["", "# " + "-" * 70, f"# {cls}", "# " + "-" * 70]
        for opstr in sorted(tab[cls], key=int):
            op = int(opstr)
            mnem, ops = tab[cls][opstr]
            shape = shape_of(mnem, ops)
            line = instr(cls, op, mnem, shape, gen) if shape is not None else None
            if line is None:
                out.append(
                    f"# {cls} 0x{op:02x} = {mnem} {ops}".rstrip()
                    + "  -- operand rendering not derived; left undecoded"
                )
            else:
                out.append(line)
    return "\n".join(out) + "\n"


CHDR = """# ============================================================================
# AMD GPU control-flow and SOPP instructions -- {label}
#
# GENERATED by tools/gen_salu.py.  Do not edit by hand.
#
# SOPP: [31:23]=101111111, [22:16]=opcode, [15:0]=simm16.
# Branch target = PC + 4 + simm16 * 4.
#
# Opcode numbers and operand renderings were {prov}
# ============================================================================
"""


def build_ctl(gen):
    tab, out = TABLES[gen], []
    out.append(CHDR.format(label=GENS[gen]["label"], prov=PROV.get(gen, PROV_DEFAULT)))
    out += [
        "sopp_branch_target: reloc is sopp_simm16"
        " [ reloc = inst_start + 4 + sopp_simm16 * 4; ] { export *:4 reloc; }"
    ]
    if gen != "gfx900":
        out += sub_depctr()
    out += ["", "# " + "-" * 70, "# SOPP", "# " + "-" * 70]
    for opstr in sorted(tab["SOPP"], key=int):
        op = int(opstr)
        mnem, ops = tab["SOPP"][opstr]
        shape = shape_of(mnem, ops)
        line = sopp_instr(op, mnem, shape, gen) if shape is not None else None
        if line is None:
            out.append(
                f"# SOPP 0x{op:02x} = {mnem} {ops}".rstrip()
                + "  -- operand rendering not derived; left undecoded"
            )
        else:
            out.append(line)
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    for gen, g in GENS.items():
        open(os.path.join(LANG, g["sop"]), "w").write(
            build_sop(gen).rstrip("\n") + "\n"
        )
        print("wrote", g["sop"])
        if g["control"]:
            open(os.path.join(LANG, g["control"]), "w").write(
                build_ctl(gen).rstrip("\n") + "\n"
            )
            print("wrote", g["control"])
