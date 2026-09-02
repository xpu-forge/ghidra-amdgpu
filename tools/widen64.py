#!/usr/bin/env python3
"""Point 64-bit instructions at the 64-bit operand sub-tables.

Every operand used to render as a single 32-bit register, so
`v_fma_f64 v[2:3], v[2:3], v[4:5], v[2:3]` disassembled as
`V_FMA_F64 v2, v2, v4, v2` -- the operand width, and therefore which
registers the instruction actually touches, was invisible.  Measured against
llvm-objdump this affected roughly one instruction in eight across the corpus,
and it is the difference between reading a 64-bit address computation
correctly and reading half of it.

The width of each operand is a property of the opcode, so the table below is
per-mnemonic.  It was cross-checked against the operand shapes llvm-objdump
prints for the same opcodes in the test corpus (tools/../: see the widths
report produced by the comparison harness).

Roles: d = vector/scalar destination, D = scalar carry-out destination,
       0,1,2 = source operands.
"""
import os
import re
import sys

LANG = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "languages")
)

W = {}
# --- double-precision: destination and all float sources are 64-bit --------
for m in (
    "V_ADD_F64",
    "V_MUL_F64",
    "V_MIN_F64",
    "V_MAX_F64",
    "V_FMA_F64",
    "V_FMAC_F64",
    "V_DIV_FMAS_F64",
    "V_DIV_FIXUP_F64",
    "V_TRUNC_F64",
    "V_FLOOR_F64",
    "V_CEIL_F64",
    "V_RNDNE_F64",
    "V_FRACT_F64",
    "V_RCP_F64",
    "V_RSQ_F64",
    "V_SQRT_F64",
    "V_FREXP_MANT_F64",
    "V_MOV_B64",
    "V_PK_FMA_F64",
    "V_PK_MUL_F64",
    "V_PK_ADD_F64",
):
    W[m] = "d012"
W["V_LDEXP_F64"] = "d0"  # src1 is a 32-bit exponent
W["V_FREXP_EXP_I32_F64"] = "0"  # 32-bit dst, 64-bit src
W["V_CVT_F64_F32"] = "d"
W["V_CVT_F64_I32"] = "d"
W["V_CVT_F64_U32"] = "d"
W["V_CVT_F32_F64"] = "0"
W["V_CVT_I32_F64"] = "0"
W["V_CVT_U32_F64"] = "0"
# --- 64-bit integer --------------------------------------------------------
W["V_LSHLREV_B64"] = "d1"  # shift amount stays 32-bit
W["V_LSHRREV_B64"] = "d1"
W["V_ASHRREV_I64"] = "d1"
W["V_MAD_U64_U32"] = "dD2"
W["V_MAD_I64_I32"] = "dD2"
W["V_LSHL_ADD_U64"] = "d02"
# --- scalar 64-bit ---------------------------------------------------------
for m in (
    "S_MOV_B64",
    "S_NOT_B64",
    "S_BREV_B64",
    "S_WQM_B64",
    "S_QUADMASK_B64",
    "S_MOVRELS_B64",
    "S_MOVRELD_B64",
    "S_AND_B64",
    "S_OR_B64",
    "S_XOR_B64",
    "S_ANDN2_B64",
    "S_ORN2_B64",
    "S_NAND_B64",
    "S_NOR_B64",
    "S_XNOR_B64",
    "S_ANDN1_B64",
    "S_ORN1_B64",
    "S_AND_NOT1_B64",
    "S_CSELECT_B64",
    "S_AND_SAVEEXEC_B64",
    "S_OR_SAVEEXEC_B64",
    "S_XOR_SAVEEXEC_B64",
    "S_ANDN2_SAVEEXEC_B64",
    "S_ORN2_SAVEEXEC_B64",
    "S_NAND_SAVEEXEC_B64",
    "S_NOR_SAVEEXEC_B64",
    "S_XNOR_SAVEEXEC_B64",
    "S_ABS_B64",
):
    W[m] = "d01"
for m in ("S_LSHL_B64", "S_LSHR_B64", "S_ASHR_I64", "S_BFE_U64", "S_BFE_I64"):
    W[m] = "d0"  # shift / field spec stays 32-bit
for m in ("S_CMP_EQ_U64", "S_CMP_LG_U64"):
    W[m] = "01"  # SOPC: no destination
for m in (
    "S_BCNT0_I32_B64",
    "S_BCNT1_I32_B64",
    "S_FF0_I32_B64",
    "S_FF1_I32_B64",
    "S_FLBIT_I32_B64",
    "S_FLBIT_I32_I64",
):
    W[m] = "0"  # 32-bit destination, 64-bit source

# role -> (token, replacement) per encoding family, chosen by what the
# constructor already mentions.
FAM = [
    (
        "vop3w0_vdst",
        {
            "d": ("vop3w0_vdst", "vop3_vdst_64"),
            "D": ("vop3w0_sdst5", "vop3_sdst_64"),
            "0": ("vop3_src0", "vop3_src0_64"),
            "1": ("vop3_src1", "vop3_src1_64"),
            "2": ("vop3_src2", "vop3_src2_64"),
        },
    ),
    (
        "vop2_vdst",
        {
            "d": ("vop2_vdst", "vop2_vdst_64"),
            "0": ("vop_src0", "vop_src0_64"),
            "1": ("vop2_vsrc1", "vop2_vsrc1_64"),
        },
    ),
    (
        "vop1_vdst",
        {"d": ("vop1_vdst", "vop1_vdst_64"), "0": ("vop_src0", "vop_src0_64")},
    ),
    (
        "sop2_sdst",
        {
            "d": ("sop2_sdst", "sop2_sdst_64"),
            "0": ("salu_src0", "salu_src0_64"),
            "1": ("salu_src1", "salu_src1_64"),
        },
    ),
    (
        "sop1_sdst",
        {"d": ("sop1_sdst", "sop1_sdst_64"), "0": ("salu_src0", "salu_src0_64")},
    ),
    (
        "sopc_enc",
        {"0": ("salu_src0", "salu_src0_64"), "1": ("salu_src1", "salu_src1_64")},
    ),
]


def widen(path):
    L = open(path).read().split("\n")
    out, i, n = [], 0, 0
    while i < len(L):
        ln = L[i]
        m = re.match(r"^:([A-Z0-9_]+)\b", ln)
        if not m or m.group(1) not in W:
            out.append(ln)
            i += 1
            continue
        depth = ln.count("{") - ln.count("}")
        blk = [ln]
        i += 1
        while i < len(L) and depth > 0:
            depth += L[i].count("{") - L[i].count("}")
            blk.append(L[i])
            i += 1
        text = "\n".join(blk)
        for key, roles in FAM:
            if key not in text:
                continue
            for r in W[m.group(1)]:
                if r not in roles:
                    continue
                tok, rep = roles[r]
                # do not disturb the *_raw aliases or an already-widened name
                text = re.sub(rf"\b{tok}\b(?!_)", rep, text)
            break
        out.append(text)
        n += 1
    open(path, "w").write("\n".join(out))
    return n


if __name__ == "__main__":
    for f in sys.argv[1:] or sorted(os.listdir(LANG)):
        if not f.endswith(".sinc") or "operands" in f or "base" in f:
            continue
        print(f, widen(os.path.join(LANG, f)), "constructors widened")
