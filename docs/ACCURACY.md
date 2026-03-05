# Measured disassembly accuracy

<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->

This document records what has actually been measured about this grammar's
output, how it was measured, and what has not been measured. It is written to
be checkable: the harness is in `tools/measure/`, the corpus is in `test/`, and
the oracle is a pinned public build of `llvm-objdump`.

## Why a new measurement

The previous validation (`docs/STRONG_VALIDATION_FINDINGS.md`) compared **base
mnemonics only**, at **addresses Ghidra's flow-following disassembler
reached**, on **gfx1100 only**, and reported 100.00% agreement. All three
qualifiers matter, and together they hide most of what a disassembler can get
wrong:

* comparing mnemonics says nothing about operands, and a wrong register is a
  wrong answer;
* restricting to reached addresses removes from the denominator every
  instruction the grammar failed to decode;
* gfx1100 is one of seven SLEIGH variants.

An operand-level measurement over all measurable variants is below.

## Corpus

126 distinct AMD GPU code objects (deduplicated by content hash) from
`test/hip/` and `test/code_objects/`, spanning 37 hardware targets. Six of
them are GFX7 and have no oracle (below), leaving **120 objects and 898,084
instructions** measurable. The set is dominated by production library code —
rocBLAS/Tensile GEMM kernels — rather than toy kernels.

| SLEIGH variant | objects | instructions |
|---|---:|---:|
| gfx900 | 23 | 323,932 |
| gfx1030 | 24 | 252,537 |
| gfx1100 | 51 | 167,654 |
| gfx90a | 8 | 81,852 |
| gfx942 | 9 | 71,984 |
| gfx803 | 5 | 125 |
| gfx700 | 6 | not measurable |

## Result

Exact-match rate against llvm-objdump, over the 118 code objects that decoded
in both runs (897,636 instructions). "Exact" means the rendered operand list
is character-for-character identical after the two normalisations described
below; anything else is a defect, including a right mnemonic with a wrong
register.

| | before | after |
|---|---:|---:|
| **overall** | **17.96%** | **76.92%** |

| SLEIGH variant | n | before | after |
|---|---:|---:|---:|
| gfx900 | 323,932 | 14.4% | 73.7% |
| gfx1030 | 252,537 | 19.8% | 80.0% |
| gfx1100 | 167,206 | 24.4% | 83.8% |
| gfx90a | 81,852 | 17.2% | 81.4% |
| gfx942 | 71,984 | 13.7% | 59.7% |
| gfx803 | 125 | 20.0% | 60.8% |

| instruction family | n | before | after |
|---|---:|---:|---:|
| VALU (VOP1/2/3) | 456,106 | 10.9% | 82.3% |
| SOPP / control | 155,905 | 39.7% | 96.2% |
| SALU (SOP1/2/K) | 139,401 | 32.8% | 98.2% |
| DS / LDS | 72,610 | 0.0% | 5.0% |
| FLAT / GLOBAL / SCRATCH | 21,785 | 0.0% | 34.0% |
| VOPC | 17,331 | 0.1% | 12.7% |
| SOPC | 12,329 | 19.4% | 99.5% |
| MUBUF / MTBUF | 11,175 | 3.4% | 3.4% |
| MFMA | 4,180 | 0.0% | 0.0% |
| SMEM | 3,930 | 0.0% | 20.3% |
| VOPD | 2,884 | 45.2% | 47.1% |

Instructions the disassembler failed to decode at all fell from 180,904
(20.2%) to 40,099 (4.5%); instructions given the wrong mnemonic fell from
49,347 to 7,038.

All seven `.slaspec` files compile under `sleigh -l -e` at exit 0 with zero
"cannot be distinguished" messages. They did not before: the tree had six
mutually indistinguishable constructor pairs, which plain `sleigh` accepts
silently while picking a winner arbitrarily.

## What was wrong

Ordered by how many instructions each defect miscoloured.

1. **VALU source operands rendered as raw field values.** The 9-bit source
   sub-tables fell through to a catch-all constructor whose display was the
   *field*, not a register, so `v_mul_i32_i24 v69, v42, v41` printed as
   `V_MUL_I32_I24 V69,0x2a,V41`. Every vector instruction in the corpus that
   read an SGPR or a VGPR through those tables named the wrong thing.
2. **95 opcodes decoded as the wrong instruction.** The GFX7/GFX9/GFX10
   grammars were produced by copying the GFX11 grammar and remapping opcode
   numbers; whole encoding classes were shifted by a constant. GFX9 read
   `s_bfe_u32` as `s_mul_hi_u32`, GFX10 read `s_mov_b64` as `s_not_b32`, and
   the GFX9/GFX10/GFX11 SOPK compare block was off by one throughout. A wrong
   mnemonic is worse than none: nothing in the listing signals it.
3. **The GFX9 DS opcode field was at the GFX10 bit position** (word0[25:18]
   instead of [24:17]), so no LDS instruction decoded at all on GFX7 or GFX9.
4. **The FLAT segment field was declared at the GFX11 position and then never
   constrained**, so FLAT, SCRATCH and GLOBAL — three different address
   spaces — all decoded as GLOBAL. An analyst tracing an out-of-bounds access
   would have been reading the wrong address space.
5. **GFX11 mnemonics on GFX9 hardware**: `ds_read_b32` as `DS_LOAD_B32`,
   `buffer_load_dwordx2` as `BUFFER_LOAD_B64`, and — the one that matters —
   the wave64 `s_and_saveexec_b64` as the wave32 `s_and_saveexec_b32`.
6. **64-bit operands rendered as a single 32-bit register**: `v_fma_f64
   v[2:3], v[2:3], v[4:5], v[2:3]` printed as `V_FMA_F64 v2, v2, v4, v2`, so
   which registers the instruction actually touched was invisible.
7. **`s_waitcnt` and `s_delay_alu` printed as raw immediates.** `s_waitcnt
   lgkmcnt(0)`, the second most common instruction in the corpus, read as
   `S_WAITCNT 0xc07f`.
8. **The implicit VCC operand was missing** from VOPC and the carry
   add/subtract forms, hiding which lane mask a divergent compare lands in.
9. **`s_mov_b32 s0, 0` did not decode at all.** The SALU source was an
   `attach variables` list whose entries 128..255 were undefined, because those
   encodings are inline constants rather than registers. SLEIGH does not
   backtrack: the constructor became unresolvable and disassembly stopped
   there, with the UNKNOWN count still reading zero. The inline-constant
   entries were partly worked around by a helper sub-table that displayed
   `op_full32` — the entire 32-bit instruction word — in place of the
   constant, so `s_and_b32 s2, s14, 7` rendered as
   `S_AND_B32 s2, s14, 0x8b02870e`.

## What is still wrong

Measured, with corpus counts, on the same 897,636 instructions:

| remaining defect | instructions | why |
|---|---:|---|
| LDS `offset:` renders in hex (`offset:0x1` for `offset:1`) | ~40,000 | SLEIGH's `dec` token attribute is not honoured in Ghidra's operand rendering, and an `attach names` display string is ignored when the field reaches the listing through a sub-table operand rather than directly. Inlining the field into each DS constructor fixes the rendering but produced a `.sla` Ghidra 12.1.3 refuses to load; that is unresolved. |
| `op_sel` / `op_sel_hi` / source-negation modifiers not rendered | ~30,000 | VOP3P and VOP3 modifier bits are decoded but not displayed. |
| CDNA-only instructions absent (`v_mfma_*`, `v_accvgpr_*`, `v_fmac_f32`, `v_pk_*`) | ~25,000 | gfx90a and gfx942 share the GFX9 grammar file. 23 VOP3 opcodes differ between gfx900, gfx90a and gfx942; one shared file cannot be right for all three. CDNA AGPRs (`a0`-`a255`) are not modelled at all, so `v_accvgpr_read_b32 v8, a0` prints `v0` for the accumulator. |
| multi-dword LDS / MUBUF destinations render as one register | ~18,000 | `ds_read_b128 v[0:3]` prints `v0`. |
| MUBUF operand form (`v1, off, s[4:7], 0 offen`) | 11,175 | not modelled. |
| SDWA / DPP operand modifiers | ~1,000 | not modelled; the base instruction decodes, the modifier is dropped. |

## Deliberately left undecoded

Nine constructors were **removed** rather than relabelled, because the opcode
they claimed belongs to a different instruction on that target and no
instruction of that name exists there: `s_ctz_i32_b32` and `v_clz_i32_u32` on
GFX9/GFX10 (GFX11 names), `s_and_not1_saveexec_b32` on GFX10, and
`v_cmp_ne_f32` / `v_cmpx_ne_f32` on all three (that opcode is `v_cmp_lg_f32`).
Renaming them would have kept the old p-code under a new name, which is the
confident-but-wrong outcome this audit exists to remove; an honest gap is
better. They are listed here so the gap is visible.

`tools/check_opcodes.py` re-runs the opcode cross-check and will report any
constructor that drifts from what llvm-objdump says its encoding means.



## Reproducing

See `tools/measure/README.md`. In outline: `llvm-objdump` 18 (AMDGCN target)
in a pinned container is the oracle; both sides linearly sweep every executable
byte; the two decodes are joined on address after recovering Ghidra's image
base and re-checked byte-for-byte; the only rendering conventions normalised
away are the `_e32`/`_e64` encoding-size suffix and branch-target spelling.

## What is not measured

* **GFX7 (the `gfx700` variant).** LLVM has no AMDGPU disassembler for
  pre-GCN3 subtargets — `--mcpu=gfx700` fails with "Disassembly not yet
  supported for subtarget" on every LLVM release tested (14 through 18). There
  is therefore no oracle for GFX7 and no accuracy figure for it. The GFX7
  operand table in `tools/gen_operands.py` is inherited from GFX8 and is
  explicitly unverified.
* **The gfx803 variant** shares GFX9's opcode tables. GFX8 and GFX9 differ in
  several VOP2 opcodes and in the SOP1 special-register map; the corpus holds
  only a handful of GFX8 instructions, too few to measure the variant
  meaningfully.
* **P-code semantics.** This measurement compares rendered text. It says
  nothing about whether the p-code a constructor emits models the instruction
  correctly, which is what the decompiler consumes.
