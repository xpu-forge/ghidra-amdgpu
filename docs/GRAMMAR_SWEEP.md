# Sweeping the encoding space

<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->

[docs/ACCURACY.md](ACCURACY.md) records that this grammar renders 898,084
corpus instructions exactly as `llvm-objdump` 18 does. That figure is real and
it still holds. It is also narrower than it sounds: those 898,084 instructions
are **312 distinct mnemonics** — 848 (variant, mnemonic) pairs — and the
grammar defines **1,652** mnemonics, 6,539 pairs, across the six measurable
variants. Seven eighths of what the grammar claims to decode had never been
tested by anything, because the corpus is compiler output and exercises what
compilers emit.

This document records what happened when the rest was tested. The harness is
in `tools/sweep/`; its README describes the method.

## What is required of the grammar

Two things, in both directions:

* **the oracle decodes the word** — Ghidra must render it character for
  character identically, after the same two normalisations
  [ACCURACY.md](ACCURACY.md#normalisation) allows (llvm's `_e32`/`_e64`
  suffix, branch-target spelling) and no others;
* **the oracle rejects the word** — Ghidra must not produce a confident
  decode. Naming an instruction for an encoding the vendor disassembler
  refuses is worse than saying nothing.

Both halves are reported separately on purpose. A grammar that decodes nothing
scores 100% on the second and a grammar that decodes everything scores 100% on
the first; only the pair says anything.

## Result

12,176,546 words, per variant, after the fixes below:

| variant | words | oracle decoded | agreed | oracle rejected | declined |
|---|---:|---:|---:|---:|---:|
| gfx803  | 2,017,504 | 1,100,753 | 91.18% | 916,633 | 93.49% |
| gfx900  | 2,029,669 | 1,191,139 | 91.30% | 838,441 | 83.35% |
| gfx90a  | 2,029,317 | 1,234,986 | 96.43% | 794,254 | 96.20% |
| gfx942  | 2,032,306 | 1,222,483 | 96.27% | 809,744 | 96.13% |
| gfx1030 | 2,031,482 | 1,076,722 | 90.38% | 952,552 | 92.36% |
| gfx1100 | 2,036,268 |   976,249 | 87.04% | 1,060,018 | 89.33% |
| **all** | **12,176,546** | **6,802,332** | **92.35%** | **5,371,642** | **91.69%** |

**92.35%**, not 100%. The corpus figure is unchanged at 100.00% over the same
898,084 instructions — the two measure different things, and the gap between
them is the point of this document.

Split by how the words were chosen:

| kind | words | oracle decoded | agreed | oracle rejected | declined |
|---|---:|---:|---:|---:|---:|
| `ctor` (one per defined constructor) | 52,028 | 38,344 | 94.86% | 13,507 | 17.09% |
| `opsweep` (every opcode of every class) | 113,767 | 12,995 | 82.36% | 100,734 | 84.58% |
| `focus` (retries on unverified constructors) | 10,751 | 701 | 2.57% | 10,050 | 6.99% |
| `rand` (uniform random 64-bit) | 12,000,000 | 6,750,292 | 92.36% | 5,247,351 | 92.18% |

The deliberate word sets score worse than the random one, which is what one
would expect: they are aimed at the boundary between what the grammar defines
and what it does not, and the random sweep mostly lands in unallocated opcode
space where declining is easy. `focus` scores worst of all by construction —
it consists only of retries on constructors that had already failed.

Where the disagreements fall:

| class | words | meaning |
|---|---:|---|
| EXACT | 6,281,759 | agreed |
| REJECT_OK | 4,925,004 | both declined |
| GAP | 447,864 | llvm decoded, the grammar declined |
| OVERCLAIM | 446,638 | llvm refused, the grammar decoded |
| OPERANDS | 72,111 | same mnemonic, different rendering |
| MNEMONIC | 592 | different instruction |
| LENGTH | 6 | different instruction length |
| NO_ORACLE_SLOT | 2,125 | a 20-byte MIMG NSA overran the sweep's slot |
| ORACLE_CRASH | 447 | llvm 18 segfaulted on the word |

The last two are excluded from both denominators. They are 0.02% of the sweep
between them, and if the NO_ORACLE_SLOT words were included they would all
count as gaps, since the grammar defines no MIMG at all.

## Coverage: which defined mnemonics are verified

"Verified" means some word in the sweep reached that mnemonic **and the oracle
agreed with the rendering**. A mnemonic the grammar prints but the oracle
never agrees with is not verified, however many words reach it.

| variant | mnemonics defined | verified | unverified |
|---|---:|---:|---:|
| gfx803  | 926 | 907 (97.95%) | 19 |
| gfx900  | 1,183 | 1,138 (96.20%) | 45 |
| gfx90a  | 1,180 | 1,171 (99.24%) | 9 |
| gfx942  | 1,226 | 1,216 (99.18%) | 10 |
| gfx1030 | 1,080 | 1,064 (98.52%) | 16 |
| gfx1100 | 944 | 942 (99.79%) | 2 |
| **all** | **6,539** | **6,438 (98.46%)** | **101** |

6,539 is (variant, mnemonic) pairs, which is the honest denominator: one
variant decoding an instruction correctly says nothing about another. The
1,652 distinct mnemonics across the six variants expand to that.

For comparison, the 898,084-instruction corpus verifies **848** of the same
6,539 pairs — 13.0%. That is the gap this sweep was built to close, and the
reason a corpus-only figure of 100% and a sweep figure of 92% are not in
conflict.

`gfx700` is excluded from every figure here. LLVM has no disassembler for it,
so nothing in this document was measured for it, and the 28 mnemonics only it
defines are neither verified nor refuted.

### The 101 that are not verified

**Nineteen on gfx803, defined but not supported by the hardware.** The gfx803
variant includes the GFX9 scalar grammar (`amdgpu_gfx9_sop.sinc`, which its
`.slaspec` header says it shares on purpose), and so it decodes sixteen SALU
instructions GFX8 does not have. llvm's *assembler* refuses them outright:
`s_lshl1_add_u32 s0, s1, s2` for `-mcpu=gfx803` is "instruction not supported
on this GPU".

    s_andn1_saveexec_b64  s_andn1_wrexec_b64  s_andn2_wrexec_b64
    s_bitreplicate_b64_b32  s_call_b64  s_endpgm_ordered_ps_done
    s_lshl1_add_u32  s_lshl2_add_u32  s_lshl3_add_u32  s_lshl4_add_u32
    s_mul_hi_i32  s_mul_hi_u32  s_orn1_saveexec_b64  s_pack_hh_b32_b16
    s_pack_lh_b32_b16  s_pack_ll_b32_b16

plus `v_movreld_b32_sdwa`, `v_movrels_b32_sdwa` and `v_movrelsd_b32_sdwa`,
which are the next case.

**Forty-two SDWA forms of instructions that cannot take SDWA**, spread across
every variant: `v_mac_f32_sdwa`, `v_fmac_f32_sdwa`, `v_swap_b32_sdwa`,
`v_pk_fmac_f16_sdwa`, the `v_dot*c_*_sdwa` family, `v_cvt_f32_bf8_sdwa`,
`v_cvt_f32_fp8_sdwa`. llvm's assembler answers "sdwa variant of this
instruction is not supported" while assembling `v_add_f32_sdwa` from the same
file, so this is not a gap in llvm's SDWA support. The grammar generates an
SDWA constructor for every VOP1/VOP2 opcode rather than for the ones that
have one.

**Thirty-seven on gfx900 that belong to a sibling subtarget.** The gfx900
variant serves gfx900, gfx902, gfx904, gfx906, gfx908, gfx909 and gfx90c with
one `.sla`, and the MFMA family, the `v_dot*` family, `v_accvgpr_read/write`
and `v_fma_mix*` exist on gfx906/gfx908 but not on gfx900. Decoded against
gfx908 as the oracle they are all real. This is a consequence of one grammar
serving seven subtargets, not a defect, but it does mean the gfx900 variant
decodes instructions a gfx900 binary cannot contain. The same applies to five
on gfx1030 (`v_mac_f32`, `v_mad_f32`, `v_madak_f32`, `v_madmk_f32`,
`v_mul_lo_i32`, all gfx1010-only).

**Three on gfx900 rendered under a different name than llvm gives them**:
`v_fma_mix_f32`, `v_fma_mixlo_f16`, `v_fma_mixhi_f16`. The grammar prints the
`neg_lo`/`neg_hi` modifier lists *and* the `-` prefixes llvm uses for the same
bits, so the operand list is doubled. Open; see below.

**Two each on gfx1030 and gfx1100**: `s_subvector_loop_begin` and
`s_subvector_loop_end`. llvm prints the raw 16-bit displacement
(`s_subvector_loop_begin s0, 0`); the grammar resolves it to an address
(`S_SUBVECTOR_LOOP_BEGIN S0,0x000027c4`). That is exactly the branch-target
convention `tools/measure/compare.py` already normalises away for `s_branch`
and `s_cbranch_*`, but those two mnemonics are not in its list. **The
normalisation was deliberately not extended to them**, so these 15,898 words
count as disagreements in every figure above. Extending it would raise the
gfx1030 and gfx1100 decoded-agreement figures by about 1.5 points each.

**`v_dual_*` (VOPD) is verified through the corpus, not through this sweep.**
The sweep never produced a valid dual-issue word, because a VOPD encoding is
only valid when both halves are; the corpus contains 2,884 VOPD instructions,
all rendering exactly.

## The 447,864 gaps

Almost all of them are whole instruction families the grammar does not define,
which is a scope decision rather than a defect: this module was built for
compute kernels and these are graphics-pipeline instructions that no compute
code object contains.

| family | words | in the grammar? |
|---|---:|---|
| MUBUF/MTBUF | 183,621 | MUBUF yes except on gfx1100; `tbuffer_*` (MTBUF) not at all |
| EXPORT (`exp`) | 125,027 | not at all |
| VALU | 79,842 | mostly `v_interp_*` (VINTRP), not at all |
| MIMG (`image_*`) | 25,785 | not at all |
| SALU | 15,278 | mostly VOP3-with-literal, below |
| SMEM | 10,250 | mostly `s_atc_probe`, `s_buffer_*` variants |
| everything else | 8,061 | |

Two are worth separating out. **gfx1100 defines two MUBUF instructions**
(`buffer_gl0_inv`, `buffer_gl1_inv`) where the other variants define sixty-odd
— the GFX11 buffer grammar is missing. And **VOP3 cannot take a 32-bit
literal**: on GFX10 and GFX11 a VOP3 source encoded as 255 is a literal in the
following dword, and the grammar has no constructor for it, so those words
decode on the oracle and not here. Before this pass the grammar rendered them
as an operand called `255` and gave the instruction the wrong length; it now
declines, which is a smaller lie but still a gap.

## The 446,638 over-claims

Encodings llvm refuses and the grammar names anyway. After the fixes below the
largest remaining groups are VALU (223,397) and DS/LDS (82,334), and they are
dominated by two shapes: modifier bits an opcode does not have (`omod` on
GFX10/GFX11 VOP3, the `gds` bit on CDNA DS instructions) and opcodes in the
gaps of an encoding class's opcode range that the grammar's tables fill in.
`vop3w0_clamp` is now pinned to zero on opcodes without a clamp bit — that
alone moved 3,700 words out of this class — but `vop3w1_omod` is not, because
on CDNA those two bits select the accumulator register file and pinning them
stopped 7,536 corpus instructions from decoding at all.

## Rendering disagreements: 72,703

Of these, **47,365 are llvm printing a diagnostic** the grammar has no way to
reproduce: `v_sub_f16_e32 v102, s69, v189/*Invalid register, operand has
'VGPR_32_Lo128' register class*/`. llvm decodes the word, names the
instruction, names the operand, and then says the operand encoding is illegal
for it. 39,748 of the 47,365 are on gfx1100, where most VOP2 and VOPC 16-bit
opcodes may only address v0..v127.

The remaining **25,338 are real**. The largest groups still open:

| words | what |
|---:|---|
| 15,898 | `s_subvector_loop_*` branch-target spelling (above) |
| 1,635 | SOPP immediates: llvm prints `s_nop 0x100`, the grammar `S_NOP 256` |
| 1,745 | CDNA `ds_*_rtn_*`: a spurious `gds`, and AGPR operands printed as VGPRs |
| 475 | `neg(8)` where the grammar prints `-8`: llvm wraps a negated inline constant in `neg(...)` rather than prefixing it |
| 443 | GFX10 MUBUF `slc` bit not decoded |
| 404 | gfx942 `hwreg(...)` names for the registers CDNA 3 added |
| 223 | a spurious `glc` on `s_memtime`, `s_memrealtime`, `s_dcache_discard` |
| 186 | `s_endpgm 256`: llvm prints the immediate, the grammar drops it |
| 186 | gfx803 `hwreg(...)`: the grammar prints GFX9 names for GFX8 numbers |

## What was fixed, and how it was established

Every encoding fact below was read out of llvm-objdump 18 with
`tools/sweep/probe.py`, usually by flipping one bit at a time and reading the
answer back, and the tables that came out of those sweeps are checked in under
`tools/memtables/`. Every change
was re-checked against the full corpus, which stayed at 100.00%.

1. **Negative FLAT/GLOBAL/SCRATCH offsets rendered as nothing at all.** The
   offset's `attach names` list is indexed by the raw field value and carries
   the sign in the name, but the field was declared `signed`, which put the
   whole upper half of the list out of reach. `flat_load_ubyte v0, v[0:1]
   offset:4096` printed as `FLAT_LOAD_UBYTE V0,v[0:1]`. Every offset from
   0x1000 up, on every variant.

2. **FLAT segment 0 prints its offset unsigned; GLOBAL and SCRATCH print the
   same field signed.** Raw 0x1FFF is `offset:8191` on a `flat_load` and
   `offset:-1` on a `global_load`. GFX8, GFX9, CDNA 2 and CDNA 3 were using
   the signed rendering for both.

3. **SCRATCH prints `off` for VADDR unless the SVE bit is set** — word1[23] on
   gfx1100, word0[13] on gfx942. The grammar printed the register whatever the
   bit said.

4. **Wide scalar operands are not `s[v : v+n-1]`.** llvm rounds the index down
   to the operand's alignment (`s_load_dwordx4` with SDATA=55 is `s[52:55]`,
   not `s[55:58]`), names the encodings above s101 (`ttmp[0:3]`, `vcc`,
   `flat_scratch`, `null`, `exec`), and refuses the indices whose operand would
   run past s105 or off the end of the ttmp block. All three were swept over
   the whole field on every generation: `tools/memtables/wide_sgpr.json`,
   `srsrc.json`, `sbaseq.json`.

5. **A trailing literal is not raw hex.** llvm prints the inline constant the
   value equals when it equals one, and for a 16-bit operand only the low half
   of the literal word — and *which* constants apply depends on how the
   instruction reads it. All 65,536 values of the low half were swept on two
   subtargets, which agreed; then every literal-carrying constructor was
   classified by feeding it 0x04120702, 0x3C00 and 0xBF800000.
   `tools/memtables/lit16.json` records the answer for all 383 of them.

6. **A 16-bit integer operand spells the inline float constants as f16 bit
   patterns.** `v_add_u16` with src0=242 is `0x3c00`; `v_add_f16` with the same
   encoding is `1.0`. Nine encodings, identical on all six variants.

7. **Source encodings 209..234, 249 and 250 are reserved** and llvm refuses
   them on every variant; the grammar printed the raw field value. So did the
   64-bit view of the high half of a register pair, and of `m0`. Neither has a
   constructor any more, so the grammar declines where llvm declines.

8. **`v_permlane16_b32` and `v_permlanex16_b32` read their fourth operand from
   the wrong field** — word0[14:8] rather than word1[26:18]. Established by
   flipping every bit of the word: llvm's rendering does not change when
   word0[14:8] does.

9. **`null` is the register's name.** llvm prints `null` for the encoding
   above s105 that reads as zero; Ghidra prints an `attach variables` entry
   under the register's own name, which was `SGPR_NULL`.

A tenth change was made and withdrawn: pinning `vop3w1_omod` to zero on
opcodes without an omod modifier, which is right on GFX10/GFX11 and wrong on
CDNA, where those bits select the accumulator register file. It stopped 7,536
`v_accvgpr_read_b32` and `v_accvgpr_write_b32` instructions in the corpus from
decoding, and was reverted rather than special-cased.

## What this does not measure

* **gfx700.** No oracle exists. Change 9 above alters what it prints
  (`SGPR_NULL` becomes `null`); every other change here leaves it alone.
* **Semantics.** This compares rendered text. The p-code the grammar emits is
  not checked by anything here, and the exports added for the wide scalar
  specials — `vcc` as a 128-bit operand, say — are placeholders for encodings
  that are architecturally invalid anyway.
* **The 64-bit-operand literal spelling.** A 32-bit literal on a 64-bit operand
  is that operand's *high* half, so `0x3FF00000` is `1.0` there. Those 86
  instructions print the literal raw, which is right for every value except
  about ten. No word in the sweep hit one.
