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

## What this does not cover

This measurement is bounded by its corpus. The 898,084 instructions below are
**312 distinct mnemonics** and 848 (variant, mnemonic) pairs; the grammar
defines 1,652 mnemonics and 6,539 pairs across the six measurable variants, so
roughly seven eighths of what it claims to decode is not exercised here at
all, and nothing here says anything about how it behaves on an encoding the
vendor disassembler refuses. [docs/GRAMMAR_SWEEP.md](GRAMMAR_SWEEP.md) is the
measurement that does: it drives 12,176,546 words straight into the encoding
space and reports 92.35% agreement on the words llvm decodes and 91.69% on the
words llvm refuses. The two figures are not in conflict — they have different
denominators — and both belong next to each other.

## Corpus

The measured corpus was 126 AMD GPU code-object files from `test/hip/` and
`test/code_objects/`, spanning 37 hardware targets. The harness
(`tools/measure/corpus.py`) deduplicates by file name *and* content hash, so
a binary stored under two names was counted twice: the 126 files held 98
distinct binaries. The figures in this document were measured on that set
and have not been re-run on the corpus as it now stands. Six of the 126 are GFX7 and
have no oracle (below), leaving **120 files and 898,084 instructions**
measurable. The set is dominated by rocBLAS/Tensile GEMM kernels rather than
toy kernels.

The eleven files in `test/tensile_metadata/` are Tensile library metadata
(MessagePack), not code objects. They were previously stored under
`test/code_objects/` with a `.co` suffix; the harness only counts AMDGPU ELF
files, so they were never part of any figure here.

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

| | before | pass 1 | pass 2 | pass 3 |
|---|---:|---:|---:|---:|
| **overall** | **17.96%** | **76.93%** | **98.74%** | **100.00%** |

**898,084 of 898,084 instructions render exactly as llvm-objdump does**, across
all 11 families and all 6 measurable variants, with zero distinct mismatch
shapes. The pass-3 column was measured on the merged tree in a separate Ghidra
install, not assembled from the two halves' self-reported figures.

Two caveats that the 100% does not cover, and that no future number will:
`gfx700` is **not in it** -- LLVM ships no pre-GCN3 disassembler, so its 6 code
objects are unmeasured rather than passing -- and `gfx803`'s share of the corpus
is 125 instructions, too few to carry weight on its own.

Pass 2 ran as two independent efforts against the same corpus and harness --
one on the memory families, one on the vector families -- and each measured
~88% on its own because the other's families were its entire remaining gap.
The figure above is the merged tree, measured after both landed. Where a
column below reads "pass 2 (memory)" or "pass 2 (vector)" it is that half in
isolation. The pass-3 column describes the shipped grammar.

| SLEIGH variant | n | before | pass 1 | pass 2 | pass 3 |
|---|---:|---:|---:|---:|---:|
| gfx900 | 323,932 | 14.4% | 73.7% | 99.4% | **100.0%** |
| gfx1030 | 252,537 | 19.8% | 80.0% | 98.0% | **100.0%** |
| gfx1100 | 167,654 | 24.4% | 83.8% | 99.2% | **100.0%** |
| gfx90a | 81,852 | 17.2% | 81.4% | 99.6% | **100.0%** |
| gfx942 | 71,984 | 13.7% | 59.7% | 96.4% | **100.0%** |
| gfx803 | 125 | 20.0% | 60.8% | 72.0% | **100.0%** |

| instruction family | n | before | pass 1 | pass 2 | pass 3 |
|---|---:|---:|---:|---:|---:|
| VALU (VOP1/2/3) | 456,155 | 10.9% | 82.3% | 100.0% | **100.0%** |
| SOPP / control | 156,245 | 39.7% | 96.2% | 96.2% | **100.0%** |
| SALU (SOP1/2/K) | 139,425 | 32.8% | 98.2% | 98.2% | **100.0%** |
| **DS / LDS** | 72,610 | 0.0% | 5.0% | **100.0%** | **100.0%** |
| **FLAT / GLOBAL / SCRATCH** | 21,796 | 0.0% | 34.0% | **99.9%** | **100.0%** |
| VOPC | 17,339 | 0.1% | 12.8% | 100.0% | **100.0%** |
| SOPC | 12,329 | 19.4% | 99.5% | 99.5% | **100.0%** |
| **MUBUF / MTBUF** | 11,175 | 3.4% | 3.4% | **83.6%** | **100.0%** |
| MFMA | 4,180 | 0.0% | 0.0% | 83.0% | **100.0%** |
| **SMEM** | 3,946 | 0.0% | 20.5% | **100.0%** | **100.0%** |
| VOPD | 2,884 | 45.2% | 47.1% | 93.0% | **100.0%** |

The pass-3 column is the shipped grammar, measured over 898,084 instructions
from 126 code objects after both halves of pass 2 landed. It was produced by
re-running the harness against a separate Ghidra install rather than by
combining the two halves' self-reported figures.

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

Measured, with corpus counts. The first three rows are from the pass-1 run
over 897,636 instructions; the last is from the memory pass, over 898,084.

| remaining defect | instructions | why |
|---|---:|---|
| `op_sel` / `op_sel_hi` / source-negation modifiers not rendered | ~30,000 | VOP3P and VOP3 modifier bits are decoded but not displayed. |
| CDNA-only instructions absent (`v_mfma_*`, `v_accvgpr_*`, `v_fmac_f32`, `v_pk_*`) | ~25,000 | gfx90a and gfx942 share the GFX9 grammar file. 23 VOP3 opcodes differ between gfx900, gfx90a and gfx942; one shared file cannot be right for all three. CDNA AGPRs (`a0`-`a255`) are not modelled at all, so `v_accvgpr_read_b32 v8, a0` prints `v0` for the accumulator. |
| SDWA / DPP operand modifiers | ~1,000 | not modelled; the base instruction decodes, the modifier is dropped. |
| CDNA 3 cache-bit spelling in memory instructions | 1,847 | gfx803, gfx900, gfx90a and gfx942 share one memory grammar file, and the same bits are spelled differently on each: GLC/SLC on gfx900, GLC/SLC/SCC on gfx90a, SC0/NT/SC1 on gfx942. The file spells them the GFX9 way, so `buffer_store_dwordx2 ... sc0 sc1` on gfx942 renders `... glc`. These 1,847 instructions are the only memory-family defect left in the corpus. |

## Second pass: the memory families

The four memory families were re-derived. Their share of the
corpus is 109,527 instructions — 12% of it, and the largest block the first
pass left behind.

| family | n | before | after |
|---|---:|---:|---:|
| DS / LDS | 72,610 | 5.0% | **100.0%** |
| FLAT / GLOBAL / SCRATCH | 21,796 | 34.0% | **99.9%** |
| MUBUF / MTBUF | 11,175 | 3.4% | **83.6%** |
| SMEM | 3,946 | 20.5% | **100.0%** |

Every remaining defect in all four families is one thing: 1,847 gfx942
instructions whose cache bits llvm spells `sc0`/`sc1` and the shared GFX9
grammar spells `glc` (see the table above). There is no second cause.

### How the encodings were established

`tools/derive_memory_tables.py` reads them out of llvm-18 exhaustively: for each encoding class and subtarget it
synthesises one instruction per opcode value, with distinctive operand fields,
and asks `llvm-mc -disassemble` what it is. Two traps had to be handled for
the answers to mean anything:

* llvm rejects an encoding whose *unused* operand fields are non-zero, so one
  probe word cannot reach every opcode; each sweep is repeated with fewer
  fields populated.
* when an 8-byte decode fails, `llvm-mc` retries at the second dword and
  prints whatever that decodes to. Batched, every *rejected* DS encoding came
  back as `v_mul_f16_e32` — the retry decode of the probe word. Each
  candidate is now run alone and counts only if llvm raised no warning.

`tools/gen_memory.py` turns the resulting tables into the four `.sinc` files;
`tools/memtables/*.json` is the oracle's answer, checked in, so the grammar can
be regenerated and re-checked without re-running the sweeps.

### What was wrong

1. **The DS opcode field is in three different places and the grammar knew of
   one.** GFX8/GFX9 put it at word0[24:17] with GDS at [16]; GFX7, GFX10 and
   GFX11 put it at word0[25:18] with GDS at [17]. GFX7 had the GFX9 layout,
   so the entire LDS family decoded as the wrong instruction there.
2. **`offset:` rendered in hex** (`offset:0x240` for `offset:576`), on roughly
   40,000 instructions. The previous pass recorded this as unfixable. It is
   two separate facts: Ghidra genuinely does not honour SLEIGH's `dec` token
   attribute — a field declared `dec` still prints hex, confirmed by probe —
   but `attach names` does work, and only fails when the constructor is parsed
   *before* the `attach` statement. The sub-tables in `amdgpu_base.sinc` are
   parsed before `amdgpu_names.sinc`; the identical sub-tables in the memory
   files, which are included after it, print decimal.
3. **`offset0:`/`offset1:` were printed even when zero**, and the second
   source of `ds_write2_b32` was read from word1[31:24] (VDST) instead of
   word1[23:16] (DATA1), so it named the wrong register.
4. **Multi-dword operands rendered as one register** throughout: `ds_read_b128
   v[0:3]` printed `v0`, `s_load_dwordx16 s[12:27]` printed `s12`.
5. **GFX9 `flat_*` did not decode at all.**  On GFX9 a FLAT (segment 0)
   instruction requires SADDR==0, not the "no scalar base" marker the other
   segments use; a sweep over the marker alone finds no flat_* instructions
   there, and the grammar had none.
6. **A FLAT/GLOBAL atomic with GLC=1 returns the old value** and gains a
   leading destination operand. Only the non-returning form was modelled.
7. **The FLAT offset is not one field.** GFX7 has none at all (llvm rejects
   `offset:` on gfx700); GFX9 and GFX11 use 13 bits; GFX10 uses 12, with
   word0[12] carrying DLC. Within GFX10 and GFX11 it is *unsigned* for FLAT
   and *signed* for GLOBAL and SCRATCH. All four widths were measured.
8. **MUBUF was not modelled at all** (11,175 instructions at 3.4%): the
   OFFEN/IDXEN address forms, the SRSRC register quad, and SOFFSET — which is
   a full 8-bit scalar source, so the `0` that every buffer instruction in the
   corpus carries is the inline constant, encoding 128.
9. **SMEM printed the destination as one register** and did not model the
   third operand, which differs by generation: GFX9 selects between an
   immediate and an SGPR with word0[17], while GFX10/GFX11 select with
   word1[31:25] and print `null` when that says null and the offset is zero.

### The `.sla` size limit

Ghidra's `.sla` decoder reads the file through a buffer capped at **16 MiB of
uncompressed stream**. Past it the language fails to load with a decode error
whose text varies with where the stream ran out (`Attribute line is not
present`, `Expecting element close`, ...). Nothing warns you: `sleigh -l -e`
exits 0, and the file on disk is ~1.2 MiB because it is deflate-compressed.
This is what defeated the previous pass's attempt at the LDS offset.

Two SLEIGH constructs are wildly expensive, and both were hit here:

* naming two large `attach names` fields in **one** constructor, which makes
  the compiler enumerate their cross product. `offset0:N offset1:M` written as
  one constructor over two 256-entry lists cost **2.7 MiB**; the SMEM third
  operand written as three constructors over a 128-entry list cost **17 MiB**.
  Splitting each into separate sub-tables that are then concatenated costs
  almost nothing and renders identically.
* referencing a decimal `attach names` list at all — the 65,536-entry list
  behind the DS `offset:` operand is not free. That one is unavoidable, since
  `dec` does not work.

`tools/check_sla_size.py` reports the uncompressed size of every built `.sla`
against the limit and exits non-zero if one would fail to load. A clean
`sleigh -l -e` is not evidence that a grammar loads; run this too.

## Deliberately left undecoded

Nine constructors were **removed** rather than relabelled, because the opcode
they claimed belongs to a different instruction on that target and no
instruction of that name exists there: `s_ctz_i32_b32` and `v_clz_i32_u32` on
GFX9/GFX10 (GFX11 names), `s_and_not1_saveexec_b32` on GFX10, and
`v_cmp_ne_f32` / `v_cmpx_ne_f32` on all three (that opcode is `v_cmp_lg_f32`).
Renaming them would have kept the old p-code under a new name, which is the
confident-but-wrong outcome this audit exists to remove; an honest gap is
better. They are listed here so the gap is visible.

The memory pass added to that list. `ds_swizzle_b32` is left undecoded on
every target because its offset field renders as a swizzle pattern
(`offset:swizzle(BITMASK_PERM,"11p0i")`), not as a number. `s_atc_probe` and
`s_atc_probe_buffer` are left undecoded because their first operand is the raw
SDATA field printed as a bare decimal, which is not a register. GFX11's
`buffer_*` family beyond the two operand-less cache-invalidate opcodes is left
undecoded because GFX11 moves OFFEN and IDXEN out of word0[13:12] — those bits
are SLC and DLC there — and the replacement addressing form was not established
from the oracle; decoding it into the GFX10 shape would have printed a
confident wrong answer. GFX9's `lds` FLAT form and the CDNA accumulator (`acc`)
bit are decoded as constraints but not rendered, because both change the
operand list in ways that were not established.

`tools/check_opcodes.py` re-runs the opcode cross-check and will report any
constructor that drifts from what llvm-objdump says its encoding means.
`tools/check_sla_size.py` reports whether the built `.sla` files are small
enough for Ghidra to load at all.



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
  is therefore no accuracy figure for GFX7, and it must be read as unmeasured
  rather than as measured-and-passing.

  LLVM does ship a gfx700 *assembler*, and the memory pass used it: the GFX8
  renderings were assembled for gfx700 and the encodings read back, which is
  the same LLVM tables approached from the other side. That established three
  field positions the previous grammar had wrong — the DS opcode and GDS bit
  sit where GFX10 puts them, not where GFX9 does; FLAT has no offset field;
  MUBUF SLC is word1[22]. 231 of the 232 GFX7 memory renderings now round-trip
  through the assembler (the exception is `ds_swizzle_b32`, deliberately
  undecoded). A round-trip is weaker evidence than a decode comparison over
  real binaries, and no GFX7 accuracy figure follows from it. The GFX7 VALU and
  SALU operand tables remain inherited from GFX8 and unverified.
* **The gfx803 variant** shares GFX9's opcode tables. GFX8 and GFX9 differ in
  several VOP2 opcodes and in the SOP1 special-register map; the corpus holds
  only a handful of GFX8 instructions, too few to measure the variant
  meaningfully.
* **P-code semantics.** This measurement compares rendered text. It says
  nothing about whether the p-code a constructor emits models the instruction
  correctly, which is what the decompiler consumes.


## Third pass: the scalar families

The three scalar families were re-derived after pass 2. They are
307,999 instructions — 34% of the corpus, and by a wide margin the largest
block pass 2 left behind.

| family | n | before this pass | after |
|---|---:|---:|---:|
| SOPP / control | 156,245 | 96.18% | **100.00%** |
| SALU (SOP1/2/K) | 139,425 | 98.25% | **100.00%** |
| SOPC | 12,329 | 99.53% | **100.00%** |

Zero defects remain in these three families over the whole measurable corpus.
Nothing outside them moved: VALU, DS/LDS, FLAT, VOPC, MUBUF, MFMA, SMEM and
VOPD have exactly the same counts before and after, and the 737 wrong-mnemonic
and 1,849 wrong-operand instructions that remain module-wide are all in the
vector and memory families.

Module-wide, over 898,084 instructions from the 120 measurable code objects,
with the vector and memory halves held at their pass-2 state:

| | before this pass | after |
|---|---:|---:|
| **overall exact** | **98.74%** | **99.69%** |

(99.69% is the scalar half alone. The vector and memory half of pass 3 closed
the remaining 2,811 defects; merged, the module is at **100.00%** -- see
[Result](#result).)

| | before this pass | after |
|---|---:|---:|
| failed to decode at all | 3,175 | **0** |
| decoded to a different length | 1,515 | 225 |
| wrong operands | 5,851 | 1,849 |
| wrong mnemonic | 737 | 737 |

Every one of the 3,175 instructions that decoded to nothing, and 1,290 of the
1,515 that disagreed on length, were in the scalar families. The 225 remaining
length disagreements and all the remaining operand and mnemonic defects belong
to the vector and memory families.

### What was wrong

Ordered by instructions affected.

1. **`s_waitcnt_vscnt` dropped its destination operand** — 3,741
   instructions, every one of them in GFX10 and GFX11 code. llvm renders
   `s_waitcnt_vscnt null, 0x0`; the grammar rendered `s_waitcnt_vscnt 0x0`.
   The SOPK destination field was matched but never displayed. It also has to
   be displayed *as llvm names it*: the attach list calls the null register
   `SGPR_NULL`, llvm calls it `null`, and its index is 125 on GFX9/GFX10 but
   124 on GFX11 — the two swapped.
2. **`s_waitcnt_depctr` had no GFX10 constructor** — 1,964 instructions, all
   the same encoding, all lost. The opcode is 0x23 on GFX10 and 0x08 on
   GFX11, and only the GFX11 one existed. SLEIGH does not backtrack, so each
   of those addresses decoded to nothing.
3. **The 32-bit literal was written out by hand, seven times** — 1,290
   instructions with the wrong length. A SALU source field of 0xFF means "the
   operand is the next dword", which makes the instruction eight bytes.
   Literal forms existed for seven SOP2 opcodes and for nothing else, so
   `s_mov_b32 s0, 0x7fffff` decoded as four bytes, rendered its source as
   register index 255, and left the sweep four bytes out of step with the
   instruction stream from there on. It is now a property of the operand
   sub-table, so it holds for every opcode of every scalar class at once.
   llvm's spelling of the literal is also not simply hex: a literal whose
   value equals an inline constant is printed as that constant
   (`s_mov_b32 s0, -1`, `s0, 1.0`, `s0, 64`), which was established by probing
   llvm-objdump one value at a time.
4. **Missing SOP2/SOP1/SOPC opcodes** — 1,207 instructions decoded to
   nothing: `s_andn2_b64` (647), `s_cselect_b64` (397), `s_xor_b64` (66),
   `s_cmp_eq_u64` (57), `s_bitcmp0_b32` (36), `s_mul_hi_i32` (3),
   `s_cmp_lg_u64` (1). The hand-written files covered roughly half of each
   encoding class.
5. **`s_sendmsg` printed its message as a bare hex immediate** — 245
   instructions. llvm renders it symbolically (`sendmsg(MSG_DEALLOC_VGPRS)`),
   and its spelling is a function of the whole 16-bit field, different on
   GFX11 from GFX9/GFX10.
6. **`s_waitcnt` used the GFX9 counter widths on GFX8** — 10 instructions.
   vmcnt is four bits before GFX9 and six from GFX9, so `s_waitcnt lgkmcnt(0)`
   on gfx803 rendered `s_waitcnt vmcnt(15) lgkmcnt(0)`: the grammar read the
   two reserved high bits as part of the counter. gfx803 and gfx900 share one
   control file, so the fix is a `p3s_waitcnt` sub-table defined once per
   *operands* file, which is per-variant.
7. **SOPK's 16-bit immediate was rendered signed** — 6 instructions.
   llvm prints it unsigned: `s_mulk_i32 s0, 0xffa0`, not `-0x60`.
8. **`s_inst_prefetch` had no constructor** — 4 instructions.

### How the encodings were established

`tools/gen_salu.py` generates all seven files from `tools/salu_tables.json`,
which is the oracle's own answer for every opcode of every scalar encoding
class on gfx900, gfx1030 and gfx1100. The table is produced by
`tools/probe_opcodes.py`: one probe word per 32-byte slot inside a synthetic
code object carrying a real corpus object's ELF header, with an answer
accepted only when llvm-objdump reports a decode *at that address* whose first
dword is the probe word. Probing with an odd register number silently makes
every 64-bit form look invalid, so the probes use `s2`/`s[2:3]`,
`s4`/`s[4:5]`, `s6`/`s[6:7]`; the operand shape of each opcode is then read
back out of the oracle's own rendering rather than assumed.

The same method established the operand renderings: the inline-constant
spelling of a 32-bit literal, the `hwreg(id, offset, size)` collapse to
`hwreg(id)` when the field covers the whole register, the seven
`s_waitcnt_depctr` fields and their omit-at-maximum rule, the four-bit
`gpr_idx()` mask, and the per-generation `sendmsg()` name tables — each swept
value by value and checked in as `tools/salu_hwreg.json` and
`tools/salu_sendmsg.json`.

gfx803, gfx90a and gfx942 were probed as well, to check that sharing one file
between them and gfx900 is sound. Their SALU opcode maps are identical to
gfx900's except that gfx803 lacks 16 of them, so the shared file is a superset
there rather than a conflict. Two renderings do differ and the shared file
cannot be right for both: five `hwreg` names and twelve `sendmsg` encodings.
Neither appears in the corpus.

**gfx700 is derived, not measured.** LLVM has no pre-GCN3 disassembler, so its
opcode numbers were read off the LLVM 18 *assembler* instead
(`llvm-mc -arch=amdgcn -mcpu=gfx700 -show-encoding`), one mnemonic at a time,
with a mnemonic the assembler rejects treated as absent from the target. That
found that GFX7 uses the GFX10 SOP1/SOP2 numbering, not the GFX9 numbering the
file claimed, and that its vmcnt is four bits (the assembler rejects
`s_waitcnt vmcnt(63)` for gfx700 with "too large value for vmcnt"). As a
check, every scalar instruction the grammar decodes in the six gfx700 corpus
objects was assembled back with llvm-mc and the encodings compared: all of
them round-trip. That is weaker evidence than a decode comparison over real
binaries, and no gfx700 accuracy figure follows from it.

### Deliberately left undecoded

One bounded sub-range, and nothing else:

* `s_sendmsg` / `s_sendmsghalt` / `s_sendmsg_rtn_*` outside the swept range of
  the message field (simm16[15:10] non-zero on GFX9/GFX10, simm16[15:8]
  non-zero on GFX11). llvm's spelling depends on the whole 16-bit field and
  does not decompose into independent pieces, so the grammar enumerates the
  range that was swept and leaves the rest undecoded rather than rendering it
  from a rule that has not been checked.

Everything else in all five scalar encoding classes now has a constructor on
every generation on which the oracle says the opcode exists.

### Effect on the `.sla` size

The scalar rewrite also took the module well clear of Ghidra's 16 MiB
uncompressed-stream limit, which four of the seven variants had been within
6% of:

| variant | before | after |
|---|---:|---:|
| gfx1030 | 15,814,405 (94%) | 6,487,877 (39%) |
| gfx1100 | 15,800,354 (94%) | 6,439,146 (38%) |
| gfx90a | 15,756,894 (94%) | 6,590,442 (39%) |
| gfx900 | 15,649,993 (93%) | 6,483,541 (39%) |
| gfx942 | 15,756,894 (94%) | 6,590,442 (39%) |
| gfx803 | 15,649,625 (93%) | 6,479,471 (39%) |
| gfx700 | 13,498,542 (80%) | 4,336,045 (26%) |

The old files spent that budget on inequality constraints (`sop_ssrc0!=0xFF`)
written directly into *instruction* constructors, where SLEIGH expands each
one into a pattern alternative per excluded value and then crosses it with
every other operand. The same constraint inside an operand sub-table is paid
for once.
