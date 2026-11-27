# Gap Audit — AMD GPU SLEIGH Coverage

> **Historical snapshot.** This review describes the module as it stood
> before the gfx90a variant and the measurement passes recorded in
> [ACCURACY.md](ACCURACY.md) and [GRAMMAR_SWEEP.md](GRAMMAR_SWEEP.md). Its
> counts and gaps are not current; see those documents for the present state.

Review of `ghidra-amdgpu` at the time of writing. Captures the state of the
AMD GPU SLEIGH module then and the gaps blocking "production grade" relative
to llvm-objdump / AMD ISA ground truth.

## 1. Current state (factual)

### 1.1 GFX targets covered

`data/languages/amdgpu.ldefs` declares **6 SLEIGH variants** that fan out
to the 37 GPU targets listed in `README.md`:

| Variant id              | .slaspec includes                                                       | Generation        | Target GPUs                 |
|-------------------------|-------------------------------------------------------------------------|-------------------|-----------------------------|
| `AMDGPU:LE:64:gfx700`   | base + gfx7_sop + gfx7_vop + gfx7_memory + gfx9_control                 | GFX7 (GCN 2)      | gfx700–705 (Hawaii etc.)    |
| `AMDGPU:LE:64:gfx803`   | base + gfx9_sop + gfx9_vop + gfx9_memory + gfx9_control                 | GFX8 (GCN 3/4)    | gfx801–810 (Polaris/Fiji)   |
| `AMDGPU:LE:64:gfx900`   | base + gfx9_sop + gfx9_vop + gfx9_memory + gfx9_control                 | GFX9 (Vega/CDNA1) | gfx900–90c, MI50/MI100      |
| `AMDGPU:LE:64:gfx942`   | base + gfx9_sop + gfx9_vop + gfx9_memory + gfx9_control + cdna          | CDNA 3 (MI300)    | gfx940–942                  |
| `AMDGPU:LE:64:gfx1030`  | base + gfx10_sop + gfx10_vop + gfx10_memory + gfx10_control             | RDNA 1/2          | gfx1010–1036                |
| `AMDGPU:LE:64:gfx1100`  | base + sop + vop + memory + control (the "GFX11 default" trio)          | RDNA 3            | gfx1100–1103                |

`gfx803` and `gfx900` reuse the same `.sinc` set. CDNA 2 (`gfx90a`,
MI200/MI250) is mapped onto the generic `gfx900` variant in
`amdgpu.ldefs` rather than getting its own variant.

### 1.2 Constructor count breakdown

Counted as `^:` lines per `.sinc` (each line is one SLEIGH constructor /
instruction form):

| .sinc file                        | Constructors |
|-----------------------------------|--------------|
| `amdgpu_base.sinc`                | 0 (defs only) |
| `amdgpu_sop.sinc` (GFX11)         | 119           |
| `amdgpu_vop.sinc` (GFX11)         | 189           |
| `amdgpu_memory.sinc` (GFX11)      | 48            |
| `amdgpu_control.sinc` (GFX11)     | 21            |
| `amdgpu_gfx9_sop.sinc`            | 119           |
| `amdgpu_gfx9_vop.sinc`            | 194           |
| `amdgpu_gfx9_memory.sinc`         | 40            |
| `amdgpu_gfx9_control.sinc`        | 17            |
| `amdgpu_gfx10_sop.sinc`           | 119           |
| `amdgpu_gfx10_vop.sinc`           | 183           |
| `amdgpu_gfx10_memory.sinc`        | 40            |
| `amdgpu_gfx10_control.sinc`       | 18            |
| `amdgpu_gfx7_sop.sinc`            | 117           |
| `amdgpu_gfx7_vop.sinc`            | 182           |
| `amdgpu_gfx7_memory.sinc`         | 43            |
| `amdgpu_cdna.sinc`                | 8             |

Per-variant aggregate constructor count (sum of included `.sinc` files):

| Variant   | Constructors |
|-----------|--------------|
| gfx700    | 359          |
| gfx803    | 370          |
| gfx900    | 370          |
| gfx942    | 378 (370 + 8 CDNA MFMA) |
| gfx1030   | 360          |
| gfx1100   | 377          |

### 1.3 Opcode reference table

`data/amdgpu_opcodes_gfx1100.csv` — single file, gfx1100 only.
Columns: `hex_encoding, mnemonic, category, description, operand_pattern`.
Row count: **230 mnemonics** (231 lines incl. header). No equivalent CSV
exists for gfx7/8/9/10/CDNA — the table is gfx1100-only.

### 1.4 Test corpus

- `test/code_objects/` — 115 `.co`/`.hsaco` files + one `hip_fat_binary`
  x86-64 host executable. Eleven of the `.co` files were not code objects but
  Tensile metadata (now in `test/tensile_metadata/`).
  Distribution by GFX variant (filename derived):
  - gfx1100: **26 files** (hand-written kernels + rocBLAS library kernels)
  - gfx900/906/908: 8 each
  - gfx940/942: 7 each (CDNA 3)
  - gfx1010/1030: 7–8 each
  - gfx90a (CDNA 2): 9 objects under the `gfx90` prefix
  - One object per minor target (gfx701–705, gfx801–810, gfx1011–1036,
    gfx1101–1103) — surface-coverage only
- `test/hip/` — 147 files (`.hip` source, compiled `.co`, plus 56 `.dis`
  llvm-objdump reference disassemblies). Reference disassembly exists
  only on the `test/hip/` side, **not** on `test/code_objects/`.

### 1.5 README-claimed decode coverage

`README.md` claims "37 GPU targets across all AMD GPU generations from
GFX7 to GFX11" and lists VOPD (RDNA3 dual-issue) under "Instruction
categories." Known limitations are spelled out:

- Decompiler may produce partial output on rocBLAS GEMM-style kernels
- Kernel parameters surface as register accesses, not function params
- VOPD decoded as a single 64-bit no-op (X/Y halves not separated)
- Wave32 vs wave64 not distinguished in decompiler
- HIP fat binaries (host+device) require `extract_code_object.py`
  pre-processing

No quantitative decode-coverage number ("we decode X% of llvm-objdump
output") is claimed.

### 1.6 Validation pipeline

- `scripts/validate_sleigh.sh` — runs `sleigh -a data/languages/`;
  pass/fail = "did SLEIGH compile?"
- `scripts/ci_test.sh` — builds extension and installs into Ghidra
- `.github/workflows/ci.yml`:
  - `check-format` (pre-commit)
  - `security` (Trivy, Bandit, TruffleHog)
  - `build` (SLEIGH compile, gradle, SBOM, build provenance attestation)
  - `test-decode` — **gfx1100 only**. Two passes: (a) flow-following
    disassembly via `DisassembleEntry.java` + `DumpUnknown.java`,
    (b) full-section force disassembly via `DisassembleAll.java`.
    Pass criterion is `0 UNKNOWN` instructions across all gfx1100
    `.co` files. **No llvm-objdump diff** — the bar is "Ghidra
    doesn't mark anything UNKNOWN," not "Ghidra's output matches
    llvm-objdump."
  - `test-python` — pytest on the 3 helper-script tests
- No CI job exercises gfx700/803/900/942/1030 code objects.

### 1.7 Java loader / analyzer

Present (`src/main/java/`):

- `amdgpu/AmdgpuLoader.java` — ELF loader for `EM_AMDGPU` (224)
- `amdgpu/AmdgpuAnalyzer.java` — post-load metadata analyzer
- `ghidra/app/util/bin/format/elf/extend/AMDGPU_ElfExtension.java`
- `ghidra/app/util/bin/format/elf/relocation/AMDGPU_ElfRelocationHandler.java`

Plus seven analysis scripts under `scripts/*.java` (AnalyzeGPU,
AnnotateDivergence, AnnotateShuffles, AnalyzeMemoryPatterns,
AnnotateTensorOps, InferParamTypes, DisassembleAll/Entry,
DecompileTest, DumpUnknown, PrintDisassembly).

## 2. Gaps relative to production

1. **CDNA MFMA coverage is a stub.** `amdgpu_cdna.sinc` has only 8
   constructors covering F16/BF16/I8/FP8/F64 MFMA in a handful of tile
   shapes. AMD's CDNA 3 ISA defines on the order of ~50 distinct V_MFMA
   forms (X×Y×K variants × dtype combinations) plus SMFMAC sparse-matrix
   variants, which are absent.
2. **CDNA 2 (gfx90a) has no dedicated variant.** It is mapped onto
   `gfx900` in `amdgpu.ldefs`. MI200 introduces V_MFMA_F64, packed-FP32
   atomics and `buffer_atomic_*_f32` ops that GFX9 lacks; decoding those
   on gfx900 will silently produce wrong instructions or UNKNOWN.
3. **RDNA 4 (gfx12xx, RX 9000) is not present.** No `.slaspec`, no
   variant in `.ldefs`, no `.sinc`. The new GFX12 encoding (revised
   SOPP layout, new WMMA, SMEM sub-opcodes) will fail to disassemble.
4. **MI325X / MI350 (gfx950, CDNA 4) is not present.** No variant entry;
   new FP4/FP6 MFMA variants are not modelled.
5. **VOPD (RDNA 3 dual-issue) is decoded as a 64-bit no-op.** Confirmed
   by README "Known Limitations." This is a real decode hole — modern
   RDNA 3 compiler output uses VOPD heavily; both halves are currently
   invisible to the decompiler.
6. **No llvm-objdump diff in CI.** The CI bar is "0 UNKNOWN," which a
   sufficiently-permissive SLEIGH spec passes even when mnemonics are
   wrong. A production pipeline should diff Ghidra's listing against
   `llvm-objdump --mcpu=<gfx>` for every corpus object and fail on
   mnemonic / operand drift.
7. **CI tests only gfx1100.** Five of the six declared variants
   (gfx700/803/900/942/1030) ship without any automated decode test
   even though corpus objects exist for each.
8. **Opcode reference table is gfx1100-only.** `amdgpu_opcodes_gfx1100.csv`
   has 230 rows; there is no analogous coverage table for the other
   five variants, so coverage gaps in those `.sinc` files can't be
   spotted by inspection.
9. **HW XCC / multi-die awareness missing.** MI300X uses XCC clustering
   (multiple compute dies sharing one HSA dispatch). Loader does not
   surface XCC info from the metadata `.note` segment, and analyzer
   scripts don't annotate per-XCC kernels.
10. **DPP / SDWA / VOP3P modifier coverage is shallow.** The `vop.sinc`
    files focus on base VOP1/2/3 forms; DPP8/DPP16 byte-lane permutes,
    SDWA byte-sub-dword operand modifiers, and VOP3P packed-math
    encodings are not enumerated as distinct constructors.
11. **Kernel parameter promotion not implemented.** README confirms args
    appear as `in_S0_64[offset]` register reads rather than typed
    function parameters. `InferParamTypes.java` exists but the README
    says promotion is not done.
12. **No PLAN.md / ROADMAP.md.** There is `DEVELOPMENT.md` and
    `SECURITY.md`, but no milestone roadmap declaring which gaps above
    are scheduled work versus accepted limits.
13. **Wave32 vs wave64 not modelled in P-code.** The same EXEC mask
    register is used for both wavefront widths; downstream analysis
    can't distinguish a 32-lane wave32 kernel from a 64-lane wave64
    kernel.
14. **No relocation coverage matrix.** `AMDGPU_ElfRelocationHandler.java`
    is present but there is no test that confirms every reloc type
    defined in `llvm/include/llvm/BinaryFormat/ELFRelocs/AMDGPU.def`
    is handled.

## 3. Recommended next milestones

**M2 — Validation rigor (highest priority, unlocks everything else)**

- Add `llvm-objdump` diff CI job: for each corpus `.co`, compare Ghidra
  flow-following disassembly against `llvm-objdump -d --mcpu=<gfx>`,
  normalised. Fail on mnemonic or operand drift.
- Extend `test-decode` matrix in `.github/workflows/ci.yml` from
  gfx1100-only to all six declared variants.
- Generate `amdgpu_opcodes_<variant>.csv` for gfx700/803/900/942/1030
  by parsing `llvm-tblgen` output of AMD's `.td` files; use as the
  authoritative coverage table for each variant.
- Publish a per-variant coverage % ("decoded N/M opcodes vs llvm-objdump
  reference corpus") in README.

**M3 — Finish CDNA + add CDNA 2 variant**

- Add an `AMDGPU:LE:64:gfx90a` variant with a `amdgpu_cdna2.sinc`
  covering V_MFMA_F64, packed-FP32 BUFFER atomics, MI200-specific SMEM.
- Expand `amdgpu_cdna.sinc` (gfx942) from 8 → ~50 MFMA forms; add
  SMFMAC sparse-matrix variants.
- Wire `AnnotateTensorOps.java` to the expanded MFMA set so MI300
  GEMM kernels get matrix-shape annotations on every accumulation site.

**M4 — RDNA 3 completeness + RDNA 4 stub**

- Implement VOPD as two parallel sub-constructors (X-half + Y-half)
  instead of a single 64-bit no-op; emit two P-code statements.
- Enumerate DPP8/DPP16 and SDWA modifier variants as first-class
  constructors so cross-lane analysis works without heuristics.
- Add an `AMDGPU:LE:64:gfx1200` skeleton variant for RDNA 4. Stub
  `.sinc` files keyed off the public GFX12 ISA manual; mark with
  TODO until corpus exists.
- Add `gfx950` (CDNA 4 / MI350) variant once AMD publishes the ISA.

**M5 — Loader / analyzer polish**

- Promote kernarg buffer offsets to typed function parameters via
  `.note` metadata parse (kernel arg names + types live in the AMDGPU
  HSA metadata YAML inside the ELF).
- Surface XCC topology from `.note` for MI300 multi-die kernels.
- Reloc-coverage CI: assert every `R_AMDGPU_*` value the LLVM headers
  define is handled by `AMDGPU_ElfRelocationHandler`.

## 4. Risk flags

- **CDNA 2 mis-mapping (high).** `amdgpu.ldefs` claims `gfx900`
  description is "Vega / CDNA / CDNA2" — meaning `gfx90a` MI200/MI250
  binaries get loaded with the `gfx900` SLEIGH spec, which lacks
  V_MFMA_F64 and packed-FP32 atomics. These instructions will either
  disassemble incorrectly or be marked UNKNOWN, and the gfx1100-only
  CI will never catch it. **Either give CDNA 2 its own variant or
  drop the claim from the description and README.**
- **README says "37 GPU targets" but CI exercises one (gfx1100).** The
  decode-correctness signal for the other 36 targets is not measured;
  the only check is that SLEIGH itself compiles.
- **`0 UNKNOWN` is a weak pass criterion.** A spec that maps every byte
  pattern to *some* constructor (even the wrong one) passes today's CI.
  Until an llvm-objdump diff lands, "production grade" cannot be
  asserted with confidence.
