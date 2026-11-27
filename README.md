<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# ghidra-amdgpu

A Ghidra processor module for disassembling and decompiling AMD GPU machine code from ELF code objects produced by the ROCm/HIP toolchain.

Supports **37 GPU targets** across all AMD GPU generations from GFX7 to GFX11:

| Generation | Variant | GPUs | Architecture |
|------------|---------|------|--------------|
| GFX7 | gfx700–705 | Hawaii, Bonaire, Kaveri | Sea Islands (GCN 2) |
| GFX8 | gfx801–810 | RX 470/480/570/580, R9 Fury | Polaris / Fiji (GCN 3/4) |
| GFX9 | gfx900–90c | RX Vega 56/64, MI50, MI100 | Vega (GCN 5) |
| CDNA 2 | gfx90a | MI200, MI250 | CDNA 2 |
| CDNA 3 | gfx940–942 | MI300 (MFMA matrix ops) | CDNA 3 |
| GFX10 | gfx1010–1036 | RX 5000/6000, Steam Deck | RDNA 1 / RDNA 2 |
| GFX11 | gfx1100–1103 | RX 7000 series | RDNA 3 |

## Features

- **ELF code object loading** — drag and drop AMD GPU ELF files (EM_AMDGPU / e_machine 224) into Ghidra; no preprocessing needed
- **Variable-width instruction decoding** — handles both 32-bit and 64-bit encoded instructions
- **Full register file** — 256 VGPRs (V0–V255), 106 SGPRs (S0–S105), plus VCC, EXEC, SCC, and M0
- **EXEC mask predication** — wavefront-level predication modeled in P-code via the EXEC mask
- **Decompiler output** — produces readable C-like pseudocode with GPU register names and memory space annotations
- **GPU address spaces** — GLOBAL, LDS (local data share), SCRATCH, FLAT, and BUFFER memory modeled separately
- **Cross-lane operations** — DS_PERMUTE, DS_BPERMUTE, DPP modifiers, and V_READLANE/V_WRITELANE annotated with lane semantics
- **GPU analysis scripts** — five post-analysis scripts for divergence, cross-lane ops, memory patterns, and tensor operations

## Disassembly accuracy

Measured against `llvm-objdump` 18 over 120 AMD GPU code-object files — 898,084
instructions, mostly rocBLAS/Tensile library kernels; some binaries were
counted under two file names, see [docs/ACCURACY.md](docs/ACCURACY.md#corpus) — this module
renders **100.00% of instructions exactly as the vendor disassembler does**,
operand for operand, comparing a linear sweep of every executable byte rather
than only the addresses Ghidra's flow analysis reaches. Every SLEIGH variant
and every instruction family is at 100%, with no instruction decoding to a
different length, a different mnemonic, or different operands, and no
instruction failing to decode.

Two pure rendering conventions are normalised before counting — llvm's
`_e32`/`_e64` encoding-size suffix and branch-target spelling — and nothing
else; a right mnemonic with a wrong register counts as a defect.

Two caveats belong next to that number rather than under it. **GFX7
(`gfx700`) is not in it**: LLVM has no AMDGPU disassembler for pre-GCN3
subtargets, so no oracle exists and its six code objects are unmeasured rather
than passing. And **`gfx803`'s share of the corpus is 125 instructions**, too
few to carry weight on its own.

The figure was 17.96% when this module was first measured, 76.93% after one
pass and 98.74% after two. Full method, per-pass and per-family breakdown, and
the remaining known gaps are in [docs/ACCURACY.md](docs/ACCURACY.md); the
harness is in `tools/measure/`.

### Beyond the corpus

That 100% covers **312 distinct mnemonics**. The grammar defines **1,652**
across the six measurable variants, so the corpus — being compiler output —
exercises about an eighth of what this module claims to decode.

A second measurement drives words straight into the encoding space and
requires agreement in both directions: where `llvm-objdump` decodes, the
rendering must match character for character; where it refuses, this module
must decline rather than name something. Over **12,176,546 words** — every
defined constructor, every opcode of every encoding class swept over its whole
range, and two million random words per variant — it renders **92.35%** of the
6.8 million words the oracle decodes exactly as the oracle does, and declines
**91.69%** of the 5.4 million it refuses. **98.46%** of the (variant,
mnemonic) pairs the grammar defines are verified against the oracle, against
13.0% verified by the corpus.

92.35% is the honest figure for the full declared surface, and it sits beside
the 100% rather than replacing it: they measure different things. The
disagreements, the nine defects this found and fixed, and the ones still open
are in [docs/GRAMMAR_SWEEP.md](docs/GRAMMAR_SWEEP.md); the harness is in
`tools/sweep/`.

## Installation

### From ZIP

1. Download the latest release ZIP from [Releases](https://github.com/xpu-forge/ghidra-amdgpu/releases)
2. Open Ghidra
3. **File → Install Extensions**
4. Click the **+** button and select the ZIP file
5. Restart Ghidra

### Build from source

Requires Java 21+ and Gradle 8.5+.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
gradle buildExtension
```

This produces `dist/ghidra_<version>_ghidra-amdgpu.zip`.

Then install in Ghidra via **File → Install Extensions**.

## Usage

### GUI

1. **File → Import File** and select an AMD GPU ELF code object (`.o` or `.co` file)
2. Ghidra auto-detects it as an AMD GPU binary via the EM_AMDGPU ELF machine type
3. Click **Analyze** to disassemble
4. Open the **Decompiler** window to see C-like output

### Headless

```bash
analyzeHeadless /path/to/project ProjectName \
    -import kernel.co \
    -processor "AMDGPU:LE:64:gfx1100" -cspec amdhsa
```

### Compiling test kernels

With Docker (no local ROCm installation needed):

```bash
docker run --rm --platform linux/amd64 \
    -v $(pwd)/test/hip:/workspace \
    rocm/dev-ubuntu-22.04:6.4 \
    bash /workspace/compile_all.sh
```

Or with a local ROCm/HIP installation:

```bash
hipcc --genco --offload-arch=gfx1100 -o kernel.co kernel.hip
```

### Validating against llvm-objdump

Use `llvm-objdump` as ground truth for disassembly:

```bash
llvm-objdump -d --mcpu=gfx1100 kernel.co
```

## Supported Architectures

37 GPU targets across 6 ISA generations, each with ISA-specific Sleigh specs:

| Sleigh Spec | Generation | GPU Targets | Example GPUs |
|---|---|---|---|
| gfx700 | GFX7 (GCN 2) | gfx700–705 | Hawaii (R9 290), Bonaire, Kaveri |
| gfx803 | GFX8 (GCN 3/4) | gfx801–810 | Polaris (RX 470–580), Fiji (R9 Fury) |
| gfx900 | GFX9 (GCN 5) | gfx900–90c | Vega (RX Vega 56/64), MI50, MI100 |
| gfx90a | CDNA 2 | gfx90a | MI200, MI250 |
| gfx942 | CDNA 3 | gfx940–942 | MI300X, MI300A (MFMA matrix ops) |
| gfx1030 | RDNA 1 | gfx1010–1013 | RX 5700 XT, RX 5600 XT |
| gfx1030 | RDNA 2 | gfx1030–1036 | RX 6800 XT, RX 6700 XT, Steam Deck |
| gfx1100 | RDNA 3 | gfx1100–1103 | RX 7900 XTX, RX 7800 XT, RX 7600 |

The loader auto-detects the GPU architecture from the ELF `e_flags` field.

## GPU Analysis Scripts

Five Ghidra analysis scripts are provided under `scripts/` in this repository. They are not part of the extension ZIP; point Ghidra at a checkout's `scripts/` directory (`-scriptPath`, or the Script Manager's script directories). Run them individually or all at once with `AnalyzeGPU.java`.

### AnalyzeGPU.java

Runs all analysis scripts below in sequence. Use this as the entry point for a full GPU analysis pass.

```bash
analyzeHeadless /path/to/project ProjectName \
    -import kernel.co \
    -processor "AMDGPU:LE:64:gfx1100" -cspec amdhsa \
    -scriptPath scripts \
    -postScript AnalyzeGPU.java
```

### AnnotateDivergence.java

Identifies divergent branches by tracking EXEC mask manipulation. Annotates S_CBRANCH_EXECZ / S_CBRANCH_EXECNZ with divergence regions and marks convergence points where EXEC is restored.

### AnnotateShuffles.java

Annotates cross-lane operations: DS_PERMUTE, DS_BPERMUTE, DPP-modified instructions, and V_READLANE/V_WRITELANE. Detects common wavefront reduction patterns (e.g., butterfly reductions using DPP).

### AnalyzeMemoryPatterns.java

Classifies every load and store by address space (GLOBAL, LDS, SCRATCH, FLAT, BUFFER). Flags likely coalesced accesses and marks uncoalesced or gather/scatter patterns.

### AnnotateTensorOps.java

Annotates matrix and dot-product instructions. For CDNA targets, marks V_MFMA instructions with matrix shape and data types. For RDNA targets, marks V_DOT instructions with element types and accumulator mode.

## Instruction Coverage

### Instruction categories

| Category | Examples | Encoding |
|---|---|---|
| SOP1 | S_MOV, S_NOT, S_BREV, S_BCNT1 | 32-bit scalar |
| SOP2 | S_ADD, S_SUB, S_AND, S_OR, S_LSHL | 32-bit scalar |
| SOPK | S_MOVK, S_CMPK, S_ADDK, S_MULK | 32-bit scalar + imm16 |
| SOPP | S_BRANCH, S_CBRANCH, S_ENDPGM, S_BARRIER, S_WAITCNT | 32-bit scalar |
| SOPC | S_CMP_EQ, S_CMP_LT, S_BITCMP0 | 32-bit scalar |
| VOP1 | V_MOV, V_CVT, V_RCP, V_RSQ, V_SQRT | 32-bit vector |
| VOP2 | V_ADD, V_SUB, V_MUL, V_MAC, V_FMAC | 32-bit vector |
| VOP3 | V_MAD, V_FMA, V_MED3, V_CNDMASK (3-src) | 64-bit vector |
| VOPC | V_CMP_EQ, V_CMP_LT, V_CMP_GT, V_CMPX | 32-bit vector |
| SMEM | S_LOAD_DWORD, S_LOAD_DWORDX2/X4 | 64-bit scalar memory |
| FLAT | FLAT_LOAD, FLAT_STORE, FLAT_ATOMIC | 64-bit flat memory |
| GLOBAL | GLOBAL_LOAD, GLOBAL_STORE, GLOBAL_ATOMIC | 64-bit global memory |
| LDS | DS_READ, DS_WRITE, DS_PERMUTE, DS_BPERMUTE | 64-bit local memory |
| MUBUF | BUFFER_LOAD, BUFFER_STORE, BUFFER_ATOMIC | 64-bit buffer memory |
| VOPD | Dual-issue VALU (RDNA 3) | 32-bit vector |

## Architecture

```
data/languages/
├── amdgpu_base.sinc         # Registers, tokens, address spaces, sub-tables
├── amdgpu_sop.sinc          # GFX11 Scalar ALU: SOP1, SOP2, SOPK, SOPP, SOPC
├── amdgpu_vop.sinc          # GFX11 Vector ALU: VOP1, VOP2, VOP3, VOPC, VOPD
├── amdgpu_memory.sinc       # GFX11 Memory: SMEM, FLAT, GLOBAL, DS, BUFFER
├── amdgpu_control.sinc      # GFX11 Control flow: branches, barriers, S_ENDPGM
├── amdgpu_gfx8_*.sinc       # GFX8 vector and memory
├── amdgpu_gfx9_*.sinc       # GFX9 / Vega / CDNA 1 SOP/VOP/memory/control
├── amdgpu_gfx90a_*.sinc     # CDNA 2 vector and memory (MI200)
├── amdgpu_gfx942_*.sinc     # CDNA 3 vector and memory (MI300)
├── amdgpu_gfx10_*.sinc      # GFX10-specific overrides (4 files)
├── amdgpu_gfx7_*.sinc       # GFX7-specific SOP/VOP/memory (3 files)
├── amdgpu_gfx{700,803,900,90a,942,1030,1100}.slaspec  # Per-variant specs
├── amdgpu.ldefs             # Language definitions (7 variants)
├── amdgpu.cspec             # Compiler spec (calling convention, stack)
└── amdgpu.pspec             # Processor spec (registers, context)

src/main/java/
├── amdgpu/
│   ├── AmdgpuLoader.java               # ELF loader for EM_AMDGPU (224) code objects
│   └── AmdgpuAnalyzer.java             # Post-load kernel metadata analysis
└── ghidra/app/util/bin/format/elf/
    ├── extend/AMDGPU_ElfExtension.java             # ELF extension for EM_AMDGPU
    └── relocation/AMDGPU_ElfRelocationHandler.java  # AMD GPU ELF relocations

scripts/
├── AnalyzeGPU.java             # Runs all analysis scripts in sequence
├── AnnotateDivergence.java     # EXEC mask divergence tracking
├── AnnotateShuffles.java       # Cross-lane operation annotations
├── AnalyzeMemoryPatterns.java  # Address space classification, coalescing
├── AnnotateTensorOps.java      # V_MFMA / V_DOT tensor op annotations
├── extract_code_object.py      # Extract code objects from binaries
└── ...                         # Additional utility scripts

test/
├── code_objects/               # Pre-compiled AMD GPU ELF code objects
├── hip/                        # HIP source files for test kernels
└── tensile_metadata/           # rocBLAS Tensile metadata (MessagePack, not code objects)
```

## Building from Source

### Prerequisites

- Java 21+
- Gradle 8.5+
- Ghidra 12.0.4 or later

### Environment variables

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
```

### Build

```bash
gradle buildExtension
```

The installable extension ZIP is written to the `dist/` directory.

### Validating the Sleigh spec

```bash
scripts/validate_sleigh.sh
```

### Running tests

```bash
gradle test
```

Or run the CI test script directly:

```bash
scripts/ci_test.sh
```

## Key ISA Differences from NVIDIA

| Feature | AMD GPU (RDNA/CDNA) | NVIDIA (SASS) |
|---|---|---|
| Instruction width | Variable: 32-bit or 64-bit | Fixed 128-bit |
| ELF machine type | EM_AMDGPU (224) | EM_CUDA (190) |
| Predication | EXEC mask (wavefront-wide) | Per-instruction `@Px` guards |
| SIMT width | 32 lanes (wave32) or 64 lanes (wave64) | 32 lanes (warp) |
| Cross-lane ops | DS_PERMUTE, DS_BPERMUTE, DPP, V_READLANE | SHFL, SHFL.SYNC |
| Matrix ops | V_MFMA (CDNA), V_DOT (RDNA) | HMMA, IMMA |
| Memory spaces | GLOBAL, LDS, SCRATCH, FLAT, BUFFER | Global, Shared, Local, Constant |
| ISA documentation | Public (AMD ISA manuals, XML specs) | Undocumented (reverse-engineered) |
| Disassembler | llvm-objdump | nvdisasm |
| Toolchain | ROCm / HIP | CUDA / nvcc |

## Known Limitations

- **Decompiler flow** — production library kernels (e.g., rocBLAS GEMM) with complex EXEC mask patterns may have partial decompiler output
- **Kernel parameters** — shown as `in_S0_64[offset]` register accesses with a plate comment mapping offsets to argument names; not yet promoted to function signature parameters
- **Wave32/wave64** — the module works with both but doesn't distinguish wave width in the decompiler
- **Offload bundles** — HIP fat binaries (host+device) load as x86 ELF; use `extract_code_object.py` to extract GPU code objects first
- **GFX7 is unvalidated** — LLVM ships no AMDGPU disassembler for pre-GCN3 subtargets, so there is no oracle for the `gfx700` variant and no accuracy figure for it. Its operand table is inherited from GFX8
- **CDNA shares the GFX9 grammar** — gfx90a and gfx942 use `amdgpu_gfx9_*.sinc`, but 23 VOP3 opcodes differ between gfx900, gfx90a and gfx942. MFMA, `v_accvgpr_*` and the packed-FP32 ops are consequently incomplete, and CDNA accumulator registers (`a0`–`a255`) are not modelled
- **Operand modifiers** — `op_sel`, `op_sel_hi`, source negation, SDWA and DPP are decoded but not rendered
- **Accuracy** — see [docs/ACCURACY.md](docs/ACCURACY.md) for the measured exact-match rate and the list of known remaining defects with corpus counts

## References

### AMD ISA Documentation
- [AMD RDNA 3 ISA Reference (PDF)](https://www.amd.com/system/files/TechDocs/rdna3-shader-instruction-set-architecture-feb-2023_0.pdf)
- [AMD RDNA 2 ISA Reference (PDF)](https://www.amd.com/system/files/TechDocs/rdna2-shader-instruction-set-architecture.pdf)
- [AMD RDNA 1 ISA Reference (PDF)](https://www.amd.com/system/files/TechDocs/rdna-shader-instruction-set-architecture.pdf)
- [AMD CDNA 3 ISA Reference — MI300 (PDF)](https://www.amd.com/content/dam/amd/en/documents/instinct-tech-docs/instruction-set-architectures/amd-instinct-mi300-cdna3-instruction-set-architecture.pdf)
- [AMD CDNA 2 ISA Reference — MI200 (PDF)](https://www.amd.com/content/dam/amd/en/documents/instinct-tech-docs/instruction-set-architectures/instinct-mi200-cdna2-instruction-set-architecture.pdf)
- [AMD CDNA 1 ISA Reference — MI100 (PDF)](https://www.amd.com/content/dam/amd/en/documents/instinct-tech-docs/instruction-set-architectures/instinct-mi100-cdna1-shader-instruction-set-architecture.pdf)
- [AMD ISA Documentation Portal](https://gpuopen.com/amd-isa-documentation/)
- [AMD Machine-Readable ISA (XML specs)](https://gpuopen.com/machine-readable-isa/)

### Tools and Specs
- [AMD GPU ELF Code Object Format](https://llvm.org/docs/AMDGPUUsage.html)
- [ROCm Documentation](https://rocm.docs.amd.com/)
- [Ghidra SLEIGH Documentation](https://ghidra.re/ghidra_docs/languages/html/sleigh.html)

## See Also

- [ghidra-cuda](https://github.com/xpu-forge/ghidra-cuda) — sister project for NVIDIA SASS disassembly and decompilation

## Licence

AGPL-3.0-or-later. Copyright (c) 2026 Christopher Wright.

Free for academic, personal, and open-source use: use it, modify it, and
redistribute it, provided you release your changes under the same licence.
This includes running it as a network service — the AGPL's section 13 applies.

If you cannot or do not wish to comply with the AGPL — for example, to use
this module inside a proprietary product — a separate commercial licence is
available. Contact the copyright holder at cwright7101@gmail.com or via
https://github.com/cwright7101.

The ROCm library code objects under `test/` are third-party test data,
redistributed under their own MIT and BSD licences; see
[test/THIRD_PARTY_LICENSES.md](test/THIRD_PARTY_LICENSES.md).

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Note that
contributors are asked to grant an additional licensing right so that the
commercial option above can continue to be offered.
