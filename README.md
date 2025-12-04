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

## Installation

### From ZIP

1. Download the latest release ZIP from [Releases](https://github.com/cwright7101/ghidra-amdgpu/releases)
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

| Architecture | GPU Family | Example GPUs | Status |
|---|---|---|---|
| gfx1100 | RDNA 3 | RX 7900 XTX, RX 7900 XT | In progress |
| gfx1101 | RDNA 3 | RX 7800 XT, RX 7700 XT | Planned |
| gfx942 | CDNA 3 | MI300X, MI300A | Planned |
| gfx90a | CDNA 2 | MI250X, MI210 | Planned |

## GPU Analysis Scripts

Five Ghidra analysis scripts are provided under `scripts/`. Run them individually or all at once with `AnalyzeGPU.java`.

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
├── amdgpu_base.sinc         # Registers, tokens, address spaces, EXEC mask
├── amdgpu_sop.sinc          # Scalar ALU: SOP1, SOP2, SOPK, SOPP, SOPC
├── amdgpu_vop.sinc          # Vector ALU: VOP1, VOP2, VOP3, VOPC, VOPD
├── amdgpu_memory.sinc       # Memory: SMEM, FLAT, GLOBAL, LDS, MUBUF, SCRATCH
├── amdgpu_control.sinc      # Control flow: branches, barriers, S_ENDPGM
├── amdgpu_gfx1100.slaspec   # Main spec (includes all .sinc files)
├── amdgpu.ldefs             # Language definition (processor, endian, variant)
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
└── hip/                        # HIP source files for test kernels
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

- **gfx1100 only** — other RDNA and CDNA variants are not yet supported
- **Decompiler types** — kernel parameters may display with incorrect types; pointer and integer arguments can be confused without metadata
- **VOPD dual-issue** — partial support; some dual-issue instruction pairs may not decode correctly
- **Wave32/wave64 context** — the module assumes wave32 (RDNA default); wave64 mode semantics are not yet modeled
- **Kernel descriptor parsing** — AMD kernel descriptors in `.note` sections are partially parsed; some fields (e.g., workgroup dimensions, register counts) may not propagate into Ghidra's analysis
- **No fatbin equivalent** — AMD GPU uses standard ELF code objects, but multi-architecture bundles (clang offload bundles) are not yet supported

## References

- [AMD RDNA 3 ISA Reference Guide](https://gpuopen.com/rdna3-isa/)
- [AMD CDNA 3 ISA Reference Guide](https://gpuopen.com/cdna3-isa/)
- [AMD GPU ELF Code Object Format](https://llvm.org/docs/AMDGPUUsage.html)
- [ROCm Documentation](https://rocm.docs.amd.com/)
- [Ghidra SLEIGH Documentation](https://ghidra.re/ghidra_docs/languages/html/sleigh.html)

## See Also

- [ghidra-cuda](https://github.com/cwright7101/ghidra-cuda) — sister project for NVIDIA SASS disassembly and decompilation

## License

[MIT License](LICENSE) — Copyright (c) 2026 Christopher Wright
