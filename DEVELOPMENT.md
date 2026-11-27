# Development Guide

## Project Overview

Ghidra processor module for AMD GPU (gfx1100 / RDNA 3 and gfx942 / CDNA 3) instruction disassembly and decompilation. Loads AMD GPU code object ELF files (`.co`, `.hsaco`) and provides SLEIGH-based instruction decoding with P-code semantics.

## Build & Test

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_PUBLIC   # your Ghidra install
export JAVA_HOME=/opt/homebrew/Cellar/openjdk@21/21.0.10/libexec/openjdk.jdk/Contents/Home
export PATH="/opt/homebrew/bin:$JAVA_HOME/bin:$PATH"

# Build extension ZIP
gradle buildExtension

# Compile Sleigh only
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages

# Compile Java only
javac -proc:none -d build/classes \
    -cp "$(find $GHIDRA_INSTALL_DIR -name '*.jar' | tr '\n' ':')" \
    src/main/java/amdgpu/AmdgpuLoader.java \
    src/main/java/amdgpu/AmdgpuAnalyzer.java

# Run Python tests
python3 -m pytest tests/ -v

# Headless test (after installing extension)
$GHIDRA_INSTALL_DIR/support/analyzeHeadless /tmp/test_project Test \
    -import test/code_objects/saxpy_gfx1100.co \
    -processor "AMDGPU:LE:64:gfx1100" -cspec amdgpu \
    -scriptPath scripts -postScript DecompToFile.java

# Compile new HIP test programs (requires Docker with ROCm)
docker run --rm --platform linux/amd64 \
    -v $(pwd)/test/hip:/workspace \
    rocm/dev-ubuntu-22.04:6.0 \
    bash /workspace/compile_all.sh
```

## Key Architecture Decisions

- **AmdgpuLoader** (section-based) takes priority over Ghidra's ELF loader for EM_AMDGPU (224) files. This avoids segment overlap issues in Ghidra's standard ELF processing.
- **Variable-width encoding**: AMD GPU instructions are either 32-bit or 64-bit. The high bits of the first DWORD determine the encoding format and width. SLEIGH patterns must match the format prefix to select the correct instruction width.
- **EXEC mask vs predication**: AMD GPU uses an EXEC mask (`s_and_saveexec_b32`, `s_or_saveexec_b32`) rather than per-instruction predicate guards. The EXEC mask is implicitly applied to all VALU and memory instructions. This is fundamentally different from NVIDIA's per-instruction predicate approach.
- **VOP src0 sub-tables**: VOP1/VOP2/VOPC instructions encode src0 inline (9-bit field covering SGPRs, VGPRs, inline constants, and literal constants). Sub-tables decode this field and export the resolved value so parent constructors can use it directly.
- **Inline constants**: Values 128-208 in the 9-bit source field encode inline constants (integers 0-64, negatives, and special floats like 0.5, 1.0, 2.0, 4.0). These are decoded by the `src0` sub-table rather than requiring literal constant DWORDs.
- **Register encoding at 126/127 for EXEC**: SGPR values 126 and 127 in source fields map to `exec_lo` and `exec_hi` respectively, not to physical SGPRs. Similarly, VCC is encoded as SGPR 106/107.
- **`const` is a reserved word** in Sleigh -- constant memory spaces use alternate naming.
- **64-bit register pairs** (`s[N:N+1]`, `v[N:N+1]`) overlay consecutive 32-bit registers for wide operands in load/store and 64-bit arithmetic.

## Commit Guidelines

- Always review commit messages before committing.
- Never force push to main without explicit approval.

## File Layout

- `data/languages/*.sinc` -- Sleigh instruction definitions (the core of the module)
- `data/languages/amdgpu_base.sinc` -- Tokens, registers, address spaces, sub-tables (edit this for new fields)
- `data/languages/amdgpu_sop.sinc` -- Scalar ALU instructions (SOP1, SOP2, SOPC, SOPK, SOPP)
- `data/languages/amdgpu_vop.sinc` -- Vector ALU instructions (VOP1, VOP2, VOP3, VOPC, VOPD)
- `data/languages/amdgpu_memory.sinc` -- Memory instructions (SMEM, FLAT, GLOBAL, DS, BUFFER)
- `data/languages/amdgpu_control.sinc` -- Control flow instructions
- `data/languages/amdgpu_gfx90a_vop.sinc`, `amdgpu_gfx942_vop.sinc` and their
  `_memory` counterparts -- CDNA 2 and CDNA 3.  Each SLEIGH variant has its own
  vector and memory files rather than one shared GFX9 file plus an overlay: the
  variants disagree about what several encodings are called (CDNA 3 spells the
  cache bits `sc0`/`nt`/`sc1` where Vega spells them `glc`/`slc`/`scc`, and
  renamed the MFMA family), and one file cannot carry two spellings
- `data/languages/amdgpu_gfx1100.slaspec` -- Top-level spec for RDNA 3
- `data/languages/amdgpu_gfx942.slaspec` -- Top-level spec for CDNA 3
- `src/main/java/amdgpu/AmdgpuLoader.java` -- Custom ELF loader for AMD GPU code objects
- `src/main/java/amdgpu/AmdgpuAnalyzer.java` -- Post-load analysis (kernel metadata, etc.)
- `scripts/DecompToFile.java` -- Headless script: decompiles all functions, writes output to a file
- `scripts/DecompileTest.java` -- Interactive decompile test script
- `scripts/DumpUnknown.java` -- Finds all UNKNOWN instructions, tallies by opcode; used for coverage analysis
- `scripts/DisassembleAll.java` -- Disassembles all functions in the program
- `scripts/DisassembleEntry.java` -- Disassembles entry-point functions
- `scripts/PrintDisassembly.java` -- Prints disassembly listing to console
- `scripts/AnalyzeGPU.java` -- Runs all GPU-specific analysis scripts in sequence
- `scripts/AnalyzeMemoryPatterns.java` -- Classifies memory access patterns (coalesced, strided, shared, LDS)
- `scripts/AnnotateDivergence.java` -- Marks divergence regions (EXEC mask save/restore pairs)
- `scripts/AnnotateShuffles.java` -- Annotates warp shuffle and cross-lane instructions
- `scripts/AnnotateTensorOps.java` -- Annotates WMMA and matrix core operations
- `scripts/InferParamTypes.java` -- Heuristic type inference for kernel parameters
- `scripts/extract_code_object.py` -- Extract AMD GPU code objects from host binaries
- `scripts/analyze_encodings.py` -- Parses llvm-objdump output to build an instruction encoding database
- `scripts/generate_test_corpus.py` -- Generates synthetic test ELFs for testing
- `scripts/generate_sbom.py` -- Generates CycloneDX SBOM
- `scripts/validate_sleigh.sh` -- Shell script to validate Sleigh definitions
- `data/amdgpu_opcodes_gfx1100.csv` -- Opcode reference table with encodings, categories, and operand patterns
- `test/hip/*.hip` -- HIP source files for test kernels
- `test/hip/*_gfx1100.dis` -- llvm-objdump output (ground truth for opcode validation)
- `test/hip/*_gfx1100.co` -- Compiled test code objects
- `test/code_objects/*_gfx1100.co` -- Code objects for Ghidra import testing

## Adding New Opcodes

1. Find the opcode in `test/hip/<kernel>_gfx1100.dis` (llvm-objdump output)
2. Identify the encoding format from the hex:
   - `0x80-0x9F` prefix: SOP2 (32-bit)
   - `0xBE` prefix: SOP1 (32-bit)
   - `0xBF` prefix: SOPP (32-bit)
   - `0xB0-0xB5` prefix: SOPK (32-bit)
   - `0xF4-0xF5` prefix: SMEM (64-bit)
   - `0x00-0x3F` prefix: VOP2 (32-bit)
   - `0x7E-0x7F` prefix: VOP1 (32-bit)
   - `0x7C-0x7D` prefix: VOPC (32-bit)
   - `0xD4-0xD7` prefix: VOP3 (64-bit)
   - `0xDC` prefix: FLAT/GLOBAL (64-bit)
   - `0xD8-0xDB` prefix: DS (64-bit)
   - `0xE0` prefix: BUFFER (64-bit)
   - `0xC8-0xCA` prefix: VOPD (32-bit)
3. Extract the opcode bits based on format (position varies per encoding)
4. Add constructor to the appropriate `.sinc` file (`amdgpu_sop.sinc`, `amdgpu_vop.sinc`, `amdgpu_memory.sinc`)
5. For VOP instructions: use `src0` sub-table for the 9-bit source field
6. Compile: `$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages`
7. Run `DumpUnknown.java` in headless mode to confirm coverage improved
8. Test: run headless import and check for UNKNOWN instructions

## GPU Analysis Scripts

These Ghidra scripts (in `scripts/`) provide AMD GPU-specific analysis on top of the base disassembly. They are not shipped in the extension ZIP. Install the extension first, then add this checkout's `scripts/` directory to the Script Manager's script directories, or pass `-scriptPath scripts` when running headless.

### Running headless

```bash
$GHIDRA_INSTALL_DIR/support/analyzeHeadless /tmp/test_project Test \
    -import test/code_objects/saxpy_gfx1100.co \
    -processor "AMDGPU:LE:64:gfx1100" -cspec amdgpu \
    -scriptPath scripts \
    -postScript AnalyzeGPU.java        # runs all analysis passes
    # or individual scripts:
    -postScript DumpUnknown.java       # tally unrecognised opcodes
    -postScript AnnotateDivergence.java
    -postScript AnnotateShuffles.java
    -postScript AnnotateTensorOps.java
    -postScript AnalyzeMemoryPatterns.java
    -postScript InferParamTypes.java
```

### Python utilities

```bash
# Extract code objects from host binary
python3 scripts/extract_code_object.py host_binary --list
python3 scripts/extract_code_object.py host_binary -o kernel.co

# Build encoding database from llvm-objdump output
llvm-objdump -d test/code_objects/saxpy_gfx1100.co > /tmp/saxpy.dis
python3 scripts/analyze_encodings.py /tmp/saxpy.dis

# Generate synthetic test corpus (no GPU required)
python3 scripts/generate_test_corpus.py

# Generate SBOM
python3 scripts/generate_sbom.py
```
