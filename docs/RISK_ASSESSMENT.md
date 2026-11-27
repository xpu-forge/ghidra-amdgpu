# Risk Assessment

## Document Information

| Field              | Value                                              |
| ------------------ | -------------------------------------------------- |
| System Name        | ghidra-amdgpu (AMD GPU Processor Module)           |
| Assessor           | Christopher Wright                                 |
| Classification     | UNCLASSIFIED                                       |
| Overall Risk Level | **LOW**                                            |

---

## 1. System Description

ghidra-amdgpu is a Ghidra processor module that provides disassembly and
decompilation support for AMD GPU binaries encoded in the RDNA/CDNA instruction
set architectures. It initially targets gfx1100 (RDNA 3) GPUs.

The extension enables analysts to:

- Load AMD GPU code object ELF files into Ghidra
- Disassemble AMD GPU machine code using SLEIGH-based instruction decoding
- Decompile GPU functions to C-like pseudocode via P-code semantics
- Run GPU-specific analysis scripts (divergence analysis, memory patterns,
  matrix operations, cross-lane data exchange)

The extension is installed into an existing Ghidra installation and operates
entirely within the Ghidra desktop application. It processes local files only
and has no network capabilities.

## 2. Data Sensitivity

| Data Type               | Classification  | Handling                              |
| ----------------------- | --------------- | ------------------------------------- |
| Input files (code objs) | UNCLASSIFIED    | Processed locally, never transmitted  |
| Disassembly output      | UNCLASSIFIED    | Stored in Ghidra project database     |
| Decompilation output    | UNCLASSIFIED    | Stored in Ghidra project database     |
| Extension source code   | UNCLASSIFIED    | Public GitHub repository              |
| Build artifacts         | UNCLASSIFIED    | Distributed as Ghidra extension ZIP   |

**Note:** If classified GPU binaries are analyzed, the classification of the
Ghidra project inherits from the input data. This is governed by the host
system's data handling procedures, not by the extension itself.

## 3. Attack Surface Analysis

### Network Surface: NONE

The extension performs zero network operations.

### File System Surface: MINIMAL

| Operation          | Scope                                                |
| ------------------ | ---------------------------------------------------- |
| Read               | User-selected code object files via Ghidra import    |
| Write              | Ghidra project database (user-controlled location)   |
| Temp files         | None created by the extension                        |

### Process Surface: NONE

- No child processes spawned
- No shell command execution
- No inter-process communication

### User Interface Surface: MINIMAL

- No custom UI dialogs that accept free-form text input
- Loader selection is automatic based on file type detection

## 4. Threat Model

### Threat 1: Malicious Code Object

**Likelihood:** LOW — **Impact:** MODERATE — **Residual Risk:** LOW

**Mitigations:** ELF magic validation, section size bounds checking, JVM memory safety.

### Threat 2: Supply Chain Compromise

**Likelihood:** LOW — **Impact:** HIGH — **Residual Risk:** LOW

**Mitigations:** extension source in repo, zero runtime deps, SBOM and SHA-256 checksums on releases.

### Threat 3: Sleigh Specification Denial of Service

**Likelihood:** VERY LOW — **Impact:** LOW — **Residual Risk:** VERY LOW

**Mitigations:** Standard Sleigh patterns, Ghidra analysis timeouts.

## 5. Overall Risk Determination

**Overall Risk Level: LOW**

## 6. Approval

| Role                | Name                | Date       |
| ------------------- | ------------------- | ---------- |
| Developer/Assessor  | Christopher Wright  |            |
| ISSM                |                     |            |
| AO                  |                     |            |
