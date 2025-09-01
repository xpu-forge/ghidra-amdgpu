# Supply Chain Provenance Documentation

## Document Information

| Field              | Value                                              |
| ------------------ | -------------------------------------------------- |
| System Name        | ghidra-amdgpu (AMD GPU Processor Module)           |
| Author             | Christopher Wright                                 |
| Classification     | UNCLASSIFIED                                       |

---

## 1. Build Process Overview

The ghidra-amdgpu extension is built from source using a single-step build
process with no external runtime dependencies.

```
Source Code (.java, .sinc, .slaspec)
        |
        v
  Gradle buildExtension
  (uses Ghidra SDK compile-only)
        |
        v
  Ghidra Extension ZIP
  (installable artifact)
```

### Build Command

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle buildExtension
```

### Build Reproducibility

Builds are reproducible given the same inputs:

- Same source commit
- Same Ghidra SDK version
- Same Java compiler version

---

## 2. Dependency Analysis

### Runtime Dependencies: ZERO

The ghidra-amdgpu extension has **no runtime dependencies** beyond the Ghidra
platform itself.

| Component       | Role                  | Source                      |
| --------------- | --------------------- | --------------------------- |
| Ghidra API      | Host platform         | Already installed on system |
| Java Runtime    | Execution environment | Already installed on system |

### Build-Time Dependencies

| Dependency     | Version        | Source                          | Purpose                    |
| -------------- | -------------- | ------------------------------- | -------------------------- |
| Java (JDK)     | 21 (Temurin)   | Eclipse Adoptium                | Java compiler              |
| Gradle         | 8.x            | gradle.org                      | Build automation           |
| Ghidra SDK     | 12.0.4         | ghidra-sre.org (NSA)           | Compile-time API classes   |

### Development/Test Dependencies (Optional)

| Dependency       | Purpose                                    |
| ---------------- | ------------------------------------------ |
| ROCm / HIP SDK   | Compiling test kernels (Docker-based)      |
| Python 3         | Utility scripts                            |
| llvm-objdump     | Generating ground-truth disassembly        |

---

## 3. Source Code Provenance

| Property          | Value                                          |
| ----------------- | ---------------------------------------------- |
| Repository        | https://github.com/cwright7101/ghidra-amdgpu   |
| Git submodules    | None                                           |
| Vendored code     | None                                           |
| Generated code    | Sleigh compiler output (generated at build time) |
| External patches  | None                                           |

---

## 4. Package Manager Usage: NONE

| Package Manager | Used? | Notes                                         |
| --------------- | ----- | --------------------------------------------- |
| Maven Central   | No    | Gradle build does not declare Maven dependencies |
| npm             | No    | No JavaScript components                      |
| PyPI / pip      | No    | Python scripts use only standard library      |

---

## 5. CI/CD Pipeline

### SLSA Compliance Level

The build process targets **SLSA Level 2**:

- **Source:** Version controlled in Git with full history
- **Build:** Automated CI build from source
- **Provenance:** Automatically generated, signed attestation
- **Dependencies:** Zero external runtime dependencies

---

## 6. Supply Chain Risk Summary

| Risk Factor                  | Status       | Notes                               |
| ---------------------------- | ------------ | ----------------------------------- |
| External runtime deps        | NONE         | Zero dependencies beyond Ghidra     |
| External build deps (registry) | NONE       | No Maven/npm/pip downloads          |
| Git submodules               | NONE         | Single self-contained repository    |
| Pre-built binaries in repo   | NONE         | All binaries built from source      |
| Network access at runtime    | NONE         | Fully offline operation             |
| Auto-update mechanism        | NONE         | Manual installation only            |

**Supply chain risk assessment: MINIMAL.**
